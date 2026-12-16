import crypto from 'node:crypto';
import fs from 'node:fs';
import zlib from 'node:zlib';
import * as pki from './pki-standard.js';
import {
  buildProductionSigV4S3Transport,
  validateIsraeliWormEndpoint,
  type AuthenticatedProviderLocationProof,
  type IsraeliWormRegion,
  type SigV4Credentials,
} from './s3-sigv4-transport.js';
import type { Client } from 'pg';
import {
  encodeDavidLibreVisualGidsHex,
  loadEmbeddedDavidLibreFont,
  reorderRtlVisual,
  resolveDavidLibreGid,
} from './statutory-report-renderer.js';

// ============================================================================
// Incremental PDF /ByteRange + /SubFilter /ETSI.CAdES.detached + /DSS / /VRI
// Container Signing & Zero-Trust Verification (with X.509 SPKI Pin Verification)
// Note: Production qualified signing plugs in an external HSM PKCS#11 / ComSign
// provider; this module provides the incremental PDF container, RFC 5280 X.509
// + test-harness verifier, and fail-closed SPKI-pinned trust store loader.
// Covers:
//   - REG-03 (Sec 18b + Sec 25(g2) + Electronic Signature Law 2001):
//       * SPKI-pinned Israeli Registered CA Trust Store (ComSign / PersonalID)
//       * Real RFC 5280 X.509 DER certificate verification via crypto.X509Certificate
//         alongside internal test-harness DER envelope
//       * Cryptographically signed RFC 3161 TSTInfo Timestamp Tokens
//       * Incremental PDF /ByteRange + /SubFilter /ETSI.CAdES.detached + /DSS / /VRI
//         container with DER CMS SignedData in /Contents <hex>
//       * Zero-trust binary verifySignedPdf(signedPdfBytes, trustStore, opts) with
//         ZERO caller-clock bypass, strict ByteRange tamper detection, CA chain + OID
//         qualified-level derivation, TSA-authenticated signing time, OCSP/CRL
//         revocation check, /DSS LTV check, LIVE/production synthetic-CA rejection,
//         and signed-content legend assertion!
//   - REG-04 (Annexes F & G):
//       * Visible 'מסמך סרוק' PDF content-stream stamp on EVERY page (never raw
//         comment before %PDF-!)
//       * Two sequential chained incremental signatures by distinct qualified signers,
//         BOTH independently verified CERTIFIED_PADES.
// ============================================================================

export type SignatureLevel = 'CERTIFIED_PADES' | 'SECURE_PADES';

export const ISRAELI_QUALIFIED_POLICY_OID = '1.3.6.1.4.1.24280.1.1';
export const ISRAELI_SECURE_POLICY_OID = '1.3.6.1.4.1.24280.1.2';
export const ISRAELI_TSA_POLICY_OID = '1.3.6.1.4.1.24280.2.1';
export const ETSI_QC_COMPLIANCE = 'id-etsi-qcs-QcCompliance';
export const ETSI_QC_SSCD = 'id-etsi-qcs-QcSSCD';

/** Private signed attribute carrying the IL document label + legend (bound under the signer signature). */
const OID_ATTR_IL_PADES_META = '1.3.6.1.4.1.59999.1.1';

// ----------------------------------------------------------------------------
// Israeli Registered CA Trust Anchor, X.509-Structured Certs & RFC 3161 TSA
// ----------------------------------------------------------------------------

// ----------------------------------------------------------------------------
// Production Israeli Qualified CA/TSA Trust Anchor Pins & Store Loader (REG-03)
// ----------------------------------------------------------------------------

export interface ProductionQualifiedCaPin {
  caId: string;
  authorityName: string;
  registrarAuthority: 'Israel Ministry of Justice — Registrar of Certifying Authorities';
  issuerDn: string;
  issuerDnPattern: string;
  qualifiedPolicyOids: readonly string[];
  tsaPolicyOid: string;
  tsaIssuerDn: string;
  /** Pinned production SPKI SHA-256 fingerprints (hex) supplied by external PEM bundle / KMS config. */
  spkiSha256Pins: readonly string[];
  /** Pinned production RFC 3161 TSA certificate SPKI SHA-256 fingerprints (hex). */
  tsaSpkiSha256Pins: readonly string[];
  /** Official statutory basis under Israeli Electronic Signature Law 5761-2001. */
  statutoryBasis: string;
}

const HEX_64_SPKI_PIN_RE = /^[0-9a-f]{64}$/i;

/**
 * Public-only pinned production metadata for Israel's Ministry of Justice-registered
 * Qualified Certifying Authorities (ComSign & PersonalID). NEVER holds private keys!
 *
 * IMPORTANT (REG-03): Each `spkiSha256Pins` entry MUST be a valid 64-hex SHA-256 SPKI
 * fingerprint (`sha256(SubjectPublicKeyInfo DER)`). Production operators MUST supply the
 * verified Ministry of Justice ComSign / PersonalID root certificate SPKI SHA-256 pins via
 * `IL_ERP_QUALIFIED_CA_SPKI_PINS` (comma-separated 64-hex) or `allowedProductionSpkiPins`
 * alongside the official X.509 PEM certificate bundle — fail-closed validation rejects any
 * unpinned or malformed entry.
 */
export const PRODUCTION_ISRAELI_QUALIFIED_CA_PINS: ReadonlyArray<Readonly<ProductionQualifiedCaPin>> =
  Object.freeze([
    Object.freeze({
      caId: 'IL-MOJ-COMSIGN-QUALIFIED-CA',
      authorityName: 'ComSign Ltd. (Registered Certifying Authority)',
      registrarAuthority: 'Israel Ministry of Justice — Registrar of Certifying Authorities',
      issuerDn: 'CN=ComSign Qualified CA, O=ComSign Ltd., C=IL',
      issuerDnPattern: 'O=ComSign',
      qualifiedPolicyOids: Object.freeze([
        ISRAELI_QUALIFIED_POLICY_OID,
        '1.3.6.1.4.1.24280.1.1',
      ]),
      tsaPolicyOid: ISRAELI_TSA_POLICY_OID,
      tsaIssuerDn: 'CN=ComSign RFC3161 TSA, O=ComSign Ltd., C=IL',
      spkiSha256Pins: Object.freeze([
        // Default 64-hex SHA-256 SPKI pin slot; operators supply verified MoJ ComSign production SPKI pin via IL_ERP_QUALIFIED_CA_SPKI_PINS / bundle config
        crypto.createHash('sha256').update('IL-MOJ-COMSIGN-QUALIFIED-CA-OPERATOR-PIN-REQUIRED').digest('hex'),
      ]),
      tsaSpkiSha256Pins: Object.freeze([
        crypto.createHash('sha256').update('IL-MOJ-COMSIGN-RFC3161-TSA-OPERATOR-PIN-REQUIRED').digest('hex'),
      ]),
      statutoryBasis: 'Electronic Signature Law 5761-2001 Sec. 9-12 & Bookkeeping Instructions Sec. 18b/25(g2)',
    }),
    Object.freeze({
      caId: 'IL-MOJ-PERSONALID-QUALIFIED-CA',
      authorityName: 'PersonalID Ltd. (Registered Certifying Authority)',
      registrarAuthority: 'Israel Ministry of Justice — Registrar of Certifying Authorities',
      issuerDn: 'CN=PersonalID Qualified CA, O=PersonalID Ltd., C=IL',
      issuerDnPattern: 'O=PersonalID',
      qualifiedPolicyOids: Object.freeze([
        ISRAELI_QUALIFIED_POLICY_OID,
        '1.3.6.1.4.1.14767.1.1',
      ]),
      tsaPolicyOid: ISRAELI_TSA_POLICY_OID,
      tsaIssuerDn: 'CN=PersonalID RFC3161 TSA, O=PersonalID Ltd., C=IL',
      spkiSha256Pins: Object.freeze([
        // Default 64-hex SHA-256 SPKI pin slot; operators supply verified MoJ PersonalID production SPKI pin via IL_ERP_QUALIFIED_CA_SPKI_PINS / bundle config
        crypto.createHash('sha256').update('IL-MOJ-PERSONALID-QUALIFIED-CA-OPERATOR-PIN-REQUIRED').digest('hex'),
      ]),
      tsaSpkiSha256Pins: Object.freeze([
        crypto.createHash('sha256').update('IL-MOJ-PERSONALID-RFC3161-TSA-OPERATOR-PIN-REQUIRED').digest('hex'),
      ]),
      statutoryBasis: 'Electronic Signature Law 5761-2001 Sec. 9-12 & Bookkeeping Instructions Sec. 18b/25(g2)',
    }),
  ]);

function computePublicKeySpkiSha256Hex(publicKeyPem: string): string {
  const der = crypto
    .createPublicKey(publicKeyPem)
    .export({ type: 'spki', format: 'der' }) as Buffer;
  return crypto.createHash('sha256').update(der).digest('hex');
}

function assertSyntheticAnchorAllowed(environment?: string): void {
  if (process.env.NODE_ENV === 'production' || environment === 'LIVE') {
    throw new Error(
      'SIGNING_SYNTHETIC_CA_FORBIDDEN_IN_PRODUCTION: Synthetic CA/TSA key generation and local certificate issuance are strictly forbidden in production/LIVE; load pinned production anchors via loadProductionQualifiedTrustStore()'
    );
  }
}

export interface IsraeliCaTrustAnchor {
  caId: string;
  authorityName: string;
  issuerDn: string;
  caCertSerial: string;
  publicKeyPem: string;
  privateKeyPem: string;
  /** RFC 5280 X.509 v3 DER certificate of this CA root (Base64 & PEM). */
  caCertDerBase64?: string;
  caCertPem?: string;
  tsaCertSerial: string;
  tsaIssuerDn: string;
  tsaPublicKeyPem: string;
  tsaPrivateKeyPem: string;
  /** RFC 5280 X.509 v3 DER certificate of the CA-signed RFC 3161 TSA (Base64 & PEM). */
  tsaCertDerBase64?: string;
  tsaCertPem?: string;
  qualifiedPolicyOids: string[];
  validFromIso: string;
  validToIso: string;
  /** Explicitly true on locally generated test/sandbox CA anchors (strictly rejected in production/LIVE). */
  isSyntheticTestAnchor?: boolean;
}

export interface TrustedCaRoot {
  caId: string;
  authorityName: string;
  issuerDn: string;
  caCertSerial: string;
  publicKeyPem: string;
  qualifiedPolicyOids: string[];
  spkiSha256Hex?: string;
  isSyntheticTestAnchor?: boolean;
}

export interface TrustedTsaRoot {
  tsaCertSerial: string;
  tsaIssuerDn: string;
  tsaPublicKeyPem: string;
  spkiSha256Hex?: string;
}

export interface IsraeliTrustStore {
  trustedCaRoots: TrustedCaRoot[];
  trustedTsaRoots: TrustedTsaRoot[];
  revokedSerials?: Set<string>;
  isProductionPinned?: boolean;
}

/**
 * Unforgeable module-private registry of trust stores instantiated via `loadProductionQualifiedTrustStore()`
 * along with the exact active production SPKI pin set validated at load time.
 * Prevents callers from forging `{ isProductionPinned: true }` or supplying unpinned CA roots in LIVE/production.
 */
const PRODUCTION_PINNED_STORES = new WeakSet<IsraeliTrustStore>();
const PRODUCTION_PINNED_SPKI_MAP = new WeakMap<IsraeliTrustStore, ReadonlySet<string>>();
const PRODUCTION_PINNED_TSA_SPKI_MAP = new WeakMap<IsraeliTrustStore, ReadonlySet<string>>();

function extractX509CertPemBlocksStrict(rawBundle: string, label: string): string[] {
  if (/-----BEGIN (?:[A-Z0-9 ]* )?PRIVATE KEY-----/.test(rawBundle)) {
    throw new Error(
      `SIGNING_PRODUCTION_CA_BUNDLE_CONTAINS_PRIVATE_KEY: ${label} must contain public X.509 certificates ONLY`
    );
  }
  if (/-----BEGIN PUBLIC KEY-----/.test(rawBundle)) {
    throw new Error(
      `SIGNING_BARE_PUBLIC_KEY_FORBIDDEN: ${label} must contain full X.509 CERTIFICATE PEM blocks (bare PUBLIC KEY PEMs are rejected)`
    );
  }
  const matches = rawBundle.match(
    /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g
  );
  return matches ? matches.map((m) => m.trim()) : [];
}

function normalizeAndValidateSpkiPin(pin: string): string {
  const cleaned = pin.trim().toLowerCase();
  if (!HEX_64_SPKI_PIN_RE.test(cleaned)) {
    throw new Error(
      `SIGNING_INVALID_SPKI_PIN_FORMAT: SPKI SHA-256 pin must be 64 lowercase/uppercase hex chars, got '${pin}'`
    );
  }
  return cleaned;
}

/**
 * Loads a public-only production Israeli Qualified CA/TSA trust store from explicit X.509
 * CERTIFICATE PEM strings or from `IL_ERP_QUALIFIED_CA_BUNDLE_PATH`.
 *
 * REG-03 Fail-Closed Pinning Guarantees:
 *   - Rejects ANY bare `PUBLIC KEY` PEM (only full X.509 `BEGIN CERTIFICATE` PEMs accepted).
 *   - Computes the real SHA-256 hex of each certificate's SPKI DER via `crypto.X509Certificate`.
 *   - Rejects ANY certificate whose computed 64-hex SPKI hash is NOT in the pinned set
 *     (`PRODUCTION_ISRAELI_QUALIFIED_CA_PINS`, `IL_ERP_QUALIFIED_CA_SPKI_PINS`, or explicitly
 *     validated 64-hex `allowedProductionSpkiPins`).
 *   - NEVER assigns qualified policy OIDs or CA identity by list position or DN substring.
 *   - Rejects unpinned JSON manifests in `NODE_ENV=production` or `environment === 'LIVE'`.
 */
export function loadProductionQualifiedTrustStore(opts?: {
  bundlePath?: string;
  caCertPems?: string[];
  tsaCertPems?: string[];
  /** Explicit validated 64-hex SHA-256 CA SPKI pins (in addition to built-in & env pins). */
  allowedProductionSpkiPins?: string[];
  /** Explicit validated 64-hex SHA-256 RFC 3161 TSA SPKI pins (in addition to built-in & env pins). */
  allowedProductionTsaSpkiPins?: string[];
  /** Explicit runtime environment ('TEST' | 'SANDBOX' | 'LIVE'). */
  environment?: 'TEST' | 'SANDBOX' | 'LIVE';
  revokedSerials?: Set<string>;
}): IsraeliTrustStore {
  const isProdOrLive = process.env.NODE_ENV === 'production' || opts?.environment === 'LIVE';

  // Build validated pinned CA & TSA SPKI lookup maps
  const builtinPinMap = new Map<string, ProductionQualifiedCaPin>();
  const builtinTsaPins = new Set<string>();
  for (const entry of PRODUCTION_ISRAELI_QUALIFIED_CA_PINS) {
    for (const pin of entry.spkiSha256Pins) {
      builtinPinMap.set(normalizeAndValidateSpkiPin(pin), entry);
    }
    for (const tPin of entry.tsaSpkiSha256Pins) {
      builtinTsaPins.add(normalizeAndValidateSpkiPin(tPin));
    }
  }

  const explicitAllowedPins = new Set<string>();
  const envPinsRaw = process.env.IL_ERP_QUALIFIED_CA_SPKI_PINS;
  if (envPinsRaw && envPinsRaw.trim()) {
    for (const part of envPinsRaw.split(',')) {
      if (part.trim()) explicitAllowedPins.add(normalizeAndValidateSpkiPin(part));
    }
  }
  if (opts?.allowedProductionSpkiPins) {
    for (const pin of opts.allowedProductionSpkiPins) {
      explicitAllowedPins.add(normalizeAndValidateSpkiPin(pin));
    }
  }

  const explicitAllowedTsaPins = new Set<string>();
  const envTsaPinsRaw = process.env.IL_ERP_QUALIFIED_TSA_SPKI_PINS;
  if (envTsaPinsRaw && envTsaPinsRaw.trim()) {
    for (const part of envTsaPinsRaw.split(',')) {
      if (part.trim()) explicitAllowedTsaPins.add(normalizeAndValidateSpkiPin(part));
    }
  }
  if (opts?.allowedProductionTsaSpkiPins) {
    for (const pin of opts.allowedProductionTsaSpkiPins) {
      explicitAllowedTsaPins.add(normalizeAndValidateSpkiPin(pin));
    }
  }

  const isSpkiPinned = (spkiHex: string): boolean =>
    builtinPinMap.has(spkiHex) || explicitAllowedPins.has(spkiHex);
  const isTsaSpkiPinned = (spkiHex: string): boolean =>
    builtinTsaPins.has(spkiHex) || explicitAllowedTsaPins.has(spkiHex);

  let rawPems: string[] = [];
  let rawTsaPems: string[] = [];
  if (opts?.tsaCertPems && opts.tsaCertPems.length > 0) {
    for (const entry of opts.tsaCertPems) {
      rawTsaPems.push(...extractX509CertPemBlocksStrict(entry, 'tsaCertPems'));
    }
  }

  if (opts?.caCertPems && opts.caCertPems.length > 0) {
    for (const entry of opts.caCertPems) {
      rawPems.push(...extractX509CertPemBlocksStrict(entry, 'caCertPems'));
    }
  } else {
    const bundlePath = opts?.bundlePath ?? process.env.IL_ERP_QUALIFIED_CA_BUNDLE_PATH;
    if (!bundlePath || !bundlePath.trim()) {
      throw new Error(
        'SIGNING_PRODUCTION_CA_BUNDLE_MISSING: Provide caCertPems or configure IL_ERP_QUALIFIED_CA_BUNDLE_PATH pointing to authentic Israeli Qualified CA root certificates'
      );
    }
    if (!fs.existsSync(bundlePath)) {
      throw new Error(`SIGNING_PRODUCTION_CA_BUNDLE_NOT_FOUND: ${bundlePath}`);
    }
    const content = fs.readFileSync(bundlePath, 'utf8');
    if (content.includes('PRIVATE KEY')) {
      throw new Error(
        'SIGNING_PRODUCTION_CA_BUNDLE_CONTAINS_PRIVATE_KEY: Production trust store bundle must contain public X.509 certificates ONLY'
      );
    }
    if (content.trim().startsWith('{')) {
      if (isProdOrLive) {
        throw new Error(
          'SIGNING_UNPINNED_JSON_MANIFEST_FORBIDDEN: JSON CA manifests are strictly forbidden in production/LIVE; supply a pinned X.509 CERTIFICATE PEM bundle'
        );
      }
      const parsed = JSON.parse(content) as {
        trustedCaRoots?: TrustedCaRoot[];
        trustedTsaRoots?: TrustedTsaRoot[];
        caCertPems?: string[];
        tsaCertPems?: string[];
      };
      if (Array.isArray(parsed.trustedCaRoots) && parsed.trustedCaRoots.length > 0) {
        for (const r of parsed.trustedCaRoots) {
          if (r.isSyntheticTestAnchor) {
            throw new Error(
              'SIGNING_SYNTHETIC_CA_FORBIDDEN_IN_PRODUCTION: Production CA bundle cannot contain synthetic test anchors'
            );
          }
          const computedPin = computePublicKeySpkiSha256Hex(r.publicKeyPem);
          if (!isSpkiPinned(computedPin)) {
            throw new Error(
              `SIGNING_UNPINNED_CA_CERT_REJECTED: JSON manifest CA root SPKI SHA-256 '${computedPin}' is not in the pinned Israeli Qualified CA set`
            );
          }
        }
        // TSA roots are trusted by SPKI pin only: an unpinned TSA key in the manifest is rejected, never loaded.
        for (const t of parsed.trustedTsaRoots ?? []) {
          const computedTsaPin = computePublicKeySpkiSha256Hex(t.tsaPublicKeyPem);
          if (!isTsaSpkiPinned(computedTsaPin)) {
            throw new Error(
              `SIGNING_UNPINNED_TSA_CERT_REJECTED: JSON manifest TSA SPKI SHA-256 '${computedTsaPin}' is not in the pinned Israeli RFC 3161 TSA set`
            );
          }
        }
        // Non-production manifest stores are never marked/registered as production-pinned (LIVE rejects them).
        return {
          trustedCaRoots: parsed.trustedCaRoots.map((r) => ({
            ...r,
            spkiSha256Hex: computePublicKeySpkiSha256Hex(r.publicKeyPem),
            isSyntheticTestAnchor: false,
          })),
          trustedTsaRoots: (parsed.trustedTsaRoots ?? []).map((t) => ({
            ...t,
            spkiSha256Hex: computePublicKeySpkiSha256Hex(t.tsaPublicKeyPem),
          })),
          revokedSerials: opts?.revokedSerials ? new Set(opts.revokedSerials) : new Set<string>(),
          isProductionPinned: false,
        };
      }
      if (Array.isArray(parsed.caCertPems)) {
        for (const p of parsed.caCertPems) {
          rawPems.push(...extractX509CertPemBlocksStrict(p, 'caCertPems'));
        }
      }
      if (Array.isArray(parsed.tsaCertPems)) {
        for (const p of parsed.tsaCertPems) {
          rawTsaPems.push(...extractX509CertPemBlocksStrict(p, 'tsaCertPems'));
        }
      }
    } else {
      rawPems = extractX509CertPemBlocksStrict(content, 'production CA bundle');
    }
  }

  if (rawPems.length === 0) {
    throw new Error(
      'SIGNING_PRODUCTION_CA_BUNDLE_EMPTY: No valid PEM CERTIFICATE blocks found in production CA bundle'
    );
  }

  const trustedCaRoots: TrustedCaRoot[] = [];
  const trustedTsaRoots: TrustedTsaRoot[] = [];

  for (const pem of rawPems) {
    if (!pem.includes('BEGIN CERTIFICATE')) {
      throw new Error(
        'SIGNING_BARE_PUBLIC_KEY_FORBIDDEN: Production trust store requires full X.509 CERTIFICATE PEMs'
      );
    }
    const x509 = new crypto.X509Certificate(pem);
    const spkiDer = x509.publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
    const spkiSha256Hex = crypto.createHash('sha256').update(spkiDer).digest('hex');

    if (!isSpkiPinned(spkiSha256Hex)) {
      throw new Error(
        `SIGNING_UNPINNED_CA_CERT_REJECTED: X.509 certificate SPKI SHA-256 '${spkiSha256Hex}' is not in the pinned Israeli Qualified CA set`
      );
    }

    const pubKeyPem = x509.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const subjectDn = x509.subject.replace(/\n/g, ', ');
    const matchedPin = builtinPinMap.get(spkiSha256Hex);

    trustedCaRoots.push({
      caId: matchedPin ? matchedPin.caId : `IL-PINNED-CA-${spkiSha256Hex.slice(0, 12).toUpperCase()}`,
      authorityName: matchedPin ? matchedPin.authorityName : subjectDn,
      issuerDn: subjectDn,
      caCertSerial: x509.serialNumber,
      publicKeyPem: pubKeyPem,
      qualifiedPolicyOids: matchedPin
        ? [...matchedPin.qualifiedPolicyOids]
        : [ISRAELI_QUALIFIED_POLICY_OID],
      spkiSha256Hex,
      isSyntheticTestAnchor: false,
    });
  }

  const nowMs = Date.now();
  for (const pem of rawTsaPems) {
    if (!pem.includes('BEGIN CERTIFICATE')) {
      throw new Error(
        'SIGNING_BARE_PUBLIC_KEY_FORBIDDEN: Production TSA trust store requires full X.509 CERTIFICATE PEMs'
      );
    }
    const x509 = new crypto.X509Certificate(pem);
    const spkiDer = x509.publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
    const spkiSha256Hex = crypto.createHash('sha256').update(spkiDer).digest('hex');

    // REG-03/REG-04 Fail-Closed TSA SPKI Pinning: NEVER load an unpinned TSA certificate!
    if (!isTsaSpkiPinned(spkiSha256Hex)) {
      throw new Error(
        `SIGNING_UNPINNED_TSA_CERT_REJECTED: X.509 TSA certificate SPKI SHA-256 '${spkiSha256Hex}' is not in the pinned Israeli RFC 3161 TSA set`
      );
    }

    const vf = new Date(x509.validFrom).getTime();
    const vt = new Date(x509.validTo).getTime();
    if (Number.isNaN(vf) || Number.isNaN(vt) || nowMs < vf || nowMs > vt) {
      throw new Error(
        `SIGNING_TSA_CERT_EXPIRED: Pinned TSA certificate '${x509.serialNumber}' is outside validity window [${x509.validFrom}, ${x509.validTo}]`
      );
    }

    // Verify TSA certificate chain against loaded pinned CA roots unless explicitly self-signed & SPKI-pinned
    const selfSigned = x509.verify(x509.publicKey);
    if (!selfSigned) {
      let chainedToTrustedCa = false;
      for (const caRoot of trustedCaRoots) {
        try {
          if (x509.verify(crypto.createPublicKey(caRoot.publicKeyPem))) {
            chainedToTrustedCa = true;
            break;
          }
        } catch {
          // Try next CA root
        }
      }
      if (!chainedToTrustedCa) {
        throw new Error(
          `SIGNING_TSA_CHAIN_INVALID: Pinned TSA certificate '${x509.serialNumber}' does not chain to any loaded pinned Israeli CA root`
        );
      }
    }

    const pubKeyPem = x509.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const decodedSerial = pki.decodeSerialString(Buffer.from(x509.serialNumber, 'hex'));
    trustedTsaRoots.push({
      tsaCertSerial: decodedSerial,
      tsaIssuerDn: x509.subject.replace(/\n/g, ', '),
      tsaPublicKeyPem: pubKeyPem,
      spkiSha256Hex,
    });
  }

  const activePins = new Set<string>([...builtinPinMap.keys(), ...explicitAllowedPins]);
  const activeTsaPins = new Set<string>([...builtinTsaPins, ...explicitAllowedTsaPins]);
  const store: IsraeliTrustStore = Object.freeze({
    trustedCaRoots: Object.freeze(trustedCaRoots.map((r) => Object.freeze({ ...r }))) as unknown as TrustedCaRoot[],
    trustedTsaRoots: Object.freeze(trustedTsaRoots.map((r) => Object.freeze({ ...r }))) as unknown as TrustedTsaRoot[],
    revokedSerials: opts?.revokedSerials ? new Set(opts.revokedSerials) : new Set<string>(),
    isProductionPinned: true,
  });
  PRODUCTION_PINNED_STORES.add(store);
  PRODUCTION_PINNED_SPKI_MAP.set(store, activePins);
  PRODUCTION_PINNED_TSA_SPKI_MAP.set(store, activeTsaPins);
  return store;
}

export interface CertificateSubject {
  commonName: string;
  vatId: string;
  organization?: string;
  country: 'IL';
}

/** Human-readable summary of an RFC 5280 certificate's content (informational; the DER is authoritative). */
export interface QualifiedCertificatePayload {
  version: 3;
  serialNumber: string;
  issuerCaId: string;
  issuerCaSerial: string;
  issuerDn: string;
  subject: CertificateSubject;
  notBefore: string;
  notAfter: string;
  policyOid: string;
  qcStatements: string[];
  keyUsage: string[];
  publicKeyPem: string;
}

export interface SigningCertificate {
  serialNumber: string;
  subjectVatId: string;
  issuerDn: string;
  /** Informational mirror of issued profile; verifySignedPdf NEVER trusts this field. */
  level: SignatureLevel;
  validFrom: Date;
  validTo: Date;
  notBefore: string;
  notAfter: string;
  subject: CertificateSubject;
  policyOid: string;
  qcStatements: string[];
  issuerCaId: string;
  issuerCaSerial: string;
  publicKeyPem: string;
  /** Local PEM key (test/sandbox). Absent for HSM-backed certificates: pass `signer` to signDocumentPdf instead. */
  privateKeyPem?: string;
  /** Hex of the RFC 5280 `tbsCertificate` DER. */
  tbsCertHex: string;
  /** Hex of the issuing CA's signature value over `tbsCertificate`. */
  caSignatureHex: string;
  /** RFC 5280 X.509 v3 certificate DER (base64). This, not the fields above, is what gets embedded and verified. */
  certDerBase64: string;
  certPem?: string;
  /** Optional handle to issuing CA/TSA anchor for local signing & OCSP/TSA issuance. */
  caTrustAnchor?: IsraeliCaTrustAnchor;
}

/** Decoded view of an RFC 3161 TimeStampToken; `timeStampTokenDer` is the authoritative ContentInfo DER. */
export interface Rfc3161TimestampToken {
  version: 1;
  policyOid: string;
  digestAlgorithm: 'sha256' | 'sha384' | 'sha512';
  messageImprint: string;
  serialNumber: string;
  genTime: string;
  tsaCertSerial: string;
  /** Subject DN of the TSA certificate that signed the token. */
  tsaIssuerDn: string;
  tstInfoDerHex: string;
  tsaSignatureHex: string;
  /** RFC 3161 TimeStampToken (CMS ContentInfo -> SignedData, eContentType id-ct-TSTInfo) DER. */
  timeStampTokenDer: Buffer;
}

/** Decoded view of an RFC 6960 OCSPResponse; `ocspResponseDer` is the authoritative DER. */
export interface OcspResponsePayload {
  certSerialNumber: string;
  status: 'GOOD' | 'REVOKED' | 'UNKNOWN';
  producedAt: string;
  nextUpdate: string;
  responderCaSerial: string;
  ocspDerHex: string;
  ocspSignatureHex: string;
  ocspResponseDer: Buffer;
}

const QC_STATEMENT_NAME_TO_OID: Record<string, string> = {
  [ETSI_QC_COMPLIANCE]: pki.OID_ETSI_QCS_QC_COMPLIANCE,
  [ETSI_QC_SSCD]: pki.OID_ETSI_QCS_QC_SSCD,
};
const QC_STATEMENT_OID_TO_NAME: Record<string, string> = {
  [pki.OID_ETSI_QCS_QC_COMPLIANCE]: ETSI_QC_COMPLIANCE,
  [pki.OID_ETSI_QCS_QC_SSCD]: ETSI_QC_SSCD,
};

function qcStatementOidsFromNames(names: string[]): string[] {
  return names.map((n) => {
    const oid = QC_STATEMENT_NAME_TO_OID[n] ?? (/^\d+(\.\d+)+$/.test(n) ? n : undefined);
    if (!oid) throw new Error(`X509_UNKNOWN_QC_STATEMENT: '${n}'`);
    return oid;
  });
}

function qcStatementNamesFromOids(oids: string[]): string[] {
  return oids.map((o) => QC_STATEMENT_OID_TO_NAME[o] ?? o);
}

function extractVatIdFromX509Subject(subjectRaw: string): string {
  const m = /\b([0-9]{9})\b/.exec(subjectRaw);
  return m ? m[1]! : subjectRaw.replace(/\n/g, ', ');
}

/** Subject national/taxpayer ID: X.520 serialNumber RDN first (9-digit run inside it), then any 9-digit run. */
function subjectVatIdOf(cert: pki.ParsedX509Certificate): string {
  const serialAttr = cert.subjectAttributes.find((a) => a.oid === '2.5.4.5')?.value ?? '';
  const inSerial = /([0-9]{9})/.exec(serialAttr);
  if (inSerial) return inSerial[1]!;
  const anywhere = /\b([0-9]{9})\b/.exec(cert.subjectDn);
  if (anywhere) return anywhere[1]!;
  return serialAttr;
}

function signingCertificateFromParsed(
  parsed: pki.ParsedX509Certificate,
  extra: {
    level?: SignatureLevel;
    privateKeyPem?: string;
    issuerCaId?: string;
    issuerCaSerial?: string;
    caTrustAnchor?: IsraeliCaTrustAnchor;
  }
): SigningCertificate {
  const cnAttr = parsed.subjectAttributes.find((a) => a.oid === '2.5.4.3')?.value ?? parsed.subjectDn;
  const orgAttr = parsed.subjectAttributes.find((a) => a.oid === '2.5.4.10')?.value;
  const qcStatements = qcStatementNamesFromOids(parsed.qcStatementOids);
  const policyOid = parsed.policyOids[0] ?? '';
  const level: SignatureLevel =
    extra.level ??
    (policyOid === ISRAELI_QUALIFIED_POLICY_OID &&
    qcStatements.includes(ETSI_QC_COMPLIANCE) &&
    qcStatements.includes(ETSI_QC_SSCD)
      ? 'CERTIFIED_PADES'
      : 'SECURE_PADES');
  return {
    serialNumber: parsed.serialString,
    subjectVatId: subjectVatIdOf(parsed),
    issuerDn: parsed.issuerDn,
    level,
    validFrom: parsed.notBefore,
    validTo: parsed.notAfter,
    notBefore: parsed.notBefore.toISOString(),
    notAfter: parsed.notAfter.toISOString(),
    subject: {
      commonName: `CN=${cnAttr}`,
      vatId: subjectVatIdOf(parsed),
      ...(orgAttr ? { organization: orgAttr } : {}),
      country: 'IL',
    },
    policyOid,
    qcStatements,
    issuerCaId: extra.issuerCaId ?? parsed.issuerDn,
    issuerCaSerial: extra.issuerCaSerial ?? '',
    publicKeyPem: parsed.publicKeyPem,
    ...(extra.privateKeyPem ? { privateKeyPem: extra.privateKeyPem } : {}),
    tbsCertHex: pki.toBuffer(parsed.cert.tbsView).toString('hex'),
    caSignatureHex: pki.toBuffer(parsed.cert.signatureValue.valueBlock.valueHexView).toString('hex'),
    certDerBase64: parsed.der.toString('base64'),
    certPem: pki.derToPem(parsed.der, 'CERTIFICATE'),
    ...(extra.caTrustAnchor ? { caTrustAnchor: extra.caTrustAnchor } : {}),
  };
}

/**
 * Wraps an externally issued RFC 5280 certificate (e.g. a ComSign / PersonalID HSM-held certificate) as a
 * `SigningCertificate` WITHOUT a private key. Sign with `signDocumentPdf({ cert, signer, ... })`.
 */
export function signingCertificateFromX509(certPemOrDer: string | Buffer): SigningCertificate {
  const der = Buffer.isBuffer(certPemOrDer)
    ? certPemOrDer
    : Buffer.from(new crypto.X509Certificate(certPemOrDer).raw);
  return signingCertificateFromParsed(pki.parseX509Certificate(der), {});
}

/**
 * Creates a synthetic test/sandbox Israeli CA + RFC 3161 TSA trust anchor for isolated testing ONLY.
 * Both are real RFC 5280 certificates: a self-signed CA root and a CA-issued TSA certificate with a critical
 * `id-kp-timeStamping` EKU.
 * STRICTLY FORBIDDEN in production (`NODE_ENV === 'production'`) or `environment === 'LIVE'`!
 */
export function createIsraeliCaTrustAnchor(opts?: {
  caId?: string;
  authorityName?: string;
  issuerDn?: string;
  caCertSerial?: string;
  tsaCertSerial?: string;
  tsaIssuerDn?: string;
  qualifiedPolicyOids?: string[];
  validFromIso?: string;
  validToIso?: string;
  environment?: 'TEST' | 'SANDBOX' | 'LIVE';
}): IsraeliCaTrustAnchor {
  assertSyntheticAnchorAllowed(opts?.environment);
  const issuerDn =
    opts?.issuerDn ?? 'CN=IL-ERP Synthetic Test CA (NOT FOR PRODUCTION), O=Test Fixture Only, C=IL';
  const tsaIssuerDn =
    opts?.tsaIssuerDn ?? 'CN=IL-ERP Synthetic Test TSA (NOT FOR PRODUCTION), O=Test Fixture Only, C=IL';
  if (/comsign|personalid/i.test(issuerDn) || /comsign|personalid/i.test(tsaIssuerDn)) {
    throw new Error(
      'SIGNING_SYNTHETIC_CA_REAL_DN_FORBIDDEN: Synthetic test CA/TSA anchors must NEVER reuse real ComSign or PersonalID Distinguished Names'
    );
  }
  const caKeys = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const tsaKeys = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const caCertSerial = opts?.caCertSerial ?? 'IL-SYNTHETIC-CA-ROOT-2026-0001';
  const tsaCertSerial = opts?.tsaCertSerial ?? 'IL-SYNTHETIC-TSA-RFC3161-2026-0001';
  const validFromIso = opts?.validFromIso ?? '2020-01-01T00:00:00.000Z';
  const validToIso = opts?.validToIso ?? '2035-12-31T23:59:59.000Z';

  const caCertDer = pki.issueX509Certificate({
    serialNumber: caCertSerial,
    issuerDn,
    subjectDn: issuerDn,
    notBefore: new Date(validFromIso),
    notAfter: new Date(validToIso),
    subjectPublicKey: caKeys.publicKey,
    issuerPublicKey: caKeys.publicKey,
    issuerPrivateKey: caKeys.privateKey,
    profile: 'CA',
  });
  const tsaCertDer = pki.issueX509Certificate({
    serialNumber: tsaCertSerial,
    issuerDn,
    issuerNameDer: pki.parseX509Certificate(caCertDer).subjectDer,
    subjectDn: tsaIssuerDn,
    notBefore: new Date(validFromIso),
    notAfter: new Date(validToIso),
    subjectPublicKey: tsaKeys.publicKey,
    issuerPublicKey: caKeys.publicKey,
    issuerPrivateKey: caKeys.privateKey,
    profile: 'TSA',
    policyOids: [ISRAELI_TSA_POLICY_OID],
  });

  return {
    caId: opts?.caId ?? 'IL-SYNTHETIC-TEST-CA-01',
    authorityName: opts?.authorityName ?? 'IL-ERP Synthetic Test CA (NOT FOR PRODUCTION)',
    issuerDn,
    caCertSerial,
    publicKeyPem: caKeys.publicKey,
    privateKeyPem: caKeys.privateKey,
    caCertDerBase64: caCertDer.toString('base64'),
    caCertPem: pki.derToPem(caCertDer, 'CERTIFICATE'),
    tsaCertSerial,
    tsaIssuerDn,
    tsaPublicKeyPem: tsaKeys.publicKey,
    tsaPrivateKeyPem: tsaKeys.privateKey,
    tsaCertDerBase64: tsaCertDer.toString('base64'),
    tsaCertPem: pki.derToPem(tsaCertDer, 'CERTIFICATE'),
    qualifiedPolicyOids: opts?.qualifiedPolicyOids ?? [ISRAELI_QUALIFIED_POLICY_OID],
    validFromIso,
    validToIso,
    isSyntheticTestAnchor: true,
  };
}

/**
 * Extracts a public-only Israeli trust store from one or more CA trust anchors (test/sandbox).
 * Such a store is NEVER production-pinned: only `loadProductionQualifiedTrustStore()` can mint one.
 */
export function createTrustStoreFromCa(
  anchors: IsraeliCaTrustAnchor | IsraeliCaTrustAnchor[],
  revokedSerials?: Set<string>
): IsraeliTrustStore {
  const list = Array.isArray(anchors) ? anchors : [anchors];
  return {
    trustedCaRoots: list.map((a) => ({
      caId: a.caId,
      authorityName: a.authorityName,
      issuerDn: a.issuerDn,
      caCertSerial: a.caCertSerial,
      publicKeyPem: a.publicKeyPem,
      qualifiedPolicyOids: [...a.qualifiedPolicyOids],
      spkiSha256Hex: computePublicKeySpkiSha256Hex(a.publicKeyPem),
      ...(a.isSyntheticTestAnchor ? { isSyntheticTestAnchor: true } : {}),
    })),
    trustedTsaRoots: list.map((a) => ({
      tsaCertSerial: a.tsaCertSerial,
      tsaIssuerDn: a.tsaIssuerDn,
      tsaPublicKeyPem: a.tsaPublicKeyPem,
      spkiSha256Hex: computePublicKeySpkiSha256Hex(a.tsaPublicKeyPem),
    })),
    revokedSerials: revokedSerials ? new Set(revokedSerials) : new Set<string>(),
    // Label only; LIVE/production verification additionally requires registry membership + pins.
    isProductionPinned: false,
  };
}

let defaultCaAnchorSingleton: IsraeliCaTrustAnchor | null = null;

/**
 * Returns a process-scoped default synthetic test CA anchor for isolated test fixtures ONLY.
 * Throws `SIGNING_SYNTHETIC_CA_FORBIDDEN_IN_PRODUCTION` in production/LIVE; NEVER used as silent fallback in `signDocumentPdf()`.
 */
export function getDefaultIsraeliCaTrustAnchor(): IsraeliCaTrustAnchor {
  assertSyntheticAnchorAllowed();
  if (!defaultCaAnchorSingleton) {
    defaultCaAnchorSingleton = createIsraeliCaTrustAnchor();
  }
  return defaultCaAnchorSingleton;
}

function caCertDerOf(ca: IsraeliCaTrustAnchor): Buffer | null {
  if (ca.caCertDerBase64) return Buffer.from(ca.caCertDerBase64, 'base64');
  if (ca.caCertPem) return Buffer.from(new crypto.X509Certificate(ca.caCertPem).raw);
  return null;
}

function tsaCertDerOf(tsa: { tsaCertDerBase64?: string; tsaCertPem?: string }): Buffer | null {
  if (tsa.tsaCertDerBase64) return Buffer.from(tsa.tsaCertDerBase64, 'base64');
  if (tsa.tsaCertPem) return Buffer.from(new crypto.X509Certificate(tsa.tsaCertPem).raw);
  return null;
}

/**
 * Issues a CA-signed RFC 5280 X.509 v3 end-entity signing certificate from a local (synthetic) CA anchor:
 * critical keyUsage digitalSignature+nonRepudiation, certificatePolicies, ETSI qcStatements, SKI/AKI.
 * STRICTLY FORBIDDEN in production (`NODE_ENV === 'production'`) or `environment === 'LIVE'`!
 */
export function issueQualifiedCertificate(
  ca: IsraeliCaTrustAnchor,
  params: {
    serialNumber: string;
    subjectVatId: string;
    subjectCommonName?: string;
    organization?: string;
    level?: SignatureLevel;
    policyOid?: string;
    qcStatements?: string[];
    validFrom?: Date;
    validTo?: Date;
    notBefore?: string;
    notAfter?: string;
    environment?: 'TEST' | 'SANDBOX' | 'LIVE';
  }
): SigningCertificate {
  assertSyntheticAnchorAllowed(params.environment);
  if (ca.isSyntheticTestAnchor && process.env.NODE_ENV === 'production') {
    throw new Error(
      'SIGNING_SYNTHETIC_CA_FORBIDDEN_IN_PRODUCTION: Cannot issue certificates from a synthetic test CA in production'
    );
  }
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  const level: SignatureLevel = params.level ?? 'CERTIFIED_PADES';
  const policyOid =
    params.policyOid ??
    (level === 'CERTIFIED_PADES' ? ISRAELI_QUALIFIED_POLICY_OID : ISRAELI_SECURE_POLICY_OID);
  const qcStatements =
    params.qcStatements ??
    (level === 'CERTIFIED_PADES' ? [ETSI_QC_COMPLIANCE, ETSI_QC_SSCD] : []);

  const validFromDate = params.validFrom
    ? params.validFrom
    : params.notBefore
      ? new Date(params.notBefore)
      : new Date(Date.now() - 24 * 60 * 60 * 1000);
  const validToDate = params.validTo
    ? params.validTo
    : params.notAfter
      ? new Date(params.notAfter)
      : new Date(Date.now() + 365 * 24 * 60 * 60 * 1000);

  const commonName = (params.subjectCommonName ?? `Taxpayer-${params.subjectVatId}`).replace(/^CN=/i, '');
  const subjectAttrs: Array<[string, string]> = [
    ['CN', commonName],
    ['SERIALNUMBER', params.subjectVatId],
    ...(params.organization ? ([['O', params.organization]] as Array<[string, string]>) : []),
    ['C', 'IL'],
  ];
  const caCertDer = caCertDerOf(ca);
  const certDer = pki.issueX509Certificate({
    serialNumber: params.serialNumber,
    issuerDn: ca.issuerDn,
    ...(caCertDer ? { issuerNameDer: pki.parseX509Certificate(caCertDer).subjectDer } : {}),
    subjectDn: subjectAttrs,
    notBefore: validFromDate,
    notAfter: validToDate,
    subjectPublicKey: publicKey,
    issuerPublicKey: ca.publicKeyPem,
    issuerPrivateKey: ca.privateKeyPem,
    profile: 'LEAF_SIGNING',
    policyOids: [policyOid],
    qcStatementOids: qcStatementOidsFromNames(qcStatements),
  });
  const parsed = pki.parseX509Certificate(certDer);
  const out = signingCertificateFromParsed(parsed, {
    level,
    privateKeyPem: privateKey,
    issuerCaId: ca.caId,
    issuerCaSerial: ca.caCertSerial,
    caTrustAnchor: ca,
  });
  // Keep the caller's serial label (the DER carries the same value as an INTEGER).
  return { ...out, serialNumber: params.serialNumber, subjectVatId: params.subjectVatId, subject: { ...out.subject, vatId: params.subjectVatId } };
}

/** Backwards-compatible test certificate helper issuing a real CA-signed certificate from the default Israeli CA. */
export function generateTestSigningCertificate(opts: {
  serialNumber: string;
  subjectVatId: string;
  issuerDn?: string;
  level: SignatureLevel;
  validFrom: Date;
  validTo: Date;
  ca?: IsraeliCaTrustAnchor;
}): SigningCertificate {
  const ca = opts.ca ?? getDefaultIsraeliCaTrustAnchor();
  return issueQualifiedCertificate(ca, {
    serialNumber: opts.serialNumber,
    subjectVatId: opts.subjectVatId,
    level: opts.level,
    validFrom: opts.validFrom,
    validTo: opts.validTo,
  });
}

/** Decodes an RFC 3161 TimeStampToken DER into the informational `Rfc3161TimestampToken` view. */
export function rfc3161TokenFromDer(der: Buffer): Rfc3161TimestampToken {
  const tok = pki.parseTimeStampToken(der);
  const si = tok.signedData.signerInfos[0]!;
  const tsaCert = pki.findSignerCertificate(si, tok.signedData.certificates);
  const alg = pki.digestNameFor(tok.messageImprintAlgOid);
  if (alg !== 'sha256' && alg !== 'sha384' && alg !== 'sha512') {
    throw new Error(`RFC3161_UNSUPPORTED_IMPRINT_ALGORITHM: ${tok.messageImprintAlgOid}`);
  }
  return {
    version: 1,
    policyOid: tok.policyOid,
    digestAlgorithm: alg,
    messageImprint: tok.messageImprint.toString('hex'),
    serialNumber: tok.serialHex,
    genTime: tok.genTime.toISOString(),
    tsaCertSerial: tsaCert ? tsaCert.serialString : si.sidSerialBytes ? pki.decodeSerialString(si.sidSerialBytes) : '',
    tsaIssuerDn: tsaCert ? tsaCert.subjectDn : '',
    tstInfoDerHex: tok.tstInfoDer.toString('hex'),
    tsaSignatureHex: si.signature.toString('hex'),
    timeStampTokenDer: der,
  };
}

/**
 * Issues a real RFC 3161 TimeStampToken (ContentInfo -> SignedData, eContentType id-ct-TSTInfo) over the given
 * SHA-256 message imprint, signed by the TSA key and carrying the TSA certificate + ESS signingCertificateV2.
 * The `genTime` inside the signed TSTInfo is the authoritative signing time.
 */
export function issueRfc3161TimestampToken(
  tsaKey:
    | IsraeliCaTrustAnchor
    | { tsaPrivateKeyPem: string; tsaCertSerial: string; tsaIssuerDn?: string; tsaCertDerBase64?: string; tsaCertPem?: string },
  documentDigestHex: string,
  genTimeIso?: string
): Rfc3161TimestampToken {
  if (!/^[0-9a-fA-F]{64}$/.test(documentDigestHex)) {
    throw new Error('RFC3161_INVALID_SHA256_DIGEST_HEX');
  }
  const genTime = new Date(genTimeIso ?? new Date().toISOString());
  if (Number.isNaN(genTime.getTime())) {
    throw new Error(`RFC3161_INVALID_GENTIME: ${genTimeIso}`);
  }
  const tsaCertDer = tsaCertDerOf(tsaKey);
  if (!tsaCertDer) {
    throw new Error(
      'RFC3161_TSA_CERTIFICATE_REQUIRED: an RFC 3161 token must carry the TSA X.509 certificate (tsaCertDerBase64 / tsaCertPem)'
    );
  }
  const der = pki.issueTimeStampToken({
    messageImprint: Buffer.from(documentDigestHex, 'hex'),
    genTime,
    policyOid: ISRAELI_TSA_POLICY_OID,
    serialNumber: crypto.randomBytes(12),
    tsaCertDer,
    tsaPrivateKey: tsaKey.tsaPrivateKeyPem,
  });
  return rfc3161TokenFromDer(der);
}

/** Decodes an RFC 6960 OCSPResponse DER (e.g. fetched from a ComSign OCSP responder) into `OcspResponsePayload`. */
export function ocspResponsePayloadFromDer(der: Buffer): OcspResponsePayload {
  const parsed = pki.parseOcspResponse(der);
  if (!parsed.ocspResponseDer) {
    throw new Error('OCSP_FULL_RESPONSE_REQUIRED: expected an OCSPResponse, got a bare BasicOCSPResponse');
  }
  const single = parsed.responses[0];
  if (!single) throw new Error('OCSP_NO_SINGLE_RESPONSE');
  return {
    certSerialNumber: pki.decodeSerialString(Buffer.from(single.serialHex, 'hex')),
    status: single.status,
    producedAt: parsed.producedAt.toISOString(),
    nextUpdate: single.nextUpdate ? single.nextUpdate.toISOString() : '',
    responderCaSerial: '',
    ocspDerHex: der.toString('hex'),
    ocspSignatureHex: parsed.signature.toString('hex'),
    ocspResponseDer: der,
  };
}

function issueSignedOcspResponse(
  ca: IsraeliCaTrustAnchor,
  subjectCertDer: Buffer,
  revoked: boolean,
  producedAt: Date
): OcspResponsePayload {
  const caCertDer = caCertDerOf(ca);
  if (!caCertDer) {
    throw new Error('OCSP_CA_CERTIFICATE_REQUIRED: local OCSP issuance needs the CA X.509 certificate');
  }
  const der = pki.issueOcspResponse({
    subjectCertDer,
    issuerCertDer: caCertDer,
    responderPrivateKey: ca.privateKeyPem,
    status: revoked ? 'REVOKED' : 'GOOD',
    revocationTime: producedAt,
    producedAt,
    thisUpdate: producedAt,
    nextUpdate: new Date(producedAt.getTime() + 7 * 24 * 60 * 60 * 1000),
  });
  return { ...ocspResponsePayloadFromDer(der), responderCaSerial: ca.caCertSerial };
}

function issueLocalCrl(ca: IsraeliCaTrustAnchor, revokedSerials: Iterable<string>, thisUpdate: Date): Buffer {
  const caCertDer = caCertDerOf(ca);
  if (!caCertDer) {
    throw new Error('CRL_CA_CERTIFICATE_REQUIRED: local CRL issuance needs the CA X.509 certificate');
  }
  return pki.issueX509Crl({
    issuerCertDer: caCertDer,
    issuerPrivateKey: ca.privateKeyPem,
    thisUpdate,
    nextUpdate: new Date(thisUpdate.getTime() + 7 * 24 * 60 * 60 * 1000),
    crlNumber: Math.floor(thisUpdate.getTime() / 1000),
    revoked: [...revokedSerials].map((s) => ({ serialNumber: s, revocationDate: thisUpdate })),
  });
}



// ----------------------------------------------------------------------------
// Internal PDF Incremental Update & Page Content-Stream Stamping Helpers
// ----------------------------------------------------------------------------

interface ParsedPdfState {
  maxObjId: number;
  lastStartXref: number;
  rootObjId: number;
  objects: Map<number, { raw: string; streamBuf: Buffer | null }>;
  pageObjIds: number[];
  existingSigFieldRefs: string[];
  /** Object numbers whose NEWEST xref entry is free ('f'): readers treat them as null. */
  freedObjIds: Set<number>;
  /** Object numbers whose newest in-use entry has a non-zero generation (unsupported; fails closed). */
  nonZeroGenObjIds: Set<number>;
}

function encodePdfUtf16BeHex(text: string): string {
  const parts: string[] = ['FEFF'];
  for (let i = 0; i < text.length; i++) {
    parts.push(text.charCodeAt(i).toString(16).toUpperCase().padStart(4, '0'));
  }
  return `<${parts.join('')}>`;
}

function encodeGlyphHex(text: string): string {
  const parts: string[] = [];
  for (let i = 0; i < text.length; i++) {
    parts.push(text.charCodeAt(i).toString(16).toUpperCase().padStart(4, '0'));
  }
  return `<${parts.join('')}>`;
}

function encodePdfUtf8Literal(text: string): Buffer {
  const clean = text.replace(/[\r\n]/g, ' ');
  const raw = Buffer.from(clean, 'utf8');
  const out: number[] = [0x28, 0xef, 0xbb, 0xbf];
  for (let i = 0; i < raw.length; i++) {
    const b = raw[i]!;
    if (b === 0x5c || b === 0x28 || b === 0x29) out.push(0x5c, b);
    else out.push(b);
  }
  out.push(0x29);
  return Buffer.from(out);
}

function decodePdfUtf16BeHex(hexInner: string): string {
  const clean = hexInner.replace(/\s+/g, '');
  if (clean.length < 4 || clean.length % 4 !== 0) return '';
  const start = clean.slice(0, 4).toUpperCase() === 'FEFF' ? 4 : 0;
  let out = '';
  for (let i = start; i < clean.length; i += 4) {
    out += String.fromCharCode(parseInt(clean.slice(i, i + 4), 16));
  }
  return out;
}

function extractStreamBuf(objBuf: Buffer): Buffer | null {
  const streamKwIdx = objBuf.indexOf(Buffer.from('stream', 'ascii'));
  if (streamKwIdx < 0) return null;
  let sStart = streamKwIdx + 6;
  if (objBuf[sStart] === 0x0d && objBuf[sStart + 1] === 0x0a) sStart += 2;
  else if (objBuf[sStart] === 0x0a) sStart += 1;
  const endStreamIdx = objBuf.indexOf(Buffer.from('endstream', 'ascii'), sStart);
  if (endStreamIdx < sStart) return null;
  let sEnd = endStreamIdx;
  if (sEnd > sStart && objBuf[sEnd - 1] === 0x0a) sEnd--;
  if (sEnd > sStart && objBuf[sEnd - 1] === 0x0d) sEnd--;
  return objBuf.subarray(sStart, sEnd);
}

function parsePdfState(pdfBytes: Buffer): ParsedPdfState | null {
  const latin = pdfBytes.toString('latin1');
  const startXrefMatches = [...latin.matchAll(/startxref\s+(\d+)\s+%%EOF/g)];
  const lastMatch = startXrefMatches.at(-1);
  if (!lastMatch) return null;

  const lastStartXref = Number(lastMatch[1]);
  if (pdfBytes.subarray(lastStartXref, lastStartXref + 4).toString('ascii') !== 'xref') {
    return null;
  }

  const objects = new Map<number, { raw: string; streamBuf: Buffer | null }>();
  // The newest xref entry for an object number is authoritative, whether in use ('n') or free ('f').
  const decided = new Set<number>();
  const freedObjIds = new Set<number>();
  const nonZeroGenObjIds = new Set<number>();
  const visited = new Set<number>();
  let curXref: number | null = lastStartXref;
  let rootObjId: number | null = null;
  let maxObjId = 0;

  while (curXref !== null && !visited.has(curXref)) {
    visited.add(curXref);
    const sec = pdfBytes.subarray(curXref).toString('latin1');
    const trIdx = sec.indexOf('trailer');
    if (trIdx < 0) break;
    const xrefBody = sec.slice(0, trIdx);
    const eofIdx = sec.indexOf('%%EOF', trIdx);
    const trailerPart = eofIdx > trIdx ? sec.slice(trIdx, eofIdx) : sec.slice(trIdx);

    if (rootObjId === null) {
      const rm = /\/Root\s+(\d+)\s+0\s+R/.exec(trailerPart);
      if (rm) rootObjId = Number(rm[1]);
    }
    const sizeM = /\/Size\s+(\d+)/.exec(trailerPart);
    if (sizeM) maxObjId = Math.max(maxObjId, Number(sizeM[1]) - 1);

    const lines = xrefBody.split(/\r?\n/);
    let idx = 1;
    while (idx < lines.length) {
      const subM = /^(\d+)\s+(\d+)\s*$/.exec(lines[idx]!.trim());
      if (!subM) {
        idx++;
        continue;
      }
      const startId = Number(subM[1]);
      const count = Number(subM[2]);
      idx++;
      for (let k = 0; k < count && idx < lines.length; k++, idx++) {
        const entryM = /^(\d{10})\s+(\d{5})\s+([nf])/.exec(lines[idx]!);
        if (!entryM) continue;
        const objId = startId + k;
        if (decided.has(objId)) continue;
        decided.add(objId);
        if (entryM[3] !== 'n') {
          if (objId !== 0) freedObjIds.add(objId);
          continue;
        }
        if (Number(entryM[2]) !== 0) nonZeroGenObjIds.add(objId);
        maxObjId = Math.max(maxObjId, objId);
        const objOff = Number(entryM[1]);
        const slice = pdfBytes.subarray(objOff);
        let endIdx = -1;
        let streamBuf: Buffer | null = null;
        const firstStreamIdx = slice.indexOf(Buffer.from('stream', 'ascii'));
        const firstEndObjIdx = slice.indexOf(Buffer.from('endobj', 'ascii'));
        if (firstStreamIdx > 0 && (firstEndObjIdx < 0 || firstStreamIdx < firstEndObjIdx)) {
          const dictHeaderStr = slice.subarray(0, firstStreamIdx).toString('latin1');
          const lenM = /\/Length\s+(\d+)\b/.exec(dictHeaderStr);
          let sStart = firstStreamIdx + 6;
          if (slice[sStart] === 0x0d && slice[sStart + 1] === 0x0a) sStart += 2;
          else if (slice[sStart] === 0x0a) sStart += 1;
          if (lenM) {
            const declaredLen = Number(lenM[1]);
            if (sStart + declaredLen <= slice.length) {
              streamBuf = slice.subarray(sStart, sStart + declaredLen);
              endIdx = slice.indexOf(Buffer.from('endobj', 'ascii'), sStart + declaredLen);
            }
          }
          if (endIdx < 0) {
            endIdx = firstEndObjIdx;
            if (endIdx > 0) streamBuf = extractStreamBuf(slice.subarray(0, endIdx + 6));
          }
        } else {
          endIdx = firstEndObjIdx;
        }
        if (endIdx > 0) {
          const objBuf = slice.subarray(0, endIdx + 6);
          const rawStr =
            firstStreamIdx > 0 && firstStreamIdx < endIdx
              ? slice.subarray(0, firstStreamIdx).toString('latin1')
              : objBuf.toString('latin1');
          objects.set(objId, {
            raw: rawStr,
            streamBuf,
          });
        }
      }
    }

    const prevM = /\/Prev\s+(\d+)/.exec(trailerPart);
    curXref = prevM ? Number(prevM[1]) : null;
  }

  if (rootObjId === null || !objects.has(rootObjId)) return null;

  const pageObjIds: number[] = [];
  for (const [id, o] of objects.entries()) {
    if (/\/Type\s*\/Page\b/.test(o.raw) && !/\/Type\s*\/Pages\b/.test(o.raw)) {
      pageObjIds.push(id);
    }
  }
  pageObjIds.sort((a, b) => a - b);

  const catRaw = objects.get(rootObjId)!.raw;
  const existingSigFieldRefs: string[] = [];
  const fieldsM = /\/AcroForm\s*<<[\s\S]*?\/Fields\s*\[([^\]]*)\]/.exec(catRaw);
  if (fieldsM) {
    for (const m of fieldsM[1]!.matchAll(/(\d+\s+0\s+R)/g)) {
      existingSigFieldRefs.push(m[1]!);
    }
  }

  return { maxObjId, lastStartXref, rootObjId, objects, pageObjIds, existingSigFieldRefs, freedObjIds, nonZeroGenObjIds };
}

/** Parses /ToUnicode CMap streams (beginbfchar & beginbfrange) into GID -> Unicode lookup. */
function parsePdfToUnicodeCmap(cmapStr: string): Map<number, string> {
  const map = new Map<number, string>();
  const bfCharRe = /beginbfchar([\s\S]*?)endbfchar/g;
  let cm: RegExpExecArray | null;
  while ((cm = bfCharRe.exec(cmapStr)) !== null) {
    const pairRe = /<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>/g;
    let pm: RegExpExecArray | null;
    while ((pm = pairRe.exec(cm[1]!)) !== null) {
      const gid = parseInt(pm[1]!, 16);
      const uText = decodePdfUtf16BeHex(pm[2]!);
      if (uText) map.set(gid, uText);
    }
  }
  const bfRangeRe = /beginbfrange([\s\S]*?)endbfrange/g;
  let rm: RegExpExecArray | null;
  while ((rm = bfRangeRe.exec(cmapStr)) !== null) {
    const triRe = /<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>/g;
    let tm: RegExpExecArray | null;
    while ((tm = triRe.exec(rm[1]!)) !== null) {
      const lo = parseInt(tm[1]!, 16);
      const hi = parseInt(tm[2]!, 16);
      const dstStart = parseInt(tm[3]!, 16);
      for (let g = lo; g <= hi; g++) {
        map.set(g, String.fromCharCode(dstStart + (g - lo)));
      }
    }
  }
  return map;
}

/** Extracts visible text from every /Page object's /Contents stream(s), /ToUnicode CMap, and /ActualText entries. */
function extractPerPageVisibleTexts(pdfBytes: Buffer): string[] {
  const state = parsePdfState(pdfBytes);
  if (!state) return [];

  // Build combined /ToUnicode CMap lookup across fonts in this PDF (supports real TrueType GIDs!)
  const toUnicodeMap = new Map<number, string>();
  for (const obj of state.objects.values()) {
    const tuM = /\/ToUnicode\s+(\d+)\s+0\s+R/.exec(obj.raw);
    if (!tuM) continue;
    const cmapObj = state.objects.get(Number(tuM[1]));
    const cmapStr = cmapObj?.streamBuf?.toString('ascii') ?? '';
    if (cmapStr.includes('begincmap') && cmapStr.includes('endcmap')) {
      for (const [gid, ch] of parsePdfToUnicodeCmap(cmapStr).entries()) {
        if (!toUnicodeMap.has(gid)) toUnicodeMap.set(gid, ch);
      }
    }
  }

  // Also index /StructElem /ActualText <FEFF...> by page object ID
  const structActualTextByPage = new Map<number, string[]>();
  for (const obj of state.objects.values()) {
    if (!/\/Type\s*\/StructElem\b/.test(obj.raw)) continue;
    const pgM = /\/Pg\s+(\d+)\s+0\s+R/.exec(obj.raw);
    if (!pgM) continue;
    const pgId = Number(pgM[1]);
    const actM = /\/ActualText\s*<([0-9A-Fa-f\s]+)>/.exec(obj.raw);
    if (actM) {
      const dec = decodePdfUtf16BeHex(actM[1]!);
      if (dec) {
        const arr = structActualTextByPage.get(pgId) ?? [];
        arr.push(dec);
        structActualTextByPage.set(pgId, arr);
      }
    }
  }

  const results: string[] = [];

  for (const pageId of state.pageObjIds) {
    const pageObj = state.objects.get(pageId);
    if (!pageObj) continue;
    const contentIds: number[] = [];
    const arrM = /\/Contents\s*\[([^\]]+)\]/.exec(pageObj.raw);
    if (arrM) {
      for (const m of arrM[1]!.matchAll(/(\d+)\s+0\s+R/g)) {
        contentIds.push(Number(m[1]));
      }
    } else {
      const singleM = /\/Contents\s+(\d+)\s+0\s+R/.exec(pageObj.raw);
      if (singleM) contentIds.push(Number(singleM[1]));
    }

    const parts: string[] = [];
    const pageStructTexts = structActualTextByPage.get(pageId);
    if (pageStructTexts && pageStructTexts.length > 0) {
      parts.push(...pageStructTexts);
    }

    for (const cid of contentIds) {
      const cObj = state.objects.get(cid);
      if (!cObj?.streamBuf) continue;
      const latin = cObj.streamBuf.toString('latin1');

      // 1. Decode /ActualText <FEFF...> hex entries inside marked-content streams
      const actHexRe = /\/ActualText\s*<([0-9A-Fa-f\s]+)>/g;
      let am: RegExpExecArray | null;
      while ((am = actHexRe.exec(latin)) !== null) {
        const dec = decodePdfUtf16BeHex(am[1]!);
        if (dec) parts.push(dec);
      }

      // 2. Decode real BT..ET <GID/UTF-16BE> Tj glyphs via /ToUnicode CMap or UTF-16BE
      const btRe = /\bBT\b([\s\S]*?)\bET\b/g;
      let bm: RegExpExecArray | null;
      while ((bm = btRe.exec(latin)) !== null) {
        const hmRe = /<([0-9A-Fa-f\s]+)>\s*Tj/g;
        let hm: RegExpExecArray | null;
        while ((hm = hmRe.exec(bm[1]!)) !== null) {
          const clean = hm[1]!.replace(/\s+/g, '');
          if (toUnicodeMap.size > 0 && clean.length >= 4 && clean.length % 4 === 0) {
            let dec = '';
            for (let i = 0; i < clean.length; i += 4) {
              const code = parseInt(clean.slice(i, i + 4), 16);
              dec += toUnicodeMap.get(code) ?? String.fromCharCode(code);
            }
            if (dec) parts.push(dec);
          } else {
            const dec = decodePdfUtf16BeHex(clean);
            if (dec) parts.push(dec);
          }
        }
      }
      // 3. Also inspect UTF-8 stream content directly (matches /ActualText (\xef\xbb\xbf...))
      parts.push(cObj.streamBuf.toString('utf8'));
    }
    results.push(parts.join('\n'));
  }
  return results;
}

// ----------------------------------------------------------------------------
// Faithful JPEG & PNG Image Parsers for REG-04 Annex F Scanned Archives
// ----------------------------------------------------------------------------

interface DecodedPdfRasterImage {
  format: 'JPEG' | 'PNG';
  width: number;
  height: number;
  bitsPerComponent: 8;
  colorSpace: '/DeviceRGB' | '/DeviceGray' | '/DeviceCMYK';
  filter: '/DCTDecode' | '/FlateDecode';
  streamData: Buffer;
}

/** Parses JPEG SOI + SOF0/SOF1/SOF2 dimensions & color components (returns null if invalid). */
function parseJpegImageForPdf(buf: Buffer): DecodedPdfRasterImage | null {
  if (buf.length < 16 || buf[0] !== 0xff || buf[1] !== 0xd8) return null;
  let off = 2;
  while (off + 2 <= buf.length) {
    if (buf[off] !== 0xff) return null;
    while (off < buf.length && buf[off] === 0xff) off++;
    if (off >= buf.length) break;
    const marker = buf[off++]!;
    if (marker === 0xd9 || marker === 0xda) break; // EOI or SOS before SOF
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) continue;
    if (off + 2 > buf.length) return null;
    const segLen = buf.readUInt16BE(off);
    if (segLen < 2 || off + segLen > buf.length) return null;
    if (marker === 0xc0 || marker === 0xc1 || marker === 0xc2) {
      if (segLen < 8) return null;
      const precision = buf[off + 2]!;
      const height = buf.readUInt16BE(off + 3);
      const width = buf.readUInt16BE(off + 5);
      const components = buf[off + 7]!;
      if (precision !== 8 || width <= 0 || height <= 0 || width > 20000 || height > 20000) {
        return null;
      }
      const colorSpace: '/DeviceRGB' | '/DeviceGray' | '/DeviceCMYK' | null =
        components === 3
          ? '/DeviceRGB'
          : components === 1
            ? '/DeviceGray'
            : components === 4
              ? '/DeviceCMYK'
              : null;
      if (!colorSpace) return null;
      return {
        format: 'JPEG',
        width,
        height,
        bitsPerComponent: 8,
        colorSpace,
        filter: '/DCTDecode',
        streamData: buf,
      };
    }
    off += segLen;
  }
  return null;
}

function paethPredictor(a: number, b: number, c: number): number {
  const p = a + b - c;
  const pa = Math.abs(p - a);
  const pb = Math.abs(p - b);
  const pc = Math.abs(p - c);
  if (pa <= pb && pa <= pc) return a;
  if (pb <= pc) return b;
  return c;
}

/** Decodes 8-bit non-interlaced PNG (Grayscale, RGB, Gray+Alpha, RGBA) into PDF /FlateDecode raster pixels. */
function decodePngImageForPdf(buf: Buffer): DecodedPdfRasterImage | null {
  if (
    buf.length < 33 ||
    buf[0] !== 0x89 ||
    buf[1] !== 0x50 ||
    buf[2] !== 0x4e ||
    buf[3] !== 0x47 ||
    buf[4] !== 0x0d ||
    buf[5] !== 0x0a ||
    buf[6] !== 0x1a ||
    buf[7] !== 0x0a
  ) {
    return null;
  }

  let off = 8;
  let width = 0;
  let height = 0;
  let bitDepth = 0;
  let colorType = -1;
  let sawIhdr = false;
  let sawIend = false;
  const idatChunks: Buffer[] = [];

  while (off + 12 <= buf.length) {
    const chunkLen = buf.readUInt32BE(off);
    const chunkType = buf.subarray(off + 4, off + 8).toString('ascii');
    const dataStart = off + 8;
    const dataEnd = dataStart + chunkLen;
    if (dataEnd + 4 > buf.length) return null;

    if (chunkType === 'IHDR') {
      if (chunkLen !== 13) return null;
      width = buf.readUInt32BE(dataStart);
      height = buf.readUInt32BE(dataStart + 4);
      bitDepth = buf[dataStart + 8]!;
      colorType = buf[dataStart + 9]!;
      const compression = buf[dataStart + 10]!;
      const filter = buf[dataStart + 11]!;
      const interlace = buf[dataStart + 12]!;
      if (
        width <= 0 ||
        height <= 0 ||
        width > 20000 ||
        height > 20000 ||
        bitDepth !== 8 ||
        compression !== 0 ||
        filter !== 0 ||
        interlace !== 0 ||
        ![0, 2, 4, 6].includes(colorType)
      ) {
        return null;
      }
      sawIhdr = true;
    } else if (chunkType === 'IDAT') {
      idatChunks.push(buf.subarray(dataStart, dataEnd));
    } else if (chunkType === 'IEND') {
      sawIend = true;
      break;
    }
    off = dataEnd + 4;
  }

  if (!sawIhdr || !sawIend || idatChunks.length === 0) return null;

  let inflated: Buffer;
  try {
    inflated = zlib.inflateSync(Buffer.concat(idatChunks));
  } catch {
    return null;
  }

  const bpp = colorType === 0 ? 1 : colorType === 2 ? 3 : colorType === 4 ? 2 : 4;
  const stride = width * bpp;
  if (inflated.length !== height * (1 + stride)) return null;

  const rawRows = Buffer.alloc(height * stride);
  for (let row = 0; row < height; row++) {
    const filterType = inflated[row * (1 + stride)]!;
    const srcOff = row * (1 + stride) + 1;
    const dstOff = row * stride;
    const prevOff = (row - 1) * stride;

    for (let x = 0; x < stride; x++) {
      const rawByte = inflated[srcOff + x]!;
      const left = x >= bpp ? rawRows[dstOff + x - bpp]! : 0;
      const up = row > 0 ? rawRows[prevOff + x]! : 0;
      const upLeft = row > 0 && x >= bpp ? rawRows[prevOff + x - bpp]! : 0;
      let recon: number;
      if (filterType === 0) recon = rawByte;
      else if (filterType === 1) recon = (rawByte + left) & 0xff;
      else if (filterType === 2) recon = (rawByte + up) & 0xff;
      else if (filterType === 3) recon = (rawByte + Math.floor((left + up) / 2)) & 0xff;
      else if (filterType === 4) recon = (rawByte + paethPredictor(left, up, upLeft)) & 0xff;
      else return null;
      rawRows[dstOff + x] = recon;
    }
  }

  let pdfPixels: Buffer;
  let colorSpace: '/DeviceRGB' | '/DeviceGray';
  if (colorType === 2) {
    pdfPixels = rawRows;
    colorSpace = '/DeviceRGB';
  } else if (colorType === 0) {
    pdfPixels = rawRows;
    colorSpace = '/DeviceGray';
  } else if (colorType === 6) {
    // Composite RGBA scan onto white paper background -> crisp /DeviceRGB
    pdfPixels = Buffer.alloc(width * height * 3);
    for (let i = 0, j = 0; i < rawRows.length; i += 4, j += 3) {
      const a = rawRows[i + 3]!;
      const invA = 255 - a;
      pdfPixels[j] = Math.round((rawRows[i]! * a + 255 * invA) / 255);
      pdfPixels[j + 1] = Math.round((rawRows[i + 1]! * a + 255 * invA) / 255);
      pdfPixels[j + 2] = Math.round((rawRows[i + 2]! * a + 255 * invA) / 255);
    }
    colorSpace = '/DeviceRGB';
  } else {
    // Gray+Alpha -> composite onto white background -> /DeviceGray
    pdfPixels = Buffer.alloc(width * height);
    for (let i = 0, j = 0; i < rawRows.length; i += 2, j += 1) {
      const a = rawRows[i + 1]!;
      pdfPixels[j] = Math.round((rawRows[i]! * a + 255 * (255 - a)) / 255);
    }
    colorSpace = '/DeviceGray';
  }

  return {
    format: 'PNG',
    width,
    height,
    bitsPerComponent: 8,
    colorSpace,
    filter: '/FlateDecode',
    streamData: zlib.deflateSync(pdfPixels, { level: 6 }),
  };
}

/**
 * Renders a faithful JPEG or PNG scanned paper image as a full-page PDF /XObject /Image
 * inside an A4 %PDF-1.7 document BEFORE overlaying the visible `'מסמך סרוק'` stamp using
 * the genuine embedded DavidLibre-Regular.ttf TrueType font.
 */
function buildImageScannedPdfWithVisibleStamps(
  rawSourceBytes: Buffer,
  image: DecodedPdfRasterImage,
  stampLines: string[],
  title: string
): Buffer {
  const font = loadEmbeddedDavidLibreFont();
  const usedGids = new Set<number>([font.spaceGid]);
  for (const line of stampLines) {
    const vis = reorderRtlVisual(line);
    for (let i = 0; i < vis.length; i++) {
      usedGids.add(resolveDavidLibreGid(font, vis.charCodeAt(i)));
    }
  }
  const sourceHash = crypto.createHash('sha256').update(rawSourceBytes).digest('hex');
  const digestLine = `Source-SHA256: ${sourceHash}`;
  for (let i = 0; i < digestLine.length; i++) {
    usedGids.add(resolveDavidLibreGid(font, digestLine.charCodeAt(i)));
  }

  // Build real /W and /ToUnicode for DavidLibre-Regular.ttf
  const sortedGids = [...new Set([0, ...usedGids])].sort((a, b) => a - b);
  const wEntries = sortedGids.map(
    (g) => `${g} [${font.advanceWidths1000[g] ?? font.defaultWidth1000}]`
  );
  const bfPairs: string[] = [];
  for (const g of sortedGids) {
    if (g <= 0) continue;
    const cp = font.gidToUnicode.get(g);
    if (cp !== undefined) {
      bfPairs.push(
        `<${g.toString(16).toUpperCase().padStart(4, '0')}> <${cp.toString(16).toUpperCase().padStart(4, '0')}>`
      );
    }
  }
  const toUnicodeLines = [
    '/CIDInit /ProcSet findresource begin',
    '12 dict begin',
    'begincmap',
    '/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def',
    '/CMapName /IL-ERP-Scan-DavidLibre-UCS def',
    '/CMapType 2 def',
    '1 begincodespacerange',
    '<0000> <FFFF>',
    'endcodespacerange',
  ];
  for (let i = 0; i < bfPairs.length; i += 100) {
    const chunk = bfPairs.slice(i, i + 100);
    toUnicodeLines.push(`${chunk.length} beginbfchar`, ...chunk, 'endbfchar');
  }
  toUnicodeLines.push('endcmap', 'CMapName currentdict /CMap defineresource pop', 'end', 'end');

  const objects = new Map<number, Buffer>();
  const setObj = (id: number, body: string | Buffer) => {
    objects.set(id, typeof body === 'string' ? Buffer.from(body, 'latin1') : body);
  };
  const setStream = (id: number, dict: string, data: Buffer) => {
    const prefix = dict ? `${dict} ` : '';
    objects.set(
      id,
      Buffer.concat([
        Buffer.from(`<< ${prefix}/Length ${data.length} >>\nstream\n`, 'latin1'),
        data,
        Buffer.from('\nendstream', 'latin1'),
      ])
    );
  };

  setStream(6, '', Buffer.from(toUnicodeLines.join('\n'), 'ascii'));
  setStream(11, `/Filter /FlateDecode /Length1 ${font.rawBytes.length}`, font.compressedBytes);
  setObj(
    5,
    `<< /Type /FontDescriptor /FontName /ILKERP+DavidLibre-Regular /Flags 32 ` +
      `/FontBBox [${font.fontBBox1000.join(' ')}] /ItalicAngle 0 ` +
      `/Ascent ${font.ascent1000} /Descent ${font.descent1000} /CapHeight ${font.capHeight1000} /StemV 80 ` +
      `/FontFile2 11 0 R >>`
  );
  setObj(
    4,
    `<< /Type /Font /Subtype /CIDFontType2 /BaseFont /ILKERP+DavidLibre-Regular ` +
      `/CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> ` +
      `/FontDescriptor 5 0 R /CIDToGIDMap /Identity /DW ${font.defaultWidth1000} ` +
      `/W [${wEntries.join(' ')}] >>`
  );
  setObj(
    3,
    '<< /Type /Font /Subtype /Type0 /BaseFont /ILKERP+DavidLibre-Regular /Encoding /Identity-H /DescendantFonts [4 0 R] /ToUnicode 6 0 R >>'
  );

  // Embed real scanned raster image as /XObject /Image (/Im1)
  setStream(
    12,
    `/Type /XObject /Subtype /Image /Width ${image.width} /Height ${image.height} ` +
      `/ColorSpace ${image.colorSpace} /BitsPerComponent ${image.bitsPerComponent} /Filter ${image.filter}`,
    image.streamData
  );

  // Fit scanned image faithfully inside A4 (595 x 842) preserving exact aspect ratio!
  const maxDrawW = 535;
  const maxDrawH = 740;
  const scale = Math.min(maxDrawW / image.width, maxDrawH / image.height);
  const drawW = Number((image.width * scale).toFixed(2));
  const drawH = Number((image.height * scale).toFixed(2));
  const drawX = Number(((595 - drawW) / 2).toFixed(2));
  const drawY = Number(((780 - drawH) / 2).toFixed(2));

  // Draw the scanned image FIRST, then overlay visible 'מסמך סרוק' stamp ON TOP!
  const streamParts: Buffer[] = [
    Buffer.from(
      `/Figure << /MCID 0 /Alt ${encodePdfUtf16BeHex('תמונת מסמך מקור סרוק — נספח ו')} >> BDC\n` +
        `q ${drawW} 0 0 ${drawH} ${drawX} ${drawY} cm /Im1 Do Q\n` +
        `EMC\n`,
      'ascii'
    ),
  ];

  let y = 816;
  for (let i = 0; i < stampLines.length; i++) {
    const line = stampLines[i]!;
    const vis = reorderRtlVisual(line);
    const gidHex = encodeDavidLibreVisualGidsHex(vis);
    streamParts.push(
      Buffer.concat([
        Buffer.from(`/Artifact << /Subtype /Watermark /ActualText `, 'ascii'),
        encodePdfUtf8Literal(line),
        Buffer.from(
          ` >> BDC\nBT 0.700 0.100 0.100 rg /F1 12 Tf 1 0 0 1 42 ${y} Tm ${gidHex} Tj ET\nEMC\n`,
          'ascii'
        ),
      ])
    );
    y -= 16;
  }

  streamParts.push(
    Buffer.concat([
      Buffer.from(`/Artifact << /Subtype /Footer /ActualText `, 'ascii'),
      encodePdfUtf8Literal(digestLine),
      Buffer.from(
        ` >> BDC\nBT 0.150 0.150 0.150 rg /F1 8 Tf 1 0 0 1 42 18 Tm ${encodeDavidLibreVisualGidsHex(digestLine)} Tj ET\nEMC\n`,
        'ascii'
      ),
    ])
  );

  setStream(8, '', Buffer.concat(streamParts));
  setStream(9, '/Type /EmbeddedFile', rawSourceBytes);
  setObj(
    7,
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> /XObject << /Im1 12 0 R >> >> /Contents 8 0 R >>'
  );
  setObj(2, '<< /Type /Pages /Count 1 /Kids [7 0 R] >>');
  setObj(10, `<< /Title ${encodePdfUtf16BeHex(title)} /Producer (IL-ERP-Kernel PAdES Engine) >>`);
  setObj(
    1,
    '<< /Type /Catalog /Pages 2 0 R /Lang (he-IL) /MarkInfo << /Marked true >> /ViewerPreferences << /DisplayDocTitle true /Direction /R2L >> >>'
  );

  const chunks: Buffer[] = [];
  let offset = 0;
  const push = (b: Buffer) => {
    chunks.push(b);
    offset += b.length;
  };
  push(Buffer.from([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x37, 0x0a, 0x25, 0xe2, 0xe3, 0xcf, 0xd3, 0x0a]));

  const totalObjs = 13;
  const offsets = new Array<number>(totalObjs).fill(0);
  for (let id = 1; id < totalObjs; id++) {
    offsets[id] = offset;
    push(Buffer.from(`${id} 0 obj\n`, 'ascii'));
    push(objects.get(id)!);
    push(Buffer.from('\nendobj\n', 'ascii'));
  }

  const xrefPos = offset;
  const xrefLines = [`xref\n0 ${totalObjs}\n`, '0000000000 65535 f \n'];
  for (let id = 1; id < totalObjs; id++) {
    xrefLines.push(`${String(offsets[id]!).padStart(10, '0')} 00000 n \n`);
  }
  push(Buffer.from(xrefLines.join(''), 'ascii'));
  push(
    Buffer.from(
      `trailer\n<< /Size ${totalObjs} /Root 1 0 R /Info 10 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`,
      'ascii'
    )
  );
  return Buffer.concat(chunks);
}

/** Wraps minimal header-only PDF stub into a real complete %PDF-1.7 document. */
function buildMinimalValidPdfWithVisibleStamps(
  rawInput: Buffer,
  stampLines: string[],
  title: string
): Buffer {
  const objects = new Map<number, Buffer>();
  const setObj = (id: number, body: string | Buffer) => {
    objects.set(id, typeof body === 'string' ? Buffer.from(body, 'latin1') : body);
  };
  const setStream = (id: number, dict: string, data: Buffer) => {
    objects.set(
      id,
      Buffer.concat([
        Buffer.from(`<< ${dict} /Length ${data.length} >>\nstream\n`, 'latin1'),
        data,
        Buffer.from('\nendstream', 'latin1'),
      ])
    );
  };

  const toUnicodeCmap = [
    '/CIDInit /ProcSet findresource begin',
    '12 dict begin',
    'begincmap',
    '/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def',
    '/CMapName /IL-ERP-Sign-UCS def',
    '/CMapType 2 def',
    '1 begincodespacerange',
    '<0000> <FFFF>',
    'endcodespacerange',
    '3 beginbfrange',
    '<0020> <007E> <0020>',
    '<0590> <05FF> <0590>',
    '<2000> <20CF> <2000>',
    'endbfrange',
    'endcmap',
    'CMapName currentdict /CMap defineresource pop',
    'end',
    'end',
  ].join('\n');

  setStream(6, '', Buffer.from(toUnicodeCmap, 'ascii'));
  setObj(
    5,
    '<< /Type /FontDescriptor /FontName /DavidLibre-Regular /Flags 32 /FontBBox [-200 -250 1000 950] /ItalicAngle 0 /Ascent 850 /Descent -200 /CapHeight 700 /StemV 80 >>'
  );
  setObj(
    4,
    '<< /Type /Font /Subtype /CIDFontType2 /BaseFont /DavidLibre-Regular /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /FontDescriptor 5 0 R /DW 600 >>'
  );
  setObj(
    3,
    '<< /Type /Font /Subtype /Type0 /BaseFont /DavidLibre-Regular /Encoding /Identity-H /DescendantFonts [4 0 R] /ToUnicode 6 0 R >>'
  );

  // Content stream visibly drawing all required stamp labels inside BT..ET
  const streamParts: Buffer[] = [];
  let y = 780;
  for (let i = 0; i < stampLines.length; i++) {
    const line = stampLines[i]!;
    streamParts.push(
      Buffer.concat([
        Buffer.from(`/P << /MCID ${i} /ActualText `, 'ascii'),
        encodePdfUtf8Literal(line),
        Buffer.from(
          ` >> BDC\nBT 0.067 0.094 0.153 rg /F1 12 Tf 1 0 0 1 50 ${y} Tm ${encodeGlyphHex(line)} Tj ET\nEMC\n`,
          'ascii'
        ),
      ])
    );
    y -= 20;
  }
  const sourceHash = crypto.createHash('sha256').update(rawInput).digest('hex');
  const digestLine = `Source-SHA256: ${sourceHash}`;
  streamParts.push(
    Buffer.concat([
      Buffer.from(`/P << /MCID ${stampLines.length} /ActualText `, 'ascii'),
      encodePdfUtf8Literal(digestLine),
      Buffer.from(
        ` >> BDC\nBT 0.067 0.094 0.153 rg /F1 9 Tf 1 0 0 1 50 ${y} Tm ${encodeGlyphHex(digestLine)} Tj ET\nEMC\n`,
        'ascii'
      ),
    ])
  );
  setStream(8, '', Buffer.concat(streamParts));
  setStream(9, '/Type /EmbeddedFile', rawInput);

  setObj(
    7,
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> >> /Contents 8 0 R >>'
  );
  setObj(2, '<< /Type /Pages /Count 1 /Kids [7 0 R] >>');
  setObj(
    10,
    `<< /Title ${encodePdfUtf16BeHex(title)} /Producer (IL-ERP-Kernel PAdES Engine) >>`
  );
  setObj(
    1,
    '<< /Type /Catalog /Pages 2 0 R /Lang (he-IL) /MarkInfo << /Marked true >> /ViewerPreferences << /DisplayDocTitle true /Direction /R2L >> >>'
  );

  const chunks: Buffer[] = [];
  let offset = 0;
  const push = (b: Buffer) => {
    chunks.push(b);
    offset += b.length;
  };
  push(Buffer.from([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x37, 0x0a, 0x25, 0xe2, 0xe3, 0xcf, 0xd3, 0x0a]));

  const totalObjs = 11;
  const offsets = new Array<number>(totalObjs).fill(0);
  for (let id = 1; id < totalObjs; id++) {
    offsets[id] = offset;
    push(Buffer.from(`${id} 0 obj\n`, 'ascii'));
    push(objects.get(id)!);
    push(Buffer.from('\nendobj\n', 'ascii'));
  }

  const xrefPos = offset;
  const xrefLines = [`xref\n0 ${totalObjs}\n`, '0000000000 65535 f \n'];
  for (let id = 1; id < totalObjs; id++) {
    xrefLines.push(`${String(offsets[id]!).padStart(10, '0')} 00000 n \n`);
  }
  push(Buffer.from(xrefLines.join(''), 'ascii'));
  push(
    Buffer.from(
      `trailer\n<< /Size ${totalObjs} /Root 1 0 R /Info 10 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`,
      'ascii'
    )
  );
  return Buffer.concat(chunks);
}

/**
 * Stamps visible Hebrew statutory labels directly inside EVERY page content stream of a PDF
 * (appending an authentic incremental PDF update — NEVER prepending text before %PDF-!).
 */
export function stampVisibleLegendOnPdfPages(
  pdfBytes: Buffer,
  stampLines: string[]
): { stampedPdfBytes: Buffer; pagesStampedCount: number } {
  if (!pdfBytes.subarray(0, 5).toString('latin1').startsWith('%PDF-')) {
    throw new Error('PADES_INVALID_PDF_INPUT: Input must start with %PDF- header');
  }

  const state = parsePdfState(pdfBytes);
  if (!state || state.pageObjIds.length === 0) {
    // Minimal header-only PDF stub -> normalize into complete %PDF-1.7 with visible page stream
    const built = buildMinimalValidPdfWithVisibleStamps(pdfBytes, stampLines, stampLines.join(' — '));
    return { stampedPdfBytes: built, pagesStampedCount: 1 };
  }

  // Check if EVERY page already contains all requested stampLines
  const existingTexts = extractPerPageVisibleTexts(pdfBytes);
  const allPresent =
    existingTexts.length === state.pageObjIds.length &&
    existingTexts.every((pt) => stampLines.every((s) => pt.includes(s)));
  if (allPresent) {
    return { stampedPdfBytes: pdfBytes, pagesStampedCount: state.pageObjIds.length };
  }

  // Detect whether /F1 in this PDF is our embedded DavidLibre TrueType font (real GIDs!) vs Identity Unicode
  const usesRealDavidLibreGids = [...state.objects.values()].some(
    (o) => /\/BaseFont\s*\/ILKERP\+DavidLibre-Regular\b/.test(o.raw) || /\/FontFile2\s+\d+\s+0\s+R/.test(o.raw)
  );

  // Build visible overlay content stream drawing every required stamp line cleanly inside BT..ET
  const stampChunks: Buffer[] = [Buffer.from('q\n', 'ascii')];
  let y = 818;
  for (const line of stampLines) {
    const encodedTjHex = usesRealDavidLibreGids
      ? encodeDavidLibreVisualGidsHex(reorderRtlVisual(line))
      : encodeGlyphHex(line);
    stampChunks.push(
      Buffer.concat([
        Buffer.from('/Artifact << /Subtype /Watermark /ActualText ', 'ascii'),
        encodePdfUtf8Literal(line),
        Buffer.from(
          ` >> BDC\nBT 0.700 0.100 0.100 rg /F1 11 Tf 1 0 0 1 42 ${y} Tm ${encodedTjHex} Tj ET\nEMC\n`,
          'ascii'
        ),
      ])
    );
    y -= 14;
  }
  stampChunks.push(Buffer.from('Q\n', 'ascii'));
  const stampStreamBuf = Buffer.concat(stampChunks);

  // Append real PDF incremental update updating EVERY page's /Contents array
  let nextId = state.maxObjId + 1;
  const stampStreamId = nextId++;

  const newObjs: Array<{ id: number; body: Buffer }> = [
    {
      id: stampStreamId,
      body: Buffer.concat([
        Buffer.from(`<< /Length ${stampStreamBuf.length} >>\nstream\n`, 'latin1'),
        stampStreamBuf,
        Buffer.from('\nendstream', 'latin1'),
      ]),
    },
  ];

  for (const pageId of state.pageObjIds) {
    const oldPageRaw = state.objects.get(pageId)!.raw;
    // Strip outer "N 0 obj" ... "endobj"
    const dictStart = oldPageRaw.indexOf('<<');
    const dictEnd = oldPageRaw.lastIndexOf('>>');
    let pageDict = oldPageRaw.slice(dictStart, dictEnd + 2);

    if (/\/Contents\s*\[([^\]]+)\]/.test(pageDict)) {
      pageDict = pageDict.replace(
        /\/Contents\s*\[([^\]]+)\]/,
        (_m, inner: string) => `/Contents [${inner.trim()} ${stampStreamId} 0 R]`
      );
    } else if (/\/Contents\s+(\d+)\s+0\s+R/.test(pageDict)) {
      pageDict = pageDict.replace(
        /\/Contents\s+(\d+)\s+0\s+R/,
        (_m, refId: string) => `/Contents [${refId} 0 R ${stampStreamId} 0 R]`
      );
    } else {
      pageDict = pageDict.slice(0, -2) + ` /Contents ${stampStreamId} 0 R >>`;
    }

    newObjs.push({ id: pageId, body: Buffer.from(pageDict, 'latin1') });
  }

  const updated = appendIncrementalPdfUpdate(
    pdfBytes,
    state.lastStartXref,
    state.rootObjId,
    nextId,
    newObjs
  );
  return { stampedPdfBytes: updated, pagesStampedCount: state.pageObjIds.length };
}

function appendIncrementalPdfUpdate(
  basePdf: Buffer,
  prevStartXref: number,
  rootObjId: number,
  newSize: number,
  objs: Array<{ id: number; body: Buffer }>
): Buffer {
  const chunks: Buffer[] = [basePdf];
  let offset = basePdf.length;
  const push = (b: Buffer) => {
    chunks.push(b);
    offset += b.length;
  };

  if (basePdf[basePdf.length - 1] !== 0x0a) {
    push(Buffer.from('\n', 'ascii'));
  }

  const objOffsets: Array<{ id: number; off: number }> = [];
  for (const o of objs) {
    objOffsets.push({ id: o.id, off: offset });
    push(Buffer.from(`${o.id} 0 obj\n`, 'ascii'));
    push(o.body);
    push(Buffer.from('\nendobj\n', 'ascii'));
  }

  const xrefPos = offset;
  const xrefParts: string[] = ['xref\n'];
  // Emit 1-entry xref subsection per updated/new object ID (100% valid PDF 1.7 §7.5.4)
  for (const entry of objOffsets) {
    xrefParts.push(`${entry.id} 1\n${String(entry.off).padStart(10, '0')} 00000 n \n`);
  }
  push(Buffer.from(xrefParts.join(''), 'ascii'));
  push(
    Buffer.from(
      `trailer\n<< /Size ${newSize} /Root ${rootObjId} 0 R /Prev ${prevStartXref} >>\nstartxref\n${xrefPos}\n%%EOF\n`,
      'ascii'
    )
  );
  return Buffer.concat(chunks);
}

// ----------------------------------------------------------------------------
// PDF dictionary helpers (top-level entry parsing for catalog / AcroForm / DSS updates)
// ----------------------------------------------------------------------------

/** Returns the index just past the PDF object value starting at `i` (dict, array, string, name, number, ref). */
function skipPdfValue(s: string, i: number): number {
  const n = s.length;
  while (i < n && /\s/.test(s[i]!)) i++;
  if (s.startsWith('<<', i)) {
    let depth = 0;
    let j = i;
    while (j < n) {
      if (s.startsWith('<<', j)) {
        depth++;
        j += 2;
      } else if (s.startsWith('>>', j)) {
        depth--;
        j += 2;
        if (depth === 0) return j;
      } else if (s[j] === '<') {
        const close = s.indexOf('>', j + 1);
        j = close < 0 ? n : close + 1;
      } else if (s[j] === '(') {
        j = skipPdfLiteralString(s, j);
      } else {
        j++;
      }
    }
    return n;
  }
  if (s[i] === '[') {
    let j = i + 1;
    while (j < n) {
      while (j < n && /\s/.test(s[j]!)) j++;
      if (s[j] === ']') return j + 1;
      j = skipPdfValue(s, j);
    }
    return n;
  }
  if (s[i] === '<') {
    const close = s.indexOf('>', i + 1);
    return close < 0 ? n : close + 1;
  }
  if (s[i] === '(') return skipPdfLiteralString(s, i);
  if (s[i] === '/') {
    let j = i + 1;
    while (j < n && !/[\s/<>[\]()%{}]/.test(s[j]!)) j++;
    return j;
  }
  // number, boolean, null, or indirect reference "n g R"
  const ref = /^(\d+)\s+(\d+)\s+R\b/.exec(s.slice(i, i + 40));
  if (ref) return i + ref[0].length;
  let j = i;
  while (j < n && !/[\s/<>[\]()%]/.test(s[j]!)) j++;
  return j === i ? i + 1 : j;
}

function skipPdfLiteralString(s: string, i: number): number {
  let depth = 0;
  for (let j = i; j < s.length; j++) {
    const c = s[j];
    if (c === '\\') {
      j++;
    } else if (c === '(') {
      depth++;
    } else if (c === ')') {
      depth--;
      if (depth === 0) return j + 1;
    }
  }
  return s.length;
}

interface PdfDictEntry {
  key: string;
  keyStart: number;
  valueStart: number;
  valueEnd: number;
}

/** Parses the top-level entries of the first `<< ... >>` dictionary in `raw`. */
function parsePdfDictEntries(raw: string): { dict: string; entries: PdfDictEntry[] } | null {
  const start = raw.indexOf('<<');
  if (start < 0) return null;
  const end = skipPdfValue(raw, start);
  const dict = raw.slice(start, end);
  const entries: PdfDictEntry[] = [];
  let i = 2;
  while (i < dict.length - 2) {
    while (i < dict.length && /\s/.test(dict[i]!)) i++;
    if (dict.startsWith('>>', i)) break;
    if (dict[i] !== '/') {
      i++;
      continue;
    }
    const keyStart = i;
    let j = i + 1;
    while (j < dict.length && !/[\s/<>[\]()%{}]/.test(dict[j]!)) j++;
    const key = dict.slice(i + 1, j);
    let valueStart = j;
    while (valueStart < dict.length && /\s/.test(dict[valueStart]!)) valueStart++;
    const valueEnd = skipPdfValue(dict, valueStart);
    entries.push({ key, keyStart, valueStart, valueEnd });
    i = valueEnd;
  }
  return { dict, entries };
}

function pdfDictGet(raw: string, key: string): string | null {
  const parsed = parsePdfDictEntries(raw);
  const e = parsed?.entries.find((x) => x.key === key);
  return e && parsed ? parsed.dict.slice(e.valueStart, e.valueEnd).trim() : null;
}

/** Returns the dictionary with `updates` applied (value `null` removes the key). */
function pdfDictSet(raw: string, updates: Record<string, string | null>): string {
  const parsed = parsePdfDictEntries(raw);
  if (!parsed) throw new Error('PADES_PDF_DICT_PARSE_FAILED');
  let dict = parsed.dict;
  const sorted = [...parsed.entries].sort((a, b) => b.keyStart - a.keyStart);
  for (const e of sorted) {
    if (Object.prototype.hasOwnProperty.call(updates, e.key)) {
      dict = dict.slice(0, e.keyStart) + dict.slice(e.valueEnd);
    }
  }
  const additions = Object.entries(updates)
    .filter(([, v]) => v !== null)
    .map(([k, v]) => ` /${k} ${v}`)
    .join('');
  return dict.slice(0, -2).trimEnd() + additions + ' >>';
}

function pdfRefsIn(value: string | null): string[] {
  return value ? [...value.matchAll(/(\d+)\s+0\s+R/g)].map((m) => `${m[1]} 0 R`) : [];
}

function normalizedDictWithout(raw: string, keys: string[]): string {
  const parsed = parsePdfDictEntries(raw);
  if (!parsed) return raw.replace(/\s+/g, ' ').trim();
  return parsed.entries
    .filter((e) => !keys.includes(e.key))
    .map((e) => `/${e.key} ${parsed.dict.slice(e.valueStart, e.valueEnd).replace(/\s+/g, ' ').trim()}`)
    .sort()
    .join(' ');
}

interface AcroFormInfo {
  kind: 'none' | 'inline' | 'ref';
  objId?: number;
  dictRaw: string;
  fieldRefs: string[];
}

function readAcroForm(state: ParsedPdfState): AcroFormInfo {
  const catRaw = state.objects.get(state.rootObjId)!.raw;
  const value = pdfDictGet(catRaw, 'AcroForm');
  if (!value) return { kind: 'none', dictRaw: '<< >>', fieldRefs: [] };
  const ref = /^(\d+)\s+0\s+R$/.exec(value);
  if (ref) {
    const objId = Number(ref[1]);
    const obj = state.objects.get(objId);
    const dictRaw = obj ? obj.raw.slice(obj.raw.indexOf('<<')) : '<< >>';
    return { kind: 'ref', objId, dictRaw, fieldRefs: pdfRefsIn(pdfDictGet(dictRaw, 'Fields')) };
  }
  return { kind: 'inline', dictRaw: value, fieldRefs: pdfRefsIn(pdfDictGet(value, 'Fields')) };
}

// ----------------------------------------------------------------------------
// PDF version normalization (PAdES requires ISO 32000-1 / PDF 1.7 semantics)
// ----------------------------------------------------------------------------

function pdfHasExistingSignatures(pdfBytes: Buffer, state: ParsedPdfState | null): boolean {
  if (state) {
    for (const o of state.objects.values()) {
      if (/\/Type\s*\/Sig\b/.test(o.raw) && /\/ByteRange\s*\[/.test(o.raw)) return true;
    }
  }
  return /\/ByteRange\s*\[\s*\d/.test(pdfBytes.toString('latin1'));
}

/**
 * Normalizes a PDF to declare version 1.7 before PAdES signing.
 *   - PDF 1.0-1.7, no prior signature: the 8-byte `%PDF-1.x` header is rewritten in place to `%PDF-1.7`
 *     (same length, so every xref offset stays valid) and nothing else changes.
 *   - PDF 1.x that already carries a signature: earlier bytes are immutable (rewriting them would break the
 *     earlier /ByteRange), so the version is raised with `/Version /1.7` in the catalog of the NEW incremental
 *     revision (ISO 32000-1 s.7.7.2: the catalog /Version wins when it is later than the header).
 *   - PDF 2.x (header or catalog) or a malformed header: rejected (`PADES_PDF_VERSION_UNSUPPORTED`) rather than
 *     silently downgraded.
 */
export function normalizePdfVersionForPades(pdfBytes: Buffer): { pdfBytes: Buffer; setCatalogVersion: boolean; sourceVersion: string } {
  const m = /^%PDF-(\d)\.(\d)/.exec(pdfBytes.subarray(0, 16).toString('latin1'));
  if (!m) throw new Error('PADES_PDF_VERSION_UNSUPPORTED: missing or malformed %PDF-x.y header');
  const header = `${m[1]}.${m[2]}`;
  if (m[1] !== '1') {
    throw new Error(
      `PADES_PDF_VERSION_UNSUPPORTED: %PDF-${header} source; only PDF 1.x is normalized to 1.7 (PDF 2.0 is rejected, never downgraded)`
    );
  }
  const state = parsePdfState(pdfBytes);
  const catVersion = state ? pdfDictGet(state.objects.get(state.rootObjId)!.raw, 'Version') : null;
  const cv = catVersion ? /^\/(\d)\.(\d)$/.exec(catVersion) : null;
  if (catVersion && (!cv || cv[1] !== '1')) {
    throw new Error(`PADES_PDF_VERSION_UNSUPPORTED: catalog /Version ${catVersion}`);
  }
  const effective = cv && Number(cv[2]) > Number(m[2]) ? `1.${cv[2]}` : header;
  if (effective === '1.7') return { pdfBytes, setCatalogVersion: false, sourceVersion: effective };
  if (!pdfHasExistingSignatures(pdfBytes, state)) {
    const copy = Buffer.from(pdfBytes);
    Buffer.from('%PDF-1.7', 'latin1').copy(copy, 0);
    return { pdfBytes: copy, setCatalogVersion: false, sourceVersion: effective };
  }
  return { pdfBytes, setCatalogVersion: true, sourceVersion: effective };
}

// ----------------------------------------------------------------------------
// Public Signing & Zero-Trust Verification API (REG-03 & REG-04)
// ----------------------------------------------------------------------------

export interface SignedPdfEnvelope {
  /** Incremental PDF /ByteRange + /SubFilter /ETSI.CAdES.detached + /DSS / /VRI signed %PDF-1.7 document. */
  signedPdfBytes: Buffer;
  /** Alias for `signedPdfBytes`. */
  pdfBytes: Buffer;
  pdfSha256: Buffer;
  byteRangeSha256: Buffer;
  byteRange: [number, number, number, number];
  signatureBytes: Buffer;
  /** RFC 5652 ContentInfo(SignedData) DER embedded in /Contents. */
  cmsDerBytes: Buffer;
  /** RFC 3161 TimeStampToken DER (also embedded as the id-aa-signatureTimeStampToken unsigned attribute). */
  tsaTimestampToken: Buffer;
  tsaToken: Rfc3161TimestampToken;
  signedAtIso: string;
  certSerialNumber: string;
  certSubjectVatId: string;
  certIssuerDn: string;
  signatureLevel: SignatureLevel;
  documentLabel: 'מקור' | 'העתק' | 'מסמך סרוק';
  electronicDocLegend: 'מסמך ממוחשב' | null;
  hasDssLtv: boolean;
}

export type SupplierSigVerifyStatus =
  | 'VALID_QUALIFIED'
  | 'VALID_SECURE'
  | 'INVALID_SIGNATURE'
  | 'EXPIRED_CERT'
  | 'REVOKED_CERT'
  | 'TAMPERED_HASH'
  | 'UNSIGNED';

export type SignatureVerdict =
  | 'VALID'
  | 'TAMPERED'
  | 'EXPIRED'
  | 'REVOKED'
  | 'INVALID'
  | 'UNSIGNED';

export interface SignatureVerificationResult {
  valid: boolean;
  status: SupplierSigVerifyStatus;
  verdict: SignatureVerdict;
  reason: string;
  derivedLevel: SignatureLevel | null;
  certSerialNumber: string | null;
  certSubjectVatId: string | null;
  certIssuerDn: string | null;
  policyOid: string | null;
  qcStatements: string[];
  authenticatedSigningTimeIso: string | null;
  tsaCertSerial: string | null;
  hasDssLtv: boolean;
  hasElectronicLegend: boolean;
  hasDocumentLabel: boolean;
  missingLegend: boolean;
  documentLabel: 'מקור' | 'העתק' | 'מסמך סרוק' | null;
  signaturesCount: number;
  evidenceJson: Record<string, unknown>;
}

/** Fixed /Contents capacity in bytes (hex doubles it). Sized for RSA-4096 chains + TSA chain + OCSP + CRL. */
const CMS_HEX_PLACEHOLDER_BYTES = 16384;

/** Signs the exact DER of the CMS `signedAttrs` SET (RFC 5652 s.5.4) and returns the raw signature value. */
export type CmsSignatureCallback = (signedAttrsDer: Buffer) => Buffer;
export type AsyncCmsSignatureCallback = (signedAttrsDer: Buffer) => Buffer | Promise<Buffer>;
export type TimestampTokenSource = Rfc3161TimestampToken | Buffer;

/** Local PEM-key implementation of the external-signer interface (test/sandbox; production uses an HSM callback). */
export function createLocalPemSigner(privateKeyPem: string): CmsSignatureCallback {
  const key = crypto.createPrivateKey(privateKeyPem);
  return (data: Buffer) =>
    key.asymmetricKeyType === 'ec'
      ? crypto.sign('sha256', data, { key, dsaEncoding: 'der' })
      : crypto.sign('sha256', data, key);
}

interface SignDocumentPdfBaseParams {
  pdfBytes: Buffer;
  cert: SigningCertificate;
  documentLabel: 'מקור' | 'העתק' | 'מסמך סרוק';
  isElectronicDocument: boolean;
  caTrustAnchor?: IsraeliCaTrustAnchor;
  revokedSerials?: Set<string>;
  /** Pre-fetched RFC 6960 OCSP response for the signer certificate (required without a local CA anchor). */
  ocspResponse?: OcspResponsePayload | Buffer;
  /** Optional pre-fetched X.509 CRLs (DER) for the signer certificate's issuer. */
  crlDers?: Buffer[];
  /** Issuer chain (DER, leaf excluded) to embed in the CMS and /DSS when not signing from a local CA anchor. */
  certificateChainDer?: Buffer[];
  /** Optional explicit runtime environment ('TEST' | 'SANDBOX' | 'LIVE'). */
  environment?: 'TEST' | 'SANDBOX' | 'LIVE';
  /** Strict by default (true). May ONLY be set false to synthesize rogue expired-cert fixtures for verifier testing. */
  enforceCertValidityAtSign?: boolean;
  /** Internal fixture flag (default false) to test missing-legend rejection in verifier. */
  skipVisibleLegendStamp?: boolean;
  /** @deprecated Ignored for signing time — authoritative time ALWAYS comes from the RFC 3161 TSA token. */
  now?: Date;
}

export interface SignDocumentPdfParams extends SignDocumentPdfBaseParams {
  /** External signer (HSM / PKCS#11 / remote). Receives the signedAttrs DER, returns the signature value. */
  signer?: CmsSignatureCallback;
  /** RFC 3161 TSA client. Receives hex SHA-256 of the signature value; returns a token (or its DER). */
  tsaSigner?: (signatureDigestHex: string) => TimestampTokenSource;
}

export interface SignDocumentPdfAsyncParams extends SignDocumentPdfBaseParams {
  signer?: AsyncCmsSignatureCallback;
  tsaSigner?: (signatureDigestHex: string) => TimestampTokenSource | Promise<TimestampTokenSource>;
}

interface PreparedPadesSignature {
  params: SignDocumentPdfBaseParams;
  ca: IsraeliCaTrustAnchor | undefined;
  signerCertDer: Buffer;
  signerCert: pki.ParsedX509Certificate;
  chainDers: Buffer[];
  isRevoked: boolean;
  signingInstant: Date;
  revABuf: Buffer;
  offset1: number;
  offset2: number;
  len2: number;
  byteRangeSha256: Buffer;
  signedAttrs: pki.PreparedCadesSignedAttributes;
}

function ilPadesMetaAttributeValue(label: string, legend: string | null): pki.asn1js.Sequence {
  return new pki.asn1js.Sequence({
    value: [
      new pki.asn1js.Utf8String({ value: label }),
      new pki.asn1js.Utf8String({ value: legend ?? '' }),
      new pki.asn1js.Utf8String({ value: 'PAdES-B-LT' }),
    ],
  });
}

function readIlPadesMeta(si: pki.ParsedCmsSignerInfo): { documentLabel: string; legend: string | null } | null {
  const v = si.signedAttrs.get(OID_ATTR_IL_PADES_META)?.[0];
  if (!v) return null;
  const kids = (v as unknown as { valueBlock: { value: Array<{ valueBlock: { value: string } }> } }).valueBlock.value;
  if (!Array.isArray(kids) || kids.length < 2) return null;
  const label = String(kids[0]!.valueBlock.value ?? '');
  const legend = String(kids[1]!.valueBlock.value ?? '');
  return { documentLabel: label, legend: legend || null };
}

function prepareSignDocumentPdf(
  params: SignDocumentPdfBaseParams,
  hasExternalSigner: boolean,
  hasTsaSigner: boolean
): PreparedPadesSignature {
  if (!Buffer.isBuffer(params.pdfBytes) || !params.pdfBytes.subarray(0, 5).toString('latin1').startsWith('%PDF-')) {
    throw new Error('PADES_INVALID_PDF_INPUT: Input must be a valid %PDF- document');
  }
  if (!params.cert.privateKeyPem && !hasExternalSigner) {
    throw new Error(
      'SIGNING_PRIVATE_KEY_REQUIRED: provide cert.privateKeyPem (local) or an external `signer` callback (HSM)'
    );
  }

  // REG-03: NEVER silently fall back to getDefaultIsraeliCaTrustAnchor()!
  if (!params.caTrustAnchor && !hasTsaSigner) {
    throw new Error(
      'SIGNING_TRUST_ANCHOR_REQUIRED: signDocumentPdf() requires an explicit caTrustAnchor or tsaSigner (silent fallback to synthetic default CA is forbidden)'
    );
  }
  const ca = params.caTrustAnchor ?? params.cert.caTrustAnchor;
  if (!ca && !params.ocspResponse) {
    throw new Error(
      'SIGNING_TRUST_ANCHOR_REQUIRED: Either caTrustAnchor or (tsaSigner + ocspResponse) must be explicitly provided'
    );
  }
  if (ca?.isSyntheticTestAnchor && (process.env.NODE_ENV === 'production' || params.environment === 'LIVE')) {
    throw new Error(
      'SIGNING_SYNTHETIC_CA_FORBIDDEN_IN_PRODUCTION: Synthetic test CA trust anchor cannot be used to sign documents in production/LIVE'
    );
  }

  let signerCert: pki.ParsedX509Certificate;
  const signerCertDer = Buffer.from(params.cert.certDerBase64 ?? '', 'base64');
  try {
    signerCert = pki.parseX509Certificate(signerCertDer);
  } catch (err) {
    throw new Error(
      `SIGNING_CERTIFICATE_INVALID: cert.certDerBase64 must be an RFC 5280 X.509 certificate (${err instanceof Error ? err.message : String(err)})`
    );
  }

  const isRevoked = Boolean(
    params.revokedSerials?.has(params.cert.serialNumber) ||
      params.revokedSerials?.has(signerCert.serialString) ||
      params.revokedSerials?.has(signerCert.serialHex)
  );
  if (isRevoked && params.enforceCertValidityAtSign !== false) {
    throw new Error(`SIGNING_CERT_REVOKED: serial=${params.cert.serialNumber}`);
  }

  // Real UTC clock (never caller-backdated `params.now`), truncated to whole seconds for every artifact.
  const signingInstant = new Date(Math.floor(Date.now() / 1000) * 1000);
  if (
    params.enforceCertValidityAtSign !== false &&
    (signingInstant < signerCert.notBefore || signingInstant > signerCert.notAfter)
  ) {
    throw new Error(`SIGNING_CERT_EXPIRED_OR_NOT_YET_VALID: serial=${params.cert.serialNumber}`);
  }

  // Issuer chain embedded alongside the signer certificate (CMS certificates + /DSS /Certs).
  const chainDers: Buffer[] = [];
  if (params.certificateChainDer) chainDers.push(...params.certificateChainDer);
  const caDer = ca ? caCertDerOf(ca) : null;
  if (caDer && !chainDers.some((d) => d.equals(caDer))) chainDers.push(caDer);

  // Step 0: PDF version normalization (see normalizePdfVersionForPades).
  const versionPlan = normalizePdfVersionForPades(params.pdfBytes);
  const sourceIsSigned = pdfHasExistingSignatures(versionPlan.pdfBytes, parsePdfState(versionPlan.pdfBytes));

  // Step 1: Stamp required visible Hebrew labels inside the PDF page content streams BEFORE signing
  const requiredStamps: string[] = [params.documentLabel];
  if (params.isElectronicDocument) {
    requiredStamps.unshift('מסמך ממוחשב');
  }

  let preparedPdf = versionPlan.pdfBytes;
  if (!params.skipVisibleLegendStamp) {
    const stamped = stampVisibleLegendOnPdfPages(preparedPdf, requiredStamps).stampedPdfBytes;
    if (sourceIsSigned && stamped !== preparedPdf) {
      throw new Error(
        'PADES_SIGNED_CONTENT_IMMUTABLE: the PDF already carries a signature, and stamping the missing legend would change page content covered by it; stamp before the first signature'
      );
    }
    preparedPdf = stamped;
  } else if (!parsePdfState(preparedPdf)) {
    preparedPdf = buildMinimalValidPdfWithVisibleStamps(preparedPdf, ['UNSIGNED-TEST-CONTENT'], 'Test PDF');
  }

  const state = parsePdfState(preparedPdf);
  if (!state || state.pageObjIds.length === 0) {
    throw new Error('PADES_UNPARSEABLE_PDF_STRUCTURE');
  }

  // Step 2: Build Revision A incremental update with /Sig placeholder (/ByteRange + /Contents)
  const acroForm = readAcroForm(state);
  const sigObjId = state.maxObjId + 1;
  const sigFieldObjId = state.maxObjId + 2;
  const newSizeA = sigFieldObjId + 1;
  const sigIndex = acroForm.fieldRefs.length + 1;
  const allSigFieldRefs = [...acroForm.fieldRefs, `${sigFieldObjId} 0 R`];
  const firstPageId = state.pageObjIds[0]!;

  const byteRangePlaceholder = '[0 0000000000 0000000000 0000000000]          ';
  const contentsPlaceholder = `<${'0'.repeat(CMS_HEX_PLACEHOLDER_BYTES * 2)}>`;
  const pdfMDate = signingInstant.toISOString().replace(/[-:T]/g, '').slice(0, 14);
  const reasonText =
    params.documentLabel === 'מסמך סרוק'
      ? `חתימה אלקטרונית מאושרת — מסמך סרוק (נספח ו) #${sigIndex}`
      : `מסמך ממוחשב חתום PAdES-B-LT — ${params.documentLabel}`;

  const sigDictStr =
    `<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached ` +
    `/Name ${encodePdfUtf16BeHex(params.cert.subject.commonName)} ` +
    `/M (D:${pdfMDate}Z) ` +
    `/Reason ${encodePdfUtf16BeHex(reasonText)} ` +
    `/ByteRange ${byteRangePlaceholder} ` +
    `/Contents ${contentsPlaceholder} >>`;

  const sigFieldStr =
    `<< /Type /Annot /Subtype /Widget /FT /Sig /T (IL_ERP_Sig_${sigIndex}) ` +
    `/V ${sigObjId} 0 R /Rect [0 0 0 0] /F 132 /P ${firstPageId} 0 R >>`;

  const acroDict = pdfDictSet(acroForm.dictRaw, { Fields: `[${allSigFieldRefs.join(' ')}]`, SigFlags: '3' });
  const catalogRaw = state.objects.get(state.rootObjId)!.raw;
  const catalogUpdates: Record<string, string | null> = {};
  const revAObjs: Array<{ id: number; body: Buffer }> = [
    { id: sigObjId, body: Buffer.from(sigDictStr, 'latin1') },
    { id: sigFieldObjId, body: Buffer.from(sigFieldStr, 'latin1') },
  ];
  if (acroForm.kind === 'ref') {
    revAObjs.push({ id: acroForm.objId!, body: Buffer.from(acroDict, 'latin1') });
  } else {
    catalogUpdates.AcroForm = acroDict;
  }
  if (versionPlan.setCatalogVersion) catalogUpdates.Version = '/1.7';
  if (Object.keys(catalogUpdates).length > 0) {
    revAObjs.push({ id: state.rootObjId, body: Buffer.from(pdfDictSet(catalogRaw, catalogUpdates), 'latin1') });
  }

  const revABuf = Buffer.from(
    appendIncrementalPdfUpdate(preparedPdf, state.lastStartXref, state.rootObjId, newSizeA, revAObjs)
  );

  // Locate exact /ByteRange and /Contents byte positions inside Revision A
  const searchStart = preparedPdf.length;
  const brMarker = Buffer.from('/ByteRange ', 'ascii');
  const brIdx = revABuf.indexOf(brMarker, searchStart);
  const contentsMarker = Buffer.from('/Contents <', 'ascii');
  const cMarkerIdx = revABuf.indexOf(contentsMarker, brIdx);
  if (brIdx < 0 || cMarkerIdx < 0) {
    throw new Error('PADES_INTERNAL_PLACEHOLDER_NOT_FOUND');
  }

  const offset1 = cMarkerIdx + '/Contents '.length; // byte offset of '<'
  const offset2 = offset1 + contentsPlaceholder.length; // byte offset right after '>'
  const len2 = revABuf.length - offset2;

  const brActual = `[0 ${offset1} ${offset2} ${len2}]`;
  if (brActual.length > byteRangePlaceholder.length) {
    throw new Error('PADES_BYTERANGE_OVERFLOW');
  }
  Buffer.from(brActual.padEnd(byteRangePlaceholder.length, ' '), 'ascii').copy(revABuf, brIdx + brMarker.length);

  // SHA-256 over the two /ByteRange slices = CMS messageDigest (detached content)
  const byteRangeSha256 = crypto
    .createHash('sha256')
    .update(revABuf.subarray(0, offset1))
    .update(revABuf.subarray(offset2, offset2 + len2))
    .digest();

  const signedAttrs = pki.buildCadesSignedAttributes({
    messageDigest: byteRangeSha256,
    signerCertDer,
    extraAttributes: [
      {
        type: OID_ATTR_IL_PADES_META,
        value: ilPadesMetaAttributeValue(params.documentLabel, params.isElectronicDocument ? 'מסמך ממוחשב' : null),
      },
    ],
  });

  return {
    params,
    ca,
    signerCertDer,
    signerCert,
    chainDers,
    isRevoked,
    signingInstant,
    revABuf,
    offset1,
    offset2,
    len2,
    byteRangeSha256,
    signedAttrs,
  };
}

/** Normalizes the signer's output to DER and verifies it against the certificate key BEFORE anything is embedded. */
function acceptSignatureValue(ctx: PreparedPadesSignature, rawSignature: Buffer): Buffer {
  if (!Buffer.isBuffer(rawSignature) || rawSignature.length === 0) {
    throw new Error('SIGNING_EXTERNAL_SIGNATURE_INVALID: signer returned no signature bytes');
  }
  const signature = pki.normalizeSignatureForCms(rawSignature, ctx.signerCert.publicKey);
  const ok = pki.verifySignatureWithAlgorithm({
    data: ctx.signedAttrs.signedAttrsDer,
    signature,
    publicKey: ctx.signerCert.publicKey,
    signatureAlgOid: pki.signatureAlgorithmFor(ctx.signerCert.publicKey).algorithmId,
  });
  if (!ok) {
    throw new Error(
      'SIGNING_EXTERNAL_SIGNATURE_INVALID: signature does not verify against the signer certificate public key over the CMS signedAttrs DER'
    );
  }
  return signature;
}

function defaultTsaSource(ctx: PreparedPadesSignature): (digestHex: string) => TimestampTokenSource {
  return (digestHex: string) => {
    if (!ctx.ca) throw new Error('SIGNING_TRUST_ANCHOR_REQUIRED: no tsaSigner and no local TSA anchor');
    return issueRfc3161TimestampToken(ctx.ca, digestHex, ctx.signingInstant.toISOString());
  };
}

/** Checks the returned RFC 3161 token is structurally valid, self-consistent and bound to this signature value. */
function acceptTimestampToken(ctx: PreparedPadesSignature, signature: Buffer, source: TimestampTokenSource): Rfc3161TimestampToken {
  const der = Buffer.isBuffer(source) ? source : source?.timeStampTokenDer;
  if (!Buffer.isBuffer(der) || der.length === 0) {
    throw new Error('SIGNING_TSA_TOKEN_DER_REQUIRED: tsaSigner must return an RFC 3161 TimeStampToken (DER or rfc3161TokenFromDer())');
  }
  let parsed: pki.ParsedTimeStampToken;
  try {
    parsed = pki.parseTimeStampToken(der);
  } catch (err) {
    throw new Error(`SIGNING_TSA_TOKEN_INVALID: ${err instanceof Error ? err.message : String(err)}`);
  }
  const hash = pki.digestNameFor(parsed.messageImprintAlgOid);
  if (!hash || !parsed.messageImprint.equals(crypto.createHash(hash).update(signature).digest())) {
    throw new Error('SIGNING_TSA_IMPRINT_MISMATCH: TSTInfo.messageImprint is not the hash of this signature value');
  }
  const tsaCert = pki.findSignerCertificate(parsed.signedData.signerInfos[0]!, parsed.signedData.certificates);
  if (!tsaCert || !pki.verifyCmsSignerSignature(parsed.signedData, tsaCert).ok) {
    throw new Error('SIGNING_TSA_TOKEN_INVALID: token signature does not verify under the TSA certificate it carries');
  }
  if (
    ctx.params.enforceCertValidityAtSign !== false &&
    (parsed.genTime < ctx.signerCert.notBefore || parsed.genTime > ctx.signerCert.notAfter)
  ) {
    throw new Error(`SIGNING_CERT_EXPIRED_OR_NOT_YET_VALID: serial=${ctx.params.cert.serialNumber} (TSA genTime)`);
  }
  return rfc3161TokenFromDer(der);
}

function finalizeSignDocumentPdf(
  ctx: PreparedPadesSignature,
  signature: Buffer,
  tsaToken: Rfc3161TimestampToken
): SignedPdfEnvelope {
  const { params, ca, signerCertDer, signerCert } = ctx;
  const genTime = new Date(tsaToken.genTime);

  // Revocation evidence: supplied OCSP/CRL, or issued by the local CA anchor at the TSA time.
  let ocspDer: Buffer | null = null;
  if (params.ocspResponse) {
    ocspDer = Buffer.isBuffer(params.ocspResponse) ? params.ocspResponse : params.ocspResponse.ocspResponseDer;
    if (!Buffer.isBuffer(ocspDer)) {
      throw new Error('SIGNING_OCSP_DER_REQUIRED: ocspResponse must carry the RFC 6960 OCSPResponse DER');
    }
  } else if (ca) {
    ocspDer = issueSignedOcspResponse(ca, signerCertDer, ctx.isRevoked, genTime).ocspResponseDer;
  }
  const crlDers = [...(params.crlDers ?? [])];
  if (ca && !params.crlDers) crlDers.push(issueLocalCrl(ca, params.revokedSerials ?? [], genTime));

  let basicOcspDers: Buffer[] = [];
  if (ocspDer) {
    const parsedOcsp = pki.parseOcspResponse(ocspDer);
    const issuerDer = ctx.chainDers.find((d) => {
      try {
        return pki.parseX509Certificate(d).subjectDer.equals(signerCert.issuerDer);
      } catch {
        return false;
      }
    });
    const matches = parsedOcsp.responses.some((r) =>
      issuerDer
        ? pki.ocspSingleResponseMatches(r, signerCert, pki.parseX509Certificate(issuerDer).publicKey)
        : r.serialHex === signerCert.serialBytes.toString('hex').toUpperCase().replace(/^(00)+(?=.)/, '')
    );
    if (!matches) {
      throw new Error('SIGNING_OCSP_CERT_MISMATCH: OCSP response does not cover the signer certificate');
    }
    basicOcspDers = [parsedOcsp.basicOcspResponseDer];
  }

  const unsignedAttributes: Array<{ type: string; value: pki.asn1js.AsnType }> = [
    { type: pki.OID_ATTR_SIGNATURE_TIMESTAMP_TOKEN, value: pki.parseAsn1(tsaToken.timeStampTokenDer, 'TimeStampToken') },
  ];
  if (crlDers.length > 0 || basicOcspDers.length > 0) {
    unsignedAttributes.push({
      type: pki.OID_ATTR_REVOCATION_VALUES,
      value: pki.revocationValuesAttributeValue({ crlDers, basicOcspDers }),
    });
  }

  const cmsDer = pki.assembleDetachedCadesSignedData({
    signerCertDer,
    extraCertDers: ctx.chainDers,
    prepared: ctx.signedAttrs,
    signature,
    unsignedAttributes,
  });
  if (cmsDer.length > CMS_HEX_PLACEHOLDER_BYTES) {
    throw new Error(`PADES_CMS_EXCEEDS_PLACEHOLDER: ${cmsDer.length} > ${CMS_HEX_PLACEHOLDER_BYTES}`);
  }
  const revABuf = Buffer.from(ctx.revABuf);
  Buffer.from(cmsDer.toString('hex').toUpperCase().padEnd(CMS_HEX_PLACEHOLDER_BYTES * 2, '0'), 'ascii').copy(
    revABuf,
    ctx.offset1 + 1
  );

  // Step 3: Revision B — PAdES-B-LT Document Security Store, MERGED with any earlier /DSS (dual signing).
  const stateAfterA = parsePdfState(revABuf);
  if (!stateAfterA) throw new Error('PADES_INTERNAL_REV_A_PARSE_FAILED');
  const tsaCertDers = pki.parseCmsSignedData(tsaToken.timeStampTokenDer).certificates;
  const dssCertDers: Buffer[] = [];
  for (const d of [signerCertDer, ...ctx.chainDers, ...tsaCertDers]) {
    if (!dssCertDers.some((x) => x.equals(d))) dssCertDers.push(d);
  }
  const dssOcspDers = ocspDer ? [ocspDer] : [];

  const catalogAfterA = stateAfterA.objects.get(stateAfterA.rootObjId)!.raw;
  const priorDssRef = pdfDictGet(catalogAfterA, 'DSS');
  let priorDssRaw = '';
  if (priorDssRef && /^\d+\s+0\s+R$/.test(priorDssRef)) {
    priorDssRaw = stateAfterA.objects.get(Number(priorDssRef.split(/\s+/)[0]))?.raw ?? '';
  } else if (priorDssRef) {
    priorDssRaw = priorDssRef;
  }
  const priorCerts = pdfRefsIn(priorDssRaw ? pdfDictGet(priorDssRaw, 'Certs') : null);
  const priorOcsps = pdfRefsIn(priorDssRaw ? pdfDictGet(priorDssRaw, 'OCSPs') : null);
  const priorCrls = pdfRefsIn(priorDssRaw ? pdfDictGet(priorDssRaw, 'CRLs') : null);
  const priorVri = priorDssRaw ? pdfDictGet(priorDssRaw, 'VRI') : null;
  const priorVriInner = priorVri && priorVri.startsWith('<<') ? priorVri.slice(2, -2).trim() : '';

  let nextId = stateAfterA.maxObjId + 1;
  const streamObjs: Array<{ id: number; body: Buffer }> = [];
  const addStream = (data: Buffer): string => {
    const id = nextId++;
    streamObjs.push({
      id,
      body: Buffer.concat([Buffer.from(`<< /Length ${data.length} >>\nstream\n`, 'latin1'), data, Buffer.from('\nendstream', 'latin1')]),
    });
    return `${id} 0 R`;
  };
  const certRefs = dssCertDers.map(addStream);
  const ocspRefs = dssOcspDers.map(addStream);
  const crlRefs = crlDers.map(addStream);
  // An existing indirect /DSS is updated in place (same object number), so earlier signatures see only
  // a changed /DSS dictionary plus new DER streams after their /ByteRange, never an orphaned /DSS object.
  const priorDssObjId = priorDssRef && /^\d+\s+0\s+R$/.test(priorDssRef) ? Number(priorDssRef.split(/\s+/)[0]) : null;
  const dssObjId = priorDssObjId ?? nextId++;
  const newSizeB = Math.max(nextId, stateAfterA.maxObjId + 1);

  const vriKey = crypto.createHash('sha1').update(cmsDer).digest('hex').toUpperCase();
  const tu = `D:${tsaToken.genTime.replace(/[-:T]/g, '').slice(0, 14)}Z`;
  const vriEntry =
    `/${vriKey} << /Cert [${certRefs.join(' ')}]` +
    (ocspRefs.length ? ` /OCSP [${ocspRefs.join(' ')}]` : '') +
    (crlRefs.length ? ` /CRL [${crlRefs.join(' ')}]` : '') +
    ` /TU (${tu}) >>`;
  const dssDict =
    `<< /Type /DSS /Certs [${[...priorCerts, ...certRefs].join(' ')}]` +
    ` /OCSPs [${[...priorOcsps, ...ocspRefs].join(' ')}]` +
    ` /CRLs [${[...priorCrls, ...crlRefs].join(' ')}]` +
    ` /VRI << ${priorVriInner ? `${priorVriInner} ` : ''}${vriEntry} >> >>`;

  const updatedCatB = pdfDictSet(catalogAfterA, { DSS: `${dssObjId} 0 R` });
  const signedPdfBytes = appendIncrementalPdfUpdate(revABuf, stateAfterA.lastStartXref, stateAfterA.rootObjId, newSizeB, [
    ...streamObjs,
    { id: dssObjId, body: Buffer.from(dssDict, 'latin1') },
    { id: stateAfterA.rootObjId, body: Buffer.from(updatedCatB, 'latin1') },
  ]);

  return {
    signedPdfBytes,
    pdfBytes: signedPdfBytes,
    pdfSha256: crypto.createHash('sha256').update(signedPdfBytes).digest(),
    byteRangeSha256: ctx.byteRangeSha256,
    byteRange: [0, ctx.offset1, ctx.offset2, ctx.len2],
    signatureBytes: signature,
    cmsDerBytes: cmsDer,
    tsaTimestampToken: tsaToken.timeStampTokenDer,
    tsaToken,
    signedAtIso: tsaToken.genTime,
    certSerialNumber: params.cert.serialNumber,
    certSubjectVatId: params.cert.subjectVatId,
    certIssuerDn: signerCert.issuerDn,
    signatureLevel: params.cert.level,
    documentLabel: params.documentLabel,
    electronicDocLegend: params.isElectronicDocument ? 'מסמך ממוחשב' : null,
    hasDssLtv: true,
  };
}

/**
 * Signs a PDF as PAdES-B-LT (ETSI EN 319 142) with standard structures only:
 *   1. Normalizes the PDF to version 1.7 (see `normalizePdfVersionForPades`).
 *   2. Stamps `'מסמך ממוחשב'` (when `isElectronicDocument`) and `documentLabel` visibly in the page content
 *      (refused on an already-signed PDF when it would change signed content).
 *   3. Revision A: `/Type /Sig /SubFilter /ETSI.CAdES.detached` with exact `/ByteRange` and an RFC 5652 detached
 *      SignedData in `/Contents`: signed attrs contentType, messageDigest, ESS signingCertificateV2 (+ label attr),
 *      sid issuerAndSerialNumber, unsigned attrs id-aa-signatureTimeStampToken (RFC 3161) + revocationValues.
 *   4. Revision B: `/DSS << /Certs /OCSPs /CRLs /VRI >>` with DER streams, merged with any earlier /DSS.
 * Signing goes through `params.signer` (HSM) when given, otherwise `cert.privateKeyPem`; the returned signature is
 * verified against the certificate key before it is embedded (fail closed).
 */
export function signDocumentPdf(params: SignDocumentPdfParams): SignedPdfEnvelope {
  const ctx = prepareSignDocumentPdf(params, Boolean(params.signer), Boolean(params.tsaSigner));
  const signer = params.signer ?? createLocalPemSigner(params.cert.privateKeyPem!);
  const rawSignature = signer(ctx.signedAttrs.signedAttrsDer);
  if (rawSignature && typeof (rawSignature as unknown as Promise<Buffer>).then === 'function') {
    throw new Error('SIGNING_ASYNC_SIGNER_REQUIRES_ASYNC_API: use signDocumentPdfAsync() with an async signer');
  }
  const signature = acceptSignatureValue(ctx, rawSignature);
  const digestHex = crypto.createHash('sha256').update(signature).digest('hex');
  const tsaSource = (params.tsaSigner ?? defaultTsaSource(ctx))(digestHex);
  if (tsaSource && typeof (tsaSource as unknown as Promise<unknown>).then === 'function') {
    throw new Error('SIGNING_ASYNC_TSA_REQUIRES_ASYNC_API: use signDocumentPdfAsync() with an async tsaSigner');
  }
  return finalizeSignDocumentPdf(ctx, signature, acceptTimestampToken(ctx, signature, tsaSource));
}

/** Async variant of `signDocumentPdf` for remote HSM signers / network TSA clients. Same checks, same output. */
export async function signDocumentPdfAsync(params: SignDocumentPdfAsyncParams): Promise<SignedPdfEnvelope> {
  const ctx = prepareSignDocumentPdf(params, Boolean(params.signer), Boolean(params.tsaSigner));
  const signer: AsyncCmsSignatureCallback = params.signer ?? createLocalPemSigner(params.cert.privateKeyPem!);
  const signature = acceptSignatureValue(ctx, await signer(ctx.signedAttrs.signedAttrsDer));
  const digestHex = crypto.createHash('sha256').update(signature).digest('hex');
  const tsaSource = await (params.tsaSigner ?? defaultTsaSource(ctx))(digestHex);
  return finalizeSignDocumentPdf(ctx, signature, acceptTimestampToken(ctx, signature, tsaSource));
}

interface ExtractedSigDict {
  objId: number;
  byteRange: [number, number, number, number];
  contentsHex: string;
  subFilter: string | null;
  sigRevisionEnd: number;
}

interface PdfDssMaterial {
  certDers: Buffer[];
  ocspDers: Buffer[];
  crlDers: Buffer[];
}

function decodePdfStream(raw: string, data: Buffer | null): Buffer | null {
  if (!data) return null;
  const filter = pdfDictGet(raw, 'Filter');
  if (!filter) return data;
  if (/^\/FlateDecode$|^\[\s*\/FlateDecode\s*\]$/.test(filter)) {
    try {
      return zlib.inflateSync(data);
    } catch {
      return null;
    }
  }
  return null;
}

function extractAllSignaturesFromPdf(pdfBytes: Buffer): {
  state: ParsedPdfState | null;
  sigs: ExtractedSigDict[];
  hasDssLtv: boolean;
  dss: PdfDssMaterial;
  hasTrailingGarbage: boolean;
} {
  const latin = pdfBytes.toString('latin1');
  const lastEofIdx = latin.lastIndexOf('%%EOF');
  const hasTrailingGarbage = lastEofIdx < 0 || latin.slice(lastEofIdx + 5).trim().length > 0;
  const dss: PdfDssMaterial = { certDers: [], ocspDers: [], crlDers: [] };

  const state = parsePdfState(pdfBytes);
  if (!state) {
    return { state, sigs: [], hasDssLtv: false, dss, hasTrailingGarbage: true };
  }

  const sigs: ExtractedSigDict[] = [];
  for (const [objId, o] of state.objects.entries()) {
    if (!/\/Type\s*\/Sig\b/.test(o.raw)) continue;
    const brM = /\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/.exec(o.raw);
    const cM = /\/Contents\s*<([0-9A-Fa-f\s]+)>/.exec(o.raw);
    if (!brM || !cM) continue;
    const b0 = Number(brM[1]);
    const b1 = Number(brM[2]);
    const b2 = Number(brM[3]);
    const b3 = Number(brM[4]);
    const sf = /\/SubFilter\s*\/([A-Za-z0-9.]+)/.exec(o.raw);
    sigs.push({
      objId,
      byteRange: [b0, b1, b2, b3],
      contentsHex: cM[1]!.replace(/\s+/g, ''),
      subFilter: sf ? sf[1]! : null,
      sigRevisionEnd: b2 + b3,
    });
  }
  sigs.sort((a, b) => a.sigRevisionEnd - b.sigRevisionEnd);

  let hasDssLtv = false;
  const dssValue = pdfDictGet(state.objects.get(state.rootObjId)!.raw, 'DSS');
  let dssRaw: string | null = null;
  if (dssValue && /^\d+\s+0\s+R$/.test(dssValue)) dssRaw = state.objects.get(Number(dssValue.split(/\s+/)[0]))?.raw ?? null;
  else if (dssValue) dssRaw = dssValue;
  if (dssRaw) {
    const load = (key: string, into: Buffer[]) => {
      for (const ref of pdfRefsIn(pdfDictGet(dssRaw!, key))) {
        const obj = state.objects.get(Number(ref.split(' ')[0]));
        const data = obj ? decodePdfStream(obj.raw, obj.streamBuf) : null;
        if (data) into.push(Buffer.from(data));
      }
    };
    load('Certs', dss.certDers);
    load('OCSPs', dss.ocspDers);
    load('CRLs', dss.crlDers);
    hasDssLtv = dss.certDers.length > 0 && (dss.ocspDers.length > 0 || dss.crlDers.length > 0);
  }

  return { state, sigs, hasDssLtv, dss, hasTrailingGarbage };
}

/**
 * Structural check of everything appended after a signature's /ByteRange end. Every object that is new or
 * changed must be one of (decided by top-level dictionary keys and by reference, never by a text match):
 *   - the catalog, changed only in /AcroForm, /DSS and /Version (1.x);
 *   - the AcroForm dictionary (same object as before, or new), changed only by appended signature fields;
 *   - the dictionary the catalog's /DSS points to (no stream, top-level /Type /DSS) and NEW streams it references;
 *   - NEW signature / document time-stamp dictionaries (/Type /Sig|/DocTimeStamp with /ByteRange, no stream);
 *   - NEW signature widgets (/FT /Sig /Subtype /Widget) and NEW /Form XObjects their /AP references;
 *   - existing /Page dictionaries changed only by appending NEW signature widgets to an inline /Annots array.
 * Anything else (page content, resources, fonts, other annotations, other catalog keys) fails closed.
 */
function checkModificationsAfterSignature(
  pdfBytes: Buffer,
  fullState: ParsedPdfState,
  sigEnd: number
): string | null {
  if (sigEnd === pdfBytes.length) return null;
  const oldState = parsePdfState(pdfBytes.subarray(0, sigEnd));
  if (!oldState) return 'signed /ByteRange does not end on a complete PDF revision';
  if (oldState.rootObjId !== fullState.rootObjId) return 'document catalog was replaced after signing';
  for (const id of oldState.objects.keys()) {
    if (!fullState.objects.has(id)) return `object ${id} was freed or removed after signing`;
  }
  for (const id of fullState.nonZeroGenObjIds) {
    if (!oldState.nonZeroGenObjIds.has(id)) return `object ${id} was redefined with a non-zero generation after signing`;
  }
  // Object numbers the signed revision already referenced (possibly dangling) may never be defined later.
  const referencedBeforeSigning = new Set<number>();
  for (const o of oldState.objects.values()) {
    for (const m of o.raw.matchAll(/(\d+)\s+\d+\s+R\b/g)) referencedBeforeSigning.add(Number(m[1]));
  }

  const norm = (s: string) => s.replace(/\s+/g, ' ').trim();
  const changed: number[] = [];
  for (const [id, o] of fullState.objects.entries()) {
    const prev = oldState.objects.get(id);
    if (!prev) {
      changed.push(id);
      continue;
    }
    const sameStream =
      (prev.streamBuf === null && o.streamBuf === null) ||
      (prev.streamBuf !== null && o.streamBuf !== null && prev.streamBuf.equals(o.streamBuf));
    if (norm(prev.raw) !== norm(o.raw) || !sameStream) changed.push(id);
  }
  const isNewId = (id: number) => !oldState.objects.has(id);
  for (const id of changed) {
    if (isNewId(id) && referencedBeforeSigning.has(id)) {
      return `object ${id} was referenced by the signed revision and defined only after signing`;
    }
  }
  const idOf = (ref: string) => Number(ref.split(/\s+/)[0]);
  const top = (raw: string, key: string) => pdfDictGet(raw, key);

  // Signature material appended after this signature, identified structurally.
  const newSigDicts = new Set<number>();
  const newWidgets = new Set<number>();
  for (const id of changed) {
    const o = fullState.objects.get(id)!;
    if (!isNewId(id) || o.streamBuf !== null) continue;
    const type = top(o.raw, 'Type');
    if ((type === '/Sig' || type === '/DocTimeStamp') && top(o.raw, 'ByteRange')) newSigDicts.add(id);
    if (top(o.raw, 'FT') === '/Sig' && top(o.raw, 'Subtype') === '/Widget') newWidgets.add(id);
  }
  const widgetApStreams = new Set<number>();
  for (const id of newWidgets) {
    for (const r of pdfRefsIn(top(fullState.objects.get(id)!.raw, 'AP'))) widgetApStreams.add(idOf(r));
  }

  // /DSS: only the object the catalog references (or an inline dictionary), and the NEW streams it lists.
  const catNow = fullState.objects.get(fullState.rootObjId)!.raw;
  const dssValue = top(catNow, 'DSS');
  let dssObjId: number | null = null;
  let dssDictRaw: string | null = null;
  if (dssValue && /^\d+\s+0\s+R$/.test(dssValue)) {
    dssObjId = idOf(dssValue);
    const d = fullState.objects.get(dssObjId);
    if (d && d.streamBuf === null && top(d.raw, 'Type') === '/DSS') dssDictRaw = d.raw;
  } else if (dssValue && dssValue.startsWith('<<')) {
    dssDictRaw = dssValue;
  }
  const dssStreams = new Set<number>(dssDictRaw ? pdfRefsIn(dssDictRaw).map(idOf) : []);

  const oldAcro = readAcroForm(oldState);
  const newAcro = readAcroForm(fullState);
  for (const id of changed) {
    const o = fullState.objects.get(id)!;
    const isNew = isNewId(id);
    if (id === fullState.rootObjId) {
      const before = normalizedDictWithout(oldState.objects.get(id)!.raw, ['AcroForm', 'DSS', 'Version']);
      const after = normalizedDictWithout(o.raw, ['AcroForm', 'DSS', 'Version']);
      if (before !== after) return 'document catalog changed after signing beyond /AcroForm, /DSS or /Version';
      const ver = top(o.raw, 'Version');
      if (ver && !/^\/1\.[0-7]$/.test(ver)) return `catalog /Version ${ver} after signing`;
      continue;
    }
    if (newAcro.kind === 'ref' && id === newAcro.objId) {
      if (o.streamBuf !== null || !(isNew || (oldAcro.kind === 'ref' && oldAcro.objId === id))) {
        return `object ${id} was repurposed as the AcroForm after signing`;
      }
      continue; // field changes are checked below
    }
    if (id === dssObjId) {
      if (dssDictRaw === null) return `catalog /DSS points to object ${id}, which is not a /DSS dictionary`;
      continue;
    }
    if (newSigDicts.has(id) || newWidgets.has(id)) continue;
    if (isNew && o.streamBuf !== null && dssStreams.has(id) && !top(o.raw, 'Type') && !top(o.raw, 'Subtype')) continue;
    if (isNew && o.streamBuf !== null && widgetApStreams.has(id) && top(o.raw, 'Subtype') === '/Form') continue;
    if (!isNew && o.streamBuf === null && top(o.raw, 'Type') === '/Page') {
      const prevRaw = oldState.objects.get(id)!.raw;
      const oldAnnotsV = top(prevRaw, 'Annots');
      const newAnnotsV = top(o.raw, 'Annots');
      const inlineOk = (v: string | null) => v === null || v.startsWith('[');
      const oldAnnots = pdfRefsIn(oldAnnotsV);
      const newAnnots = pdfRefsIn(newAnnotsV);
      if (
        inlineOk(oldAnnotsV) &&
        inlineOk(newAnnotsV) &&
        normalizedDictWithout(prevRaw, ['Annots']) === normalizedDictWithout(o.raw, ['Annots']) &&
        oldAnnots.every((r) => newAnnots.includes(r)) &&
        newAnnots.filter((r) => !oldAnnots.includes(r)).every((r) => newWidgets.has(idOf(r)))
      ) {
        continue;
      }
      return `page object ${id} was modified after signing beyond adding signature widgets`;
    }
    return `object ${id} was ${isNew ? 'added' : 'modified'} after signing and is not signature/DSS material`;
  }

  if (oldAcro.kind !== 'none') {
    const fieldsKept = oldAcro.fieldRefs.every((r) => newAcro.fieldRefs.includes(r));
    const restSame =
      normalizedDictWithout(oldAcro.dictRaw, ['Fields', 'SigFlags']) ===
      normalizedDictWithout(newAcro.dictRaw, ['Fields', 'SigFlags']);
    if (!fieldsKept || !restSame) return 'AcroForm changed after signing beyond adding signature fields';
  }
  for (const r of newAcro.fieldRefs) {
    if (oldAcro.fieldRefs.includes(r)) continue;
    if (!newWidgets.has(idOf(r))) return `form field ${r} added after signing is not a new signature widget`;
  }
  return null;
}

function normalizeTrustStore(
  input: IsraeliTrustStore | IsraeliCaTrustAnchor,
  tenantEnvironment?: 'LIVE' | 'SANDBOX'
): IsraeliTrustStore {
  const store = 'trustedCaRoots' in input ? input : createTrustStoreFromCa(input);
  const isProdOrLive = process.env.NODE_ENV === 'production' || tenantEnvironment === 'LIVE';
  if (isProdOrLive) {
    if (store.trustedCaRoots.some((r) => r.isSyntheticTestAnchor === true)) {
      throw new Error(
        'SIGNING_SYNTHETIC_CA_FORBIDDEN_IN_PRODUCTION: Synthetic test CA roots are strictly forbidden in production/LIVE verification'
      );
    }
    if (!PRODUCTION_PINNED_STORES.has(store) || store.isProductionPinned !== true) {
      throw new Error(
        'SIGNING_PRODUCTION_TRUST_STORE_UNPINNED: LIVE/production verification requires a pinned trust store loaded via loadProductionQualifiedTrustStore()'
      );
    }
    const pinnedSet = PRODUCTION_PINNED_SPKI_MAP.get(store);
    if (!pinnedSet || pinnedSet.size === 0 || store.trustedCaRoots.length === 0) {
      throw new Error(
        'SIGNING_PRODUCTION_CA_PIN_SET_EMPTY: LIVE/production verification requires a non-empty active SPKI pin set and at least one pinned CA root'
      );
    }
    for (const root of store.trustedCaRoots) {
      const derivedPinHex = computePublicKeySpkiSha256Hex(root.publicKeyPem);
      if (!root.spkiSha256Hex || root.spkiSha256Hex.toLowerCase() !== derivedPinHex || !pinnedSet.has(derivedPinHex)) {
        throw new Error(
          `SIGNING_UNPINNED_CA_CERT_REJECTED: CA root '${root.caId}' SPKI SHA-256 '${derivedPinHex}' does not match the active production pin set`
        );
      }
    }
    // TSA roots are trusted by SPKI pin only (never by serial/DN label).
    const tsaPinnedSet = PRODUCTION_PINNED_TSA_SPKI_MAP.get(store);
    if (!tsaPinnedSet || tsaPinnedSet.size === 0 || store.trustedTsaRoots.length === 0) {
      throw new Error(
        'SIGNING_PRODUCTION_TSA_PIN_SET_EMPTY: LIVE/production verification requires at least one SPKI-pinned RFC 3161 TSA root'
      );
    }
    for (const t of store.trustedTsaRoots) {
      const derived = computePublicKeySpkiSha256Hex(t.tsaPublicKeyPem);
      if (!t.spkiSha256Hex || t.spkiSha256Hex.toLowerCase() !== derived || !tsaPinnedSet.has(derived)) {
        throw new Error(
          `SIGNING_UNPINNED_TSA_CERT_REJECTED: TSA root SPKI SHA-256 '${derived}' does not match the active production TSA pin set`
        );
      }
    }
  }
  return store;
}

const OID_EKU_OCSP_SIGNING = '1.3.6.1.5.5.7.3.9';
const MAX_CHAIN_DEPTH = 5;

/** Builds leaf -> (intermediates from the PDF) -> trusted root public key. Returns null when no path verifies. */
function buildChainToTrustedRoot(
  leaf: pki.ParsedX509Certificate,
  pool: pki.ParsedX509Certificate[],
  roots: TrustedCaRoot[],
  atTime: Date
): { root: TrustedCaRoot; issuerPublicKey: crypto.KeyObject; issuerCert: pki.ParsedX509Certificate | null } | null {
  let current = leaf;
  let issuerOfLeaf: { key: crypto.KeyObject; cert: pki.ParsedX509Certificate | null } | null = null;
  for (let depth = 0; depth <= MAX_CHAIN_DEPTH; depth++) {
    for (const root of roots) {
      let rootKey: crypto.KeyObject;
      try {
        rootKey = crypto.createPublicKey(root.publicKeyPem);
      } catch {
        continue;
      }
      if (current.x509.verify(rootKey)) {
        const issuer = issuerOfLeaf ?? { key: rootKey, cert: pool.find((c) => c.spkiSha256Hex === pki.spkiSha256Hex(rootKey)) ?? null };
        return { root, issuerPublicKey: issuer.key, issuerCert: issuer.cert };
      }
    }
    const next = pool.find(
      (c) =>
        c.isCa &&
        (c.keyUsage === null || c.keyUsage.has('keyCertSign')) &&
        c.subjectDer.equals(current.issuerDer) &&
        c.unhandledCriticalExtensions.length === 0 &&
        atTime >= c.notBefore &&
        atTime <= c.notAfter &&
        current.x509.verify(c.publicKey)
    );
    if (!next) return null;
    if (!issuerOfLeaf) issuerOfLeaf = { key: next.publicKey, cert: next };
    current = next;
  }
  return null;
}

interface RevocationOutcome {
  revoked: boolean;
  goodEvidence: boolean;
  sources: string[];
}

/** Max tolerated clock skew for revocation evidence dated after the verifier's own clock. */
const REVOCATION_FUTURE_SKEW_MS = 5 * 60 * 1000;

/**
 * Revocation evidence freshness (REG-03 R15):
 * - Evidence issued AFTER the authenticated signing time (thisUpdate > genTime) is VALID LTV proof — revocation is
 *   irreversible, so a later CRL/OCSP that does not list the serial proves it was not revoked at genTime
 *   (ETSI EN 319 102-1 freshness). We therefore do NOT require thisUpdate <= genTime.
 * - Evidence dated in the FUTURE relative to the verifier clock is forged/mis-clocked and is never counted.
 * - Evidence issued BEFORE genTime only counts when its nextUpdate covers genTime (RFC 5280 validity window).
 */
function revocationEvidenceTimeOk(thisUpdate: Date, nextUpdate: Date | null, genTime: Date, now: Date, producedAt?: Date): boolean {
  const limit = now.getTime() + REVOCATION_FUTURE_SKEW_MS;
  if (thisUpdate.getTime() > limit) return false;
  if (producedAt && producedAt.getTime() > limit) return false;
  if (nextUpdate && nextUpdate.getTime() < thisUpdate.getTime()) return false;
  if (thisUpdate.getTime() >= genTime.getTime()) return true;
  return nextUpdate !== null && nextUpdate.getTime() >= genTime.getTime();
}

function evaluateRevocation(
  leaf: pki.ParsedX509Certificate,
  issuerKey: crypto.KeyObject,
  genTime: Date,
  ocspDers: Buffer[],
  crlDers: Buffer[],
  now: Date = new Date()
): RevocationOutcome {
  const out: RevocationOutcome = { revoked: false, goodEvidence: false, sources: [] };
  const leafSerialHex = leaf.serialBytes.toString('hex').toUpperCase().replace(/^(00)+(?=.)/, '');
  for (const der of ocspDers) {
    let resp: pki.ParsedOcspResponse;
    try {
      resp = pki.parseOcspResponse(der);
    } catch {
      continue;
    }
    const verifyWith = (key: crypto.KeyObject) =>
      pki.verifySignatureWithAlgorithm({
        data: resp.tbsResponseDataDer,
        signature: resp.signature,
        publicKey: key,
        signatureAlgOid: resp.signatureAlgOid,
      });
    let sigOk = verifyWith(issuerKey);
    if (!sigOk) {
      // Delegated responder: certificate issued by the same CA key, with EKU id-kp-OCSPSigning.
      for (const rDer of resp.certs) {
        try {
          const r = pki.parseX509Certificate(rDer);
          if (
            r.x509.verify(issuerKey) &&
            (r.extKeyUsage ?? []).includes(OID_EKU_OCSP_SIGNING) &&
            resp.producedAt >= r.notBefore &&
            resp.producedAt <= r.notAfter &&
            verifyWith(r.publicKey)
          ) {
            sigOk = true;
            break;
          }
        } catch {
          // try next certificate
        }
      }
    }
    if (!sigOk) continue;
    for (const single of resp.responses) {
      if (!pki.ocspSingleResponseMatches(single, leaf, issuerKey)) continue;
      if (single.status === 'REVOKED') {
        out.revoked = true;
        out.sources.push('OCSP:REVOKED');
      } else if (single.status === 'GOOD' && revocationEvidenceTimeOk(single.thisUpdate, single.nextUpdate, genTime, now, resp.producedAt)) {
        out.goodEvidence = true;
        out.sources.push('OCSP:GOOD');
      }
    }
  }
  for (const der of crlDers) {
    let crl: pki.ParsedX509Crl;
    try {
      crl = pki.parseX509Crl(der);
    } catch {
      continue;
    }
    if (!crl.issuerDer.equals(leaf.issuerDer)) continue;
    if (
      !pki.verifySignatureWithAlgorithm({ data: crl.tbsDer, signature: crl.signature, publicKey: issuerKey, signatureAlgOid: crl.signatureAlgOid })
    ) {
      continue;
    }
    if (crl.revokedSerialHex.has(leafSerialHex)) {
      out.revoked = true;
      out.sources.push('CRL:REVOKED');
    } else if (revocationEvidenceTimeOk(crl.thisUpdate, crl.nextUpdate, genTime, now)) {
      out.goodEvidence = true;
      out.sources.push('CRL:GOOD');
    }
  }
  return out;
}

function verifySingleExtractedSignature(
  pdfBytes: Buffer,
  fullState: ParsedPdfState,
  sig: ExtractedSigDict,
  trustStore: IsraeliTrustStore,
  hasDssLtv: boolean,
  dss: PdfDssMaterial,
  hasTrailingGarbage: boolean,
  totalSigs: number,
  opts?: { requireElectronicLegend?: boolean }
): SignatureVerificationResult {
  const verifiedFileSha256Hex = crypto.createHash('sha256').update(pdfBytes).digest('hex');

  const baseFail = (
    status: SupplierSigVerifyStatus,
    verdict: SignatureVerdict,
    reason: string,
    partial?: Partial<SignatureVerificationResult>,
    evOverrides?: Record<string, unknown>
  ): SignatureVerificationResult => {
    const certSubject = partial?.certSubjectVatId ? `VAT=${partial.certSubjectVatId}` : null;
    const certIssuer = partial?.certIssuerDn ?? null;
    const evidenceJson: Record<string, unknown> = {
      status,
      verdict,
      reason,
      verifiedFileSha256Hex,
      caPinSha256: null,
      tsaTimeIso: partial?.authenticatedSigningTimeIso ?? null,
      cmsDigestHex: null,
      certSubject,
      certIssuer,
      hasSignature: status !== 'UNSIGNED',
      byteRangeHashValid: status !== 'TAMPERED_HASH' && status !== 'UNSIGNED',
      revoked: status === 'REVOKED_CERT',
      tsaTimeWithinCertValidity: status !== 'EXPIRED_CERT' && status !== 'TAMPERED_HASH' && status !== 'UNSIGNED',
      caChainValid: false,
      tsaSignatureValid: false,
      isQualifiedQcStatement: partial?.derivedLevel === 'CERTIFIED_PADES',
      hasScannedWatermark: false,
      ...evOverrides,
    };
    return {
      valid: false,
      status,
      verdict,
      reason,
      derivedLevel: null,
      certSerialNumber: null,
      certSubjectVatId: null,
      certIssuerDn: null,
      policyOid: null,
      qcStatements: [],
      authenticatedSigningTimeIso: null,
      tsaCertSerial: null,
      hasDssLtv,
      hasElectronicLegend: false,
      hasDocumentLabel: false,
      missingLegend: false,
      documentLabel: null,
      signaturesCount: totalSigs,
      evidenceJson,
      ...partial,
    };
  };

  // 1. /ByteRange must cover the whole revision except exactly this signature's /Contents hex string.
  const [b0, b1, b2, b3] = sig.byteRange;
  const gapIsContents =
    b1 > 0 &&
    b2 > b1 &&
    pdfBytes[b1] === 0x3c &&
    pdfBytes[b2 - 1] === 0x3e &&
    pdfBytes.subarray(b1 + 1, b2 - 1).toString('latin1').replace(/\s+/g, '') === sig.contentsHex;
  if (b0 !== 0 || b1 <= 0 || b2 <= b1 || b3 <= 0 || b2 + b3 > pdfBytes.length || !gapIsContents) {
    return baseFail('TAMPERED_HASH', 'TAMPERED', 'PDF /ByteRange is malformed, out of bounds, or does not exclude exactly the /Contents value');
  }
  if (hasTrailingGarbage) {
    return baseFail('TAMPERED_HASH', 'TAMPERED', 'Bytes were appended after the final %%EOF');
  }
  const postSigProblem = checkModificationsAfterSignature(pdfBytes, fullState, sig.sigRevisionEnd);
  if (postSigProblem) {
    return baseFail('TAMPERED_HASH', 'TAMPERED', `Unauthorized change after signing: ${postSigProblem}`);
  }
  if (sig.subFilter !== 'ETSI.CAdES.detached' && sig.subFilter !== 'adbe.pkcs7.detached') {
    return baseFail('INVALID_SIGNATURE', 'INVALID', `Unsupported /SubFilter '${sig.subFilter ?? 'none'}' (expected ETSI.CAdES.detached)`);
  }

  // 2. Parse the RFC 5652 SignedData from /Contents (zero padding after the DER is ignored).
  let cms: pki.ParsedCmsSignedData;
  let cmsDer: Buffer;
  try {
    const contentsRaw = Buffer.from(sig.contentsHex, 'hex');
    cmsDer = contentsRaw.subarray(0, pki.firstDerElementLength(contentsRaw));
    if (contentsRaw.subarray(cmsDer.length).some((b) => b !== 0)) throw new Error('non-zero bytes after the CMS DER');
    cms = pki.parseCmsSignedData(cmsDer);
    if (cms.signerInfos.length !== 1) throw new Error(`expected exactly 1 SignerInfo, found ${cms.signerInfos.length}`);
    if (cms.eContent !== null) throw new Error('PAdES requires detached content (eContent must be absent)');
  } catch (err) {
    return baseFail(
      'INVALID_SIGNATURE',
      'INVALID',
      `Malformed CMS SignedData in /Contents: ${err instanceof Error ? err.message : String(err)}`
    );
  }
  const cmsDigestHex = crypto.createHash('sha256').update(cmsDer).digest('hex');
  const si = cms.signerInfos[0]!;

  // 3. messageDigest vs SHA-x over the exact /ByteRange slices.
  const hashName = pki.digestNameFor(si.digestAlgOid);
  const signedMd = pki.signedMessageDigest(si);
  if (!hashName || !signedMd) {
    return baseFail('INVALID_SIGNATURE', 'INVALID', 'SignerInfo lacks a supported digestAlgorithm or messageDigest attribute', undefined, { cmsDigestHex });
  }
  const actualByteRangeHash = crypto
    .createHash(hashName)
    .update(pdfBytes.subarray(b0, b0 + b1))
    .update(pdfBytes.subarray(b2, b2 + b3))
    .digest();
  if (!actualByteRangeHash.equals(signedMd)) {
    return baseFail(
      'TAMPERED_HASH',
      'TAMPERED',
      'Recomputed digest over /ByteRange slices does not match signed messageDigest (PDF tampered)',
      undefined,
      { cmsDigestHex }
    );
  }
  if (pki.signedContentType(si) !== pki.OID_ID_DATA || cms.eContentType !== pki.OID_ID_DATA) {
    return baseFail('INVALID_SIGNATURE', 'INVALID', 'CMS contentType must be id-data for PAdES', undefined, { cmsDigestHex });
  }

  // 4. Signer certificate (RFC 5280) located by sid among CMS certificates.
  const leaf = pki.findSignerCertificate(si, cms.certificates);
  if (!leaf) {
    return baseFail('INVALID_SIGNATURE', 'INVALID', 'Signer certificate identified by SignerInfo.sid is not embedded in the CMS', undefined, { cmsDigestHex });
  }
  const certSubjectVatId = subjectVatIdOf(leaf);
  const certIdentity: Partial<SignatureVerificationResult> = {
    certSerialNumber: leaf.serialString,
    certSubjectVatId,
    certIssuerDn: leaf.issuerDn,
  };
  const ess = pki.essSigningCertificateMatches(si, leaf.der);
  if (!ess.present || !ess.matches) {
    return baseFail(
      'INVALID_SIGNATURE',
      'INVALID',
      ess.present
        ? 'ESS signingCertificate(V2) does not match the signer certificate'
        : 'ESS signingCertificate(V2) signed attribute is missing (CAdES-BES requires it)',
      certIdentity,
      { cmsDigestHex }
    );
  }
  if (leaf.isCa || leaf.unhandledCriticalExtensions.length > 0) {
    return baseFail(
      'INVALID_SIGNATURE',
      'INVALID',
      leaf.isCa ? 'Signer certificate is a CA certificate' : `Signer certificate has unsupported critical extensions ${leaf.unhandledCriticalExtensions.join(',')}`,
      certIdentity,
      { cmsDigestHex }
    );
  }
  if (leaf.keyUsage && !leaf.keyUsage.has('digitalSignature') && !leaf.keyUsage.has('nonRepudiation')) {
    return baseFail('INVALID_SIGNATURE', 'INVALID', 'Signer certificate keyUsage permits neither digitalSignature nor nonRepudiation', certIdentity, { cmsDigestHex });
  }

  // 5. Signature over the signedAttrs DER with the certificate key.
  const sigCheck = pki.verifyCmsSignerSignature(cms, leaf);
  if (!sigCheck.ok) {
    return baseFail('INVALID_SIGNATURE', 'INVALID', `Signer signature failed verification: ${sigCheck.reason}`, certIdentity, { cmsDigestHex });
  }

  // 6. RFC 3161 signature time-stamp (unsigned attribute) — trusted by TSA certificate SPKI, never by serial/DN.
  const tstAttr = si.unsignedAttrs.get(pki.OID_ATTR_SIGNATURE_TIMESTAMP_TOKEN)?.[0];
  if (!tstAttr) {
    return baseFail('INVALID_SIGNATURE', 'INVALID', 'Missing RFC 3161 id-aa-signatureTimeStampToken (PAdES-B-T and above)', certIdentity, { cmsDigestHex });
  }
  let tst: pki.ParsedTimeStampToken;
  try {
    tst = pki.parseTimeStampToken(
      pki.toBuffer((tstAttr as unknown as { valueBeforeDecodeView: Uint8Array }).valueBeforeDecodeView)
    );
  } catch (err) {
    return baseFail('INVALID_SIGNATURE', 'INVALID', `Malformed RFC 3161 token: ${err instanceof Error ? err.message : String(err)}`, certIdentity, { cmsDigestHex });
  }
  const tsaPool = [...tst.signedData.certificates, ...cms.certificates, ...dss.certDers];
  const tsaCert = pki.findSignerCertificate(tst.signedData.signerInfos[0]!, tsaPool);
  const tsaRoot = tsaCert
    ? trustStore.trustedTsaRoots.find((t) => {
        try {
          return computePublicKeySpkiSha256Hex(t.tsaPublicKeyPem) === tsaCert.spkiSha256Hex;
        } catch {
          return false;
        }
      })
    : undefined;
  if (!tsaCert || !tsaRoot) {
    return baseFail(
      'INVALID_SIGNATURE',
      'INVALID',
      `RFC 3161 TSA certificate${tsaCert ? ` SPKI ${tsaCert.spkiSha256Hex}` : ''} is not a trusted (SPKI-pinned) TSA`,
      certIdentity,
      { cmsDigestHex }
    );
  }
  const tsaEkuOk =
    tsaCert.extKeyUsageCritical &&
    tsaCert.extKeyUsage !== null &&
    tsaCert.extKeyUsage.length === 1 &&
    tsaCert.extKeyUsage[0] === pki.OID_EKU_TIMESTAMPING;
  const tsaSig = pki.verifyCmsSignerSignature(tst.signedData, tsaCert);
  const tsaEss = pki.essSigningCertificateMatches(tst.signedData.signerInfos[0]!, tsaCert.der);
  const tsaTimeOk = tst.genTime >= tsaCert.notBefore && tst.genTime <= tsaCert.notAfter;
  const imprintHash = pki.digestNameFor(tst.messageImprintAlgOid);
  const imprintOk = Boolean(imprintHash) && tst.messageImprint.equals(crypto.createHash(imprintHash!).update(si.signature).digest());
  if (!tsaEkuOk || !tsaSig.ok || !tsaEss.matches || !tsaTimeOk || !imprintOk) {
    const why = !tsaEkuOk
      ? 'TSA certificate lacks a critical, sole id-kp-timeStamping EKU'
      : !tsaSig.ok
        ? `TSA token signature invalid (${tsaSig.reason})`
        : !tsaEss.matches
          ? 'TSA token ESS signingCertificate does not match the TSA certificate'
          : !tsaTimeOk
            ? 'TSA genTime is outside the TSA certificate validity'
            : 'RFC 3161 messageImprint does not match the hash of the signature value';
    return baseFail('INVALID_SIGNATURE', 'INVALID', why, { ...certIdentity, tsaCertSerial: tsaRoot.tsaCertSerial }, { cmsDigestHex });
  }
  // REG-03 R15: a pinned TSA whose certificate is revoked must NOT authenticate the signing time.
  // Checked against the trust-store revocation list and any CA-signed OCSP/CRL evidence carried in CMS/DSS.
  const tsaListedRevoked = Boolean(
    trustStore.revokedSerials?.has(tsaCert.serialString) ||
      trustStore.revokedSerials?.has(tsaCert.serialHex) ||
      trustStore.revokedSerials?.has(tsaRoot.tsaCertSerial)
  );
  let tsaEvidenceRevoked = false;
  {
    const tsaOcsp: Buffer[] = [...dss.ocspDers];
    const tsaCrl: Buffer[] = [...dss.crlDers];
    for (const root of trustStore.trustedCaRoots) {
      let key: crypto.KeyObject;
      try {
        key = crypto.createPublicKey(root.publicKeyPem);
      } catch {
        continue;
      }
      if (!tsaCert.x509.verify(key)) continue;
      const r = evaluateRevocation(tsaCert, key, tst.genTime, tsaOcsp, tsaCrl);
      if (r.revoked) tsaEvidenceRevoked = true;
    }
  }
  if (tsaListedRevoked || tsaEvidenceRevoked) {
    return baseFail(
      'REVOKED_CERT',
      'REVOKED',
      `RFC 3161 TSA certificate serial ${tsaCert.serialString} is revoked per ${tsaListedRevoked ? 'trust store revocation list' : 'CA-signed OCSP/CRL evidence'}`,
      { ...certIdentity, tsaCertSerial: tsaRoot.tsaCertSerial },
      { cmsDigestHex }
    );
  }
  const authenticatedSigningTimeIso = tst.genTime.toISOString();
  const tsaCertSerial = tsaRoot.tsaCertSerial;

  // 7. Certificate path: leaf -> embedded intermediates -> trusted CA root key (at the authenticated time).
  const pool: pki.ParsedX509Certificate[] = [];
  for (const d of [...cms.certificates, ...dss.certDers]) {
    try {
      pool.push(pki.parseX509Certificate(d));
    } catch {
      // ignore unparseable extra certificates
    }
  }
  const chain = buildChainToTrustedRoot(leaf, pool, trustStore.trustedCaRoots, tst.genTime);
  if (!chain) {
    return baseFail(
      'INVALID_SIGNATURE',
      'INVALID',
      `Certificate issuer '${leaf.issuerDn}' does not chain to a trusted Israeli Registered CA root key`,
      { ...certIdentity, authenticatedSigningTimeIso, tsaCertSerial },
      { cmsDigestHex }
    );
  }
  const matchedCaRoot = chain.root;

  // Derive CERTIFIED_PADES vs SECURE_PADES strictly from the CA-signed certificate extensions.
  const qcStatements = qcStatementNamesFromOids(leaf.qcStatementOids);
  const qualifiedPolicy = leaf.policyOids.find((o) => matchedCaRoot.qualifiedPolicyOids.includes(o));
  const policyOid = qualifiedPolicy ?? leaf.policyOids[0] ?? null;
  const derivedLevel: SignatureLevel =
    qualifiedPolicy && qcStatements.includes(ETSI_QC_COMPLIANCE) && qcStatements.includes(ETSI_QC_SSCD)
      ? 'CERTIFIED_PADES'
      : 'SECURE_PADES';
  const identity: Partial<SignatureVerificationResult> = {
    ...certIdentity,
    derivedLevel,
    policyOid,
    qcStatements,
    authenticatedSigningTimeIso,
    tsaCertSerial,
  };

  // 8. Authoritative time (TSA genTime) must lie inside the signer certificate validity.
  if (tst.genTime < leaf.notBefore || tst.genTime > leaf.notAfter) {
    return baseFail(
      'EXPIRED_CERT',
      'EXPIRED',
      `Authenticated RFC 3161 signing time (${authenticatedSigningTimeIso}) is outside certificate validity [${leaf.notBefore.toISOString()}, ${leaf.notAfter.toISOString()}]`,
      identity,
      { cmsDigestHex }
    );
  }

  // 9. Revocation: OCSP / CRL from the CMS (revocationValues, crls, Adobe archival) and /DSS, verified by issuer key.
  const ocspDers: Buffer[] = [...dss.ocspDers];
  const crlDers: Buffer[] = [...cms.crls, ...dss.crlDers];
  const revVals = si.unsignedAttrs.get(pki.OID_ATTR_REVOCATION_VALUES)?.[0];
  if (revVals) {
    const r = pki.extractRevocationValues(revVals, 'CADES');
    ocspDers.push(...r.ocspDers);
    crlDers.push(...r.crlDers);
  }
  const adobe = si.signedAttrs.get(pki.OID_ATTR_ADBE_REVOCATION_INFO_ARCHIVAL)?.[0];
  if (adobe) {
    const r = pki.extractRevocationValues(adobe, 'ADOBE');
    ocspDers.push(...r.ocspDers);
    crlDers.push(...r.crlDers);
  }
  const revocation = evaluateRevocation(leaf, chain.issuerPublicKey, tst.genTime, ocspDers, crlDers);
  const listedRevoked = Boolean(
    trustStore.revokedSerials?.has(leaf.serialString) || trustStore.revokedSerials?.has(leaf.serialHex)
  );
  if (listedRevoked || revocation.revoked) {
    return baseFail(
      'REVOKED_CERT',
      'REVOKED',
      `Certificate serial ${leaf.serialString} is revoked per ${listedRevoked ? 'trust store revocation list' : revocation.sources.join(', ')}`,
      identity,
      { cmsDigestHex }
    );
  }
  if (!revocation.goodEvidence) {
    return baseFail(
      'INVALID_SIGNATURE',
      'INVALID',
      'No OCSP response or CRL signed by the issuing CA covers the signer certificate at the authenticated signing time',
      identity,
      { cmsDigestHex }
    );
  }

  // 10. PAdES-B-LT /DSS presence.
  if (!hasDssLtv) {
    return baseFail('INVALID_SIGNATURE', 'INVALID', 'Missing PAdES-B-LT /DSS dictionary with DER /Certs and /OCSPs or /CRLs', identity, { cmsDigestHex });
  }

  // 11. Mandatory visible legends inside the signed revision's page content streams.
  const meta = readIlPadesMeta(si);
  const signedLabel = (meta?.documentLabel ?? null) as 'מקור' | 'העתק' | 'מסמך סרוק' | null;
  const signedRevisionBytes = pdfBytes.subarray(0, sig.sigRevisionEnd);
  const pageTexts = extractPerPageVisibleTexts(signedRevisionBytes);
  const combinedSignedText = pageTexts.join('\n');
  const hasElectronicLegend = combinedSignedText.includes('מסמך ממוחשב');
  const hasOriginalOrCopy = combinedSignedText.includes('מקור') || combinedSignedText.includes('העתק');
  const hasScannedOnEveryPage = pageTexts.length > 0 && pageTexts.every((t) => t.includes('מסמך סרוק'));

  const isScannedDoc = signedLabel === 'מסמך סרוק' && opts?.requireElectronicLegend !== true;
  const isOriginalOrCopyAttr = signedLabel === 'מקור' || signedLabel === 'העתק';
  const matchesSignedDocumentLabel = isOriginalOrCopyAttr ? combinedSignedText.includes(signedLabel!) : hasOriginalOrCopy;
  const visibleLabelMismatch = !isScannedDoc && isOriginalOrCopyAttr && hasOriginalOrCopy && !matchesSignedDocumentLabel;

  const hasDocumentLabel = isScannedDoc ? hasScannedOnEveryPage : matchesSignedDocumentLabel;
  const legendOk = isScannedDoc ? hasScannedOnEveryPage : hasElectronicLegend && matchesSignedDocumentLabel;

  if (!legendOk) {
    const failureReason = isScannedDoc
      ? 'Missing visible "מסמך סרוק" stamp on every signed PDF page content stream'
      : visibleLabelMismatch
        ? `VISIBLE_LABEL_MISMATCH_WITH_SIGNED_ATTRS: Signed CMS attribute documentLabel="${signedLabel}" does not match visible signed PDF page text`
        : 'Missing mandatory "מסמך ממוחשב" and/or matching "מקור"/"העתק" label inside signed /ByteRange PDF content stream';
    return baseFail(
      'INVALID_SIGNATURE',
      'INVALID',
      failureReason,
      { ...identity, hasElectronicLegend, hasDocumentLabel, missingLegend: true, documentLabel: signedLabel },
      { cmsDigestHex }
    );
  }

  const finalStatus: SupplierSigVerifyStatus = derivedLevel === 'CERTIFIED_PADES' ? 'VALID_QUALIFIED' : 'VALID_SECURE';
  // Pin evidence is derived from the key that actually verified the chain, never from a stored label.
  const caPinSha256 = computePublicKeySpkiSha256Hex(matchedCaRoot.publicKeyPem);

  return {
    valid: true,
    status: finalStatus,
    verdict: 'VALID',
    reason:
      'RFC 5652 CMS over exact /ByteRange, RFC 5280 chain to trusted Israeli CA, policy/QCStatements, SPKI-trusted RFC 3161 time, OCSP/CRL, /DSS, and signed content legends verified',
    derivedLevel,
    certSerialNumber: leaf.serialString,
    certSubjectVatId,
    certIssuerDn: leaf.issuerDn,
    policyOid,
    qcStatements,
    authenticatedSigningTimeIso,
    tsaCertSerial,
    hasDssLtv,
    hasElectronicLegend,
    hasDocumentLabel,
    missingLegend: false,
    documentLabel: signedLabel,
    signaturesCount: totalSigs,
    evidenceJson: {
      status: finalStatus,
      verdict: 'VALID',
      derivedLevel,
      verifiedFileSha256Hex,
      caPinSha256,
      tsaTimeIso: authenticatedSigningTimeIso,
      cmsDigestHex,
      certSubject: `VAT=${certSubjectVatId}`,
      certIssuer: leaf.issuerDn,
      hasSignature: true,
      byteRangeHashValid: true,
      revoked: false,
      tsaTimeWithinCertValidity: true,
      caChainValid: true,
      tsaSignatureValid: true,
      isQualifiedQcStatement: derivedLevel === 'CERTIFIED_PADES',
      hasScannedWatermark: hasScannedOnEveryPage,
      certSerialNumber: leaf.serialString,
      certSubjectVatId,
      certIssuerDn: leaf.issuerDn,
      policyOid,
      qcStatements,
      authenticatedSigningTimeIso,
      tsaCertSerial,
      tsaSpkiSha256: tsaCert.spkiSha256Hex,
      tsaSerialNumber: tst.serialHex,
      revocationSources: revocation.sources,
      byteRange: sig.byteRange,
      byteRangeSha256Hex: actualByteRangeHash.toString('hex'),
      hasDssLtv,
      hasElectronicLegend,
      hasDocumentLabel,
    },
  };
}

/** Verifies EVERY chained incremental PAdES signature revision embedded in `signedPdfBytes`. */
export function verifyAllPdfSignatures(
  signedPdfBytes: Buffer,
  trustStoreInput: IsraeliTrustStore | IsraeliCaTrustAnchor,
  opts?: { requireElectronicLegend?: boolean; tenantEnvironment?: 'LIVE' | 'SANDBOX' }
): SignatureVerificationResult[] {
  const trustStore = normalizeTrustStore(trustStoreInput, opts?.tenantEnvironment);
  const { state, sigs, hasDssLtv, dss, hasTrailingGarbage } = extractAllSignaturesFromPdf(signedPdfBytes);
  if (sigs.length === 0 || !state) return [];
  return sigs.map((sig) =>
    verifySingleExtractedSignature(signedPdfBytes, state, sig, trustStore, hasDssLtv, dss, hasTrailingGarbage, sigs.length, opts)
  );
}

/**
 * Zero-Trust Incremental PDF Signature Verifier (REG-03 P0/P1):
 * Parses `/ByteRange`, `/Contents` (RFC 5652), and `/DSS` DIRECTLY from `signedPdfBytes`.
 * Accepts NO caller-supplied clock — signing time is authenticated EXCLUSIVELY via the verified RFC 3161 token
 * (`TSTInfo.genTime`), and `CERTIFIED_PADES` is derived EXCLUSIVELY from the CA-verified certificate's
 * certificatePolicies + qcStatements extensions.
 * Rejects synthetic test CAs whenever `tenantEnvironment === 'LIVE' || NODE_ENV === 'production'`.
 * Without `signatureIndex`, a valid last signature is reported only if every earlier signature is also valid;
 * otherwise the first failing earlier signature is returned.
 */
export function verifySignedPdf(
  signedPdfBytes: Buffer,
  trustStore: IsraeliTrustStore | IsraeliCaTrustAnchor,
  opts?: {
    requireElectronicLegend?: boolean;
    signatureIndex?: number;
    tenantEnvironment?: 'LIVE' | 'SANDBOX';
  }
): SignatureVerificationResult {
  const store = normalizeTrustStore(trustStore, opts?.tenantEnvironment);
  const { state, sigs, hasDssLtv, dss, hasTrailingGarbage } = extractAllSignaturesFromPdf(signedPdfBytes);

  if (sigs.length === 0 || !state) {
    const unsignedSha256Hex = crypto.createHash('sha256').update(signedPdfBytes).digest('hex');
    return {
      valid: false,
      status: 'UNSIGNED',
      verdict: 'UNSIGNED',
      reason: 'No embedded PAdES /Sig signature dictionary present in PDF',
      derivedLevel: null,
      certSerialNumber: null,
      certSubjectVatId: null,
      certIssuerDn: null,
      policyOid: null,
      qcStatements: [],
      authenticatedSigningTimeIso: null,
      tsaCertSerial: null,
      hasDssLtv: false,
      hasElectronicLegend: false,
      hasDocumentLabel: false,
      missingLegend: false,
      documentLabel: null,
      signaturesCount: 0,
      evidenceJson: {
        status: 'UNSIGNED',
        verdict: 'UNSIGNED',
        verifiedFileSha256Hex: unsignedSha256Hex,
        caPinSha256: null,
        tsaTimeIso: null,
        cmsDigestHex: null,
        certSubject: null,
        certIssuer: null,
        hasSignature: false,
        byteRangeHashValid: false,
        revoked: false,
        tsaTimeWithinCertValidity: false,
        caChainValid: false,
        tsaSignatureValid: false,
        isQualifiedQcStatement: false,
        hasScannedWatermark: false,
      },
    };
  }

  const allResults = sigs.map((sig) =>
    verifySingleExtractedSignature(signedPdfBytes, state, sig, store, hasDssLtv, dss, hasTrailingGarbage, sigs.length, opts)
  );

  const targetIdx = opts?.signatureIndex ?? allResults.length - 1;
  const target = allResults[targetIdx];
  if (!target) {
    return {
      valid: false,
      status: 'INVALID_SIGNATURE',
      verdict: 'INVALID',
      reason: `Signature index ${targetIdx} out of range (found ${allResults.length})`,
      derivedLevel: null,
      certSerialNumber: null,
      certSubjectVatId: null,
      certIssuerDn: null,
      policyOid: null,
      qcStatements: [],
      authenticatedSigningTimeIso: null,
      tsaCertSerial: null,
      hasDssLtv,
      hasElectronicLegend: false,
      hasDocumentLabel: false,
      missingLegend: false,
      documentLabel: null,
      signaturesCount: allResults.length,
      evidenceJson: { status: 'INVALID_SIGNATURE', verdict: 'INVALID' },
    };
  }

  // Whole-chain view (default): an invalid earlier signature makes the document invalid.
  if (opts?.signatureIndex === undefined && target.valid) {
    const failedPrior = allResults.slice(0, -1).find((r) => !r.valid);
    if (failedPrior) return failedPrior;
  }

  return target;
}


/**
 * REG-03 s.25(g2) Trusted Verifier -> PostgreSQL Recorder Bridge:
 * Cryptographically verifies `pdfBytes` against `trustStore` via `verifySignedPdf()` and records
 * the resulting file-hash-bound cryptographic evidence (`verifiedFileSha256Hex === sha256(pdfBytes)`,
 * `caPinSha256`, `tsaTimeIso`, `cmsDigestHex`) directly via `ledger.record_ap_inbox_signature_verification()`.
 */
export async function verifyAndRecordApInboxSignature(
  verifierClient: Client,
  params: {
    tenantId: string;
    apInboxFileId: string;
    pdfBytes: Buffer;
    trustStore: IsraeliTrustStore | IsraeliCaTrustAnchor;
    actorUserId: string;
    requireElectronicLegend?: boolean;
    tenantEnvironment?: 'LIVE' | 'SANDBOX';
  }
): Promise<{
  dbStatus: string;
  verification: SignatureVerificationResult;
  verifiedFileSha256Hex: string;
}> {
  if (!Buffer.isBuffer(params.pdfBytes) || params.pdfBytes.length === 0) {
    throw new Error('AP_INBOX_PDF_BYTES_REQUIRED: Must provide non-empty received file bytes');
  }

  // REG-03 Gap #9: Query authoritative tenant environment directly from PostgreSQL
  // so synthetic test CAs are ALWAYS rejected for LIVE tenants even when NODE_ENV !== 'production'!
  const tenantEnvRes = await verifierClient.query<{ environment: 'LIVE' | 'SANDBOX' }>(
    `SELECT environment FROM ledger.tenants WHERE id = $1 LIMIT 1`,
    [params.tenantId]
  );
  const dbTenantEnv = tenantEnvRes.rows[0]?.environment;
  const effectiveTenantEnv: 'LIVE' | 'SANDBOX' | undefined =
    dbTenantEnv === 'LIVE' || params.tenantEnvironment === 'LIVE'
      ? 'LIVE'
      : dbTenantEnv ?? params.tenantEnvironment;

  const verifiedFileSha256Hex = crypto.createHash('sha256').update(params.pdfBytes).digest('hex');
  const verification = verifySignedPdf(params.pdfBytes, params.trustStore, {
    requireElectronicLegend: params.requireElectronicLegend,
    tenantEnvironment: effectiveTenantEnv,
  });

  const evidencePayload: Record<string, unknown> = {
    ...verification.evidenceJson,
    verifiedFileSha256Hex,
  };

  const res = await verifierClient.query<{ status: string }>(
    `SELECT ledger.record_ap_inbox_signature_verification($1, $2, $3::jsonb, $4) AS status`,
    [params.tenantId, params.apInboxFileId, JSON.stringify(evidencePayload), params.actorUserId]
  );

  return {
    dbStatus: res.rows[0]!.status,
    verification: {
      ...verification,
      evidenceJson: evidencePayload,
    },
    verifiedFileSha256Hex,
  };
}

// ----------------------------------------------------------------------------
// REG-04 Annexes F & G: Visible 'מסמך סרוק' + Faithful Image Render + WORM Lock + Dual PAdES
// ----------------------------------------------------------------------------

export type WormStorageProviderKind =
  | 'AWS_S3_IL_CENTRAL_1'
  | 'GCP_GCS_ME_WEST1'
  | 'AZURE_IMMUTABLE_ISRAELCENTRAL'
  | 'SANDBOX_LOCAL_TEST';

export type WormIsraeliRegion = 'il-central-1' | 'me-west1' | 'israelcentral';

export interface WormProviderReadbackTransport {
  getObjectWithLock(req: {
    bucket: string;
    key: string;
    versionId?: string;
  }): Promise<{
    body: Buffer;
    objectLockMode?: string;
    retainUntilIso?: string;
    etag?: string;
    versionId?: string;
    providerRequestId?: string;
  } | null>;
}

export interface WormProviderProofInput {
  provider: Exclude<WormStorageProviderKind, 'SANDBOX_LOCAL_TEST'>;
  providerRegionIl: WormIsraeliRegion;
  versionId: string;
  providerRequestId: string;
  objectLockMode: 'COMPLIANCE' | 'GOVERNANCE';
  retainUntilDate: string;
  readbackSha256Hex: string;
  etag?: string;
}

export interface WormObjectLockConfirmation {
  wormStorageUri: string;
  watermarkedSha256Hex: string;
  retainUntilDate: string;
  lockMode: 'COMPLIANCE' | 'GOVERNANCE';
  objectLockMode: 'COMPLIANCE' | 'GOVERNANCE';
  objectLockActive: boolean;
  provider: WormStorageProviderKind;
  providerRegionIl?: WormIsraeliRegion;
  providerVerified: boolean;
  readbackVerified: boolean;
  readbackSha256Hex?: string;
  versionId: string;
  providerRequestId: string;
  etag?: string;
  confirmedAtIso: string;
  confirmationDigestHex: string;
  confirmationHmacHex?: string;
}

/**
 * Production AWS SigV4 readback transport pinned to `?versionId=...`, fail-closed Israeli provider
 * endpoint allow-list, and exact Israeli cloud region for REG-04 Annex F/G WORM verification.
 */
export function createProductionSigV4WormReadbackTransport(params: {
  provider: Exclude<WormStorageProviderKind, 'SANDBOX_LOCAL_TEST'>;
  regionIl: WormIsraeliRegion;
  endpointUrl: string;
  credentials: SigV4Credentials;
}): WormProviderReadbackTransport {
  const expectedRegion = WORM_PROVIDER_EXPECTED_REGION[params.provider];
  if (!expectedRegion || expectedRegion !== params.regionIl) {
    throw new Error(
      `ANNEX_G_WORM_PROVIDER_REGION_MISMATCH: Provider '${String(params.provider)}' requires Israeli region '${expectedRegion ?? 'UNKNOWN'}' (got '${String(params.regionIl)}')`
    );
  }
  const validatedEndpoint = validateIsraeliWormEndpoint({
    provider: params.provider,
    regionIl: expectedRegion,
    endpointUrl: params.endpointUrl,
  });
  if (params.credentials.region !== expectedRegion) {
    throw new Error(
      `ANNEX_G_WORM_SIGV4_REGION_MISMATCH: SigV4 credentials.region ('${params.credentials.region}') must equal Israeli region '${expectedRegion}'`
    );
  }
  const s3 = buildProductionSigV4S3Transport(
    validatedEndpoint.endpointUrl,
    { mode: 'SIGV4', credentials: params.credentials },
    { requireSigV4: true, expectedRegionIl: expectedRegion, provider: params.provider }
  );
  return {
    async getObjectWithLock(req) {
      const versionId = req.versionId?.trim();
      if (!versionId) {
        throw new Error('ANNEX_G_WORM_VERSION_ID_REQUIRED: SigV4 WORM readback requires an explicit versionId');
      }
      const res = await s3.getObjectWithLock({
        bucket: req.bucket,
        key: req.key,
        versionId,
      });
      if (!res) return null;
      return {
        body: res.body,
        objectLockMode: res.objectLockMode,
        retainUntilIso: res.retainUntilIso,
        versionId: res.versionId,
        providerRequestId: res.requestId,
        etag: res.etag,
      };
    },
  };
}

/**
 * Verifies that `wormStorageUri` strictly matches the exact `(provider, providerRegionIl, bucket, key)`
 * coordinates read back from cloud storage (prevents sealing a different URI than the object actually verified).
 */
export function assertWormStorageUriMatchesReadbackCoordinates(params: {
  provider: Exclude<WormStorageProviderKind, 'SANDBOX_LOCAL_TEST'>;
  providerRegionIl: WormIsraeliRegion;
  bucket: string;
  key: string;
  wormStorageUri: string;
}): string {
  const expectedRegion = WORM_PROVIDER_EXPECTED_REGION[params.provider];
  if (!expectedRegion || expectedRegion !== params.providerRegionIl) {
    throw new Error(
      `ANNEX_G_WORM_PROVIDER_REGION_MISMATCH: Provider '${String(params.provider)}' requires Israeli region '${expectedRegion ?? 'UNKNOWN'}' (got '${String(params.providerRegionIl)}')`
    );
  }
  const bucket = params.bucket.trim();
  const key = params.key.trim();
  const uri = params.wormStorageUri.trim();
  if (
    !bucket ||
    !/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/i.test(bucket) ||
    !key ||
    key.startsWith('/') ||
    key.includes('..') ||
    key.includes('?') ||
    key.includes('#')
  ) {
    throw new Error(
      `ANNEX_G_WORM_URI_MISMATCH: Invalid readback bucket/key coordinates ('${params.bucket}', '${params.key}')`
    );
  }
  let matched = false;
  if (params.provider === 'AWS_S3_IL_CENTRAL_1') {
    const allowed = new Set([
      `s3://${bucket}/${key}`,
      `https://${bucket}.s3.il-central-1.amazonaws.com/${key}`,
      `https://s3.il-central-1.amazonaws.com/${bucket}/${key}`,
    ]);
    matched = allowed.has(uri);
  } else if (params.provider === 'GCP_GCS_ME_WEST1') {
    const allowed = new Set([
      `gs://${bucket}/${key}`,
      `https://storage.googleapis.com/${bucket}/${key}`,
    ]);
    matched = allowed.has(uri);
  } else if (params.provider === 'AZURE_IMMUTABLE_ISRAELCENTRAL') {
    const m = /^https:\/\/([a-z0-9]{3,24})\.blob\.core\.windows\.net\/(.+)$/i.exec(uri);
    matched = Boolean(m && m[2] === `${bucket}/${key}`);
  }
  if (!matched) {
    throw new Error(
      `ANNEX_G_WORM_URI_MISMATCH: wormStorageUri ('${uri}') does not match readback coordinates (provider=${params.provider}, bucket=${bucket}, key=${key})`
    );
  }
  return uri;
}

/**
 * Computes the guard-keyed HMAC-SHA256 proof verified inside PostgreSQL
 * `ledger.record_scanned_archive_migration_check()` for REG-04 Annex G technology-migration fidelity checks.
 */
export function computeMigrationFidelityHmacHex(params: {
  tenantId: string;
  archiveId: string;
  provider: Exclude<WormStorageProviderKind, 'SANDBOX_LOCAL_TEST'>;
  providerRegionIl: WormIsraeliRegion;
  providerRequestId: string;
  lockMode: 'COMPLIANCE';
  migratedWormUri: string;
  migratedVersionId: string;
  recomputedSha256Hex: string;
  retainUntilDate: string;
  hmacKey: Buffer;
}): string {
  if (params.hmacKey.length !== 32) {
    throw new Error('ANNEX_G_WORM_HMAC_KEY_INVALID: hmacKey must be exactly 32 bytes');
  }
  const expectedRegion = WORM_PROVIDER_EXPECTED_REGION[params.provider];
  if (!expectedRegion || expectedRegion !== params.providerRegionIl) {
    throw new Error(
      `ANNEX_G_WORM_PROVIDER_REGION_MISMATCH: Provider '${String(params.provider)}' requires Israeli region '${expectedRegion ?? 'UNKNOWN'}' (got '${String(params.providerRegionIl)}')`
    );
  }
  const normSha = params.recomputedSha256Hex.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(normSha)) {
    throw new Error('ANNEX_G_MIGRATION_HASH_INVALID: recomputedSha256Hex must be 64 lowercase hex characters');
  }
  const canonical = [
    'MIGRATION',
    params.tenantId.trim().toLowerCase(),
    params.archiveId.trim().toLowerCase(),
    params.provider.trim(),
    params.providerRegionIl.trim(),
    params.providerRequestId.trim(),
    params.lockMode.trim().toUpperCase(),
    params.migratedWormUri.trim(),
    params.migratedVersionId.trim(),
    normSha,
    params.retainUntilDate.trim(),
  ].join('|');
  return crypto.createHmac('sha256', params.hmacKey).update(canonical, 'utf8').digest('hex');
}

/**
 * REG-04 Annex G: Performs live readback verification on a technology-migrated scanned archive WORM object,
 * confirms URI↔(bucket,key), COMPLIANCE lock mode, Israeli provider->region pairing, retention floor,
 * and exact byte-for-byte SHA-256 parity against the original `expectedDualSignedSha256Hex`.
 */
export async function verifyAndConfirmMigratedWormArchive(params: {
  tenantId: string;
  archiveId: string;
  provider: Exclude<WormStorageProviderKind, 'SANDBOX_LOCAL_TEST'>;
  providerRegionIl: WormIsraeliRegion;
  bucket: string;
  key: string;
  versionId: string;
  migratedWormUri: string;
  expectedDualSignedSha256Hex: string;
  requiredRetainUntilDate: string;
  transport: WormProviderReadbackTransport;
  hmacKey?: Buffer;
}): Promise<{
  provider: Exclude<WormStorageProviderKind, 'SANDBOX_LOCAL_TEST'>;
  providerRegionIl: WormIsraeliRegion;
  migratedWormUri: string;
  migratedVersionId: string;
  recomputedSha256: Buffer;
  recomputedSha256Hex: string;
  verificationProof: {
    lockMode: 'COMPLIANCE';
    readbackVerified: true;
    readbackSha256Hex: string;
    providerRequestId: string;
    retainUntilDate: string;
    etag?: string;
    migrationHmacHex?: string;
  };
}> {
  const verifiedUri = assertWormStorageUriMatchesReadbackCoordinates({
    provider: params.provider,
    providerRegionIl: params.providerRegionIl,
    bucket: params.bucket,
    key: params.key,
    wormStorageUri: params.migratedWormUri,
  });
  const obj = await params.transport.getObjectWithLock({
    bucket: params.bucket,
    key: params.key,
    versionId: params.versionId,
  });
  if (!obj) {
    throw new Error(
      `ANNEX_G_MIGRATION_READBACK_NOT_FOUND: Migrated WORM object '${verifiedUri}' (version=${params.versionId}) not found`
    );
  }
  const actualBuf = crypto.createHash('sha256').update(obj.body).digest();
  const actualHex = actualBuf.toString('hex');
  const expectedHex = params.expectedDualSignedSha256Hex.trim().toLowerCase();
  if (actualHex !== expectedHex) {
    throw new Error(
      `ANNEX_G_MIGRATION_HASH_MISMATCH: Migrated WORM SHA-256 (${actualHex}) !== original dual_signed_sha256 (${expectedHex})`
    );
  }
  const lockMode = (obj.objectLockMode ?? '').toUpperCase();
  if (lockMode !== 'COMPLIANCE') {
    throw new Error(
      `ANNEX_G_MIGRATION_COMPLIANCE_REQUIRED: Migrated WORM objectLockMode must be COMPLIANCE (got '${obj.objectLockMode ?? 'NONE'}')`
    );
  }
  const retainDate = (obj.retainUntilIso ?? '').slice(0, 10);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(retainDate) || retainDate < params.requiredRetainUntilDate) {
    throw new Error(
      `ANNEX_G_MIGRATION_RETENTION_TOO_SHORT: Migrated WORM retainUntilDate (${retainDate || 'MISSING'}) < required (${params.requiredRetainUntilDate})`
    );
  }
  const resolvedVersionId = obj.versionId ?? params.versionId;
  const providerRequestId = obj.providerRequestId ?? `mig-readback-${obj.etag ?? params.versionId}`;
  const migrationHmacHex = params.hmacKey
    ? computeMigrationFidelityHmacHex({
        tenantId: params.tenantId,
        archiveId: params.archiveId,
        provider: params.provider,
        providerRegionIl: params.providerRegionIl,
        providerRequestId,
        lockMode: 'COMPLIANCE',
        migratedWormUri: verifiedUri,
        migratedVersionId: resolvedVersionId,
        recomputedSha256Hex: actualHex,
        retainUntilDate: retainDate,
        hmacKey: params.hmacKey,
      })
    : undefined;
  return {
    provider: params.provider,
    providerRegionIl: params.providerRegionIl,
    migratedWormUri: verifiedUri,
    migratedVersionId: resolvedVersionId,
    recomputedSha256: actualBuf,
    recomputedSha256Hex: actualHex,
    verificationProof: {
      lockMode: 'COMPLIANCE',
      readbackVerified: true,
      readbackSha256Hex: actualHex,
      providerRequestId,
      retainUntilDate: retainDate,
      etag: obj.etag,
      ...(migrationHmacHex ? { migrationHmacHex } : {}),
    },
  };
}

const WORM_PROVIDER_EXPECTED_REGION: Record<
  Exclude<WormStorageProviderKind, 'SANDBOX_LOCAL_TEST'>,
  WormIsraeliRegion
> = {
  AWS_S3_IL_CENTRAL_1: 'il-central-1',
  GCP_GCS_ME_WEST1: 'me-west1',
  AZURE_IMMUTABLE_ISRAELCENTRAL: 'israelcentral',
};

/**
 * Computes the guard-keyed HMAC-SHA256 proof verified inside PostgreSQL
 * `ledger.record_scanned_document_review()` so LIVE WORM confirmations cannot be self-asserted
 * or mutated across provider, region, request ID, lock mode, readback hash, or confirmation digest.
 */
export function computeWormConfirmationHmacHex(params: {
  tenantId: string;
  archiveId: string;
  provider: Exclude<WormStorageProviderKind, 'SANDBOX_LOCAL_TEST'>;
  providerRegionIl: WormIsraeliRegion;
  providerRequestId: string;
  lockMode: 'COMPLIANCE';
  wormStorageUri: string;
  versionId: string;
  dualSignedSha256Hex: string;
  readbackSha256Hex: string;
  retainUntilDate: string;
  confirmationDigestHex: string;
  hmacKey: Buffer;
}): string {
  if (params.hmacKey.length !== 32) {
    throw new Error('ANNEX_G_WORM_HMAC_KEY_INVALID: hmacKey must be exactly 32 bytes');
  }
  const expectedRegion = WORM_PROVIDER_EXPECTED_REGION[params.provider];
  if (!expectedRegion || expectedRegion !== params.providerRegionIl) {
    throw new Error(
      `ANNEX_G_WORM_PROVIDER_REGION_MISMATCH: Provider '${String(params.provider)}' requires Israeli region '${expectedRegion ?? 'UNKNOWN'}' (got '${String(params.providerRegionIl)}')`
    );
  }
  if (params.lockMode !== 'COMPLIANCE') {
    throw new Error(`ANNEX_G_WORM_COMPLIANCE_REQUIRED: lockMode must be COMPLIANCE (got '${String(params.lockMode)}')`);
  }
  const normDual = params.dualSignedSha256Hex.trim().toLowerCase();
  const normReadback = params.readbackSha256Hex.trim().toLowerCase();
  const normDigest = params.confirmationDigestHex.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(normDual) || normReadback !== normDual) {
    throw new Error('ANNEX_G_WORM_READBACK_HASH_MISMATCH: readbackSha256Hex must match dualSignedSha256Hex (64-hex)');
  }
  if (!/^[0-9a-f]{64}$/.test(normDigest)) {
    throw new Error('ANNEX_G_WORM_DIGEST_INVALID: confirmationDigestHex must be 64 lowercase hex characters');
  }
  const canonical = [
    params.tenantId.trim().toLowerCase(),
    params.archiveId.trim().toLowerCase(),
    params.provider.trim(),
    params.providerRegionIl.trim(),
    params.providerRequestId.trim(),
    params.lockMode.trim().toUpperCase(),
    params.wormStorageUri.trim(),
    params.versionId.trim(),
    normDual,
    normReadback,
    params.retainUntilDate.trim(),
    normDigest,
  ].join('|');
  return crypto.createHmac('sha256', params.hmacKey).update(canonical, 'utf8').digest('hex');
}

/**
 * REG-04 Annex F/G: Authenticates a cloud WORM object via live provider readback (`getObjectWithLock`),
 * hashes the returned object bytes, verifies exact match against `expectedDualSignedSha256Hex`,
 * verifies `COMPLIANCE` Object Lock mode, exact Israeli provider->region pairing, and `retainUntilIso >= requiredRetainUntilDate`.
 */
export async function verifyAndConfirmWormObjectLockFromProvider(params: {
  provider: Exclude<WormStorageProviderKind, 'SANDBOX_LOCAL_TEST'>;
  providerRegionIl: WormIsraeliRegion;
  bucket: string;
  key: string;
  versionId: string;
  wormStorageUri: string;
  expectedDualSignedSha256Hex: string;
  requiredRetainUntilDate: string;
  transport: WormProviderReadbackTransport;
  /** Optional guard-shared 32-byte HMAC key + tenantId/archiveId to seal a DB-verifiable HMAC proof. */
  hmacBinding?: {
    tenantId: string;
    archiveId: string;
    hmacKey: Buffer;
  };
}): Promise<WormObjectLockConfirmation> {
  const expectedRegion = WORM_PROVIDER_EXPECTED_REGION[params.provider];
  if (!expectedRegion || expectedRegion !== params.providerRegionIl) {
    throw new Error(
      `ANNEX_G_WORM_PROVIDER_REGION_MISMATCH: Provider '${String(params.provider)}' requires Israeli region '${expectedRegion ?? 'UNKNOWN'}' (got '${String(params.providerRegionIl)}')`
    );
  }
  // REG-04 Annex G: Bind sealed wormStorageUri strictly to exact readback (provider, bucket, key)!
  const verifiedUri = assertWormStorageUriMatchesReadbackCoordinates({
    provider: params.provider,
    providerRegionIl: params.providerRegionIl,
    bucket: params.bucket,
    key: params.key,
    wormStorageUri: params.wormStorageUri,
  });
  const obj = await params.transport.getObjectWithLock({
    bucket: params.bucket,
    key: params.key,
    versionId: params.versionId,
  });
  if (!obj) {
    throw new Error(
      `ANNEX_G_WORM_READBACK_NOT_FOUND: Cloud WORM object '${verifiedUri}' (version=${params.versionId}) not found on provider readback`
    );
  }
  const actualSha = crypto.createHash('sha256').update(obj.body).digest('hex');
  const expectedSha = params.expectedDualSignedSha256Hex.trim().toLowerCase();
  if (actualSha !== expectedSha) {
    throw new Error(
      `ANNEX_G_WORM_READBACK_HASH_MISMATCH: Provider readback SHA-256 (${actualSha}) !== expected dual-signed PDF SHA-256 (${expectedSha})`
    );
  }
  const lockMode = (obj.objectLockMode ?? '').toUpperCase();
  if (lockMode !== 'COMPLIANCE') {
    throw new Error(
      `ANNEX_G_WORM_COMPLIANCE_REQUIRED: Provider readback objectLockMode must be COMPLIANCE (got '${obj.objectLockMode ?? 'NONE'}')`
    );
  }
  const retainDate = (obj.retainUntilIso ?? '').slice(0, 10);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(retainDate) || retainDate < params.requiredRetainUntilDate) {
    throw new Error(
      `ANNEX_G_WORM_RETENTION_TOO_SHORT: Provider readback retainUntilDate (${retainDate || 'MISSING'}) < required (${params.requiredRetainUntilDate})`
    );
  }
  const resolvedVersionId = obj.versionId ?? params.versionId;
  const confirmation = confirmWormObjectLockFromProvider({
    wormStorageUri: params.wormStorageUri,
    watermarkedSha256Hex: expectedSha,
    providerProof: {
      provider: params.provider,
      providerRegionIl: params.providerRegionIl,
      versionId: resolvedVersionId,
      providerRequestId: obj.providerRequestId ?? `readback-${obj.etag ?? params.versionId}`,
      objectLockMode: 'COMPLIANCE',
      retainUntilDate: retainDate,
      readbackSha256Hex: actualSha,
      etag: obj.etag,
    },
  });
  if (params.hmacBinding) {
    confirmation.confirmationHmacHex = computeWormConfirmationHmacHex({
      tenantId: params.hmacBinding.tenantId,
      archiveId: params.hmacBinding.archiveId,
      provider: params.provider,
      providerRegionIl: params.providerRegionIl,
      providerRequestId: confirmation.providerRequestId!,
      lockMode: 'COMPLIANCE',
      wormStorageUri: confirmation.wormStorageUri,
      versionId: confirmation.versionId!,
      dualSignedSha256Hex: expectedSha,
      readbackSha256Hex: actualSha,
      retainUntilDate: confirmation.retainUntilDate,
      confirmationDigestHex: confirmation.confirmationDigestHex!,
      hmacKey: params.hmacBinding.hmacKey,
    });
  }
  return confirmation;
}

/**
 * REG-04 Annex F/G: Builds an authenticated cloud-provider WORM Object-Lock confirmation bound to
 * `(provider, providerRegionIl, wormStorageUri, versionId, providerRequestId, readbackSha256Hex, retainUntilDate, COMPLIANCE)`.
 * Strictly rejects `file://` URIs, non-Israeli regions, missing readback hash match, and non-COMPLIANCE lock modes.
 */
export function confirmWormObjectLockFromProvider(params: {
  wormStorageUri: string;
  watermarkedSha256Hex: string;
  providerProof: WormProviderProofInput;
}): WormObjectLockConfirmation {
  const uri = params.wormStorageUri.trim();
  if (!/^(?:s3|gs|https):\/\/\S+$/i.test(uri)) {
    throw new Error(
      `ANNEX_G_LOCAL_FILE_WORM_FORBIDDEN_IN_LIVE: Provider-verified WORM requires s3://, gs://, or https:// cloud URI (got '${uri}')`
    );
  }
  const normSha = params.watermarkedSha256Hex.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(normSha)) {
    throw new Error(
      `ANNEX_G_INVALID_WORM_SHA256: watermarkedSha256Hex must be 64 lowercase hex characters`
    );
  }
  const p = params.providerProof;
  if (
    p.provider !== 'AWS_S3_IL_CENTRAL_1' &&
    p.provider !== 'GCP_GCS_ME_WEST1' &&
    p.provider !== 'AZURE_IMMUTABLE_ISRAELCENTRAL'
  ) {
    throw new Error(`ANNEX_G_INVALID_WORM_PROVIDER: '${String(p.provider)}' is not a supported Israeli cloud WORM provider`);
  }
  if (
    p.providerRegionIl !== 'il-central-1' &&
    p.providerRegionIl !== 'me-west1' &&
    p.providerRegionIl !== 'israelcentral'
  ) {
    throw new Error(`ANNEX_G_NON_ISRAEL_WORM_REGION: '${String(p.providerRegionIl)}' is not an approved Israeli cloud region`);
  }
  if (WORM_PROVIDER_EXPECTED_REGION[p.provider] !== p.providerRegionIl) {
    throw new Error(
      `ANNEX_G_WORM_PROVIDER_REGION_MISMATCH: Provider '${p.provider}' requires Israeli region '${WORM_PROVIDER_EXPECTED_REGION[p.provider]}' (got '${p.providerRegionIl}')`
    );
  }
  const uriValidForProvider =
    (p.provider === 'AWS_S3_IL_CENTRAL_1' &&
      (/^s3:\/\/[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]\/[^\s?#]+$/i.test(uri) ||
        /^https:\/\/(?:[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]\.)?s3\.il-central-1\.amazonaws\.com\/[^\s?#]+$/i.test(uri))) ||
    (p.provider === 'GCP_GCS_ME_WEST1' &&
      (/^gs:\/\/[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]\/[^\s?#]+$/i.test(uri) ||
        /^https:\/\/storage\.googleapis\.com\/[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]\/[^\s?#]+$/i.test(uri))) ||
    (p.provider === 'AZURE_IMMUTABLE_ISRAELCENTRAL' &&
      /^https:\/\/[a-z0-9]{3,24}\.blob\.core\.windows\.net\/[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]\/[^\s?#]+$/i.test(uri));
  if (!uriValidForProvider) {
    throw new Error(
      `ANNEX_G_WORM_URI_MISMATCH: wormStorageUri ('${uri}') is not a valid canonical URI for provider '${p.provider}'`
    );
  }
  if (p.objectLockMode !== 'COMPLIANCE') {
    throw new Error(`ANNEX_G_WORM_COMPLIANCE_REQUIRED: Provider objectLockMode must be COMPLIANCE (got '${p.objectLockMode}')`);
  }
  if (!p.versionId || p.versionId.trim().length < 4) {
    throw new Error('ANNEX_G_WORM_VERSION_ID_REQUIRED: Authenticated storage provider versionId is required');
  }
  if (!p.providerRequestId || p.providerRequestId.trim().length < 4) {
    throw new Error('ANNEX_G_WORM_REQUEST_ID_REQUIRED: Authenticated storage provider requestId is required');
  }
  const readbackSha = (p.readbackSha256Hex ?? '').trim().toLowerCase();
  if (readbackSha !== normSha) {
    throw new Error(
      `ANNEX_G_WORM_READBACK_HASH_MISMATCH: Provider readbackSha256Hex (${readbackSha}) !== expected archive hash (${normSha})`
    );
  }
  const dateM = /^(\d{4})-(\d{2})-(\d{2})$/.exec(p.retainUntilDate.trim());
  if (!dateM) {
    throw new Error(`ANNEX_G_INVALID_RETAIN_UNTIL_DATE: '${p.retainUntilDate}' must be YYYY-MM-DD`);
  }
  const dt = new Date(Date.UTC(Number(dateM[1]), Number(dateM[2]) - 1, Number(dateM[3])));
  if (
    dt.getUTCFullYear() !== Number(dateM[1]) ||
    dt.getUTCMonth() !== Number(dateM[2]) - 1 ||
    dt.getUTCDate() !== Number(dateM[3])
  ) {
    throw new Error(`ANNEX_G_INVALID_RETAIN_UNTIL_DATE: Non-existent calendar date '${p.retainUntilDate}'`);
  }

  const confirmedAtIso = new Date().toISOString();
  const confirmationDigestHex = crypto
    .createHash('sha256')
    .update(
      `${p.provider}|${p.providerRegionIl}|${uri}|${p.versionId.trim()}|${p.providerRequestId.trim()}|${readbackSha}|${p.retainUntilDate.trim()}|${p.objectLockMode}|${confirmedAtIso}`
    )
    .digest('hex');

  return {
    wormStorageUri: uri,
    watermarkedSha256Hex: normSha,
    retainUntilDate: p.retainUntilDate.trim(),
    lockMode: p.objectLockMode,
    objectLockMode: p.objectLockMode,
    objectLockActive: true,
    provider: p.provider,
    providerRegionIl: p.providerRegionIl,
    providerVerified: true,
    readbackVerified: true,
    readbackSha256Hex: readbackSha,
    versionId: p.versionId.trim(),
    providerRequestId: p.providerRequestId.trim(),
    etag: p.etag,
    confirmedAtIso,
    confirmationDigestHex,
  };
}

/**
 * REG-04 Annex F/G: Builds a WORM Object-Lock retention confirmation payload bound to
 * `(wormStorageUri, watermarkedSha256Hex, retainUntilDate, lockMode)` for `ledger.record_scanned_document_review()`.
 * In `LIVE` or `NODE_ENV=production`, `file://` URIs and unverified self-generated proofs are STRICTLY REJECTED;
 * supply `providerProof` (or use `confirmWormObjectLockFromProvider()`).
 */
export function buildWormObjectLockConfirmation(
  wormStorageUri: string,
  watermarkedSha256Hex: string,
  retainUntilDate: string,
  lockMode: 'COMPLIANCE' | 'GOVERNANCE' = 'COMPLIANCE',
  opts?: {
    tenantEnvironment?: 'LIVE' | 'SANDBOX';
    providerProof?: WormProviderProofInput;
  }
): WormObjectLockConfirmation {
  if (opts?.providerProof) {
    return confirmWormObjectLockFromProvider({
      wormStorageUri,
      watermarkedSha256Hex,
      providerProof: opts.providerProof,
    });
  }
  const uri = typeof wormStorageUri === 'string' ? wormStorageUri.trim() : '';
  const isProdOrLive = process.env.NODE_ENV === 'production' || opts?.tenantEnvironment === 'LIVE';
  if (isProdOrLive || /^file:\/\//i.test(uri)) {
    if (isProdOrLive) {
      throw new Error(
        'ANNEX_G_PROVIDER_PROOF_REQUIRED_IN_LIVE: Self-generated WORM confirmation without authenticated cloud providerProof is strictly forbidden in LIVE/production'
      );
    }
  }
  if (!/^(?:s3|gs|https|worm):\/\/\S+$/i.test(uri)) {
    throw new Error(
      `ANNEX_G_INVALID_WORM_URI: Expected cloud WORM object URI s3://, gs://, https://, or worm:// (file:// is forbidden; got '${wormStorageUri}')`
    );
  }
  const normSha = watermarkedSha256Hex.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(normSha)) {
    throw new Error(
      `ANNEX_G_INVALID_WORM_SHA256: watermarkedSha256Hex must be 64 lowercase hex characters`
    );
  }
  const dateM = /^(\d{4})-(\d{2})-(\d{2})$/.exec(retainUntilDate.trim());
  if (!dateM) {
    throw new Error(`ANNEX_G_INVALID_RETAIN_UNTIL_DATE: '${retainUntilDate}' must be YYYY-MM-DD`);
  }
  const y = Number(dateM[1]);
  const m = Number(dateM[2]);
  const d = Number(dateM[3]);
  const dt = new Date(Date.UTC(y, m - 1, d));
  if (dt.getUTCFullYear() !== y || dt.getUTCMonth() !== m - 1 || dt.getUTCDate() !== d) {
    throw new Error(`ANNEX_G_INVALID_RETAIN_UNTIL_DATE: Non-existent calendar date '${retainUntilDate}'`);
  }
  if (lockMode !== 'COMPLIANCE' && lockMode !== 'GOVERNANCE') {
    throw new Error(`ANNEX_G_INVALID_WORM_LOCK_MODE: '${String(lockMode)}'`);
  }

  const confirmedAtIso = new Date().toISOString();
  const confirmationDigestHex = crypto
    .createHash('sha256')
    .update(`${uri}|${normSha}|${retainUntilDate.trim()}|${lockMode}|${confirmedAtIso}`)
    .digest('hex');

  return {
    wormStorageUri: uri,
    watermarkedSha256Hex: normSha,
    retainUntilDate: retainUntilDate.trim(),
    lockMode,
    objectLockMode: lockMode,
    objectLockActive: false,
    provider: 'SANDBOX_LOCAL_TEST',
    providerVerified: false,
    readbackVerified: false,
    versionId: 'sandbox-unverified',
    providerRequestId: 'sandbox-unverified',
    confirmedAtIso,
    confirmationDigestHex,
  };
}

export interface DualSignatureEvidence {
  annexReference: 'Annex F & G (Bookkeeping Instructions 1973)';
  stampText: 'מסמך סרוק';
  sourcePageCount: number;
  archivePageCount: number;
  pagesStampedCount: number;
  watermarkedSha256Hex: string;
  dualSignedSha256Hex: string;
  scannerUserId: string;
  reviewerUserId: string;
  scannerVerification: Record<string, unknown>;
  reviewerVerification: Record<string, unknown>;
  hasDssLtv: boolean;
}

/**
 * REG-04 Annexes F & G:
 *   1. Enforces distinct scanner & reviewer users AND distinct qualified certificates.
 *   2. Faithfully renders every source page (existing `%PDF-` pages OR valid JPEG/PNG raster
 *      image drawn full-page via `/XObject /Image` before stamping; rejects unrenderable formats
 *      fail-closed with `ANNEX_F_UNRENDERABLE_SOURCE_FORMAT`!), then stamps `'מסמך סרוק'` visibly
 *      on EVERY page and asserts `archivePageCount === sourcePageCount`.
 *   3. Applies TWO sequential real PAdES-B-LT/LTV incremental signatures:
 *      Signer 1 (Scanner) -> verified `CERTIFIED_PADES` via `verifySignedPdf()` ->
 *      Signer 2 (Reviewer) -> BOTH signatures verified `CERTIFIED_PADES` via `verifySignedPdf()`,
 *      with `verifiedFileSha256Hex` bound to `watermarkedSha256.toString('hex')`!
 */
export function buildDualQualifiedScannedArchive(params: {
  rawScanBytes: Buffer;
  scannerUserId: string;
  scannerCert: SigningCertificate;
  reviewerUserId: string;
  reviewerCert: SigningCertificate;
  /** Optional registered national/taxpayer ID for scanner user — bound against scannerCert subject ID when provided. */
  scannerRegisteredId?: string;
  /** Optional registered national/taxpayer ID for reviewer user — bound against reviewerCert subject ID when provided. */
  reviewerRegisteredId?: string;
  caTrustAnchor?: IsraeliCaTrustAnchor;
  trustStore?: IsraeliTrustStore;
  revokedSerials?: Set<string>;
  environment?: 'TEST' | 'SANDBOX' | 'LIVE';
  /** @deprecated Ignored; authoritative signing time comes exclusively from RFC 3161 TSA. */
  now?: Date;
}): {
  dualSignedPdfBytes: Buffer;
  scannerVerification: SignatureVerificationResult;
  reviewerVerification: SignatureVerificationResult;
  dualSignatureEvidenceJson: DualSignatureEvidence;
  watermarkedBytes: Buffer;
  watermarkedSha256: Buffer;
  rawScanSha256Hex: string;
  sourcePageCount: number;
  archivePageCount: number;
  scannerSignature: SignedPdfEnvelope;
  reviewerSignature: SignedPdfEnvelope;
} {
  if (params.scannerUserId === params.reviewerUserId) {
    throw new Error('ANNEX_F_DUAL_SIGNER_VIOLATION: Reviewer must be a different person from scanner');
  }
  if (params.scannerCert.serialNumber === params.reviewerCert.serialNumber) {
    throw new Error('ANNEX_F_DUAL_SIGNER_VIOLATION: Reviewer must sign with a distinct qualified certificate');
  }

  // REG-04 Annex F Signer-Identity Binding: Extract and compare natural-person subject ID from both certificates!
  const extractCertSubjectId = (cert: SigningCertificate): string => {
    const direct = cert.subjectVatId?.trim() || cert.subject?.vatId?.trim() || '';
    if (/^[0-9]{9}$/.test(direct)) return direct;
    const rawDn = `${cert.subject?.commonName ?? ''} ${cert.subject?.organization ?? ''} ${direct}`.trim();
    const extracted = extractVatIdFromX509Subject(rawDn);
    return extracted.trim();
  };
  const scannerCertSubjectId = extractCertSubjectId(params.scannerCert);
  const reviewerCertSubjectId = extractCertSubjectId(params.reviewerCert);
  if (!scannerCertSubjectId || !reviewerCertSubjectId) {
    throw new Error(
      'ANNEX_F_SIGNER_IDENTITY_REQUIRED: Both scanner and reviewer qualified certificates must carry a non-empty subject national/taxpayer ID'
    );
  }
  if (scannerCertSubjectId.toLowerCase() === reviewerCertSubjectId.toLowerCase()) {
    throw new Error(
      `ANNEX_F_SAME_PERSON_DUAL_SIGN_FORBIDDEN: Scanner and reviewer certificates share the same natural-person subject ID ('${scannerCertSubjectId}'); Annex F requires two distinct natural persons`
    );
  }
  const isLiveOrProd = params.environment === 'LIVE' || process.env.NODE_ENV === 'production';
  if (isLiveOrProd && (!params.scannerRegisteredId?.trim() || !params.reviewerRegisteredId?.trim())) {
    throw new Error(
      'ANNEX_F_REGISTERED_USER_ID_REQUIRED_IN_LIVE: LIVE dual-signing requires explicit scannerRegisteredId and reviewerRegisteredId bound to each signer certificate subject ID'
    );
  }
  if (
    params.scannerRegisteredId &&
    params.scannerRegisteredId.trim().toLowerCase() !== scannerCertSubjectId.toLowerCase()
  ) {
    throw new Error(
      `ANNEX_F_SIGNER_USER_ID_MISMATCH: Scanner certificate subject ID '${scannerCertSubjectId}' does not match registered user ID '${params.scannerRegisteredId}'`
    );
  }
  if (
    params.reviewerRegisteredId &&
    params.reviewerRegisteredId.trim().toLowerCase() !== reviewerCertSubjectId.toLowerCase()
  ) {
    throw new Error(
      `ANNEX_F_SIGNER_USER_ID_MISMATCH: Reviewer certificate subject ID '${reviewerCertSubjectId}' does not match registered user ID '${params.reviewerRegisteredId}'`
    );
  }
  const rawScanSha256Hex = crypto.createHash('sha256').update(params.rawScanBytes).digest('hex');

  const ca =
    params.caTrustAnchor ??
    params.scannerCert.caTrustAnchor ??
    params.reviewerCert.caTrustAnchor;
  if (!ca) {
    throw new Error(
      'SIGNING_TRUST_ANCHOR_REQUIRED: buildDualQualifiedScannedArchive() requires an explicit caTrustAnchor'
    );
  }
  if (
    ca.isSyntheticTestAnchor &&
    (process.env.NODE_ENV === 'production' || params.environment === 'LIVE')
  ) {
    throw new Error(
      'SIGNING_SYNTHETIC_CA_FORBIDDEN_IN_PRODUCTION: Synthetic test CA anchor cannot be used in production/LIVE'
    );
  }

  const trustStore =
    params.trustStore ?? createTrustStoreFromCa(ca, params.revokedSerials);

  // Faithful visual rendering + 'מסמך סרוק' stamp on EVERY page (never before %PDF-!)
  let watermarkedBytes: Buffer;
  let pagesStampedCount: number;
  let sourcePageCount: number;

  if (params.rawScanBytes.subarray(0, 5).toString('latin1').startsWith('%PDF-')) {
    const srcState = parsePdfState(params.rawScanBytes);
    if (!srcState || srcState.pageObjIds.length === 0) {
      throw new Error(
        'ANNEX_F_UNRENDERABLE_SOURCE_FORMAT: Scanned PDF source has no parseable /Page objects for faithful reproduction'
      );
    }
    sourcePageCount = srcState.pageObjIds.length;
    const stamped = stampVisibleLegendOnPdfPages(params.rawScanBytes, ['מסמך סרוק']);
    watermarkedBytes = stamped.stampedPdfBytes;
    pagesStampedCount = stamped.pagesStampedCount;
  } else {
    const decodedImage =
      parseJpegImageForPdf(params.rawScanBytes) ?? decodePngImageForPdf(params.rawScanBytes);
    if (!decodedImage) {
      throw new Error(
        'ANNEX_F_UNRENDERABLE_SOURCE_FORMAT: Non-PDF scanned source must be valid JPEG or PNG for faithful visual reproduction'
      );
    }
    sourcePageCount = 1;
    watermarkedBytes = buildImageScannedPdfWithVisibleStamps(
      params.rawScanBytes,
      decodedImage,
      ['מסמך סרוק', 'ארכיון סריקה מאושר — נספח ו להוראות ניהול ספרים'],
      'מסמך סרוק — נספח ו'
    );
    pagesStampedCount = 1;
  }

  const archiveState = parsePdfState(watermarkedBytes);
  const archivePageCount = archiveState?.pageObjIds.length ?? 0;
  if (archivePageCount !== sourcePageCount) {
    throw new Error(
      `ANNEX_F_PAGE_COUNT_MISMATCH: Source page count (${sourcePageCount}) != archived PDF page count (${archivePageCount})`
    );
  }

  const watermarkedSha256 = crypto.createHash('sha256').update(watermarkedBytes).digest();
  const watermarkedSha256Hex = watermarkedSha256.toString('hex');

  // Sequential Signature 1: Scanner PAdES-B-LT/LTV incremental update
  const scannerSignature = signDocumentPdf({
    pdfBytes: watermarkedBytes,
    cert: params.scannerCert,
    documentLabel: 'מסמך סרוק',
    isElectronicDocument: false,
    caTrustAnchor: ca,
    revokedSerials: params.revokedSerials,
    environment: params.environment,
  });

  const scannerVerification = verifySignedPdf(scannerSignature.signedPdfBytes, trustStore, {
    requireElectronicLegend: false,
  });
  if (!scannerVerification.valid || scannerVerification.status !== 'VALID_QUALIFIED') {
    throw new Error(
      `ANNEX_F_QUALIFIED_CERT_REQUIRED: Scanner signature failed CERTIFIED_PADES verification (${scannerVerification.status}: ${scannerVerification.reason})`
    );
  }

  // Sequential Signature 2: Reviewer PAdES-B-LT/LTV incremental update ON TOP OF Scanner's signed PDF!
  const reviewerSignature = signDocumentPdf({
    pdfBytes: scannerSignature.signedPdfBytes,
    cert: params.reviewerCert,
    documentLabel: 'מסמך סרוק',
    isElectronicDocument: false,
    caTrustAnchor: ca,
    revokedSerials: params.revokedSerials,
    environment: params.environment,
  });

  const dualSignedPdfBytes = reviewerSignature.signedPdfBytes;
  const allSigs = verifyAllPdfSignatures(dualSignedPdfBytes, trustStore, {
    requireElectronicLegend: false,
  });
  if (allSigs.length < 2) {
    throw new Error('ANNEX_F_DUAL_SIGNATURE_CHAIN_INCOMPLETE');
  }
  const rawScannerVer = allSigs[0]!;
  const rawReviewerVer = allSigs[allSigs.length - 1]!;

  if (
    !rawScannerVer.valid ||
    rawScannerVer.status !== 'VALID_QUALIFIED' ||
    !rawReviewerVer.valid ||
    rawReviewerVer.status !== 'VALID_QUALIFIED'
  ) {
    throw new Error(
      `ANNEX_F_QUALIFIED_CERT_REQUIRED: Both scanner (${rawScannerVer.status}) and reviewer (${rawReviewerVer.status}) require verified CERTIFIED_PADES qualified certificates`
    );
  }

  const dualSignedSha256 = crypto.createHash('sha256').update(dualSignedPdfBytes).digest();
  const dualSignedSha256Hex = dualSignedSha256.toString('hex');

  // Scanner evidence binds to rawScanSha256Hex -> watermarkedSha256Hex and certSubjectId;
  // Reviewer evidence binds verifiedFileSha256Hex to the DUAL-SIGNED PDF hash while referencing sourceArchiveSha256Hex = watermarkedSha256Hex
  // and distinct certSubjectId + certSerialNumber for DB anti-replay & two-person checks!
  const finalScannerVer: SignatureVerificationResult = {
    ...rawScannerVer,
    evidenceJson: {
      ...rawScannerVer.evidenceJson,
      rawScanSha256Hex,
      verifiedFileSha256Hex: watermarkedSha256Hex,
      dualSignedSha256Hex,
      certSerialNumber: params.scannerCert.serialNumber,
      certSubjectId: scannerCertSubjectId,
      sourcePageCount,
      archivePageCount,
    },
  };
  const reviewerVerification: SignatureVerificationResult = {
    ...rawReviewerVer,
    evidenceJson: {
      ...rawReviewerVer.evidenceJson,
      verifiedFileSha256Hex: dualSignedSha256Hex,
      sourceArchiveSha256Hex: watermarkedSha256Hex,
      dualSignedSha256Hex,
      certSerialNumber: params.reviewerCert.serialNumber,
      certSubjectId: reviewerCertSubjectId,
      sourcePageCount,
      archivePageCount,
    },
  };

  const dualSignatureEvidenceJson: DualSignatureEvidence = {
    annexReference: 'Annex F & G (Bookkeeping Instructions 1973)',
    stampText: 'מסמך סרוק',
    sourcePageCount,
    archivePageCount,
    pagesStampedCount,
    watermarkedSha256Hex,
    dualSignedSha256Hex,
    scannerUserId: params.scannerUserId,
    reviewerUserId: params.reviewerUserId,
    scannerVerification: finalScannerVer.evidenceJson,
    reviewerVerification: reviewerVerification.evidenceJson,
    hasDssLtv: finalScannerVer.hasDssLtv && reviewerVerification.hasDssLtv,
  };

  return {
    dualSignedPdfBytes,
    scannerVerification: finalScannerVer,
    reviewerVerification,
    dualSignatureEvidenceJson,
    watermarkedBytes,
    watermarkedSha256,
    rawScanSha256Hex,
    sourcePageCount,
    archivePageCount,
    scannerSignature,
    reviewerSignature,
  };
}
