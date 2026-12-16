// Independent verification of our PAdES / CAdES / RFC 3161 / X.509 output with third-party tools
// (OpenSSL and poppler's pdfsig with NSS), plus in-process negatives that pin down WHY a signature fails.
//
// Tool lookup: $OPENSSL_BIN, else /opt/homebrew/bin/openssl, else `openssl` on PATH; pdfsig / certutil on PATH.
// A missing tool skips its tests, unless PADES_INDEPENDENT_REQUIRED=1 (set in CI), which turns a skip into a failure.
import crypto from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  createIsraeliCaTrustAnchor,
  loadProductionQualifiedTrustStore,
  signingCertificateFromX509,
  createLocalPemSigner,
  createTrustStoreFromCa,
  issueQualifiedCertificate,
  issueRfc3161TimestampToken,
  ISRAELI_TSA_POLICY_OID,
  signDocumentPdf,
  signDocumentPdfAsync,
  verifyAllPdfSignatures,
  verifySignedPdf,
  type IsraeliCaTrustAnchor,
  type SigningCertificate,
} from '../../src/compliance/signing-service.js';
import * as pki from '../../src/compliance/pki-standard.js';
import { renderDocumentForChannel } from '../../src/compliance/statutory-report-renderer.js';

const REQUIRED = process.env.PADES_INDEPENDENT_REQUIRED === '1';

function findTool(name: string, candidates: string[]): string | null {
  for (const c of candidates) if (c && fs.existsSync(c)) return c;
  const r = spawnSync('sh', ['-c', `command -v ${name}`], { encoding: 'utf8' });
  const p = r.status === 0 ? r.stdout.trim() : '';
  return p || null;
}
const OPENSSL = findTool('openssl', [process.env.OPENSSL_BIN ?? '', '/opt/homebrew/bin/openssl']);
const PDFSIG = findTool('pdfsig', ['/opt/homebrew/bin/pdfsig']);
const CERTUTIL = findTool('certutil', ['/opt/homebrew/bin/certutil']);

function run(bin: string, args: string[]): { code: number; out: string } {
  const r = spawnSync(bin, args, { encoding: 'utf8' });
  return { code: r.status ?? -1, out: `${r.stdout ?? ''}${r.stderr ?? ''}` };
}

function basePdf(): Buffer {
  return renderDocumentForChannel({
    status: 'FINALIZED',
    docType: '305',
    docNo: '305000777',
    draftUuid: 'pades-independent',
    isElectronicDocument: true,
    mandatoryPrintLegendCode: null,
    channel: 'PDF',
    taxpayerName: 'חברת בדיקה בע"מ',
    taxpayerVatId: '510000011',
    docDate: '2026-06-15',
    totalIncVatAgorot: 118_000n,
  } as any).pdfBytes;
}

interface ExtractedSig {
  content: Buffer;
  cms: Buffer;
  signerInfo: pki.ParsedCmsSignerInfo;
  tst: Buffer;
}
function extractSignatures(pdf: Buffer): ExtractedSig[] {
  const latin = pdf.toString('latin1');
  const out: ExtractedSig[] = [];
  for (const m of latin.matchAll(/\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/g)) {
    const [a, b, c, d] = m.slice(1).map(Number) as [number, number, number, number];
    const content = Buffer.concat([pdf.subarray(a, a + b), pdf.subarray(c, c + d)]);
    const raw = Buffer.from(latin.slice(b + 1, c - 1), 'hex');
    const cms = raw.subarray(0, pki.firstDerElementLength(raw));
    const signerInfo = pki.parseCmsSignedData(cms).signerInfos[0]!;
    const attr = signerInfo.unsignedAttrs.get(pki.OID_ATTR_SIGNATURE_TIMESTAMP_TOKEN)![0] as unknown as {
      valueBeforeDecodeView: Uint8Array;
    };
    out.push({ content, cms, signerInfo, tst: pki.toBuffer(attr.valueBeforeDecodeView) });
  }
  return out;
}

/**
 * Appends one incremental update (classic xref, /Prev chained) that replaces object `objId` with `body`,
 * or frees it (xref 'f' entry) when `body` is null.
 */
function appendObjectUpdate(pdf: Buffer, objId: number, body: Buffer | null): Buffer {
  const latin = pdf.toString('latin1');
  const prev = Number([...latin.matchAll(/startxref\s+(\d+)/g)].pop()![1]);
  const trailers = [...latin.matchAll(/trailer\s*<<([\s\S]*?)>>/g)];
  const last = trailers.pop()![1]!;
  const root = /\/Root\s+(\d+)\s+0\s+R/.exec(last)![1];
  const size = /\/Size\s+(\d+)/.exec(last)![1];
  const head = Buffer.concat([pdf, Buffer.from('\n')]);
  if (body === null) {
    const xrefPos = head.length;
    const tail =
      `xref\n${objId} 1\n0000000000 00001 f \n` +
      `trailer\n<< /Size ${size} /Root ${root} 0 R /Prev ${prev} >>\nstartxref\n${xrefPos}\n%%EOF\n`;
    return Buffer.concat([head, Buffer.from(tail)]);
  }
  const objStart = head.length;
  const obj = Buffer.concat([Buffer.from(`${objId} 0 obj\n`), body, Buffer.from('\nendobj\n')]);
  const xrefPos = objStart + obj.length;
  const tail =
    `xref\n${objId} 1\n${String(objStart).padStart(10, '0')} 00000 n \n` +
    `trailer\n<< /Size ${size} /Root ${root} 0 R /Prev ${prev} >>\nstartxref\n${xrefPos}\n%%EOF\n`;
  return Buffer.concat([head, obj, Buffer.from(tail)]);
}

function firstPageContentsObjId(pdf: Buffer): number {
  const latin = pdf.toString('latin1');
  const m = /\/Type\s*\/Page\b[^]*?\/Contents\s+(\d+)\s+0\s+R/.exec(latin) ?? /\/Contents\s+(\d+)\s+0\s+R/.exec(latin);
  return Number(m![1]);
}

let ca: IsraeliCaTrustAnchor;
let cert1: SigningCertificate;
let cert2: SigningCertificate;
let single: Buffer;
let dual: Buffer;
let tmp: string;
const validFrom = new Date(Date.now() - 24 * 3600 * 1000);
const validTo = new Date(Date.now() + 365 * 24 * 3600 * 1000);

beforeAll(() => {
  ca = createIsraeliCaTrustAnchor();
  cert1 = issueQualifiedCertificate(ca, { serialNumber: 'IND-1', subjectVatId: '510000011', level: 'CERTIFIED_PADES', validFrom, validTo });
  cert2 = issueQualifiedCertificate(ca, { serialNumber: 'IND-2', subjectVatId: '510000029', level: 'CERTIFIED_PADES', validFrom, validTo });
  single = signDocumentPdf({ pdfBytes: basePdf(), cert: cert1, documentLabel: 'מקור', isElectronicDocument: true, caTrustAnchor: ca })
    .signedPdfBytes;
  dual = signDocumentPdf({ pdfBytes: single, cert: cert2, documentLabel: 'מקור', isElectronicDocument: true, caTrustAnchor: ca })
    .signedPdfBytes;
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'pades-independent-'));
  fs.writeFileSync(path.join(tmp, 'ca.pem'), ca.caCertPem!);
  fs.writeFileSync(path.join(tmp, 'tsa.pem'), ca.tsaCertPem!);
  fs.writeFileSync(path.join(tmp, 'cert1.pem'), cert1.certPem!);
  fs.writeFileSync(path.join(tmp, 'cert2.pem'), cert2.certPem!);
  fs.writeFileSync(path.join(tmp, 'single.pdf'), single);
  fs.writeFileSync(path.join(tmp, 'dual.pdf'), dual);
});
afterAll(() => {
  if (tmp) fs.rmSync(tmp, { recursive: true, force: true });
});

describe('tool availability', () => {
  it('has openssl, pdfsig and certutil (required in CI)', () => {
    if (!REQUIRED) return;
    expect({ OPENSSL, PDFSIG, CERTUTIL }).toEqual({
      OPENSSL: expect.any(String),
      PDFSIG: expect.any(String),
      CERTUTIL: expect.any(String),
    });
  });
});

describe.skipIf(!OPENSSL)('OpenSSL independent verification', () => {
  const p = (f: string) => path.join(tmp, f);

  it('parses the X.509 certificates and verifies the chains (leaf, TSA purpose)', () => {
    const text = run(OPENSSL!, ['x509', '-in', p('cert1.pem'), '-noout', '-text']);
    expect(text.code).toBe(0);
    expect(text.out).toMatch(/X509v3 Certificate Policies/);
    expect(text.out).toMatch(/X509v3 Key Usage: critical/);
    const leaf = run(OPENSSL!, ['verify', '-CAfile', p('ca.pem'), p('cert1.pem'), p('cert2.pem')]);
    expect(leaf.out).toMatch(/cert1\.pem: OK/);
    expect(leaf.out).toMatch(/cert2\.pem: OK/);
    const tsa = run(OPENSSL!, ['verify', '-CAfile', p('ca.pem'), '-purpose', 'timestampsign', p('tsa.pem')]);
    expect(tsa.out).toMatch(/tsa\.pem: OK/);
    // Negative: a certificate from another CA does not chain.
    const rogue = createIsraeliCaTrustAnchor();
    fs.writeFileSync(p('rogue-ca.pem'), rogue.caCertPem!);
    expect(run(OPENSSL!, ['verify', '-CAfile', p('rogue-ca.pem'), p('cert1.pem')]).code).not.toBe(0);
  });

  for (const [label, file, count] of [
    ['single-signed', 'single', 1],
    ['dual-signed', 'dual', 2],
  ] as const) {
    it(`openssl cms -verify accepts every signature of the ${label} PDF over its exact /ByteRange`, () => {
      const pdf = file === 'single' ? single : dual;
      const sigs = extractSignatures(pdf);
      expect(sigs).toHaveLength(count);
      sigs.forEach((s, i) => {
        fs.writeFileSync(p(`${file}-${i}.cms.der`), s.cms);
        fs.writeFileSync(p(`${file}-${i}.content.bin`), s.content);
        const r = run(OPENSSL!, [
          'cms', '-verify', '-binary', '-inform', 'DER',
          '-in', p(`${file}-${i}.cms.der`), '-content', p(`${file}-${i}.content.bin`),
          '-CAfile', p('ca.pem'), '-purpose', 'any', '-out', os.devNull,
        ]);
        expect(r.out).toMatch(/Verification successful/);
        expect(r.code).toBe(0);
      });
      // Negative: one flipped content byte breaks the messageDigest.
      const bad = Buffer.from(sigs[0]!.content);
      bad[200] = bad[200]! ^ 0x01;
      fs.writeFileSync(p(`${file}-bad.content.bin`), bad);
      const r = run(OPENSSL!, [
        'cms', '-verify', '-binary', '-inform', 'DER',
        '-in', p(`${file}-0.cms.der`), '-content', p(`${file}-bad.content.bin`),
        '-CAfile', p('ca.pem'), '-purpose', 'any', '-out', os.devNull,
      ]);
      expect(r.code).not.toBe(0);
    });
  }

  it('openssl ts -verify accepts each RFC 3161 signature time-stamp (imprint = SHA-256 of the signature value)', () => {
    extractSignatures(dual).forEach((s, i) => {
      fs.writeFileSync(p(`tst-${i}.der`), s.tst);
      const digest = crypto.createHash('sha256').update(s.signerInfo.signature).digest('hex');
      const r = run(OPENSSL!, ['ts', '-verify', '-token_in', '-in', p(`tst-${i}.der`), '-digest', digest, '-CAfile', p('ca.pem')]);
      expect(r.out).toMatch(/Verification: OK/);
      // Negative: wrong imprint.
      const wrong = run(OPENSSL!, ['ts', '-verify', '-token_in', '-in', p(`tst-${i}.der`), '-digest', '00'.repeat(32), '-CAfile', p('ca.pem')]);
      expect(wrong.out).not.toMatch(/Verification: OK/);
    });
  });

  it('openssl crl -verify accepts the CRL embedded in the CMS revocationValues', () => {
    const s = extractSignatures(single)[0]!;
    const rv = s.signerInfo.unsignedAttrs.get(pki.OID_ATTR_REVOCATION_VALUES)![0]!;
    const { crlDers, ocspDers } = pki.extractRevocationValues(rv, 'CADES');
    expect(ocspDers.length).toBeGreaterThan(0);
    expect(crlDers.length).toBeGreaterThan(0);
    fs.writeFileSync(p('crl.der'), crlDers[0]!);
    const r = run(OPENSSL!, ['crl', '-inform', 'DER', '-in', p('crl.der'), '-CAfile', p('ca.pem'), '-noout']);
    expect(r.out).toMatch(/verify OK/);
  });
});

describe.skipIf(!PDFSIG || !CERTUTIL)('pdfsig (poppler + NSS) independent verification', () => {
  let nss: string;
  beforeAll(() => {
    nss = path.join(tmp, 'nssdb');
    fs.mkdirSync(nss);
    execFileSync(CERTUTIL!, ['-N', '-d', `sql:${nss}`, '--empty-password']);
    execFileSync(CERTUTIL!, ['-A', '-d', `sql:${nss}`, '-n', 'il-test-ca', '-t', 'CT,C,C', '-i', path.join(tmp, 'ca.pem')]);
  });

  it('reports every signature of the single- and dual-signed PDFs as valid and trusted', () => {
    for (const [file, n] of [
      ['single.pdf', 1],
      ['dual.pdf', 2],
    ] as const) {
      const r = run(PDFSIG!, ['-nssdir', `sql:${nss}`, path.join(tmp, file)]);
      expect(r.out.match(/Signature Validation: Signature is Valid\./g) ?? []).toHaveLength(n);
      expect(r.out.match(/Certificate Validation: Certificate is Trusted\./g) ?? []).toHaveLength(n);
      expect(r.out).toMatch(/Signature Type: ETSI\.CAdES\.detached/);
    }
  });

  it('reports a digest mismatch after one signed byte is flipped', () => {
    const tampered = Buffer.from(single);
    tampered[300] = tampered[300]! ^ 0x01;
    fs.writeFileSync(path.join(tmp, 'tampered.pdf'), tampered);
    const r = run(PDFSIG!, ['-nssdir', `sql:${nss}`, path.join(tmp, 'tampered.pdf')]);
    expect(r.out).not.toMatch(/Signature is Valid/);
  });
});

describe('PDF version normalization', () => {
  it('outputs %PDF-1.7 and rejects PDF 2.0', () => {
    expect(single.subarray(0, 8).toString('latin1')).toBe('%PDF-1.7');
    expect(dual.subarray(0, 8).toString('latin1')).toBe('%PDF-1.7');
    const v14 = Buffer.from(basePdf());
    Buffer.from('%PDF-1.4', 'latin1').copy(v14, 0);
    const signed14 = signDocumentPdf({ pdfBytes: v14, cert: cert1, documentLabel: 'מקור', isElectronicDocument: true, caTrustAnchor: ca });
    expect(signed14.signedPdfBytes.subarray(0, 8).toString('latin1')).toBe('%PDF-1.7');
    expect(verifySignedPdf(signed14.signedPdfBytes, ca).status).toBe('VALID_QUALIFIED');
    const v20 = Buffer.from(basePdf());
    Buffer.from('%PDF-2.0', 'latin1').copy(v20, 0);
    expect(() =>
      signDocumentPdf({ pdfBytes: v20, cert: cert1, documentLabel: 'מקור', isElectronicDocument: true, caTrustAnchor: ca })
    ).toThrow(/PADES_PDF_VERSION_UNSUPPORTED/);
  });
});

describe('external signer callback (HSM interface)', () => {
  const noKey = () => ({ ...cert1, privateKeyPem: undefined }) as unknown as SigningCertificate;

  it('signs with a sync callback and no private key; accepts raw r||s (IEEE P1363) ECDSA output', () => {
    const key = crypto.createPrivateKey(cert1.privateKeyPem!);
    let sawSignedAttrs: Buffer | null = null;
    const env = signDocumentPdf({
      pdfBytes: basePdf(),
      cert: noKey(),
      documentLabel: 'מקור',
      isElectronicDocument: true,
      caTrustAnchor: ca,
      signer: (signedAttrsDer) => {
        sawSignedAttrs = signedAttrsDer;
        return crypto.sign('sha256', signedAttrsDer, { key, dsaEncoding: 'ieee-p1363' });
      },
    });
    expect(sawSignedAttrs![0]).toBe(0x31); // DER SET OF Attribute (RFC 5652 s.5.4)
    expect(verifySignedPdf(env.signedPdfBytes, ca).status).toBe('VALID_QUALIFIED');
  });

  it('signs with an async callback and no private key', async () => {
    const local = createLocalPemSigner(cert1.privateKeyPem!);
    const env = await signDocumentPdfAsync({
      pdfBytes: basePdf(),
      cert: noKey(),
      documentLabel: 'מקור',
      isElectronicDocument: true,
      caTrustAnchor: ca,
      signer: async (d) => local(d),
    });
    expect(verifySignedPdf(env.signedPdfBytes, ca).status).toBe('VALID_QUALIFIED');
  });

  it('rejects a callback signature that does not verify under the certificate key, before embedding', async () => {
    const otherKey = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey;
    const wrong = (d: Buffer) => crypto.sign('sha256', d, otherKey);
    expect(() =>
      signDocumentPdf({ pdfBytes: basePdf(), cert: noKey(), documentLabel: 'מקור', isElectronicDocument: true, caTrustAnchor: ca, signer: wrong })
    ).toThrow(/SIGNING_EXTERNAL_SIGNATURE_INVALID/);
    await expect(
      signDocumentPdfAsync({ pdfBytes: basePdf(), cert: noKey(), documentLabel: 'מקור', isElectronicDocument: true, caTrustAnchor: ca, signer: async (d) => wrong(d) })
    ).rejects.toThrow(/SIGNING_EXTERNAL_SIGNATURE_INVALID/);
    expect(() =>
      signDocumentPdf({ pdfBytes: basePdf(), cert: noKey(), documentLabel: 'מקור', isElectronicDocument: true, caTrustAnchor: ca })
    ).toThrow(/SIGNING_PRIVATE_KEY_REQUIRED/);
  });
});

describe('verifier rejects for the right reason', () => {
  it('rogue leaf with a token from the TRUSTED TSA fails at the certificate chain', () => {
    const rogue = createIsraeliCaTrustAnchor();
    const rogueLeaf = issueQualifiedCertificate(rogue, { serialNumber: 'ROGUE-1', subjectVatId: '510000011', level: 'CERTIFIED_PADES', validFrom, validTo });
    const env = signDocumentPdf({
      pdfBytes: basePdf(),
      cert: rogueLeaf,
      documentLabel: 'מקור',
      isElectronicDocument: true,
      caTrustAnchor: rogue,
      tsaSigner: (d) => issueRfc3161TimestampToken(ca, d),
    });
    const r = verifySignedPdf(env.signedPdfBytes, createTrustStoreFromCa(ca));
    expect(r.status).toBe('INVALID_SIGNATURE');
    expect(r.reason).toMatch(/does not chain to a trusted Israeli Registered CA root key/);
  });

  it('TSA certificate with the trusted serial and DN but another key fails the SPKI pin', () => {
    const fakeTsaKeys = crypto.generateKeyPairSync('ec', {
      namedCurve: 'prime256v1',
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    const caDer = Buffer.from(ca.caCertDerBase64!, 'base64');
    const fakeTsaDer = pki.issueX509Certificate({
      serialNumber: ca.tsaCertSerial,
      issuerDn: ca.issuerDn,
      issuerNameDer: pki.parseX509Certificate(caDer).subjectDer,
      subjectDn: ca.tsaIssuerDn,
      notBefore: new Date(ca.validFromIso),
      notAfter: new Date(ca.validToIso),
      subjectPublicKey: fakeTsaKeys.publicKey,
      issuerPublicKey: ca.publicKeyPem,
      issuerPrivateKey: ca.privateKeyPem,
      profile: 'TSA',
      policyOids: [ISRAELI_TSA_POLICY_OID],
    });
    const fakeTsa = {
      tsaPrivateKeyPem: fakeTsaKeys.privateKey,
      tsaCertSerial: ca.tsaCertSerial,
      tsaIssuerDn: ca.tsaIssuerDn,
      tsaCertDerBase64: fakeTsaDer.toString('base64'),
    };
    const env = signDocumentPdf({
      pdfBytes: basePdf(),
      cert: cert1,
      documentLabel: 'מקור',
      isElectronicDocument: true,
      caTrustAnchor: ca,
      tsaSigner: (d) => issueRfc3161TimestampToken(fakeTsa, d),
    });
    const r = verifySignedPdf(env.signedPdfBytes, ca);
    expect(r.status).toBe('INVALID_SIGNATURE');
    expect(r.reason).toMatch(/is not a trusted \(SPKI-pinned\) TSA/);
  });

  it('a page content stream replaced after signing is TAMPERED, also when disguised with /Type /DSS', () => {
    const contentsId = firstPageContentsObjId(single);
    const payload = Buffer.from('BT /F1 24 Tf 72 72 Td (PAID) Tj ET');
    for (const dict of [`<< /Length ${payload.length} >>`, `<< /Type /DSS /Length ${payload.length} >>`]) {
      const body = Buffer.concat([Buffer.from(`${dict}\nstream\n`), payload, Buffer.from('\nendstream')]);
      const attacked = appendObjectUpdate(single, contentsId, body);
      const results = verifyAllPdfSignatures(attacked, ca);
      expect(results).toHaveLength(1);
      expect(results[0]!.status).toBe('TAMPERED_HASH');
      expect(results[0]!.reason).toMatch(/Unauthorized change after signing/);
    }
  });

  it('a page content object freed after signing (xref f entry) is TAMPERED', () => {
    const attacked = appendObjectUpdate(single, firstPageContentsObjId(single), null);
    const r = verifyAllPdfSignatures(attacked, ca)[0]!;
    expect(r.status).toBe('TAMPERED_HASH');
    expect(r.reason).toMatch(/freed or removed after signing/);
  });

  it('a signature widget defined after signing under an object number the signed page already referenced is TAMPERED', () => {
    // Before signing: the page's /Annots points at an object number that does not exist yet (renders nothing).
    const base = basePdf();
    const latin = base.toString('latin1');
    const pageM = /(\d+) 0 obj\s*(<<[^]*?)endobj/g;
    let pageId = 0;
    let pageDict = '';
    for (const m of latin.matchAll(pageM)) {
      if (/\/Type\s*\/Page\b(?!s)/.test(m[2]!)) {
        pageId = Number(m[1]);
        pageDict = m[2]!.trim();
      }
    }
    expect(pageId).toBeGreaterThan(0);
    const lastTrailer = [...latin.matchAll(/trailer\s*<<([\s\S]*?)>>/g)].pop()![1]!;
    const freshId = Number(/\/Size\s+(\d+)/.exec(lastTrailer)![1]) + 50;
    const withDangling = appendObjectUpdate(base, pageId, Buffer.from(pageDict.replace(/>>\s*$/, ` /Annots [${freshId} 0 R] >>`), 'latin1'));
    const signed = signDocumentPdf({ pdfBytes: withDangling, cert: cert1, documentLabel: 'מקור', isElectronicDocument: true, caTrustAnchor: ca })
      .signedPdfBytes;
    expect(verifySignedPdf(signed, ca).status).toBe('VALID_QUALIFIED');
    // After signing: define that number as a (signature-looking) widget, which would now appear on the page.
    const attacked = appendObjectUpdate(
      signed,
      freshId,
      Buffer.from(`<< /Type /Annot /Subtype /Widget /FT /Sig /T (X) /Rect [0 0 400 400] /P ${pageId} 0 R >>`, 'latin1')
    );
    const r = verifyAllPdfSignatures(attacked, ca)[0]!;
    expect(r.status).toBe('TAMPERED_HASH');
    expect(r.reason).toMatch(/referenced by the signed revision and defined only after signing/);
  });

  it('second signature does not break the first', () => {
    const results = verifyAllPdfSignatures(dual, ca);
    expect(results.map((r) => r.status)).toEqual(['VALID_QUALIFIED', 'VALID_QUALIFIED']);
    expect(verifySignedPdf(dual, ca).valid).toBe(true);
  });

  it('an invalid first signature under a valid second one makes the document invalid by default', () => {
    const rogue = createIsraeliCaTrustAnchor();
    const rogueLeaf = issueQualifiedCertificate(rogue, { serialNumber: 'ROGUE-2', subjectVatId: '510000011', level: 'CERTIFIED_PADES', validFrom, validTo });
    const first = signDocumentPdf({
      pdfBytes: basePdf(), cert: rogueLeaf, documentLabel: 'מקור', isElectronicDocument: true, caTrustAnchor: rogue,
      tsaSigner: (d) => issueRfc3161TimestampToken(ca, d),
    }).signedPdfBytes;
    const second = signDocumentPdf({ pdfBytes: first, cert: cert2, documentLabel: 'מקור', isElectronicDocument: true, caTrustAnchor: ca }).signedPdfBytes;
    expect(verifyAllPdfSignatures(second, ca).map((r) => r.status)).toEqual(['INVALID_SIGNATURE', 'VALID_QUALIFIED']);
    expect(verifySignedPdf(second, ca).status).toBe('INVALID_SIGNATURE');
    expect(verifySignedPdf(second, ca, { signatureIndex: 1 }).status).toBe('VALID_QUALIFIED');
  });
});

describe('production-shaped signing (no local CA, HSM signer, external TSA and OCSP)', () => {
  it('signs from a public certificate only and verifies (in-process and with openssl cms)', () => {
    const cert = signingCertificateFromX509(cert1.certPem!);
    expect(cert.privateKeyPem).toBeUndefined();
    expect((cert as { caTrustAnchor?: unknown }).caTrustAnchor).toBeUndefined();
    const hsmKey = crypto.createPrivateKey(cert1.privateKeyPem!);
    const caDer = Buffer.from(ca.caCertDerBase64!, 'base64');
    const ocspDer = pki.issueOcspResponse({
      subjectCertDer: Buffer.from(cert.certDerBase64!, 'base64'),
      issuerCertDer: caDer,
      responderPrivateKey: ca.privateKeyPem,
      status: 'GOOD',
      producedAt: new Date(),
      thisUpdate: new Date(),
      nextUpdate: new Date(Date.now() + 7 * 24 * 3600 * 1000),
    });
    const env = signDocumentPdf({
      pdfBytes: basePdf(),
      cert,
      documentLabel: 'מקור',
      isElectronicDocument: true,
      signer: (d) => crypto.sign('sha256', d, { key: hsmKey, dsaEncoding: 'der' }),
      tsaSigner: (digestHex) => issueRfc3161TimestampToken(ca, digestHex).timeStampTokenDer,
      ocspResponse: ocspDer,
      certificateChainDer: [caDer],
    });
    const r = verifySignedPdf(env.signedPdfBytes, ca);
    expect(r.status).toBe('VALID_QUALIFIED');
    expect(r.evidenceJson.revocationSources).toEqual(expect.arrayContaining(['OCSP:GOOD']));
    if (OPENSSL) {
      const s = extractSignatures(env.signedPdfBytes)[0]!;
      fs.writeFileSync(path.join(tmp, 'prod.cms.der'), s.cms);
      fs.writeFileSync(path.join(tmp, 'prod.content.bin'), s.content);
      const o = run(OPENSSL, [
        'cms', '-verify', '-binary', '-inform', 'DER', '-in', path.join(tmp, 'prod.cms.der'),
        '-content', path.join(tmp, 'prod.content.bin'), '-CAfile', path.join(tmp, 'ca.pem'), '-purpose', 'any', '-out', os.devNull,
      ]);
      expect(o.out).toMatch(/Verification successful/);
    }
  });
});

describe('LIVE pinned trust store (CA and TSA trusted by SPKI pin)', () => {
  const spki = (pem: string) => crypto.createHash('sha256').update(crypto.createPublicKey(pem).export({ type: 'spki', format: 'der' })).digest('hex');

  it('verifies with both pins, refuses a store without a TSA pin, and rejects a same-serial TSA with another key', () => {
    const caPin = spki(ca.caCertPem!);
    const tsaPin = spki(ca.tsaCertPem!);
    const store = loadProductionQualifiedTrustStore({
      caCertPems: [ca.caCertPem!],
      tsaCertPems: [ca.tsaCertPem!],
      allowedProductionSpkiPins: [caPin],
      allowedProductionTsaSpkiPins: [tsaPin],
      environment: 'LIVE',
    });
    expect(verifySignedPdf(single, store, { tenantEnvironment: 'LIVE' }).status).toBe('VALID_QUALIFIED');

    const noTsa = loadProductionQualifiedTrustStore({ caCertPems: [ca.caCertPem!], allowedProductionSpkiPins: [caPin], environment: 'LIVE' });
    expect(() => verifySignedPdf(single, noTsa, { tenantEnvironment: 'LIVE' })).toThrow(/SIGNING_PRODUCTION_TSA_PIN_SET_EMPTY/);

    expect(() =>
      loadProductionQualifiedTrustStore({ caCertPems: [ca.caCertPem!], tsaCertPems: [ca.tsaCertPem!], allowedProductionSpkiPins: [caPin], environment: 'LIVE' })
    ).toThrow(/SIGNING_UNPINNED_TSA_CERT_REJECTED/);
    expect(() => verifySignedPdf(single, createTrustStoreFromCa(ca), { tenantEnvironment: 'LIVE' })).toThrow(
      /SIGNING_SYNTHETIC_CA_FORBIDDEN_IN_PRODUCTION|SIGNING_PRODUCTION_TRUST_STORE_UNPINNED/
    );
  });
});
