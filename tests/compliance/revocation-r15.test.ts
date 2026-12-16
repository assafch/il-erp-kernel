// REG-03 Round 15 regressions: future-dated revocation evidence and revoked TSA must not validate a signature.
import { describe, expect, it } from 'vitest';
import {
  createIsraeliCaTrustAnchor,
  createTrustStoreFromCa,
  issueQualifiedCertificate,
  signDocumentPdf,
  verifySignedPdf,
} from '../../src/compliance/signing-service.js';
import * as pki from '../../src/compliance/pki-standard.js';
import { renderDocumentForChannel } from '../../src/compliance/statutory-report-renderer.js';

const DAY = 86_400_000;
const ca = createIsraeliCaTrustAnchor();
const now = new Date();
const cert = issueQualifiedCertificate(ca, {
  serialNumber: 'R15-REV-LEAF', subjectVatId: '510000011', level: 'CERTIFIED_PADES',
  validFrom: new Date(now.getTime() - DAY), validTo: new Date(now.getTime() + 365 * DAY),
});
const pdf = renderDocumentForChannel({
  status: 'FINALIZED', docType: '305', docNo: '305000099', draftUuid: 'r15', isElectronicDocument: true,
  mandatoryPrintLegendCode: null, channel: 'PDF', taxpayerName: 'בדיקה בע״מ', taxpayerVatId: '510000011',
  docDate: '2026-12-09', totalIncVatAgorot: 118000n,
} as any).pdfBytes;
const caDer = Buffer.from(ca.caCertDerBase64!, 'base64');
const certDer = Buffer.from(cert.certDerBase64!, 'base64');

function sign(opts: { ocspAt: Date; crlAt?: Date }) {
  const ocsp = pki.issueOcspResponse({
    subjectCertDer: certDer, issuerCertDer: caDer, responderPrivateKey: ca.privateKeyPem,
    status: 'GOOD', producedAt: opts.ocspAt, thisUpdate: opts.ocspAt, nextUpdate: new Date(opts.ocspAt.getTime() + DAY),
  });
  const crlDers = opts.crlAt
    ? [pki.issueX509Crl({ issuerCertDer: caDer, issuerPrivateKey: ca.privateKeyPem, thisUpdate: opts.crlAt,
        nextUpdate: new Date(opts.crlAt.getTime() + DAY), crlNumber: 9001, revoked: [] })]
    : undefined;
  return signDocumentPdf({ pdfBytes: pdf, cert, documentLabel: 'מקור', isElectronicDocument: true,
    caTrustAnchor: ca, ocspResponse: ocsp, ...(crlDers ? { crlDers } : {}) } as any);
}

describe('REG-03 R15 revocation evidence', () => {
  it('rejects a CRL dated in the future (stale OCSP + future CRL is not good evidence)', () => {
    const old = new Date(now.getTime() - 14 * DAY);
    const signed = sign({ ocspAt: old, crlAt: new Date(now.getTime() + DAY) });
    const r = verifySignedPdf(signed.signedPdfBytes, ca);
    expect(r.status).not.toMatch(/^VALID/);
  });

  it('accepts fresh OCSP issued after the signing time (valid LTV evidence)', () => {
    const signed = sign({ ocspAt: new Date(now.getTime() + 1000) });
    const r = verifySignedPdf(signed.signedPdfBytes, ca);
    expect(r.status).toMatch(/^VALID/);
  });

  it('rejects a signature whose pinned TSA certificate is revoked', () => {
    const signed = sign({ ocspAt: new Date(now.getTime() + 1000) });
    const store = createTrustStoreFromCa(ca, new Set([ca.tsaCertSerial]));
    const r = verifySignedPdf(signed.signedPdfBytes, store);
    expect(r.status).toBe('REVOKED_CERT');
    expect(r.reason).toMatch(/TSA certificate serial .* is revoked/);
  });
});
