// WP-09 (document-digital-delivery) Integration Tests:
// - Structural checks: FORCE RLS + p_tenant_iso on ledger.digital_delivery_jobs;
//   owner=il_erp_guard, search_path pinned, no PUBLIC grants on all new functions.
// - C-11: can_deliver_digital blocks when ITA s.18b(b) notice or customer consent is missing/revoked;
//   POST /v1/customers/:id/esign-consents satisfies C-11.
// - C-09: per-taxpayer signing profile required (no shared platform key).
// - C-10 (s.18b(d)): CASH and negotiable cheque blocked under SECURE_ONLY, allowed under CERTIFIED
//   (and bank transfer allowed under SECURE_ONLY).
// - End-to-end signed digital original PDF (PAdES-B-LT via signDocumentPdf) + mail outbox dispatch
//   (status='SENT', valid %PDF-, verified signature, matching pdf_sha256, one-shot original/copy).
import { createHash, randomUUID } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  configureDigitalDeliveryRuntime,
  InMemoryMailTransport,
  resetDigitalDeliveryRuntime,
} from '../../src/compliance/digital-delivery-service.js';
import {
  createIsraeliCaTrustAnchor,
  issueQualifiedCertificate,
  type SigningCertificate,
  verifySignedPdf,
} from '../../src/compliance/signing-service.js';
import { DIGITAL_DELIVERY_MODULE } from '../../src/layer5/digital-delivery-routes.js';
import { createRestServer } from '../../src/layer5/rest.js';
import { ROUTE_MODULES } from '../../src/layer5/route-modules.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import { adminTx } from '../ring4/pack-a-harness.js';
import { gatewayPool, type L5Fixture, LOOPBACK, seedL5Tenant } from './l5-harness.js';

const DB = 'il_erp_wp09_digital_delivery_test';
let A: L5Fixture;
let pool: Pool;
let restServer: Server;
let restUrl = '';
const mailTransport = new InMemoryMailTransport();

async function restHttp(
  method: 'GET' | 'POST' | 'PUT',
  path: string,
  opts: { bearer?: string; idemKey?: string; body?: unknown } = {},
): Promise<{ status: number; body: Record<string, unknown> }> {
  const headers: Record<string, string> = {};
  if (opts.bearer) headers['authorization'] = `Bearer ${opts.bearer}`;
  if (opts.idemKey) headers['idempotency-key'] = opts.idemKey;
  if (opts.body !== undefined) headers['content-type'] = 'application/json';
  const res = await fetch(`${restUrl}${path}`, {
    method,
    headers,
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
  const body = (await res.json()) as Record<string, unknown>;
  return { status: res.status, body };
}

describe('WP-09: Document digital delivery — C-09/C-10/C-11 gate, consent, PAdES signing & mail outbox', () => {
  const ca = createIsraeliCaTrustAnchor();
  let secureCert: SigningCertificate;
  let certifiedCert: SigningCertificate;
  const certsBySerial = new Map<string, SigningCertificate>();

  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedL5Tenant(DB, {
      env: 'SANDBOX',
      vatId: '510000219',
      deductionsFileNo: '910000215',
      legalName: 'חברת משלוח דיגיטלי סינתטית בע"מ',
    });

    const validFrom = new Date(Date.now() - 86_400_000);
    const validTo = new Date(Date.now() + 365 * 86_400_000);

    secureCert = issueQualifiedCertificate(ca, {
      serialNumber: 'WP09-SEC-001',
      subjectVatId: A.tenantVatId,
      level: 'SECURE_PADES',
      validFrom,
      validTo,
    });
    certifiedCert = issueQualifiedCertificate(ca, {
      serialNumber: 'WP09-CERT-001',
      subjectVatId: A.tenantVatId,
      level: 'CERTIFIED_PADES',
      validFrom,
      validTo,
    });
    certsBySerial.set(secureCert.serialNumber, secureCert);
    certsBySerial.set(certifiedCert.serialNumber, certifiedCert);

    configureDigitalDeliveryRuntime({
      mailTransport,
      certResolver: ({ certSerialNumber }) => {
        const cert = certsBySerial.get(certSerialNumber);
        return cert ? { cert, caTrustAnchor: ca } : null;
      },
    });

    pool = gatewayPool(DB, 8);
    restServer = createRestServer({
      pool,
      modules: ROUTE_MODULES,
      securityDrainIntervalMs: 0,
    });
    await new Promise<void>((resolve) => restServer.listen(0, LOOPBACK, () => resolve()));
    restUrl = `http://${LOOPBACK}:${(restServer.address() as AddressInfo).port}`;
  }, 300_000);

  afterAll(async () => {
    resetDigitalDeliveryRuntime();
    if (restServer?.listening) await new Promise<void>((resolve) => restServer.close(() => resolve()));
    await pool?.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  // ------------------------------------------------------------------ 1. Structural security contract
  it('enforces FORCE RLS + p_tenant_iso on digital_delivery_jobs and SECURITY DEFINER hygiene on all WP-09 functions', async () => {
    const tableInfo = await adminTx(DB, A.tenantId, async (c) =>
      c.query<{ relname: string; rls: boolean; force: boolean; pol: boolean }>(
        `SELECT cl.relname, cl.relrowsecurity AS rls, cl.relforcerowsecurity AS force,
                EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = cl.oid AND p.polname = 'p_tenant_iso') AS pol
           FROM pg_class cl
          WHERE cl.relnamespace = 'ledger'::regnamespace
            AND cl.relname = 'digital_delivery_jobs'`,
      ),
    );
    expect(tableInfo.rows).toHaveLength(1);
    expect(tableInfo.rows[0]).toMatchObject({
      relname: 'digital_delivery_jobs',
      rls: true,
      force: true,
      pol: true,
    });

    const fnNames = [
      'can_deliver_digital',
      'gw_esign_consent_record',
      'gw_esign_consent_list',
      'gw_doc_can_deliver_digital',
      'gw_doc_queue_digital_delivery',
      'complete_digital_delivery_job',
    ];
    const fns = await adminTx(DB, A.tenantId, async (c) =>
      c.query<{ proname: string; owner: string; secdef: boolean; pub: boolean; cfg: string[] | null }>(
        `SELECT p.proname,
                pg_get_userbyid(p.proowner) AS owner,
                p.prosecdef AS secdef,
                (p.proacl IS NULL OR EXISTS (SELECT 1 FROM aclexplode(p.proacl) x WHERE x.grantee = 0)) AS pub,
                p.proconfig AS cfg
           FROM pg_proc p
          WHERE p.pronamespace = 'ledger'::regnamespace
            AND p.proname = ANY($1::text[])
          ORDER BY 1`,
        [fnNames],
      ),
    );
    expect(fns.rows.map((r) => r.proname)).toEqual([...fnNames].sort());
    for (const fn of fns.rows) {
      expect(fn.owner, fn.proname).toBe('il_erp_guard');
      expect(fn.secdef, fn.proname).toBe(true);
      expect(fn.pub, fn.proname).toBe(false);
      expect((fn.cfg ?? []).some((x) => x.startsWith('search_path=')), fn.proname).toBe(true);
    }
  });

  // ------------------------------------------------------------------ 2. C-11 & C-09 gate progression
  let invoiceId = '';

  it('C-11 & C-09: can_deliver_digital blocks DRAFT, PRINT_ONLY, missing ITA notice, missing/revoked consent, and missing signing profile; recording consent via REST satisfies C-11', async () => {
    // Create DRAFT 305 invoice
    const created = await restHttp('POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {
        doc_type: '305',
        doc_date: '2026-06-15',
        customer_id: A.customers.b2b1,
        lines: [
          {
            item_id: A.pa.items.svc,
            description: 'שירותי משלוח דיגיטלי סינתטיים',
            quantity_scaled4: 10_000,
            unit_price_ex_vat_micros: 100_000_000,
            vat_rule_id: A.vatRules.output18,
          },
        ],
      },
    });
    expect(created.status, JSON.stringify(created.body)).toBe(201);
    invoiceId = created.body.document_id as string;

    // DRAFT must be blocked
    const draftGate = await restHttp('GET', `/v1/documents/${invoiceId}/can-deliver-digital`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(draftGate.status).toBe(200);
    expect(draftGate.body).toMatchObject({ allowed: false, reason_code: 'DOCUMENT_NOT_FINALIZED' });

    // Finalize invoice
    const fin = await restHttp('POST', `/v1/documents/${invoiceId}/finalize`, {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {},
    });
    expect(fin.status, JSON.stringify(fin.body)).toBe(200);

    // Default tenant mode is PRINT_ONLY -> blocked
    const printOnlyGate = await restHttp('GET', `/v1/documents/${invoiceId}/can-deliver-digital`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(printOnlyGate.body).toMatchObject({ allowed: false, reason_code: 'ESIGN_MODE_PRINT_ONLY' });

    // Switch tenant to SECURE_ONLY without s.18b(b) assessing-officer notice -> blocked
    await adminTx(DB, A.tenantId, async (c) => {
      await c.query(
        `UPDATE ledger.tenants SET esign_mode = 'SECURE_ONLY', esign_ita_notice_sent_at = NULL WHERE id = $1`,
        [A.tenantId],
      );
    });
    const noNoticeGate = await restHttp('GET', `/v1/documents/${invoiceId}/can-deliver-digital`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(noNoticeGate.body).toMatchObject({
      allowed: false,
      reason_code: 'ESIGN_18B_B_MISSING_NOTICE',
      signature_mode: 'DIGITAL_SECURE',
    });

    // Record s.18b(b) ITA assessing-officer notice -> now blocked on missing customer consent (C-11)
    await adminTx(DB, A.tenantId, async (c) => {
      await c.query(
        `UPDATE ledger.tenants
            SET esign_ita_notice_sent_at = '2026-01-01',
                esign_ita_notice_ref = 'ITA-18B-2026-0001'
          WHERE id = $1`,
        [A.tenantId],
      );
    });
    const noConsentGate = await restHttp('GET', `/v1/documents/${invoiceId}/can-deliver-digital`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(noConsentGate.body).toMatchObject({
      allowed: false,
      reason_code: 'CUSTOMER_ESIGN_CONSENT_MISSING',
    });

    // Record customer e-sign consent via POST /v1/customers/:id/esign-consents
    const grantRes = await restHttp('POST', `/v1/customers/${A.customers.b2b1}/esign-consents`, {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {
        event_kind: 'GRANTED',
        consent_method: 'EMAIL_OPT_IN',
        consented_email: 'billing-b2b1@example.co.il',
        evidence_ref: 'OPTIN-TICKET-2026-001',
      },
    });
    expect(grantRes.status, JSON.stringify(grantRes.body)).toBe(201);
    expect(grantRes.body).toMatchObject({
      customer_id: A.customers.b2b1,
      event_kind: 'GRANTED',
      consented_email: 'billing-b2b1@example.co.il',
    });

    // Verify consent listing
    const listRes = await restHttp('GET', `/v1/customers/${A.customers.b2b1}/esign-consents`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(listRes.status).toBe(200);
    expect(listRes.body.latest_status).toBe('GRANTED');
    expect((listRes.body.consents as unknown[]).length).toBe(1);

    // Still missing per-taxpayer signing profile (C-09)
    const noProfileGate = await restHttp('GET', `/v1/documents/${invoiceId}/can-deliver-digital`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(noProfileGate.body).toMatchObject({
      allowed: false,
      reason_code: 'TENANT_SIGNING_PROFILE_MISSING',
    });

    // Provision per-taxpayer SECURE_PADES signing profile for this tenant
    await adminTx(DB, A.tenantId, async (c) => {
      await c.query(
        `INSERT INTO ledger.tenant_signing_profiles (
           tenant_id, signature_level, provider_name, kms_key_arn_or_ref,
           cert_serial_number, cert_subject_vat_id, cert_issuer_dn,
           valid_from, valid_to, is_active
         ) VALUES ($1, 'SECURE_PADES', 'TENANT_AWS_KMS', $2, $3, $4, $5, $6, $7, true)`,
        [
          A.tenantId,
          `arn:aws:kms:il-central-1:111122223333:key/${randomUUID()}`,
          secureCert.serialNumber,
          secureCert.subjectVatId,
          secureCert.issuerDn,
          secureCert.validFrom.toISOString(),
          secureCert.validTo.toISOString(),
        ],
      );
    });

    const allowedGate = await restHttp('GET', `/v1/documents/${invoiceId}/can-deliver-digital`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(allowedGate.body).toMatchObject({
      allowed: true,
      reason_code: null,
      signature_mode: 'DIGITAL_SECURE',
      cert_serial_number: secureCert.serialNumber,
      cert_subject_vat_id: A.tenantVatId,
      consented_email: 'billing-b2b1@example.co.il',
    });

    // Revoke consent -> gate must block again (C-11)
    const revokeRes = await restHttp('POST', `/v1/customers/${A.customers.b2b1}/esign-consents`, {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {
        event_kind: 'REVOKED',
        consent_method: 'REVOCATION_REQUEST',
        consented_email: 'billing-b2b1@example.co.il',
        evidence_ref: 'REVOKE-TICKET-2026-002',
      },
    });
    expect(revokeRes.status).toBe(201);
    const revokedGate = await restHttp('GET', `/v1/documents/${invoiceId}/can-deliver-digital`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(revokedGate.body).toMatchObject({
      allowed: false,
      reason_code: 'CUSTOMER_ESIGN_CONSENT_REVOKED',
    });

    // Re-grant consent for subsequent tests
    const regrantRes = await restHttp('POST', `/v1/customers/${A.customers.b2b1}/esign-consents`, {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {
        event_kind: 'GRANTED',
        consent_method: 'SIGNED_CONTRACT',
        consented_email: 'billing-b2b1@example.co.il',
        evidence_ref: 'CONTRACT-2026-003',
      },
    });
    expect(regrantRes.status).toBe(201);
  });

  // ------------------------------------------------------------------ 3. C-10 (s.18b(d)) cash / negotiable cheque guard
  let cashReceiptId = '';
  let negChequeReceiptId = '';
  let bankTransferReceiptId = '';

  it('C-10 (s.18b(d)): blocks CASH and negotiable cheque under SECURE_ONLY, allows bank transfer under SECURE_ONLY, and allows CASH/cheque under CERTIFIED', async () => {
    async function createFinalizedReceipt(paymentBody: Record<string, unknown>): Promise<string> {
      const draft = await restHttp('POST', '/v1/documents', {
        bearer: A.ownerIntegrationKey,
        idemKey: randomUUID(),
        body: {
          doc_type: '400',
          doc_date: '2026-06-15',
          customer_id: A.customers.b2b1,
          notes: 'קבלה סינתטית לבדיקת C-10',
        },
      });
      expect(draft.status, JSON.stringify(draft.body)).toBe(201);
      const docId = draft.body.document_id as string;

      const pay = await restHttp('POST', `/v1/documents/${docId}/payment-lines`, {
        bearer: A.ownerIntegrationKey,
        idemKey: randomUUID(),
        body: {
          recipient_signer_name: 'אסף בודק סינתטי',
          ...paymentBody,
        },
      });
      expect(pay.status, JSON.stringify(pay.body)).toBe(200);

      const fin = await restHttp('POST', `/v1/documents/${docId}/finalize`, {
        bearer: A.ownerIntegrationKey,
        idemKey: randomUUID(),
        body: {},
      });
      expect(fin.status, JSON.stringify(fin.body)).toBe(200);
      return docId;
    }

    // 1. CASH receipt (method '1', within C-22 cap)
    cashReceiptId = await createFinalizedReceipt({
      payment_method: '1',
      amount_agorot: 5_000,
    });

    // 2. Negotiable cheque receipt (method '2', is_non_negotiable_check = false)
    negChequeReceiptId = await createFinalizedReceipt({
      payment_method: '2',
      bank_code: 12,
      bank_branch: 600,
      bank_account_norm: '654321',
      check_no_norm: '900123',
      is_non_negotiable_check: false,
      payee_name_specified: true,
      payee_name: 'חברת משלוח דיגיטלי סינתטית בע"מ',
      due_date: '2026-07-01',
      amount_agorot: 15_000,
    });

    // 3. Bank transfer receipt (method '4')
    bankTransferReceiptId = await createFinalizedReceipt({
      payment_method: '4',
      bank_code: 12,
      bank_branch: 600,
      bank_account_norm: '123456',
      due_date: '2026-06-15',
      amount_agorot: 20_000,
    });

    // Under SECURE_ONLY: CASH and negotiable cheque MUST be blocked
    const cashGateSec = await restHttp('GET', `/v1/documents/${cashReceiptId}/can-deliver-digital`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(cashGateSec.body).toMatchObject({
      allowed: false,
      reason_code: 'CASH_OR_NEGOTIABLE_CHEQUE_REQUIRES_CERTIFIED_SIGNATURE',
      signature_mode: 'DIGITAL_SECURE',
    });

    // Direct delivery attempt on CASH receipt under SECURE_ONLY must fail with 422
    const cashDeliverBlocked = await restHttp('POST', `/v1/documents/${cashReceiptId}/deliver-digital`, {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {},
    });
    expect(cashDeliverBlocked.status, JSON.stringify(cashDeliverBlocked.body)).toBe(422);
    expect(cashDeliverBlocked.body.code).toBe('CASH_OR_NEGOTIABLE_CHEQUE_REQUIRES_CERTIFIED_SIGNATURE');

    const chequeGateSec = await restHttp('GET', `/v1/documents/${negChequeReceiptId}/can-deliver-digital`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(chequeGateSec.body).toMatchObject({
      allowed: false,
      reason_code: 'CASH_OR_NEGOTIABLE_CHEQUE_REQUIRES_CERTIFIED_SIGNATURE',
      signature_mode: 'DIGITAL_SECURE',
    });

    // Under SECURE_ONLY: bank transfer IS allowed
    const bankGateSec = await restHttp('GET', `/v1/documents/${bankTransferReceiptId}/can-deliver-digital`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(bankGateSec.body).toMatchObject({
      allowed: true,
      reason_code: null,
      signature_mode: 'DIGITAL_SECURE',
    });

    // Upgrade tenant to CERTIFIED + provision per-taxpayer CERTIFIED_PADES profile
    await adminTx(DB, A.tenantId, async (c) => {
      await c.query(`UPDATE ledger.tenants SET esign_mode = 'CERTIFIED' WHERE id = $1`, [A.tenantId]);
      await c.query(
        `INSERT INTO ledger.tenant_signing_profiles (
           tenant_id, signature_level, provider_name, kms_key_arn_or_ref,
           cert_serial_number, cert_subject_vat_id, cert_issuer_dn,
           valid_from, valid_to, is_active
         ) VALUES ($1, 'CERTIFIED_PADES', 'COMSIGN', $2, $3, $4, $5, $6, $7, true)`,
        [
          A.tenantId,
          `comsign:il:${randomUUID()}`,
          certifiedCert.serialNumber,
          certifiedCert.subjectVatId,
          certifiedCert.issuerDn,
          certifiedCert.validFrom.toISOString(),
          certifiedCert.validTo.toISOString(),
        ],
      );
    });

    // Under CERTIFIED: CASH and negotiable cheque are NOW allowed
    const cashGateCert = await restHttp('GET', `/v1/documents/${cashReceiptId}/can-deliver-digital`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(cashGateCert.body).toMatchObject({
      allowed: true,
      reason_code: null,
      signature_mode: 'DIGITAL_CERTIFIED',
      cert_serial_number: certifiedCert.serialNumber,
    });

    const chequeGateCert = await restHttp('GET', `/v1/documents/${negChequeReceiptId}/can-deliver-digital`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(chequeGateCert.body).toMatchObject({
      allowed: true,
      reason_code: null,
      signature_mode: 'DIGITAL_CERTIFIED',
    });
  });

  // ------------------------------------------------------------------ 4. End-to-end signed PDF original + mail outbox
  it('end-to-end: renders signed PAdES-B-LT original PDF ("מקור" + "מסמך ממוחשב"), dispatches mail job to SENT, verifies signature & pdf_sha256, and enforces one-shot original on re-delivery', async () => {
    mailTransport.clear();

    const first = await restHttp('POST', `/v1/documents/${invoiceId}/deliver-digital`, {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {},
    });
    expect(first.status, JSON.stringify(first.body)).toBe(200);
    expect(first.body).toMatchObject({
      document_id: invoiceId,
      doc_type: '305',
      recipient_email: 'billing-b2b1@example.co.il',
      signature_mode: 'DIGITAL_CERTIFIED',
      status: 'SENT',
      attempts: 1,
      copy_label: 'מקור',
      claimed_original: true,
      electronic_doc_label: 'מסמך ממוחשב',
      cert_serial_number: certifiedCert.serialNumber,
      cert_subject_vat_id: A.tenantVatId,
      signature_level: 'CERTIFIED_PADES',
      has_dss_ltv: true,
    });
    expect(first.body.sent_at).toBeTruthy();
    expect(first.body.mail_message_id).toBeTruthy();

    // Mail transport received the signed PDF
    expect(mailTransport.sent).toHaveLength(1);
    const sentMsg = mailTransport.sent[0]!;
    const pdfBytes = sentMsg.attachmentPdfBytes;
    expect(pdfBytes.subarray(0, 5).toString('ascii')).toBe('%PDF-');

    const actualSha256 = createHash('sha256').update(pdfBytes).digest('hex');
    expect(first.body.pdf_sha256).toBe(actualSha256);
    expect(sentMsg).toMatchObject({
      jobId: first.body.job_id,
      documentId: invoiceId,
      to: 'billing-b2b1@example.co.il',
      pdfSha256: actualSha256,
      signatureMode: 'DIGITAL_CERTIFIED',
    });

    // Independent cryptographic PAdES-B-LT verification
    const verified = verifySignedPdf(pdfBytes, ca, {
      requireElectronicLegend: true,
      tenantEnvironment: 'SANDBOX',
    });
    expect(verified.valid, verified.reason).toBe(true);
    expect(verified.derivedLevel).toBe('CERTIFIED_PADES');
    expect(verified.certSerialNumber).toBe(certifiedCert.serialNumber);
    expect(verified.certSubjectVatId).toBe(A.tenantVatId);
    expect(verified.hasDssLtv).toBe(true);
    expect(verified.hasElectronicLegend).toBe(true);
    expect(verified.documentLabel).toBe('מקור');

    // Outbox row persisted in PostgreSQL with status='SENT' and matching pdf_sha256
    const jobRow = await adminTx(DB, A.tenantId, async (c) =>
      c.query<{ status: string; attempts: number; pdf_sha256: string; sent_at: Date | null }>(
        `SELECT status, attempts, pdf_sha256, sent_at
           FROM ledger.digital_delivery_jobs
          WHERE tenant_id = $1 AND id = $2`,
        [A.tenantId, first.body.job_id],
      ),
    );
    expect(jobRow.rows).toHaveLength(1);
    expect(jobRow.rows[0]).toMatchObject({
      status: 'SENT',
      attempts: 1,
      pdf_sha256: actualSha256,
    });
    expect(jobRow.rows[0]!.sent_at).not.toBeNull();

    // Second digital delivery on same document must emit 'העתק' (one-shot original invariant)
    const second = await restHttp('POST', `/v1/documents/${invoiceId}/deliver-digital`, {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: { recipient_email: 'copy-recipient@example.co.il' },
    });
    expect(second.status, JSON.stringify(second.body)).toBe(200);
    expect(second.body).toMatchObject({
      document_id: invoiceId,
      recipient_email: 'copy-recipient@example.co.il',
      status: 'SENT',
      copy_label: 'העתק',
      claimed_original: false,
      electronic_doc_label: 'מסמך ממוחשב',
    });
  });
});
