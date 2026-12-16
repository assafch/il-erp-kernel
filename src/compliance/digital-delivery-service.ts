// WP-09 (document-digital-delivery): Statutory gate enforcement, signed digital original PDF
// rendering (C-09 per-taxpayer certificate, C-10 s.18b(d) cash/cheque guard, C-11 ITA notice
// and customer consent), and pluggable mail outbox dispatch.
import { createHash, randomUUID } from 'node:crypto';
import type { ClientBase } from 'pg';
import { ProblemError } from '../layer5/errors.js';
import {
  type IsraeliCaTrustAnchor,
  type SignatureLevel,
  type SignDocumentPdfParams,
  signDocumentPdf,
  type SigningCertificate,
} from './signing-service.js';
import {
  claimAndRenderDocumentForChannel,
  getStatutoryDocumentTitleHe,
} from './statutory-report-renderer.js';

export type DigitalSignatureMode = 'DIGITAL_CERTIFIED' | 'DIGITAL_SECURE';

export interface DigitalDeliveryActorContext {
  tenant_id: string;
  actor_user_id: string;
}

export interface DigitalDeliveryGateResult {
  allowed: boolean;
  reason_code: string | null;
  signature_mode: DigitalSignatureMode | null;
  tenant_esign_mode?: string;
  document_id?: string;
  doc_type?: string;
  doc_no?: string | null;
  customer_id?: string | null;
  signing_profile_id?: string | null;
  cert_serial_number?: string | null;
  cert_subject_vat_id?: string | null;
  customer_consent_id?: string | null;
  consented_email?: string | null;
  already_issued_original?: boolean;
  blocked_payment_count?: number;
}

export interface QueuedDigitalDeliveryJob {
  job_id: string;
  document_id: string;
  doc_type: string;
  doc_no: string | null;
  recipient_email: string;
  signature_mode: DigitalSignatureMode;
  pdf_sha256: string | null;
  status: 'QUEUED' | 'SENT' | 'FAILED' | 'CANCELLED';
  attempts: number;
  created_by: string;
  created_at: string;
  sent_at: string | null;
  signing_profile_id: string;
  cert_serial_number: string;
  cert_subject_vat_id: string;
  customer_consent_id: string | null;
  already_issued_original: boolean;
}

export interface ResolvedTenantSigningMaterial {
  cert: SigningCertificate;
  caTrustAnchor?: IsraeliCaTrustAnchor;
  signer?: SignDocumentPdfParams['signer'];
  tsaSigner?: SignDocumentPdfParams['tsaSigner'];
}

export type SigningCertificateResolver = (params: {
  tenantId: string;
  signingProfileId: string;
  certSerialNumber: string;
  certSubjectVatId: string;
  signatureMode: DigitalSignatureMode;
}) => Promise<ResolvedTenantSigningMaterial | null> | ResolvedTenantSigningMaterial | null;

export interface DigitalDeliveryMailMessage {
  jobId: string;
  tenantId: string;
  documentId: string;
  docType: string;
  docNo: string | null;
  to: string;
  subject: string;
  bodyText: string;
  attachmentFilename: string;
  attachmentContentType: 'application/pdf';
  attachmentPdfBytes: Buffer;
  pdfSha256: string;
  signatureMode: DigitalSignatureMode;
}

export interface MailTransportResult {
  messageId: string;
  acceptedAtIso: string;
}

export interface MailTransport {
  send(message: DigitalDeliveryMailMessage): Promise<MailTransportResult>;
}

/** In-memory stub transport for tests and offline verification. */
export class InMemoryMailTransport implements MailTransport {
  readonly sent: DigitalDeliveryMailMessage[] = [];
  failNextWith: Error | null = null;

  async send(message: DigitalDeliveryMailMessage): Promise<MailTransportResult> {
    if (this.failNextWith) {
      const err = this.failNextWith;
      this.failNextWith = null;
      throw err;
    }
    this.sent.push(message);
    return {
      messageId: `mem-${randomUUID()}`,
      acceptedAtIso: new Date().toISOString(),
    };
  }

  clear(): void {
    this.sent.length = 0;
    this.failNextWith = null;
  }
}

export interface DigitalDeliveryRuntime {
  certResolver?: SigningCertificateResolver;
  mailTransport?: MailTransport;
}

let defaultRuntime: DigitalDeliveryRuntime = {};

/** Configures the runtime signing certificate resolver and mail transport used by REST delivery handlers. */
export function configureDigitalDeliveryRuntime(runtime: DigitalDeliveryRuntime): void {
  defaultRuntime = { ...defaultRuntime, ...runtime };
}

/** Clears the configured runtime (used in test teardown). */
export function resetDigitalDeliveryRuntime(): void {
  defaultRuntime = {};
}

export interface DeliverDigitalDocumentInput {
  document_id: string;
  recipient_email?: string;
  queue_only?: boolean;
  include_pdf_base64?: boolean;
}

export interface DeliverDigitalDocumentResult {
  job_id: string;
  document_id: string;
  doc_type: string;
  doc_title_he: string;
  doc_no: string | null;
  recipient_email: string;
  signature_mode: DigitalSignatureMode;
  status: 'QUEUED' | 'SENT' | 'FAILED' | 'CANCELLED';
  attempts: number;
  sent_at: string | null;
  copy_label: 'מקור' | 'העתק';
  claimed_original: boolean;
  electronic_doc_label: 'מסמך ממוחשב';
  cert_serial_number: string;
  cert_subject_vat_id: string;
  signature_level: SignatureLevel;
  has_dss_ltv: boolean;
  signed_at_iso: string;
  pdf_sha256: string;
  pdf_byte_length: number;
  filename: string;
  mail_message_id: string | null;
  pdf_base64?: string;
}

function safeFileSegment(raw: string | null, fallback: string): string {
  const cleaned = (raw ?? '').replace(/[^A-Za-z0-9_-]/g, '');
  return cleaned.length > 0 ? cleaned : fallback;
}

function expectedSignatureLevel(mode: DigitalSignatureMode): SignatureLevel {
  return mode === 'DIGITAL_CERTIFIED' ? 'CERTIFIED_PADES' : 'SECURE_PADES';
}

/** Queries the single authoritative statutory gate in PostgreSQL. */
export async function checkCanDeliverDigital(
  client: ClientBase,
  tenantId: string,
  documentId: string,
): Promise<DigitalDeliveryGateResult> {
  const res = await client.query<{ r: DigitalDeliveryGateResult }>(
    `SELECT ledger.can_deliver_digital($1, $2) AS r`,
    [tenantId, documentId],
  );
  return res.rows[0]!.r;
}

/**
 * End-to-end digital delivery pipeline:
 *  1. Enforces `ledger.can_deliver_digital` and queues a `QUEUED` outbox job via
 *     `ledger.gw_doc_queue_digital_delivery`.
 *  2. Resolves and validates the tenant's own per-taxpayer signing certificate (C-09).
 *  3. Claims one-shot `'מקור'` (or `'העתק'` on re-delivery) and renders tagged PDF/UA-1
 *     via `claimAndRenderDocumentForChannel` in `DIGITAL_CERTIFIED` or `DIGITAL_SECURE` mode.
 *  4. Signs the PDF with PAdES-B-LT via `signDocumentPdf` (with `'מסמך ממוחשב'` legend).
 *  5. Dispatches the signed PDF via `MailTransport` (unless `queue_only: true`) and updates
 *     the outbox job row to `'SENT'` (or `'FAILED'`) with the final signed `pdf_sha256`.
 */
export async function deliverDigitalDocument(
  client: ClientBase,
  ctx: DigitalDeliveryActorContext,
  input: DeliverDigitalDocumentInput,
  runtimeOverrides?: DigitalDeliveryRuntime,
): Promise<DeliverDigitalDocumentResult> {
  const certResolver = runtimeOverrides?.certResolver ?? defaultRuntime.certResolver;
  const mailTransport = runtimeOverrides?.mailTransport ?? defaultRuntime.mailTransport;

  // 1. Run single statutory gate + create QUEUED outbox job inside PG
  const queuePayload: Record<string, unknown> = {
    document_id: input.document_id,
    ...(input.recipient_email ? { recipient_email: input.recipient_email } : {}),
  };
  const queueRes = await client.query<{ r: QueuedDigitalDeliveryJob }>(
    `SELECT ledger.gw_doc_queue_digital_delivery($1::jsonb) AS r`,
    [JSON.stringify(queuePayload)],
  );
  const job = queueRes.rows[0]!.r;

  // 2. Resolve per-taxpayer certificate & verify C-09 invariants (no shared platform key)
  if (!certResolver) {
    throw new ProblemError(
      503,
      'SIGNING_CERT_RESOLVER_NOT_CONFIGURED',
      'no per-taxpayer signing certificate resolver is configured for digital delivery',
    );
  }
  const material = await certResolver({
    tenantId: ctx.tenant_id,
    signingProfileId: job.signing_profile_id,
    certSerialNumber: job.cert_serial_number,
    certSubjectVatId: job.cert_subject_vat_id,
    signatureMode: job.signature_mode,
  });
  if (!material) {
    throw new ProblemError(
      422,
      'SIGNING_CERTIFICATE_UNAVAILABLE',
      `signing certificate ${job.cert_serial_number} could not be resolved for tenant`,
    );
  }

  const reqLevel = expectedSignatureLevel(job.signature_mode);
  if (material.cert.subjectVatId !== job.cert_subject_vat_id) {
    throw new ProblemError(
      422,
      'SIGNING_CERT_VAT_MISMATCH',
      'certificate subject VAT ID does not match tenant taxpayer VAT ID (C-09)',
    );
  }
  if (material.cert.serialNumber !== job.cert_serial_number) {
    throw new ProblemError(
      422,
      'SIGNING_CERT_SERIAL_MISMATCH',
      'certificate serial number does not match active tenant signing profile (C-09)',
    );
  }
  if (material.cert.level !== reqLevel) {
    throw new ProblemError(
      422,
      'SIGNING_CERT_LEVEL_MISMATCH',
      `certificate level ${material.cert.level} does not match required ${reqLevel}`,
    );
  }

  // 3. Atomically claim one-shot original (or read copy) and render tagged PDF/UA-1
  const preClaimHash = createHash('sha256')
    .update(`digital-original:${ctx.tenant_id}:${input.document_id}:${job.job_id}`)
    .digest();
  const storageUri = `worm://digital-originals/${ctx.tenant_id}/${input.document_id}/${job.job_id}.pdf`;

  const rendered = await claimAndRenderDocumentForChannel(client, {
    tenantId: ctx.tenant_id,
    documentId: input.document_id,
    actorUserId: ctx.actor_user_id,
    channel: 'PDF',
    deliveryMode: job.signature_mode,
    signingProfileId: job.signing_profile_id,
    customerConsentId: job.customer_consent_id,
    deliveredToEmail: job.recipient_email,
    pdfSha256: preClaimHash,
    pdfStorageUri: storageUri,
  });

  const copyLabel: 'מקור' | 'העתק' = rendered.copyStatusBadge === 'מקור' ? 'מקור' : 'העתק';

  // 4. Sign the rendered PDF with PAdES-B-LT using the tenant's own certificate
  const signed = signDocumentPdf({
    pdfBytes: rendered.pdfBytes,
    cert: material.cert,
    documentLabel: copyLabel,
    isElectronicDocument: true,
    caTrustAnchor: material.caTrustAnchor,
    signer: material.signer,
    tsaSigner: material.tsaSigner,
  });

  const pdfSha256 = signed.pdfSha256.toString('hex');
  const safeNo = safeFileSegment(job.doc_no, input.document_id.slice(0, 8));
  const copyAscii = copyLabel === 'מקור' ? 'original' : 'copy';
  const filename = `doc-${job.doc_type}-${safeNo}-${copyAscii}-signed.pdf`;
  const docTitleHe = getStatutoryDocumentTitleHe(job.doc_type);

  // 5. Dispatch via MailTransport (unless queue_only) and update outbox status
  let finalStatus: 'QUEUED' | 'SENT' | 'FAILED' | 'CANCELLED' = job.status;
  let finalAttempts = job.attempts;
  let finalSentAt = job.sent_at;
  let mailMessageId: string | null = null;

  if (!input.queue_only) {
    if (!mailTransport) {
      throw new ProblemError(
        503,
        'MAIL_TRANSPORT_NOT_CONFIGURED',
        'no mail transport is configured for digital delivery dispatch',
      );
    }

    try {
      const sentResult = await mailTransport.send({
        jobId: job.job_id,
        tenantId: ctx.tenant_id,
        documentId: input.document_id,
        docType: job.doc_type,
        docNo: job.doc_no,
        to: job.recipient_email,
        subject: `${docTitleHe} ${job.doc_no ?? ''} — מסמך ממוחשב (${copyLabel})`.trim(),
        bodyText: `מצורף ${docTitleHe} מספר ${job.doc_no ?? input.document_id} (${copyLabel}) חתום אלקטרונית כמסמך ממוחשב.`,
        attachmentFilename: filename,
        attachmentContentType: 'application/pdf',
        attachmentPdfBytes: signed.signedPdfBytes,
        pdfSha256,
        signatureMode: job.signature_mode,
      });
      mailMessageId = sentResult.messageId;

      const compRes = await client.query<{
        r: { status: 'SENT'; attempts: number; sent_at: string | null };
      }>(
        `SELECT ledger.complete_digital_delivery_job($1, 'SENT', $2, NULL) AS r`,
        [job.job_id, pdfSha256],
      );
      finalStatus = compRes.rows[0]!.r.status;
      finalAttempts = compRes.rows[0]!.r.attempts;
      finalSentAt = compRes.rows[0]!.r.sent_at;
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : String(err);
      await client.query(
        `SELECT ledger.complete_digital_delivery_job($1, 'FAILED', $2, $3)`,
        [job.job_id, pdfSha256, errMsg.slice(0, 1000)],
      );
      throw new ProblemError(502, 'DIGITAL_DELIVERY_MAIL_FAILED', `mail dispatch failed: ${errMsg}`);
    }
  }

  return {
    job_id: job.job_id,
    document_id: input.document_id,
    doc_type: job.doc_type,
    doc_title_he: docTitleHe,
    doc_no: job.doc_no,
    recipient_email: job.recipient_email,
    signature_mode: job.signature_mode,
    status: finalStatus,
    attempts: finalAttempts,
    sent_at: finalSentAt,
    copy_label: copyLabel,
    claimed_original: Boolean(rendered.claimProof?.claimedOriginal),
    electronic_doc_label: 'מסמך ממוחשב',
    cert_serial_number: signed.certSerialNumber,
    cert_subject_vat_id: signed.certSubjectVatId,
    signature_level: signed.signatureLevel,
    has_dss_ltv: signed.hasDssLtv,
    signed_at_iso: signed.signedAtIso,
    pdf_sha256: pdfSha256,
    pdf_byte_length: signed.signedPdfBytes.length,
    filename,
    mail_message_id: mailMessageId,
    ...(input.include_pdf_base64 === true ? { pdf_base64: signed.signedPdfBytes.toString('base64') } : {}),
  };
}
