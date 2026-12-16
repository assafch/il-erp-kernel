// Layer 5 — webhook sender + outbox worker (spec §2.1, L5-ADJ-16).
// Socket-level anti-SSRF: one DNS resolution, bogon check on every answer, the verified
// IP is pinned into the TCP connect() (SNI / Host stay the original name), port 443 only,
// TLS >= 1.2, no redirects followed, 3 s connect / 10 s total, at most 4 KB of response read.
import https from 'node:https';
import tls from 'node:tls';
import type { Client } from 'pg';
import { assertWebhookUrl, resolveAndPin, systemResolver, WebhookUrlRejected, type WebhookResolver } from './ssrf.js';
import { EVENT_ID_HEADER, SIGNATURE_HEADER, signWebhook } from './signature.js';

export const WEBHOOK_PORT = 443;
export const CONNECT_TIMEOUT_MS = 3_000;
export const TOTAL_TIMEOUT_MS = 10_000;
export const MAX_RESPONSE_BYTES = 4 * 1024;

/** Opens the TLS socket. Always called with host = pinned IP and port = 443. */
export type TlsConnector = (opts: tls.ConnectionOptions & { host: string; port: number; servername: string }) => tls.TLSSocket;

export interface SenderDeps {
  resolver?: WebhookResolver;
  connect?: TlsConnector;
  nowSec?: () => number;
  connectTimeoutMs?: number;
  totalTimeoutMs?: number;
}

export interface WebhookSendRequest {
  url: string;
  eventId: string;
  rawBody: string;
  /** [primary] or [primary, secondary] (plaintext, already decrypted by the caller's KMS hook). */
  secrets: Buffer[];
}

export interface WebhookSendResult {
  ok: boolean;
  httpStatus: number | null;
  error: string | null;
  pinnedAddress: string | null;
  responseBytesRead: number;
}

const failed = (error: string, pinnedAddress: string | null = null, httpStatus: number | null = null): WebhookSendResult => ({
  ok: false,
  httpStatus,
  error,
  pinnedAddress,
  responseBytesRead: 0,
});

export async function sendWebhook(req: WebhookSendRequest, deps: SenderDeps = {}): Promise<WebhookSendResult> {
  let url: URL;
  let pinned: { address: string; family: 4 | 6 };
  try {
    url = assertWebhookUrl(req.url);
    pinned = await resolveAndPin(url.hostname, deps.resolver ?? systemResolver);
  } catch (e) {
    return failed(e instanceof WebhookUrlRejected ? e.reason : 'DNS_ERROR');
  }

  const hostname = url.hostname;
  const canonicalPath = `${url.pathname}${url.search}`;
  const timestampSec = (deps.nowSec ?? (() => Math.floor(Date.now() / 1000)))();
  const body = Buffer.from(req.rawBody, 'utf8');
  const signature = signWebhook(req.secrets, { timestampSec, eventId: req.eventId, canonicalPath, rawBody: body });
  const connect: TlsConnector = deps.connect ?? ((o) => tls.connect(o));

  // A single-use agent whose only way to open a socket is the pinned connector.
  const agent = new https.Agent({ keepAlive: false, maxSockets: 1 });
  (agent as unknown as { createConnection: () => tls.TLSSocket }).createConnection = () =>
    connect({
      host: pinned.address,
      port: WEBHOOK_PORT,
      servername: hostname,
      minVersion: 'TLSv1.2',
      ALPNProtocols: ['http/1.1'],
      rejectUnauthorized: true,
    });

  return new Promise<WebhookSendResult>((resolve) => {
    let settled = false;
    let bytes = 0;
    const finish = (r: WebhookSendResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(totalTimer);
      clearTimeout(connectTimer);
      agent.destroy();
      resolve(r);
    };
    const request = https.request({
      agent,
      host: hostname,
      port: WEBHOOK_PORT,
      method: 'POST',
      path: canonicalPath,
      headers: {
        Host: hostname,
        'Content-Type': 'application/json',
        'Content-Length': String(body.length),
        'User-Agent': 'il-erp-kernel-webhooks/1',
        [SIGNATURE_HEADER]: signature,
        [EVENT_ID_HEADER]: req.eventId,
      },
    });
    const totalTimer = setTimeout(() => {
      request.destroy();
      finish(failed('TIMEOUT_TOTAL', pinned.address));
    }, deps.totalTimeoutMs ?? TOTAL_TIMEOUT_MS);
    const connectTimer = setTimeout(() => {
      request.destroy();
      finish(failed('TIMEOUT_CONNECT', pinned.address));
    }, deps.connectTimeoutMs ?? CONNECT_TIMEOUT_MS);
    request.on('socket', (sock) => {
      sock.once('secureConnect', () => clearTimeout(connectTimer));
    });
    request.on('error', (err: NodeJS.ErrnoException) => {
      finish(failed(`NETWORK_${err.code ?? 'ERROR'}`.slice(0, 60), pinned.address));
    });
    request.on('response', (res) => {
      clearTimeout(connectTimer);
      const status = res.statusCode ?? 0;
      res.on('data', (chunk: Buffer) => {
        bytes += chunk.length;
        if (bytes >= MAX_RESPONSE_BYTES) res.destroy(); // never read more than 4 KB
      });
      const done = () => {
        const responseBytesRead = Math.min(bytes, MAX_RESPONSE_BYTES);
        if (status >= 300 && status < 400) {
          finish({ ...failed('REDIRECT_REFUSED', pinned.address, status), responseBytesRead });
        } else if (status >= 200 && status < 300) {
          finish({ ok: true, httpStatus: status, error: null, pinnedAddress: pinned.address, responseBytesRead });
        } else {
          finish({ ...failed(`HTTP_${status}`, pinned.address, status), responseBytesRead });
        }
      };
      res.on('end', done);
      res.on('close', done);
      res.on('error', done);
    });
    request.end(body);
  });
}

// ---------------------------------------------------------------------------
// Outbox worker: claim (lease) -> send -> mark delivered / failed (fenced).
// The client must be in role il_erp_webhook_worker (or il_erp_guard).
// ---------------------------------------------------------------------------
export interface ClaimedDelivery {
  delivery_id: string;
  tenant_id: string;
  environment: 'LIVE' | 'SANDBOX';
  endpoint_id: string;
  endpoint_url: string;
  event_id: string;
  event_type: string;
  payload_jsonb: Record<string, unknown>;
  attempt_count: number;
  locked_until: Date;
  kms_key_version: number;
  primary_secret_enc: Buffer;
  secondary_secret_enc: Buffer | null;
}

/** Decrypts a secret column (KMS / AEAD lives in Layer 6; the worker only receives a hook). */
export type SecretDecryptor = (ciphertext: Buffer, ctx: { tenantId: string; endpointId: string; kmsKeyVersion: number }) => Buffer;

export async function claimWebhookDeliveries(client: Client, batchSize = 25, leaseSeconds = 60): Promise<ClaimedDelivery[]> {
  const r = await client.query<ClaimedDelivery>(`SELECT * FROM ledger.webhook_claim_deliveries($1, $2)`, [batchSize, leaseSeconds]);
  return r.rows;
}

export async function runWebhookWorkerOnce(
  client: Client,
  opts: { decrypt: SecretDecryptor; batchSize?: number; leaseSeconds?: number; deps?: SenderDeps }
): Promise<Array<{ deliveryId: string; outcome: 'DELIVERED' | 'RETRYING' | 'DEAD_LETTER'; result: WebhookSendResult }>> {
  const claimed = await claimWebhookDeliveries(client, opts.batchSize, opts.leaseSeconds);
  const out: Array<{ deliveryId: string; outcome: 'DELIVERED' | 'RETRYING' | 'DEAD_LETTER'; result: WebhookSendResult }> = [];
  for (const d of claimed) {
    const ctx = { tenantId: d.tenant_id, endpointId: d.endpoint_id, kmsKeyVersion: d.kms_key_version };
    const secrets = [opts.decrypt(d.primary_secret_enc, ctx)];
    if (d.secondary_secret_enc) secrets.push(opts.decrypt(d.secondary_secret_enc, ctx));
    const result = await sendWebhook(
      { url: d.endpoint_url, eventId: d.event_id, rawBody: JSON.stringify(d.payload_jsonb), secrets },
      opts.deps
    );
    if (result.ok) {
      await client.query(`SELECT ledger.webhook_mark_delivered($1, $2::smallint, $3)`, [d.delivery_id, d.attempt_count, result.httpStatus]);
      out.push({ deliveryId: d.delivery_id, outcome: 'DELIVERED', result });
    } else {
      const m = await client.query<{ s: 'RETRYING' | 'DEAD_LETTER' }>(
        `SELECT ledger.webhook_mark_failed($1, $2::smallint, $3, $4) AS s`,
        [d.delivery_id, d.attempt_count, result.httpStatus, result.error]
      );
      out.push({ deliveryId: d.delivery_id, outcome: m.rows[0]!.s, result });
    }
  }
  return out;
}
