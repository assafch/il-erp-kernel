// WP-08 (`shaam-customer-allocation`): Background allocation worker.
// Drains `PENDING_SHAAM` documents from `ledger.shaam_allocations` using `ShaamClient`,
// enforces per-tenant `SELECT ... FOR UPDATE` + advisory-lock OAuth2 token refresh via
// `ShaamOAuthTokenVault` (C-16), and records every outcome through `ledger.record_shaam_outcome`.
import type { Client, Pool, PoolClient } from 'pg';
import {
  canonicalizeShaamEnv,
  ShaamClient,
  ShaamOAuthTokenVault,
  type HttpTransport,
  type ShaamApprovalRequest,
  type ShaamClientConfig,
  type ShaamEnv,
} from './shaam-client.js';

export type ShaamApprovalClient = Pick<ShaamClient, 'requestInvoiceApproval'>;

export interface ShaamWorkerOptions {
  /** Process only this tenant (when omitted, discovers active tenants from ledger.tenants). */
  tenantId?: string;
  /** Maximum pending allocations claimed per tenant per tick (default 20). */
  batchSize?: number;
  /** Lease duration in seconds on shaam_allocations.locked_until (default 60). */
  leaseSeconds?: number;
  /** Optional OAuth2 scope filter when reading ledger.shaam_oauth_tokens. */
  scope?: string;
  /** 32-byte AES-256-GCM master key for ShaamOAuthTokenVault (C-16). */
  masterKey?: Buffer;
  /** Injectable HTTP transport for both OAuth2 token refresh and ITA Invoices/v2/Approval. */
  transport?: HttpTransport;
  /** Optional OAuth2 client_id / client_secret sent on refresh_token grants. */
  clientId?: string;
  clientSecret?: string;
  /** Optional ShaamClient configuration (retry/backoff/rate-limit overrides for tests). */
  clientConfig?: ShaamClientConfig;
  /** Optional custom client factory (primarily for deterministic unit/integration tests). */
  clientFactory?: (ctx: {
    tenantId: string;
    env: ShaamEnv;
    getAccessToken: () => Promise<string>;
  }) => ShaamApprovalClient;
  /** Switch into il_erp_shaam_worker when connected as il_erp_worker (default: auto). */
  useWorkerRole?: boolean;
  /** Injectable clock for deterministic testing. */
  nowFn?: () => Date;
}

export interface ShaamWorkerItemResult {
  tenantId: string;
  documentId: string;
  allocationId: string;
  shaamInvoiceId: string;
  outcome: 'APPROVED' | 'REFUSED_460' | 'REFUSED_461' | 'ERROR_RETRYABLE';
  newDocStatus: string | null;
  journalEntryNo: number | null;
  allocationNo9: string | null;
  error?: string;
}

export interface ShaamWorkerReport {
  claimed: number;
  approved: number;
  refused: number;
  retryable: number;
  errors: string[];
  results: ShaamWorkerItemResult[];
}

interface TenantTarget {
  id: string;
  environment: string;
}

interface ClaimedAllocation {
  allocation_id: string;
  document_id: string;
  shaam_invoice_id: string;
  attempt_no: number;
  actor_user_id: string;
  payload_sha256_hex: string;
  request_payload: Record<string, unknown>;
}

const CLAIM_PENDING_SQL = `
WITH latest_per_doc AS (
  SELECT DISTINCT ON (a.document_id)
    a.id AS allocation_id,
    a.document_id,
    a.shaam_invoice_id,
    a.attempt_no,
    a.actor_user_id,
    a.status,
    a.locked_until,
    encode(a.payload_sha256, 'hex') AS payload_sha256_hex,
    a.request_payload
  FROM ledger.shaam_allocations a
  JOIN ledger.documents d
    ON d.tenant_id = a.tenant_id AND d.id = a.document_id
  WHERE a.tenant_id = $1
    AND d.status = 'PENDING_SHAAM'
  ORDER BY a.document_id, a.attempt_no DESC
),
claimable AS (
  SELECT a.id
  FROM ledger.shaam_allocations a
  JOIN latest_per_doc l ON l.allocation_id = a.id
  WHERE a.tenant_id = $1
    AND l.status IN ('QUEUED', 'ERROR_RETRYABLE')
    AND (a.locked_until IS NULL OR a.locked_until <= now())
  ORDER BY a.created_at ASC, a.id ASC
  LIMIT $2
  FOR UPDATE OF a SKIP LOCKED
)
UPDATE ledger.shaam_allocations a
   SET locked_until = now() + make_interval(secs => $3::int)
  FROM claimable c, latest_per_doc l
 WHERE a.id = c.id
   AND a.id = l.allocation_id
   AND a.tenant_id = $1
RETURNING
  a.id AS allocation_id,
  a.document_id,
  a.shaam_invoice_id,
  a.attempt_no,
  a.actor_user_id,
  l.payload_sha256_hex,
  a.request_payload`;

function extractShaamError(err: unknown): {
  outcome: 'REFUSED_460' | 'REFUSED_461' | 'ERROR_RETRYABLE';
  transportOutcome: 'NOT_SENT' | 'SENT_NO_RESPONSE' | 'RESPONDED';
  errorCode: string;
  errorMsg: string;
  responsePayload: Record<string, unknown> | null;
} {
  const msg = err instanceof Error ? err.message : String(err);
  const httpMatch = /^SHAAM_HTTP_(\d{3}):\s*([\s\S]*)$/.exec(msg);
  if (httpMatch) {
    const status = Number(httpMatch[1]);
    const rawBody = httpMatch[2] ?? '';
    let parsed: Record<string, unknown> | null = null;
    try {
      const obj = JSON.parse(rawBody);
      if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
        parsed = obj as Record<string, unknown>;
      }
    } catch {
      parsed = null;
    }
    if (status === 460 || status === 461) {
      return {
        outcome: status === 461 ? 'REFUSED_461' : 'REFUSED_460',
        transportOutcome: 'RESPONDED',
        errorCode: String(status),
        errorMsg: rawBody.slice(0, 500) || `SHAAM refused allocation (HTTP ${status})`,
        responsePayload: parsed,
      };
    }
    return {
      outcome: 'ERROR_RETRYABLE',
      transportOutcome: 'RESPONDED',
      errorCode: String(status),
      errorMsg: msg.slice(0, 500),
      responsePayload: parsed,
    };
  }

  if (msg.startsWith('SHAAM_CIRCUIT_OPEN') || msg.startsWith('SHAAM_OAUTH_')) {
    return {
      outcome: 'ERROR_RETRYABLE',
      transportOutcome: 'NOT_SENT',
      errorCode: msg.split(':')[0]!.slice(0, 10),
      errorMsg: msg.slice(0, 500),
      responsePayload: null,
    };
  }

  return {
    outcome: 'ERROR_RETRYABLE',
    transportOutcome: 'SENT_NO_RESPONSE',
    errorCode: 'NET_ERR',
    errorMsg: msg.slice(0, 500),
    responsePayload: null,
  };
}

async function resolveTenants(client: PoolClient, tenantId?: string): Promise<TenantTarget[]> {
  if (tenantId) {
    await client.query(`SELECT set_config('app.tenant_id', $1, false)`, [tenantId]);
    const res = await client.query<TenantTarget>(
      `SELECT id, environment FROM ledger.tenants WHERE id = $1`,
      [tenantId],
    );
    return res.rows;
  }
  const res = await client.query<TenantTarget>(
    `SELECT id, environment FROM ledger.tenants ORDER BY id ASC`,
  );
  return res.rows;
}

/**
 * Drains pending SHAAM invoice allocations for one tenant or all tenants in a single worker tick.
 *
 * Locking & C-16 safety:
 *  - Claims pending rows with `FOR UPDATE SKIP LOCKED` in a short committed lease transaction so
 *    DB locks are never held across outbound HTTP calls.
 *  - Calls `ShaamOAuthTokenVault.getValidAccessToken()` in autocommit mode so token refresh runs
 *    under the per-tenant advisory lock + `SELECT ... FOR UPDATE` on `ledger.shaam_oauth_tokens`.
 *  - Records every outcome via `ledger.record_shaam_outcome(...)`.
 */
export async function runShaamWorkerOnce(
  pool: Pool,
  opts: ShaamWorkerOptions = {},
): Promise<ShaamWorkerReport> {
  const batchSize = Math.max(1, Math.min(200, Math.trunc(opts.batchSize ?? 20)));
  const leaseSeconds = Math.max(10, Math.min(600, Math.trunc(opts.leaseSeconds ?? 60)));
  const report: ShaamWorkerReport = {
    claimed: 0,
    approved: 0,
    refused: 0,
    retryable: 0,
    errors: [],
    results: [],
  };

  const client = await pool.connect();
  let switchedRole = false;
  try {
    const who = await client.query<{ u: string }>(`SELECT current_user::text AS u`);
    const shouldSwitchRole = opts.useWorkerRole ?? who.rows[0]?.u === 'il_erp_worker';
    if (shouldSwitchRole) {
      await client.query(`SET ROLE il_erp_shaam_worker`);
      switchedRole = true;
    }

    const tenants = await resolveTenants(client, opts.tenantId);
    const vault = opts.masterKey
      ? new ShaamOAuthTokenVault({
          masterKey: opts.masterKey,
          transport: opts.transport,
          clientId: opts.clientId,
          clientSecret: opts.clientSecret,
          nowFn: opts.nowFn,
        })
      : null;

    for (const tenant of tenants) {
      const shaamEnv = canonicalizeShaamEnv(tenant.environment);
      await client.query(`SELECT set_config('app.tenant_id', $1, false)`, [tenant.id]);

      // Short lease-claim transaction (no HTTP I/O inside this tx)
      let claimedRows: ClaimedAllocation[] = [];
      await client.query('BEGIN');
      try {
        const res = await client.query<ClaimedAllocation>(CLAIM_PENDING_SQL, [
          tenant.id,
          batchSize,
          leaseSeconds,
        ]);
        claimedRows = res.rows;
        await client.query('COMMIT');
      } catch (err) {
        await client.query('ROLLBACK').catch(() => {});
        report.errors.push(`claim(${tenant.id}): ${err instanceof Error ? err.message : String(err)}`);
        continue;
      }

      if (claimedRows.length === 0) continue;
      report.claimed += claimedRows.length;

      const getAccessToken = async (): Promise<string> => {
        if (!vault) {
          if (opts.clientFactory) return '';
          throw new Error('SHAAM_OAUTH_VAULT_REQUIRED: masterKey is required to acquire SHAAM OAuth2 access tokens');
        }
        // Called in autocommit mode so ShaamOAuthTokenVault acquires the per-tenant advisory lock
        // and row-level SELECT ... FOR UPDATE on ledger.shaam_oauth_tokens (C-16).
        return vault.getValidAccessToken(client as unknown as Client, tenant.id, shaamEnv, opts.scope);
      };

      const shaamClient: ShaamApprovalClient = opts.clientFactory
        ? opts.clientFactory({ tenantId: tenant.id, env: shaamEnv, getAccessToken })
        : (() => {
            if (!opts.transport) {
              throw new Error('SHAAM_WORKER_TRANSPORT_REQUIRED: transport or clientFactory must be provided');
            }
            return new ShaamClient(shaamEnv, getAccessToken, opts.transport, opts.clientConfig);
          })();

      for (const item of claimedRows) {
        try {
          const resp = await shaamClient.requestInvoiceApproval(
            item.request_payload as unknown as ShaamApprovalRequest,
            item.payload_sha256_hex,
          );

          const respObj = resp as unknown as Record<string, unknown>;
          const confNo =
            typeof resp?.confirmation_number === 'string' && resp.confirmation_number.trim() !== ''
              ? resp.confirmation_number.trim()
              : null;
          const respStatus = typeof resp?.status === 'number' ? resp.status : 200;

          if (confNo && respStatus >= 200 && respStatus < 300) {
            const out = await client.query<{
              new_doc_status: string;
              journal_entry_no: string | number | null;
              allocation_no_9: string | null;
            }>(
              `SELECT new_doc_status, journal_entry_no, allocation_no_9
                 FROM ledger.record_shaam_outcome($1, $2, 'APPROVED', 'RESPONDED', $3, $4, NULL, NULL, $5::jsonb, NULL)`,
              [tenant.id, item.document_id, item.actor_user_id, confNo, JSON.stringify(respObj)],
            );
            const row = out.rows[0];
            report.approved += 1;
            report.results.push({
              tenantId: tenant.id,
              documentId: item.document_id,
              allocationId: item.allocation_id,
              shaamInvoiceId: item.shaam_invoice_id,
              outcome: 'APPROVED',
              newDocStatus: row?.new_doc_status ?? null,
              journalEntryNo: row?.journal_entry_no != null ? Number(row.journal_entry_no) : null,
              allocationNo9: row?.allocation_no_9 ?? null,
            });
          } else if (respStatus === 460 || respStatus === 461) {
            const refusalStatus = respStatus === 461 ? 'REFUSED_461' : 'REFUSED_460';
            const out = await client.query<{
              new_doc_status: string;
              journal_entry_no: string | number | null;
              allocation_no_9: string | null;
            }>(
              `SELECT new_doc_status, journal_entry_no, allocation_no_9
                 FROM ledger.record_shaam_outcome($1, $2, $3, 'RESPONDED', $4, NULL, $5, $6, $7::jsonb, NULL)`,
              [
                tenant.id,
                item.document_id,
                refusalStatus,
                item.actor_user_id,
                String(respStatus),
                `SHAAM refused allocation (status ${respStatus})`,
                JSON.stringify(respObj),
              ],
            );
            const row = out.rows[0];
            report.refused += 1;
            report.results.push({
              tenantId: tenant.id,
              documentId: item.document_id,
              allocationId: item.allocation_id,
              shaamInvoiceId: item.shaam_invoice_id,
              outcome: refusalStatus,
              newDocStatus: row?.new_doc_status ?? null,
              journalEntryNo: null,
              allocationNo9: null,
            });
          } else {
            throw new Error(`SHAAM_UNEXPECTED_RESPONSE: missing confirmation_number (status=${respStatus})`);
          }
        } catch (err) {
          const mapped = extractShaamError(err);
          try {
            const out = await client.query<{
              new_doc_status: string;
              journal_entry_no: string | number | null;
              allocation_no_9: string | null;
            }>(
              `SELECT new_doc_status, journal_entry_no, allocation_no_9
                 FROM ledger.record_shaam_outcome($1, $2, $3, $4, $5, NULL, $6, $7, $8::jsonb, NULL)`,
              [
                tenant.id,
                item.document_id,
                mapped.outcome,
                mapped.transportOutcome,
                item.actor_user_id,
                mapped.errorCode,
                mapped.errorMsg,
                mapped.responsePayload ? JSON.stringify(mapped.responsePayload) : null,
              ],
            );
            const row = out.rows[0];
            if (mapped.outcome === 'REFUSED_460' || mapped.outcome === 'REFUSED_461') {
              report.refused += 1;
            } else {
              report.retryable += 1;
            }
            report.results.push({
              tenantId: tenant.id,
              documentId: item.document_id,
              allocationId: item.allocation_id,
              shaamInvoiceId: item.shaam_invoice_id,
              outcome: mapped.outcome,
              newDocStatus: row?.new_doc_status ?? null,
              journalEntryNo: null,
              allocationNo9: null,
              error: mapped.errorMsg,
            });
          } catch (recErr) {
            report.errors.push(
              `record_outcome(${item.document_id}): ${recErr instanceof Error ? recErr.message : String(recErr)}`,
            );
          }
        }
      }
    }
  } finally {
    if (switchedRole) {
      await client.query(`RESET ROLE`).catch(() => {});
    }
    await client.query(`SELECT set_config('app.tenant_id', '', false)`).catch(() => {});
    client.release();
  }

  return report;
}
