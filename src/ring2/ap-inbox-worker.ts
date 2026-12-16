// WP-17 (`supplier-invoice-intake-and-verification`):
// Background worker that:
//   1. Pulls supplier invoices for a period via `ShaamClient.pullSupplierInvoicesForPeriod`
//      and ingests them idempotently into `ledger.ap_inbox_invoices`.
//   2. Verifies pending `ap_inbox_invoices` rows against SHAAM (`verifySupplierAllocation`)
//      and records `VERIFIED_MATCH` with proof (or `MISMATCH` / `NOT_FOUND` / `API_ERROR`).
//   3. Re-checks previously `VERIFIED_MATCH` rows and flags `CANCELLED_AFTER_VERIFY` if
//      the supplier later cancelled the allocation number in SHAAM.
import type { Client, Pool, PoolClient } from 'pg';
import {
  canonicalizeShaamEnv,
  ShaamClient,
  ShaamOAuthTokenVault,
  type HttpTransport,
  type ShaamClientConfig,
  type ShaamEnv,
  type ShaamInvoiceInformationResponse,
} from './shaam-client.js';

export type ApInboxShaamClient = Pick<
  ShaamClient,
  'pullSupplierInvoicesForPeriod' | 'verifySupplierAllocation'
>;

export interface ApInboxWorkerOptions {
  /** Process only this tenant (when omitted, discovers tenants from ledger.tenants). */
  tenantId?: string;
  /** Optional start date (YYYY-MM-DD) for pullSupplierInvoicesForPeriod. */
  fromDate?: string;
  /** Optional end date (YYYY-MM-DD) for pullSupplierInvoicesForPeriod. */
  toDate?: string;
  /** Maximum pending/verified rows processed per tenant per tick (default 50). */
  batchSize?: number;
  /** Re-check previously VERIFIED_MATCH rows for supplier cancellation (default true). */
  recheckVerified?: boolean;
  /** Optional OAuth2 scope filter when reading ledger.shaam_oauth_tokens. */
  scope?: string;
  /** 32-byte AES-256-GCM master key for ShaamOAuthTokenVault (C-16). */
  masterKey?: Buffer;
  /** Injectable HTTP transport for both OAuth2 token refresh and SHAAM API calls. */
  transport?: HttpTransport;
  /** Optional OAuth2 client_id / client_secret sent on refresh_token grants. */
  clientId?: string;
  clientSecret?: string;
  /** Optional ShaamClient configuration (retry/backoff/rate-limit overrides for tests). */
  clientConfig?: ShaamClientConfig;
  /** Optional custom client factory (for deterministic unit/integration tests). */
  clientFactory?: (ctx: {
    tenantId: string;
    env: ShaamEnv;
    getAccessToken: () => Promise<string>;
  }) => ApInboxShaamClient;
  /** Switch into il_erp_shaam_worker when connected as il_erp_worker (default: auto). */
  useWorkerRole?: boolean;
  /** Injectable clock for deterministic testing. */
  nowFn?: () => Date;
}

export interface ApInboxWorkerItemResult {
  tenantId: string;
  inboxId: string;
  phase: 'PULL' | 'VERIFY' | 'RECHECK';
  verifyStatus: string;
  allocationNumber: string | null;
  deduplicated?: boolean;
  error?: string;
}

export interface ApInboxWorkerReport {
  pulled: number;
  ingested: number;
  deduplicated: number;
  verified: number;
  mismatched: number;
  notFound: number;
  cancelledAfterVerify: number;
  errors: string[];
  results: ApInboxWorkerItemResult[];
}

interface TenantTarget {
  id: string;
  environment: string;
  vat_id: string;
}

interface InboxRow {
  id: string;
  recipient_vat_id_extracted: string | null;
  supplier_vat_id_extracted: string | null;
  supplier_doc_no_extracted: string | null;
  doc_date_extracted: string | Date | null;
  net_agorot_extracted: string | number | null;
  vat_agorot_extracted: string | number | null;
  total_agorot_extracted: string | number | null;
  shaam_confirmation_number_full: string | null;
  shaam_verify_status: string;
}

/**
 * Exact decimal-string parser converting ILS amount (shekels, up to 2 fractional digits)
 * to integer bigint agorot without IEEE-754 floating-point multiplication.
 */
export function parseShekelsToAgorot(raw: unknown): bigint | null {
  if (raw === null || raw === undefined || raw === '') return null;
  if (typeof raw === 'bigint') return raw * 100n;
  const s = String(raw).trim();
  if (!/^-?\d+(?:\.\d+)?$/.test(s)) return null;
  const neg = s.startsWith('-');
  const unsigned = neg ? s.slice(1) : s;
  const [wholePart, fracPart = ''] = unsigned.split('.');
  const frac2 = (fracPart + '00').slice(0, 2);
  const thirdDigit = fracPart.length > 2 ? Number(fracPart[2]) : 0;
  let agorot = BigInt(wholePart!) * 100n + BigInt(frac2);
  if (thirdDigit >= 5) agorot += 1n;
  return neg ? -agorot : agorot;
}

function padVat9(raw: unknown): string | null {
  if (raw === null || raw === undefined) return null;
  const digits = String(raw).replace(/\D/g, '');
  if (!digits || digits.length > 9) return null;
  return digits.padStart(9, '0');
}

function toIsoDate(raw: unknown): string | null {
  if (raw instanceof Date) return raw.toISOString().slice(0, 10);
  if (typeof raw !== 'string') return null;
  const s = raw.trim().slice(0, 10);
  return /^\d{4}-\d{2}-\d{2}$/.test(s) ? s : null;
}

function asBigIntOrNull(raw: unknown): bigint | null {
  if (raw === null || raw === undefined || raw === '') return null;
  if (typeof raw === 'bigint') return raw;
  if (typeof raw === 'number' && Number.isSafeInteger(raw)) return BigInt(raw);
  if (typeof raw === 'string' && /^-?\d+$/.test(raw.trim())) return BigInt(raw.trim());
  return null;
}

function isCancelledResponse(resp: ShaamInvoiceInformationResponse): { cancelled: boolean; reason?: string } {
  const msgObj =
    resp.message && typeof resp.message === 'object' && !Array.isArray(resp.message)
      ? (resp.message as Record<string, unknown>)
      : null;

  const flags = [
    resp.cancelled,
    resp.is_cancelled,
    resp.is_canceled,
    msgObj?.cancelled,
    msgObj?.is_cancelled,
    msgObj?.is_canceled,
  ];
  if (flags.some((f) => f === true || f === 1 || f === 'true' || f === 'Y')) {
    return { cancelled: true, reason: 'SHAAM flagged allocation as cancelled' };
  }

  const statuses = [
    resp.invoice_status,
    resp.allocation_status,
    resp.status_code,
    resp.status,
    msgObj?.invoice_status,
    msgObj?.allocation_status,
    msgObj?.status,
  ]
    .map((v) => String(v ?? '').toUpperCase())
    .filter(Boolean);

  if (statuses.some((st) => st === 'CANCELLED' || st === 'CANCELED' || st === 'REVOKED' || st === '410')) {
    return { cancelled: true, reason: `SHAAM returned status ${statuses.join('/')}` };
  }

  return { cancelled: false };
}

function extractAmountsFromVerifyResponse(resp: ShaamInvoiceInformationResponse): {
  confirmationNumber: string | null;
  netAgorot: bigint | null;
  vatAgorot: bigint | null;
  totalAgorot: bigint | null;
} {
  const msgObj =
    resp.message && typeof resp.message === 'object' && !Array.isArray(resp.message)
      ? (resp.message as Record<string, unknown>)
      : null;

  const confRaw =
    resp.confirmation_number ??
    resp.allocation_number ??
    msgObj?.confirmation_number ??
    msgObj?.allocation_number;
  const confirmationNumber =
    typeof confRaw === 'string' && confRaw.trim().length > 0 ? confRaw.trim() : null;

  const vatAgorot =
    asBigIntOrNull(resp.vat_amount_agorot ?? msgObj?.vat_amount_agorot) ??
    parseShekelsToAgorot(resp.vat_amount ?? msgObj?.vat_amount);

  const totalAgorot =
    asBigIntOrNull(resp.payment_amount_agorot ?? msgObj?.payment_amount_agorot) ??
    parseShekelsToAgorot(resp.payment_amount ?? msgObj?.payment_amount);

  const explicitNet =
    asBigIntOrNull(resp.net_amount_agorot ?? msgObj?.net_amount_agorot) ??
    parseShekelsToAgorot(
      resp.payment_amount_without_vat ??
        resp.amount_before_discount ??
        msgObj?.payment_amount_without_vat ??
        msgObj?.amount_before_discount,
    );

  const netAgorot =
    explicitNet !== null
      ? explicitNet
      : totalAgorot !== null && vatAgorot !== null
        ? totalAgorot - vatAgorot
        : null;

  return { confirmationNumber, netAgorot, vatAgorot, totalAgorot };
}

async function resolveTenants(client: PoolClient, tenantId?: string): Promise<TenantTarget[]> {
  if (tenantId) {
    await client.query(`SELECT set_config('app.tenant_id', $1, false)`, [tenantId]);
    const res = await client.query<TenantTarget>(
      `SELECT id, environment, vat_id FROM ledger.tenants WHERE id = $1`,
      [tenantId],
    );
    return res.rows;
  }
  const res = await client.query<TenantTarget>(
    `SELECT id, environment, vat_id FROM ledger.tenants ORDER BY id ASC`,
  );
  return res.rows;
}

/**
 * Runs one AP inbox sync + SHAAM verification + cancelled-allocation re-check cycle.
 */
export async function runApInboxSyncAndVerifyOnce(
  pool: Pool,
  opts: ApInboxWorkerOptions = {},
): Promise<ApInboxWorkerReport> {
  const batchSize = Math.max(1, Math.min(200, Math.trunc(opts.batchSize ?? 50)));
  const recheckVerified = opts.recheckVerified ?? true;
  const nowFn = opts.nowFn ?? (() => new Date());

  const report: ApInboxWorkerReport = {
    pulled: 0,
    ingested: 0,
    deduplicated: 0,
    verified: 0,
    mismatched: 0,
    notFound: 0,
    cancelledAfterVerify: 0,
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
          nowFn,
        })
      : null;

    for (const tenant of tenants) {
      const shaamEnv = canonicalizeShaamEnv(tenant.environment);
      await client.query(`SELECT set_config('app.tenant_id', $1, false)`, [tenant.id]);

      const getAccessToken = async (): Promise<string> => {
        if (!vault) {
          if (opts.clientFactory) return '';
          throw new Error('SHAAM_OAUTH_VAULT_REQUIRED: masterKey is required to acquire SHAAM OAuth2 access tokens');
        }
        return vault.getValidAccessToken(client as unknown as Client, tenant.id, shaamEnv, opts.scope);
      };

      const shaamClient: ApInboxShaamClient = opts.clientFactory
        ? opts.clientFactory({ tenantId: tenant.id, env: shaamEnv, getAccessToken })
        : new ShaamClient(
            shaamEnv,
            getAccessToken,
            opts.transport ??
              (() => {
                throw new Error('SHAAM_TRANSPORT_REQUIRED: transport or clientFactory is required');
              }),
            opts.clientConfig,
          );

      // ------------------------------------------------------------------
      // Phase 1: Pull supplier invoices for period from SHAAM & ingest idempotently
      // ------------------------------------------------------------------
      if (opts.fromDate && opts.toDate) {
        try {
          const pulled = await shaamClient.pullSupplierInvoicesForPeriod({
            customer_vat_number: Number(tenant.vat_id),
            start_date: opts.fromDate,
            end_date: opts.toDate,
            action: 1,
          });
          const rawInvoices = pulled.invoices ?? pulled.invoices_list ?? [];
          report.pulled += rawInvoices.length;

          for (const inv of rawInvoices) {
            const supplierVat = padVat9(inv.vat_number ?? inv.supplier_vat_number);
            const invoiceNo = String(inv.invoice_reference_number ?? inv.invoice_id ?? '').trim();
            const invoiceDate = toIsoDate(inv.invoice_date);
            const vatAgorot =
              asBigIntOrNull(inv.vat_amount_agorot) ?? parseShekelsToAgorot(inv.vat_amount);
            const totalAgorot =
              asBigIntOrNull(inv.payment_amount_agorot) ?? parseShekelsToAgorot(inv.payment_amount);
            const explicitNet =
              asBigIntOrNull(inv.net_agorot) ??
              parseShekelsToAgorot(inv.payment_amount_without_vat ?? inv.amount_before_discount);
            const netAgorot =
              explicitNet !== null
                ? explicitNet
                : totalAgorot !== null && vatAgorot !== null
                  ? totalAgorot - vatAgorot
                  : null;
            const allocNo =
              typeof (inv.confirmation_number ?? inv.allocation_number) === 'string'
                ? String(inv.confirmation_number ?? inv.allocation_number).trim()
                : null;

            if (!supplierVat || !invoiceNo || !invoiceDate || netAgorot === null || vatAgorot === null) {
              report.errors.push(`pull(${tenant.id}): skipped malformed SHAAM invoice payload`);
              continue;
            }

            const ingestPayload = {
              source_channel: 'SHAAM_MULTI_PULL',
              recipient_vat_id: tenant.vat_id,
              supplier_vat_id: supplierVat,
              invoice_number: invoiceNo.slice(0, 20),
              invoice_date: invoiceDate,
              net_agorot: Number(netAgorot),
              vat_agorot: Number(vatAgorot),
              total_agorot: Number(netAgorot + vatAgorot),
              ...(allocNo ? { allocation_number: allocNo } : {}),
            };

            const res = await client.query<{ out: Record<string, unknown> }>(
              `SELECT ledger.worker_ap_inbox_ingest($1, $2::jsonb) AS out`,
              [tenant.id, JSON.stringify(ingestPayload)],
            );
            const out = res.rows[0]!.out;
            const dedup = out.deduplicated === true;
            if (dedup) report.deduplicated += 1;
            else report.ingested += 1;
            report.results.push({
              tenantId: tenant.id,
              inboxId: String(out.id),
              phase: 'PULL',
              verifyStatus: String(out.verify_status),
              allocationNumber: (out.allocation_number as string | null) ?? null,
              deduplicated: dedup,
            });
          }
        } catch (err) {
          report.errors.push(`pull(${tenant.id}): ${err instanceof Error ? err.message : String(err)}`);
        }
      }

      // ------------------------------------------------------------------
      // Phase 2: Verify pending (UNCHECKED / API_ERROR) inbox rows against SHAAM
      // ------------------------------------------------------------------
      const pendingRes = await client.query<InboxRow>(
        `SELECT id, recipient_vat_id_extracted, supplier_vat_id_extracted,
                supplier_doc_no_extracted, doc_date_extracted,
                net_agorot_extracted, vat_agorot_extracted, total_agorot_extracted,
                shaam_confirmation_number_full, shaam_verify_status
           FROM ledger.ap_inbox_invoices
          WHERE tenant_id = $1
            AND shaam_verify_status IN ('UNCHECKED', 'API_ERROR')
          ORDER BY created_at ASC, id ASC
          LIMIT $2`,
        [tenant.id, batchSize],
      );

      for (const row of pendingRes.rows) {
        const supVat = padVat9(row.supplier_vat_id_extracted);
        const recVat = padVat9(row.recipient_vat_id_extracted ?? tenant.vat_id);
        const docDate = toIsoDate(row.doc_date_extracted);
        const netAgorot = asBigIntOrNull(row.net_agorot_extracted);
        const vatAgorot = asBigIntOrNull(row.vat_agorot_extracted);
        const totalAgorot =
          asBigIntOrNull(row.total_agorot_extracted) ??
          (netAgorot !== null && vatAgorot !== null ? netAgorot + vatAgorot : null);

        if (!supVat || !recVat || !docDate || netAgorot === null || vatAgorot === null || totalAgorot === null) {
          continue;
        }

        try {
          let resp: ShaamInvoiceInformationResponse;
          if (row.shaam_confirmation_number_full) {
            resp = await shaamClient.verifySupplierAllocation('details', {
              vat_number: Number(supVat),
              customer_vat_number: Number(recVat),
              confirmation_number: row.shaam_confirmation_number_full,
            });
          } else {
            resp = await shaamClient.verifySupplierAllocation('confirmationNumber', {
              vat_number: Number(supVat),
              customer_vat_number: Number(recVat),
              payment_amount_agorot: totalAgorot,
              vat_amount_agorot: vatAgorot,
              invoice_date: docDate,
              ...(row.supplier_doc_no_extracted ? { invoice_reference_number: row.supplier_doc_no_extracted } : {}),
            });
          }

          const cancelCheck = isCancelledResponse(resp);
          if (cancelCheck.cancelled) {
            await client.query(
              `SELECT ledger.worker_ap_inbox_record_verify($1, $2, 'NOT_FOUND', $3, $4::jsonb, $5)`,
              [
                tenant.id,
                row.id,
                row.shaam_confirmation_number_full,
                JSON.stringify({ verified_by: 'SHAAM_WORKER', shaam_env: shaamEnv, shaam_response: resp }),
                cancelCheck.reason ?? 'Allocation cancelled in SHAAM',
              ],
            );
            report.notFound += 1;
            report.results.push({
              tenantId: tenant.id,
              inboxId: row.id,
              phase: 'VERIFY',
              verifyStatus: 'NOT_FOUND',
              allocationNumber: row.shaam_confirmation_number_full,
            });
            continue;
          }

          const parsed = extractAmountsFromVerifyResponse(resp);
          const effectiveAlloc = parsed.confirmationNumber ?? row.shaam_confirmation_number_full;

          if (!effectiveAlloc || effectiveAlloc.length < 9) {
            await client.query(
              `SELECT ledger.worker_ap_inbox_record_verify($1, $2, 'NOT_FOUND', $3, $4::jsonb, $5)`,
              [
                tenant.id,
                row.id,
                effectiveAlloc,
                JSON.stringify({ verified_by: 'SHAAM_WORKER', shaam_env: shaamEnv, shaam_response: resp }),
                'No confirmation number returned by SHAAM',
              ],
            );
            report.notFound += 1;
            report.results.push({
              tenantId: tenant.id,
              inboxId: row.id,
              phase: 'VERIFY',
              verifyStatus: 'NOT_FOUND',
              allocationNumber: effectiveAlloc,
            });
            continue;
          }

          const netMatches = parsed.netAgorot === null || parsed.netAgorot === netAgorot;
          const vatMatches = parsed.vatAgorot === null || parsed.vatAgorot === vatAgorot;

          if (!netMatches || !vatMatches) {
            await client.query(
              `SELECT ledger.worker_ap_inbox_record_verify($1, $2, 'MISMATCH', $3, $4::jsonb, $5)`,
              [
                tenant.id,
                row.id,
                effectiveAlloc,
                JSON.stringify({
                  verified_by: 'SHAAM_WORKER',
                  shaam_env: shaamEnv,
                  expected_net_agorot: netAgorot.toString(),
                  expected_vat_agorot: vatAgorot.toString(),
                  shaam_net_agorot: parsed.netAgorot?.toString() ?? null,
                  shaam_vat_agorot: parsed.vatAgorot?.toString() ?? null,
                  shaam_response: resp,
                }),
                'Extracted invoice amounts do not match SHAAM details',
              ],
            );
            report.mismatched += 1;
            report.results.push({
              tenantId: tenant.id,
              inboxId: row.id,
              phase: 'VERIFY',
              verifyStatus: 'MISMATCH',
              allocationNumber: effectiveAlloc,
            });
            continue;
          }

          const proofPayload = {
            verified_by: 'SHAAM_WORKER',
            shaam_env: shaamEnv,
            checked_at: nowFn().toISOString(),
            confirmation_number: effectiveAlloc,
            shaam_response: resp,
          };

          await client.query(
            `SELECT ledger.worker_ap_inbox_record_verify($1, $2, 'VERIFIED_MATCH', $3, $4::jsonb, NULL)`,
            [tenant.id, row.id, effectiveAlloc, JSON.stringify(proofPayload)],
          );
          report.verified += 1;
          report.results.push({
            tenantId: tenant.id,
            inboxId: row.id,
            phase: 'VERIFY',
            verifyStatus: 'VERIFIED_MATCH',
            allocationNumber: effectiveAlloc,
          });
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          const isNotFound = /SHAAM_HTTP_404\b/.test(msg);
          const nextStatus = isNotFound ? 'NOT_FOUND' : 'API_ERROR';
          await client.query(
            `SELECT ledger.worker_ap_inbox_record_verify($1, $2, $3, $4, $5::jsonb, $6)`,
            [
              tenant.id,
              row.id,
              nextStatus,
              row.shaam_confirmation_number_full,
              JSON.stringify({ verified_by: 'SHAAM_WORKER', shaam_env: shaamEnv, error: msg.slice(0, 500) }),
              msg.slice(0, 500),
            ],
          );
          if (isNotFound) report.notFound += 1;
          else report.errors.push(`verify(${row.id}): ${msg}`);
          report.results.push({
            tenantId: tenant.id,
            inboxId: row.id,
            phase: 'VERIFY',
            verifyStatus: nextStatus,
            allocationNumber: row.shaam_confirmation_number_full,
            error: msg,
          });
        }
      }

      // ------------------------------------------------------------------
      // Phase 3: Re-check previously VERIFIED_MATCH rows for cancelled allocations
      // ------------------------------------------------------------------
      if (recheckVerified) {
        const verifiedRes = await client.query<InboxRow>(
          `SELECT id, recipient_vat_id_extracted, supplier_vat_id_extracted,
                  supplier_doc_no_extracted, doc_date_extracted,
                  net_agorot_extracted, vat_agorot_extracted, total_agorot_extracted,
                  shaam_confirmation_number_full, shaam_verify_status
             FROM ledger.ap_inbox_invoices
            WHERE tenant_id = $1
              AND shaam_verify_status = 'VERIFIED_MATCH'
              AND shaam_confirmation_number_full IS NOT NULL
            ORDER BY shaam_verified_at ASC NULLS FIRST, id ASC
            LIMIT $2`,
          [tenant.id, batchSize],
        );

        for (const row of verifiedRes.rows) {
          const supVat = padVat9(row.supplier_vat_id_extracted);
          const recVat = padVat9(row.recipient_vat_id_extracted ?? tenant.vat_id);
          if (!supVat || !recVat || !row.shaam_confirmation_number_full) continue;

          try {
            const resp = await shaamClient.verifySupplierAllocation('details', {
              vat_number: Number(supVat),
              customer_vat_number: Number(recVat),
              confirmation_number: row.shaam_confirmation_number_full,
            });
            const cancelCheck = isCancelledResponse(resp);
            if (cancelCheck.cancelled) {
              await client.query(
                `SELECT ledger.worker_ap_inbox_record_verify($1, $2, 'CANCELLED_AFTER_VERIFY', $3, $4::jsonb, $5)`,
                [
                  tenant.id,
                  row.id,
                  row.shaam_confirmation_number_full,
                  JSON.stringify({
                    recheck_by: 'SHAAM_WORKER',
                    rechecked_at: nowFn().toISOString(),
                    shaam_recheck_response: resp,
                  }),
                  cancelCheck.reason ?? 'Allocation cancelled by supplier in SHAAM',
                ],
              );
              report.cancelledAfterVerify += 1;
              report.results.push({
                tenantId: tenant.id,
                inboxId: row.id,
                phase: 'RECHECK',
                verifyStatus: 'CANCELLED_AFTER_VERIFY',
                allocationNumber: row.shaam_confirmation_number_full,
              });
            }
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            if (/SHAAM_HTTP_(404|410)\b/.test(msg)) {
              await client.query(
                `SELECT ledger.worker_ap_inbox_record_verify($1, $2, 'CANCELLED_AFTER_VERIFY', $3, $4::jsonb, $5)`,
                [
                  tenant.id,
                  row.id,
                  row.shaam_confirmation_number_full,
                  JSON.stringify({
                    recheck_by: 'SHAAM_WORKER',
                    rechecked_at: nowFn().toISOString(),
                    shaam_error: msg.slice(0, 500),
                  }),
                  `Previously verified allocation no longer active in SHAAM: ${msg.slice(0, 200)}`,
                ],
              );
              report.cancelledAfterVerify += 1;
              report.results.push({
                tenantId: tenant.id,
                inboxId: row.id,
                phase: 'RECHECK',
                verifyStatus: 'CANCELLED_AFTER_VERIFY',
                allocationNumber: row.shaam_confirmation_number_full,
              });
            } else {
              report.errors.push(`recheck(${row.id}): ${msg}`);
            }
          }
        }
      }
    }
  } finally {
    if (switchedRole) {
      await client.query(`RESET ROLE`).catch(() => {});
    }
    client.release();
  }

  return report;
}
