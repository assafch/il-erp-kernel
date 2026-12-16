import crypto from 'node:crypto';
import pg from 'pg';
import type { Client, ClientConfig, QueryResultRow } from 'pg';
import { getJerusalemNowParts, roundHalfUpDiv } from '../ring1/encoding.js';

// ============================================================================
// Unified ITA / SHAAM API Client (2024-2026) — REG-08, REG-09, REG-10
// Covers ALL 12 Official Endpoints, 15.07.2026 REGEX & JSON Serialization Rules,
// 4-Step Open Format 1.31 Resumable Upload (March 2026 Addition 1, Table 3.2) +
// Get-File-Status (09.2026) Polling + DB Archive Persistence, Circuit Breaker,
// Bounded Jittered Retry + Retry-After (429) + Token-Bucket Rate Limiter,
// AES-256-GCM OAuth2 Token Vault, Sec 40b Outage Log Flush, & MinimumAmount Sync!
// ============================================================================

export type ShaamEnv = 'SANDBOX' | 'PRODUCTION';

export function canonicalizeShaamEnv(env: string): ShaamEnv {
  const upper = env.trim().toUpperCase();
  if (upper === 'PRODUCTION' || upper === 'LIVE') return 'PRODUCTION';
  if (upper === 'SANDBOX' || upper === 'TEST') return 'SANDBOX';
  throw new Error(`SHAAM_INVALID_ENV: unsupported SHAAM environment '${env}'`);
}

export interface ShaamEndpoints {
  // Canonical 12 official ITA endpoints (enumerable keys matching 05-api-mcp-audit-console-spec.md:221-235 1:1)
  invoiceApproval: string;
  multiInvoiceApproval: string;
  invoiceDecisionBase: string;
  minimumAmount: string;
  invoiceInformationBase: string;
  multiInvoiceInformation: string;
  emergencyNumbers: string;
  openFormatUploadLinks: string;
  getFileStatus: string;
  vatFilingV3: string;
  incomeTaxAdvancesV1_1: string;
  withholding102V1: string;

  // Non-enumerable OAuth token endpoint & backwards-compatible short aliases (pointing to canonical URLs)
  readonly oauthToken: string;
  readonly approval: string;
  readonly approvalDecision: string;
  readonly minimumAmounts: string;
  readonly invoiceDetails: string;
  readonly multiInvoiceDetails: string;
  readonly openFormatGetUploadLinks: string;
  readonly openFormatGetFileStatus: string;
  readonly vatReportSubmit: string;
  readonly advancesSubmit: string;
  readonly withholding102Submit: string;
}

export function getShaamEndpoints(env: ShaamEnv): ShaamEndpoints {
  const seg = env === 'PRODUCTION' ? 'production' : 'tsandbox';
  const openFormatUploadHost =
    env === 'PRODUCTION' ? 'openapi.taxes.gov.il' : 'ita-api.taxes.gov.il';

  const canonical = {
    invoiceApproval: `https://ita-api.taxes.gov.il/shaam/${seg}/Invoices/v2/Approval`,
    multiInvoiceApproval: `https://ita-api.taxes.gov.il/shaam/${seg}/Multi-invoices/v2/MultiApproval`,
    // spec 04 section 4.4 / raw israel-invoices-v2-en.pdf section 4.2: InvoiceDecisionApi/v1/{Cancel|Continue|FurtherObjection}
    invoiceDecisionBase: `https://ita-api.taxes.gov.il/shaam/${seg}/InvoiceDecisionApi/v1`,
    minimumAmount: `https://openapi.taxes.gov.il/shaam/${seg}/general-information/v2/MinimumAmount`,
    invoiceInformationBase: `https://ita-api.taxes.gov.il/shaam/${seg}/invoice-information/v2`,
    multiInvoiceInformation: `https://openapi.taxes.gov.il/shaam/${seg}/MultiInvoiceInformationApi/v1/Details`,
    emergencyNumbers: `https://ita-api.taxes.gov.il/shaam/${seg}/EmergencyNumbers/v1/GetEmergencyNumbers`,
    openFormatUploadLinks: `https://${openFormatUploadHost}/shaam/${seg}/UniStructFileUploadLinksApi/v1/UploadingFile/GetUrlsForUploadingFiles`,
    getFileStatus: `https://ita-api.taxes.gov.il/shaam/${seg}/FilesStatusApi/v1/Files/get-file-status`,
    vatFilingV3: `https://openapi.taxes.gov.il/shaam/${seg}/VatReport/v3/Submit`,
    incomeTaxAdvancesV1_1: `https://openapi.taxes.gov.il/shaam/${seg}/Advances/v1.1/Submit`,
    withholding102V1: `https://openapi.taxes.gov.il/shaam/${seg}/Withholding102/v1/Submit`,
  };

  Object.defineProperties(canonical, {
    oauthToken: {
      value: `https://openapi.taxes.gov.il/shaam/${seg}/longtimetoken/oauth2/token`,
      enumerable: false,
    },
    approval: { value: canonical.invoiceApproval, enumerable: false },
    approvalDecision: { value: canonical.invoiceDecisionBase, enumerable: false },
    minimumAmounts: { value: canonical.minimumAmount, enumerable: false },
    invoiceDetails: { value: `${canonical.invoiceInformationBase}/details`, enumerable: false },
    multiInvoiceDetails: { value: canonical.multiInvoiceInformation, enumerable: false },
    openFormatGetUploadLinks: { value: canonical.openFormatUploadLinks, enumerable: false },
    openFormatGetFileStatus: { value: canonical.getFileStatus, enumerable: false },
    vatReportSubmit: { value: canonical.vatFilingV3, enumerable: false },
    advancesSubmit: { value: canonical.incomeTaxAdvancesV1_1, enumerable: false },
    withholding102Submit: { value: canonical.withholding102V1, enumerable: false },
  });

  return canonical as ShaamEndpoints;
}

// Official 15.07.2026 ITA API Text Field Allowed Characters REGEX (no literal backslash!)
export const SHAAM_ALLOWED_TEXT_REGEX = /^[a-zA-Z א-ת0-9 \s"!?()%/#*.&+:_,\-'$;]*$/;

/** Sanitizes free text to strictly satisfy ITA 15.07.2026 REGEX (prevents 400 Bad Request). */
export function sanitizeShaamText(input: string): string {
  return [...input]
    .filter((ch) => SHAAM_ALLOWED_TEXT_REGEX.test(ch))
    .join('')
    .replace(/\s+/g, ' ')
    .trim();
}

/** Validates free text against ITA 15.07.2026 REGEX without silently mutating. */
export function isValidShaamText(input: string): boolean {
  return SHAAM_ALLOWED_TEXT_REGEX.test(input);
}

/**
 * Checks a SHAAM date field: A10 YYYY-MM-DD (spec 04 table 2.1 rows 12-13 invoice_date / invoice_issuance_date,
 * section 4.5 confirmationNumber invoice_date, 4.6 start_date / end_date, 4.7 date; raw israel-invoices-v2-en.pdf
 * table 2.1). Returns the value unchanged. A timestamp form (for example YYYY-MM-DDT00:00:00Z) is refused, not
 * rewritten, so the body on the wire is the body that was stored and hashed (BH-37).
 */
export function formatShaamDate(isoDate: string): string {
  if (typeof isoDate !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(isoDate)) {
    throw new Error(`SHAAM_INVALID_DATE: expected YYYY-MM-DD (A10), got '${String(isoDate)}'`);
  }
  return isoDate;
}

/**
 * accounting_software_number (N9, spec 04 table 2.1 row 15 and table 4.1 row 6): the software registration certificate
 * number; without a certificate ('00000000' in software_release_metadata, self-use mode) the VAT id / company number of
 * the document issuer. Same rule as the Approval body built by the finalize core.
 */
export function shaamAccountingSoftwareNumber(registrationCertNo: string | null | undefined, issuerVatId: string): number {
  const cert = (registrationCertNo ?? '').trim();
  const raw = cert === '' || cert === '00000000' ? issuerVatId.trim() : cert;
  if (!/^\d{1,9}$/.test(raw)) {
    throw new Error(`SHAAM_INVALID_SOFTWARE_NUMBER: accounting_software_number must be N9, got '${raw}'`);
  }
  return Number(raw);
}

/**
 * Service operator of a SHAAM call (spec 04 table 2.1 rows 6-7, table 4.1 rows 4-5): user_id is the operator ID number
 * (integer N9), user_name the operator username (A25); one of them is mandatory (error 446).
 */
export function assertShaamOperator(body: { user_id?: number; user_name?: string }): void {
  const hasId = body.user_id !== undefined && body.user_id !== null;
  const hasName = body.user_name !== undefined && body.user_name !== null;
  if (!hasId && !hasName) {
    throw new Error('SHAAM_OPERATOR_REQUIRED: send user_id (N9) or user_name (A25) (SHAAM error 446)');
  }
  if (hasId && !(Number.isInteger(body.user_id) && body.user_id! > 0 && body.user_id! <= 999_999_999)) {
    throw new Error(`SHAAM_INVALID_USER_ID: user_id must be an integer of at most 9 digits, got '${String(body.user_id)}'`);
  }
  if (hasName && (typeof body.user_name !== 'string' || body.user_name.trim() === '' || [...body.user_name].length > 25)) {
    throw new Error('SHAAM_INVALID_USER_NAME: user_name must be 1-25 characters (A25)');
  }
}

/**
 * BH-114: an amount field N12.2 of the invoice-information services (spec 04 §4.5(b) payment_amount, vat_amount) from
 * integer agorot, with no float arithmetic: the decimal text is built with integer / and % (whole shekels and two
 * decimals), and the JSON number is that text read once. A value of at most 12 integer digits and 2 decimals has at
 * most 14 significant digits, so JSON.stringify writes back the same decimal (no rounding). Refuses a value that does
 * not fit N12.2.
 */
export function shaamN12_2FromAgorot(agorot: bigint, field: string): number {
  if (typeof agorot !== 'bigint') {
    throw new Error(`SHAAM_INVALID_AMOUNT: ${field} must be integer agorot (bigint)`);
  }
  const abs = agorot < 0n ? -agorot : agorot;
  const whole = abs / 100n;
  if (whole.toString().length > 12) {
    throw new Error(`SHAAM_INVALID_AMOUNT: ${field} does not fit N12.2 (at most 12 integer digits)`);
  }
  const text = `${agorot < 0n ? '-' : ''}${whole.toString()}.${(abs % 100n).toString().padStart(2, '0')}`;
  const n = Number(text);
  if (n.toFixed(2) !== text) {
    throw new Error(`SHAAM_INVALID_AMOUNT: ${field} ${text} has no exact N12.2 form`);
  }
  return n;
}

/** Converts integer agorot to exact 2-decimal shekels using HALF_UP (preserving 0 as 0!). */
export function agorotToShekelsHalfUp(agorot: bigint): number {
  return Number(agorot) / 100;
}

/** Rounds arbitrary scaled-4 minor value to 2-decimal shekels using HALF_UP (15.07.2026 rule). */
export function roundMicrosToShekelsHalfUp(micros: bigint): number {
  const agorot = roundHalfUpDiv(micros, 10_000n);
  return Number(agorot) / 100;
}

/**
 * Serializes a SHAAM JSON payload strictly enforcing 15.07.2026 wire rules:
 *  - Scalar empty string -> null (or omitted if undefined)
 *  - Empty nested objects `{}` -> STRICTLY OMITTED (both as object properties AND inside arrays!)
 *  - Numeric `0` -> PRESERVED as `0` (0 is numeric, NOT empty!)
 *  - Every string value checked against SHAAM_ALLOWED_TEXT_REGEX when strictRegex is true
 */
export function serializeShaamPayload(
  obj: Record<string, unknown>,
  opts: { strictRegex?: boolean } = { strictRegex: true }
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (v === undefined) continue;
    if (v === null) {
      out[k] = null;
      continue;
    }
    if (typeof v === 'number') {
      // 0 is a valid numeric value, NOT empty!
      out[k] = v;
      continue;
    }
    if (typeof v === 'boolean') {
      out[k] = v;
      continue;
    }
    if (typeof v === 'string') {
      if (v === '') {
        out[k] = null;
        continue;
      }
      if (opts.strictRegex && !isValidShaamText(v)) {
        throw new Error(`SHAAM_REGEX_VIOLATION: field '${k}' contains disallowed characters: '${v}'`);
      }
      out[k] = v;
      continue;
    }
    if (Array.isArray(v)) {
      const cleanedItems: unknown[] = [];
      for (const item of v) {
        if (item === undefined) continue;
        if (item === null || typeof item === 'number' || typeof item === 'boolean') {
          cleanedItems.push(item);
        } else if (typeof item === 'string') {
          if (item === '') {
            cleanedItems.push(null);
          } else {
            if (opts.strictRegex && !isValidShaamText(item)) {
              throw new Error(
                `SHAAM_REGEX_VIOLATION: field '${k}' array item contains disallowed characters: '${item}'`
              );
            }
            cleanedItems.push(item);
          }
        } else if (Array.isArray(item)) {
          const nested = serializeShaamPayload({ _: item }, opts)._;
          if (Array.isArray(nested) && nested.length > 0) {
            cleanedItems.push(nested);
          }
        } else if (typeof item === 'object') {
          const cleanedObj = serializeShaamPayload(item as Record<string, unknown>, opts);
          // 15.07.2026 MANDATORY RULE: drop empty serialized `{}` objects inside arrays!
          if (Object.keys(cleanedObj).length > 0) {
            cleanedItems.push(cleanedObj);
          }
        }
      }
      if (cleanedItems.length > 0) {
        out[k] = cleanedItems;
      }
      continue;
    }
    if (typeof v === 'object') {
      const cleaned = serializeShaamPayload(v as Record<string, unknown>, opts);
      // 15.07.2026 MANDATORY RULE: empty nested object MUST BE OMITTED (never null)!
      if (Object.keys(cleaned).length > 0) {
        out[k] = cleaned;
      }
    }
  }
  return out;
}

export interface HttpTransportRequest {
  method: 'GET' | 'POST' | 'PUT';
  url: string;
  headers: Record<string, string>;
  body?: string | Buffer;
}

export interface HttpTransportResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
}

export type HttpTransport = (req: HttpTransportRequest) => Promise<HttpTransportResponse>;

export type CircuitState = 'CLOSED' | 'OPEN' | 'HALF_OPEN';

export class ShaamCircuitBreaker {
  private state: CircuitState = 'CLOSED';
  private consecutiveFailures = 0;
  private openedAtMs = 0;

  constructor(
    private readonly failureThreshold = 3,
    private readonly resetTimeoutMs = 30_000,
    private readonly nowFn: () => number = () => Date.now()
  ) {}

  getState(): CircuitState {
    if (this.state === 'OPEN' && this.nowFn() - this.openedAtMs >= this.resetTimeoutMs) {
      this.state = 'HALF_OPEN';
    }
    return this.state;
  }

  getConsecutiveFailures(): number {
    return this.consecutiveFailures;
  }

  beforeRequest(): void {
    const st = this.getState();
    if (st === 'OPEN') {
      throw new Error('SHAAM_CIRCUIT_OPEN: Circuit breaker is OPEN — route to Sec 40b outage queue');
    }
  }

  recordSuccess(): void {
    this.consecutiveFailures = 0;
    this.state = 'CLOSED';
  }

  recordFailure(): void {
    this.consecutiveFailures += 1;
    if (this.consecutiveFailures >= this.failureThreshold || this.state === 'HALF_OPEN') {
      this.state = 'OPEN';
      this.openedAtMs = this.nowFn();
    }
  }
}

// ============================================================================
// Runtime AES-256-GCM AEAD Token Vault (REG-10 P1)
//   - AAD binding: `${tenantId}|${environment}|v1`
//   - Wire format: [12B IV][16B AuthTag][Ciphertext]
//   - Atomic FOR UPDATE refresh & single-use refresh_token rotation in PG16
// ============================================================================

const AEAD_IV_BYTES = 12;
const AEAD_TAG_BYTES = 16;

export interface ShaamOAuthTokenVaultConfig {
  masterKey: Buffer;
  transport?: HttpTransport;
  clientId?: string;
  clientSecret?: string;
  refreshMarginSeconds?: number;
  nowFn?: () => Date;
  /**
   * BH-24: opens a connection OUTSIDE the caller's transaction, with the role and app.tenant_id that may lock and
   * update ledger.shaam_oauth_tokens; the vault ends it. Used only when getValidAccessToken() is called inside a
   * transaction and a refresh is needed. Default: a sibling of the caller's connection (same login) that copies the
   * caller's current role and app.tenant_id.
   * BH-71: the vault attaches an 'error' listener to the returned client, so a lost connection rejects the call.
   */
  openConnection?: () => Promise<Client>;
}

const PgClient = pg.Client;

/**
 * BH-71: watches a pg client for a lost connection. pg emits 'error' on the client when its connection ends without
 * end() (pg_terminate_backend, failover, network drop); with no listener Node throws and the process ends.
 * `permanent` (a client the vault opened): the listener stays until the client is gone.
 * Otherwise (the caller's client): the listener is removed by release(), unless the connection was lost; a dead
 * connection keeps a listener, because pg can emit a second 'error' when the socket closes.
 */
interface ConnectionWatch {
  lost(): Error | null;
  release(): void;
}

function watchConnection(client: Client, permanent: boolean): ConnectionWatch {
  let lostErr: Error | null = null;
  const onError = (err: Error): void => {
    lostErr ??= err;
  };
  client.on('error', onError);
  return {
    lost: () => lostErr,
    release: () => {
      if (!permanent && lostErr === null) client.removeListener('error', onError);
    },
  };
}

/** True when a pg query failed because the database connection is gone (not because of the statement). */
function isConnectionLoss(err: unknown): boolean {
  const e = err as { code?: unknown; message?: unknown } | null;
  const code = typeof e?.code === 'string' ? e.code : '';
  if (/^(08|57P0[1-5])/.test(code)) return true; // connection_exception, admin/crash shutdown, database dropped
  if (/^(ECONNRESET|ECONNREFUSED|EPIPE|ETIMEDOUT|ENOTCONN)$/.test(code)) return true;
  const msg = typeof e?.message === 'string' ? e.message : '';
  return /Connection terminated|not queryable/i.test(msg);
}

/**
 * BH-71: the per-tenant refresh lock. A session-level advisory lock, taken before the row lock and held from the
 * in-flight mark until the new token is stored (across the commit of the mark). PostgreSQL frees it when the session
 * ends, so "lock acquired + mark present" means the holder that wrote the mark is gone.
 */
const REFRESH_LOCK_SQL = `SELECT pg_advisory_lock(hashtextextended('SHAAM_OAUTH_REFRESH:' || $1::text, 0))`;
const REFRESH_UNLOCK_SQL = `SELECT pg_advisory_unlock(hashtextextended('SHAAM_OAUTH_REFRESH:' || $1::text, 0))`;

/** The in-flight mark, bound to the refresh token that is sent (sha256 of its ciphertext). */
const MARK_IN_FLIGHT_SQL = `UPDATE ledger.shaam_oauth_tokens
            SET refresh_in_flight_at           = now(),
                refresh_in_flight_token_sha256 = sha256(refresh_token_enc),
                refresh_in_flight_backend_pid  = pg_backend_pid()
          WHERE id = $1 AND tenant_id = $2`;
const CLEAR_IN_FLIGHT_SQL = `UPDATE ledger.shaam_oauth_tokens
            SET refresh_in_flight_at = NULL, refresh_in_flight_token_sha256 = NULL, refresh_in_flight_backend_pid = NULL
          WHERE id = $1 AND tenant_id = $2 AND refresh_in_flight_at IS NOT NULL`;

export class ShaamOAuthTokenVault {
  private readonly masterKey: Buffer;
  private readonly transport?: HttpTransport;
  private readonly clientId?: string;
  private readonly clientSecret?: string;
  private readonly refreshMarginSeconds: number;
  private readonly nowFn: () => Date;
  private readonly openConnection?: () => Promise<Client>;

  constructor(config: ShaamOAuthTokenVaultConfig) {
    if (!Buffer.isBuffer(config.masterKey) || config.masterKey.length !== 32) {
      throw new Error('SHAAM_VAULT_INVALID_KEY_LENGTH: AES-256-GCM masterKey must be exactly 32 bytes');
    }
    this.masterKey = config.masterKey;
    this.transport = config.transport;
    this.clientId = config.clientId;
    this.clientSecret = config.clientSecret;
    this.refreshMarginSeconds = config.refreshMarginSeconds ?? 60;
    this.nowFn = config.nowFn ?? (() => new Date());
    this.openConnection = config.openConnection;
  }

  static canonicalizeShaamEnv(env: string): ShaamEnv {
    return canonicalizeShaamEnv(env);
  }

  static buildAad(tenantId: string, environment: string): string {
    return `${tenantId}|${canonicalizeShaamEnv(environment)}|v1`;
  }

  static encryptToken(plaintext: string, key: Buffer, aad: string): Buffer {
    if (!Buffer.isBuffer(key) || key.length !== 32) {
      throw new Error('SHAAM_VAULT_INVALID_KEY_LENGTH: AES-256-GCM key must be exactly 32 bytes');
    }
    const iv = crypto.randomBytes(AEAD_IV_BYTES);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(Buffer.from(aad, 'utf8'));
    const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return Buffer.concat([iv, authTag, encrypted]);
  }

  static decryptToken(ciphertext: Buffer, key: Buffer, aad: string): string {
    if (!Buffer.isBuffer(key) || key.length !== 32) {
      throw new Error('SHAAM_VAULT_INVALID_KEY_LENGTH: AES-256-GCM key must be exactly 32 bytes');
    }
    if (!Buffer.isBuffer(ciphertext) || ciphertext.length < AEAD_IV_BYTES + AEAD_TAG_BYTES) {
      throw new Error('SHAAM_VAULT_INVALID_CIPHERTEXT: ciphertext shorter than AES-GCM header');
    }
    const iv = ciphertext.subarray(0, AEAD_IV_BYTES);
    const authTag = ciphertext.subarray(AEAD_IV_BYTES, AEAD_IV_BYTES + AEAD_TAG_BYTES);
    const encrypted = ciphertext.subarray(AEAD_IV_BYTES + AEAD_TAG_BYTES);
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(Buffer.from(aad, 'utf8'));
    decipher.setAuthTag(authTag);
    return Buffer.concat([decipher.update(encrypted), decipher.final()]).toString('utf8');
  }

  encryptToken(plaintext: string, key: Buffer = this.masterKey, aad = ''): Buffer {
    return ShaamOAuthTokenVault.encryptToken(plaintext, key, aad);
  }

  decryptToken(ciphertext: Buffer, key: Buffer = this.masterKey, aad = ''): string {
    return ShaamOAuthTokenVault.decryptToken(ciphertext, key, aad);
  }

  /**
   * Acquires a valid SHAAM OAuth2 access token. The refresh runs under a per-tenant lock (a session advisory lock, then
   * the row's `SELECT ... FOR UPDATE`) held across token lookup, HTTP refresh and DB rotation, so concurrent callers make
   * exactly one refresh call.
   * When the stored access token is expired or within `refreshMarginSeconds`, the vault exchanges the decrypted refresh
   * token at ITA's `longtimetoken/oauth2/token` endpoint and rotates both encrypted tokens in `ledger.shaam_oauth_tokens`.
   *
   * BH-24 (C-16, single-use refresh token): the rotated token is committed independently of the caller's transaction.
   * - Caller in autocommit mode: the vault runs its own transactions on the caller's connection.
   * - Caller inside a transaction: the vault never refreshes there (a caller ROLLBACK would restore the refresh token
   *   ITA has already consumed). It reads the row without a lock; when a refresh is needed it locks, refreshes and
   *   commits on a separate connection (`openConnection`, or a sibling of the caller's connection with the caller's
   *   role and app.tenant_id). It takes no row lock on the caller's connection, so the two cannot deadlock.
   * A refresh token that ITA refuses (HTTP 400/401 invalid_grant) sets the row to NEEDS_REAUTH, committed.
   *
   * BH-71 (C-07, crash protection):
   * - Every pg client the vault uses has an 'error' listener while the vault uses it, so a lost database connection
   *   rejects this call (SHAAM_OAUTH_CONNECTION_LOST, or SHAAM_OAUTH_REFRESH_IN_DOUBT once a refresh was in flight)
   *   instead of ending the process.
   * - Before the call to ITA the vault commits an in-flight mark on the token row; it clears the mark in the transaction
   *   that stores the new token, and on every exit where it is alive and ITA issued no token it could store.
   * - A caller that gets the refresh lock and finds the mark (bound to the stored refresh token) knows its holder is
   *   gone: ITA may have rotated the token. It sends nothing to ITA, sets the row to NEEDS_REAUTH and throws
   *   SHAAM_OAUTH_REFRESH_IN_DOUBT (re-authorize). A caller that waits while the holder is alive gets the new token.
   * Error messages never carry token text or the raw token-endpoint response.
   */
  async getValidAccessToken(
    client: Client,
    tenantId: string,
    environment: ShaamEnv | 'LIVE' | 'TEST' | string,
    scope?: string
  ): Promise<string> {
    const shaamEnv: ShaamEnv = canonicalizeShaamEnv(environment);
    const aad = ShaamOAuthTokenVault.buildAad(tenantId, shaamEnv);
    const callerWatch = watchConnection(client, false);
    try {
      // Is the caller inside an open transaction? (SAVEPOINT outside a transaction fails with 25P01.)
      let inCallerTx = true;
      try {
        await client.query('SAVEPOINT sp_shaam_oauth_probe');
        await client.query('RELEASE SAVEPOINT sp_shaam_oauth_probe');
      } catch (err) {
        if ((err as { code?: string })?.code === '25P01') {
          inCallerTx = false;
        } else {
          throw err;
        }
      }

      if (!inCallerTx) {
        return await this.lockRefreshAndStore(client, callerWatch, tenantId, shaamEnv, aad, scope);
      }

      // Inside the caller's transaction: read without a lock; a still-valid access token needs no refresh.
      const res = await client.query<TokenRow>(TOKEN_ROW_SQL, [tenantId, shaamEnv, scope ?? null]);
      if (res.rows.length === 0) {
        throw new Error(`SHAAM_OAUTH_TOKEN_NOT_FOUND: no token row for tenant=${tenantId} env=${shaamEnv}`);
      }
      const row = res.rows[0]!;
      // A refresh is in flight (live holder: wait for its token) or was left by a holder that is gone (in doubt):
      // only the locked path can tell.
      if (!row.refresh_marked) {
        if (row.status === 'REVOKED' || row.status === 'NEEDS_REAUTH') {
          throw new Error(`SHAAM_OAUTH_REAUTH_REQUIRED: token ${row.id} is in status ${row.status}`);
        }
        if (new Date(row.access_token_expires_at).getTime() - this.nowFn().getTime() > this.refreshMarginSeconds * 1000) {
          return ShaamOAuthTokenVault.decryptToken(row.access_token_enc, this.masterKey, aad);
        }
      }

      const { side, watch } = await this.openSideConnection(client);
      try {
        return await this.lockRefreshAndStore(side, watch, tenantId, shaamEnv, aad, scope);
      } finally {
        await side.end().catch(() => {});
      }
    } finally {
      callerWatch.release();
    }
  }

  /**
   * A connection outside the caller's transaction: `openConnection` when configured, else a sibling of the caller's
   * connection (same login) with the caller's current role and app.tenant_id. Both get an 'error' listener (BH-71).
   */
  private async openSideConnection(caller: Client): Promise<{ side: Client; watch: ConnectionWatch }> {
    if (this.openConnection) {
      const side = await this.openConnection();
      return { side, watch: watchConnection(side, true) };
    }
    const ctx = await caller.query<{ role: string; tenant: string | null }>(
      `SELECT current_user::text AS role, current_setting('app.tenant_id', true) AS tenant`
    );
    const side = new PgClient({
      host: caller.host,
      port: caller.port,
      user: caller.user,
      database: caller.database,
      password: caller.password,
      ssl: (caller as unknown as { ssl?: ClientConfig['ssl'] }).ssl || undefined,
    });
    const watch = watchConnection(side, true);
    try {
      await side.connect();
      const role = ctx.rows[0]?.role;
      if (role) {
        await side.query(`SET ROLE ${side.escapeIdentifier(role)}`);
      }
      const tenant = ctx.rows[0]?.tenant;
      if (tenant) {
        await side.query(`SELECT set_config('app.tenant_id', $1, false)`, [tenant]);
      }
      return { side, watch };
    } catch (err) {
      await side.end().catch(() => {});
      if (watch.lost() || isConnectionLoss(err)) {
        throw new Error('SHAAM_OAUTH_CONNECTION_LOST: the database connection for the refresh was lost before the refresh call; nothing was sent to ITA');
      }
      throw err;
    }
  }

  /**
   * Runs the refresh on `conn` (not inside a transaction) and commits it:
   *   1. per-tenant advisory lock (session level) -> row FOR UPDATE -> checks; when a refresh is needed, the in-flight
   *      mark is written and COMMITTED (the advisory lock stays held);
   *   2. row FOR UPDATE -> call ITA -> store the rotated tokens and clear the mark -> COMMIT;
   *   3. advisory unlock.
   */
  private async lockRefreshAndStore(
    conn: Client,
    watch: ConnectionWatch,
    tenantId: string,
    shaamEnv: ShaamEnv,
    aad: string,
    scope: string | undefined
  ): Promise<string> {
    const now = this.nowFn();
    const nowMs = now.getTime();
    let queryLoss: unknown = null;
    const q = async <R extends QueryResultRow = QueryResultRow>(sql: string, params?: unknown[]) => {
      try {
        return await conn.query<R>(sql, params);
      } catch (err) {
        if (isConnectionLoss(err)) queryLoss ??= err;
        throw err;
      }
    };
    const connectionLost = (): boolean => watch.lost() !== null || queryLoss !== null;

    let inTx = false;
    let advisoryHeld = false;
    let markedRowId: string | null = null; // the in-flight mark is committed for this row
    let markOpen = false; // ... and not cleared yet
    let sent = false;
    const begin = async (): Promise<void> => {
      await q('BEGIN');
      inTx = true;
      // Fail instead of waiting forever if a lock is held by a session that never ends.
      await q(`SET LOCAL lock_timeout = '30s'`);
    };
    const commit = async (): Promise<void> => {
      await q('COMMIT');
      inTx = false;
    };

    try {
      // ---- step 1: per-tenant refresh lock, row lock, checks, in-flight mark
      await begin();
      await q(REFRESH_LOCK_SQL, [tenantId]);
      advisoryHeld = true;
      const res = await q<TokenRow>(`${TOKEN_ROW_SQL} FOR UPDATE`, [tenantId, shaamEnv, scope ?? null]);

      if (res.rows.length === 0) {
        throw new Error(`SHAAM_OAUTH_TOKEN_NOT_FOUND: no token row for tenant=${tenantId} env=${shaamEnv}`);
      }
      const row = res.rows[0]!;

      if (row.refresh_marked) {
        // We hold the refresh lock, and the holder that wrote the mark held it until it cleared the mark: it is gone.
        // ITA may already have rotated the refresh token, so the stored one is never sent again.
        await q(
          `UPDATE ledger.shaam_oauth_tokens
              SET status = 'NEEDS_REAUTH', updated_at = now()
            WHERE id = $1 AND tenant_id = $2 AND status IN ('ACTIVE', 'EXPIRING')`,
          [row.id, tenantId]
        );
        await commit();
        throw new Error(
          `SHAAM_OAUTH_REFRESH_IN_DOUBT: a refresh of token ${row.id} started at ${new Date(row.refresh_in_flight_at!).toISOString()} ` +
            `did not finish and its holder is gone; ITA may have rotated the refresh token, so the stored one is not sent ` +
            `again; token set to NEEDS_REAUTH: re-authorize the tenant with ITA`
        );
      }
      if (row.status === 'REVOKED' || row.status === 'NEEDS_REAUTH') {
        throw new Error(`SHAAM_OAUTH_REAUTH_REQUIRED: token ${row.id} is in status ${row.status}`);
      }

      const accessExpMs = new Date(row.access_token_expires_at).getTime();
      const refreshExpMs = new Date(row.refresh_token_expires_at).getTime();

      // Re-check under the lock: a concurrent caller may have rotated the token already.
      if (accessExpMs - nowMs > this.refreshMarginSeconds * 1000) {
        const plain = ShaamOAuthTokenVault.decryptToken(row.access_token_enc, this.masterKey, aad);
        await commit();
        return plain;
      }

      if (refreshExpMs <= nowMs) {
        await q(
          `UPDATE ledger.shaam_oauth_tokens
              SET status = 'NEEDS_REAUTH', updated_at = now()
            WHERE id = $1 AND tenant_id = $2`,
          [row.id, tenantId]
        );
        await commit();
        throw new Error(`SHAAM_OAUTH_REFRESH_EXPIRED: 90-day refresh token expired for tenant=${tenantId}`);
      }

      if (!this.transport) {
        throw new Error('SHAAM_OAUTH_TRANSPORT_REQUIRED: HTTP transport is required to refresh expired access token');
      }

      await q(MARK_IN_FLIGHT_SQL, [row.id, tenantId]);
      await commit();
      markedRowId = row.id;
      markOpen = true;

      // ---- step 2: row lock across the ITA call and the rotation (the refresh lock is still held)
      await begin();
      const res2 = await q<TokenRow>(`${TOKEN_ROW_BY_ID_SQL} FOR UPDATE`, [row.id, tenantId]);
      const row2 = res2.rows[0];
      if (!row2 || !row2.refresh_marked || !Buffer.from(row2.refresh_token_enc).equals(Buffer.from(row.refresh_token_enc))) {
        throw new Error(`SHAAM_OAUTH_REFRESH_CONFLICT: token ${row.id} changed while the refresh lock was held; no refresh call was made`);
      }
      // The row lock was free between the two steps: a revoke or the expiry monitor may have changed the status.
      if (row2.status === 'REVOKED' || row2.status === 'NEEDS_REAUTH') {
        throw new Error(`SHAAM_OAUTH_REAUTH_REQUIRED: token ${row.id} is in status ${row2.status}`);
      }

      const refreshTokenPlain = ShaamOAuthTokenVault.decryptToken(row2.refresh_token_enc, this.masterKey, aad);
      const form = new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: refreshTokenPlain,
      });
      if (this.clientId) form.set('client_id', this.clientId);
      if (this.clientSecret) form.set('client_secret', this.clientSecret);

      const tokenUrl = getShaamEndpoints(shaamEnv).oauthToken;
      sent = true;
      const tokenRes = await this.transport({
        method: 'POST',
        url: tokenUrl,
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
        },
        body: form.toString(),
      });

      if (tokenRes.status < 200 || tokenRes.status >= 300) {
        // Only the OAuth error code is reported, never the response body (it may echo token text).
        let oauthError: string | null = null;
        try {
          const e = (JSON.parse(tokenRes.body) as { error?: unknown }).error;
          oauthError = typeof e === 'string' && /^[a-z_]{1,64}$/.test(e) ? e : null;
        } catch {
          oauthError = null;
        }
        if ((tokenRes.status === 400 || tokenRes.status === 401) && oauthError === 'invalid_grant') {
          // ITA refused the refresh token (already used, revoked or expired): only a new authorisation helps.
          await q(
            `UPDATE ledger.shaam_oauth_tokens
                SET status = 'NEEDS_REAUTH', updated_at = now(),
                    refresh_in_flight_at = NULL, refresh_in_flight_token_sha256 = NULL, refresh_in_flight_backend_pid = NULL
              WHERE id = $1 AND tenant_id = $2`,
            [row.id, tenantId]
          );
          await commit();
          markOpen = false;
          throw new Error(
            `SHAAM_OAUTH_REAUTH_REQUIRED: ITA refused the refresh token (HTTP ${tokenRes.status} invalid_grant); token ${row.id} set to NEEDS_REAUTH`
          );
        }
        throw new Error(`SHAAM_OAUTH_REFRESH_FAILED: HTTP ${tokenRes.status}${oauthError ? ` ${oauthError}` : ''}`);
      }

      let parsed: {
        access_token: string;
        refresh_token?: string;
        expires_in?: number;
        refresh_token_expires_in?: number;
      };
      try {
        parsed = JSON.parse(tokenRes.body);
      } catch {
        throw new Error('SHAAM_OAUTH_REFRESH_INVALID_RESPONSE: token endpoint response is not JSON');
      }
      if (!parsed.access_token) {
        throw new Error('SHAAM_OAUTH_REFRESH_INVALID_RESPONSE: missing access_token');
      }

      const newAccessToken = parsed.access_token;
      const newRefreshToken = parsed.refresh_token ?? refreshTokenPlain;
      const expiresInSec = parsed.expires_in ?? 600;
      const newAccessExpIso = new Date(nowMs + expiresInSec * 1000).toISOString();
      const newRefreshIssuedIso = parsed.refresh_token ? now.toISOString() : null;
      const newRefreshExpIso = parsed.refresh_token_expires_in
        ? new Date(nowMs + parsed.refresh_token_expires_in * 1000).toISOString()
        : null;

      const newAccessEnc = ShaamOAuthTokenVault.encryptToken(newAccessToken, this.masterKey, aad);
      const newRefreshEnc = ShaamOAuthTokenVault.encryptToken(newRefreshToken, this.masterKey, aad);

      const effectiveRefreshExpMs = newRefreshExpIso
        ? new Date(newRefreshExpIso).getTime()
        : refreshExpMs;
      const FOURTEEN_DAYS_MS = 14 * 24 * 60 * 60 * 1000;
      const nextStatus: 'EXPIRING' | 'ACTIVE' =
        effectiveRefreshExpMs - nowMs <= FOURTEEN_DAYS_MS ? 'EXPIRING' : 'ACTIVE';

      await q(
        `UPDATE ledger.shaam_oauth_tokens
            SET access_token_enc         = $1,
                access_token_expires_at  = $2::timestamptz,
                refresh_token_enc        = $3,
                refresh_token_issued_at  = COALESCE($4::timestamptz, refresh_token_issued_at),
                refresh_token_expires_at = COALESCE($5::timestamptz, refresh_token_expires_at),
                alert_day76_sent_at      = CASE
                                             WHEN $5::timestamptz IS NOT NULL AND $5::timestamptz > refresh_token_expires_at THEN NULL
                                             ELSE alert_day76_sent_at
                                           END,
                alert_day83_sent_at      = CASE
                                             WHEN $5::timestamptz IS NOT NULL AND $5::timestamptz > refresh_token_expires_at THEN NULL
                                             ELSE alert_day83_sent_at
                                           END,
                alert_day88_sent_at      = CASE
                                             WHEN $5::timestamptz IS NOT NULL AND $5::timestamptz > refresh_token_expires_at THEN NULL
                                             ELSE alert_day88_sent_at
                                           END,
                token_version            = token_version + 1,
                refresh_count            = refresh_count + 1,
                status                   = $6,
                refresh_in_flight_at           = NULL,
                refresh_in_flight_token_sha256 = NULL,
                refresh_in_flight_backend_pid  = NULL,
                updated_at               = now()
          WHERE id = $7 AND tenant_id = $8`,
        [
          newAccessEnc,
          newAccessExpIso,
          newRefreshEnc,
          newRefreshIssuedIso,
          newRefreshExpIso,
          nextStatus,
          row.id,
          tenantId,
        ]
      );

      await commit();
      markOpen = false;
      return newAccessToken;
    } catch (err) {
      if (inTx && !connectionLost()) {
        await conn.query('ROLLBACK').catch(() => {});
      }
      inTx = false;
      if (markedRowId && markOpen && !connectionLost()) {
        // A live holder that got no token it could store (5xx, network error, bad response, ...): clear its mark,
        // as before BH-71 the row stays ACTIVE and the next refresh retries.
        try {
          await q(CLEAR_IN_FLIGHT_SQL, [markedRowId, tenantId]);
          markOpen = false;
        } catch {
          // the mark stays: the next caller treats the refresh as in doubt (fail closed)
        }
      }
      if (connectionLost()) {
        if (markedRowId && markOpen) {
          throw new Error(
            `SHAAM_OAUTH_REFRESH_IN_DOUBT: the database connection was lost while the refresh of token ${markedRowId} ` +
              `was in flight${sent ? ' (the request was sent to ITA)' : ''}; the rotated token could not be stored and the ` +
              `token row keeps the in-flight mark: re-authorize the tenant with ITA`
          );
        }
        throw new Error(
          'SHAAM_OAUTH_CONNECTION_LOST: the database connection for the refresh was lost before the refresh call; nothing was sent to ITA'
        );
      }
      throw err;
    } finally {
      if (advisoryHeld && !connectionLost()) {
        await conn.query(REFRESH_UNLOCK_SQL, [tenantId]).catch(() => {});
      }
    }
  }
}

interface TokenRow {
  id: string;
  shaam_env: ShaamEnv;
  environment: string;
  scope: string;
  status: string;
  access_token_enc: Buffer;
  access_token_expires_at: Date | string;
  refresh_token_enc: Buffer;
  refresh_token_expires_at: Date | string;
  refresh_in_flight_at: Date | string | null;
  /** BH-71: an in-flight mark bound to the stored refresh token (a stale mark of a replaced token is false). */
  refresh_marked: boolean;
}

const TOKEN_ROW_COLUMNS = `id, shaam_env, environment, scope, status,
                access_token_enc, access_token_expires_at,
                refresh_token_enc, refresh_token_expires_at,
                refresh_in_flight_at,
                (refresh_in_flight_at IS NOT NULL
                 AND refresh_in_flight_token_sha256 = sha256(refresh_token_enc)) AS refresh_marked`;

const TOKEN_ROW_SQL = `SELECT ${TOKEN_ROW_COLUMNS}
           FROM ledger.shaam_oauth_tokens
          WHERE tenant_id = $1
            AND (shaam_env = $2 OR environment = $2)
            AND ($3::text IS NULL OR scope = $3)
          ORDER BY updated_at DESC
          LIMIT 1`;

const TOKEN_ROW_BY_ID_SQL = `SELECT ${TOKEN_ROW_COLUMNS}
           FROM ledger.shaam_oauth_tokens
          WHERE id = $1 AND tenant_id = $2`;

export interface ShaamClientConfig {
  maxRetries?: number;
  baseBackoffMs?: number;
  maxBackoffMs?: number;
  maxRetryAfterMs?: number;
  maxRequestsPerMinute?: number;
  pollIntervalMs?: number;
  maxPollAttempts?: number;
  sleepFn?: (ms: number) => Promise<void>;
  nowFn?: () => number;
  randomFn?: () => number;
}

/** InvoiceDecisionApi/v1 request body (spec 04 section 4.4 table 4.1). */
export interface ShaamInvoiceDecisionRequest {
  invoice_id: string;
  vat_number: number;
  authorized_company?: number;
  user_id?: number;
  user_name?: string;
  accounting_software_number: number;
}

export interface ShaamApprovalRequest {
  invoice_id: string;
  invoice_type: number;
  action?: 1 | 3 | 4;
  vat_number: number;
  union_vat_number?: number | null;
  customer_vat_number: number;
  customer_union_vat_number?: number | null;
  invoice_reference_number: string;
  invoice_date: string; // A10 YYYY-MM-DD (spec 04 table 2.1 row 12), sent unchanged
  invoice_issuance_date?: string; // A10 YYYY-MM-DD (row 13)
  authorized_company?: number; // N9 (row 5)
  user_id?: number; // N9 operator ID number (row 6)
  user_name?: string; // A25 operator username (row 7)
  accounting_software_number: number;
  amount_before_discount: number;
  discount: number;
  payment_amount: number;
  vat_amount: number;
  payment_amount_including_vat: number;
  customer_name?: string;
  extra_metadata?: Record<string, unknown>;
}

export interface OpenFormatUploadLinkFile {
  fileName: string;
  signUrl: string;
  fileUniqueId: string;
  headers: Record<string, string>;
}

export type OpenFormatFileTerminalOrActiveStatus =
  | 'UPLOADED'
  | 'PROCESSING'
  | 'APPROVED'
  | 'REJECTED'
  | 'NOT_FOUND';

export type OpenFormatOverallStatus =
  | 'UPLOADED'
  | 'PROCESSING'
  | 'APPROVED'
  | 'PARTIAL_REJECTED'
  | 'REJECTED'
  | 'NOT_FOUND'
  | 'NO_DEMAND';

export interface OpenFormatFileStatusResponse {
  fileName?: string;
  fileUniqueId?: string;
  isFound?: boolean;
  status?: 'UPLOADED' | 'APPROVED' | 'REJECTED' | 'PROCESSING' | 'NOT_FOUND' | string;
  errorMessage?: string | null;
  description?: string | null;
  rejectionReason?: string | null;
  errorCode?: number | string | null;
}

export interface OpenFormatUploadResult {
  uniqueId: string;
  overallStatus: OpenFormatOverallStatus;
  errorCode?: string;
  errorMessage?: string;
  files: Array<{
    fileKind: 'INI' | 'BKM';
    fileName: string;
    fileUniqueId: string;
    maxAllowedBytes: number;
    actualBytes: number;
    chunkSizeBytes: number;
    totalChunks: number;
    chunksUploaded: number;
    status: OpenFormatFileTerminalOrActiveStatus;
    isFound: boolean;
    errorCode?: string;
    description?: string;
    rejectionReason?: string;
  }>;
}

export interface MinimumAmountSyncDiff {
  action: 'INSERT' | 'UPDATE';
  id: string;
  effective_from: string;
  before: Record<string, unknown> | null;
  after: Record<string, unknown>;
}

export interface MinimumAmountSyncResult {
  inserted: number;
  updated: number;
  unchanged: number;
  diffs: MinimumAmountSyncDiff[];
}

export interface Sec40bOutageFlushResult {
  processed: number;
  acknowledged: number;
  refused: number;
  failed: number;
}

// ============================================================================
// Addition 1 Table 3.2 Chunk-Size Policy (REG-08)
// ============================================================================

const MIB_32 = 32 * 1024 * 1024;   // 33,554,432
const MIB_64 = 64 * 1024 * 1024;   // 67,108,864
const MIB_128 = 128 * 1024 * 1024; // 134,217,728
const MB_250 = 250 * 1024 * 1024;  // 262,144,000 (ITA Addition 1 Table 3.2)
const GIB_1 = 1024 * 1024 * 1024;  // 1,073,741,824
const KIB_256 = 256 * 1024;        // 262,144 (GCS resumable upload chunk quantum)

/**
 * Selects chunk size for Open Format 1.31 GCS resumable uploads per Addition 1 Table 3.2:
 *   - `<= 32 MiB`  -> single PUT (`fileSizeBytes`)
 *   - `<= 250 MB`  -> `32 MiB` (`33,554,432`)  [threshold = 262,144,000 B]
 *   - `<= 1 GiB`   -> `64 MiB` (`67,108,864`)
 *   - `> 1 GiB`    -> `128 MiB` (`134,217,728`)
 *
 * When `overrideChunkSizeBytes` is supplied, validates it is `<= 128 MiB` and either a
 * multiple of `262,144` (256 KiB GCS quantum) or exact `fileSizeBytes` (single PUT).
 */
export function selectOpenFormatChunkSizeBytes(
  fileSizeBytes: number,
  overrideChunkSizeBytes?: number
): number {
  if (!Number.isInteger(fileSizeBytes) || fileSizeBytes <= 0) {
    throw new Error(`REG08_INVALID_FILE_SIZE: fileSizeBytes must be a positive integer, got ${fileSizeBytes}`);
  }
  if (overrideChunkSizeBytes !== undefined) {
    if (
      !Number.isInteger(overrideChunkSizeBytes) ||
      overrideChunkSizeBytes <= 0 ||
      overrideChunkSizeBytes > MIB_128 ||
      (overrideChunkSizeBytes % KIB_256 !== 0 && overrideChunkSizeBytes !== fileSizeBytes)
    ) {
      throw new Error(
        `REG08_INVALID_CHUNK_SIZE: override chunkSizeBytes (${overrideChunkSizeBytes}) must be <= ${MIB_128} and a multiple of ${KIB_256} (or equal to fileSizeBytes=${fileSizeBytes})`
      );
    }
    return overrideChunkSizeBytes;
  }
  if (fileSizeBytes <= MIB_32) return fileSizeBytes;
  if (fileSizeBytes <= MB_250) return MIB_32;
  if (fileSizeBytes <= GIB_1) return MIB_64;
  return MIB_128;
}

function getHeaderCI(headers: Record<string, string>, name: string): string | undefined {
  const target = name.toLowerCase();
  const key = Object.keys(headers).find((k) => k.toLowerCase() === target);
  return key ? headers[key] : undefined;
}

function parseMaxBytesRangeHeader(headers: Record<string, string>): number {
  const val = getHeaderCI(headers, 'x-goog-content-length-range');
  if (!val) throw new Error('REG08_MISSING_CONTENT_LENGTH_RANGE_HEADER');
  const m = /^0,(\d+)$/.exec(val.trim());
  if (!m) throw new Error(`REG08_INVALID_CONTENT_LENGTH_RANGE: '${val}'`);
  return Number(m[1]);
}

function assertSafeGoogleUploadUrl(urlStr: string): void {
  const u = new URL(urlStr);
  if (u.protocol !== 'https:' || !/(^|\.)googleapis\.com$/.test(u.hostname)) {
    throw new Error(`REG08_UNSAFE_UPLOAD_URL: Refused non-Google-Cloud HTTPS host '${u.hostname}'`);
  }
}

function parseRetryAfterMs(
  headers: Record<string, string>,
  nowMs: number,
  fallbackMs: number,
  maxRetryAfterMs: number
): number {
  const raw = getHeaderCI(headers, 'retry-after');
  if (!raw) return Math.min(fallbackMs, maxRetryAfterMs);
  const trimmed = raw.trim();
  if (/^\d+(\.\d+)?$/.test(trimmed)) {
    return Math.min(maxRetryAfterMs, Math.max(0, Math.round(Number(trimmed) * 1000)));
  }
  const dateMs = Date.parse(trimmed);
  if (!Number.isNaN(dateMs)) {
    return Math.min(maxRetryAfterMs, Math.max(0, dateMs - nowMs));
  }
  return Math.min(fallbackMs, maxRetryAfterMs);
}

function parseGcsRangeLastByte(headers: Record<string, string>): number | null {
  const raw = getHeaderCI(headers, 'range');
  if (!raw) return null;
  const m = /bytes=0-(\d+)/i.exec(raw.trim());
  return m ? Number(m[1]) : null;
}

function defaultSleep(ms: number): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** BH-114: the answer of invoice-information/v2/details and /confirmationNumber (spec 04 §4.5) */
export interface ShaamInvoiceInformationResponse {
  status?: number;
  message?: unknown;
  confirmation_number?: string;
  payment_amount?: number;
  vat_amount?: number;
  items?: Array<Record<string, unknown>>;
  [key: string]: unknown;
}

export class ShaamClient {
  readonly endpoints: ShaamEndpoints;
  readonly breaker: ShaamCircuitBreaker;
  private readonly maxRetries: number;
  private readonly baseBackoffMs: number;
  private readonly maxBackoffMs: number;
  private readonly maxRetryAfterMs: number;
  private readonly maxRequestsPerMinute?: number;
  private readonly pollIntervalMs: number;
  private readonly maxPollAttempts: number;
  private readonly sleepFn: (ms: number) => Promise<void>;
  private readonly nowFn: () => number;
  private readonly randomFn: () => number;

  // Token-bucket rate limiter state
  private bucketTokens: number;
  private bucketLastRefillMs: number;

  constructor(
    readonly env: ShaamEnv,
    private readonly getAccessToken: () => Promise<string>,
    private readonly transport: HttpTransport,
    breakerOrConfig?: ShaamCircuitBreaker | ShaamClientConfig,
    maybeConfig?: ShaamClientConfig
  ) {
    this.endpoints = getShaamEndpoints(env);
    let cfg: ShaamClientConfig | undefined = maybeConfig;
    if (breakerOrConfig instanceof ShaamCircuitBreaker) {
      this.breaker = breakerOrConfig;
    } else {
      this.breaker = new ShaamCircuitBreaker();
      if (breakerOrConfig && !cfg) {
        cfg = breakerOrConfig;
      }
    }
    this.maxRetries = cfg?.maxRetries ?? 3;
    this.baseBackoffMs = cfg?.baseBackoffMs ?? 200;
    this.maxBackoffMs = cfg?.maxBackoffMs ?? 5_000;
    this.maxRetryAfterMs = cfg?.maxRetryAfterMs ?? 5_000;
    this.maxRequestsPerMinute = cfg?.maxRequestsPerMinute;
    this.pollIntervalMs = cfg?.pollIntervalMs ?? 20;
    this.maxPollAttempts = cfg?.maxPollAttempts ?? 10;
    this.sleepFn = cfg?.sleepFn ?? defaultSleep;
    this.nowFn = cfg?.nowFn ?? (() => Date.now());
    this.randomFn = cfg?.randomFn ?? (() => Math.random());
    this.bucketTokens = this.maxRequestsPerMinute ?? Number.POSITIVE_INFINITY;
    this.bucketLastRefillMs = this.nowFn();
  }

  private async acquireRateLimitToken(): Promise<void> {
    if (!this.maxRequestsPerMinute || this.maxRequestsPerMinute <= 0) return;
    const now = this.nowFn();
    const elapsedMs = Math.max(0, now - this.bucketLastRefillMs);
    this.bucketTokens = Math.min(
      this.maxRequestsPerMinute,
      this.bucketTokens + (elapsedMs / 60_000) * this.maxRequestsPerMinute
    );
    this.bucketLastRefillMs = now;
    if (this.bucketTokens < 1) {
      const waitMs = Math.ceil(((1 - this.bucketTokens) / this.maxRequestsPerMinute) * 60_000);
      await this.sleepFn(waitMs);
      const after = this.nowFn();
      const postElapsed = Math.max(0, after - this.bucketLastRefillMs);
      this.bucketTokens = Math.min(
        this.maxRequestsPerMinute,
        this.bucketTokens + (postElapsed / 60_000) * this.maxRequestsPerMinute
      );
      this.bucketLastRefillMs = after;
    }
    this.bucketTokens = Math.max(0, this.bucketTokens - 1);
  }

  private computeBackoffMs(attemptIndex: number): number {
    const exp = Math.min(this.maxBackoffMs, this.baseBackoffMs * Math.pow(2, attemptIndex));
    const jitter = 0.5 + this.randomFn() * 0.5;
    return Math.round(exp * jitter);
  }

  private async jsonCall<T>(
    method: 'GET' | 'POST',
    url: string,
    payload?: Record<string, unknown> | unknown[],
    idempotencySha256?: string
  ): Promise<T> {
    this.breaker.beforeRequest();
    const token = await this.getAccessToken();
    const headers: Record<string, string> = {
      Authorization: `Bearer ${token}`,
      Accept: 'application/json',
    };
    let body: string | undefined;
    if (payload !== undefined) {
      const cleaned = Array.isArray(payload)
        ? payload.map((item) =>
            item && typeof item === 'object' && !Array.isArray(item)
              ? serializeShaamPayload(item as Record<string, unknown>, { strictRegex: true })
              : item
          )
        : serializeShaamPayload(payload, { strictRegex: true });
      body = JSON.stringify(cleaned);
      headers['Content-Type'] = 'application/json';
      headers['X-Payload-SHA256'] =
        idempotencySha256 ?? crypto.createHash('sha256').update(body, 'utf8').digest('hex');
    }

    for (let attempt = 0; attempt <= this.maxRetries; attempt++) {
      await this.acquireRateLimitToken();

      let res: HttpTransportResponse;
      try {
        res = await this.transport({ method, url, headers, body });
      } catch (netErr) {
        if (attempt < this.maxRetries) {
          await this.sleepFn(this.computeBackoffMs(attempt));
          continue;
        }
        // Record EXACTLY ONE circuit breaker failure after retries exhausted!
        this.breaker.recordFailure();
        throw netErr;
      }

      if (res.status === 429) {
        // HTTP 429: NEVER call breaker.recordSuccess()! Honor Retry-After and retry with identical X-Payload-SHA256!
        if (attempt < this.maxRetries) {
          const delayMs = parseRetryAfterMs(
            res.headers,
            this.nowFn(),
            this.computeBackoffMs(attempt),
            this.maxRetryAfterMs
          );
          await this.sleepFn(delayMs);
          continue;
        }
        this.breaker.recordFailure();
        throw new Error(`SHAAM_HTTP_429: ${res.body}`);
      }

      if (res.status >= 500 && res.status <= 599) {
        // Bounded jittered exponential retry across ALL transient 5xx responses (500..599)!
        if (attempt < this.maxRetries) {
          await this.sleepFn(this.computeBackoffMs(attempt));
          continue;
        }
        // Record EXACTLY ONE circuit breaker failure after all retries are exhausted!
        this.breaker.recordFailure();
        throw new Error(`SHAAM_HTTP_${res.status}: ${res.body}`);
      }

      if (res.status >= 400) {
        // Deterministic 4xx (other than 429): NEVER retry!
        this.breaker.recordSuccess();
        throw new Error(`SHAAM_HTTP_${res.status}: ${res.body}`);
      }

      this.breaker.recordSuccess();
      return (res.body ? JSON.parse(res.body) : {}) as T;
    }

    /* istanbul ignore next */
    this.breaker.recordFailure();
    throw new Error('SHAAM_RETRY_EXHAUSTED');
  }

  /** Endpoint 1: Single invoice allocation (Invoices/v2/Approval). */
  async requestInvoiceApproval(req: ShaamApprovalRequest, idempotencySha256?: string) {
    // The body is sent as stored (payload_sha256 is over the stored payload); dates are checked, never rewritten.
    formatShaamDate(req.invoice_date);
    if (req.invoice_issuance_date !== undefined) formatShaamDate(req.invoice_issuance_date);
    return this.jsonCall<{ confirmation_number: string; status: number }>(
      'POST',
      this.endpoints.invoiceApproval,
      { ...req },
      idempotencySha256
    );
  }

  /** Endpoint 2: Batch multi-invoice allocation (Multi-invoices/v2/MultiApproval). */
  async requestMultiInvoiceApproval(
    invoices: ShaamApprovalRequest[],
    header?: {
      vat_number?: number;
      union_vat_number?: number;
      authorized_company?: number;
      user_id?: number;
      user_name?: string;
    }
  ) {
    if (invoices.length === 0) {
      throw new Error('SHAAM_MULTI_APPROVAL_EMPTY: invoices_list must contain at least one invoice');
    }
    let totalPaymentAgorot = 0n;
    let totalVatAgorot = 0n;
    for (const inv of invoices) {
      totalPaymentAgorot += BigInt(Math.round(inv.payment_amount * 100));
      totalVatAgorot += BigInt(Math.round(inv.vat_amount * 100));
    }
    const wire: Record<string, unknown> = {
      vat_number: header?.vat_number ?? invoices[0]!.vat_number,
      invoices_amount: invoices.length,
      invoices_payment_amount: Number(totalPaymentAgorot) / 100,
      invoices_vat_amount: Number(totalVatAgorot) / 100,
      invoices_list: invoices.map((inv) => {
        formatShaamDate(inv.invoice_date);
        if (inv.invoice_issuance_date !== undefined) formatShaamDate(inv.invoice_issuance_date);
        return inv;
      }),
    };
    if (header?.union_vat_number !== undefined) wire.union_vat_number = header.union_vat_number;
    if (header?.authorized_company !== undefined) wire.authorized_company = header.authorized_company;
    if (header?.user_id !== undefined) wire.user_id = header.user_id;
    if (header?.user_name !== undefined) wire.user_name = header.user_name;

    return this.jsonCall<{
      transaction_id?: string;
      is_error_in_main?: boolean;
      message?: {
        success?: Array<{ invoice_id: string; confirmation_number?: string; approved?: boolean }>;
        errors?: Array<{ invoice_id?: string; code?: number | string; message?: string }>;
      };
      results?: Array<{ invoice_id: string; confirmation_number?: string; status: number }>;
    }>('POST', this.endpoints.multiInvoiceApproval, wire);
  }

  /**
   * Endpoint 3: Issuer decision on a refused allocation (InvoiceDecisionApi/v1/{Cancel|Continue|FurtherObjection}).
   * Body = spec 04 section 4.4 table 4.1 (raw israel-invoices-v2-en.pdf section 4.2, table 4.1): invoice_id (A50, M),
   * vat_number (N9, M), authorized_company (N9, CM), user_id (N9, CM) or user_name (A25, CM), one of them mandatory,
   * accounting_software_number (N9, M; see shaamAccountingSoftwareNumber). No other field is sent.
   */
  async submitInvoiceDecision(decision: 'Cancel' | 'Continue' | 'FurtherObjection', body: ShaamInvoiceDecisionRequest) {
    if (!['Cancel', 'Continue', 'FurtherObjection'].includes(decision)) {
      throw new Error(`SHAAM_INVALID_DECISION: '${String(decision)}'`);
    }
    if (typeof body.invoice_id !== 'string' || body.invoice_id === '' || body.invoice_id.length > 50) {
      throw new Error('SHAAM_INVALID_INVOICE_ID: invoice_id must be 1-50 characters (A50)');
    }
    for (const [k, v] of [
      ['vat_number', body.vat_number],
      ['accounting_software_number', body.accounting_software_number],
      ...(body.authorized_company !== undefined ? [['authorized_company', body.authorized_company] as const] : []),
    ] as const) {
      if (!(Number.isInteger(v) && (v as number) >= 0 && (v as number) <= 999_999_999)) {
        throw new Error(`SHAAM_INVALID_${k.toUpperCase()}: ${k} must be an integer of at most 9 digits (N9)`);
      }
    }
    assertShaamOperator(body);
    const wire: Record<string, unknown> = { invoice_id: body.invoice_id, vat_number: body.vat_number };
    if (body.authorized_company !== undefined) wire.authorized_company = body.authorized_company;
    if (body.user_id !== undefined) wire.user_id = body.user_id;
    if (body.user_name !== undefined) wire.user_name = body.user_name;
    wire.accounting_software_number = body.accounting_software_number;
    return this.jsonCall<{ status: number | string; message?: string }>(
      'POST',
      `${this.endpoints.invoiceDecisionBase}/${decision}`,
      wire
    );
  }

  /**
   * Endpoint 4: Fetch dynamic MinimumAmount thresholds (general-information/v2/MinimumAmount).
   * Supports BOTH official ITA v2 `{ date: 'YYYY-MM-DD' } -> { status: 200, minimum_amount }`
   * AND legacy/batch `{ thresholds: [...] }` array responses!
   */
  async fetchMinimumAmounts(opts?: { date?: string; vatRatePct?: number }): Promise<{
    status?: number;
    minimum_amount?: number;
    thresholds: Array<{
      effective_from: string;
      effective_to?: string | null;
      min_net_ils: number;
      vat_rate_pct: number;
    }>;
  }> {
    // BH-115 (spec 04 §4.7): the default is the Israeli calendar date (Asia/Jerusalem), not the UTC date
    const queryDate = opts?.date ?? ((ymd) => `${ymd.slice(0, 4)}-${ymd.slice(4, 6)}-${ymd.slice(6, 8)}`)(getJerusalemNowParts(new Date(this.nowFn())).yyyymmdd);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(queryDate)) {
      throw new Error(`SHAAM_INVALID_DATE: expected YYYY-MM-DD, got '${queryDate}'`);
    }
    const raw = await this.jsonCall<{
      status?: number;
      minimum_amount?: number;
      thresholds?: Array<{
        effective_from: string;
        effective_to?: string | null;
        min_net_ils: number;
        vat_rate_pct: number;
      }>;
    }>('POST', this.endpoints.minimumAmount, { date: queryDate });

    if (Array.isArray(raw.thresholds)) {
      return {
        status: raw.status,
        minimum_amount: raw.minimum_amount,
        thresholds: raw.thresholds,
      };
    }

    if (typeof raw.minimum_amount === 'number' && Number.isFinite(raw.minimum_amount)) {
      const vatRatePct = opts?.vatRatePct ?? (queryDate >= '2025-01-01' ? 18 : 17);
      const vatAgorot = BigInt(Math.round(raw.minimum_amount * 100));
      const vatBps = BigInt(Math.round(vatRatePct * 100));
      const minNetAgorot = roundHalfUpDiv(vatAgorot * 10_000n, vatBps);
      return {
        status: raw.status ?? 200,
        minimum_amount: raw.minimum_amount,
        thresholds: [
          {
            effective_from: queryDate,
            effective_to: null,
            min_net_ils: Number(minNetAgorot) / 100,
            vat_rate_pct: vatRatePct,
          },
        ],
      };
    }

    return {
      status: raw.status,
      minimum_amount: raw.minimum_amount,
      thresholds: [],
    };
  }

  /** Endpoint 7: Fetch SHAAM emergency allocation numbers (EmergencyNumbers/v1/GetEmergencyNumbers). */
  async fetchEmergencyNumbers(body: { vat_number: number; quantity?: number }) {
    return this.jsonCall<{ emergency_numbers: string[] }>(
      'POST',
      this.endpoints.emergencyNumbers,
      body
    );
  }

  /**
   * Endpoint 4b: Sync MinimumAmount thresholds into PG16 `ledger.shaam_minimum_amounts`
   * atomically via guarded SECURITY DEFINER RPC `ledger.upsert_shaam_minimum_amount(...)`
   * so it executes cleanly under least-privilege `il_erp_shaam_worker` and `il_erp_tier3_post`!
   */
  async syncMinimumAmountsToDb(
    client: Client,
    auditCtx?: { tenantId?: string; actorUserId?: string; breakGlassId?: string; date?: string }
  ): Promise<MinimumAmountSyncResult> {
    const actorUserId = auditCtx?.actorUserId?.trim();
    if (!actorUserId) {
      throw new Error(
        'SHAAM_MIN_AMOUNT_AUDIT_ACTOR_REQUIRED: syncMinimumAmountsToDb requires a non-empty actorUserId for transactional audit diff persistence'
      );
    }

    let tenantId = auditCtx?.tenantId?.trim();
    if (!tenantId) {
      const settingRes = await client.query<{ tid: string | null }>(
        `SELECT NULLIF(current_setting('app.tenant_id', true), '') AS tid`
      );
      tenantId = settingRes.rows[0]?.tid ?? undefined;
    }
    if (!tenantId) {
      throw new Error(
        'SHAAM_MIN_AMOUNT_AUDIT_TENANT_REQUIRED: tenantId (or app.tenant_id session setting) is required to persist MinimumAmount audit diff'
      );
    }

    const data = await this.fetchMinimumAmounts(auditCtx?.date ? { date: auditCtx.date } : undefined);
    let inserted = 0;
    let updated = 0;
    let unchanged = 0;
    const diffs: MinimumAmountSyncDiff[] = [];

    let startedOwnTx = false;
    try {
      await client.query('SAVEPOINT sp_shaam_min_sync');
    } catch (err) {
      const code = (err as { code?: string })?.code;
      if (code === '25P01') {
        await client.query('BEGIN');
        startedOwnTx = true;
      } else {
        throw err;
      }
    }

    try {
      for (const row of data.thresholds) {
        const minNetAgorot = BigInt(Math.round(row.min_net_ils * 100));
        const vatRateBps = Math.round(row.vat_rate_pct * 100);
        const minVatAgorot = roundHalfUpDiv(minNetAgorot * BigInt(vatRateBps), 10_000n);
        const nextEffectiveTo = row.effective_to ?? null;

        // Read-only pre-snapshot (NO FOR UPDATE so least-privilege roles can read safely)
        const exists = await client.query<{
          id: string;
          effective_to: string | null;
          min_vat_amount_agorot: string;
          min_net_reference_agorot: string;
        }>(
          `SELECT id,
                  effective_to::text AS effective_to,
                  min_vat_amount_agorot,
                  min_net_reference_agorot
             FROM ledger.shaam_minimum_amounts
            WHERE shaam_env = $1 AND effective_from = $2::date
            LIMIT 1`,
          [this.env, row.effective_from]
        );
        const cur = exists.rows[0] ?? null;

        const rpcRes = await client.query<Record<string, unknown>>(
          `SELECT * FROM ledger.upsert_shaam_minimum_amount($1,$2,$3,$4,$5,$6,$7)`,
          [
            tenantId,
            this.env,
            row.effective_from,
            nextEffectiveTo,
            minNetAgorot.toString(),
            vatRateBps,
            actorUserId,
          ]
        );
        const rpcRow = rpcRes.rows[0] ?? {};
        const rowId = String(
          rpcRow.id ??
            rpcRow.threshold_id ??
            rpcRow.out_id ??
            rpcRow.upsert_shaam_minimum_amount ??
            cur?.id ??
            ''
        );
        const rawAction = String(
          rpcRow.action ?? rpcRow.out_action ?? rpcRow.operation ?? ''
        )
          .trim()
          .toUpperCase();

        let resolvedAction: 'INSERT' | 'UPDATE' | 'UNCHANGED';
        if (rawAction === 'INSERT' || rawAction === 'INSERTED') {
          resolvedAction = 'INSERT';
        } else if (rawAction === 'UPDATE' || rawAction === 'UPDATED') {
          resolvedAction = 'UPDATE';
        } else if (rawAction === 'UNCHANGED' || rawAction === 'NOOP') {
          resolvedAction = 'UNCHANGED';
        } else if (!cur) {
          resolvedAction = 'INSERT';
        } else {
          const sameNet = cur.min_net_reference_agorot === minNetAgorot.toString();
          const sameVat = cur.min_vat_amount_agorot === minVatAgorot.toString();
          const sameTo = (cur.effective_to ?? null) === nextEffectiveTo;
          resolvedAction = sameNet && sameVat && sameTo ? 'UNCHANGED' : 'UPDATE';
        }

        if (resolvedAction === 'UNCHANGED') {
          unchanged += 1;
          continue;
        }

        if (resolvedAction === 'INSERT') {
          inserted += 1;
          diffs.push({
            action: 'INSERT',
            id: rowId,
            effective_from: row.effective_from,
            before: null,
            after: {
              effective_to: nextEffectiveTo,
              min_net_reference_agorot: minNetAgorot.toString(),
              min_vat_amount_agorot: minVatAgorot.toString(),
            },
          });
        } else {
          updated += 1;
          diffs.push({
            action: 'UPDATE',
            id: rowId,
            effective_from: row.effective_from,
            before: cur
              ? {
                  effective_to: cur.effective_to,
                  min_net_reference_agorot: cur.min_net_reference_agorot,
                  min_vat_amount_agorot: cur.min_vat_amount_agorot,
                }
              : null,
            after: {
              effective_to: nextEffectiveTo,
              min_net_reference_agorot: minNetAgorot.toString(),
              min_vat_amount_agorot: minVatAgorot.toString(),
            },
          });
        }
      }

      if (startedOwnTx) {
        await client.query('COMMIT');
      } else {
        await client.query('RELEASE SAVEPOINT sp_shaam_min_sync');
      }
    } catch (err) {
      if (startedOwnTx) {
        await client.query('ROLLBACK').catch(() => {});
      } else {
        await client.query('ROLLBACK TO SAVEPOINT sp_shaam_min_sync').catch(() => {});
        await client.query('RELEASE SAVEPOINT sp_shaam_min_sync').catch(() => {});
      }
      throw err;
    }

    return { inserted, updated, unchanged, diffs };
  }

  /**
   * REG-09 Sec 40b Outage Recovery Flusher:
   * Queries `QUEUED_FOR_RECOVERY` and `FAILED_RETRY` entries from `ledger.shaam_outage_invoice_log`
   * with `FOR UPDATE SKIP LOCKED`, transmits each queued invoice to SHAAM's `invoiceApproval`
   * endpoint, inspects the 2xx body for a valid >=9-digit non-zero `confirmation_number`:
   *   - Valid confirmation_number -> records `'APPROVED'` via `ledger.record_shaam_outcome()`
   *     (invoking `attach_late_allocation` on the finalized outage invoice + VAT fact) and marks
   *     the log row `'ACKNOWLEDGED'` via `ledger.mark_sec40b_outage_log_transmitted()`.
   *   - Business refusal (2xx without valid confirmation_number, or HTTP 460/461) -> records
   *     `'REFUSED_460'`/`'REFUSED_461'` via `ledger.record_shaam_outcome()` (opening the Sec 47(a2)
   *     decision queue) and marks the log row `'REFUSED_NEEDS_DECISION'`.
   *   - Transient network / HTTP 5xx / timeout error -> marks `'FAILED_RETRY'` with NULL ack ref
   *     so the next flush cycle retries cleanly.
   */
  async flushSec40bOutageLog(
    client: Client,
    tenantId: string,
    actorId: string
  ): Promise<Sec40bOutageFlushResult> {
    let startedOwnTx = false;
    try {
      await client.query('SAVEPOINT sp_sec40b_outage_flush');
    } catch (err) {
      const code = (err as { code?: string })?.code;
      if (code === '25P01') {
        await client.query('BEGIN');
        startedOwnTx = true;
      } else {
        throw err;
      }
    }

    let txClosed = false;
    try {
      const queuedRes = await client.query<{
        id: string;
        document_id: string;
        doc_no: string;
        payload_snapshot: Record<string, unknown>;
      }>(
        `SELECT id, document_id, doc_no, payload_snapshot
           FROM ledger.shaam_outage_invoice_log
          WHERE tenant_id = $1
            AND transmission_status IN ('QUEUED_FOR_RECOVERY', 'FAILED_RETRY')
          ORDER BY issued_during_outage_at ASC, id ASC
            FOR UPDATE SKIP LOCKED`,
        [tenantId]
      );

      let processed = 0;
      let acknowledged = 0;
      let refused = 0;
      let failed = 0;

      for (const row of queuedRes.rows) {
        processed += 1;
        // The stored Approval payload is sent unchanged (invoice_date stays A10 YYYY-MM-DD, spec 04 table 2.1 row 12).
        const snap = { ...(row.payload_snapshot ?? {}) };
        const idempotencySha = crypto
          .createHash('sha256')
          .update(JSON.stringify(snap), 'utf8')
          .digest('hex');

        type OutageApprovalResp = {
          confirmation_number?: string | number | null;
          approved?: boolean;
          status?: number | string;
          error_code?: string | number;
          errorCode?: string | number;
          code?: string | number;
          message?:
            | string
            | {
                errors?: Array<{ code?: string | number; message?: string; description?: string }>;
                message?: string;
                [key: string]: unknown;
              };
          errors?: Array<{ code?: string | number; message?: string; description?: string }>;
          errorMessage?: string;
          error_message?: string;
          error?: string | Record<string, unknown>;
          description?: string;
        };

        let resp: OutageApprovalResp | null = null;
        let httpRefusal: { refusalStatus: 'REFUSED_460' | 'REFUSED_461'; errorCode: string; rawBody: string } | null = null;
        let transportErr: unknown = null;

        try {
          resp = await this.jsonCall<OutageApprovalResp>(
            'POST',
            this.endpoints.invoiceApproval,
            snap,
            idempotencySha
          );
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          if (msg.startsWith('SHAAM_HTTP_460:') || msg.startsWith('SHAAM_HTTP_461:')) {
            const is461 = msg.startsWith('SHAAM_HTTP_461:');
            httpRefusal = {
              refusalStatus: is461 ? 'REFUSED_461' : 'REFUSED_460',
              errorCode: is461 ? '461' : '460',
              rawBody: msg.slice('SHAAM_HTTP_460:'.length).trim(),
            };
          } else {
            transportErr = err;
          }
        }

        if (transportErr !== null) {
          await client.query(
            `SELECT ledger.mark_sec40b_outage_log_transmitted($1, $2, 'FAILED_RETRY', NULL, $3)`,
            [tenantId, row.id, actorId]
          );
          failed += 1;
          continue;
        }

        if (httpRefusal !== null) {
          let parsedErrBody: Record<string, unknown> = {
            status: Number(httpRefusal.errorCode),
            rawBody: httpRefusal.rawBody,
          };
          try {
            const candidate = JSON.parse(httpRefusal.rawBody);
            if (candidate && typeof candidate === 'object' && !Array.isArray(candidate)) {
              parsedErrBody = candidate as Record<string, unknown>;
            }
          } catch {
            // Keep rawBody wrapper
          }
          const errMsg = (httpRefusal.rawBody || `SHAAM HTTP ${httpRefusal.errorCode} refusal`).slice(0, 500);
          await client.query(
            `SELECT * FROM ledger.record_shaam_outcome(
               $1, $2, $3, 'RESPONDED', $4, NULL, $5, $6, $7::jsonb
             )`,
            [
              tenantId,
              row.document_id,
              httpRefusal.refusalStatus,
              actorId,
              httpRefusal.errorCode,
              errMsg,
              JSON.stringify(parsedErrBody),
            ]
          );
          await client.query(
            `SELECT ledger.mark_sec40b_outage_log_transmitted($1, $2, 'REFUSED_NEEDS_DECISION', $3, $4)`,
            [tenantId, row.id, `${httpRefusal.refusalStatus}:${httpRefusal.errorCode}`, actorId]
          );
          refused += 1;
          continue;
        }

        const bodyObj = resp ?? {};
        const rawConf =
          typeof bodyObj.confirmation_number === 'string'
            ? bodyObj.confirmation_number.trim()
            : typeof bodyObj.confirmation_number === 'number' && Number.isFinite(bodyObj.confirmation_number)
              ? String(Math.trunc(bodyObj.confirmation_number))
              : '';
        const confDigits = rawConf.replace(/\D/g, '');
        const statusNum =
          typeof bodyObj.status === 'number'
            ? bodyObj.status
            : typeof bodyObj.status === 'string' && /^\d+$/.test(bodyObj.status.trim())
              ? Number(bodyObj.status.trim())
              : null;
        const nestedMsgObj =
          bodyObj.message && typeof bodyObj.message === 'object' && !Array.isArray(bodyObj.message)
            ? bodyObj.message
            : null;
        const firstNestedError =
          Array.isArray(nestedMsgObj?.errors) && nestedMsgObj.errors.length > 0
            ? nestedMsgObj.errors[0]
            : Array.isArray(bodyObj.errors) && bodyObj.errors.length > 0
              ? bodyObj.errors[0]
              : null;
        const isExplicitRefusal =
          bodyObj.approved === false || statusNum === 460 || statusNum === 461;
        const hasValidConfirmation = confDigits.length >= 9 && !/^0+$/.test(confDigits);

        if (hasValidConfirmation && !isExplicitRefusal) {
          await client.query(
            `SELECT * FROM ledger.record_shaam_outcome(
               $1, $2, 'APPROVED', 'RESPONDED', $3, $4, NULL, NULL, $5::jsonb
             )`,
            [tenantId, row.document_id, actorId, rawConf, JSON.stringify(bodyObj)]
          );
          await client.query(
            `SELECT ledger.mark_sec40b_outage_log_transmitted($1, $2, 'ACKNOWLEDGED', $3, $4)`,
            [tenantId, row.id, rawConf, actorId]
          );
          acknowledged += 1;
        } else {
          const statusFallback = statusNum !== null && statusNum !== 200 ? statusNum : undefined;
          const rawCode =
            firstNestedError?.code ??
            bodyObj.error_code ??
            bodyObj.errorCode ??
            bodyObj.code ??
            statusFallback ??
            '460';
          const rawCodeStr = String(rawCode).trim();
          const refusalStatus: 'REFUSED_460' | 'REFUSED_461' =
            statusNum === 461 || rawCodeStr === '461' ? 'REFUSED_461' : 'REFUSED_460';
          const errorCode10 = (rawCodeStr || (refusalStatus === 'REFUSED_461' ? '461' : '460')).slice(0, 10);
          const rawMsg =
            firstNestedError?.message ??
            firstNestedError?.description ??
            (typeof bodyObj.message === 'string' ? bodyObj.message : nestedMsgObj?.message) ??
            bodyObj.errorMessage ??
            bodyObj.error_message ??
            bodyObj.error ??
            bodyObj.description ??
            (nestedMsgObj ? JSON.stringify(nestedMsgObj) : undefined) ??
            `SHAAM Sec 40b recovery response refused without valid >=9-digit confirmation_number (status=${String(bodyObj.status ?? 'UNKNOWN')})`;
          const errorMsg = (typeof rawMsg === 'string' ? rawMsg : JSON.stringify(rawMsg)).slice(0, 500);
          const refusalRef = `${refusalStatus}:${errorCode10}`.slice(0, 200);

          await client.query(
            `SELECT * FROM ledger.record_shaam_outcome(
               $1, $2, $3, 'RESPONDED', $4, NULL, $5, $6, $7::jsonb
             )`,
            [tenantId, row.document_id, refusalStatus, actorId, errorCode10, errorMsg, JSON.stringify(bodyObj)]
          );
          await client.query(
            `SELECT ledger.mark_sec40b_outage_log_transmitted($1, $2, 'REFUSED_NEEDS_DECISION', $3, $4)`,
            [tenantId, row.id, refusalRef, actorId]
          );
          refused += 1;
        }
      }

      if (startedOwnTx) {
        await client.query('COMMIT');
      } else {
        await client.query('RELEASE SAVEPOINT sp_sec40b_outage_flush');
      }
      txClosed = true;
      return { processed, acknowledged, refused, failed };
    } catch (err) {
      if (!txClosed) {
        if (startedOwnTx) {
          await client.query('ROLLBACK').catch(() => {});
        } else {
          await client.query('ROLLBACK TO SAVEPOINT sp_sec40b_outage_flush').catch(() => {});
          await client.query('RELEASE SAVEPOINT sp_sec40b_outage_flush').catch(() => {});
        }
      }
      throw err;
    }
  }

  /**
   * Endpoint 5: buyer-side invoice information (spec 04 §4.5, invoice-information/v2; endpoint table rows 6 and 7).
   * - 'details' (§4.5(a)): customer_vat_number, confirmation_number, vat_number (M since v2 6.2026), authorized_company (O).
   * - 'confirmationNumber' (§4.5(b), BH-114): customer_vat_number, vat_number, payment_amount and vat_amount (N12.2, from
   *   integer agorot), invoice_date (YYYY-MM-DD), invoice_reference_number (A20, O), authorized_company (O). It takes no
   *   confirmation_number: it returns one.
   * There is no 'list' service in §4.5 (BH-114): the invoices of a period come from MultiInvoiceInformationApi/v1/Details
   * (§4.6, pullSupplierInvoicesForPeriod).
   */
  async verifySupplierAllocation(
    mode: 'details',
    body:
      | { supplier_vat_number: number; recipient_vat_number: number; confirmation_number: string; authorized_company?: number }
      | { vat_number: number; customer_vat_number: number; confirmation_number: string; authorized_company?: number }
  ): Promise<ShaamInvoiceInformationResponse>;
  async verifySupplierAllocation(
    mode: 'confirmationNumber',
    body: {
      vat_number: number;
      customer_vat_number: number;
      payment_amount_agorot: bigint;
      vat_amount_agorot: bigint;
      invoice_date: string;
      invoice_reference_number?: string;
      authorized_company?: number;
    }
  ): Promise<ShaamInvoiceInformationResponse>;
  async verifySupplierAllocation(mode: 'details' | 'confirmationNumber', body: Record<string, unknown>): Promise<ShaamInvoiceInformationResponse> {
    const n9 = (v: unknown, field: string): number => {
      if (typeof v !== 'number' || !Number.isInteger(v) || v < 0 || v > 999_999_999) {
        throw new Error(`SHAAM_INVALID_FIELD: ${field} must be N9, got '${String(v)}'`);
      }
      return v;
    };
    const wire: Record<string, unknown> = {};
    if (mode === 'details') {
      wire.vat_number = n9('vat_number' in body ? body.vat_number : body.supplier_vat_number, 'vat_number');
      wire.customer_vat_number = n9('customer_vat_number' in body ? body.customer_vat_number : body.recipient_vat_number, 'customer_vat_number');
      wire.confirmation_number = body.confirmation_number;
      if (typeof wire.confirmation_number !== 'string' || wire.confirmation_number === '' || wire.confirmation_number.length > 30) {
        throw new Error('SHAAM_INVALID_FIELD: confirmation_number must be A30 and not empty');
      }
    } else if (mode === 'confirmationNumber') {
      if ('confirmation_number' in body) {
        throw new Error('SHAAM_INVALID_FIELD: confirmationNumber takes no confirmation_number (spec 04 §4.5(b)); use mode details');
      }
      wire.customer_vat_number = n9(body.customer_vat_number, 'customer_vat_number');
      wire.vat_number = n9(body.vat_number, 'vat_number');
      wire.payment_amount = shaamN12_2FromAgorot(body.payment_amount_agorot as bigint, 'payment_amount');
      wire.vat_amount = shaamN12_2FromAgorot(body.vat_amount_agorot as bigint, 'vat_amount');
      wire.invoice_date = formatShaamDate(body.invoice_date as string);
      if (body.invoice_reference_number !== undefined) {
        const ref = body.invoice_reference_number;
        if (typeof ref !== 'string' || ref === '' || [...ref].length > 20) {
          throw new Error('SHAAM_INVALID_FIELD: invoice_reference_number must be A20 and not empty');
        }
        wire.invoice_reference_number = ref;
      }
    } else {
      throw new Error(`SHAAM_INVALID_MODE: invoice-information/v2 has the services details and confirmationNumber only (spec 04 §4.5), got '${String(mode)}'`);
    }
    if (body.authorized_company !== undefined) {
      wire.authorized_company = n9(body.authorized_company, 'authorized_company');
    }
    return this.jsonCall<ShaamInvoiceInformationResponse>('POST', `${this.endpoints.invoiceInformationBase}/${mode}`, wire);
  }

  private static isDateRangeSplitError(errOrPayload: unknown): boolean {
    if (errOrPayload instanceof Error) {
      const msg = errOrPayload.message;
      if (/SHAAM_HTTP_47[01]\b/.test(msg)) return true;
      if (msg.startsWith('SHAAM_HTTP_400:')) {
        const raw = msg.slice('SHAAM_HTTP_400:'.length).trim();
        try {
          const parsed = JSON.parse(raw) as Record<string, unknown>;
          return ShaamClient.isDateRangeSplitError(parsed);
        } catch {
          return /\b47[01]\b/.test(raw);
        }
      }
      return false;
    }
    if (!errOrPayload || typeof errOrPayload !== 'object') return false;
    const obj = errOrPayload as Record<string, unknown>;
    const topCodes = [obj.status, obj.code, obj.error_code, obj.errorCode];
    if (topCodes.some((c) => String(c ?? '') === '470' || String(c ?? '') === '471')) {
      return true;
    }
    const msgObj =
      obj.message && typeof obj.message === 'object' && !Array.isArray(obj.message)
        ? (obj.message as Record<string, unknown>)
        : null;
    const errorsArr = Array.isArray(msgObj?.errors)
      ? msgObj.errors
      : Array.isArray(obj.errors)
        ? obj.errors
        : [];
    return errorsArr.some((e) => {
      if (!e || typeof e !== 'object') return false;
      const code = String((e as Record<string, unknown>).code ?? '');
      return code === '470' || code === '471';
    });
  }

  /**
   * Endpoint 6: Pull supplier invoices for period (MultiInvoiceInformationApi/v1/Details).
   * Emits official ITA schema `{ customer_vat_number, start_date, end_date, action }`,
   * recursively binary-splits date windows on Error 470/471, and loops on `has_more_items`!
   */
  async pullSupplierInvoicesForPeriod(
    body:
      | {
          vat_number: number;
          from_date: string;
          to_date: string;
          action?: 1 | 2;
          supplier_vat_number?: number;
          authorized_company?: number;
          sw_items?: number;
        }
      | {
          customer_vat_number: number;
          start_date: string;
          end_date: string;
          action?: 1 | 2;
          supplier_vat_number?: number;
          authorized_company?: number;
          sw_items?: number;
        }
  ): Promise<{
    invoices: Array<Record<string, unknown>>;
    invoices_list: Array<Record<string, unknown>>;
  }> {
    const customerVatNumber =
      'customer_vat_number' in body ? body.customer_vat_number : body.vat_number;
    const startDate = ('start_date' in body ? body.start_date : body.from_date).slice(0, 10);
    const endDate = ('end_date' in body ? body.end_date : body.to_date).slice(0, 10);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(startDate) || !/^\d{4}-\d{2}-\d{2}$/.test(endDate)) {
      throw new Error(`SHAAM_INVALID_DATE: expected YYYY-MM-DD, got '${startDate}'..'${endDate}'`);
    }
    const action: 1 | 2 = body.action ?? 1;

    type MultiInfoResp = {
      status?: number;
      has_more_items?: boolean | null;
      next_page_token?: string;
      invoices?: Array<Record<string, unknown>>;
      invoices_list?: Array<Record<string, unknown>>;
      message?: {
        invoices_list?: Array<Record<string, unknown>>;
        has_more_items?: boolean | null;
        next_page_token?: string;
        errors?: Array<{ code?: number | string; message?: string }>;
      };
    };

    const pullRange = async (rangeStart: string, rangeEnd: string): Promise<Array<Record<string, unknown>>> => {
      const collected: Array<Record<string, unknown>> = [];
      let page = 1;
      let nextPageToken: string | undefined;
      const MAX_PAGES = 100;

      while (page <= MAX_PAGES) {
        const wire: Record<string, unknown> = {
          customer_vat_number: customerVatNumber,
          start_date: rangeStart,
          end_date: rangeEnd,
          action,
        };
        if (body.supplier_vat_number !== undefined) wire.vat_number = body.supplier_vat_number;
        if (body.authorized_company !== undefined) wire.authorized_company = body.authorized_company;
        if (body.sw_items !== undefined) wire.sw_items = body.sw_items;
        if (page > 1) wire.page = page;
        if (nextPageToken) wire.next_page_token = nextPageToken;

        let resp: MultiInfoResp;
        try {
          resp = await this.jsonCall<MultiInfoResp>(
            'POST',
            this.endpoints.multiInvoiceInformation,
            wire
          );
        } catch (err) {
          if (ShaamClient.isDateRangeSplitError(err)) {
            const sMs = Date.parse(`${rangeStart}T00:00:00Z`);
            const eMs = Date.parse(`${rangeEnd}T00:00:00Z`);
            const days = Math.round((eMs - sMs) / 86_400_000);
            if (days <= 0) throw err;
            const midDays = Math.floor(days / 2);
            const midEnd = new Date(sMs + midDays * 86_400_000).toISOString().slice(0, 10);
            const nextStart = new Date(sMs + (midDays + 1) * 86_400_000).toISOString().slice(0, 10);
            const left = await pullRange(rangeStart, midEnd);
            const right = await pullRange(nextStart, rangeEnd);
            return [...left, ...right];
          }
          throw err;
        }

        if (ShaamClient.isDateRangeSplitError(resp)) {
          const sMs = Date.parse(`${rangeStart}T00:00:00Z`);
          const eMs = Date.parse(`${rangeEnd}T00:00:00Z`);
          const days = Math.round((eMs - sMs) / 86_400_000);
          if (days <= 0) {
            throw new Error(`SHAAM_HTTP_470: cannot split single-day window ${rangeStart}`);
          }
          const midDays = Math.floor(days / 2);
          const midEnd = new Date(sMs + midDays * 86_400_000).toISOString().slice(0, 10);
          const nextStart = new Date(sMs + (midDays + 1) * 86_400_000).toISOString().slice(0, 10);
          const left = await pullRange(rangeStart, midEnd);
          const right = await pullRange(nextStart, rangeEnd);
          return [...left, ...right];
        }

        const pageItems =
          resp.message?.invoices_list ?? resp.invoices_list ?? resp.invoices ?? [];

        // Per-invoice has_more_items hydration via invoice-information/v2/details
        for (const item of pageItems) {
          if (
            item.has_more_items === true &&
            item.confirmation_number !== undefined &&
            item.vat_number !== undefined
          ) {
            const full = await this.verifySupplierAllocation('details', {
              vat_number: Number(item.vat_number),
              customer_vat_number: customerVatNumber,
              confirmation_number: String(item.confirmation_number),
              authorized_company: body.authorized_company,
            });
            collected.push({
              ...item,
              ...full,
              has_more_items: false,
            });
          } else {
            collected.push(item);
          }
        }

        const hasMorePages =
          resp.has_more_items === true || resp.message?.has_more_items === true;
        if (!hasMorePages || pageItems.length === 0) {
          break;
        }
        nextPageToken = resp.message?.next_page_token ?? resp.next_page_token;
        page += 1;
      }

      return collected;
    };

    const allInvoices = await pullRange(startDate, endDate);
    return { invoices: allInvoices, invoices_list: allInvoices };
  }

  /**
   * Internal resumable chunked PUT uploader with GCS offset query (`Content-Range: bytes *\/<total>`),
   * `308` `Range: bytes=0-<lastByte>` resume, jittered exponential backoff for 5xx/network errors,
   * and zero retry on 4xx client errors.
   */
  private async uploadFileResumable(params: {
    fileKind: 'INI' | 'BKM';
    uploadUrl: string;
    data: Buffer;
    chunkSize: number;
    maxRetries: number;
    onProgress?: (chunksUploaded: number, totalChunks: number) => Promise<void>;
  }): Promise<{ chunksUploaded: number; totalChunks: number }> {
    const totalLen = params.data.length;
    const totalChunks = Math.ceil(totalLen / params.chunkSize);
    let offset = 0;
    let chunksUploaded = 0;
    let consecutiveFailures = 0;

    while (offset < totalLen) {
      const end = Math.min(offset + params.chunkSize, totalLen);
      const chunk = params.data.subarray(offset, end);
      const contentRange = `bytes ${offset}-${end - 1}/${totalLen}`;

      let putRes: HttpTransportResponse | null = null;
      let transportError: unknown = null;

      try {
        putRes = await this.transport({
          method: 'PUT',
          url: params.uploadUrl,
          headers: {
            'Content-Type': 'application/octet-stream',
            'Content-Length': String(chunk.length),
            'Content-Range': contentRange,
          },
          body: chunk,
        });
      } catch (err) {
        transportError = err;
      }

      if (putRes && (putRes.status === 200 || putRes.status === 201)) {
        chunksUploaded = Math.min(totalChunks, chunksUploaded + 1);
        offset = totalLen;
        consecutiveFailures = 0;
        if (params.onProgress) await params.onProgress(chunksUploaded, totalChunks);
        break;
      }

      if (putRes && putRes.status === 308) {
        const lastByte = parseGcsRangeLastByte(putRes.headers);
        offset = lastByte !== null ? Math.min(totalLen, lastByte + 1) : end;
        chunksUploaded = Math.min(totalChunks, Math.ceil(offset / params.chunkSize));
        consecutiveFailures = 0;
        if (params.onProgress) await params.onProgress(chunksUploaded, totalChunks);
        continue;
      }

      // 4xx client error on GCS PUT: NEVER retry!
      if (putRes && putRes.status >= 400 && putRes.status < 500) {
        throw new Error(
          `REG08_PUT_CHUNK_CLIENT_ERROR (${params.fileKind} ${contentRange}): HTTP ${putRes.status}`
        );
      }

      // Transient 5xx or thrown transport/network exception -> query GCS resumable session offset & resume!
      consecutiveFailures += 1;
      if (consecutiveFailures > params.maxRetries) {
        if (transportError) {
          throw new Error(
            `REG08_PUT_CHUNK_NETWORK_FAILED (${params.fileKind} ${contentRange}): ${
              transportError instanceof Error ? transportError.message : String(transportError)
            }`
          );
        }
        throw new Error(
          `REG08_PUT_CHUNK_FAILED (${params.fileKind} ${contentRange}): HTTP ${putRes?.status ?? 'UNKNOWN'}`
        );
      }

      await this.sleepFn(this.computeBackoffMs(consecutiveFailures - 1));

      // Query GCS resumable upload session offset via `PUT Content-Range: bytes */<totalLen>` with empty body
      try {
        const statusRes = await this.transport({
          method: 'PUT',
          url: params.uploadUrl,
          headers: {
            'Content-Length': '0',
            'Content-Range': `bytes */${totalLen}`,
          },
          body: '',
        });
        if (statusRes.status === 200 || statusRes.status === 201) {
          offset = totalLen;
          chunksUploaded = totalChunks;
          if (params.onProgress) await params.onProgress(chunksUploaded, totalChunks);
          break;
        }
        if (statusRes.status === 308) {
          const committedLastByte = parseGcsRangeLastByte(statusRes.headers);
          if (committedLastByte !== null) {
            offset = Math.min(totalLen, committedLastByte + 1);
            chunksUploaded = Math.min(totalChunks, Math.floor(offset / params.chunkSize));
          }
        }
      } catch {
        // If offset probe itself suffers a transient error, retry from last known safe offset on next iteration
      }
    }

    return { chunksUploaded, totalChunks };
  }

  private async pollFileStatusUntilTerminal(
    fileName: string,
    fileUniqueId: string,
    pollIntervalMs: number,
    maxPollAttempts: number
  ): Promise<{
    status: OpenFormatFileTerminalOrActiveStatus;
    isFound: boolean;
    errorCode?: string;
    description?: string;
    rejectionReason?: string;
  }> {
    let lastStatus: OpenFormatFileTerminalOrActiveStatus = 'UPLOADED';
    let lastIsFound = true;
    let lastErrorCode: string | undefined;
    let lastDescription: string | undefined;
    let lastRejectionReason: string | undefined;

    const attempts = Math.max(1, maxPollAttempts);
    for (let attempt = 1; attempt <= attempts; attempt++) {
      const st = await this.getFileStatus({ fileName, fileUniqueId });
      const rawReason = st.errorMessage ?? st.description ?? st.rejectionReason ?? undefined;
      lastErrorCode = st.errorCode !== undefined && st.errorCode !== null ? String(st.errorCode) : undefined;
      lastDescription = rawReason ?? undefined;

      const normalizedStatus = String(st.status ?? '').trim().toUpperCase();

      if (st.isFound === false || normalizedStatus === 'NOT_FOUND') {
        return {
          status: 'NOT_FOUND',
          isFound: false,
          errorCode: lastErrorCode,
          description: rawReason ?? undefined,
          rejectionReason: rawReason ?? undefined,
        };
      }

      lastIsFound = st.isFound ?? true;
      if (normalizedStatus === 'APPROVED') {
        return {
          status: 'APPROVED',
          isFound: lastIsFound,
          errorCode: lastErrorCode,
          description: rawReason ?? undefined,
          rejectionReason: undefined,
        };
      }

      if (normalizedStatus === 'REJECTED') {
        return {
          status: 'REJECTED',
          isFound: lastIsFound,
          errorCode: lastErrorCode,
          description: rawReason ?? undefined,
          rejectionReason: rawReason ?? undefined,
        };
      }

      // Non-terminal UPLOADED / PROCESSING state — NEVER misclassify as REJECTED!
      lastStatus = normalizedStatus === 'UPLOADED' ? 'UPLOADED' : 'PROCESSING';
      lastRejectionReason = undefined;
      if (attempt < attempts) {
        await this.sleepFn(pollIntervalMs);
      }
    }

    return {
      status: lastStatus,
      isFound: lastIsFound,
      errorCode: lastErrorCode,
      description: lastDescription,
      rejectionReason: lastRejectionReason,
    };
  }

  private static computeOverallUploadStatus(
    files: ReadonlyArray<{ status: OpenFormatFileTerminalOrActiveStatus }>
  ): OpenFormatOverallStatus {
    const approvedCount = files.filter((f) => f.status === 'APPROVED').length;
    const processingCount = files.filter((f) => f.status === 'PROCESSING' || f.status === 'UPLOADED').length;
    const notFoundCount = files.filter((f) => f.status === 'NOT_FOUND').length;

    if (approvedCount === files.length && files.length > 0) return 'APPROVED';
    if (processingCount > 0) return 'PROCESSING';
    if (approvedCount > 0) return 'PARTIAL_REJECTED';
    if (notFoundCount === files.length && files.length > 0) return 'NOT_FOUND';
    return 'REJECTED';
  }

  private static isNoDemandPayload(
    httpStatus: number,
    parsed: Record<string, unknown> | null,
    rawBody: string
  ): { isNoDemand: boolean; errorCode: string; errorMessage: string; uniqueId?: string } {
    const errObj =
      parsed && parsed.error && typeof parsed.error === 'object' && !Array.isArray(parsed.error)
        ? (parsed.error as Record<string, unknown>)
        : null;

    const codeCandidate =
      errObj?.code ??
      errObj?.errorCode ??
      errObj?.statusCode ??
      parsed?.errorCode ??
      parsed?.code ??
      parsed?.statusCode;
    const codeStr = codeCandidate !== undefined && codeCandidate !== null ? String(codeCandidate).trim() : '';

    const msgCandidate =
      errObj?.message ??
      errObj?.errorMessage ??
      errObj?.description ??
      (typeof parsed?.error === 'string' ? parsed.error : undefined) ??
      parsed?.errorMessage ??
      parsed?.message ??
      parsed?.description ??
      rawBody;
    const errorMessage = typeof msgCandidate === 'string' ? msgCandidate : JSON.stringify(msgCandidate ?? '');

    const dataObj =
      parsed && parsed.data && typeof parsed.data === 'object' && !Array.isArray(parsed.data)
        ? (parsed.data as Record<string, unknown>)
        : null;
    const uniqueId =
      typeof dataObj?.uniqueId === 'string'
        ? dataObj.uniqueId
        : typeof parsed?.uniqueId === 'string'
          ? parsed.uniqueId
          : undefined;

    const mentionsNoDemand = /no\s+demand|אין\s+דרישה/i.test(errorMessage);
    const isCode400 = codeStr === '400';
    const isNoDemand = isCode400 || (httpStatus === 400 && (mentionsNoDemand || isCode400)) || mentionsNoDemand;

    return {
      isNoDemand,
      errorCode: codeStr || String(httpStatus),
      errorMessage: errorMessage || 'No demand for requested period',
      uniqueId,
    };
  }

  private async requestOpenFormatUploadLinks(reqBody: Record<string, unknown>): Promise<
    | { kind: 'OK'; uniqueId: string; files: OpenFormatUploadLinkFile[] }
    | { kind: 'NO_DEMAND'; uniqueId?: string; errorCode: string; errorMessage: string; rawPayload: unknown }
  > {
    let rawResp: Record<string, unknown>;
    try {
      rawResp = await this.jsonCall<Record<string, unknown>>(
        'POST',
        this.endpoints.openFormatUploadLinks,
        reqBody
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg.startsWith('SHAAM_HTTP_400:')) {
        const rawBody = msg.slice('SHAAM_HTTP_400:'.length).trim();
        let parsed: Record<string, unknown> | null = null;
        try {
          const candidate = JSON.parse(rawBody);
          if (candidate && typeof candidate === 'object' && !Array.isArray(candidate)) {
            parsed = candidate as Record<string, unknown>;
          }
        } catch {
          // Raw non-JSON 400 body; check text heuristics below
        }
        const check = ShaamClient.isNoDemandPayload(400, parsed, rawBody);
        if (check.isNoDemand) {
          return {
            kind: 'NO_DEMAND',
            uniqueId: check.uniqueId,
            errorCode: check.errorCode,
            errorMessage: check.errorMessage,
            rawPayload: parsed ?? { httpStatus: 400, rawBody },
          };
        }
      }
      throw err;
    }

    // Official ITA Addition 1 Table 2.2 envelope: { success, data: { uniqueId, files }, error }
    if ('success' in rawResp && rawResp.success === false) {
      const check = ShaamClient.isNoDemandPayload(200, rawResp, JSON.stringify(rawResp));
      if (check.isNoDemand) {
        return {
          kind: 'NO_DEMAND',
          uniqueId: check.uniqueId,
          errorCode: check.errorCode,
          errorMessage: check.errorMessage,
          rawPayload: rawResp,
        };
      }
      throw new Error(
        `REG08_UPLOAD_LINKS_ERROR (code=${check.errorCode}): ${check.errorMessage}`
      );
    }

    const payload = (
      'data' in rawResp && rawResp.data && typeof rawResp.data === 'object'
        ? rawResp.data
        : rawResp
    ) as { uniqueId?: string; files?: OpenFormatUploadLinkFile[] };

    if (!payload.uniqueId || !Array.isArray(payload.files) || payload.files.length !== 2) {
      throw new Error('REG08_INVALID_UPLOAD_LINKS_RESPONSE: expected uniqueId and 2 file descriptors (INI & BKM)');
    }

    return { kind: 'OK', uniqueId: payload.uniqueId, files: payload.files };
  }

  private static pairUploadFiles(
    files: OpenFormatUploadLinkFile[],
    iniBuffer: Buffer,
    bkmBuffer: Buffer
  ): Array<{ kind: 'INI' | 'BKM'; descriptor: OpenFormatUploadLinkFile; data: Buffer }> {
    const f0 = files[0]!;
    const f1 = files[1]!;
    const f0IsBkm = /bkm/i.test(f0.fileName) && !/ini/i.test(f0.fileName);
    const f1IsIni = /ini/i.test(f1.fileName) && !/bkm/i.test(f1.fileName);
    const iniDesc = f0IsBkm && f1IsIni ? f1 : f0;
    const bkmDesc = f0IsBkm && f1IsIni ? f0 : f1;
    return [
      { kind: 'INI', descriptor: iniDesc, data: iniBuffer },
      { kind: 'BKM', descriptor: bkmDesc, data: bkmBuffer },
    ];
  }

  /** Endpoint 8 & 9 (REG-08 March 2026 Addition 1 + Sec 4 Get-File-Status): Complete 4-Step Direct API Transmission! */
  async transmitOpenFormat131(params: {
    caseNumber: number;
    startPeriod: string; // YYYY-MM-DD
    endPeriod: string; // YYYY-MM-DD
    representorCompanyId?: number;
    iniBuffer: Buffer;
    bkmBuffer: Buffer;
    chunkSizeBytes?: number;
    strictChunkValidation?: boolean;
    maxChunkRetries?: number;
    pollIntervalMs?: number;
    maxPollAttempts?: number;
  }): Promise<OpenFormatUploadResult> {
    // Step 1: Request signed GCS upload URLs using exact contract fields!
    const reqBody: Record<string, unknown> = {
      caseNumber: params.caseNumber,
      startPeriod: params.startPeriod,
      endPeriod: params.endPeriod,
    };
    if (params.representorCompanyId !== undefined) {
      reqBody.representorCompanyId = params.representorCompanyId;
    }

    const linkOutcome = await this.requestOpenFormatUploadLinks(reqBody);
    if (linkOutcome.kind === 'NO_DEMAND') {
      return {
        uniqueId: linkOutcome.uniqueId ?? '',
        overallStatus: 'NO_DEMAND',
        errorCode: linkOutcome.errorCode,
        errorMessage: linkOutcome.errorMessage,
        files: [],
      };
    }

    const filePairs = ShaamClient.pairUploadFiles(linkOutcome.files, params.iniBuffer, params.bkmBuffer);

    // Pre-check BOTH files against x-goog-content-length-range BEFORE uploading a single byte!
    for (const fp of filePairs) {
      assertSafeGoogleUploadUrl(fp.descriptor.signUrl);
      const maxAllowed = parseMaxBytesRangeHeader(fp.descriptor.headers);
      if (fp.data.length > maxAllowed) {
        throw new Error(
          `REG08_FILE_EXCEEDS_MAX_LENGTH: ${fp.kind} (${fp.data.length}B) exceeds x-goog-content-length-range max (${maxAllowed}B)`
        );
      }
    }

    const maxRetries = params.maxChunkRetries ?? this.maxRetries;
    const pollIntervalMs = params.pollIntervalMs ?? this.pollIntervalMs;
    const maxPollAttempts = params.maxPollAttempts ?? this.maxPollAttempts;
    const uploadedMeta: OpenFormatUploadResult['files'] = [];

    for (const fp of filePairs) {
      const maxAllowedBytes = parseMaxBytesRangeHeader(fp.descriptor.headers);
      const chunkSize =
        params.chunkSizeBytes !== undefined && !params.strictChunkValidation && fp.data.length < KIB_256
          ? params.chunkSizeBytes
          : selectOpenFormatChunkSizeBytes(fp.data.length, params.chunkSizeBytes);

      // Step 2: Initiate Resumable Upload (POST signUrl with empty body + verbatim headers, NO ITA Bearer -> 201 + Location)
      const initRes = await this.transport({
        method: 'POST',
        url: fp.descriptor.signUrl,
        headers: { ...fp.descriptor.headers },
        body: '',
      });
      if (initRes.status !== 201 && initRes.status !== 200) {
        throw new Error(`REG08_RESUMABLE_INIT_FAILED (${fp.kind}): HTTP ${initRes.status}`);
      }
      const uploadUrl = getHeaderCI(initRes.headers, 'location');
      if (!uploadUrl) {
        throw new Error(`REG08_MISSING_LOCATION_HEADER (${fp.kind})`);
      }
      assertSafeGoogleUploadUrl(uploadUrl);

      // Step 3: Resumable PUT with GCS offset recovery & exponential backoff!
      const { chunksUploaded, totalChunks } = await this.uploadFileResumable({
        fileKind: fp.kind,
        uploadUrl,
        data: fp.data,
        chunkSize,
        maxRetries,
      });

      // Step 4: Poll Get-File-Status (ITA Addition 1 Sec 4) until terminal state or maxPollAttempts
      const polled = await this.pollFileStatusUntilTerminal(
        fp.descriptor.fileName,
        fp.descriptor.fileUniqueId,
        pollIntervalMs,
        maxPollAttempts
      );

      uploadedMeta.push({
        fileKind: fp.kind,
        fileName: fp.descriptor.fileName,
        fileUniqueId: fp.descriptor.fileUniqueId,
        maxAllowedBytes,
        actualBytes: fp.data.length,
        chunkSizeBytes: chunkSize,
        totalChunks,
        chunksUploaded,
        status: polled.status,
        isFound: polled.isFound,
        errorCode: polled.errorCode,
        description: polled.description,
        rejectionReason: polled.rejectionReason,
      });
    }

    const overallStatus = ShaamClient.computeOverallUploadStatus(uploadedMeta);
    return { uniqueId: linkOutcome.uniqueId, overallStatus, files: uploadedMeta };
  }

  /**
   * DB-Persisted REG-08 Open Format 1.31 Transmission Orchestrator:
   *   1. Calls `GetUrlsForUploadingFiles` (unwrapping ITA Table 2.2 envelope & classifying `NO_DEMAND`)
   *      & pre-validates both files against `x-goog-content-length-range`
   *   2. Persists transmission header via `ledger.create_open_format_transmission(...)`
   *   3. AEAD-encrypts GCS resumable session URIs (`ShaamOAuthTokenVault.encryptToken`)
   *   4. Tracks per-file chunks, hashes, encrypted URIs & status history via `ledger.upsert_open_format_transmission_file(...)`
   *   5. Polls `Get-File-Status` and finalizes overall status via `ledger.finalize_open_format_transmission_status(...)`
   */
  async transmitAndPersistOpenFormat131(
    client: Client,
    params: {
      tenantId: string;
      statutoryExportId: string;
      actorId: string;
      approvalTokenId?: string | null;
      encryptionKey: Buffer;
      caseNumber: number;
      startPeriod: string;
      endPeriod: string;
      representorCompanyId?: number;
      iniBuffer: Buffer;
      bkmBuffer: Buffer;
      chunkSizeBytes?: number;
      maxChunkRetries?: number;
      pollIntervalMs?: number;
      maxPollAttempts?: number;
    }
  ): Promise<OpenFormatUploadResult & { transmissionId: string; fileIds: Record<'INI' | 'BKM', string> }> {
    const reqBody: Record<string, unknown> = {
      caseNumber: params.caseNumber,
      startPeriod: params.startPeriod,
      endPeriod: params.endPeriod,
    };
    if (params.representorCompanyId !== undefined) {
      reqBody.representorCompanyId = params.representorCompanyId;
    }

    const linkOutcome = await this.requestOpenFormatUploadLinks(reqBody);
    if (linkOutcome.kind === 'NO_DEMAND') {
      const noDemandUniqueId =
        linkOutcome.uniqueId ||
        `NO_DEMAND_${params.caseNumber}_${params.startPeriod}_${params.endPeriod}_${crypto.randomUUID().slice(0, 8)}`;
      const txRes = await client.query<{ id: string }>(
        `SELECT ledger.create_open_format_transmission(
           $1, $2, $3, $4, $5::date, $6::date, $7, $8, $9, $10
         ) AS id`,
        [
          params.tenantId,
          params.statutoryExportId,
          this.env,
          params.caseNumber,
          params.startPeriod,
          params.endPeriod,
          params.representorCompanyId ?? null,
          noDemandUniqueId,
          params.approvalTokenId ?? null,
          params.actorId,
        ]
      );
      const transmissionId = txRes.rows[0]!.id;
      await client.query(
        `SELECT ledger.finalize_open_format_transmission_status($1, $2, 'NO_DEMAND', $3::jsonb)`,
        [
          params.tenantId,
          transmissionId,
          JSON.stringify({
            errorCode: linkOutcome.errorCode,
            errorMessage: linkOutcome.errorMessage,
            raw: linkOutcome.rawPayload,
          }),
        ]
      );
      return {
        transmissionId,
        fileIds: {} as Record<'INI' | 'BKM', string>,
        uniqueId: noDemandUniqueId,
        overallStatus: 'NO_DEMAND',
        errorCode: linkOutcome.errorCode,
        errorMessage: linkOutcome.errorMessage,
        files: [],
      };
    }

    const filePairs = ShaamClient.pairUploadFiles(linkOutcome.files, params.iniBuffer, params.bkmBuffer);

    for (const fp of filePairs) {
      assertSafeGoogleUploadUrl(fp.descriptor.signUrl);
      const maxAllowed = parseMaxBytesRangeHeader(fp.descriptor.headers);
      if (fp.data.length > maxAllowed) {
        throw new Error(
          `REG08_FILE_EXCEEDS_MAX_LENGTH: ${fp.kind} (${fp.data.length}B) exceeds x-goog-content-length-range max (${maxAllowed}B)`
        );
      }
    }

    const txRes = await client.query<{ id: string }>(
      `SELECT ledger.create_open_format_transmission(
         $1, $2, $3, $4, $5::date, $6::date, $7, $8, $9, $10
       ) AS id`,
      [
        params.tenantId,
        params.statutoryExportId,
        this.env,
        params.caseNumber,
        params.startPeriod,
        params.endPeriod,
        params.representorCompanyId ?? null,
        linkOutcome.uniqueId,
        params.approvalTokenId ?? null,
        params.actorId,
      ]
    );
    const transmissionId = txRes.rows[0]!.id;

    const aad = ShaamOAuthTokenVault.buildAad(params.tenantId, this.env);
    const maxRetries = params.maxChunkRetries ?? this.maxRetries;
    const pollIntervalMs = params.pollIntervalMs ?? this.pollIntervalMs;
    const maxPollAttempts = params.maxPollAttempts ?? this.maxPollAttempts;
    const uploadedMeta: OpenFormatUploadResult['files'] = [];
    const fileIds = {} as Record<'INI' | 'BKM', string>;

    try {
      for (const fp of filePairs) {
        const maxAllowedBytes = parseMaxBytesRangeHeader(fp.descriptor.headers);
        const chunkSize = selectOpenFormatChunkSizeBytes(fp.data.length, params.chunkSizeBytes);
        const totalChunks = Math.ceil(fp.data.length / chunkSize);
        const fileSha256 = crypto.createHash('sha256').update(fp.data).digest();

        // Persist initial LINK_ISSUED record
        const fInit = await client.query<{ id: string }>(
          `SELECT ledger.upsert_open_format_transmission_file(
             $1, $2, $3, $4, $5, $6, $7, $8, NULL, $9, $10, 0, 'LINK_ISSUED', NULL, NULL
           ) AS id`,
          [
            params.tenantId,
            transmissionId,
            fp.kind,
            fp.descriptor.fileName,
            fp.descriptor.fileUniqueId,
            maxAllowedBytes,
            fp.data.length,
            fileSha256,
            chunkSize,
            totalChunks,
          ]
        );
        fileIds[fp.kind] = fInit.rows[0]!.id;

        // Step 2: Initiate GCS resumable upload session (NO ITA Bearer header!)
        const initRes = await this.transport({
          method: 'POST',
          url: fp.descriptor.signUrl,
          headers: { ...fp.descriptor.headers },
          body: '',
        });
        if (initRes.status !== 201 && initRes.status !== 200) {
          throw new Error(`REG08_RESUMABLE_INIT_FAILED (${fp.kind}): HTTP ${initRes.status}`);
        }
        const uploadUrl = getHeaderCI(initRes.headers, 'location');
        if (!uploadUrl) {
          throw new Error(`REG08_MISSING_LOCATION_HEADER (${fp.kind})`);
        }
        assertSafeGoogleUploadUrl(uploadUrl);

        // AEAD-encrypt resumable session URI before persisting to DB!
        const encryptedSessionUri = ShaamOAuthTokenVault.encryptToken(
          uploadUrl,
          params.encryptionKey,
          aad
        );

        await client.query(
          `SELECT ledger.upsert_open_format_transmission_file(
             $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 0, 'UPLOADING', NULL, NULL
           )`,
          [
            params.tenantId,
            transmissionId,
            fp.kind,
            fp.descriptor.fileName,
            fp.descriptor.fileUniqueId,
            maxAllowedBytes,
            fp.data.length,
            fileSha256,
            encryptedSessionUri,
            chunkSize,
            totalChunks,
          ]
        );

        // Step 3: Upload chunks & persist progress
        const { chunksUploaded } = await this.uploadFileResumable({
          fileKind: fp.kind,
          uploadUrl,
          data: fp.data,
          chunkSize,
          maxRetries,
          onProgress: async (done, total) => {
            const st = done >= total ? 'UPLOADED' : 'UPLOADING';
            await client.query(
              `SELECT ledger.upsert_open_format_transmission_file(
                 $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, NULL, NULL
               )`,
              [
                params.tenantId,
                transmissionId,
                fp.kind,
                fp.descriptor.fileName,
                fp.descriptor.fileUniqueId,
                maxAllowedBytes,
                fp.data.length,
                fileSha256,
                encryptedSessionUri,
                chunkSize,
                total,
                done,
                st,
              ]
            );
          },
        });

        // Step 4: Poll Get-File-Status and persist status + description + errorCode
        const polled = await this.pollFileStatusUntilTerminal(
          fp.descriptor.fileName,
          fp.descriptor.fileUniqueId,
          pollIntervalMs,
          maxPollAttempts
        );

        await client.query(
          `SELECT ledger.upsert_open_format_transmission_file(
             $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15
           )`,
          [
            params.tenantId,
            transmissionId,
            fp.kind,
            fp.descriptor.fileName,
            fp.descriptor.fileUniqueId,
            maxAllowedBytes,
            fp.data.length,
            fileSha256,
            encryptedSessionUri,
            chunkSize,
            totalChunks,
            chunksUploaded,
            polled.status,
            polled.description ?? null,
            polled.errorCode ?? null,
          ]
        );

        uploadedMeta.push({
          fileKind: fp.kind,
          fileName: fp.descriptor.fileName,
          fileUniqueId: fp.descriptor.fileUniqueId,
          maxAllowedBytes,
          actualBytes: fp.data.length,
          chunkSizeBytes: chunkSize,
          totalChunks,
          chunksUploaded,
          status: polled.status,
          isFound: polled.isFound,
          errorCode: polled.errorCode,
          description: polled.description,
          rejectionReason: polled.rejectionReason,
        });
      }

      const overallStatus = ShaamClient.computeOverallUploadStatus(uploadedMeta);
      await client.query(
        `SELECT ledger.finalize_open_format_transmission_status($1, $2, $3, $4::jsonb)`,
        [
          params.tenantId,
          transmissionId,
          overallStatus,
          JSON.stringify({ uniqueId: linkOutcome.uniqueId, files: uploadedMeta }),
        ]
      );

      return {
        transmissionId,
        fileIds,
        uniqueId: linkOutcome.uniqueId,
        overallStatus,
        files: uploadedMeta,
      };
    } catch (err) {
      await client
        .query(
          `SELECT ledger.finalize_open_format_transmission_status($1, $2, 'FAILED', $3::jsonb)`,
          [
            params.tenantId,
            transmissionId,
            JSON.stringify({ error: err instanceof Error ? err.message : String(err) }),
          ]
        )
        .catch(() => {});
      throw err;
    }
  }

  /**
   * Endpoint 9: Poll Get-File-Status (ITA Addition 1 Sec 4 — /FilesStatusApi/v1/Files/get-file-status).
   * Sends official JSON array `[{ fileName: fileUniqueId }]`, parses array/envelope/flat responses,
   * normalizes status case-insensitively (`UPLOADED`/`APPROVED`/`REJECTED`/`NOT_FOUND`/`PROCESSING`),
   * and captures `errorMessage ?? description ?? rejectionReason`.
   */
  async getFileStatus(body: { fileName?: string; fileUniqueId: string }): Promise<OpenFormatFileStatusResponse> {
    const raw = await this.jsonCall<
      | OpenFormatFileStatusResponse
      | OpenFormatFileStatusResponse[]
      | { data?: OpenFormatFileStatusResponse | OpenFormatFileStatusResponse[] }
    >('POST', this.endpoints.getFileStatus, [{ fileName: body.fileUniqueId }]);

    const unwrapped: OpenFormatFileStatusResponse | OpenFormatFileStatusResponse[] =
      raw && !Array.isArray(raw) && typeof raw === 'object' && 'data' in raw && raw.data !== undefined
        ? raw.data
        : (raw as OpenFormatFileStatusResponse | OpenFormatFileStatusResponse[]);
    const item: OpenFormatFileStatusResponse = Array.isArray(unwrapped)
      ? (unwrapped[0] ?? { isFound: false, status: 'NOT_FOUND' })
      : (unwrapped ?? { isFound: false, status: 'NOT_FOUND' });

    const normalizedRaw = String(item.status ?? '').trim().toUpperCase();
    let normalizedStatus: OpenFormatFileTerminalOrActiveStatus;
    if (item.isFound === false || normalizedRaw === 'NOT_FOUND') {
      normalizedStatus = 'NOT_FOUND';
    } else if (normalizedRaw === 'APPROVED') {
      normalizedStatus = 'APPROVED';
    } else if (normalizedRaw === 'REJECTED') {
      normalizedStatus = 'REJECTED';
    } else if (normalizedRaw === 'UPLOADED') {
      normalizedStatus = 'UPLOADED';
    } else {
      normalizedStatus = 'PROCESSING';
    }

    const reason = item.errorMessage ?? item.description ?? item.rejectionReason ?? undefined;
    return {
      ...item,
      fileName: item.fileName ?? body.fileName ?? body.fileUniqueId,
      fileUniqueId: item.fileUniqueId ?? body.fileUniqueId,
      isFound: item.isFound ?? normalizedStatus !== 'NOT_FOUND',
      status: normalizedStatus,
      errorCode: item.errorCode ?? undefined,
      errorMessage: item.errorMessage ?? undefined,
      description: reason,
      rejectionReason:
        normalizedStatus === 'REJECTED' || normalizedStatus === 'NOT_FOUND'
          ? reason
          : (item.rejectionReason ?? undefined),
    };
  }

  /** Alias for Endpoint 9 (`getFileStatus`). */
  async getOpenFormatFileStatus(body: { fileName?: string; fileUniqueId: string }): Promise<OpenFormatFileStatusResponse> {
    return this.getFileStatus(body);
  }

  /** Endpoint 10: Periodic VAT Report & Payment v3.0 (8.2026). */
  async submitVatReportV3(body: {
    vat_number: number;
    report_period: string;
    report_kind: 'PAYABLE' | 'REFUND' | 'ZERO';
    net_vat_ils: number;
    payment_method?: 'DIRECT_DEBIT' | 'CREDIT_CARD' | 'NONE';
  }) {
    return this.jsonCall<{ receipt_id: string; status: string }>(
      'POST',
      this.endpoints.vatFilingV3,
      body
    );
  }

  /** Endpoint 11: Income Tax Advances v1.1 (7.2026). */
  async submitIncomeTaxAdvancesV1_1(body: {
    vat_number: number;
    period: string;
    turnover_ils: number;
    advance_rate_pct: number;
    amount_payable_ils: number;
  }) {
    return this.jsonCall<{ receipt_id: string; status: string }>(
      'POST',
      this.endpoints.incomeTaxAdvancesV1_1,
      body
    );
  }

  /** Endpoint 12: Monthly Withholding Tax 102 v1.0 (9.2026 — codes 00,06,08,10,16,17). */
  async submitWithholding102V1(body: {
    deductions_file_no: number;
    period: string;
    deduction_code: '00' | '06' | '08' | '10' | '16' | '17';
    is_zero_report: boolean;
    total_tax_ils: number;
  }) {
    return this.jsonCall<{ receipt_id: string; status: string }>(
      'POST',
      this.endpoints.withholding102V1,
      body
    );
  }
}
