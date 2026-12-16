/**
 * Production AWS SigV4 HTTP Transport for Israeli Cloud WORM Object Lock
 * ----------------------------------------------------------------------
 * Shared by:
 *   - REG-05 Quarterly Backup Worker (`S3ObjectLockOffsiteBackupStore`)
 *   - REG-04 Annex F Scanned Document Archival (`verifyAndConfirmWormObjectLockFromProvider`)
 *
 * Security invariants:
 *   1. Strict provider -> Israeli region -> HTTPS endpoint host allow-list.
 *   2. Full lossless `x-amz-meta-*` key mapping in both directions.
 *   3. Fail-closed `x-amz-version-id` enforcement on PUT and `?versionId=` pinned GET.
 *   4. AWS Signature Version 4 (AWS4-HMAC-SHA256) request signing.
 */
import crypto from 'node:crypto';

export type IsraeliWormProvider =
  | 'AWS_S3_IL_CENTRAL_1'
  | 'GCP_GCS_ME_WEST1'
  | 'AZURE_IMMUTABLE_ISRAELCENTRAL';

export type IsraeliWormRegion = 'il-central-1' | 'me-west1' | 'israelcentral';

export const PROVIDER_REGION_MAP: Readonly<Record<IsraeliWormProvider, IsraeliWormRegion>> = Object.freeze({
  AWS_S3_IL_CENTRAL_1: 'il-central-1',
  GCP_GCS_ME_WEST1: 'me-west1',
  AZURE_IMMUTABLE_ISRAELCENTRAL: 'israelcentral',
});

const PROVIDER_HOST_PATTERNS: Readonly<Record<IsraeliWormProvider, RegExp>> = Object.freeze({
  AWS_S3_IL_CENTRAL_1: /^(?:[a-z0-9.-]+\.)?s3(?:\.dualstack)?\.il-central-1\.amazonaws\.com$/i,
  // Google Cloud Tel Aviv Regional Endpoint ONLY (global region-neutral storage.googleapis.com requires explicit authenticated location proof!)
  GCP_GCS_ME_WEST1: /^storage\.me-west1\.rep\.googleapis\.com$/i,
  // Azure Blob endpoints are globally region-neutral and ALWAYS require explicit authenticated account-location proof = 'israelcentral'!
  AZURE_IMMUTABLE_ISRAELCENTRAL: /^[a-z0-9]{3,24}\.blob\.core\.windows\.net$/i,
});

const GCS_GLOBAL_REGION_NEUTRAL_HOST_RE = /^storage\.googleapis\.com$/i;

/**
 * Authenticated provider location evidence for region-neutral hosts (`storage.googleapis.com`,
 * `<account>.blob.core.windows.net`). Instances are minted ONLY inside this module by
 * `probeGcsBucketLocation()` / `probeAzureStorageAccountLocation()` from an authenticated control-plane
 * response, registered in a module-private registry and bound to one bucket/account. A structurally
 * identical object built by a caller is rejected (`REG05_LOCATION_PROOF_NOT_AUTHENTICATED`).
 */
export interface AuthenticatedProviderLocationProof {
  readonly providerLocationIl: IsraeliWormRegion;
  readonly source: 'GCP_BUCKET_METADATA_API' | 'AZURE_ARM_ACCOUNT_API';
  readonly provider: IsraeliWormProvider;
  /** GCS bucket name (GCP) or storage account name (Azure) the evidence is bound to. */
  readonly boundResource: string;
  readonly probedAtIso: string;
}

const MINTED_LOCATION_PROOFS = new WeakSet<AuthenticatedProviderLocationProof>();
const LOCATION_PROOF_MAX_AGE_MS = 24 * 3600 * 1000;

function mintLocationProof(p: AuthenticatedProviderLocationProof): AuthenticatedProviderLocationProof {
  const proof = Object.freeze({ ...p });
  MINTED_LOCATION_PROOFS.add(proof);
  return proof;
}

/** True only for proofs minted by this module's authenticated probes (never for caller-built objects). */
export function isAuthenticatedLocationProof(proof: unknown): proof is AuthenticatedProviderLocationProof {
  return typeof proof === 'object' && proof !== null && MINTED_LOCATION_PROOFS.has(proof as AuthenticatedProviderLocationProof);
}

function assertLocationProof(
  proof: AuthenticatedProviderLocationProof | undefined,
  provider: IsraeliWormProvider,
  expectedRegion: IsraeliWormRegion,
  boundResource: string | undefined,
  hostname: string
): void {
  if (!proof || !isAuthenticatedLocationProof(proof)) {
    throw new Error(
      `REG05_LOCATION_PROOF_NOT_AUTHENTICATED: Region-neutral host '${hostname}' requires a location proof minted by an authenticated provider control-plane probe (probeGcsBucketLocation / probeAzureStorageAccountLocation)`
    );
  }
  if (proof.provider !== provider || proof.providerLocationIl !== expectedRegion) {
    throw new Error(
      `REG05_REGION_NEUTRAL_ENDPOINT_UNVERIFIED: location proof (${proof.provider}, ${proof.providerLocationIl}) does not attest ${provider} in '${expectedRegion}'`
    );
  }
  if (boundResource !== undefined && proof.boundResource !== boundResource) {
    throw new Error(
      `REG05_LOCATION_PROOF_RESOURCE_MISMATCH: location proof is bound to '${proof.boundResource}', not '${boundResource}'`
    );
  }
  const age = Date.now() - Date.parse(proof.probedAtIso);
  if (!(age >= 0 && age <= LOCATION_PROOF_MAX_AGE_MS)) {
    throw new Error('REG05_LOCATION_PROOF_STALE: location proof is older than 24h; re-probe the provider control plane');
  }
}

/**
 * Authenticated GCS JSON API probe (`GET https://storage.googleapis.com/storage/v1/b/<bucket>`, OAuth bearer).
 * Mints a proof ONLY when the bucket is a single-region bucket located in `ME-WEST1` (Tel Aviv);
 * multi-/dual-region buckets and any other location are rejected.
 */
export async function probeGcsBucketLocation(params: { bucket: string; accessToken: string }): Promise<AuthenticatedProviderLocationProof> {
  const bucket = params.bucket.trim();
  if (!/^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$/.test(bucket)) throw new Error(`REG05_INVALID_BUCKET_NAME: '${params.bucket}'`);
  if (!params.accessToken?.trim()) throw new Error('REG05_LOCATION_PROBE_CREDENTIALS_REQUIRED: GCS OAuth access token required');
  const res = await fetch(
    `https://storage.googleapis.com/storage/v1/b/${encodeURIComponent(bucket)}?fields=name,location,locationType`,
    { headers: { Authorization: `Bearer ${params.accessToken.trim()}` } }
  );
  if (!res.ok) throw new Error(`REG05_LOCATION_PROBE_FAILED: GCS bucket metadata HTTP ${res.status}`);
  const body = (await res.json()) as { name?: string; location?: string; locationType?: string };
  if (body.name !== bucket) throw new Error('REG05_LOCATION_PROBE_FAILED: GCS metadata names a different bucket');
  if (String(body.locationType ?? '').toLowerCase() !== 'region' || String(body.location ?? '').toLowerCase() !== 'me-west1') {
    throw new Error(
      `REG05_BUCKET_REGION_MISMATCH: GCS bucket '${bucket}' location=${body.location ?? 'NONE'} type=${body.locationType ?? 'NONE'}; single-region ME-WEST1 required`
    );
  }
  return mintLocationProof({
    providerLocationIl: 'me-west1',
    source: 'GCP_BUCKET_METADATA_API',
    provider: 'GCP_GCS_ME_WEST1',
    boundResource: bucket,
    probedAtIso: new Date().toISOString(),
  });
}

/**
 * Authenticated Azure Resource Manager probe (`GET management.azure.com/.../storageAccounts/<account>`, ARM bearer).
 * Mints a proof ONLY when the account is located in `israelcentral`, has no geo-replicated secondary outside it,
 * and its primary blob endpoint is `https://<account>.blob.core.windows.net/`.
 */
export async function probeAzureStorageAccountLocation(params: {
  subscriptionId: string;
  resourceGroup: string;
  accountName: string;
  armAccessToken: string;
}): Promise<AuthenticatedProviderLocationProof> {
  const account = params.accountName.trim().toLowerCase();
  if (!/^[a-z0-9]{3,24}$/.test(account)) throw new Error(`REG05_INVALID_STORAGE_ACCOUNT: '${params.accountName}'`);
  if (!params.armAccessToken?.trim()) throw new Error('REG05_LOCATION_PROBE_CREDENTIALS_REQUIRED: Azure ARM access token required');
  const url =
    `https://management.azure.com/subscriptions/${encodeURIComponent(params.subscriptionId.trim())}` +
    `/resourceGroups/${encodeURIComponent(params.resourceGroup.trim())}` +
    `/providers/Microsoft.Storage/storageAccounts/${encodeURIComponent(account)}?api-version=2023-05-01`;
  const res = await fetch(url, { headers: { Authorization: `Bearer ${params.armAccessToken.trim()}` } });
  if (!res.ok) throw new Error(`REG05_LOCATION_PROBE_FAILED: Azure ARM storage account HTTP ${res.status}`);
  const body = (await res.json()) as {
    name?: string;
    location?: string;
    properties?: { secondaryLocation?: string; primaryEndpoints?: { blob?: string } };
  };
  if (String(body.name ?? '').toLowerCase() !== account) throw new Error('REG05_LOCATION_PROBE_FAILED: ARM response names a different account');
  if (String(body.location ?? '').toLowerCase() !== 'israelcentral') {
    throw new Error(`REG05_BUCKET_REGION_MISMATCH: Azure account '${account}' location=${body.location ?? 'NONE'}; israelcentral required`);
  }
  const secondary = body.properties?.secondaryLocation;
  if (secondary && secondary.toLowerCase() !== 'israelcentral') {
    throw new Error(`REG05_BUCKET_REGION_MISMATCH: Azure account '${account}' geo-replicates to '${secondary}' outside Israel`);
  }
  if (body.properties?.primaryEndpoints?.blob?.toLowerCase() !== `https://${account}.blob.core.windows.net/`) {
    throw new Error('REG05_LOCATION_PROBE_FAILED: ARM primary blob endpoint does not match the storage account host');
  }
  return mintLocationProof({
    providerLocationIl: 'israelcentral',
    source: 'AZURE_ARM_ACCOUNT_API',
    provider: 'AZURE_IMMUTABLE_ISRAELCENTRAL',
    boundResource: account,
    probedAtIso: new Date().toISOString(),
  });
}

function isLoopbackHost(hostname: string): boolean {
  return hostname === '127.0.0.1' || hostname === 'localhost' || hostname === '::1' || hostname === '[::1]';
}

/**
 * Validates that provider, Israeli region, and endpoint URL are strictly bound together and use HTTPS.
 *
 * Fail-closed region binding:
 *   - AWS S3: DNS host MUST be pinned to `il-central-1`.
 *   - GCP GCS: DNS host MUST be the Tel Aviv regional endpoint `storage.me-west1.rep.googleapis.com`; the global
 *     region-neutral `storage.googleapis.com` is accepted ONLY with a module-minted proof for the bucket.
 *   - Azure Immutable Blob: `*.blob.core.windows.net` is region-neutral, so a module-minted proof bound to that
 *     exact storage account is MANDATORY.
 *   - Plain-http loopback is accepted only with `allowInsecureLocalhost: true`, and never under NODE_ENV=production.
 * Returns `requiredBucket` when the endpoint is only trusted for one bucket (GCS global host).
 */
export function validateIsraeliWormEndpoint(params: {
  provider: string;
  regionIl: string;
  endpointUrl: string;
  allowInsecureLocalhost?: boolean;
  authenticatedLocationProof?: AuthenticatedProviderLocationProof;
  /** Bucket the caller intends to use (checked against a bucket-bound proof when present). */
  bucket?: string;
}): {
  provider: IsraeliWormProvider;
  regionIl: IsraeliWormRegion;
  endpointUrl: string;
  requiredBucket?: string;
  isLoopbackTestEndpoint: boolean;
} {
  const provider = params.provider.trim() as IsraeliWormProvider;
  const expectedRegion = PROVIDER_REGION_MAP[provider];
  if (!expectedRegion) {
    throw new Error(
      `REG05_INVALID_WORM_PROVIDER: '${params.provider}' is not an allow-listed Israeli WORM provider (AWS_S3_IL_CENTRAL_1 | GCP_GCS_ME_WEST1 | AZURE_IMMUTABLE_ISRAELCENTRAL)`
    );
  }
  const regionIl = params.regionIl.trim() as IsraeliWormRegion;
  if (regionIl !== expectedRegion) {
    throw new Error(
      `REG05_PROVIDER_REGION_MISMATCH: provider '${provider}' requires region '${expectedRegion}', got '${regionIl}'`
    );
  }
  let parsed: URL;
  try {
    parsed = new URL(params.endpointUrl.trim());
  } catch {
    throw new Error(`REG05_INVALID_ENDPOINT_URL: '${params.endpointUrl}' is not a valid URL`);
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error('REG05_INVALID_ENDPOINT_URL: endpoint must not carry credentials, query or fragment');
  }

  let requiredBucket: string | undefined;
  let isLoopbackTestEndpoint = false;
  if (parsed.protocol !== 'https:') {
    const loopbackAllowed =
      params.allowInsecureLocalhost === true &&
      parsed.protocol === 'http:' &&
      isLoopbackHost(parsed.hostname) &&
      process.env.NODE_ENV !== 'production';
    if (!loopbackAllowed) {
      throw new Error(
        `REG05_INSECURE_ENDPOINT_FORBIDDEN: WORM endpoint must use https:// (got '${parsed.protocol}//${parsed.hostname}')`
      );
    }
    isLoopbackTestEndpoint = true;
  } else {
    const hostRe = PROVIDER_HOST_PATTERNS[provider];
    const proof = params.authenticatedLocationProof;
    if (provider === 'GCP_GCS_ME_WEST1') {
      if (!hostRe.test(parsed.hostname)) {
        if (!GCS_GLOBAL_REGION_NEUTRAL_HOST_RE.test(parsed.hostname)) {
          throw new Error(
            `REG05_ENDPOINT_HOST_NOT_PINNED_TO_IL: hostname '${parsed.hostname}' does not match allow-listed Israeli endpoint pattern for ${provider}`
          );
        }
        assertLocationProof(proof, provider, expectedRegion, params.bucket?.trim(), parsed.hostname);
        requiredBucket = proof!.boundResource;
      }
    } else if (provider === 'AZURE_IMMUTABLE_ISRAELCENTRAL') {
      if (!hostRe.test(parsed.hostname)) {
        throw new Error(
          `REG05_ENDPOINT_HOST_NOT_PINNED_TO_IL: hostname '${parsed.hostname}' does not match allow-listed Azure Blob host pattern for ${provider}`
        );
      }
      assertLocationProof(proof, provider, expectedRegion, parsed.hostname.split('.')[0]!.toLowerCase(), parsed.hostname);
    } else if (!hostRe.test(parsed.hostname)) {
      throw new Error(
        `REG05_ENDPOINT_HOST_NOT_PINNED_TO_IL: hostname '${parsed.hostname}' does not match allow-listed Israeli endpoint pattern for ${provider}`
      );
    }
  }

  return {
    provider,
    regionIl,
    endpointUrl: parsed.toString().replace(/\/+$/, ''),
    requiredBucket,
    isLoopbackTestEndpoint,
  };
}

/**
 * Canonical mapping from lowercased HTTP `x-amz-meta-*` names back to camelCase metadata keys.
 * Covers EVERY field emitted by `S3ObjectLockOffsiteBackupStore.putEncryptedSnapshot` so
 * round-trip decryption (`decryptBackupSnapshot`) is 100% lossless.
 */
export const CANONICAL_META_KEY_MAP: Readonly<Record<string, string>> = Object.freeze({
  ivhex: 'ivHex',
  authtaghex: 'authTagHex',
  aad: 'aad',
  keyid: 'keyId',
  kmskeyid: 'kmsKeyId',
  plaintextsha256hex: 'plaintextSha256Hex',
  ciphertextsha256hex: 'ciphertextSha256Hex',
  createdatiso: 'createdAtIso',
  offsiteregionil: 'offsiteRegionIl',
  uri: 'uri',
  tenantid: 'tenantId',
  backupkind: 'backupKind',
  objectlockmode: 'objectLockMode',
  retainuntiliso: 'retainUntilIso',
  documentid: 'documentId',
  dualsignedsha256hex: 'dualSignedSha256Hex',
});

export interface SigV4Credentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
  region: string;
  service?: string;
}

function hmacSha256(key: Buffer | string, data: string): Buffer {
  return crypto.createHmac('sha256', key).update(data, 'utf8').digest();
}

function sha256Hex(data: Buffer | string): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

/**
 * Pure Node.js AWS Signature Version 4 (AWS4-HMAC-SHA256) request signer for S3 Object Lock.
 */
export function signAwsSigV4(params: {
  method: string;
  url: URL;
  headers: Record<string, string>;
  payload: Buffer | string;
  credentials: SigV4Credentials;
  now?: Date;
}): Record<string, string> {
  const service = params.credentials.service ?? 's3';
  const now = params.now ?? new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);
  const payloadHash = sha256Hex(params.payload);

  const lowerHeaders: Record<string, string> = {};
  for (const [k, v] of Object.entries(params.headers)) {
    lowerHeaders[k.toLowerCase()] = v.trim();
  }
  lowerHeaders['host'] = params.url.host;
  lowerHeaders['x-amz-date'] = amzDate;
  lowerHeaders['x-amz-content-sha256'] = payloadHash;
  if (params.credentials.sessionToken) {
    lowerHeaders['x-amz-security-token'] = params.credentials.sessionToken;
  }

  const sortedKeys = Object.keys(lowerHeaders).sort();
  const canonicalHeaders = sortedKeys.map((k) => `${k}:${lowerHeaders[k]}\n`).join('');
  const signedHeaders = sortedKeys.join(';');
  const canonicalUri = params.url.pathname || '/';

  // Canonical query string sorted by key per AWS SigV4 spec
  const qpEntries = Array.from(params.url.searchParams.entries()).sort(([a], [b]) =>
    a < b ? -1 : a > b ? 1 : 0
  );
  const canonicalQuery = qpEntries
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join('&');

  const canonicalRequest = [
    params.method.toUpperCase(),
    canonicalUri,
    canonicalQuery,
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join('\n');

  const credentialScope = `${dateStamp}/${params.credentials.region}/${service}/aws4_request`;
  const stringToSign = ['AWS4-HMAC-SHA256', amzDate, credentialScope, sha256Hex(canonicalRequest)].join('\n');

  const kDate = hmacSha256(`AWS4${params.credentials.secretAccessKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, params.credentials.region);
  const kService = hmacSha256(kRegion, service);
  const kSigning = hmacSha256(kService, 'aws4_request');
  const signature = crypto.createHmac('sha256', kSigning).update(stringToSign, 'utf8').digest('hex');

  return {
    ...params.headers,
    'x-amz-date': amzDate,
    'x-amz-content-sha256': payloadHash,
    ...(params.credentials.sessionToken ? { 'x-amz-security-token': params.credentials.sessionToken } : {}),
    Authorization: `AWS4-HMAC-SHA256 Credential=${params.credentials.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
  };
}

export type S3HttpAuthConfig =
  | { mode: 'SIGV4'; credentials: SigV4Credentials }
  | { mode: 'BEARER_PROXY'; bearerToken: string };

export interface ProductionS3WormTransport {
  headObject?(req: {
    bucket: string;
    key: string;
  }): Promise<{ exists: boolean; versionId?: string; etag?: string }>;
  putObjectWithLock(req: {
    bucket: string;
    key: string;
    body: Buffer;
    metadata: Record<string, string>;
    objectLockMode: 'COMPLIANCE';
    retainUntilIso: string;
    kmsKeyArn: string;
    sha256Hex: string;
    ifNoneMatch?: string;
  }): Promise<{ etag: string; versionId: string; requestId?: string }>;
  getObjectWithLock(req: {
    bucket: string;
    key: string;
    versionId: string;
  }): Promise<{
    body: Buffer;
    metadata: Record<string, string>;
    objectLockMode?: string;
    retainUntilIso?: string;
    etag?: string;
    versionId?: string;
    requestId?: string;
    bucketRegion?: string;
  } | null>;
}

export interface ProductionSigV4S3TransportOptions {
  /** Allow-listed Israeli WORM provider (MANDATORY: the endpoint is always validated against it). */
  provider: IsraeliWormProvider;
  /** Israeli region the bucket MUST be in (MANDATORY: every PUT/GET/HEAD reads the region back). */
  expectedRegionIl: IsraeliWormRegion;
  requireSigV4?: boolean;
  /** Module-minted proof for region-neutral hosts (see `probeGcsBucketLocation` / `probeAzureStorageAccountLocation`). */
  authenticatedLocationProof?: AuthenticatedProviderLocationProof;
  /** Local unit tests only: plain-http loopback endpoint (refused under NODE_ENV=production). */
  allowInsecureLocalhost?: boolean;
}

/**
 * Production S3 Object Lock HTTP transport with:
 *   - Mandatory provider/endpoint validation (`validateIsraeliWormEndpoint`)
 *   - Mandatory authenticated region readback on every response: provider region header, else the signed
 *     `GET /<bucket>?location` (GetBucketLocation) answer, else a module-minted control-plane proof; a missing
 *     or non-matching region fails closed
 *   - Full lossless `x-amz-meta-*` round-trip persistence
 *   - AWS SigV4 signing (rejects BEARER_PROXY when `requireSigV4` is true)
 *   - Fail-closed `x-amz-version-id` on PUT and `?versionId=` pinned GET readback
 */
export function buildProductionSigV4S3Transport(
  endpointUrl: string,
  auth: S3HttpAuthConfig,
  options: ProductionSigV4S3TransportOptions
): ProductionS3WormTransport {
  if (!options || !options.provider || !options.expectedRegionIl) {
    throw new Error('REG05_REGION_REQUIRED: provider and expectedRegionIl are mandatory for the production WORM transport');
  }
  if (options.requireSigV4 && auth.mode !== 'SIGV4') {
    throw new Error('REG05_BEARER_PROXY_FORBIDDEN_IN_LIVE: Production WORM transport requires direct SIGV4 authentication');
  }
  if (auth.mode === 'SIGV4' && auth.credentials.region !== options.expectedRegionIl) {
    throw new Error(
      `REG05_SIGV4_REGION_MISMATCH: SigV4 credentials.region ('${auth.credentials.region}') does not match expected Israeli region '${options.expectedRegionIl}'`
    );
  }
  const validated = validateIsraeliWormEndpoint({
    provider: options.provider,
    regionIl: options.expectedRegionIl,
    endpointUrl,
    authenticatedLocationProof: options.authenticatedLocationProof,
    allowInsecureLocalhost: options.allowInsecureLocalhost,
  });
  const expectedRegion = validated.regionIl;
  const base = validated.endpointUrl.replace(/\/+$/, '');
  const proof = isAuthenticatedLocationProof(options.authenticatedLocationProof) ? options.authenticatedLocationProof : undefined;

  const buildAuthHeaders = (
    method: string,
    url: URL,
    headers: Record<string, string>,
    payload: Buffer | string
  ): Record<string, string> => {
    if (auth.mode === 'SIGV4') {
      return signAwsSigV4({ method, url, headers, payload, credentials: auth.credentials });
    }
    return { ...headers, Authorization: `Bearer ${auth.bearerToken}` };
  };

  const objectUrl = (bucket: string, key: string): URL => {
    if (validated.requiredBucket && bucket !== validated.requiredBucket) {
      throw new Error(
        `REG05_LOCATION_PROOF_RESOURCE_MISMATCH: endpoint is only location-verified for bucket '${validated.requiredBucket}', not '${bucket}'`
      );
    }
    return new URL(`${base}/${encodeURIComponent(bucket)}/${key.split('/').map(encodeURIComponent).join('/')}`);
  };

  const bucketLocationCache = new Map<string, string | null>();
  const readBucketLocation = async (bucket: string): Promise<string | null> => {
    if (bucketLocationCache.has(bucket)) return bucketLocationCache.get(bucket)!;
    const url = new URL(`${base}/${encodeURIComponent(bucket)}`);
    url.searchParams.set('location', '');
    let region: string | null = null;
    try {
      const res = await fetch(url.toString(), { method: 'GET', headers: buildAuthHeaders('GET', url, {}, '') });
      if (res.ok) {
        const m = /<LocationConstraint[^>]*>([^<]*)<\/LocationConstraint>/i.exec(await res.text());
        // AWS answers an empty LocationConstraint for us-east-1.
        if (m) region = (m[1]!.trim() || 'us-east-1').toLowerCase();
      }
    } catch {
      region = null;
    }
    bucketLocationCache.set(bucket, region);
    return region;
  };

  /** Mandatory authenticated region readback; returns the confirmed region or throws. */
  const assertRegion = async (res: Response, bucket: string): Promise<string> => {
    const header = (
      res.headers.get('x-amz-bucket-region') ??
      res.headers.get('x-goog-bucket-location') ??
      res.headers.get('x-ms-account-location') ??
      ''
    )
      .trim()
      .toLowerCase();
    const evidence = header || (await readBucketLocation(bucket)) || proof?.providerLocationIl || '';
    if (!evidence) {
      throw new Error(
        `REG05_MISSING_AUTHENTICATED_BUCKET_REGION: no region evidence for bucket '${bucket}' (no region header, no GetBucketLocation answer, no minted control-plane proof); expected '${expectedRegion}'`
      );
    }
    if (evidence !== expectedRegion) {
      throw new Error(`REG05_BUCKET_REGION_MISMATCH: Provider reported region='${evidence}', expected '${expectedRegion}'`);
    }
    return evidence;
  };

  return {
    async headObject(req) {
      const url = objectUrl(req.bucket, req.key);
      const signedHeaders = buildAuthHeaders('HEAD', url, {}, '');
      const res = await fetch(url.toString(), {
        method: 'HEAD',
        headers: signedHeaders,
      });
      if (res.status === 404) return { exists: false };
      if (!res.ok) {
        throw new Error(`REG05_CLOUD_WORM_HEAD_FAILED: HTTP ${res.status} ${res.statusText}`);
      }
      await assertRegion(res, req.bucket);
      return {
        exists: true,
        versionId: res.headers.get('x-amz-version-id')?.trim() || undefined,
        etag: res.headers.get('etag') ?? undefined,
      };
    },
    async putObjectWithLock(req) {
      const url = objectUrl(req.bucket, req.key);
      const sha256Base64 = Buffer.from(req.sha256Hex, 'hex').toString('base64');
      const baseHeaders: Record<string, string> = {
        'Content-Type': 'application/octet-stream',
        'x-amz-object-lock-mode': req.objectLockMode,
        'x-amz-object-lock-retain-until-date': req.retainUntilIso,
        'x-amz-server-side-encryption': 'aws:kms',
        'x-amz-server-side-encryption-aws-kms-key-id': req.kmsKeyArn,
        'x-amz-checksum-sha256': sha256Base64,
        'If-None-Match': req.ifNoneMatch ?? '*',
      };
      for (const [metaKey, metaVal] of Object.entries(req.metadata)) {
        const cleanKey = metaKey.toLowerCase().replace(/[^a-z0-9_-]/g, '');
        if (cleanKey) {
          baseHeaders[`x-amz-meta-${cleanKey}`] = encodeURIComponent(String(metaVal));
        }
      }
      const signedHeaders = buildAuthHeaders('PUT', url, baseHeaders, req.body);
      const res = await fetch(url.toString(), {
        method: 'PUT',
        headers: signedHeaders,
        body: new Uint8Array(req.body),
      });
      if (!res.ok) {
        throw new Error(`REG05_CLOUD_WORM_PUT_FAILED: HTTP ${res.status} ${res.statusText}`);
      }
      const versionId = res.headers.get('x-amz-version-id')?.trim();
      if (!versionId) {
        throw new Error(
          'REG05_CLOUD_WORM_MISSING_VERSION_ID: Object Lock storage provider did not return x-amz-version-id (bucket versioning/WORM may be disabled)'
        );
      }
      const bucketRegion = await assertRegion(res, req.bucket);
      return {
        etag: res.headers.get('etag') ?? req.sha256Hex,
        versionId,
        requestId: res.headers.get('x-amz-request-id') ?? undefined,
      };
    },
    async getObjectWithLock(req) {
      const pinnedVersionId = req.versionId?.trim();
      if (!pinnedVersionId) {
        throw new Error(
          'REG05_CLOUD_WORM_VERSION_ID_REQUIRED_ON_GET: Production S3 transport requires an explicit pinned versionId on every GET'
        );
      }
      const url = objectUrl(req.bucket, req.key);
      url.searchParams.set('versionId', pinnedVersionId);
      const signedHeaders = buildAuthHeaders('GET', url, {}, '');
      const res = await fetch(url.toString(), {
        method: 'GET',
        headers: signedHeaders,
      });
      if (res.status === 404) return null;
      if (!res.ok) {
        throw new Error(`REG05_CLOUD_WORM_GET_FAILED: HTTP ${res.status} ${res.statusText}`);
      }
      const returnedVersionId = res.headers.get('x-amz-version-id')?.trim();
      if (!returnedVersionId || returnedVersionId !== pinnedVersionId) {
        throw new Error(
          `REG05_CLOUD_WORM_VERSION_ID_MISMATCH: Requested versionId='${pinnedVersionId}', provider returned '${returnedVersionId ?? 'NONE'}'`
        );
      }
      const bucketRegion = await assertRegion(res, req.bucket);
      const buf = Buffer.from(await res.arrayBuffer());
      const metadata: Record<string, string> = {};
      res.headers.forEach((value, headerName) => {
        const lower = headerName.toLowerCase();
        if (lower.startsWith('x-amz-meta-')) {
          const rawKey = lower.slice('x-amz-meta-'.length);
          const canonicalKey = CANONICAL_META_KEY_MAP[rawKey] ?? rawKey;
          try {
            metadata[canonicalKey] = decodeURIComponent(value);
          } catch {
            metadata[canonicalKey] = value;
          }
        }
      });
      return {
        body: buf,
        metadata,
        etag: res.headers.get('etag') ?? undefined,
        objectLockMode: res.headers.get('x-amz-object-lock-mode') ?? undefined,
        retainUntilIso: res.headers.get('x-amz-object-lock-retain-until-date') ?? undefined,
        versionId: returnedVersionId,
        requestId: res.headers.get('x-amz-request-id') ?? undefined,
        bucketRegion,
      };
    },
  };
}
