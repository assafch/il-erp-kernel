// REG-05 / REG-04 WORM endpoint + region readback: fail-closed negatives (no database needed).
import http from 'node:http';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import {
  buildProductionSigV4S3Transport,
  isAuthenticatedLocationProof,
  probeAzureStorageAccountLocation,
  probeGcsBucketLocation,
  validateIsraeliWormEndpoint,
  type AuthenticatedProviderLocationProof,
} from '../../src/compliance/s3-sigv4-transport.js';

const creds = (region: string) => ({
  mode: 'SIGV4' as const,
  credentials: { accessKeyId: 'AKIAIOSFODNN7EXAMPLE', secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY', region },
});

describe('validateIsraeliWormEndpoint (fail closed)', () => {
  it('rejects global storage.googleapis.com without a proof, and with a hand-built proof object', () => {
    expect(() =>
      validateIsraeliWormEndpoint({ provider: 'GCP_GCS_ME_WEST1', regionIl: 'me-west1', endpointUrl: 'https://storage.googleapis.com' })
    ).toThrow(/REG05_LOCATION_PROOF_NOT_AUTHENTICATED/);
    const forged = {
      providerLocationIl: 'me-west1',
      source: 'GCP_BUCKET_METADATA_API',
      provider: 'GCP_GCS_ME_WEST1',
      boundResource: 'il-bucket',
      probedAtIso: new Date().toISOString(),
    } as AuthenticatedProviderLocationProof;
    expect(isAuthenticatedLocationProof(forged)).toBe(false);
    expect(() =>
      validateIsraeliWormEndpoint({
        provider: 'GCP_GCS_ME_WEST1',
        regionIl: 'me-west1',
        endpointUrl: 'https://storage.googleapis.com',
        authenticatedLocationProof: forged,
      })
    ).toThrow(/REG05_LOCATION_PROOF_NOT_AUTHENTICATED/);
  });

  it('rejects an arbitrary *.blob.core.windows.net host without a proof bound to that account', () => {
    expect(() =>
      validateIsraeliWormEndpoint({
        provider: 'AZURE_IMMUTABLE_ISRAELCENTRAL',
        regionIl: 'israelcentral',
        endpointUrl: 'https://anyaccount01.blob.core.windows.net',
      })
    ).toThrow(/REG05_LOCATION_PROOF_NOT_AUTHENTICATED/);
    expect(() =>
      validateIsraeliWormEndpoint({
        provider: 'AZURE_IMMUTABLE_ISRAELCENTRAL',
        regionIl: 'israelcentral',
        endpointUrl: 'https://anyaccount01.blob.core.windows.net',
        authenticatedLocationProof: { providerLocationIl: 'israelcentral', source: 'AZURE_ARM_ACCOUNT_API' } as never,
      })
    ).toThrow(/REG05_LOCATION_PROOF_NOT_AUTHENTICATED/);
  });

  it('accepts the Tel Aviv regional endpoints without a proof', () => {
    expect(
      validateIsraeliWormEndpoint({ provider: 'GCP_GCS_ME_WEST1', regionIl: 'me-west1', endpointUrl: 'https://storage.me-west1.rep.googleapis.com' })
        .requiredBucket
    ).toBeUndefined();
    expect(
      validateIsraeliWormEndpoint({ provider: 'AWS_S3_IL_CENTRAL_1', regionIl: 'il-central-1', endpointUrl: 'https://s3.il-central-1.amazonaws.com' })
        .endpointUrl
    ).toBe('https://s3.il-central-1.amazonaws.com');
  });

  it('rejects plain-http loopback unless explicitly allowed, and always under NODE_ENV=production', () => {
    const p = { provider: 'AWS_S3_IL_CENTRAL_1', regionIl: 'il-central-1', endpointUrl: 'http://127.0.0.1:9' };
    expect(() => validateIsraeliWormEndpoint(p)).toThrow(/REG05_INSECURE_ENDPOINT_FORBIDDEN/);
    expect(validateIsraeliWormEndpoint({ ...p, allowInsecureLocalhost: true }).isLoopbackTestEndpoint).toBe(true);
    vi.stubEnv('NODE_ENV', 'production');
    try {
      expect(() => validateIsraeliWormEndpoint({ ...p, allowInsecureLocalhost: true })).toThrow(/REG05_INSECURE_ENDPOINT_FORBIDDEN/);
    } finally {
      vi.unstubAllEnvs();
    }
  });
});

describe('module-minted location proofs', () => {
  afterAll(() => vi.restoreAllMocks());

  it('GCS probe mints a bucket-bound proof only for single-region ME-WEST1', async () => {
    const spy = vi.spyOn(globalThis, 'fetch');
    spy.mockResolvedValueOnce(new Response(JSON.stringify({ name: 'il-bucket', location: 'ME-WEST1', locationType: 'region' }), { status: 200 }));
    const proof = await probeGcsBucketLocation({ bucket: 'il-bucket', accessToken: 'token' });
    expect(isAuthenticatedLocationProof(proof)).toBe(true);
    expect(String(spy.mock.calls[0]![0])).toBe('https://storage.googleapis.com/storage/v1/b/il-bucket?fields=name,location,locationType');
    const v = validateIsraeliWormEndpoint({
      provider: 'GCP_GCS_ME_WEST1',
      regionIl: 'me-west1',
      endpointUrl: 'https://storage.googleapis.com',
      authenticatedLocationProof: proof,
    });
    expect(v.requiredBucket).toBe('il-bucket');
    expect(() =>
      validateIsraeliWormEndpoint({
        provider: 'GCP_GCS_ME_WEST1',
        regionIl: 'me-west1',
        endpointUrl: 'https://storage.googleapis.com',
        authenticatedLocationProof: proof,
        bucket: 'other-bucket',
      })
    ).toThrow(/REG05_LOCATION_PROOF_RESOURCE_MISMATCH/);

    spy.mockResolvedValueOnce(new Response(JSON.stringify({ name: 'eu-bucket', location: 'EU', locationType: 'multi-region' }), { status: 200 }));
    await expect(probeGcsBucketLocation({ bucket: 'eu-bucket', accessToken: 'token' })).rejects.toThrow(/REG05_BUCKET_REGION_MISMATCH/);
  });

  it('Azure probe binds the proof to one storage account and rejects geo-replication outside Israel', async () => {
    const spy = vi.spyOn(globalThis, 'fetch');
    spy.mockResolvedValueOnce(
      new Response(
        JSON.stringify({ name: 'ilworm01', location: 'israelcentral', properties: { primaryEndpoints: { blob: 'https://ilworm01.blob.core.windows.net/' } } }),
        { status: 200 }
      )
    );
    const proof = await probeAzureStorageAccountLocation({ subscriptionId: 's', resourceGroup: 'rg', accountName: 'ilworm01', armAccessToken: 't' });
    expect(
      validateIsraeliWormEndpoint({
        provider: 'AZURE_IMMUTABLE_ISRAELCENTRAL',
        regionIl: 'israelcentral',
        endpointUrl: 'https://ilworm01.blob.core.windows.net',
        authenticatedLocationProof: proof,
      }).provider
    ).toBe('AZURE_IMMUTABLE_ISRAELCENTRAL');
    expect(() =>
      validateIsraeliWormEndpoint({
        provider: 'AZURE_IMMUTABLE_ISRAELCENTRAL',
        regionIl: 'israelcentral',
        endpointUrl: 'https://someoneelse02.blob.core.windows.net',
        authenticatedLocationProof: proof,
      })
    ).toThrow(/REG05_LOCATION_PROOF_RESOURCE_MISMATCH/);

    spy.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          name: 'ilworm02',
          location: 'israelcentral',
          properties: { secondaryLocation: 'westeurope', primaryEndpoints: { blob: 'https://ilworm02.blob.core.windows.net/' } },
        }),
        { status: 200 }
      )
    );
    await expect(
      probeAzureStorageAccountLocation({ subscriptionId: 's', resourceGroup: 'rg', accountName: 'ilworm02', armAccessToken: 't' })
    ).rejects.toThrow(/REG05_BUCKET_REGION_MISMATCH/);
  });
});

describe('buildProductionSigV4S3Transport mandatory region readback', () => {
  let server: http.Server;
  let port = 0;
  let locationXml: string | null = 'ME-WEST1';
  let regionHeader: string | null = null;

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1');
      if (req.method === 'GET' && u.searchParams.has('location')) {
        if (locationXml === null) {
          res.writeHead(403);
          res.end();
          return;
        }
        res.writeHead(200, { 'content-type': 'application/xml' });
        res.end(`<LocationConstraint>${locationXml}</LocationConstraint>`);
        return;
      }
      req.resume();
      req.on('end', () => {
        const h: Record<string, string> = { 'x-amz-version-id': 'v-0001', etag: '"e"' };
        if (regionHeader) h['x-amz-bucket-region'] = regionHeader;
        res.writeHead(200, h);
        res.end();
      });
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    port = (server.address() as { port: number }).port;
  });
  afterAll(() => new Promise<void>((r) => server.close(() => r())));

  const put = (t: ReturnType<typeof buildProductionSigV4S3Transport>) =>
    t.putObjectWithLock({
      bucket: 'b1',
      key: 'k.bin',
      body: Buffer.from('x'),
      metadata: {},
      objectLockMode: 'COMPLIANCE',
      retainUntilIso: '2036-12-31T00:00:00Z',
      kmsKeyArn: 'arn',
      sha256Hex: '00'.repeat(32),
    });
  const build = () =>
    buildProductionSigV4S3Transport(`http://127.0.0.1:${port}`, creds('me-west1'), {
      provider: 'GCP_GCS_ME_WEST1',
      expectedRegionIl: 'me-west1',
      allowInsecureLocalhost: true,
    });

  it('requires provider and expectedRegionIl', () => {
    expect(() => buildProductionSigV4S3Transport('https://s3.il-central-1.amazonaws.com', creds('il-central-1'), undefined as never)).toThrow(
      /REG05_REGION_REQUIRED/
    );
  });

  it('accepts a matching GetBucketLocation answer', async () => {
    locationXml = 'ME-WEST1';
    regionHeader = null;
    await expect(put(build())).resolves.toMatchObject({ versionId: 'v-0001' });
  });

  it('fails closed when no region evidence is available', async () => {
    locationXml = null;
    regionHeader = null;
    await expect(put(build())).rejects.toThrow(/REG05_MISSING_AUTHENTICATED_BUCKET_REGION/);
  });

  it('fails closed on a wrong region (header or GetBucketLocation)', async () => {
    locationXml = 'US-EAST1';
    regionHeader = null;
    await expect(put(build())).rejects.toThrow(/REG05_BUCKET_REGION_MISMATCH/);
    locationXml = 'ME-WEST1';
    regionHeader = 'eu-west-1';
    await expect(put(build())).rejects.toThrow(/REG05_BUCKET_REGION_MISMATCH/);
  });
});
