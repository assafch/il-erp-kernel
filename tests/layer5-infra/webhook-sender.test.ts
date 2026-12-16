// Layer 5 infrastructure lane — webhook sender: anti-SSRF, IP pinning, HMAC signing.
// Runs only against a local TLS stub; no external network calls.
import crypto from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  assertWebhookUrl,
  isBlockedAddress,
  resolveAndPin,
  type WebhookResolver,
} from '../../src/layer5/webhooks/ssrf.js';
import {
  EVENT_ID_HEADER,
  SIGNATURE_HEADER,
  parseSignatureHeader,
  signWebhook,
  verifyWebhookSignature,
} from '../../src/layer5/webhooks/signature.js';
import { MAX_RESPONSE_BYTES, sendWebhook } from '../../src/layer5/webhooks/sender.js';
import { STUB_HOST, STUB_PUBLIC_IP, startTlsStub, type TlsStub } from './tls-stub.js';

const fixedResolver = (address: string, family: 4 | 6 = 4): WebhookResolver => async () => [{ address, family }];
const SECRET_A = Buffer.alloc(32, 0x11);
const SECRET_B = Buffer.alloc(32, 0x22);
const EVENT_ID = '01890a5d-ac96-774b-bcce-b302099a8057';
const BODY = JSON.stringify({ event_id: EVENT_ID, type: 'document.finalized', resource_id: EVENT_ID, status: 'FINALIZED', occurred_at: '2026-12-09T10:00:00.000000Z' });

describe('Layer 5 infra — webhook sender (#30 / #31 / #29 signing)', () => {
  let stub: TlsStub;
  beforeAll(async () => {
    stub = await startTlsStub();
  });
  afterAll(async () => {
    await stub.close();
  });

  it('#30 SSRF block list: every bogon vector (IPv4, IPv6, mapped, NAT64, 6to4, metadata) is refused', () => {
    const blocked = [
      '0.0.0.0', '0.1.2.3', '10.0.0.1', '100.64.0.1', '100.127.255.254', '127.0.0.1', '127.8.8.8',
      '169.254.169.254', '169.254.0.1', '172.16.0.1', '172.31.255.255', '192.0.0.192', '192.0.2.10',
      '192.168.1.1', '198.18.0.1', '198.19.255.255', '198.51.100.7', '203.0.113.9', '224.0.0.1',
      '239.255.255.250', '240.0.0.1', '255.255.255.255',
      '::', '::1', '[::1]', '::ffff:169.254.169.254', '[::ffff:169.254.169.254]', '::ffff:a9fe:a9fe',
      '::ffff:127.0.0.1', '::127.0.0.1', '64:ff9b::a9fe:a9fe', '64:ff9b::169.254.169.254', '2002:a9fe:a9fe::1',
      '2001:0:4136:e378:8000:63bf:3fff:fdd2', '2001:db8::1', 'fc00::1', 'fd00:ec2::254', 'fe80::1',
      'fe80::1%en0', 'fec0::1', 'ff02::1', '100::1',
    ];
    for (const ip of blocked) expect(isBlockedAddress(ip), ip).toBe(true);
    for (const ip of [STUB_PUBLIC_IP, '100.63.255.255', '100.128.0.1', '172.32.0.1', '198.20.0.1', '2a0f:1::1']) {
      expect(isBlockedAddress(ip), ip).toBe(false);
    }
    expect(isBlockedAddress('not-an-ip')).toBe(true);
  });

  it('#30 URL policy: http, ports (:8080 / :443), userinfo, IP literals (incl. decimal / IPv6) and local names are refused', () => {
    const bad: Array<[string, RegExp]> = [
      ['http://hooks.synthetic.example/x', /URL_SHAPE/],
      [`https://${STUB_HOST}:8080/x`, /URL_PORT/],
      [`https://${STUB_HOST}:443/x`, /URL_PORT/],
      [`https://user@${STUB_HOST}/x`, /URL_USERINFO/],
      [`https://user:pw@${STUB_HOST}/x`, /URL_USERINFO/],
      ['https://169.254.169.254/latest/meta-data', /URL_IP_LITERAL/],
      ['https://0.0.0.0/', /URL_IP_LITERAL/],
      ['https://100.64.0.1/', /URL_IP_LITERAL/],
      ['https://2852039166/', /URL_IP_LITERAL/],
      ['https://0x7f.1/', /URL_IP_LITERAL/],
      ['https://[::ffff:169.254.169.254]/', /URL_(SHAPE|PORT)/],
      ['https://[fe80::1]/', /URL_(SHAPE|PORT)/],
      ['https://localhost/x', /URL_HOST/],
      ['https://metadata.synthetic.internal/computeMetadata/v1/', /URL_HOST/],
      ['https://printer.local/', /URL_HOST/],
      ['https://intranet/', /URL_HOST/],
    ];
    for (const [u, re] of bad) expect(() => assertWebhookUrl(u), u).toThrow(re);
    expect(assertWebhookUrl(`https://${STUB_HOST}/hooks/erp?x=1`).hostname).toBe(STUB_HOST);
  });

  it('#30 DNS: a host with ANY bogon A/AAAA answer is refused (mixed answers are a rebinding tell)', async () => {
    const mixed: WebhookResolver = async () => [
      { address: STUB_PUBLIC_IP, family: 4 },
      { address: '::ffff:169.254.169.254', family: 6 },
    ];
    await expect(resolveAndPin(STUB_HOST, mixed)).rejects.toThrow(/DNS_BOGON/);
    await expect(resolveAndPin(STUB_HOST, fixedResolver('100.64.0.1'))).rejects.toThrow(/DNS_BOGON/);
    await expect(resolveAndPin(STUB_HOST, fixedResolver('fe80::1', 6))).rejects.toThrow(/DNS_BOGON/);
    await expect(resolveAndPin(STUB_HOST, async () => [])).rejects.toThrow(/DNS_EMPTY/);
  });

  it('#30 a host resolving to 169.254.169.254 is never dialled', async () => {
    const before = stub.connects.length;
    const r = await sendWebhook(
      { url: `https://${STUB_HOST}/hook`, eventId: EVENT_ID, rawBody: BODY, secrets: [SECRET_A] },
      { resolver: fixedResolver('169.254.169.254'), connect: stub.connector }
    );
    expect(r).toMatchObject({ ok: false, error: 'DNS_BOGON', pinnedAddress: null });
    expect(stub.connects.length).toBe(before);
  });

  it('#30 DNS rebinding (TTL=0 flips to 169.254.169.254): one resolution, the first verified IP is pinned into connect() on port 443', async () => {
    let calls = 0;
    const rebinding: WebhookResolver = async () => {
      calls += 1;
      return [{ address: calls === 1 ? STUB_PUBLIC_IP : '169.254.169.254', family: 4 }];
    };
    stub.setHandler((_req, res) => {
      res.writeHead(200);
      res.end('ok');
    });
    const before = stub.connects.length;
    const r = await sendWebhook(
      { url: `https://${STUB_HOST}/hook`, eventId: EVENT_ID, rawBody: BODY, secrets: [SECRET_A] },
      { resolver: rebinding, connect: stub.connector }
    );
    expect(r.ok).toBe(true);
    expect(calls).toBe(1);
    expect(stub.connects.slice(before)).toEqual([{ host: STUB_PUBLIC_IP, port: 443, servername: STUB_HOST }]);
    expect(r.pinnedAddress).toBe(STUB_PUBLIC_IP);
    expect(stub.requests.at(-1)!.headers.host).toBe(STUB_HOST);
  });

  it('#31 signature binds Event-Id, method, path and body; a swapped X-IL-ERP-Event-Id header fails HMAC-SHA256', async () => {
    stub.setHandler((_req, res) => {
      res.writeHead(202);
      res.end();
    });
    const r = await sendWebhook(
      { url: `https://${STUB_HOST}/hooks/erp?src=kernel`, eventId: EVENT_ID, rawBody: BODY, secrets: [SECRET_A] },
      { resolver: fixedResolver(STUB_PUBLIC_IP), connect: stub.connector, nowSec: () => 1_800_000_000 }
    );
    expect(r).toMatchObject({ ok: true, httpStatus: 202 });
    const got = stub.requests.at(-1)!;
    expect(got.method).toBe('POST');
    const header = String(got.headers[SIGNATURE_HEADER.toLowerCase()]);
    const eventHeader = String(got.headers[EVENT_ID_HEADER.toLowerCase()]);
    expect(eventHeader).toBe(EVENT_ID);
    expect(got.headers['x-il-erp-timestamp']).toBeUndefined(); // no duplicate timestamp header
    const base = { header, canonicalPath: '/hooks/erp?src=kernel', rawBody: got.body, secret: SECRET_A, nowSec: 1_800_000_010 };
    expect(verifyWebhookSignature({ ...base, eventIdHeader: eventHeader })).toBe(true);
    expect(verifyWebhookSignature({ ...base, eventIdHeader: crypto.randomUUID() })).toBe(false);
    expect(verifyWebhookSignature({ ...base, eventIdHeader: eventHeader, canonicalPath: '/hooks/other' })).toBe(false);
    expect(verifyWebhookSignature({ ...base, eventIdHeader: eventHeader, rawBody: Buffer.from(BODY.replace('FINALIZED', 'CANCELLED')) })).toBe(false);
    expect(verifyWebhookSignature({ ...base, eventIdHeader: eventHeader, secret: SECRET_B })).toBe(false);
    // ±300 s replay window
    expect(verifyWebhookSignature({ ...base, eventIdHeader: eventHeader, nowSec: 1_800_000_301 })).toBe(false);
    expect(verifyWebhookSignature({ ...base, eventIdHeader: eventHeader, nowSec: 1_799_999_700 })).toBe(true);
  });

  it('#29 two-secret rotation: one header carries two v1= signatures; a receiver holding either secret verifies', async () => {
    stub.setHandler((_req, res) => {
      res.writeHead(200);
      res.end();
    });
    const r = await sendWebhook(
      { url: `https://${STUB_HOST}/hook`, eventId: EVENT_ID, rawBody: BODY, secrets: [SECRET_B, SECRET_A] },
      { resolver: fixedResolver(STUB_PUBLIC_IP), connect: stub.connector, nowSec: () => 1_800_000_000 }
    );
    expect(r.ok).toBe(true);
    const got = stub.requests.at(-1)!;
    const header = String(got.headers['x-il-erp-signature']);
    expect(parseSignatureHeader(header)!.v1).toHaveLength(2);
    expect(header).toMatch(/^t=1800000000,v1=[0-9a-f]{64},v1=[0-9a-f]{64}$/);
    for (const secret of [SECRET_A, SECRET_B]) {
      expect(verifyWebhookSignature({ header, eventIdHeader: EVENT_ID, canonicalPath: '/hook', rawBody: got.body, secret, nowSec: 1_800_000_000 })).toBe(true);
    }
    expect(verifyWebhookSignature({ header, eventIdHeader: EVENT_ID, canonicalPath: '/hook', rawBody: got.body, secret: Buffer.alloc(32, 0x33), nowSec: 1_800_000_000 })).toBe(false);
    expect(() => signWebhook([], { timestampSec: 1, eventId: EVENT_ID, canonicalPath: '/', rawBody: '' })).toThrow();
    expect(() => signWebhook([SECRET_A, SECRET_B, SECRET_A], { timestampSec: 1, eventId: EVENT_ID, canonicalPath: '/', rawBody: '' })).toThrow();
  });

  it('#30 redirects are never followed (302 to the metadata service is a failed delivery)', async () => {
    stub.setHandler((_req, res) => {
      res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/' });
      res.end();
    });
    const before = stub.requests.length;
    const r = await sendWebhook(
      { url: `https://${STUB_HOST}/hook`, eventId: EVENT_ID, rawBody: BODY, secrets: [SECRET_A] },
      { resolver: fixedResolver(STUB_PUBLIC_IP), connect: stub.connector }
    );
    expect(r).toMatchObject({ ok: false, error: 'REDIRECT_REFUSED', httpStatus: 302 });
    expect(stub.requests.length).toBe(before + 1);
  });

  it('reads at most 4 KB of a response; non-2xx is a failure; a silent receiver times out', async () => {
    stub.setHandler((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end(Buffer.alloc(200 * 1024, 0x41));
    });
    const big = await sendWebhook(
      { url: `https://${STUB_HOST}/hook`, eventId: EVENT_ID, rawBody: BODY, secrets: [SECRET_A] },
      { resolver: fixedResolver(STUB_PUBLIC_IP), connect: stub.connector }
    );
    expect(big.ok).toBe(true);
    expect(big.responseBytesRead).toBeLessThanOrEqual(MAX_RESPONSE_BYTES);

    stub.setHandler((_req, res) => {
      res.writeHead(500);
      res.end('boom');
    });
    const err = await sendWebhook(
      { url: `https://${STUB_HOST}/hook`, eventId: EVENT_ID, rawBody: BODY, secrets: [SECRET_A] },
      { resolver: fixedResolver(STUB_PUBLIC_IP), connect: stub.connector }
    );
    expect(err).toMatchObject({ ok: false, httpStatus: 500, error: 'HTTP_500' });

    stub.setHandler(() => {
      /* never answers */
    });
    const slow = await sendWebhook(
      { url: `https://${STUB_HOST}/hook`, eventId: EVENT_ID, rawBody: BODY, secrets: [SECRET_A] },
      { resolver: fixedResolver(STUB_PUBLIC_IP), connect: stub.connector, totalTimeoutMs: 300 }
    );
    expect(slow).toMatchObject({ ok: false, error: 'TIMEOUT_TOTAL' });
  });

  it('TLS is verified against the original host name (a certificate for another name is refused)', async () => {
    stub.setHandler((_req, res) => {
      res.writeHead(200);
      res.end();
    });
    const r = await sendWebhook(
      { url: 'https://other.synthetic.example/hook', eventId: EVENT_ID, rawBody: BODY, secrets: [SECRET_A] },
      { resolver: fixedResolver(STUB_PUBLIC_IP), connect: stub.connector }
    );
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(/^NETWORK_/);
    expect(stub.connects.at(-1)).toEqual({ host: STUB_PUBLIC_IP, port: 443, servername: 'other.synthetic.example' });
  });
});
