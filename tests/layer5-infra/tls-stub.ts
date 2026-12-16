// Local HTTPS stub for the webhook sender tests. A throwaway self-signed certificate for a
// synthetic host name is generated into a temp directory outside the repo and removed on close.
// No external network is ever touched: the sender's TLS connector is redirected to 127.0.0.1.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import https from 'node:https';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import type { TlsConnector } from '../../src/layer5/webhooks/sender.js';

export const STUB_HOST = 'hooks.synthetic.example';
/** Not in any bogon range and never dialled: the connector maps it to the local stub. */
export const STUB_PUBLIC_IP = '100.128.0.1';

export interface StubRequest {
  method: string;
  url: string;
  headers: IncomingMessage['headers'];
  body: Buffer;
}

export interface TlsStub {
  port: number;
  ca: Buffer;
  requests: StubRequest[];
  connects: Array<{ host: string; port: number; servername: string }>;
  connector: TlsConnector;
  setHandler(h: (req: StubRequest, res: ServerResponse) => void): void;
  close(): Promise<void>;
}

export async function startTlsStub(): Promise<TlsStub> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'l5i-tls-'));
  const key = path.join(dir, 'key.pem');
  const cert = path.join(dir, 'cert.pem');
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', cert, '-days', '1',
    '-subj', `/CN=${STUB_HOST}`, '-addext', `subjectAltName=DNS:${STUB_HOST}`,
  ], { stdio: 'ignore' });
  const ca = fs.readFileSync(cert);
  const requests: StubRequest[] = [];
  const connects: TlsStub['connects'] = [];
  let handler: (req: StubRequest, res: ServerResponse) => void = (_r, res) => {
    res.writeHead(204);
    res.end();
  };
  const server = https.createServer({ key: fs.readFileSync(key), cert: ca }, (req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const r: StubRequest = { method: req.method ?? '', url: req.url ?? '', headers: req.headers, body: Buffer.concat(chunks) };
      requests.push(r);
      handler(r, res);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as AddressInfo).port;
  const connector: TlsConnector = (opts) => {
    connects.push({ host: opts.host, port: opts.port, servername: opts.servername });
    // same TLS options (SNI, TLS >= 1.2, verification) — only the TCP target is the local stub
    return tls.connect({ ...opts, host: '127.0.0.1', port, ca });
  };
  return {
    port,
    ca,
    requests,
    connects,
    connector,
    setHandler(h) {
      handler = h;
    },
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => {
          fs.rmSync(dir, { recursive: true, force: true });
          resolve();
        });
      }),
  };
}
