// Minimal REST v1 for the AP-inbox pilot and AR payment matching (node:http, no framework). Every route maps to one manifest operation.
//   GET  /v1/ap-inbox                      ap_inbox_list         (?status=&limit=)
//   GET  /v1/ap-inbox/{id}                 ap_inbox_get
//   GET  /v1/grni/unbilled                 grni_unbilled         (?supplier_id=)
//   POST /v1/ap-inbox/{id}/match           ap_inbox_match        Idempotency-Key required
//   POST /v1/previews/{action}             ap_booking_preview    action = book-ap-inbox-invoice; dry_run -> 400
//   GET  /v1/previews/{id}                 preview_get
//   POST /v1/approvals/tokens              approval_mint         console session cookie only (DB refuses API keys)
//   POST /v1/ap-inbox/{id}/book            ap_booking_commit     Idempotency-Key required; dry_run -> 400
//   PUT  /v1/metadata/{type}/{id}          resource_metadata_put (16KB cap -> 413)
//   GET  /v1/ar/bank-credits               ar_bank_credits_list  (?limit=)
//   GET  /v1/ar/customers/{id}/open-items  ar_open_items
//   POST /v1/ar/bank-credits/{id}/match    ar_payment_match      Idempotency-Key required; dry_run -> 400
//   GET  /v1/ar/payment-matches/{id}       ar_payment_match_get
//   POST /v1/previews/match-ar-payment     ar_payment_preview    body {match_id}
//   POST /v1/ar/payment-matches/{id}/commit ar_payment_commit    Idempotency-Key required; dry_run -> 400
//   POST /v1/previews/pack-action          pack_action_preview   body {action_type, pack_code, settings?}
// Layer 6+ routes come from src/layer5/route-modules.ts (createRestServer merges them; ROUTES stays the Layer 5 set).
// AGENT keys never get past begin_request() on channel REST (403 CHANNEL_FORBIDDEN); body/query validation runs
// only after authentication, so a refused credential gets 401/403 whatever it sent.
// Client address (L6-ADJ-13): the socket peer. X-Forwarded-For is read ONLY when the peer is a configured trusted proxy
// (opts.trustedProxies, else env IL_ERP_TRUSTED_PROXY_CIDRS); then the rightmost hop outside the trusted proxies is the
// client. A spoofed X-Forwarded-For from any other peer is ignored. The address goes to begin_request() and is the
// console-session binding address.
import { randomUUID } from 'node:crypto';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { BlockList, isIP } from 'node:net';
import type { Pool } from 'pg';
import type { IdentityHttpHandler } from '../layer6/a-identity/http.js';
import { startSecurityEventDrainTimer } from '../layer6/c-security/security-events.js';
import { ProblemError, toProblemError } from './errors.js';
import { type Channel, type Credential, executeOperation, normalizeIp } from './gateway.js';
import { allOperations } from './operation-registry.js';
import { OPERATIONS } from './operations.js';
import { guardPool } from './pool-client-guard.js';
import { fromQuery, refuseDryRun, type Route, type RouteModule, UUID } from './route-kit.js';
import { ROUTE_MODULES } from './route-modules.js';

const MAX_BODY = 64 * 1024;
export const SESSION_COOKIE = '__Host-il_erp_session';
export type { Route } from './route-kit.js';

export const ROUTES: Route[] = [
  {
    method: 'GET', pattern: /^\/v1\/ap-inbox$/, op: OPERATIONS.ap_inbox_list,
    input: (_p, q) => fromQuery(q, ['status', 'limit'], ['limit']),
  },
  {
    method: 'GET', pattern: new RegExp(`^/v1/ap-inbox/(${UUID})$`), op: OPERATIONS.ap_inbox_get,
    input: (p, q) => ({ ...fromQuery(q, []), inbox_id: p[0] }),
  },
  {
    method: 'GET', pattern: /^\/v1\/grni\/unbilled$/, op: OPERATIONS.grni_unbilled,
    input: (_p, q) => fromQuery(q, ['supplier_id']),
  },
  {
    method: 'POST', pattern: new RegExp(`^/v1/ap-inbox/(${UUID})/match$`), op: OPERATIONS.ap_inbox_match,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, inbox_id: p[0] }),
  },
  {
    method: 'POST', pattern: /^\/v1\/previews\/(book-ap-inbox-invoice)$/, op: OPERATIONS.ap_booking_preview, status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'GET', pattern: new RegExp(`^/v1/previews/(${UUID})$`), op: OPERATIONS.preview_get,
    input: (p, q) => ({ ...fromQuery(q, []), preview_id: p[0] }),
  },
  {
    method: 'POST', pattern: /^\/v1\/approvals\/tokens$/, op: OPERATIONS.approval_mint, status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST', pattern: new RegExp(`^/v1/ap-inbox/(${UUID})/book$`), op: OPERATIONS.ap_booking_commit,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, inbox_id: p[0] }),
  },
  {
    method: 'GET', pattern: /^\/v1\/ar\/bank-credits$/, op: OPERATIONS.ar_bank_credits_list,
    input: (_p, q) => fromQuery(q, ['limit'], ['limit']),
  },
  {
    method: 'GET', pattern: new RegExp(`^/v1/ar/customers/(${UUID})/open-items$`), op: OPERATIONS.ar_open_items,
    input: (p, q) => ({ ...fromQuery(q, []), customer_id: p[0] }),
  },
  {
    method: 'POST', pattern: new RegExp(`^/v1/ar/bank-credits/(${UUID})/match$`), op: OPERATIONS.ar_payment_match,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, bank_feed_tx_id: p[0] }),
  },
  {
    method: 'GET', pattern: new RegExp(`^/v1/ar/payment-matches/(${UUID})$`), op: OPERATIONS.ar_payment_match_get,
    input: (p, q) => ({ ...fromQuery(q, []), match_id: p[0] }),
  },
  {
    method: 'POST', pattern: /^\/v1\/previews\/(match-ar-payment)$/, op: OPERATIONS.ar_payment_preview, status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST', pattern: new RegExp(`^/v1/ar/payment-matches/(${UUID})/commit$`), op: OPERATIONS.ar_payment_commit,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, match_id: p[0] }),
  },
  {
    method: 'POST', pattern: /^\/v1\/previews\/(pack-action)$/, op: OPERATIONS.pack_action_preview, status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'PUT', pattern: new RegExp(`^/v1/metadata/(document|ap_inbox_invoice)/(${UUID})$`), op: OPERATIONS.resource_metadata_put,
    input: (p, q, b) => (refuseDryRun(q, b), { resource_type: p[0], resource_id: p[1], metadata: b }),
  },
];

/** Trusted proxy list: CIDRs ('192.0.2.0/24', '2001:db8::/32') or single addresses. Throws on a malformed entry. */
export function trustedProxyList(entries: readonly string[]): BlockList {
  const list = new BlockList();
  for (const raw of entries) {
    const e = raw.trim();
    if (!e) continue;
    const [addr, bits, extra] = e.split('/');
    const ip = normalizeIp(addr);
    const family = isIP(ip) === 6 ? 'ipv6' : 'ipv4';
    if (extra !== undefined) throw new Error(`bad trusted proxy entry ${e}`);
    if (bits === undefined) {
      list.addAddress(ip, family);
    } else {
      const prefix = Number(bits);
      if (!/^\d{1,3}$/.test(bits) || prefix > (family === 'ipv6' ? 128 : 32)) throw new Error(`bad trusted proxy entry ${e}`);
      list.addSubnet(ip, prefix, family);
    }
  }
  return list;
}

const trusts = (list: BlockList, ip: string) => list.check(ip, isIP(ip) === 6 ? 'ipv6' : 'ipv4');

/** The client address of a request: the peer, or (only behind a trusted proxy) the rightmost untrusted X-Forwarded-For hop. */
export function clientAddressOf(req: IncomingMessage, trusted: BlockList | null): string {
  const peer = normalizeIp(req.socket.remoteAddress);
  if (!trusted || !trusts(trusted, peer)) return peer;
  const raw = req.headers['x-forwarded-for'];
  const hops = (Array.isArray(raw) ? raw.join(',') : (raw ?? '')).split(',').map((h) => h.trim()).filter(Boolean);
  let client = peer;
  for (let i = hops.length - 1; i >= 0; i--) {
    client = normalizeIp(hops[i]);
    if (!trusts(trusted, client)) break;
  }
  return client;
}

/**
 * The request target as a URL (BH-117). A target that the WHATWG parser refuses (for example 'GET //[::1' or an
 * absolute-form target with a port above 65535) is malformed client input: 400 BAD_REQUEST_TARGET, never 500.
 */
export function requestUrl(req: IncomingMessage): URL {
  try {
    return new URL(req.url ?? '/', 'http://gateway.invalid');
  } catch {
    throw new ProblemError(400, 'BAD_REQUEST_TARGET', 'the request target is not a valid path');
  }
}

function credentialOf(req: IncomingMessage, clientIp: string): { cred: Credential; channel: Channel } {
  const auth = req.headers.authorization;
  if (auth) {
    const m = /^Bearer (\S+)$/.exec(auth);
    if (!m) throw new ProblemError(401, 'AUTH_INVALID', 'expected Authorization: Bearer <api key>');
    return { cred: { kind: 'API_KEY', bearer: m[1]! }, channel: 'REST' };
  }
  const cookie = (req.headers.cookie ?? '')
    .split(';')
    .map((c) => c.trim())
    .find((c) => c.startsWith(`${SESSION_COOKIE}=`));
  if (cookie) {
    return {
      cred: {
        kind: 'CONSOLE_SESSION',
        sessionToken: cookie.slice(SESSION_COOKIE.length + 1),
        ip: clientIp,
        userAgent: req.headers['user-agent'] ?? '',
      },
      channel: 'CONSOLE',
    };
  }
  throw new ProblemError(401, 'AUTH_REQUIRED', 'send an API key or a console session');
}

/** Reads the body with the size cap (transport level, before auth). Parsing is deferred until after authentication. */
async function readBody(req: IncomingMessage): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const c of req) {
    size += (c as Buffer).length;
    if (size > MAX_BODY) throw new ProblemError(413, 'PAYLOAD_TOO_LARGE', `request bodies are capped at ${MAX_BODY} bytes`);
    chunks.push(c as Buffer);
  }
  return Buffer.concat(chunks);
}

function parseJson(raw: Buffer, contentType: string | undefined): Record<string, unknown> {
  if (raw.length === 0) return {};
  if (!/^application\/json\b/i.test(contentType ?? '')) {
    throw new ProblemError(415, 'UNSUPPORTED_MEDIA_TYPE', 'send application/json');
  }
  let v: unknown;
  try {
    v = JSON.parse(raw.toString('utf8'));
  } catch {
    throw new ProblemError(400, 'MALFORMED_JSON', 'body is not valid JSON');
  }
  if (!v || typeof v !== 'object' || Array.isArray(v)) throw new ProblemError(400, 'VALIDATION_FAILED', 'body must be an object');
  return v as Record<string, unknown>;
}

function send(res: ServerResponse, status: number, body: unknown, problem = false, headers: Record<string, string> = {}) {
  const text = JSON.stringify(body);
  res.writeHead(status, {
    'content-type': problem ? 'application/problem+json' : 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    ...headers,
  });
  res.end(text);
}

/** Base ROUTES + every module's routes. Throws on a duplicate operation or an identical (method, pattern) pair. */
export function routesWithModules(modules: readonly RouteModule[]): Route[] {
  allOperations(modules);
  const all = [...ROUTES, ...modules.flatMap((m) => m.routes)];
  const seen = new Set<string>();
  for (const r of all) {
    const k = `${r.method} ${r.pattern.source}`;
    if (seen.has(k)) throw new Error(`duplicate REST route ${k}`);
    seen.add(k);
  }
  return all;
}

export interface RestServerOptions {
  pool: Pool;
  modules?: readonly RouteModule[];
  /** proxies whose X-Forwarded-For is believed. Default: env IL_ERP_TRUSTED_PROXY_CIDRS (comma-separated), else none. */
  trustedProxies?: readonly string[];
  /** periodic drain of staged security events (ms); 0 turns it off. Default 5000. */
  securityDrainIntervalMs?: number;
  /**
   * Identity flows that need gateway-side secrets (login, invitation accept, recovery start, step-up, factor enrolment,
   * recovery codes): createIdentityHttpHandler() from src/layer6/a-identity/http.ts. Its paths are answered before the
   * manifest routes; without it they are 404.
   */
  identity?: IdentityHttpHandler;
}

export function createRestServer(opts: RestServerOptions): Server {
  // BH-90 (C-07): the database may end an idle pooled connection (restart, failover, pg_terminate_backend); pg-pool then
  // emits 'error' on the Pool, and with no listener the process ends. The listener logs it; the pool drops the client.
  guardPool(opts.pool, 'rest');
  const routes = routesWithModules(opts.modules ?? ROUTE_MODULES);
  const proxies = opts.trustedProxies ?? (process.env.IL_ERP_TRUSTED_PROXY_CIDRS ?? '').split(',');
  const trusted = proxies.some((p) => p.trim()) ? trustedProxyList(proxies) : null;
  const server = createServer((req, res) => {
    const requestId = randomUUID();
    void (async () => {
      try {
        const url = requestUrl(req);
        if (opts.identity && (await opts.identity(req, res, url.pathname, clientAddressOf(req, trusted), requestId))) return;
        const route = routes.find((r) => r.method === req.method && r.pattern.test(url.pathname));
        if (!route) {
          const pathKnown = routes.some((r) => r.pattern.test(url.pathname));
          throw new ProblemError(pathKnown ? 405 : 404, pathKnown ? 'METHOD_NOT_ALLOWED' : 'NOT_FOUND', 'no such route');
        }
        const clientIp = clientAddressOf(req, trusted);
        const { cred, channel } = credentialOf(req, clientIp);
        const raw = req.method === 'GET' ? Buffer.alloc(0) : await readBody(req);
        const params = route.pattern.exec(url.pathname)!.slice(1);
        // evaluated inside the request transaction, after authentication and the channel check
        const input = () => route.input(params, url.searchParams, parseJson(raw, req.headers['content-type']));
        const idemKey = req.headers['idempotency-key'];
        const out = await executeOperation(
          opts.pool,
          cred,
          channel,
          { requestId, clientIp, method: req.method },
          route.op,
          input,
          route.op.write ? { key: typeof idemKey === 'string' ? idemKey : undefined, method: 'POST', path: url.pathname } : null,
          route.status ?? 200,
        );
        send(res, out.status, out.body, false, out.replayed ? { 'idempotent-replayed': 'true' } : {});
      } catch (e) {
        const p = toProblemError(e);
        send(res, p.status, p.toProblem(`urn:il-erp:request:${requestId}`), true);
      }
    })();
  });
  const stopDrain = startSecurityEventDrainTimer(opts.pool, opts.securityDrainIntervalMs ?? 5_000);
  server.on('close', stopDrain);
  return server;
}
