// Layer 6 integration lane I1 test helpers (request path). 100% synthetic data, documentation address ranges only
// (RFC 5737 TEST-NET-1/2/3). No network beyond the loopback REST servers the tests start themselves.
//   req()              raw HTTP request with an optional X-Forwarded-For header (the l5 http() helper has none)
//   httpIpalChange()   preview -> OWNER mint -> commit of a MANAGE_IP_ALLOWLIST change, over HTTP, from one address
//   lastContext()      the newest request_context row of a tenant (rows outlive their transaction: UNLOGGED, 1h)
//   tierOf()           the effective tier begin_request() gives a credential right now
import { randomUUID } from 'node:crypto';
import type { Pool } from 'pg';
import { type Credential, withRequest } from '../../src/layer5/gateway.js';
import { admin, type ConsoleSession, UA } from '../layer6/l6-harness.js';

export const OFFICE_CIDR = '203.0.113.0/24';   // TEST-NET-3
export const OFFICE_IP = '203.0.113.10';
export const OUTSIDE_IP = '198.51.100.77';     // TEST-NET-2
export const BRANCH_CIDR = '192.0.2.0/24';     // TEST-NET-1

export interface HttpOut {
  status: number;
  body: Record<string, unknown>;
}

export async function req(
  base: string,
  method: string,
  path: string,
  o: { bearer?: string; cookie?: string; body?: unknown; xff?: string } = {},
): Promise<HttpOut> {
  const headers: Record<string, string> = { 'user-agent': UA };
  if (o.bearer) headers.authorization = `Bearer ${o.bearer}`;
  if (o.cookie) headers.cookie = o.cookie;
  if (o.xff) headers['x-forwarded-for'] = o.xff;
  if (method === 'POST') headers['idempotency-key'] = randomUUID();
  let body: string | undefined;
  if (o.body !== undefined) {
    headers['content-type'] = 'application/json';
    body = JSON.stringify(o.body);
  }
  const r = await fetch(`${base}${path}`, { method, headers, body });
  const text = await r.text();
  return { status: r.status, body: text ? (JSON.parse(text) as Record<string, unknown>) : {} };
}

/** BOOKKEEPER previews, OWNER mints, BOOKKEEPER commits; every request arrives through the proxy from `xff`. */
export async function httpIpalChange(
  base: string,
  a: { requester: ConsoleSession; owner: ConsoleSession },
  change: Record<string, unknown>,
  xff: string,
): Promise<HttpOut> {
  const pv = await req(base, 'POST', '/v1/previews/ip-allowlist-change', { cookie: a.requester.cookie, body: { change }, xff });
  if (pv.status !== 201) return pv;
  const mint = await req(base, 'POST', '/v1/approvals/tokens', { cookie: a.owner.cookie, body: { preview_id: pv.body.preview_id }, xff });
  if (mint.status !== 201) return mint;
  return req(base, 'POST', '/v1/security/ip-allowlists/commit', {
    cookie: a.requester.cookie, body: { change, approval_token_id: mint.body.approval_token_id }, xff,
  });
}

export async function lastContext(db: string, tenantId: string): Promise<{ ip: string | null; src: string; channel: string }> {
  return admin(db, async (c) => (await c.query<{ ip: string | null; src: string; channel: string }>(
    `SELECT host(client_ip) ip, client_ip_source src, channel FROM ledger.request_context
      WHERE tenant_id = $1 ORDER BY created_at DESC, xid::text::bigint DESC LIMIT 1`, [tenantId])).rows[0]!);
}

export function tierOf(pool: Pool, cred: Credential, channel: 'REST' | 'CONSOLE'): Promise<string> {
  return withRequest(pool, cred, channel, {}, async (tx) => tx.ctx.effective_tier);
}

/** TEST DATABASE ONLY: a function that answers like a rate limiter (SQLSTATE L5429), for the 429 telemetry path. */
export const RATE_LIMITED_SQL = `
CREATE FUNCTION ledger._l6i1t_rate_limited() RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, ledger AS $$
BEGIN
  RAISE EXCEPTION 'RATE_LIMITED: synthetic limiter (test only)' USING ERRCODE = 'L5429';
END $$;
ALTER FUNCTION ledger._l6i1t_rate_limited() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._l6i1t_rate_limited() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger._l6i1t_rate_limited() TO il_erp_tier3_post;
`;
