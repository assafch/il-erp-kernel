// Helpers for the console lane tests (tests/layer5-console). Synthetic data only.
import { randomUUID } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Pool } from 'pg';
import { createConsoleServer } from '../../apps/console/src/server.js';
import { adminDbUrl } from '../ring4/db-harness.js';
import { adminTx } from '../ring4/pack-a-harness.js';
import { connectAgent, createUser, inboxInvoice, type L5Fixture, receiveGoods, UA } from '../layer5/l5-harness.js';

export interface Web {
  base: string;
  server: Server;
  close: () => Promise<void>;
}

export async function startConsole(pool: Pool, db: string, devLogin: boolean, devLoginTenant: string | null = null): Promise<Web> {
  const server = createConsoleServer({ pool, adminUrl: adminDbUrl(db), devLogin, devLoginTenant });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return { base, server, close: () => new Promise<void>((r) => server.close(() => r())) };
}

export interface Resp {
  status: number;
  text: string;
  headers: Headers;
}

export async function get(base: string, path: string, o: { cookie?: string; bearer?: string } = {}): Promise<Resp> {
  const headers: Record<string, string> = { 'user-agent': UA };
  if (o.cookie) headers.cookie = o.cookie;
  if (o.bearer) headers.authorization = `Bearer ${o.bearer}`;
  const r = await fetch(`${base}${path}`, { headers, redirect: 'manual' });
  return { status: r.status, text: await r.text(), headers: r.headers };
}

export async function post(
  base: string,
  path: string,
  form: Record<string, string>,
  o: { cookie?: string; bearer?: string; origin?: string | null } = {},
): Promise<Resp> {
  const headers: Record<string, string> = { 'user-agent': UA, 'content-type': 'application/x-www-form-urlencoded' };
  if (o.origin !== null) headers.origin = o.origin ?? base;
  if (o.cookie) headers.cookie = o.cookie;
  if (o.bearer) headers.authorization = `Bearer ${o.bearer}`;
  const r = await fetch(`${base}${path}`, { method: 'POST', headers, body: new URLSearchParams(form).toString(), redirect: 'manual' });
  return { status: r.status, text: await r.text(), headers: r.headers };
}

/** Logs in through the DEV stand-in; returns the cookie pair and the raw Set-Cookie header. */
export async function devLogin(base: string, userId: string, mfa: 'WEBAUTHN' | 'TOTP' = 'WEBAUTHN', cookie?: string) {
  const r = await post(base, '/login/dev', { user_id: userId, mfa }, { cookie });
  if (r.status !== 303) throw new Error(`dev login failed: ${r.status} ${r.text.slice(0, 300)}`);
  const setCookie = r.headers.getSetCookie()[0]!;
  return { setCookie, cookie: setCookie.split(';')[0]! };
}

export function csrfOf(html: string): string {
  const m = /name="csrf" value="([^"]+)"/.exec(html);
  if (!m) throw new Error('no csrf field on page');
  return m[1]!;
}

/** GRN 600 + inbox invoice + agent match + agent preview -> a PENDING preview requested by the key's user. */
export async function readyPreview(db: string, A: L5Fixture, pool: Pool, bearer: string) {
  const gr = await receiveGoods(db, A, 10, 10_000, '2026-06-10', true);
  const inbox = await inboxInvoice(db, A, { net: 100_000, vat: 18_000 });
  const agent = await connectAgent(pool, bearer);
  const m = await agent.call('ap_inbox_match', { inbox_id: inbox, grn_document_id: gr.docId, idempotency_key: randomUUID() });
  if (!m.ok || m.body.status !== 'READY_TO_BOOK') throw new Error(`match: ${JSON.stringify(m.body)}`);
  const pv = await agent.call('ap_booking_preview', { inbox_id: inbox });
  if (!pv.ok) throw new Error(`preview: ${JSON.stringify(pv.body)}`);
  return { agent, inbox, documentId: m.body.document_id as string, previewId: pv.body.preview_id as string, sha: pv.body.payload_sha256 as string };
}

export async function addCpa(db: string, A: L5Fixture, scopes: string[] | null, o: { expired?: boolean } = {}): Promise<string> {
  const userId = await createUser(db, A, 'CPA_AUDITOR', 'cpa');
  if (scopes) {
    await adminTx(db, A.tenantId, (c) =>
      c.query(
        `INSERT INTO ledger.cpa_engagements (tenant_id, user_id, engagement_ref, starts_at, ends_at, allowed_scopes, granted_by)
         VALUES ($1, $2, $3, now() - interval '30 days', now() + ($5::text)::interval, $4, $6)`,
        [A.tenantId, userId, `SYN-ENG-${userId.slice(0, 8)}`, scopes, o.expired ? '-1 day' : '30 days', A.ownerId],
      ));
  }
  return userId;
}
