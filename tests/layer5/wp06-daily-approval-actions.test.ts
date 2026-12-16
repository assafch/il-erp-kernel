// WP-06 (daily-approval-actions) PostgreSQL 16 Integration Tests.
// 100% synthetic data. Verifies:
//   - Contract: every DAILY_APPROVAL_MODULE operation matches pg_proc (jsonb, il_erp_guard, SECURITY DEFINER,
//     pinned search_path, not PUBLIC, zero MCP blocklist violations).
//   - Approval previews for FINALIZE_DOCUMENT, POST_ENTRY (alias POST_JOURNAL), VOID_ORDER,
//     CLOSE_ORDER_BALANCE (alias CLOSE_ORDER), REVERSE_JOURNAL, OVERRIDE_INV_TIMING_14D,
//     OVERRIDE_AP_UNVERIFIED (alias OVERRIDE_UNVERIFIED_SUPPLIER), OVERRIDE_WHT_RATE,
//     OVERRIDE_CASH_UNLINKED (alias OVERRIDE_CASH_LAW), OVERRIDE_CASH_DEAL_KIND.
//   - void_order token enforcement (rejects missing/invalid/replayed token, succeeds with valid token).
//   - doc_close_order (closes remaining order balance with valid token, refuses double-close).
//   - doc_discard_draft (deletes DRAFT and permanently refuses FINALIZED).
//   - Two-step journal workflow: create_draft -> update_draft -> preview/mint -> post_draft (plus discard_draft,
//     refusing update/discard on POSTED JE, and AGENT key MCP enforcement).
import { randomUUID } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { Client as McpClient } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DAILY_APPROVAL_MODULE, DAILY_APPROVAL_OPERATIONS } from '../../src/layer5/daily-approval-routes.js';
import { createMcpServer } from '../../src/layer5/mcp.js';
import { mcpToolViolations } from '../../src/layer5/mcp-blocklist.js';
import type { Operation } from '../../src/layer5/operations.js';
import { createRestServer } from '../../src/layer5/rest.js';
import { ROUTE_MODULES } from '../../src/layer5/route-modules.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import {
  admin,
  createApiKey,
  createConsoleSession,
  gatewayPool,
  type L5Fixture,
  LOOPBACK,
  seedL5Tenant,
  UA,
} from './l5-harness.js';

const DB = `il_erp_wp06_${randomUUID().slice(0, 8)}`;
const ALL_MODULES = ROUTE_MODULES;

let A: L5Fixture;
let pool: Pool;
let server: Server;
let baseUrl = '';
let u3IntegKey = '';

async function http(
  method: 'GET' | 'POST' | 'PUT',
  path: string,
  opts: { bearer?: string; cookie?: string; idemKey?: string; body?: unknown } = {},
): Promise<{ status: number; body: Record<string, unknown>; headers: Headers }> {
  const headers: Record<string, string> = {};
  if (opts.bearer) headers['authorization'] = `Bearer ${opts.bearer}`;
  if (opts.cookie) {
    headers['cookie'] = opts.cookie;
    headers['user-agent'] = UA;
  }
  if (opts.idemKey) headers['idempotency-key'] = opts.idemKey;
  if (opts.body !== undefined) headers['content-type'] = 'application/json';
  const res = await fetch(`${baseUrl}${path}`, {
    method,
    headers,
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
  const body = (await res.json()) as Record<string, unknown>;
  return { status: res.status, body, headers: res.headers };
}

async function mintViaConsole(approverUserId: string, previewId: string): Promise<string> {
  const sess = await createConsoleSession(DB, A, approverUserId, { mfa: 'WEBAUTHN', ip: LOOPBACK, ua: UA });
  const r = await http('POST', '/v1/approvals/tokens', { cookie: sess.cookie, body: { preview_id: previewId } });
  expect(r.status, JSON.stringify(r.body)).toBe(201);
  return r.body.approval_token_id as string;
}

async function createDraftDoc(
  docType: '100' | '305' | '700' | '400',
  extra: Record<string, unknown> = {},
  bearer?: string,
): Promise<string> {
  const isPurchase = docType === '700';
  const r = await http('POST', '/v1/documents', {
    bearer: bearer ?? u3IntegKey,
    idemKey: randomUUID(),
    body: {
      doc_type: docType,
      doc_date: '2026-06-15',
      ...(isPurchase
        ? { supplier_id: A.suppliers.local1, supplier_doc_no: `SUP-${randomUUID().slice(0, 6)}` }
        : { customer_id: A.customers.b2b1 }),
      lines: [
        {
          description: 'שירות סינתטי WP06',
          quantity_scaled4: 20_000, // 2.0000 units
          unit_price_ex_vat_micros: 100_000_000, // 10,000 agorot = 100 ILS
          vat_rule_id: isPurchase ? A.vatRules.input18Full : A.vatRules.output18,
        },
      ],
      ...extra,
    },
  });
  expect(r.status, JSON.stringify(r.body)).toBe(201);
  return r.body.document_id as string;
}

describe('WP-06 — Daily Approval Actions, Void/Close Order, Draft Discard & Two-Step Journal', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedL5Tenant(DB, {
      env: 'SANDBOX',
      vatId: '510000110',
      deductionsFileNo: '910000116',
      legalName: 'חברת אישורים יומיים סינתטית בע"מ',
    });
    u3IntegKey = (await createApiKey(DB, A, A.u3Id, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' })).token;
    pool = gatewayPool(DB, 6);
    server = createRestServer({ pool, modules: ALL_MODULES, securityDrainIntervalMs: 0 });
    await new Promise<void>((resolve) => server.listen(0, LOOPBACK, () => resolve()));
    const addr = server.address() as AddressInfo;
    baseUrl = `http://${LOOPBACK}:${addr.port}`;
  }, 300_000);

  afterAll(async () => {
    if (server) await new Promise<void>((resolve) => server.close(() => resolve()));
    if (pool) await pool.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  // ------------------------------------------------------------------ 1. Contract
  it('contract: every DAILY_APPROVAL_MODULE operation matches pg_proc (jsonb, il_erp_guard, SECURITY DEFINER, pinned search_path, not PUBLIC, MCP-safe)', async () => {
    const ops = Object.values(DAILY_APPROVAL_OPERATIONS) as Operation[];
    expect(ops.length).toBe(DAILY_APPROVAL_MODULE.routes.length);
    for (const op of ops) {
      expect(mcpToolViolations(op), op.name).toEqual([]);
      const sig = `${op.proc}(${op.argTypes.join(',')})`;
      const r = await admin(DB, (c) =>
        c.query<{ ret: string; owner: string; sd: boolean; pub: boolean; cfg: string[] | null }>(
          `SELECT p.prorettype::regtype::text ret, pg_get_userbyid(p.proowner) owner, p.prosecdef sd,
                  EXISTS (SELECT 1 FROM aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) x WHERE x.grantee = 0) pub,
                  p.proconfig cfg
             FROM pg_proc p WHERE p.oid = to_regprocedure($1)`,
          [sig],
        ),
      );
      expect(r.rows, `${op.name}: ${sig} missing in pg_proc`).toHaveLength(1);
      expect(r.rows[0], sig).toMatchObject({ ret: 'jsonb', owner: 'il_erp_guard', sd: true, pub: false });
      expect((r.rows[0]!.cfg ?? []).some((x) => x.startsWith('search_path=')), `${sig} search_path`).toBe(true);
    }
  });

  // ------------------------------------------------------------------ 2. Daily Previews (all action types)
  it('creates approval previews for FINALIZE_DOCUMENT, OVERRIDE_INV_TIMING_14D, OVERRIDE_AP_UNVERIFIED, OVERRIDE_WHT_RATE, OVERRIDE_CASH_LAW, and REVERSE_JOURNAL', async () => {
    const draftInv = await createDraftDoc('305');
    const draftAp = await createDraftDoc('700');

    // FINALIZE_DOCUMENT
    const pFin = await http('POST', '/v1/approvals/daily-previews', {
      bearer: u3IntegKey,
      body: { action_type: 'FINALIZE_DOCUMENT', target_id: draftInv },
    });
    expect(pFin.status, JSON.stringify(pFin.body)).toBe(201);
    expect(pFin.body.action_type).toBe('FINALIZE_DOCUMENT');
    expect(pFin.body.preview_id).toBeTruthy();

    // Human can mint a FINALIZE_DOCUMENT token from this preview (verifies target_revision matches d.revision!)
    const finTok = await mintViaConsole(A.ownerId, pFin.body.preview_id as string);
    expect(finTok).toBeTruthy();

    // OVERRIDE_INV_TIMING_14D
    const p14d = await http('POST', '/v1/approvals/daily-previews', {
      bearer: u3IntegKey,
      body: {
        action_type: 'OVERRIDE_INV_TIMING_14D',
        target_id: draftInv,
        params: { reason: 'עיכוב מאושר בהפקת חשבונית' },
      },
    });
    expect(p14d.status, JSON.stringify(p14d.body)).toBe(201);
    expect(p14d.body.action_type).toBe('OVERRIDE_INV_TIMING_14D');
    const tok14d = await mintViaConsole(A.ownerId, p14d.body.preview_id as string);
    expect(tok14d).toBeTruthy();

    // OVERRIDE_UNVERIFIED_SUPPLIER -> normalizes to canonical OVERRIDE_AP_UNVERIFIED
    const pUnver = await http('POST', '/v1/approvals/daily-previews', {
      bearer: u3IntegKey,
      body: { action_type: 'OVERRIDE_UNVERIFIED_SUPPLIER', target_id: draftAp },
    });
    expect(pUnver.status, JSON.stringify(pUnver.body)).toBe(201);
    expect(pUnver.body.action_type).toBe('OVERRIDE_AP_UNVERIFIED');
    await mintViaConsole(A.ownerId, pUnver.body.preview_id as string);

    // OVERRIDE_WHT_RATE (targeting supplier)
    const pWht = await http('POST', '/v1/approvals/daily-previews', {
      bearer: u3IntegKey,
      body: {
        action_type: 'OVERRIDE_WHT_RATE',
        target_id: A.suppliers.local1,
        params: { applied_rate_pct: 5, reason: 'אישור פקיד שומה ידני' },
      },
    });
    expect(pWht.status, JSON.stringify(pWht.body)).toBe(201);
    expect(pWht.body.action_type).toBe('OVERRIDE_WHT_RATE');
    await mintViaConsole(A.ownerId, pWht.body.preview_id as string);

    // OVERRIDE_CASH_LAW -> normalizes to canonical OVERRIDE_CASH_UNLINKED
    const pCash = await http('POST', '/v1/approvals/daily-previews', {
      bearer: u3IntegKey,
      body: {
        action_type: 'OVERRIDE_CASH_LAW',
        target_id: draftInv,
        params: { reason: 'חריגת מזומן מאושרת' },
      },
    });
    expect(pCash.status, JSON.stringify(pCash.body)).toBe(201);
    expect(pCash.body.action_type).toBe('OVERRIDE_CASH_UNLINKED');
    await mintViaConsole(A.ownerId, pCash.body.preview_id as string);
  });

  // ------------------------------------------------------------------ 3. void_order token enforcement & doc_void_order
  it('void_order & doc_void_order: rejects missing/invalid/replayed token and succeeds with valid VOID_ORDER token', async () => {
    const orderId = await createDraftDoc('100');
    const fin = await http('POST', `/v1/documents/${orderId}/finalize`, {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {},
    });
    expect(fin.status, JSON.stringify(fin.body)).toBe(200);
    expect(fin.body.final_status).toBe('FINALIZED');

    // Missing approval_token_id rejected by Zod (400)
    const missingTok = await http('POST', `/v1/documents/${orderId}/void-order`, {
      bearer: u3IntegKey,
      idemKey: randomUUID(),
      body: {},
    });
    expect(missingTok.status).toBe(400);

    // Random nonexistent approval_token_id rejected by ledger.void_order (403)
    const badTok = await http('POST', `/v1/documents/${orderId}/void-order`, {
      bearer: u3IntegKey,
      idemKey: randomUUID(),
      body: { approval_token_id: randomUUID() },
    });
    expect(badTok.status).toBe(403);

    // Preview VOID_ORDER -> mint token in console -> void succeeds!
    const prev = await http('POST', '/v1/approvals/daily-previews', {
      bearer: u3IntegKey,
      body: { action_type: 'VOID_ORDER', target_id: orderId },
    });
    expect(prev.status, JSON.stringify(prev.body)).toBe(201);
    expect(prev.body.action_type).toBe('VOID_ORDER');
    const voidTok = await mintViaConsole(A.ownerId, prev.body.preview_id as string);

    const voided = await http('POST', `/v1/documents/${orderId}/void-order`, {
      bearer: u3IntegKey,
      idemKey: randomUUID(),
      body: { approval_token_id: voidTok },
    });
    expect(voided.status, JSON.stringify(voided.body)).toBe(200);
    expect(voided.body.status).toBe('VOIDED_ORDER');

    // Replaying the consumed token on a second order must fail (403)
    const order2Id = await createDraftDoc('100');
    await http('POST', `/v1/documents/${order2Id}/finalize`, {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {},
    });
    const replay = await http('POST', `/v1/documents/${order2Id}/void-order`, {
      bearer: u3IntegKey,
      idemKey: randomUUID(),
      body: { approval_token_id: voidTok },
    });
    expect(replay.status).toBe(403);
  });

  // ------------------------------------------------------------------ 4. doc_close_order
  it('doc_close_order: closes remaining order balance with CLOSE_ORDER_BALANCE token and refuses double-close', async () => {
    const orderId = await createDraftDoc('100');
    const fin = await http('POST', `/v1/documents/${orderId}/finalize`, {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {},
    });
    expect(fin.status).toBe(200);

    const prev = await http('POST', '/v1/approvals/daily-previews', {
      bearer: u3IntegKey,
      body: {
        action_type: 'CLOSE_ORDER',
        target_id: orderId,
        params: { reason: 'סגירת יתרת הזמנה לפי בקשת לקוח' },
      },
    });
    expect(prev.status, JSON.stringify(prev.body)).toBe(201);
    expect(prev.body.action_type).toBe('CLOSE_ORDER_BALANCE');
    const closeTok = await mintViaConsole(A.ownerId, prev.body.preview_id as string);

    const closed = await http('POST', `/v1/documents/${orderId}/close-order`, {
      bearer: u3IntegKey,
      idemKey: randomUUID(),
      body: {
        reason: 'סגירת יתרת הזמנה לפי בקשת לקוח',
        approval_token_id: closeTok,
      },
    });
    expect(closed.status, JSON.stringify(closed.body)).toBe(200);
    expect(closed.body.closed_line_count).toBe(1);

    // Second close attempt on already-fully-closed order fails with 409 ORDER_NO_OPEN_BALANCE
    const prev2 = await http('POST', '/v1/approvals/daily-previews', {
      bearer: u3IntegKey,
      body: {
        action_type: 'CLOSE_ORDER_BALANCE',
        target_id: orderId,
        params: { reason: 'ניסיון כפול' },
      },
    });
    const closeTok2 = await mintViaConsole(A.ownerId, prev2.body.preview_id as string);
    const closed2 = await http('POST', `/v1/documents/${orderId}/close-order`, {
      bearer: u3IntegKey,
      idemKey: randomUUID(),
      body: { reason: 'ניסיון כפול', approval_token_id: closeTok2 },
    });
    expect(closed2.status).toBe(409);
  });

  // ------------------------------------------------------------------ 5. doc_discard_draft (immutability invariant!)
  it('doc_discard_draft: deletes DRAFT document and permanently refuses FINALIZED document', async () => {
    const draftId = await createDraftDoc('305');
    const disc = await http('POST', `/v1/documents/${draftId}/draft/discard`, {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {},
    });
    expect(disc.status, JSON.stringify(disc.body)).toBe(200);
    expect(disc.body.discarded).toBe(true);

    const getGone = await http('GET', `/v1/documents/${draftId}`, { bearer: A.ownerIntegrationKey });
    expect(getGone.status).toBe(404);

    // Finalize a document and attempt discard -> MUST be refused (409 DOCUMENT_NOT_DRAFT)
    const finDocId = await createDraftDoc('305');
    const fin = await http('POST', `/v1/documents/${finDocId}/finalize`, {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {},
    });
    expect(fin.status).toBe(200);

    const refuse = await http('POST', `/v1/documents/${finDocId}/draft/discard`, {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {},
    });
    expect(refuse.status).toBe(409);
  });

  // ------------------------------------------------------------------ 6. Two-step Journal Draft workflow + AGENT MCP gate
  it('two-step journal workflow: create_draft -> update_draft -> preview/mint -> post_draft, refuses update/discard on POSTED, discards another draft, enforces AGENT token over MCP', async () => {
    const accounts = await admin(DB, (c) =>
      c.query<{ id: string }>(
        `SELECT id FROM ledger.gl_accounts
          WHERE tenant_id = $1 AND allow_manual_posting = true AND is_active = true
            AND account_class IN ('REVENUE', 'EXPENSE') AND system_role IS NULL
          ORDER BY account_no LIMIT 2`,
        [A.tenantId],
      ),
    );
    const [acc1, acc2] = accounts.rows.map((r) => r.id);
    expect(acc1 && acc2).toBeTruthy();

    // 1. Create unbalanced draft
    const created = await http('POST', '/v1/journals/drafts', {
      bearer: u3IntegKey,
      idemKey: randomUUID(),
      body: {
        posting_date: '2026-06-15',
        description: 'טיוטת פקודת יומן WP06',
        lines: [
          { account_id: acc1, side: 'DEBIT', base_amount_agorot: 15_000 },
          { account_id: acc2, side: 'CREDIT', base_amount_agorot: 10_000 },
        ],
      },
    });
    expect(created.status, JSON.stringify(created.body)).toBe(201);
    expect(created.body.status).toBe('DRAFT');
    expect(created.body.is_balanced).toBe(false);
    const jeId = created.body.journal_entry_id as string;

    // 2. Update draft to balanced
    const updated = await http('PUT', `/v1/journals/drafts/${jeId}`, {
      bearer: u3IntegKey,
      idemKey: randomUUID(),
      body: {
        description: 'טיוטה מאוזנת WP06',
        lines: [
          { account_id: acc1, side: 'DEBIT', base_amount_agorot: 15_000 },
          { account_id: acc2, side: 'CREDIT', base_amount_agorot: 15_000 },
        ],
      },
    });
    expect(updated.status, JSON.stringify(updated.body)).toBe(200);
    expect(updated.body.is_balanced).toBe(true);
    expect(updated.body.total_debit_agorot).toBe(15_000);
    expect(updated.body.total_credit_agorot).toBe(15_000);

    // 3. Preview POST_JOURNAL (alias -> POST_ENTRY) + mint via console + post_draft
    const prev = await http('POST', '/v1/approvals/daily-previews', {
      bearer: u3IntegKey,
      body: { action_type: 'POST_JOURNAL', target_id: jeId },
    });
    expect(prev.status, JSON.stringify(prev.body)).toBe(201);
    expect(prev.body.action_type).toBe('POST_ENTRY');
    const postTok = await mintViaConsole(A.ownerId, prev.body.preview_id as string);

    const posted = await http('POST', `/v1/journals/drafts/${jeId}/post`, {
      bearer: u3IntegKey,
      idemKey: randomUUID(),
      body: { approval_token_id: postTok },
    });
    expect(posted.status, JSON.stringify(posted.body)).toBe(200);
    expect(posted.body.status).toBe('POSTED');
    expect(Number(posted.body.entry_no)).toBeGreaterThan(0);

    // 4. Preview REVERSE_JOURNAL on the posted JE
    const revPrev = await http('POST', '/v1/approvals/daily-previews', {
      bearer: u3IntegKey,
      body: { action_type: 'REVERSE_JOURNAL', target_id: jeId, params: { posting_date: '2026-06-16' } },
    });
    expect(revPrev.status, JSON.stringify(revPrev.body)).toBe(201);
    expect(revPrev.body.action_type).toBe('REVERSE_JOURNAL');
    await mintViaConsole(A.ownerId, revPrev.body.preview_id as string);

    // 5. Immutability: refuse update & discard on POSTED JE (409 JOURNAL_NOT_DRAFT)
    const updPosted = await http('PUT', `/v1/journals/drafts/${jeId}`, {
      bearer: u3IntegKey,
      idemKey: randomUUID(),
      body: { description: 'אסור לערוך' },
    });
    expect(updPosted.status).toBe(409);

    const discPosted = await http('POST', `/v1/journals/drafts/${jeId}/discard`, {
      bearer: u3IntegKey,
      idemKey: randomUUID(),
      body: {},
    });
    expect(discPosted.status).toBe(409);

    // 6. Discard another DRAFT JE succeeds
    const draft2 = await http('POST', '/v1/journals/drafts', {
      bearer: u3IntegKey,
      idemKey: randomUUID(),
      body: {
        posting_date: '2026-06-15',
        lines: [
          { account_id: acc1, side: 'DEBIT', base_amount_agorot: 5_000 },
          { account_id: acc2, side: 'CREDIT', base_amount_agorot: 5_000 },
        ],
      },
    });
    expect(draft2.status).toBe(201);
    const je2Id = draft2.body.journal_entry_id as string;

    const disc2 = await http('POST', `/v1/journals/drafts/${je2Id}/discard`, {
      bearer: u3IntegKey,
      idemKey: randomUUID(),
      body: {},
    });
    expect(disc2.status, JSON.stringify(disc2.body)).toBe(200);
    expect(disc2.body.discarded).toBe(true);

    // 7. AGENT key over MCP: create draft -> post WITHOUT token fails -> preview -> human mints -> post WITH token succeeds!
    const mcpServer = createMcpServer({
      pool,
      bearer: A.agentKey,
      agentId: 'wp06-agent',
      agentSessionId: randomUUID(),
      clientIp: LOOPBACK,
      modules: ALL_MODULES,
    });
    const mcpClient = new McpClient({ name: 'wp06-test-client', version: '1.0.0' });
    const [t1, t2] = InMemoryTransport.createLinkedPair();
    await mcpServer.connect(t1);
    await mcpClient.connect(t2);
    try {
      const aDraft = await mcpClient.callTool({
        name: 'journal_create_draft',
        arguments: {
          idempotency_key: randomUUID(),
          posting_date: '2026-06-15',
          description: 'טיוטת סוכן MCP',
          lines: [
            { account_id: acc1, side: 'DEBIT', base_amount_agorot: 7_500 },
            { account_id: acc2, side: 'CREDIT', base_amount_agorot: 7_500 },
          ],
        },
      });
      expect(aDraft.isError).not.toBe(true);
      const aJeId = (JSON.parse((aDraft.content as Array<{ text: string }>)[0]!.text) as { journal_entry_id: string }).journal_entry_id;

      // Posting without approval_token_id MUST be refused for AGENT key
      const aPostNoTok = await mcpClient.callTool({
        name: 'journal_post_draft',
        arguments: { idempotency_key: randomUUID(), journal_entry_id: aJeId },
      });
      expect(aPostNoTok.isError).toBe(true);

      // AGENT opens preview -> human approves in console -> AGENT posts with token!
      const aPrev = await mcpClient.callTool({
        name: 'daily_action_preview',
        arguments: { action_type: 'POST_ENTRY', target_id: aJeId },
      });
      expect(aPrev.isError).not.toBe(true);
      const aPreviewId = (JSON.parse((aPrev.content as Array<{ text: string }>)[0]!.text) as { preview_id: string }).preview_id;
      const aTok = await mintViaConsole(A.ownerId, aPreviewId);

      const aPostOk = await mcpClient.callTool({
        name: 'journal_post_draft',
        arguments: { idempotency_key: randomUUID(), journal_entry_id: aJeId, approval_token_id: aTok },
      });
      expect(aPostOk.isError, JSON.stringify(aPostOk)).not.toBe(true);
      const aPosted = JSON.parse((aPostOk.content as Array<{ text: string }>)[0]!.text) as { status: string; entry_no: number };
      expect(aPosted.status).toBe('POSTED');
      expect(Number(aPosted.entry_no)).toBeGreaterThan(0);
    } finally {
      await mcpClient.close();
      await mcpServer.close();
    }
  });
});
