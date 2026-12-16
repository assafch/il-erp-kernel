// WP-08 (`shaam-customer-allocation`) PostgreSQL 16 integration tests:
//   1. Console-only OAuth2 token storage & rotation under per-tenant lock (C-16)
//   2. Pending SHAAM allocation listing with 72-hour deadline & retry count
//   3. Background worker drain (`runShaamWorkerOnce`) with stubbed ITA transport + token refresh rotation
//   4. Refusal decisions: `RETRY`, `CANCEL` (1228=1, zero JE, zero 330 credit memo — DECISIONS.md #5), and `CONTINUE`
//   5. Console-only emergency numbers pool load & Section 40b outage reporting + emergency fallback consumption
//   6. Structural pg_proc security & SHAAM_MODULE route coverage contract
import { randomBytes, randomUUID } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createRestServer } from '../../src/layer5/rest.js';
import { ROUTE_MODULES } from '../../src/layer5/route-modules.js';
import { SHAAM_MODULE } from '../../src/layer5/shaam-routes.js';
import { ShaamOAuthTokenVault, type HttpTransport } from '../../src/ring2/shaam-client.js';
import { runShaamWorkerOnce } from '../../src/ring2/shaam-worker.js';
import {
  adminDbUrl,
  createFreshTestDatabase,
  dropTestDatabase,
  gatewayDbUrl,
  workerDbUrl,
} from '../ring4/db-harness.js';
import { adminTx, doc } from '../ring4/pack-a-harness.js';
import {
  createConsoleSession,
  createUser,
  http,
  type L5Fixture,
  LOOPBACK,
  seedL5Tenant,
  UA,
} from './l5-harness.js';

const DB = `il_erp_wp08_${randomBytes(4).toString('hex')}`;
const MASTER_KEY = randomBytes(32);

let f: L5Fixture;
let gwPool: Pool;
let workerPool: Pool;
let server: Server;
let baseUrl: string;
let approverUserId: string;

async function createPendingB2BInvoice(netAgorot = 2_500_000, date = '2026-06-15') {
  const res = await doc(DB, f, {
    type: '305',
    date,
    customer: f.customers.b2b1,
    lines: [{ qty: 1, price: netAgorot }],
  });
  expect(res.status).toBe('PENDING_SHAAM');
  return res;
}

async function mintShaamDecisionToken(
  documentId: string,
  outcome: 'DECISION_CANCEL' | 'DECISION_CONTINUE' | 'DECISION_FURTHER_OBJECTION',
): Promise<string> {
  // Open preview via ledger.shaam_decision_approval_preview inside an authenticated tier3 request context,
  // then mint the single-use approval token through the console /v1/approvals/tokens endpoint as approverUserId.
  const previewId = await adminTx(DB, f.tenantId, async (c) => {
    await c.query(
      `INSERT INTO ledger.request_context
         (xid, tenant_id, environment, actor_user_id, credential_kind, credential_id, key_class, effective_tier, channel, request_id, client_ip)
       VALUES (pg_current_xact_id(), $1, $2, $3, 'API_KEY', $4, 'INTEGRATION', 'TIER3_POST', 'REST', gen_random_uuid(), '127.0.0.1'::inet)`,
      [f.tenantId, f.env, f.ownerId, f.ownerIntegrationKeyId],
    );
    const r = await c.query<{ p: { preview_id: string } }>(
      `SELECT ledger.shaam_decision_approval_preview($1, $2) AS p`,
      [documentId, outcome],
    );
    return r.rows[0]!.p.preview_id;
  });

  const approverSession = await createConsoleSession(DB, f, approverUserId, {
    mfa: 'WEBAUTHN',
    stepup: 'WEBAUTHN',
  });
  const mint = await http(baseUrl, 'POST', '/v1/approvals/tokens', {
    cookie: approverSession.cookie,
    ua: UA,
    body: { preview_id: previewId },
  });
  expect(mint.status, JSON.stringify(mint.body)).toBe(201);
  return (mint.body as { approval_token_id: string }).approval_token_id;
}

describe('WP-08 — SHAAM Customer Allocation (OAuth lock, worker, decisions, emergency & outages)', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    f = await seedL5Tenant(DB, {
      env: 'LIVE',
      vatId: '510000037',
      deductionsFileNo: '910000033',
      legalName: 'חברת מבחן שע״ם בע״מ',
    });
    // Second OWNER user so dual-control SHAAM_DECISION approval tokens have a distinct approver
    approverUserId = await createUser(DB, f, 'OWNER', 'approver');

    gwPool = new Pool({ connectionString: gatewayDbUrl(DB), max: 6 });
    workerPool = new Pool({ connectionString: workerDbUrl(DB), max: 4 });
    server = createRestServer({
      pool: gwPool,
      modules: ROUTE_MODULES,
      trustedProxies: [],
      securityDrainIntervalMs: 0,
    });
    await new Promise<void>((resolve) => server.listen(0, LOOPBACK, () => resolve()));
    const addr = server.address() as AddressInfo;
    baseUrl = `http://${LOOPBACK}:${addr.port}`;
  }, 240_000);

  afterAll(async () => {
    if (server) await new Promise<void>((resolve) => server.close(() => resolve()));
    if (workerPool) await workerPool.end();
    if (gwPool) await gwPool.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  it('enforces pg_proc security invariants and 1:1 SHAAM_MODULE coverage for all gw_shaam_* functions', async () => {
    const adminPool = new Pool({ connectionString: adminDbUrl(DB), max: 2 });
    try {
      const dbFuncs = await adminPool.query<{
        proname: string;
        owner: string;
        secdef: boolean;
        pub: boolean;
        cfg: string[] | null;
      }>(
        `SELECT p.proname,
                pg_get_userbyid(p.proowner) AS owner,
                p.prosecdef AS secdef,
                EXISTS (SELECT 1 FROM aclexplode(p.proacl) x WHERE x.grantee = 0) AS pub,
                p.proconfig AS cfg
           FROM pg_proc p
          WHERE p.pronamespace = 'ledger'::regnamespace
            AND p.proname LIKE 'gw_shaam_%'
          ORDER BY 1`,
      );
      const moduleProcs = Object.values(SHAAM_MODULE.operations)
        .map((o) => o.proc.replace(/^ledger\./, ''))
        .sort();
      expect(dbFuncs.rows.map((r) => r.proname)).toEqual(moduleProcs);
      expect(dbFuncs.rows).toHaveLength(6);

      for (const fn of dbFuncs.rows) {
        expect(fn.owner, fn.proname).toBe('il_erp_guard');
        expect(fn.secdef, fn.proname).toBe(true);
        expect(fn.pub, fn.proname).toBe(false);
        expect((fn.cfg ?? []).some((x) => x.startsWith('search_path=')), fn.proname).toBe(true);
      }
    } finally {
      await adminPool.end();
    }
  });

  it('stores and rotates SHAAM OAuth2 tokens console-only under per-tenant lock (refused for REST API key)', async () => {
    const aad = ShaamOAuthTokenVault.buildAad(f.tenantId, 'PRODUCTION');
    const accessEnc1 = ShaamOAuthTokenVault.encryptToken('tok_access_initial', MASTER_KEY, aad);
    const refreshEnc1 = ShaamOAuthTokenVault.encryptToken('tok_refresh_initial', MASTER_KEY, aad);
    const payload1 = {
      shaam_env: 'PRODUCTION',
      scope: 'invoices',
      access_token_enc_b64: accessEnc1.toString('base64'),
      refresh_token_enc_b64: refreshEnc1.toString('base64'),
      access_token_expires_at: new Date(Date.now() + 10 * 60_000).toISOString(),
      refresh_token_expires_at: new Date(Date.now() + 85 * 24 * 3600_000).toISOString(),
    };

    // REST API key MUST be refused (console-only)
    const refusedRest = await http(baseUrl, 'POST', '/v1/shaam/oauth/token', {
      bearer: f.ownerIntegrationKey,
      body: payload1,
    });
    expect(refusedRest.status).toBe(403);

    // Console session succeeds and persists encrypted bytes
    const ownerSession = await createConsoleSession(DB, f, f.ownerId, {
      mfa: 'WEBAUTHN',
      stepup: 'WEBAUTHN',
    });
    const stored = await http(baseUrl, 'POST', '/v1/shaam/oauth/token', {
      cookie: ownerSession.cookie,
      ua: UA,
      body: payload1,
    });
    expect(stored.status, JSON.stringify(stored.body)).toBe(201);
    expect(stored.body).toMatchObject({
      shaam_env: 'PRODUCTION',
      environment: 'LIVE',
      scope: 'invoices',
      token_version: 1,
      status: 'ACTIVE',
      rotated: false,
    });
    expect(JSON.stringify(stored.body)).not.toContain('tok_access_initial');
    expect(JSON.stringify(stored.body)).not.toContain(accessEnc1.toString('base64'));

    // Second call rotates under per-tenant lock (token_version -> 2, rotated -> true)
    const accessEnc2 = ShaamOAuthTokenVault.encryptToken('tok_access_v2', MASTER_KEY, aad);
    const refreshEnc2 = ShaamOAuthTokenVault.encryptToken('tok_refresh_v2', MASTER_KEY, aad);
    const rotated = await http(baseUrl, 'POST', '/v1/shaam/oauth/token', {
      cookie: ownerSession.cookie,
      ua: UA,
      body: {
        ...payload1,
        access_token_enc_b64: accessEnc2.toString('base64'),
        refresh_token_enc_b64: refreshEnc2.toString('base64'),
        // Set access token already expired so the worker test exercises single-use refresh rotation!
        access_token_expires_at: new Date(Date.now() - 60_000).toISOString(),
      },
    });
    expect(rotated.status, JSON.stringify(rotated.body)).toBe(201);
    expect(rotated.body).toMatchObject({
      token_version: 2,
      rotated: true,
      status: 'ACTIVE',
    });
  });

  it('lists pending B2B invoices above threshold and drains them via runShaamWorkerOnce with token refresh', async () => {
    const inv = await createPendingB2BInvoice(2_500_000, '2026-06-15');

    const pending = await http(baseUrl, 'GET', '/v1/shaam/pending?limit=20', {
      bearer: f.ownerIntegrationKey,
    });
    expect(pending.status, JSON.stringify(pending.body)).toBe(200);
    const items = (pending.body as { items: Array<Record<string, unknown>>; count: number }).items;
    const found = items.find((x) => x.document_id === inv.docId);
    expect(found).toBeDefined();
    expect(found).toMatchObject({
      document_id: inv.docId,
      doc_type: '305',
      status: 'PENDING_SHAAM',
      latest_status: 'QUEUED',
      attempt_count: 1,
      retry_count: 0,
      deadline_breached: false,
    });
    expect(typeof found!.pending_deadline_at).toBe('string');
    expect(Number(found!.seconds_remaining)).toBeGreaterThan(70 * 3600);

    // Stubbed HTTP transport handles BOTH OAuth2 refresh_token rotation AND Invoices/v2/Approval
    const seenUrls: string[] = [];
    let authHeaderSeen = '';
    const transport: HttpTransport = async (req) => {
      seenUrls.push(req.url);
      if (req.url.includes('/oauth2/token')) {
        expect(String(req.body)).toContain('grant_type=refresh_token');
        expect(String(req.body)).toContain('refresh_token=tok_refresh_v2');
        return {
          status: 200,
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            access_token: 'tok_access_rotated_by_worker',
            refresh_token: 'tok_refresh_rotated_by_worker',
            expires_in: 3600,
          }),
        };
      }
      if (req.url.includes('/Invoices/v2/Approval')) {
        authHeaderSeen = req.headers.Authorization ?? '';
        return {
          status: 200,
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            status: 200,
            confirmation_number: '202606150000987654321',
          }),
        };
      }
      throw new Error(`Unexpected URL in test transport: ${req.url}`);
    };

    const report = await runShaamWorkerOnce(workerPool, {
      tenantId: f.tenantId,
      masterKey: MASTER_KEY,
      transport,
      scope: 'invoices',
    });

    expect(report.errors).toEqual([]);
    expect(report.claimed).toBe(1);
    expect(report.approved).toBe(1);
    expect(report.refused).toBe(0);
    expect(report.retryable).toBe(0);
    expect(authHeaderSeen).toBe('Bearer tok_access_rotated_by_worker');
    expect(seenUrls.some((u) => u.includes('/oauth2/token'))).toBe(true);
    expect(seenUrls.some((u) => u.includes('/Invoices/v2/Approval'))).toBe(true);
    expect(report.results[0]).toMatchObject({
      documentId: inv.docId,
      outcome: 'APPROVED',
      newDocStatus: 'FINALIZED',
      allocationNo9: '987654321',
    });
    expect(report.results[0]!.journalEntryNo).toBeGreaterThan(0);

    // Verify token_version incremented to 3 and refresh_count = 1 in DB
    const tokRow = await adminTx(DB, f.tenantId, async (c) =>
      (await c.query<{ token_version: number; refresh_count: number; status: string }>(
        `SELECT token_version, refresh_count, status FROM ledger.shaam_oauth_tokens WHERE tenant_id = $1 AND scope = 'invoices'`,
        [f.tenantId],
      )).rows[0]!,
    );
    expect(tokRow).toEqual({ token_version: 3, refresh_count: 1, status: 'ACTIVE' });

    // Pending list should now be empty
    const pendingAfter = await http(baseUrl, 'GET', '/v1/shaam/pending', {
      bearer: f.ownerIntegrationKey,
    });
    expect(pendingAfter.status).toBe(200);
    expect((pendingAfter.body as { count: number }).count).toBe(0);
  });

  it('handles refusal decisions: RETRY requeues, CANCEL sets 1228=1 with zero JE/330 (DECISIONS #5), CONTINUE posts', async () => {
    // --- Invoice A: REFUSED_460 -> RETRY -> REFUSED_460 -> CANCEL (1228=1, no JE, no 330)
    const invCancel = await createPendingB2BInvoice(3_000_000, '2026-06-16');

    const ref1 = await http(baseUrl, 'POST', '/v1/shaam/outcomes', {
      bearer: f.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        document_id: invCancel.docId,
        outcome_status: 'REJECTED',
        error_code: '460',
        error_msg: 'Suspected anomaly — refusal 460',
      },
    });
    expect(ref1.status, JSON.stringify(ref1.body)).toBe(200);
    expect(ref1.body).toMatchObject({
      document_id: invCancel.docId,
      outcome_status: 'REFUSED_460',
      new_doc_status: 'PENDING_SHAAM',
      journal_entry_no: null,
    });

    // RETRY requeues attempt #3
    const retryRes = await http(baseUrl, 'POST', '/v1/shaam/decisions', {
      bearer: f.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        document_id: invCancel.docId,
        decision: 'RETRY',
        reason: 'Operator requested retry before cancel',
      },
    });
    expect(retryRes.status, JSON.stringify(retryRes.body)).toBe(200);
    expect(retryRes.body).toMatchObject({
      document_id: invCancel.docId,
      decision: 'RETRY',
      outcome_status: 'QUEUED',
      new_doc_status: 'PENDING_SHAAM',
      attempt_no: 3,
      is_cancelled_1228: false,
    });

    // CANCEL with SHAAM_DECISION approval token
    const cancelToken = await mintShaamDecisionToken(invCancel.docId, 'DECISION_CANCEL');
    const cancelRes = await http(baseUrl, 'POST', '/v1/shaam/decisions', {
      bearer: f.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        document_id: invCancel.docId,
        decision: 'CANCEL',
        approval_token_id: cancelToken,
        reason: 'Cancel refused invoice before issue',
      },
    });
    expect(cancelRes.status, JSON.stringify(cancelRes.body)).toBe(200);
    expect(cancelRes.body).toMatchObject({
      document_id: invCancel.docId,
      decision: 'CANCEL',
      outcome_status: 'DECISION_CANCEL',
      new_doc_status: 'CANCELLED_BEFORE_ISSUE',
      journal_entry_no: null,
      is_cancelled_1228: true,
    });

    // Verify DECISIONS.md #5 directly in DB: is_cancelled_1228 = true, ZERO JE, ZERO 330 credit memo
    const cancelCheck = await adminTx(DB, f.tenantId, async (c) => {
      const d = await c.query<{ status: string; is_cancelled_1228: boolean }>(
        `SELECT status, is_cancelled_1228 FROM ledger.documents WHERE tenant_id = $1 AND id = $2`,
        [f.tenantId, invCancel.docId],
      );
      const je = await c.query<{ cnt: string }>(
        `SELECT count(*)::text AS cnt FROM ledger.journal_entries WHERE tenant_id = $1 AND source_doc_id = $2`,
        [f.tenantId, invCancel.docId],
      );
      const cn = await c.query<{ cnt: string }>(
        `SELECT count(*)::text AS cnt FROM ledger.documents WHERE tenant_id = $1 AND doc_type = '330' AND original_document_id = $2`,
        [f.tenantId, invCancel.docId],
      );
      return { doc: d.rows[0]!, jeCount: Number(je.rows[0]!.cnt), cnCount: Number(cn.rows[0]!.cnt) };
    });
    expect(cancelCheck).toEqual({
      doc: { status: 'CANCELLED_BEFORE_ISSUE', is_cancelled_1228: true },
      jeCount: 0,
      cnCount: 0,
    });

    // --- Invoice B: REFUSED_460 -> CONTINUE (finalizes + posts JE with CONTINUE_NO_INPUT_VAT legend)
    const invContinue = await createPendingB2BInvoice(2_800_000, '2026-06-16');
    const ref2 = await http(baseUrl, 'POST', '/v1/shaam/outcomes', {
      bearer: f.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        document_id: invContinue.docId,
        outcome_status: 'REFUSED_460',
        error_code: '460',
        error_msg: 'Refusal 460 — seller elects Continue',
      },
    });
    expect(ref2.status).toBe(200);

    const continueToken = await mintShaamDecisionToken(invContinue.docId, 'DECISION_CONTINUE');
    const continueRes = await http(baseUrl, 'POST', '/v1/shaam/decisions', {
      bearer: f.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        document_id: invContinue.docId,
        decision: 'CONTINUE',
        approval_token_id: continueToken,
        reason: 'Customer agreed to proceed without input VAT deduction',
      },
    });
    expect(continueRes.status, JSON.stringify(continueRes.body)).toBe(200);
    expect(continueRes.body).toMatchObject({
      document_id: invContinue.docId,
      decision: 'CONTINUE',
      outcome_status: 'DECISION_CONTINUE',
      new_doc_status: 'FINALIZED',
      is_cancelled_1228: false,
      mandatory_print_legend_code: 'CONTINUE_NO_INPUT_VAT',
    });
    expect(Number((continueRes.body as { journal_entry_no: number }).journal_entry_no)).toBeGreaterThan(0);
  });

  it('loads emergency numbers console-only, declares a Section 40b outage, and consumes an emergency number', async () => {
    const nums = ['990000111222333', '990000111222334', '990000111222335', '990000111222333'];

    // Refused for REST API key (console-only)
    const refused = await http(baseUrl, 'POST', '/v1/shaam/emergency-numbers', {
      bearer: f.ownerIntegrationKey,
      body: { numbers: nums },
    });
    expect(refused.status).toBe(403);

    // Console session loads 3 unique numbers (1 duplicate skipped)
    const ownerSession = await createConsoleSession(DB, f, f.ownerId, {
      mfa: 'WEBAUTHN',
      stepup: 'WEBAUTHN',
    });
    const loaded = await http(baseUrl, 'POST', '/v1/shaam/emergency-numbers', {
      cookie: ownerSession.cookie,
      ua: UA,
      body: {
        shaam_env: 'PRODUCTION',
        expires_at: new Date(Date.now() + 90 * 24 * 3600_000).toISOString(),
        numbers: nums,
      },
    });
    expect(loaded.status, JSON.stringify(loaded.body)).toBe(201);
    expect(loaded.body).toMatchObject({
      shaam_env: 'PRODUCTION',
      inserted_count: 3,
      skipped_duplicates: 1,
      available_count: 3,
    });

    // Declare Section 40b official ITA outage
    const outageRes = await http(baseUrl, 'POST', '/v1/shaam/outages', {
      bearer: f.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        action: 'DECLARE',
        outage_window_kind: 'OFFICIAL_ITA_DECLARATION',
        started_at: new Date(Date.now() - 4 * 3600_000).toISOString(),
        duration_minutes: 240,
        ita_announcement_ref: 'ITA-SEC40B-2026-06-17-01',
        error_id_sample: 'ERR-SHAAM-503-XYZ',
        verified_outage_evidence_ref: 'https://taxes.gov.il/outage/2026-06-17',
      },
    });
    expect(outageRes.status, JSON.stringify(outageRes.body)).toBe(200);
    expect(outageRes.body).toMatchObject({
      action: 'DECLARE',
      has_active_outage: true,
      emergency_eligible: true,
      available_emergency_numbers: 3,
    });

    // Consume an emergency number for a pending invoice via OUTAGE_EMERGENCY
    const invOutage = await createPendingB2BInvoice(2_600_000, '2026-06-17');
    const emergRes = await http(baseUrl, 'POST', '/v1/shaam/outcomes', {
      bearer: f.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        document_id: invOutage.docId,
        outcome_status: 'OUTAGE_EMERGENCY',
      },
    });
    expect(emergRes.status, JSON.stringify(emergRes.body)).toBe(200);
    expect(emergRes.body).toMatchObject({
      document_id: invOutage.docId,
      outcome_status: 'EMERGENCY_USED',
      new_doc_status: 'FINALIZED',
    });
    expect(['111222333', '111222334', '111222335']).toContain(
      (emergRes.body as { allocation_no_9: string }).allocation_no_9,
    );
    expect(Number((emergRes.body as { journal_entry_no: number }).journal_entry_no)).toBeGreaterThan(0);

    // Status query confirms remaining available emergency numbers decreased to 2
    const statusRes = await http(baseUrl, 'POST', '/v1/shaam/outages', {
      bearer: f.ownerIntegrationKey,
      idem: randomUUID(),
      body: { action: 'STATUS' },
    });
    expect(statusRes.status).toBe(200);
    expect(statusRes.body).toMatchObject({
      action: 'STATUS',
      has_active_outage: true,
      emergency_eligible: true,
      available_emergency_numbers: 2,
    });
  });
});
