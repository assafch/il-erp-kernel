// Gateway Stage 2 Integration Tests (Item 11: OQ-01, OQ-11, OQ-45).
// 100% synthetic data. Tests REST + MCP routes, Zero-Trust server-side VAT/total math,
// Idempotency-Key enforcement, Layer 6 RBAC, Period Reopen end-to-end, and OQ-45 daily approval previews.
import { randomUUID } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { STATUTORY_REPORT_END_MARKER } from '../../src/compliance/statutory-report-renderer.js';
import { mcpToolViolations } from '../../src/layer5/mcp-blocklist.js';
import type { Operation } from '../../src/layer5/operations.js';
import { createRestServer } from '../../src/layer5/rest.js';
import { STAGE2_MODULE, STAGE2_OPERATIONS } from '../../src/layer5/stage2-routes.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import { adminTx, newItem } from '../ring4/pack-a-harness.js';
import {
  admin,
  connectAgent,
  createApiKey,
  createConsoleSession,
  gatewayPool,
  type L5Fixture,
  LOOPBACK,
  receiveGoods,
  seedL5Tenant,
  UA,
} from './l5-harness.js';

const DB = 'il_erp_l5_stage2_test';
let A: L5Fixture;
let pool: Pool;
let server: Server;
let baseUrl = '';
let tier1Key = '';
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

describe('Gateway Stage 2 — OQ-01, OQ-11, OQ-45', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedL5Tenant(DB, {
      env: 'SANDBOX',
      vatId: '510000110',
      deductionsFileNo: '910000116',
      legalName: 'חברת שער שלב 2 סינתטית בע"מ',
    });
    tier1Key = (await createApiKey(DB, A, A.operatorId, { keyClass: 'INTEGRATION', tier: 'TIER1_READ' })).token;
    u3IntegKey = (await createApiKey(DB, A, A.u3Id, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' })).token;
    pool = gatewayPool(DB, 6);
    server = createRestServer({ pool, securityDrainIntervalMs: 0 });
    await new Promise<void>((resolve) => server.listen(0, LOOPBACK, () => resolve()));
    const addr = server.address() as AddressInfo;
    baseUrl = `http://${LOOPBACK}:${addr.port}`;
  }, 300_000);

  afterAll(async () => {
    await new Promise<void>((resolve) => server?.close(() => resolve()));
    await pool?.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  // ------------------------------------------------------------------ Contract
  it('contract: every STAGE2_MODULE operation matches pg_proc (jsonb, il_erp_guard, SECURITY DEFINER, pinned search_path, not PUBLIC, MCP-safe)', async () => {
    const ops = Object.values(STAGE2_OPERATIONS) as Operation[];
    expect(ops.length).toBe(STAGE2_MODULE.routes.length);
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

  // ------------------------------------------------------------------ OQ-01: Documents
  let finalizedDocId = '';

  it('OQ-01 Documents: create draft (server-side VAT math), upsert line, get, list, finalize with Idempotency-Key & replay', async () => {
    // 1. Create draft 305: 2 units * 10,000 agorot (100_000_000 micros) = 20,000 net; 18% VAT = 3,600; total = 23,600
    const created = await http('POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {
        doc_type: '305',
        doc_date: '2026-06-15',
        customer_id: A.customers.b2b1,
        lines: [
          {
            item_id: A.pa.items.svc,
            description: 'שירות ייעוץ סינתטי',
            quantity_scaled4: 20_000,
            unit_price_ex_vat_micros: 100_000_000,
            vat_rule_id: A.vatRules.output18,
          },
        ],
      },
    });
    expect(created.status, JSON.stringify(created.body)).toBe(201);
    expect(created.body).toMatchObject({
      doc_type: '305',
      status: 'DRAFT',
      amount_before_discount_agorot: 20_000,
      vat_amount_agorot: 3_600,
      total_inc_vat_agorot: 23_600,
      line_count: 1,
    });
    const docId = created.body.document_id as string;

    // 2. Add a second line: 1 unit * 5,000 agorot = 5,000 net; 18% VAT = 900 -> total becomes 29,500
    const added = await http('POST', `/v1/documents/${docId}/lines`, {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {
        item_id: A.pa.items.svc,
        description: 'תוספת שירות סינתטית',
        quantity_scaled4: 10_000,
        unit_price_ex_vat_micros: 50_000_000,
        vat_rule_id: A.vatRules.output18,
      },
    });
    expect(added.status, JSON.stringify(added.body)).toBe(200);
    expect(added.body).toMatchObject({
      line_no: 2,
      line_total_ex_vat_agorot: 5_000,
      line_vat_agorot: 900,
      document_vat_amount_agorot: 4_500,
      document_total_inc_vat_agorot: 29_500,
    });

    // 3. Finalize without Idempotency-Key -> 400 IDEMPOTENCY_KEY_REQUIRED
    const noIdem = await http('POST', `/v1/documents/${docId}/finalize`, {
      bearer: A.ownerIntegrationKey,
      body: {},
    });
    expect(noIdem.status).toBe(400);
    expect(noIdem.body.code).toBe('IDEMPOTENCY_KEY_REQUIRED');

    // 4. Finalize with Idempotency-Key -> 200 FINALIZED
    const finKey = randomUUID();
    const fin = await http('POST', `/v1/documents/${docId}/finalize`, {
      bearer: A.ownerIntegrationKey,
      idemKey: finKey,
      body: {},
    });
    expect(fin.status, JSON.stringify(fin.body)).toBe(200);
    expect(fin.body.final_status).toBe('FINALIZED');
    expect(typeof fin.body.doc_no).toBe('string');
    expect(typeof fin.body.journal_entry_no).toBe('number');

    // 5. Replay with same Idempotency-Key -> identical body + idempotent-replayed header
    const replay = await http('POST', `/v1/documents/${docId}/finalize`, {
      bearer: A.ownerIntegrationKey,
      idemKey: finKey,
      body: {},
    });
    expect(replay.status).toBe(200);
    expect(replay.headers.get('idempotent-replayed')).toBe('true');
    expect(replay.body).toEqual(fin.body);

    // 6. Get & list documents
    const got = await http('GET', `/v1/documents/${docId}`, { bearer: A.ownerIntegrationKey });
    expect(got.status).toBe(200);
    expect(got.body.status).toBe('FINALIZED');
    expect((got.body.lines as unknown[]).length).toBe(2);

    const listed = await http('GET', '/v1/documents?doc_type=305&status=FINALIZED&limit=10', { bearer: tier1Key });
    expect(listed.status).toBe(200);
    expect((listed.body.items as Array<{ id: string }>).some((x) => x.id === docId)).toBe(true);
    finalizedDocId = docId;
  });

  // ------------------------------------------------------------------ OQ-01: Journals
  it('OQ-01 Journals: post manual entry, get, list, reverse (storno), Idempotency-Key & RBAC enforced', async () => {
    const accounts = await adminTx(DB, A.tenantId, (c) =>
      c.query<{ id: string }>(
        `SELECT id FROM ledger.gl_accounts WHERE tenant_id = $1 AND is_active = true
            AND account_class IN ('REVENUE', 'EXPENSE') AND system_role IS NULL
          ORDER BY account_no LIMIT 2`,
        [A.tenantId],
      ),
    );
    const [acc1, acc2] = accounts.rows.map((r) => r.id);
    expect(acc1 && acc2).toBeTruthy();

    // TIER1_READ cannot post a journal entry (no EXECUTE grant -> 42501 -> 404 in Layer 5 error contract)
    const denied = await http('POST', '/v1/journals', {
      bearer: tier1Key,
      idemKey: randomUUID(),
      body: {
        posting_date: '2026-06-16',
        description: 'פקודה לא מורשית',
        lines: [
          { account_id: acc1, side: 'DEBIT', base_amount_agorot: 1_000 },
          { account_id: acc2, side: 'CREDIT', base_amount_agorot: 1_000 },
        ],
      },
    });
    expect([403, 404]).toContain(denied.status);

    // Post balanced manual journal entry
    const posted = await http('POST', '/v1/journals', {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {
        posting_date: '2026-06-16',
        description: 'פקודת יומן סינתטית שלב 2',
        lines: [
          { account_id: acc1, side: 'DEBIT', base_amount_agorot: 12_500, line_memo: 'חובה סינתטית' },
          { account_id: acc2, side: 'CREDIT', base_amount_agorot: 12_500, line_memo: 'זכות סינתטית' },
        ],
      },
    });
    expect(posted.status, JSON.stringify(posted.body)).toBe(201);
    expect(posted.body).toMatchObject({ status: 'POSTED', total_debit_agorot: 12_500, total_credit_agorot: 12_500 });
    const jeId = posted.body.journal_entry_id as string;

    const got = await http('GET', `/v1/journals/${jeId}`, { bearer: tier1Key });
    expect(got.status).toBe(200);
    expect(got.body.status).toBe('POSTED');
    expect((got.body.lines as unknown[]).length).toBe(2);

    const listed = await http('GET', '/v1/journals?status=POSTED&limit=20', { bearer: tier1Key });
    expect(listed.status).toBe(200);
    expect((listed.body.items as Array<{ id: string }>).some((x) => x.id === jeId)).toBe(true);

    // Reverse (storno)
    const rev = await http('POST', `/v1/journals/${jeId}/reverse`, {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: { posting_date: '2026-06-16' },
    });
    expect(rev.status, JSON.stringify(rev.body)).toBe(200);
    expect(rev.body.original_journal_entry_id).toBe(jeId);
    const revJe = await http('GET', `/v1/journals/${rev.body.reversal_journal_entry_id as string}`, { bearer: tier1Key });
    expect(revJe.status).toBe(200);
    expect(revJe.body).toMatchObject({ entry_mode: 'STORNO', sign_mode: 'NEGATIVE', reverses_entry_id: jeId });
  });

  // ------------------------------------------------------------------ OQ-01: Reports & Exports (REST + MCP)
  it('OQ-01 Reports & Statutory Exports: trial balance, GL, aging, VAT summary, 1.31, PCN874, 856, 6111 over REST and MCP', async () => {
    expect(finalizedDocId).toBeTruthy();

    const tb = await http('GET', '/v1/reports/trial-balance', { bearer: A.ownerIntegrationKey });
    expect(tb.status, JSON.stringify(tb.body)).toBe(200);
    expect(tb.body.report_code).toBe('TRIAL_BALANCE');
    const tbRows = tb.body.rows as Array<{ end_of_output_marker: string | null }>;
    expect(tbRows.length).toBeGreaterThan(0);
    expect(tbRows.some((r) => r.end_of_output_marker === STATUTORY_REPORT_END_MARKER)).toBe(true);

    const gl = await http('GET', '/v1/reports/general-ledger?limit=50', { bearer: A.ownerIntegrationKey });
    expect(gl.status).toBe(200);
    expect((gl.body.rows as unknown[]).length).toBeGreaterThan(0);

    const aging = await http('GET', '/v1/reports/ar-ap-aging?side=AR', { bearer: A.ownerIntegrationKey });
    expect(aging.status).toBe(200);
    expect((aging.body.rows as unknown[]).length).toBeGreaterThan(0);

    const vat = await http('GET', '/v1/reports/vat-summary', { bearer: A.ownerIntegrationKey });
    expect(vat.status).toBe(200);
    expect((vat.body.rows as unknown[]).length).toBeGreaterThan(0);

    // Statutory exports
    const exp131 = await http('GET', '/v1/exports/open-format-131', { bearer: A.ownerIntegrationKey });
    expect(exp131.status, JSON.stringify(exp131.body)).toBe(200);
    expect(exp131.body.export_type).toBe('OPEN_FORMAT_131');

    // TIER1_READ cannot access open-format-131 (no EXECUTE grant -> 42501 -> 404 in Layer 5 error contract)
    const exp131Denied = await http('GET', '/v1/exports/open-format-131', { bearer: tier1Key });
    expect([403, 404]).toContain(exp131Denied.status);

    const pcn = await http('GET', '/v1/exports/pcn874', { bearer: A.ownerIntegrationKey });
    expect(pcn.status).toBe(200);
    expect(pcn.body.export_type).toBe('PCN874');

    const f856 = await http('GET', '/v1/exports/form-856?tax_year=2026', { bearer: A.ownerIntegrationKey });
    expect(f856.status).toBe(200);
    expect(f856.body.export_type).toBe('FORM_856');

    const f6111 = await http('GET', '/v1/exports/form-6111', { bearer: A.ownerIntegrationKey });
    expect(f6111.status).toBe(200);
    expect(f6111.body.export_type).toBe('FORM_6111');

    // MCP channel exposes Stage 2 tools
    const agent = await connectAgent(pool, A.agentKey);
    try {
      const mcpList = await agent.call('doc_list', { doc_type: '305', status: 'FINALIZED', limit: 5 });
      expect(mcpList.ok, JSON.stringify(mcpList.body)).toBe(true);
      expect((mcpList.body.items as Array<{ id: string }>).some((x) => x.id === finalizedDocId)).toBe(true);
      const mcpTb = await agent.call('report_trial_balance', {});
      expect(mcpTb.ok).toBe(true);
      expect(mcpTb.body.report_code).toBe('TRIAL_BALANCE');
    } finally {
      await agent.close();
    }
  });

  // ------------------------------------------------------------------ OQ-11: Period Reopen
  it('OQ-11 Period Reopen: preview -> console mint -> commit reopens CLOSED period via Gateway', async () => {
    const periodId = A.periods2026[1]!; // Jan 2026
    await adminTx(DB, A.tenantId, (c) =>
      c.query(`SELECT ledger.close_period($1, $2, 'CLOSED', $3)`, [A.tenantId, periodId, A.ownerId]),
    );

    const pv = await http('POST', '/v1/previews/reopen-period', {
      bearer: A.ownerIntegrationKey,
      body: { fiscal_period_id: periodId },
    });
    expect(pv.status, JSON.stringify(pv.body)).toBe(201);
    expect(pv.body).toMatchObject({ action_type: 'REOPEN_PERIOD', target_id: periodId });

    // DUAL tenant: U3 (second approver) approves in console
    const tok = await mintViaConsole(A.u3Id, pv.body.preview_id as string);

    const reopened = await http('POST', `/v1/fiscal-periods/${periodId}/reopen`, {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: { approval_token_id: tok },
    });
    expect(reopened.status, JSON.stringify(reopened.body)).toBe(200);
    expect(reopened.body).toMatchObject({ fiscal_period_id: periodId, gl_status: 'OPEN' });

    // Already-OPEN period is refused at preview time
    const alreadyOpen = await http('POST', '/v1/previews/reopen-period', {
      bearer: A.ownerIntegrationKey,
      body: { fiscal_period_id: periodId },
    });
    expect(alreadyOpen.status).toBe(409);
  });

  // ------------------------------------------------------------------ OQ-45: OVERRIDE_NEGATIVE_STOCK & OVERRIDE_BELOW_COST
  it('OQ-45 OVERRIDE_NEGATIVE_STOCK: preview -> console mint -> payload tamper refused -> finalize succeeds with token', async () => {
    const stockItem = await newItem(DB, A);
    // Draft 305 selling 5 units when stock is 0
    const draft = await http('POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {
        doc_type: '305',
        doc_date: '2026-06-18',
        customer_id: A.customers.b2b1,
        lines: [
          {
            item_id: stockItem,
            description: 'מלאי חסר סינתטי',
            quantity_scaled4: 50_000,
            unit_price_ex_vat_micros: 100_000_000,
            vat_rule_id: A.vatRules.output18,
            warehouse_id: A.pa.wh.main,
          },
        ],
      },
    });
    expect(draft.status).toBe(201);
    const docId = draft.body.document_id as string;

    // Finalize without override token fails (negative stock blocked)
    const blocked = await http('POST', `/v1/documents/${docId}/finalize`, {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {},
    });
    expect(blocked.status).toBeGreaterThanOrEqual(400);

    // Preview OVERRIDE_NEGATIVE_STOCK requested by U3 (INTEGRATION TIER3) -> OWNER approves in console
    const pv = await http('POST', '/v1/previews/override-negative-stock', {
      bearer: u3IntegKey,
      body: { document_id: docId },
    });
    expect(pv.status, JSON.stringify(pv.body)).toBe(201);
    expect(pv.body).toMatchObject({ action_type: 'OVERRIDE_NEGATIVE_STOCK', target_id: docId });
    const tok = await mintViaConsole(A.ownerId, pv.body.preview_id as string);

    // Tamper: add another line after approval -> APPROVAL_PAYLOAD_MISMATCH
    await http('POST', `/v1/documents/${docId}/lines`, {
      bearer: u3IntegKey,
      idemKey: randomUUID(),
      body: {
        item_id: stockItem,
        description: 'שורה שנוספה אחרי אישור',
        quantity_scaled4: 10_000,
        unit_price_ex_vat_micros: 100_000_000,
        vat_rule_id: A.vatRules.output18,
        warehouse_id: A.pa.wh.main,
      },
    });
    const tampered = await http('POST', `/v1/documents/${docId}/finalize`, {
      bearer: u3IntegKey,
      idemKey: randomUUID(),
      body: { override_token_id: tok },
    });
    // APPROVAL_PAYLOAD_MISMATCH (42501) -> 404 per Layer 5 error contract
    expect([403, 404]).toContain(tampered.status);

    // Fresh preview for the updated document -> OWNER approves -> U3 finalizes with token
    const pv2 = await http('POST', '/v1/previews/override-negative-stock', {
      bearer: u3IntegKey,
      body: { document_id: docId },
    });
    expect(pv2.status, JSON.stringify(pv2.body)).toBe(201);
    const tok2 = await mintViaConsole(A.ownerId, pv2.body.preview_id as string);
    const ok = await http('POST', `/v1/documents/${docId}/finalize`, {
      bearer: u3IntegKey,
      idemKey: randomUUID(),
      body: { override_token_id: tok2 },
    });
    expect(ok.status, JSON.stringify(ok.body)).toBe(200);
    expect(ok.body.final_status).toBe('FINALIZED');
  });

  it('OQ-45 OVERRIDE_BELOW_COST: preview -> console mint -> finalize below-cost sale succeeds with token', async () => {
    const gr = await receiveGoods(DB, A, 10, 10_000, '2026-06-10');
    await adminTx(DB, A.tenantId, (c) =>
      c.query(
        `INSERT INTO ledger.tenant_inventory_guardrails (tenant_id, below_cost_sale_mode, min_margin_bps, updated_by)
         VALUES ($1, 'BLOCK', 0, $2)
         ON CONFLICT (tenant_id) DO UPDATE SET below_cost_sale_mode = 'BLOCK', min_margin_bps = 0, updated_by = $2`,
        [A.tenantId, A.ownerId],
      ),
    );
    // Draft 305 selling 1 unit at 5,000 agorot (cost is 10,000 agorot)
    const draft = await http('POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {
        doc_type: '305',
        doc_date: '2026-06-19',
        customer_id: A.customers.b2b1,
        lines: [
          {
            item_id: gr.item,
            description: 'מכירה מתחת לעלות',
            quantity_scaled4: 10_000,
            unit_price_ex_vat_micros: 50_000_000,
            vat_rule_id: A.vatRules.output18,
            warehouse_id: A.pa.wh.main,
          },
        ],
      },
    });
    expect(draft.status).toBe(201);
    const docId = draft.body.document_id as string;

    const pv = await http('POST', '/v1/previews/override-below-cost', {
      bearer: u3IntegKey,
      body: { document_id: docId },
    });
    expect(pv.status, JSON.stringify(pv.body)).toBe(201);
    expect(pv.body).toMatchObject({ action_type: 'OVERRIDE_BELOW_COST', target_id: docId });
    const tok = await mintViaConsole(A.ownerId, pv.body.preview_id as string);
    const ok = await http('POST', `/v1/documents/${docId}/finalize`, {
      bearer: u3IntegKey,
      idemKey: randomUUID(),
      body: { override_token_id: tok },
    });
    expect(ok.status, JSON.stringify(ok.body)).toBe(200);
    expect(ok.body.final_status).toBe('FINALIZED');
  });

  // ------------------------------------------------------------------ OQ-45: FX Reval, Payment Run, MASAV Debit, Bank Override Previews
  it('OQ-45 Treasury previews: APPROVE_FX_REVAL preview & console mint; cheap domain refusals for VOID_FX_REVAL / PAYMENT_RUN / MASAV_DEBIT / BANK_MATCH', async () => {
    // APPROVE_FX_REVAL preview requested by agent (BOOKKEEPER) -> OWNER approves in console
    const agent = await connectAgent(pool, A.agentKey);
    let fxPreviewId = '';
    try {
      const fxPv = await agent.call('fx_reval_preview', { fiscal_period_id: A.periods2026[5]!, source: 'MANUAL_OVERRIDE' });
      expect(fxPv.ok, JSON.stringify(fxPv.body)).toBe(true);
      expect(fxPv.body).toMatchObject({ action_type: 'APPROVE_FX_REVAL', target_id: A.periods2026[5]! });
      fxPreviewId = fxPv.body.preview_id as string;
    } finally {
      await agent.close();
    }
    const fxTok = await mintViaConsole(A.ownerId, fxPreviewId);
    expect(fxTok).toMatch(/^[0-9a-f-]{36}$/);

    // Cheap domain refusals (404 NOT_FOUND) before any preview row is written
    const badVoid = await http('POST', '/v1/previews/void-fx-reval', {
      bearer: A.ownerIntegrationKey,
      body: { run_id: randomUUID() },
    });
    expect(badVoid.status).toBe(404);

    const badPay = await http('POST', '/v1/previews/approve-payment-run', {
      bearer: A.ownerIntegrationKey,
      body: { run_id: randomUUID() },
    });
    expect(badPay.status).toBe(404);

    const badMasav = await http('POST', '/v1/previews/approve-masav-debit-run', {
      bearer: A.ownerIntegrationKey,
      body: { run_id: randomUUID() },
    });
    expect(badMasav.status).toBe(404);

    const badBank = await http('POST', '/v1/previews/manual-bank-match-override', {
      bearer: A.ownerIntegrationKey,
      body: {
        scope: 'EXTERNAL_BANK_ONESIDED',
        account_id: randomUUID(),
        recon_date: '2026-06-20',
        bank_lines: [{ bank_feed_tx_id: randomUUID(), allocated_signed_agorot: 1_000 }],
      },
    });
    expect(badBank.status).toBe(404);
  });
});
