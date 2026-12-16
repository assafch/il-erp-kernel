// WP-15 (bank-statements-and-reconciliation) PostgreSQL 16 Integration Tests.
// 100% synthetic data. Verifies:
//   - Contract: every BANK_RECON_MODULE operation matches pg_proc (jsonb, il_erp_guard, SECURITY DEFINER,
//     pinned search_path, not PUBLIC, zero MCP blocklist violations).
//   - Pure integer-agorot parsing for BANK_CSV, MT940, and CARD_CSV (zero floats, PCI zero-PAN guard).
//   - Statement batch import via POST /v1/bank-feeds/import with exact integer agorot & idempotent deduplication.
//   - Open bank feed lines read via GET /v1/bank-feeds/open-lines.
//   - Recon rule creation (PENDING_APPROVAL), APPROVE_RECON_RULE preview, self-approval rejection in DUAL mode,
//     and successful approval with a second user's console token.
//   - Reconciliation suggestions generation via POST /v1/bank-recon/suggestions (active rule + GL candidates).
//   - Bank recon difference entry via POST /v1/bank-recon/difference-entry (balanced JE + feed tx claim).
import { randomUUID } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { BANK_RECON_MODULE, BANK_RECON_OPERATIONS } from '../../src/layer5/bank-recon-routes.js';
import { mcpToolViolations } from '../../src/layer5/mcp-blocklist.js';
import type { Operation } from '../../src/layer5/operations.js';
import { createRestServer } from '../../src/layer5/rest.js';
import { ROUTE_MODULES } from '../../src/layer5/route-modules.js';
import {
  parseBankCsv,
  parseCardCsv,
  parseCsvAmountToAgorot,
  parseMt940,
  parseMt940AmountToAgorot,
} from '../../src/ring3/bank-statement-parsers.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import {
  admin,
  createApiKey,
  createConsoleSession,
  createUser,
  gatewayPool,
  type L5Fixture,
  LOOPBACK,
  seedL5Tenant,
  UA,
} from './l5-harness.js';

const DB = `il_erp_wp15_${randomUUID().slice(0, 8)}`;
const ALL_MODULES = ROUTE_MODULES;

let A: L5Fixture;
let pool: Pool;
let server: Server;
let baseUrl = '';
let ownerKey = '';
let secondUserId = '';
let secondUserKey = '';
let bankAccountId = '';
let bankGlAccountId = '';
let arGlAccountId = '';
let feeExpenseGlId = '';
let corporateCardId = '';
let importedFeeFeedTxId = '';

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

async function mintViaConsole(approverUserId: string, previewId: string) {
  const sess = await createConsoleSession(DB, A, approverUserId, { mfa: 'WEBAUTHN', ip: LOOPBACK, ua: UA });
  return http('POST', '/v1/approvals/tokens', { cookie: sess.cookie, body: { preview_id: previewId } });
}

describe('WP-15 — Bank Statements & Reconciliation', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedL5Tenant(DB, {
      env: 'SANDBOX',
      vatId: '510000151',
      deductionsFileNo: '910000157',
      legalName: 'חברת התאמות בנק סינתטית בע"מ',
    });

    // Ensure tenant is in DUAL mode (solo_owner_mode = false) so non-self-approval is strictly enforced
    await admin(DB, async (c) => {
      await c.query(`UPDATE ledger.tenants SET solo_owner_mode = false WHERE id = $1`, [A.tenantId]);
    });

    ownerKey = A.ownerIntegrationKey;
    secondUserId = await createUser(DB, A, 'BOOKKEEPER', 'bkpr15');
    secondUserKey = (await createApiKey(DB, A, secondUserId, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' })).token;

    // Seed or fetch a bank account, bank fee expense GL account, and a corporate card for CARD_CSV tests
    await admin(DB, async (c) => {
      await c.query(`SELECT set_config('app.tenant_id', $1, false)`, [A.tenantId]);

      const ba = await c.query<{ id: string; gl_account_id: string }>(
        `SELECT id, gl_account_id FROM ledger.bank_accounts WHERE tenant_id = $1 LIMIT 1`,
        [A.tenantId],
      );
      if (ba.rows.length > 0) {
        bankAccountId = ba.rows[0]!.id;
        bankGlAccountId = ba.rows[0]!.gl_account_id;
      } else {
        const bgl = await c.query<{ id: string }>(
          `SELECT id FROM ledger.gl_accounts WHERE tenant_id = $1 AND subledger_kind = 'BANK' AND is_active LIMIT 1`,
          [A.tenantId],
        );
        bankGlAccountId = bgl.rows[0]!.id;
        const ins = await c.query<{ id: string }>(
          `INSERT INTO ledger.bank_accounts (tenant_id, gl_account_id, bank_code, branch_code, account_no, currency_code, account_name)
           VALUES ($1, $2, '12', '800', '123456', 'ILS', 'חשבון עוש סינתטי WP15') RETURNING id`,
          [A.tenantId, bankGlAccountId],
        );
        bankAccountId = ins.rows[0]!.id;
      }

      // Non-bank asset GL account for matching JE contra line
      const ar = await c.query<{ id: string }>(
        `SELECT id FROM ledger.gl_accounts WHERE tenant_id = $1 AND id <> $2 AND account_class = 'ASSET' AND is_active LIMIT 1`,
        [A.tenantId, bankGlAccountId],
      );
      arGlAccountId = ar.rows[0]!.id;

      // Expense GL account for bank fees
      const exp = await c.query<{ id: string }>(
        `SELECT id FROM ledger.gl_accounts WHERE tenant_id = $1 AND account_class = 'EXPENSE' AND is_active LIMIT 1`,
        [A.tenantId],
      );
      feeExpenseGlId = exp.rows[0]!.id;

      // Fetch existing corporate card or seed a new one with its own CREDIT_CARD liability GL account
      const existingCc = await c.query<{ id: string }>(
        `SELECT id FROM ledger.corporate_cards WHERE tenant_id = $1 LIMIT 1`,
        [A.tenantId],
      );
      if (existingCc.rows.length > 0) {
        corporateCardId = existingCc.rows[0]!.id;
      } else {
        const ccGl = await c.query<{ id: string }>(
          `INSERT INTO ledger.gl_accounts (tenant_id, account_no, account_name, account_class, subledger_kind, normal_side, is_active)
           VALUES ($1, '2195', 'כרטיס אשראי תאגידי סינתטי', 'LIABILITY', 'CREDIT_CARD', 'CREDIT', true) RETURNING id`,
          [A.tenantId],
        );
        const cc = await c.query<{ id: string }>(
          `INSERT INTO ledger.corporate_cards (tenant_id, card_code, card_label, issuer_name, last4, billing_day_of_month, currency_code, liability_gl_account_id, settlement_bank_account_id)
           VALUES ($1, 'CORP-4242', 'כרטיס חברה 4242', 'Isracard', '4242', 10, 'ILS', $2, $3) RETURNING id`,
          [A.tenantId, ccGl.rows[0]!.id, bankAccountId],
        );
        corporateCardId = cc.rows[0]!.id;
      }
    });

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
  it('contract: every BANK_RECON_MODULE operation matches pg_proc (jsonb, il_erp_guard, SECURITY DEFINER, pinned search_path, not PUBLIC, MCP-safe)', async () => {
    const ops = Object.values(BANK_RECON_OPERATIONS) as Operation[];
    expect(ops.length).toBe(7);
    expect(ops.length).toBe(BANK_RECON_MODULE.routes.length);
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

  // ------------------------------------------------------------------ 2. Pure integer-agorot parsers
  it('parsers: exact integer agorot math (no floats) for BANK_CSV, MT940, CARD_CSV, and PCI zero-PAN guard', () => {
    expect(parseCsvAmountToAgorot('0.10')).toBe(10);
    expect(parseCsvAmountToAgorot('1,234.56')).toBe(123456);
    expect(parseCsvAmountToAgorot('₪19.99')).toBe(1999);
    expect(parseCsvAmountToAgorot('(45.05)')).toBe(-4505);
    expect(parseMt940AmountToAgorot('1234,56')).toBe(123456);
    expect(parseMt940AmountToAgorot('100,5')).toBe(10050);
    expect(parseMt940AmountToAgorot('250,')).toBe(25000);

    // Sub-agora precision must be rejected
    expect(() => parseCsvAmountToAgorot('10.123')).toThrow(/sub-agora/);
    expect(() => parseMt940AmountToAgorot('10,123')).toThrow(/sub-agora/);

    // PCI zero-PAN rejection in CARD_CSV
    const badCardCsv = [
      'transaction_date,settlement_date,merchant,amount,installments,last4',
      '2026-06-01,2026-06-10,Cloud Vendor,100.00,1/1,4580123456789012',
    ].join('\n');
    expect(() => parseCardCsv(badCardCsv)).toThrow(/PCI_ZERO_PAN_VIOLATION/);

    // Deterministic SHA-256 on BANK_CSV and MT940
    const csv = 'date,value_date,description,reference,debit,credit,balance\n15/06/2026,15/06/2026,Test Fee,REF1,19.99,,980.01\n';
    const b1 = parseBankCsv(csv);
    const b2 = parseBankCsv(csv);
    expect(b1.file_sha256_hex).toBe(b2.file_sha256_hex);
    expect(b1.lines[0]!.amount_agorot).toBe(-1999);
    expect(b1.opening_balance_agorot).toBe(100000);
    expect(b1.closing_balance_agorot).toBe(98001);

    const mt = [
      ':20:STMT202606',
      ':25:IL12800123456',
      ':28C:1/1',
      ':60F:C260615ILS1000,00',
      ':61:2606150615C250,50NTRFCUST-01//BNK001',
      ':86:Customer transfer synthetic',
      ':62F:C260615ILS1250,50',
    ].join('\n');
    const m = parseMt940(mt);
    expect(m.opening_balance_agorot).toBe(100000);
    expect(m.closing_balance_agorot).toBe(125050);
    expect(m.lines).toHaveLength(1);
    expect(m.lines[0]!.amount_agorot).toBe(25050);
    expect(m.lines[0]!.bank_op_code).toBe('NTRF');
  });

  // ------------------------------------------------------------------ 3. BANK_CSV import & idempotency
  it('imports BANK_CSV batch via REST with exact integer agorot, verifies continuity, and deduplicates on re-upload', async () => {
    const bankCsv = [
      'date,value_date,description,reference,debit,credit,balance',
      '10/06/2026,10/06/2026,העברה מלקוח א,INV-1001,,1180.00,11180.00',
      '11/06/2026,11/06/2026,עמלת ניהול חשבון בנק,FEE-06,25.50,,11154.50',
      '12/06/2026,12/06/2026,עמלת שורה בנקאית,FEE-07,15.00,,11139.50',
    ].join('\n');

    const r1 = await http('POST', '/v1/bank-feeds/import', {
      bearer: ownerKey,
      idemKey: randomUUID(),
      body: {
        source_kind: 'BANK_CSV',
        bank_account_id: bankAccountId,
        csv: bankCsv,
      },
    });
    expect(r1.status, JSON.stringify(r1.body)).toBe(201);
    expect(r1.body.duplicate_batch).toBe(false);
    expect(r1.body.imported_count).toBe(3);
    expect(r1.body.skipped_count).toBe(0);
    expect(r1.body.balance_continuity_status).toBe('VERIFIED');
    const txIds = r1.body.transaction_ids as string[];
    expect(txIds).toHaveLength(3);
    importedFeeFeedTxId = txIds[2]!; // 15.00 ILS fee line for later difference entry

    // Verify exact integer agorot in DB
    const dbRows = await admin(DB, (c) =>
      c.query<{ signed_amount_minor: string; direction: string }>(
        `SELECT signed_amount_minor::text, direction FROM ledger.bank_feed_transactions
          WHERE tenant_id = $1 AND batch_id = $2 ORDER BY booking_date, id`,
        [A.tenantId, r1.body.batch_id],
      ),
    );
    expect(dbRows.rows).toEqual([
      { signed_amount_minor: '118000', direction: 'INFLOW' },
      { signed_amount_minor: '-2550', direction: 'OUTFLOW' },
      { signed_amount_minor: '-1500', direction: 'OUTFLOW' },
    ]);

    // Re-uploading the exact same file with a new Idempotency-Key deduplicates idempotently at batch level
    const r2 = await http('POST', '/v1/bank-feeds/import', {
      bearer: ownerKey,
      idemKey: randomUUID(),
      body: {
        source_kind: 'BANK_CSV',
        bank_account_id: bankAccountId,
        csv: bankCsv,
      },
    });
    expect(r2.status, JSON.stringify(r2.body)).toBe(201);
    expect(r2.body.duplicate_batch).toBe(true);
    expect(r2.body.batch_id).toBe(r1.body.batch_id);
    expect(r2.body.imported_count).toBe(0);
    expect(r2.body.skipped_count).toBe(3);
  });

  // ------------------------------------------------------------------ 4. MT940 import
  it('imports SWIFT MT940 batch via REST with exact integer agorot and VERIFIED balance continuity', async () => {
    const mt940 = [
      ':20:WP15MT940001',
      ':25:IL1280000123456',
      ':28C:00001/001',
      ':60F:C260614ILS11139,50',
      ':61:2606150615C500,00NTRFCUST-MT940//BNKREF01',
      ':86:SWIFT incoming payment synthetic',
      ':61:2606150615D12,35NCHGFEE-MT940//BNKREF02',
      ':86:SWIFT wire fee synthetic',
      ':62F:C260615ILS11627,15',
    ].join('\n');

    const r = await http('POST', '/v1/bank-feeds/import', {
      bearer: ownerKey,
      idemKey: randomUUID(),
      body: {
        source_kind: 'MT940',
        bank_account_id: bankAccountId,
        mt940,
      },
    });
    expect(r.status, JSON.stringify(r.body)).toBe(201);
    expect(r.body.source_kind).toBe('MT940');
    expect(r.body.imported_count).toBe(2);
    expect(r.body.balance_continuity_status).toBe('VERIFIED');
  });

  // ------------------------------------------------------------------ 5. CARD_CSV import
  it('imports CARD_CSV batch for a corporate card with installments and last4', async () => {
    const cardCsv = [
      'transaction_date,settlement_date,merchant,amount,installments,last4',
      '05/06/2026,10/06/2026,AWS Cloud Synthetic,349.90,1/1,4242',
      '06/06/2026,10/06/2026,Office Equipment Ltd,200.00,2/6,4242',
    ].join('\n');

    const r = await http('POST', '/v1/bank-feeds/import', {
      bearer: ownerKey,
      idemKey: randomUUID(),
      body: {
        source_kind: 'CARD_CSV',
        corporate_card_id: corporateCardId,
        csv: cardCsv,
      },
    });
    expect(r.status, JSON.stringify(r.body)).toBe(201);
    expect(r.body.source_kind).toBe('CARD_CSV');
    expect(r.body.imported_count).toBe(2);

    const openCard = await http('GET', `/v1/bank-feeds/open-lines?corporate_card_id=${corporateCardId}`, {
      bearer: ownerKey,
    });
    expect(openCard.status, JSON.stringify(openCard.body)).toBe(200);
    expect(openCard.body.count).toBe(2);
    const lines = openCard.body.lines as Array<Record<string, unknown>>;
    expect(lines.some((l) => l.open_signed_agorot === -34990 && l.installment_no === 1 && l.installment_total === 1)).toBe(true);
    expect(lines.some((l) => l.open_signed_agorot === -20000 && l.installment_no === 2 && l.installment_total === 6)).toBe(true);
  });

  // ------------------------------------------------------------------ 6. Open bank feed lines read
  it('lists open bank feed lines filtered by bank_account_id and direction', async () => {
    const allOpen = await http('GET', `/v1/bank-feeds/open-lines?bank_account_id=${bankAccountId}`, {
      bearer: ownerKey,
    });
    expect(allOpen.status, JSON.stringify(allOpen.body)).toBe(200);
    expect(allOpen.body.count).toBe(5); // 3 BANK_CSV + 2 MT940

    const outflows = await http(
      'GET',
      `/v1/bank-feeds/open-lines?bank_account_id=${bankAccountId}&direction=OUTFLOW`,
      { bearer: ownerKey },
    );
    expect(outflows.status, JSON.stringify(outflows.body)).toBe(200);
    expect(outflows.body.count).toBe(3); // -2550, -1500, -1235
  });

  // ------------------------------------------------------------------ 7. Recon rule creation, preview, non-self-approval & approval
  it('creates PENDING_APPROVAL recon rule, opens APPROVE_RECON_RULE preview, rejects self-approval in DUAL mode, and approves with second user', async () => {
    // Owner creates PENDING_APPROVAL rule for bank management fees up to 50 ILS (5000 agorot)
    const createRes = await http('POST', '/v1/bank-recon/rules', {
      bearer: ownerKey,
      idemKey: randomUUID(),
      body: {
        rule_name: 'Bank Management Fee Rule WP15',
        priority: 10,
        feed_scope: 'BANK_CHECKING',
        bank_account_id: bankAccountId,
        match_direction: 'OUTFLOW',
        match_field: 'DESCRIPTION_NORM',
        match_operator: 'CONTAINS',
        match_pattern: 'עמלת ניהול חשבון',
        max_amount_agorot: 5000,
        target_action: 'IDENTIFY_BANK_FEE',
        target_gl_account_id: feeExpenseGlId,
        evidence_ref: 'BANK-FEE-TARIFF-2026',
      },
    });
    expect(createRes.status, JSON.stringify(createRes.body)).toBe(201);
    expect(createRes.body.status).toBe('PENDING_APPROVAL');
    const ruleId = createRes.body.rule_id as string;

    // Open APPROVE_RECON_RULE approval preview
    const prevRes = await http('POST', `/v1/bank-recon/rules/${ruleId}/approve-preview`, {
      bearer: ownerKey,
      body: {},
    });
    expect(prevRes.status, JSON.stringify(prevRes.body)).toBe(201);
    expect(prevRes.body.action_type).toBe('APPROVE_RECON_RULE');
    expect(prevRes.body.target_id).toBe(ruleId);
    const previewId = prevRes.body.preview_id as string;

    // Self-approval attempt 1: rule author tries to mint console approval token -> 403 APPROVAL_DUAL_CONTROL_VIOLATION
    const selfMint = await mintViaConsole(A.ownerId, previewId);
    expect(selfMint.status, JSON.stringify(selfMint.body)).toBe(403);
    expect(String(selfMint.body.code ?? selfMint.body.detail ?? '')).toMatch(/APPROVAL_DUAL_CONTROL_VIOLATION|DUAL/i);

    // Second user (BOOKKEEPER) mints console approval token -> 201 DUAL
    const bkprMint = await mintViaConsole(secondUserId, previewId);
    expect(bkprMint.status, JSON.stringify(bkprMint.body)).toBe(201);
    expect(bkprMint.body.approval_mode).toBe('DUAL');
    const tokenId = bkprMint.body.approval_token_id as string;

    // Self-approval attempt 2: rule author tries to call /approve even with second user's token -> 403 R3_SELF_APPROVAL
    const selfApprove = await http('POST', `/v1/bank-recon/rules/${ruleId}/approve`, {
      bearer: ownerKey,
      idemKey: randomUUID(),
      body: { approval_token_id: tokenId },
    });
    expect(selfApprove.status, JSON.stringify(selfApprove.body)).toBe(403);
    expect(String(selfApprove.body.code ?? selfApprove.body.detail ?? '')).toMatch(/R3_SELF_APPROVAL|rule author/i);

    // Second user calls /approve with the token -> 200 ACTIVE
    const okApprove = await http('POST', `/v1/bank-recon/rules/${ruleId}/approve`, {
      bearer: secondUserKey,
      idemKey: randomUUID(),
      body: { approval_token_id: tokenId },
    });
    expect(okApprove.status, JSON.stringify(okApprove.body)).toBe(200);
    expect(okApprove.body.status).toBe('ACTIVE');
    expect(okApprove.body.approved_by).toBe(secondUserId);
    expect(okApprove.body.revision).toBe(1);
  });

  // ------------------------------------------------------------------ 8. Suggestions generation
  it('generates reconciliation suggestions from active rule and ranked GL match candidates', async () => {
    // Post a GL journal entry matching the 1,180.00 ILS (118,000 agorot) incoming bank transfer on 2026-06-10
    const draftJe = await http('POST', '/v1/journals/drafts', {
      bearer: ownerKey,
      idemKey: randomUUID(),
      body: {
        posting_date: '2026-06-10',
        description: 'תשלום לקוח סינתטי WP15',
        lines: [
          { account_id: bankGlAccountId, side: 'DEBIT', base_amount_agorot: 118000 },
          { account_id: arGlAccountId, side: 'CREDIT', base_amount_agorot: 118000 },
        ],
      },
    });
    expect(draftJe.status, JSON.stringify(draftJe.body)).toBe(201);
    const jeId = draftJe.body.journal_entry_id as string;

    const postJe = await http('POST', `/v1/journals/drafts/${jeId}/post`, {
      bearer: ownerKey,
      idemKey: randomUUID(),
      body: {},
    });
    expect(postJe.status, JSON.stringify(postJe.body)).toBe(200);

    // Run POST /v1/bank-recon/suggestions
    const sugRes = await http('POST', '/v1/bank-recon/suggestions', {
      bearer: ownerKey,
      idemKey: randomUUID(),
      body: {
        bank_account_id: bankAccountId,
        from_date: '2026-06-01',
        to_date: '2026-06-30',
      },
    });
    expect(sugRes.status, JSON.stringify(sugRes.body)).toBe(200);
    expect(sugRes.body.newly_generated_count).toBeGreaterThanOrEqual(1);

    const suggestions = sugRes.body.suggestions as Array<Record<string, unknown>>;
    expect(suggestions.some((s) => s.suggestion_kind === 'CREATE_BANK_FEE' && s.amount_minor === 2550)).toBe(true);

    const glCandidates = sugRes.body.gl_candidates as Array<Record<string, unknown>>;
    expect(glCandidates.some((g) => g.journal_entry_id === jeId && g.amount_agorot === 118000 && g.day_diff === 0)).toBe(true);
  });

  // ------------------------------------------------------------------ 9. Bank recon difference entry
  it('posts a balanced bank fee difference entry and claims the linked bank feed transaction', async () => {
    const diffRes = await http('POST', '/v1/bank-recon/difference-entry', {
      bearer: ownerKey,
      idemKey: randomUUID(),
      body: {
        bank_account_id: bankAccountId,
        contra_account_id: feeExpenseGlId,
        amount_agorot: -1500, // 15.00 ILS bank fee outflow
        posting_date: '2026-06-12',
        entry_kind: 'BANK_FEE',
        description: 'עמלת שורה בנקאית WP15',
        bank_feed_tx_id: importedFeeFeedTxId,
      },
    });
    expect(diffRes.status, JSON.stringify(diffRes.body)).toBe(201);
    expect(diffRes.body.amount_agorot).toBe(-1500);
    expect(diffRes.body.bank_feed_tx_id).toBe(importedFeeFeedTxId);
    expect(diffRes.body.claim_id).toBeTruthy();

    // Verify balanced posted JE in DB (DR feeExpenseGlId 1500 / CR bankGlAccountId 1500)
    const jeLines = await admin(DB, (c) =>
      c.query<{ account_id: string; side: string; base_amount_agorot: string }>(
        `SELECT account_id::text, side, base_amount_agorot::text
           FROM ledger.journal_lines
          WHERE tenant_id = $1 AND journal_entry_id = $2
          ORDER BY line_no`,
        [A.tenantId, diffRes.body.journal_entry_id],
      ),
    );
    expect(jeLines.rows).toEqual([
      { account_id: feeExpenseGlId, side: 'DEBIT', base_amount_agorot: '1500' },
      { account_id: bankGlAccountId, side: 'CREDIT', base_amount_agorot: '1500' },
    ]);

    // Verify the claimed bank feed line is no longer in GET /v1/bank-feeds/open-lines
    const openAfter = await http('GET', `/v1/bank-feeds/open-lines?bank_account_id=${bankAccountId}`, {
      bearer: ownerKey,
    });
    expect(openAfter.status, JSON.stringify(openAfter.body)).toBe(200);
    const remainingIds = (openAfter.body.lines as Array<{ id: string }>).map((l) => l.id);
    expect(remainingIds).not.toContain(importedFeeFeedTxId);
    expect(openAfter.body.count).toBe(4);
  });
});
