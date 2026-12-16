// WP-17 (supplier-invoice-intake-and-verification) PostgreSQL 16 Integration Tests.
// 100% synthetic data. Verifies:
//   1. Contract: every AP_INBOX_MODULE operation matches pg_proc (jsonb, il_erp_guard, SECURITY DEFINER,
//      pinned search_path, not PUBLIC, zero MCP blocklist violations) and composes cleanly with ROUTE_MODULES.
//   2. Ingest + idempotent deduplication (by supplier_vat_id/invoice_number/invoice_date and by allocation_number)
//      + filtered list + strict multi-tenant RLS isolation.
//   3. Verification proof guard: refuses VERIFIED_MATCH without non-empty proof payload at both gateway and
//      PostgreSQL trigger levels; accepts VERIFIED_MATCH with valid proof and reviewer provenance.
//   4. Background worker (`runApInboxSyncAndVerifyOnce` running as `il_erp_worker` -> `il_erp_shaam_worker`):
//      pulls supplier invoices from stubbed SHAAM, ingests idempotently, verifies pending rows with proof,
//      and re-checks previously verified rows to flag `CANCELLED_AFTER_VERIFY` on later supplier cancellation.
//   5. Convert-to-draft `700` from a `VERIFIED_MATCH` inbox row above the SHAAM threshold and finalize it
//      with full input VAT deduction (C-18, C-20) without needing an override token.
import { randomBytes, randomUUID } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { AP_INBOX_MODULE, AP_INBOX_OPERATIONS } from '../../src/layer5/ap-inbox-routes.js';
import { mcpToolViolations } from '../../src/layer5/mcp-blocklist.js';
import type { Operation } from '../../src/layer5/operations.js';
import { createRestServer } from '../../src/layer5/rest.js';
import { ROUTE_MODULES } from '../../src/layer5/route-modules.js';
import {
  parseShekelsToAgorot,
  runApInboxSyncAndVerifyOnce,
  type ApInboxShaamClient,
} from '../../src/ring2/ap-inbox-worker.js';
import {
  createFreshTestDatabase,
  dropTestDatabase,
  workerDbUrl,
} from '../ring4/db-harness.js';
import {
  admin,
  gatewayPool,
  type L5Fixture,
  LOOPBACK,
  seedL5Tenant,
} from './l5-harness.js';

const DB = `il_erp_wp17_${randomBytes(4).toString('hex')}`;
const ALL_MODULES = ROUTE_MODULES;

let A: L5Fixture;
let B: L5Fixture;
let pool: Pool;
let workerPool: Pool;
let server: Server;
let baseUrl = '';
let supplierVatA = '';

async function http(
  method: 'GET' | 'POST' | 'PUT',
  path: string,
  opts: { bearer?: string; idemKey?: string; body?: unknown } = {},
): Promise<{ status: number; body: Record<string, unknown>; headers: Headers }> {
  const headers: Record<string, string> = {};
  if (opts.bearer) headers['authorization'] = `Bearer ${opts.bearer}`;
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

describe('WP-17 — Supplier Invoice Intake & SHAAM Verification', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedL5Tenant(DB, {
      env: 'LIVE',
      vatId: '510000011',
      deductionsFileNo: '910000017',
      legalName: 'חברת אימות תשומות סינתטית א בע"מ',
    });
    B = await seedL5Tenant(DB, {
      env: 'SANDBOX',
      vatId: '510000029',
      deductionsFileNo: '910000025',
      legalName: 'חברת אימות תשומות סינתטית ב בע"מ',
    });

    await admin(DB, async (c) => {
      await c.query(`SELECT set_config('app.tenant_id', $1, false)`, [A.tenantId]);
      const sup = await c.query<{ vat_id: string }>(
        `SELECT vat_id FROM ledger.suppliers WHERE tenant_id = $1 AND id = $2`,
        [A.tenantId, A.suppliers.local1],
      );
      supplierVatA = sup.rows[0]!.vat_id;
    });

    pool = gatewayPool(DB, 6);
    workerPool = new Pool({ connectionString: workerDbUrl(DB), max: 4 });
    server = createRestServer({ pool, modules: ALL_MODULES, securityDrainIntervalMs: 0 });
    await new Promise<void>((resolve) => server.listen(0, LOOPBACK, () => resolve()));
    const addr = server.address() as AddressInfo;
    baseUrl = `http://${LOOPBACK}:${addr.port}`;
  }, 300_000);

  afterAll(async () => {
    if (server) await new Promise<void>((resolve) => server.close(() => resolve()));
    if (pool) await pool.end();
    if (workerPool) await workerPool.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  // ------------------------------------------------------------------ 1. Contract
  it('contract: every AP_INBOX_MODULE operation matches pg_proc (jsonb, il_erp_guard, SECURITY DEFINER, pinned search_path, not PUBLIC, MCP-safe)', async () => {
    const ops = Object.values(AP_INBOX_OPERATIONS) as Operation[];
    expect(ops.length).toBe(4);
    expect(ops.length).toBe(AP_INBOX_MODULE.routes.length);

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

    // Pure integer helper check (no IEEE-754 float math)
    expect(parseShekelsToAgorot('6000.00')).toBe(600000n);
    expect(parseShekelsToAgorot('1234.56')).toBe(123456n);
    expect(parseShekelsToAgorot(11800)).toBe(1180000n);
  });

  // ------------------------------------------------------------------ 2. Ingest + dedup + list + tenant isolation
  let manualInboxId = '';
  const manualAlloc = '202606150000111222333';

  it('ingests supplier invoice, deduplicates idempotently, and isolates list by tenant', async () => {
    // First ingest (above 2026 SHAAM threshold: 10,000 ILS net + 1,800 ILS VAT)
    const first = await http('POST', '/v1/ap-inbox/ingest', {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {
        source_channel: 'MANUAL_UPLOAD',
        supplier_vat_id: supplierVatA,
        invoice_number: 'SUP-WP17-001',
        invoice_date: '2026-06-15',
        net_agorot: 1_000_000,
        vat_agorot: 180_000,
        total_agorot: 1_180_000,
      },
    });
    expect(first.status, JSON.stringify(first.body)).toBe(201);
    expect(first.body).toMatchObject({
      deduplicated: false,
      verify_status: 'UNCHECKED',
      status: 'INBOX',
      supplier_id: A.suppliers.local1,
      supplier_vat_id: supplierVatA,
      recipient_vat_id: A.vatId,
      net_agorot: 1_000_000,
      vat_agorot: 180_000,
      total_agorot: 1_180_000,
    });
    manualInboxId = String(first.body.id);

    // Second ingest with same (supplier_vat_id, invoice_number, invoice_date) and new Idempotency-Key -> deduplicated!
    const dupByKey = await http('POST', '/v1/ap-inbox/ingest', {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {
        source_channel: 'EMAIL',
        supplier_vat_id: supplierVatA,
        invoice_number: '  sup-wp17-001 ',
        invoice_date: '2026-06-15',
        net_agorot: 1_000_000,
        vat_agorot: 180_000,
        allocation_number: manualAlloc,
      },
    });
    expect(dupByKey.status, JSON.stringify(dupByKey.body)).toBe(201);
    expect(dupByKey.body).toMatchObject({
      id: manualInboxId,
      deduplicated: true,
      allocation_number: manualAlloc,
    });

    // Third ingest with same allocation_number -> deduplicated!
    const dupByAlloc = await http('POST', '/v1/ap-inbox/ingest', {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {
        source_channel: 'SHAAM_MULTI_PULL',
        supplier_vat_id: supplierVatA,
        invoice_number: 'ALT-REF-999',
        invoice_date: '2026-06-16',
        net_agorot: 1_000_000,
        vat_agorot: 180_000,
        allocation_number: manualAlloc,
      },
    });
    expect(dupByAlloc.status, JSON.stringify(dupByAlloc.body)).toBe(201);
    expect(dupByAlloc.body).toMatchObject({
      id: manualInboxId,
      deduplicated: true,
    });

    // List with filters for Tenant A
    const listA = await http(
      'GET',
      `/v1/ap-inbox/invoices?verify_status=UNCHECKED&supplier_id=${A.suppliers.local1}&from_date=2026-06-01&to_date=2026-06-30&limit=10`,
      { bearer: A.ownerIntegrationKey },
    );
    expect(listA.status, JSON.stringify(listA.body)).toBe(200);
    expect(listA.body.count).toBe(1);
    const itemsA = listA.body.items as Array<Record<string, unknown>>;
    expect(itemsA[0]!.id).toBe(manualInboxId);

    // Tenant B must see zero rows (strict tenant isolation)
    const listB = await http('GET', '/v1/ap-inbox/invoices?limit=50', {
      bearer: B.ownerIntegrationKey,
    });
    expect(listB.status, JSON.stringify(listB.body)).toBe(200);
    expect(listB.body.count).toBe(0);
    expect(listB.body.items).toEqual([]);
  });

  // ------------------------------------------------------------------ 3. Proof enforcement for VERIFIED_MATCH
  it('refuses VERIFIED_MATCH without proof payload (gateway and DB trigger), and accepts VERIFIED_MATCH with valid proof', async () => {
    // 3a. Gateway rejects missing proof
    const noProof = await http('POST', `/v1/ap-inbox/${manualInboxId}/verify-shaam`, {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {
        verify_status: 'VERIFIED_MATCH',
        allocation_number: manualAlloc,
      },
    });
    expect(noProof.status).toBe(422);
    expect(JSON.stringify(noProof.body)).toMatch(/AP_VERIFY_PROOF_REQUIRED/);

    // 3b. Gateway rejects empty object proof
    const emptyProof = await http('POST', `/v1/ap-inbox/${manualInboxId}/verify-shaam`, {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {
        verify_status: 'VERIFIED_MATCH',
        allocation_number: manualAlloc,
        proof: {},
      },
    });
    expect(emptyProof.status).toBe(422);
    expect(JSON.stringify(emptyProof.body)).toMatch(/AP_VERIFY_PROOF_REQUIRED/);

    // 3c. Direct SQL UPDATE without proof is rejected by trigger trg_10_ap_inbox_verified_match_guard
    await expect(
      admin(DB, async (c) => {
        await c.query(`SELECT set_config('app.tenant_id', $1, false)`, [A.tenantId]);
        await c.query(
          `UPDATE ledger.ap_inbox_invoices
              SET shaam_verify_status = 'VERIFIED_MATCH'
            WHERE tenant_id = $1 AND id = $2`,
          [A.tenantId, manualInboxId],
        );
      }),
    ).rejects.toThrow(/AP_VERIFY_PROOF_REQUIRED/);

    // 3d. Gateway accepts VERIFIED_MATCH with valid proof payload
    const verified = await http('POST', `/v1/ap-inbox/${manualInboxId}/verify-shaam`, {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {
        verify_status: 'VERIFIED_MATCH',
        allocation_number: manualAlloc,
        proof: {
          portal_ref: 'ITA-PORTAL-2026-06-15-991',
          checked_net_agorot: 1_000_000,
          checked_vat_agorot: 180_000,
        },
      },
    });
    expect(verified.status, JSON.stringify(verified.body)).toBe(200);
    expect(verified.body).toMatchObject({
      id: manualInboxId,
      allocation_number: manualAlloc,
      verify_status: 'VERIFIED_MATCH',
      status: 'READY_TO_BOOK',
      reviewed_by: A.ownerId,
    });
    expect(typeof verified.body.verified_at).toBe('string');
    expect(verified.body.verify_proof).toMatchObject({
      portal_ref: 'ITA-PORTAL-2026-06-15-991',
      verified_by: 'MANUAL_REVIEWER',
      reviewer_user_id: A.ownerId,
    });
  });

  // ------------------------------------------------------------------ 4. Convert VERIFIED_MATCH -> 700 draft -> Finalize (C-18, C-20)
  it('converts a VERIFIED_MATCH inbox row to a 700 draft and finalizes above SHAAM threshold with full input VAT deduction', async () => {
    const conv = await http('POST', `/v1/ap-inbox/${manualInboxId}/convert-to-draft`, {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {
        description: 'שירותי תוכנה ספק מאומת WP-17',
      },
    });
    expect(conv.status, JSON.stringify(conv.body)).toBe(201);
    expect(conv.body).toMatchObject({
      inbox_id: manualInboxId,
      doc_type: '700',
      status: 'DRAFT',
      supplier_id: A.suppliers.local1,
      allocation_number: manualAlloc,
      net_agorot: 1_000_000,
      vat_agorot: 180_000,
      total_agorot: 1_180_000,
      verify_status: 'VERIFIED_MATCH',
      already_converted: false,
    });
    const docId = String(conv.body.document_id);

    // Idempotent second convert returns same draft
    const convAgain = await http('POST', `/v1/ap-inbox/${manualInboxId}/convert-to-draft`, {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {},
    });
    expect(convAgain.status, JSON.stringify(convAgain.body)).toBe(201);
    expect(convAgain.body).toMatchObject({
      document_id: docId,
      already_converted: true,
    });

    // Finalize the 700 draft above SHAAM threshold -> MUST PASS AP_SHAAM_VERIFICATION_REQUIRED with FULL input VAT!
    const fin = await admin(DB, async (c) => {
      await c.query(`SELECT set_config('app.tenant_id', $1, false)`, [A.tenantId]);
      const res = await c.query<{ final_status: string; journal_entry_no: string | null }>(
        `SELECT final_status, journal_entry_no FROM ledger.finalize_document($1, $2, $3)`,
        [A.tenantId, docId, A.ownerId],
      );
      const docRow = await c.query<{
        status: string;
        supplier_allocation_number_full: string | null;
        ap_inbox_invoice_id: string | null;
        vat_amount_agorot: string;
      }>(
        `SELECT status, supplier_allocation_number_full, ap_inbox_invoice_id, vat_amount_agorot
           FROM ledger.documents WHERE tenant_id = $1 AND id = $2`,
        [A.tenantId, docId],
      );
      const vatJe = await c.query<{ vat_debit: string }>(
        `SELECT COALESCE(SUM(jl.base_amount_agorot), 0)::text AS vat_debit
           FROM ledger.journal_lines jl
           JOIN ledger.journal_entries je ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
          WHERE jl.tenant_id = $1
            AND je.entry_no = $2::bigint
            AND jl.side = 'DEBIT'
            AND jl.base_amount_agorot = 180000`,
        [A.tenantId, res.rows[0]!.journal_entry_no],
      );
      return {
        finalStatus: res.rows[0]!.final_status,
        doc: docRow.rows[0]!,
        vatDebit: Number(vatJe.rows[0]!.vat_debit),
      };
    });

    expect(fin.finalStatus).toBe('FINALIZED');
    expect(fin.doc).toMatchObject({
      status: 'FINALIZED',
      supplier_allocation_number_full: manualAlloc,
      ap_inbox_invoice_id: manualInboxId,
      vat_amount_agorot: '180000',
    });
    // Full input VAT (180,000 agorot = 1,800 ILS) was deducted, NOT zeroed!
    expect(fin.vatDebit).toBe(180_000);
  });

  // ------------------------------------------------------------------ 5. Worker: SHAAM pull + verify + cancelled-after-verify re-check
  it('worker pulls from stubbed SHAAM, verifies with proof, and flags CANCELLED_AFTER_VERIFY on re-check', async () => {
    const workerAlloc = '202606180000777888999';
    let isCancelledInShaam = false;

    const stubClient: ApInboxShaamClient = {
      async pullSupplierInvoicesForPeriod() {
        return {
          invoices: [
            {
              vat_number: Number(supplierVatA),
              invoice_reference_number: 'SHAAM-PULL-700',
              invoice_date: '2026-06-18',
              payment_amount_without_vat: '8000.00',
              vat_amount: '1440.00',
              payment_amount: '9440.00',
              confirmation_number: workerAlloc,
            },
          ],
          invoices_list: [],
        };
      },
      async verifySupplierAllocation(_mode, body) {
        const conf = 'confirmation_number' in body ? body.confirmation_number : undefined;
        if (conf === workerAlloc) {
          if (isCancelledInShaam) {
            return {
              status: 200,
              confirmation_number: workerAlloc,
              invoice_status: 'CANCELLED',
              cancelled: true,
            };
          }
          return {
            status: 200,
            confirmation_number: workerAlloc,
            payment_amount_without_vat: 8000,
            vat_amount: 1440,
            payment_amount: 9440,
          };
        }
        // Keep manualAlloc active during recheck
        return {
          status: 200,
          confirmation_number: conf ?? manualAlloc,
          payment_amount_without_vat: 10000,
          vat_amount: 1800,
          payment_amount: 11800,
        };
      },
    };

    // Tick 1: pull + verify
    const tick1 = await runApInboxSyncAndVerifyOnce(workerPool, {
      tenantId: A.tenantId,
      fromDate: '2026-06-01',
      toDate: '2026-06-30',
      recheckVerified: false,
      clientFactory: () => stubClient,
    });
    expect(tick1.errors).toEqual([]);
    expect(tick1.pulled).toBe(1);
    expect(tick1.ingested).toBe(1);
    expect(tick1.deduplicated).toBe(0);
    expect(tick1.verified).toBe(1);
    expect(tick1.cancelledAfterVerify).toBe(0);

    const pulledItem = tick1.results.find((r) => r.phase === 'PULL');
    expect(pulledItem).toBeDefined();
    const workerInboxId = pulledItem!.inboxId;

    // Confirm row is VERIFIED_MATCH with SHAAM_WORKER proof
    const afterTick1 = await http('GET', '/v1/ap-inbox/invoices?verify_status=VERIFIED_MATCH&limit=20', {
      bearer: A.ownerIntegrationKey,
    });
    expect(afterTick1.status).toBe(200);
    const verifiedItems = afterTick1.body.items as Array<Record<string, unknown>>;
    const workerRow = verifiedItems.find((x) => x.id === workerInboxId);
    expect(workerRow).toBeDefined();
    expect(workerRow).toMatchObject({
      id: workerInboxId,
      source_channel: 'SHAAM_MULTI_PULL',
      allocation_number: workerAlloc,
      verify_status: 'VERIFIED_MATCH',
      net_agorot: 800_000,
      vat_agorot: 144_000,
      total_agorot: 944_000,
    });
    expect(workerRow!.verify_proof).toMatchObject({
      verified_by: 'SHAAM_WORKER',
      confirmation_number: workerAlloc,
    });

    // Tick 2: supplier cancels allocation in SHAAM -> pull deduplicates, re-check flags CANCELLED_AFTER_VERIFY!
    isCancelledInShaam = true;
    const tick2 = await runApInboxSyncAndVerifyOnce(workerPool, {
      tenantId: A.tenantId,
      fromDate: '2026-06-01',
      toDate: '2026-06-30',
      recheckVerified: true,
      clientFactory: () => stubClient,
    });
    expect(tick2.errors).toEqual([]);
    expect(tick2.pulled).toBe(1);
    expect(tick2.ingested).toBe(0);
    expect(tick2.deduplicated).toBe(1);
    expect(tick2.cancelledAfterVerify).toBe(1);

    const cancelledList = await http('GET', '/v1/ap-inbox/invoices?verify_status=CANCELLED_AFTER_VERIFY', {
      bearer: A.ownerIntegrationKey,
    });
    expect(cancelledList.status).toBe(200);
    expect(cancelledList.body.count).toBe(1);
    const cancelledRow = (cancelledList.body.items as Array<Record<string, unknown>>)[0]!;
    expect(cancelledRow).toMatchObject({
      id: workerInboxId,
      verify_status: 'CANCELLED_AFTER_VERIFY',
      status: 'NEEDS_REVIEW',
    });

    // Attempting to convert a CANCELLED_AFTER_VERIFY row to draft 700 MUST be refused
    const refusedConvert = await http('POST', `/v1/ap-inbox/${workerInboxId}/convert-to-draft`, {
      bearer: A.ownerIntegrationKey,
      idemKey: randomUUID(),
      body: {},
    });
    expect(refusedConvert.status).toBe(422);
    expect(JSON.stringify(refusedConvert.body)).toMatch(/AP_ALLOCATION_CANCELLED/);
  });
});
