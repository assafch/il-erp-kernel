// WP-07 (payments-and-cheques) Integration Tests:
// - Payment lines (D120) on DRAFT documents (400 receipt), C-22 cash cap enforcement,
//   payment line deletion on DRAFT vs refusal on FINALIZED, and clean 400 finalization.
// - Cheques register (create incoming/outgoing, link to draft document, list with filters,
//   and strict tenant isolation).
// - System 1000 WHT certificates (99 = 0% full exemption, 00 = no cert / max withholding)
//   and effective_wht_rate() resolution on payment run items.
// - Supplier payment runs (Ring 3): create draft, add items with auto-resolved WHT &
//   allocations against FINALIZED 700 supplier invoices, and submit via submit_payment_run().
// - Monthly Form 102 lock: console-only (refuses REST API keys & MCP), irreversible,
//   duplicate lock refusal (409), and late withholding_tax_ledger posting block.
import { randomUUID } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { PAYMENTS_CHEQUES_MODULE } from '../../src/layer5/payments-cheques-routes.js';
import { createRestServer } from '../../src/layer5/rest.js';
import { ROUTE_MODULES } from '../../src/layer5/route-modules.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import { adminTx } from '../ring4/pack-a-harness.js';
import {
  createConsoleSession,
  gatewayPool,
  http,
  type L5Fixture,
  LOOPBACK,
  seedL5Tenant,
} from './l5-harness.js';

const DB = 'il_erp_wp07_payments_cheques_test';
let A: L5Fixture;
let B: L5Fixture;
let pool: Pool;
let restServer: Server;
let restUrl = '';

describe('WP-07: Payments, Cheques, Supplier Payment Runs, System 1000 WHT & Form 102 Lock', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedL5Tenant(DB, {
      env: 'SANDBOX',
      vatId: '510000714',
      deductionsFileNo: '910000710',
      legalName: 'חברת תשלומים א סינתטית בע"מ',
    });
    B = await seedL5Tenant(DB, {
      env: 'SANDBOX',
      vatId: '510000722',
      deductionsFileNo: '910000728',
      legalName: 'חברת תשלומים ב סינתטית בע"מ',
    });

    pool = gatewayPool(DB, 8);
    restServer = createRestServer({
      pool,
      modules: ROUTE_MODULES,
      securityDrainIntervalMs: 0,
    });
    await new Promise<void>((resolve) => restServer.listen(0, LOOPBACK, () => resolve()));
    restUrl = `http://${LOOPBACK}:${(restServer.address() as AddressInfo).port}`;
  }, 300_000);

  afterAll(async () => {
    if (restServer?.listening) await new Promise<void>((resolve) => restServer.close(() => resolve()));
    await pool?.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  // ------------------------------------------------------------------ 1. Payment lines on 400 receipt + finalize + immutability
  it('adds and deletes D120 payment lines on a 400 receipt draft, enforces C-22 cash cap, finalizes cleanly, and refuses deletion after finalization', async () => {
    // Create a DRAFT 400 receipt
    const draft = await http(restUrl, 'POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        doc_type: '400',
        doc_date: '2026-06-15',
        customer_id: A.customers.b2b1,
        notes: 'קבלה סינתטית לבדיקת D120',
      },
    });
    expect(draft.status, JSON.stringify(draft.body)).toBe(201);
    const docId = draft.body.document_id as string;

    // C-22: Cash > 6,000 ILS (600,000 agorot) on dealer deal must be rejected immediately
    const overCash = await http(restUrl, 'POST', `/v1/documents/${docId}/payment-lines`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        payment_method: '1',
        amount_agorot: 700_000,
      },
    });
    expect(overCash.status, JSON.stringify(overCash.body)).toBe(422);
    expect(String(overCash.body.detail ?? '')).toContain('exceeds statutory DEALER_ANY cap of 600000 agorot (C-22)');

    // Add valid bank transfer line (method '4') + REG-02 recipient signer name
    const line1 = await http(restUrl, 'POST', `/v1/documents/${docId}/payment-lines`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        payment_method: '4',
        bank_code: 12,
        bank_branch: 600,
        bank_account_norm: '123456',
        due_date: '2026-06-15',
        amount_agorot: 25_000,
        recipient_signer_name: 'אסף בודק סינתטי',
      },
    });
    expect(line1.status, JSON.stringify(line1.body)).toBe(200);
    expect(line1.body.payment_line_no).toBe(1);
    expect(line1.body.document_payments_sum_agorot).toBe(25_000);
    expect(line1.body.document_total_inc_vat_agorot).toBe(25_000);
    const line1Id = line1.body.payment_line_id as string;

    // Add a second cash line within C-22 limit, then delete it while DRAFT
    const line2 = await http(restUrl, 'POST', `/v1/documents/${docId}/payment-lines`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        payment_method: '1',
        amount_agorot: 5_000,
      },
    });
    expect(line2.status, JSON.stringify(line2.body)).toBe(200);
    expect(line2.body.document_total_inc_vat_agorot).toBe(30_000);
    const line2Id = line2.body.payment_line_id as string;

    const delDraft = await http(restUrl, 'POST', `/v1/documents/${docId}/payment-lines/${line2Id}/delete`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {},
    });
    expect(delDraft.status, JSON.stringify(delDraft.body)).toBe(200);
    expect(delDraft.body.deleted_payment_line_id).toBe(line2Id);
    expect(delDraft.body.document_payments_sum_agorot).toBe(25_000);
    expect(delDraft.body.document_total_inc_vat_agorot).toBe(25_000);

    // Finalize the 400 receipt
    const fin = await http(restUrl, 'POST', `/v1/documents/${docId}/finalize`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {},
    });
    expect(fin.status, JSON.stringify(fin.body)).toBe(200);
    expect(fin.body.final_status).toBe('FINALIZED');
    expect(fin.body.doc_no).toBeTruthy();
    expect(fin.body.journal_entry_no).toBeTruthy();

    // Deleting a payment line on a FINALIZED document must be refused (409 DOCUMENT_NOT_DRAFT)
    const delFinal = await http(restUrl, 'POST', `/v1/documents/${docId}/payment-lines/${line1Id}/delete`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {},
    });
    expect(delFinal.status, JSON.stringify(delFinal.body)).toBe(409);
    expect(JSON.stringify(delFinal.body)).toContain('DOCUMENT_NOT_DRAFT');
  });

  // ------------------------------------------------------------------ 2. Cheques create + link + list + tenant isolation
  it('creates incoming/outgoing cheques, links to a draft document, and lists with filters and tenant isolation', async () => {
    const draft400 = await http(restUrl, 'POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        doc_type: '400',
        doc_date: '2026-06-16',
        customer_id: A.customers.b2b1,
      },
    });
    expect(draft400.status).toBe(201);
    const draftDocId = draft400.body.document_id as string;

    const inc = await http(restUrl, 'POST', '/v1/cheques', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        direction: 'INCOMING',
        customer_id: A.customers.b2b1,
        bank_code: 12,
        bank_branch: 600,
        bank_account_norm: '987654',
        check_no_norm: '100042',
        due_date: '2026-07-15',
        amount_agorot: 45_000,
        is_non_negotiable: true,
        payee_name: 'חברת תשלומים א סינתטית בע"מ',
        document_id: draftDocId,
      },
    });
    expect(inc.status, JSON.stringify(inc.body)).toBe(201);
    expect(inc.body.direction).toBe('INCOMING');
    expect(inc.body.status).toBe('IN_DRAWER');
    expect(inc.body.base_agorot).toBe(45_000);
    expect((inc.body.linked_payment_line as Record<string, unknown>)?.document_total_inc_vat_agorot).toBe(45_000);
    const incCheckId = inc.body.id as string;

    const out = await http(restUrl, 'POST', '/v1/cheques', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        direction: 'OUTGOING',
        supplier_id: A.suppliers.local1,
        bank_code: 10,
        bank_branch: 800,
        bank_account_norm: '555123',
        check_no_norm: '200077',
        due_date: '2026-07-20',
        amount_agorot: 12_000,
        is_non_negotiable: true,
      },
    });
    expect(out.status, JSON.stringify(out.body)).toBe(201);
    expect(out.body.direction).toBe('OUTGOING');
    expect(out.body.status).toBe('IN_DRAWER');

    // List filtered by direction=INCOMING & status=IN_DRAWER
    const listA = await http(restUrl, 'GET', '/v1/cheques?direction=INCOMING&status=IN_DRAWER', {
      bearer: A.ownerIntegrationKey,
    });
    expect(listA.status).toBe(200);
    const chequesA = listA.body.cheques as Array<{ id: string; direction: string }>;
    expect(chequesA.some((c) => c.id === incCheckId)).toBe(true);
    expect(chequesA.every((c) => c.direction === 'INCOMING')).toBe(true);

    // Tenant B must not see Tenant A's cheques
    const listB = await http(restUrl, 'GET', '/v1/cheques', {
      bearer: B.ownerIntegrationKey,
    });
    expect(listB.status).toBe(200);
    expect((listB.body.cheques as unknown[]).length).toBe(0);
  });

  // ------------------------------------------------------------------ 3. System 1000 WHT certs + effective_wht_rate + Payment Run
  let exemptCertId = '';

  it('imports System 1000 WHT certs (99=0% exempt, 00=no cert/max rate), verifies effective_wht_rate, and creates/populates/submits a supplier payment run', async () => {
    // Import System 1000 batch: supplier1 = '99' (0% exempt), supplier2 = '00' (no cert -> max WHT 30%)
    const imp = await http(restUrl, 'POST', '/v1/suppliers/wht-certs/import-1000', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        records: [
          {
            supplier_id: A.suppliers.local1,
            system1000_section_no: 1,
            system1000_code: '99',
            wht_valid_from: '2026-01-01',
            wht_valid_to: '2026-12-31',
            has_valid_bookkeeping_cert: true,
            bookkeeping_valid_from: '2026-01-01',
            bookkeeping_valid_to: '2026-12-31',
          },
          {
            supplier_id: A.suppliers.local2,
            system1000_section_no: 1,
            system1000_code: '00',
            wht_valid_from: '2026-01-01',
            wht_valid_to: '2026-12-31',
            has_valid_bookkeeping_cert: false,
          },
        ],
      },
    });
    expect(imp.status, JSON.stringify(imp.body)).toBe(201);
    expect(imp.body.imported_count).toBe(2);
    const certs = imp.body.certificates as Array<{ id: string; cert_status: string; withholding_rate_pct: number }>;
    expect(certs[0]).toMatchObject({ cert_status: 'EXEMPT_99', withholding_rate_pct: 0 });
    expect(certs[1]).toMatchObject({ cert_status: 'NO_CERT_00', withholding_rate_pct: 30 });
    exemptCertId = certs[0]!.id;

    // Invalid System 1000 payload: code '99' with non-zero rate must be rejected
    const badImp = await http(restUrl, 'POST', '/v1/suppliers/wht-certs/import-1000', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        supplier_id: A.suppliers.local1,
        system1000_code: '99',
        withholding_rate_pct: 5,
        wht_valid_from: '2027-01-01',
        wht_valid_to: '2027-12-31',
      },
    });
    expect(badImp.status, JSON.stringify(badImp.body)).toBe(400);

    // Create and finalize two 700 supplier invoices (one per supplier) to allocate in the payment run
    const inv1Draft = await http(restUrl, 'POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        doc_type: '700',
        doc_date: '2026-06-10',
        supplier_id: A.suppliers.local1,
        supplier_doc_no: 'SUP1-700-001',
        lines: [
          {
            description: 'שירותי תשתית סינתטיים',
            quantity_scaled4: 10_000,
            unit_price_ex_vat_micros: 1_000_000_000, // 1,000.00 ILS -> 100,000 agorot net + 18,000 VAT = 118,000
            vat_rule_id: A.vatRules.input18Full,
          },
        ],
      },
    });
    expect(inv1Draft.status, JSON.stringify(inv1Draft.body)).toBe(201);
    const inv1Id = inv1Draft.body.document_id as string;
    const inv1Fin = await http(restUrl, 'POST', `/v1/documents/${inv1Id}/finalize`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {},
    });
    expect(inv1Fin.status, JSON.stringify(inv1Fin.body)).toBe(200);

    const inv2Draft = await http(restUrl, 'POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        doc_type: '700',
        doc_date: '2026-06-11',
        supplier_id: A.suppliers.local2,
        supplier_doc_no: 'SUP2-700-001',
        lines: [
          {
            description: 'שירותי תחזוקה סינתטיים',
            quantity_scaled4: 10_000,
            unit_price_ex_vat_micros: 1_000_000_000, // 1,000.00 ILS -> 118,000 inc VAT
            vat_rule_id: A.vatRules.input18Full,
          },
        ],
      },
    });
    expect(inv2Draft.status, JSON.stringify(inv2Draft.body)).toBe(201);
    const inv2Id = inv2Draft.body.document_id as string;
    const inv2Fin = await http(restUrl, 'POST', `/v1/documents/${inv2Id}/finalize`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {},
    });
    expect(inv2Fin.status, JSON.stringify(inv2Fin.body)).toBe(200);

    // Create DRAFT supplier payment run on Tenant A's ILS bank account
    const run = await http(restUrl, 'POST', '/v1/payment-runs', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        rail: 'MASAV_IL',
        source_bank_account_id: A.bank.ils,
        payment_date: '2026-06-20',
      },
    });
    expect(run.status, JSON.stringify(run.body)).toBe(201);
    expect(run.body.status).toBe('DRAFT');
    const runId = run.body.id as string;

    // Add item 1 (supplier1 with System 1000 '99' -> effective_wht_rate = 0%)
    const item1 = await http(restUrl, 'POST', `/v1/payment-runs/${runId}/items`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        supplier_id: A.suppliers.local1,
        wht_system1000_section_no: 1,
        wht_deduction_type_code: '01',
        net_ex_vat_agorot: 100_000,
        vat_agorot: 18_000,
        supplier_document_id: inv1Id,
      },
    });
    expect(item1.status, JSON.stringify(item1.body)).toBe(201);
    expect(item1.body.effective_wht_rate_pct).toBe(0);
    expect(item1.body.wht_rate_pct_applied).toBe(0);
    expect(item1.body.wht_cert_id_snapshot).toBe(exemptCertId);
    expect(item1.body.wht_rate_reason).toBe('EXEMPT_99');
    expect(item1.body.gross_agorot).toBe(118_000);
    expect(item1.body.wht_agorot).toBe(0);
    expect(item1.body.net_payable_agorot).toBe(118_000);

    // Add item 2 (supplier2 with System 1000 '00' -> effective_wht_rate = 30%)
    const item2 = await http(restUrl, 'POST', `/v1/payment-runs/${runId}/items`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        supplier_id: A.suppliers.local2,
        wht_system1000_section_no: 1,
        wht_deduction_type_code: '01',
        net_ex_vat_agorot: 100_000,
        vat_agorot: 18_000,
        supplier_document_id: inv2Id,
      },
    });
    expect(item2.status, JSON.stringify(item2.body)).toBe(201);
    expect(item2.body.effective_wht_rate_pct).toBe(30);
    expect(item2.body.wht_rate_pct_applied).toBe(30);
    expect(item2.body.gross_agorot).toBe(118_000);
    // 30% of 118,000 = 35,400 agorot WHT -> net payable = 82,600 agorot
    expect(item2.body.wht_agorot).toBe(35_400);
    expect(item2.body.net_payable_agorot).toBe(82_600);

    // Submit the payment run cleanly
    const sub = await http(restUrl, 'POST', `/v1/payment-runs/${runId}/submit`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {},
    });
    expect(sub.status, JSON.stringify(sub.body)).toBe(200);
    expect(sub.body.status).toBe('PENDING_APPROVAL');
    expect(sub.body.total_gross_agorot).toBe(236_000);
    expect(sub.body.total_wht_agorot).toBe(35_400);
    expect(sub.body.total_net_payable_agorot).toBe(200_600);
    expect(sub.body.item_count).toBe(2);
  });

  // ------------------------------------------------------------------ 4. Form 102 Monthly Lock (Console-only, irreversible)
  it('locks monthly Form 102 via console session only, blocks REST API keys, refuses duplicate lock, and blocks late WHT postings', async () => {
    // REST API key must be refused (403 CONSOLE_ONLY_OPERATION)
    const apiKeyAttempt = await http(restUrl, 'POST', '/v1/wht/form-102/lock', {
      bearer: A.ownerIntegrationKey,
      body: {
        filing_kind: 'SUPPLIER_WHT',
        tax_year: 2026,
        tax_month: 6,
      },
    });
    expect(apiKeyAttempt.status, JSON.stringify(apiKeyAttempt.body)).toBe(403);

    // Console session locks SUPPLIER_WHT for 2026-06
    const sess = await createConsoleSession(DB, { tenantId: A.tenantId, env: A.env }, A.ownerId, {
      stepup: 'WEBAUTHN',
    });
    const lock1 = await http(restUrl, 'POST', '/v1/wht/form-102/lock', {
      cookie: sess.cookie,
      body: {
        filing_kind: 'SUPPLIER_WHT',
        tax_year: 2026,
        tax_month: 6,
        shaam_receipt_id: 'SHAAM-102-202606-SYN',
      },
    });
    expect(lock1.status, JSON.stringify(lock1.body)).toBe(200);
    expect(lock1.body.status).toBe('LOCKED');
    expect(lock1.body.filing_kind).toBe('SUPPLIER_WHT');
    expect(lock1.body.tax_year).toBe(2026);
    expect(lock1.body.tax_month).toBe(6);
    expect(lock1.body.locked_by).toBe(A.ownerId);
    expect(lock1.body.shaam_receipt_id).toBe('SHAAM-102-202606-SYN');

    // Duplicate lock must fail with 409 FORM102_ALREADY_LOCKED
    const lock2 = await http(restUrl, 'POST', '/v1/wht/form-102/lock', {
      cookie: sess.cookie,
      body: {
        filing_kind: 'SUPPLIER_WHT',
        tax_year: 2026,
        tax_month: 6,
      },
    });
    expect(lock2.status, JSON.stringify(lock2.body)).toBe(409);
    expect(JSON.stringify(lock2.body)).toContain('FORM102_ALREADY_LOCKED');

    // Late posting into ledger.withholding_tax_ledger for locked 2026-06 must be blocked by tg_wht_ledger_guard
    const lateErr = await adminTx(DB, A.tenantId, async (c) => {
      const je = await c.query<{ id: string }>(
        `SELECT id FROM ledger.journal_entries WHERE tenant_id = $1 LIMIT 1`,
        [A.tenantId],
      );
      try {
        await c.query(
          `INSERT INTO ledger.withholding_tax_ledger (
             tenant_id, supplier_id, payment_date, deduction_type_code, system1000_section_no,
             net_payment_ex_vat_agorot, vat_paid_to_supplier_agorot, gross_payment_inc_vat_agorot,
             tax_withheld_agorot, withholding_rate_pct_applied, journal_entry_id, created_by
           )
           VALUES ($1, $2, '2026-06-25', '01', 1, 10000, 1800, 11800, 0, 0, $3, $4)`,
          [A.tenantId, A.suppliers.local1, je.rows[0]!.id, A.ownerId],
        );
        return null;
      } catch (e: unknown) {
        return e as { code?: string; message?: string };
      }
    });
    expect(lateErr).not.toBeNull();
    expect(lateErr?.code).toBe('23514');
    expect(lateErr?.message).toMatch(/Form 102|LOCKED/i);
  });
});
