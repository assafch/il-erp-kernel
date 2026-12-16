// WP-10 (open-item-settlement) Integration Tests:
// - GET /v1/open-items lists opening AR & AP journal lines from cutover alongside
//   finalized documents, with filters and strict tenant isolation.
// - POST /v1/reconciliations/internal matches a receipt against an opening AR line,
//   reducing open balance to 0, and POST /v1/reconciliations/internal/:id/cancel
//   restores open balances cleanly with mandatory reason & audit.
// - POST /v1/ar/settle-open-items settles an opening AR line and leaves an on-account
//   remainder open when allow_on_account_remainder=true (and rejects with
//   UNAPPLIED_AMOUNT when false).
// - POST /v1/payment-runs/:id/items/:itemId/allocate-opening-je allocates a supplier
//   payment run item against an open AP OPENING_BALANCE journal line and enforces
//   allocated_gross_agorot <= open_amount_agorot.
import { randomUUID } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { OPEN_ITEM_MODULE } from '../../src/layer5/open-item-routes.js';
import { createRestServer } from '../../src/layer5/rest.js';
import { ROUTE_MODULES } from '../../src/layer5/route-modules.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import { adminTx } from '../ring4/pack-a-harness.js';
import { gatewayPool, http, type L5Fixture, LOOPBACK, seedL5Tenant } from './l5-harness.js';

const DB = `il_erp_wp10_${randomUUID().slice(0, 8)}`;
let A: L5Fixture;
let B: L5Fixture;
let pool: Pool;
let restServer: Server;
let restUrl = '';

// Seeded opening-balance journal lines for Tenant A
let openingArB2b1LineId = ''; // 100,000 agorot DEBIT on A.customers.b2b1
let openingArB2b2LineId = ''; //  60,000 agorot DEBIT on A.customers.b2b2
let openingApSup1LineId = ''; //  80,000 agorot CREDIT on A.suppliers.local1
let cust1AcctId = '';
let cust2AcctId = '';
let sup1AcctId = '';
let bankAcctId = '';

describe('WP-10: Open-Item Settlement, Internal Reconciliation, AR On-Account & AP Opening JE Allocation', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedL5Tenant(DB, {
      env: 'SANDBOX',
      vatId: '510001019',
      deductionsFileNo: '910001015',
      legalName: 'חברת התאמות א סינתטית בע"מ',
    });
    B = await seedL5Tenant(DB, {
      env: 'SANDBOX',
      vatId: '510001027',
      deductionsFileNo: '910001023',
      legalName: 'חברת התאמות ב סינתטית בע"מ',
    });

    // Resolve GL accounts & ensure an OPENING fiscal period exists, then post an OPENING_BALANCE JE
    // simulating cutover open AR & AP items from Priority (31.12 -> 01.01).
    await adminTx(DB, A.tenantId, async (c) => {
      const custs = await c.query<{ id: string; gl_account_id: string }>(
        `SELECT id, gl_account_id FROM ledger.customers WHERE tenant_id = $1 AND id = ANY($2::uuid[])`,
        [A.tenantId, [A.customers.b2b1, A.customers.b2b2]],
      );
      cust1AcctId = custs.rows.find((r) => r.id === A.customers.b2b1)!.gl_account_id;
      cust2AcctId = custs.rows.find((r) => r.id === A.customers.b2b2)!.gl_account_id;

      sup1AcctId = (
        await c.query<{ gl_account_id: string }>(
          `SELECT gl_account_id FROM ledger.suppliers WHERE tenant_id = $1 AND id = $2`,
          [A.tenantId, A.suppliers.local1],
        )
      ).rows[0]!.gl_account_id;

      // Find bank account or equity account allowing manual posting for balancing the opening JE
      const bankRes = await c.query<{ id: string }>(
        `SELECT id FROM ledger.gl_accounts WHERE tenant_id = $1 AND allow_manual_posting = true AND system_role = 'BANK_OPERATING' LIMIT 1`,
        [A.tenantId],
      );
      bankAcctId =
        bankRes.rows[0]?.id ??
        (
          await c.query<{ id: string }>(
            `SELECT id FROM ledger.gl_accounts WHERE tenant_id = $1 AND allow_manual_posting = true LIMIT 1`,
            [A.tenantId],
          )
        ).rows[0]!.id;

      // Use the tenant's latest OPENING fiscal period (2026-01-01)
      const fp = (
        await c.query<{ id: string; fiscal_year_id: string; start_date: string }>(
          `SELECT id, fiscal_year_id, start_date::text
             FROM ledger.fiscal_periods
            WHERE tenant_id = $1 AND period_kind = 'OPENING'
            ORDER BY start_date DESC
            LIMIT 1`,
          [A.tenantId],
        )
      ).rows[0]!;

      // Create balanced OPENING_BALANCE journal entry (DR AR1 100k + DR AR2 60k = CR AP1 80k + CR Equity/Bank 80k)
      const jeId = (
        await c.query<{ id: string }>(
          `INSERT INTO ledger.journal_entries (
             tenant_id, fiscal_year_id, fiscal_period_id, status, sign_mode, entry_mode,
             entry_type_label, posting_date, doc_date, value_date,
             ref_1, description, source_system, created_by
           ) VALUES (
             $1, $2, $3, 'DRAFT', 'POSITIVE', 'OPENING_BALANCE',
             'יתרות פתיחה', $5::date, $5::date, $5::date,
             'OPEN-2026', 'יתרות פתיחה ממעבר פריוריטי', 'PRIORITY', $4
           ) RETURNING id`,
          [A.tenantId, fp.fiscal_year_id, fp.id, A.ownerId, fp.start_date],
        )
      ).rows[0]!.id;

      const l1 = (
        await c.query<{ id: string }>(
          `INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, line_ref_1, line_memo)
           VALUES ($1, $2, 1, $3, 'DEBIT', 100000, 'OLD-INV-2025-1', 'חשבונית פתוחה לקוח 1') RETURNING id`,
          [A.tenantId, jeId, cust1AcctId],
        )
      ).rows[0]!.id;

      const l2 = (
        await c.query<{ id: string }>(
          `INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, line_ref_1, line_memo)
           VALUES ($1, $2, 2, $3, 'DEBIT', 60000, 'OLD-INV-2025-2', 'חשבונית פתוחה לקוח 2') RETURNING id`,
          [A.tenantId, jeId, cust2AcctId],
        )
      ).rows[0]!.id;

      const l3 = (
        await c.query<{ id: string }>(
          `INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, line_ref_1, line_memo)
           VALUES ($1, $2, 3, $3, 'CREDIT', 80000, 'OLD-SUP-2025-1', 'חשבונית ספק פתוחה מ-2025') RETURNING id`,
          [A.tenantId, jeId, sup1AcctId],
        )
      ).rows[0]!.id;

      await c.query(
        `INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, line_memo)
         VALUES ($1, $2, 4, $3, 'CREDIT', 80000, 'איזון יתרת פתיחה')`,
        [A.tenantId, jeId, bankAcctId],
      );

      // Post the opening JE in a bound owner session
      await c.query(`SELECT ledger.bind_authenticated_session($1, $2)`, [A.tenantId, A.ownerIntegrationKey]);
      await c.query(`SELECT ledger.post_entry($1, $2, $3, $4, NULL)`, [
        A.tenantId,
        jeId,
        A.ownerId,
        A.ownerIntegrationKeyId,
      ]);

      openingArB2b1LineId = l1;
      openingArB2b2LineId = l2;
      openingApSup1LineId = l3;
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

  // ------------------------------------------------------------------ 1. GET /v1/open-items
  it('lists opening AR & AP journal lines alongside finalized documents and enforces tenant isolation', async () => {
    // Also create & finalize a 305 invoice for customer b2b1 (59,000 agorot = 50,000 + 9,000 VAT)
    const invDraft = await http(restUrl, 'POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        doc_type: '305',
        doc_date: '2026-06-15',
        customer_id: A.customers.b2b1,
        lines: [
          {
            description: 'שירותי ייעוץ סינתטיים',
            quantity_scaled4: 10_000,
            unit_price_ex_vat_micros: 500_000_000, // 500.00 ILS -> 50,000 agorot + 9,000 VAT = 59,000
            vat_rule_id: A.vatRules.output18,
          },
        ],
      },
    });
    expect(invDraft.status, JSON.stringify(invDraft.body)).toBe(201);
    const invId = invDraft.body.document_id as string;

    const invFin = await http(restUrl, 'POST', `/v1/documents/${invId}/finalize`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {},
    });
    expect(invFin.status, JSON.stringify(invFin.body)).toBe(200);

    // Query GET /v1/open-items filtered by customer_id = b2b1 -> must see BOTH opening line AND 305 doc line
    const arList = await http(restUrl, 'GET', `/v1/open-items?customer_id=${A.customers.b2b1}`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(arList.status, JSON.stringify(arList.body)).toBe(200);
    const arItems = arList.body.items as Array<Record<string, unknown>>;
    expect(arItems.length).toBe(2);
    const openingRow = arItems.find((x) => x.journal_line_id === openingArB2b1LineId);
    const docRow = arItems.find((x) => x.source_doc_id === invId);
    expect(openingRow).toMatchObject({
      entry_mode: 'OPENING_BALANCE',
      open_signed_agorot: 100_000,
      customer_id: A.customers.b2b1,
    });
    expect(docRow).toMatchObject({
      source_doc_type: '305',
      open_signed_agorot: 59_000,
      customer_id: A.customers.b2b1,
    });
    expect(arList.body.total_open_signed_agorot).toBe(159_000);

    // Query GET /v1/open-items filtered by supplier_id = local1 -> must see opening AP line (-80,000)
    const apList = await http(restUrl, 'GET', `/v1/open-items?supplier_id=${A.suppliers.local1}`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(apList.status, JSON.stringify(apList.body)).toBe(200);
    const apItems = apList.body.items as Array<Record<string, unknown>>;
    expect(apItems.some((x) => x.journal_line_id === openingApSup1LineId && x.open_signed_agorot === -80_000)).toBe(
      true,
    );

    // Tenant B must not see Tenant A's open items
    const bList = await http(restUrl, 'GET', '/v1/open-items', {
      bearer: B.ownerIntegrationKey,
    });
    expect(bList.status, JSON.stringify(bList.body)).toBe(200);
    const bItems = bList.body.items as Array<Record<string, unknown>>;
    expect(bItems.some((x) => x.journal_line_id === openingArB2b1LineId)).toBe(false);
  });

  // ------------------------------------------------------------------ 2. Internal reconciliation create & cancel
  it('matches a receipt against an opening AR line via POST /v1/reconciliations/internal, reduces open balance to 0, and cancel restores it', async () => {
    // Create and finalize a 400 receipt for 100,000 agorot from customer b2b1
    const rcptDraft = await http(restUrl, 'POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        doc_type: '400',
        doc_date: '2026-06-20',
        customer_id: A.customers.b2b1,
        notes: 'קבלה לכיסוי יתרת פתיחה',
      },
    });
    expect(rcptDraft.status, JSON.stringify(rcptDraft.body)).toBe(201);
    const rcptId = rcptDraft.body.document_id as string;

    const payLine = await http(restUrl, 'POST', `/v1/documents/${rcptId}/payment-lines`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        payment_method: '4',
        bank_code: 12,
        bank_branch: 600,
        bank_account_norm: '123456',
        due_date: '2026-06-20',
        amount_agorot: 100_000,
        recipient_signer_name: 'אסף בודק סינתטי',
      },
    });
    expect(payLine.status, JSON.stringify(payLine.body)).toBe(200);

    const rcptFin = await http(restUrl, 'POST', `/v1/documents/${rcptId}/finalize`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {},
    });
    expect(rcptFin.status, JSON.stringify(rcptFin.body)).toBe(200);

    // Find the receipt's open AR credit journal_line_id via GET /v1/open-items
    const openBefore = await http(restUrl, 'GET', `/v1/open-items?customer_id=${A.customers.b2b1}`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(openBefore.status).toBe(200);
    const rcptLine = (openBefore.body.items as Array<Record<string, unknown>>).find(
      (x) => x.source_doc_id === rcptId && x.open_signed_agorot === -100_000,
    );
    expect(rcptLine).toBeDefined();
    const rcptJlId = rcptLine!.journal_line_id as string;

    // Create internal reconciliation matching openingArB2b1LineId (+100,000) and rcptJlId (-100,000)
    const rec = await http(restUrl, 'POST', '/v1/reconciliations/internal', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        account_id: cust1AcctId,
        recon_date: '2026-06-20',
        lines: [
          { journal_line_id: openingArB2b1LineId, allocated_signed_agorot: 100_000 },
          { journal_line_id: rcptJlId, allocated_signed_agorot: -100_000 },
        ],
      },
    });
    expect(rec.status, JSON.stringify(rec.body)).toBe(201);
    expect(rec.body.status).toBe('ACTIVE');
    const reconId = rec.body.reconciliation_id as string;

    // Verify neither line appears in open items now
    const openAfter = await http(restUrl, 'GET', `/v1/open-items?customer_id=${A.customers.b2b1}`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(openAfter.status).toBe(200);
    const afterIds = (openAfter.body.items as Array<Record<string, unknown>>).map((x) => x.journal_line_id);
    expect(afterIds).not.toContain(openingArB2b1LineId);
    expect(afterIds).not.toContain(rcptJlId);

    // With only_open=false, opening line appears with open_signed_agorot = 0
    const allLines = await http(
      restUrl,
      'GET',
      `/v1/open-items?customer_id=${A.customers.b2b1}&only_open=false`,
      { bearer: A.ownerIntegrationKey },
    );
    expect(allLines.status).toBe(200);
    const closedOpening = (allLines.body.items as Array<Record<string, unknown>>).find(
      (x) => x.journal_line_id === openingArB2b1LineId,
    );
    expect(closedOpening?.open_signed_agorot).toBe(0);

    // Cancel the reconciliation -> restores open balance cleanly
    const cancel = await http(restUrl, 'POST', `/v1/reconciliations/internal/${reconId}/cancel`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        reason: 'תיקון התאמה שגויה בבדיקת אינטגרציה',
      },
    });
    expect(cancel.status, JSON.stringify(cancel.body)).toBe(200);
    expect(cancel.body.status).toBe('CANCELLED');

    const openRestored = await http(restUrl, 'GET', `/v1/open-items?customer_id=${A.customers.b2b1}`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(openRestored.status).toBe(200);
    const restoredOpening = (openRestored.body.items as Array<Record<string, unknown>>).find(
      (x) => x.journal_line_id === openingArB2b1LineId,
    );
    expect(restoredOpening?.open_signed_agorot).toBe(100_000);
  });

  // ------------------------------------------------------------------ 3. POST /v1/ar/settle-open-items + on-account remainder
  it('settles an opening AR line with on-account remainder when allow_on_account_remainder=true, and rejects remainder when false', async () => {
    // Customer b2b2 has an opening AR debit of 60,000 agorot (openingArB2b2LineId).
    // Customer pays 85,000 agorot (leaving 25,000 agorot on-account credit).
    const rcptDraft = await http(restUrl, 'POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        doc_type: '400',
        doc_date: '2026-06-22',
        customer_id: A.customers.b2b2,
        notes: 'תשלום לקוח עם יתרה על חשבון',
      },
    });
    expect(rcptDraft.status, JSON.stringify(rcptDraft.body)).toBe(201);
    const rcptId = rcptDraft.body.document_id as string;

    const payLine = await http(restUrl, 'POST', `/v1/documents/${rcptId}/payment-lines`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        payment_method: '4',
        bank_code: 12,
        bank_branch: 600,
        bank_account_norm: '987654',
        due_date: '2026-06-22',
        amount_agorot: 85_000,
        recipient_signer_name: 'אסף בודק סינתטי',
      },
    });
    expect(payLine.status, JSON.stringify(payLine.body)).toBe(200);

    const rcptFin = await http(restUrl, 'POST', `/v1/documents/${rcptId}/finalize`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {},
    });
    expect(rcptFin.status, JSON.stringify(rcptFin.body)).toBe(200);

    // 3a. Without allow_on_account_remainder (false) -> MUST fail with UNAPPLIED_AMOUNT (422)
    const rejectRem = await http(restUrl, 'POST', '/v1/ar/settle-open-items', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        customer_id: A.customers.b2b2,
        payment_document_id: rcptId,
        recon_date: '2026-06-22',
        allow_on_account_remainder: false,
        allocations: [{ journal_line_id: openingArB2b2LineId, amount_agorot: 60_000 }],
      },
    });
    expect(rejectRem.status, JSON.stringify(rejectRem.body)).toBe(422);
    expect(rejectRem.body.code).toBe('UNAPPLIED_AMOUNT');

    // 3b. With allow_on_account_remainder=true -> succeeds, closes opening line, leaves 25,000 credit open on account
    const settleOk = await http(restUrl, 'POST', '/v1/ar/settle-open-items', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        customer_id: A.customers.b2b2,
        payment_document_id: rcptId,
        recon_date: '2026-06-22',
        allow_on_account_remainder: true,
        allocations: [{ journal_line_id: openingArB2b2LineId, amount_agorot: 60_000 }],
      },
    });
    expect(settleOk.status, JSON.stringify(settleOk.body)).toBe(201);
    expect(settleOk.body).toMatchObject({
      customer_id: A.customers.b2b2,
      payment_open_before_agorot: 85_000,
      applied_total_agorot: 60_000,
      on_account_remainder_agorot: 25_000,
    });

    // Verify customer b2b2 open items: openingArB2b2LineId is closed (gone), receipt remains open at -25,000 agorot!
    const b2b2Open = await http(restUrl, 'GET', `/v1/open-items?customer_id=${A.customers.b2b2}`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(b2b2Open.status).toBe(200);
    const b2b2Items = b2b2Open.body.items as Array<Record<string, unknown>>;
    expect(b2b2Items.length).toBe(1);
    expect(b2b2Items[0]).toMatchObject({
      source_doc_id: rcptId,
      open_signed_agorot: -25_000,
      open_abs_agorot: 25_000,
    });
  });

  // ------------------------------------------------------------------ 4. AP payment run allocation over opening AP JE line
  it('allocates a supplier payment run item against an opening AP journal line and enforces allocated_gross_agorot <= open_amount_agorot', async () => {
    // Import WHT exemption cert for supplier local1 so payment run item can be added cleanly
    const wht = await http(restUrl, 'POST', '/v1/suppliers/wht-certs/import-1000', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        supplier_id: A.suppliers.local1,
        system1000_section_no: 1,
        system1000_code: '99',
        wht_valid_from: '2026-01-01',
        wht_valid_to: '2026-12-31',
        has_valid_bookkeeping_cert: true,
        bookkeeping_valid_from: '2026-01-01',
        bookkeeping_valid_to: '2026-12-31',
      },
    });
    expect(wht.status, JSON.stringify(wht.body)).toBe(201);

    // Ensure a bank account exists for payment run creation
    const bankAccountId = await adminTx(DB, A.tenantId, async (c) => {
      const existing = await c.query<{ id: string }>(
        `SELECT id FROM ledger.bank_accounts WHERE tenant_id = $1 LIMIT 1`,
        [A.tenantId],
      );
      if (existing.rows[0]) return existing.rows[0].id;
      return (
        await c.query<{ id: string }>(
          `INSERT INTO ledger.bank_accounts (tenant_id, gl_account_id, bank_code, branch_code, account_no, currency_code, account_name)
           VALUES ($1, $2, 12, 600, '555666', 'ILS', 'חשבון בנק תפעולי סינתטי') RETURNING id`,
          [A.tenantId, bankAcctId],
        )
      ).rows[0]!.id;
    });

    // Create DRAFT payment run
    const run = await http(restUrl, 'POST', '/v1/payment-runs', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        source_bank_account_id: bankAccountId,
        rail: 'DOMESTIC_WIRE',
        payment_date: '2026-06-25',
      },
    });
    expect(run.status, JSON.stringify(run.body)).toBe(201);
    const runId = run.body.id as string;

    // Add supplier local1 item for 80,000 agorot (matching openingApSup1LineId) without a 700 doc
    const item = await http(restUrl, 'POST', `/v1/payment-runs/${runId}/items`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        supplier_id: A.suppliers.local1,
        net_ex_vat_agorot: 80_000,
        vat_agorot: 0,
      },
    });
    expect(item.status, JSON.stringify(item.body)).toBe(201);
    const itemId = item.body.id as string;

    // 4a. Over-allocation (80,001 > 80,000 open) MUST be rejected
    const overAlloc = await http(
      restUrl,
      'POST',
      `/v1/payment-runs/${runId}/items/${itemId}/allocate-opening-je`,
      {
        bearer: A.ownerIntegrationKey,
        idem: randomUUID(),
        body: {
          opening_journal_line_id: openingApSup1LineId,
          allocated_gross_agorot: 80_001,
        },
      },
    );
    expect(overAlloc.status, JSON.stringify(overAlloc.body)).toBe(422);
    expect(String(overAlloc.body.detail ?? '')).toContain('AP open 80000');

    // 4b. Valid allocation (80,000 <= 80,000 open) MUST succeed
    const okAlloc = await http(
      restUrl,
      'POST',
      `/v1/payment-runs/${runId}/items/${itemId}/allocate-opening-je`,
      {
        bearer: A.ownerIntegrationKey,
        idem: randomUUID(),
        body: {
          opening_journal_line_id: openingApSup1LineId,
          allocated_gross_agorot: 80_000,
        },
      },
    );
    expect(okAlloc.status, JSON.stringify(okAlloc.body)).toBe(201);
    expect(okAlloc.body).toMatchObject({
      payment_run_id: runId,
      payment_run_item_id: itemId,
      supplier_id: A.suppliers.local1,
      allocation_target_kind: 'OPENING_JE',
      opening_journal_line_id: openingApSup1LineId,
      allocated_gross_agorot: 80_000,
      open_before_agorot: 80_000,
      open_after_agorot: 0,
    });
  });

  // ------------------------------------------------------------------ 5. Security & contract invariants
  it('enforces SECURITY DEFINER, il_erp_guard ownership, search_path pinning, and REVOKE ALL FROM PUBLIC on all WP-10 gw_* functions', async () => {
    const expectedProcs = Object.values(OPEN_ITEM_MODULE.operations)
      .map((op) => op.proc.replace(/^ledger\./, ''))
      .sort();
    expect(expectedProcs).toEqual([
      'gw_ar_settle_open_items',
      'gw_open_items_list',
      'gw_payment_run_allocate_opening_je',
      'gw_reconciliation_cancel',
      'gw_reconciliation_create',
    ]);

    await adminTx(DB, A.tenantId, async (c) => {
      const res = await c.query<{
        proname: string;
        owner: string;
        secdef: boolean;
        pub: boolean;
        cfg: string[] | null;
      }>(
        `SELECT p.proname,
                pg_get_userbyid(p.proowner) AS owner,
                p.prosecdef AS secdef,
                (p.proacl IS NULL OR EXISTS (SELECT 1 FROM aclexplode(p.proacl) x WHERE x.grantee = 0)) AS pub,
                p.proconfig AS cfg
           FROM pg_proc p
          WHERE p.pronamespace = 'ledger'::regnamespace
            AND p.proname = ANY($1::text[])
          ORDER BY p.proname`,
        [expectedProcs],
      );
      expect(res.rows).toHaveLength(expectedProcs.length);
      for (const row of res.rows) {
        expect(row.owner, row.proname).toBe('il_erp_guard');
        expect(row.secdef, row.proname).toBe(true);
        expect(row.pub, row.proname).toBe(false);
        expect((row.cfg ?? []).some((x) => x.startsWith('search_path=')), row.proname).toBe(true);
      }
    });
  });
});
