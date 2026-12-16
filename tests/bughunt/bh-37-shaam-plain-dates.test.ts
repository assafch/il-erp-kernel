// Bug hunt 2026-12-12, round 2: BH-37 — SHAAM date fields are A10 YYYY-MM-DD (spec 04 table 2.1 rows 12-13;
// raw israel-invoices-v2-en.pdf table 2.1 "invoice_date A10 YYYY-MM-DD"). Before the fix the finalize core stored and
// ShaamClient sent invoice_date as YYYY-MM-DDT00:00:00Z.
// Synthetic data only: synthetic tenant and customer, invented amounts.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createFreshTestDatabase, dropTestDatabase } from '../ring1/db-harness.js';
import { Ring2TenantFixture, seedRing2Tenant, withRing2RoleTx } from '../ring2/db-harness.js';
import { ShaamClient, type ShaamApprovalRequest } from '../../src/ring2/shaam-client.js';

const TEST_DB = 'il_erp_bughunt_bh37_test';

const approval = (invoiceDate: string): ShaamApprovalRequest => ({
  invoice_id: '305-SYN000010',
  invoice_type: 305,
  vat_number: 510000037,
  customer_vat_number: 510000045,
  invoice_reference_number: 'SYN000010',
  invoice_date: invoiceDate,
  invoice_issuance_date: '2026-07-16',
  user_name: 'synthetic.op',
  accounting_software_number: 510000037,
  amount_before_discount: 6000,
  discount: 0,
  payment_amount: 6000,
  vat_amount: 1080,
  payment_amount_including_vat: 7080,
});

function capturingClient(cap: Record<string, unknown>[]): ShaamClient {
  return new ShaamClient('SANDBOX', async () => 'tok', async (r) => {
    cap.push(JSON.parse(String(r.body)));
    return { status: 200, headers: {}, body: '{"status":200,"approved":true,"confirmation_number":"000000000"}' };
  });
}

describe('BH-37 SHAAM dates are YYYY-MM-DD', () => {
  let t: Ring2TenantFixture;

  beforeAll(async () => {
    await createFreshTestDatabase(TEST_DB);
    t = await seedRing2Tenant(TEST_DB, {
      environment: 'LIVE',
      vatId: '510000037',
      deductionsFileNo: '910000033',
      legalName: 'חברה סינתטית תאריכים בע"מ',
    });
  }, 120_000);

  afterAll(async () => {
    await dropTestDatabase(TEST_DB);
  });

  it('the finalize core stores invoice_date and invoice_issuance_date as YYYY-MM-DD', async () => {
    const payload = await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, async (c) => {
      const d = await c.query<{ id: string }>(
        `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, customer_id, doc_date, posting_date, value_date,
           vat_period_id, amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
           amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot, created_by)
         VALUES ($1,'305',$2,'DRAFT',$3,'2026-07-02','2026-07-02','2026-07-02',$4,700000,0,0,700000,126000,826000,0,$5)
         RETURNING id`,
        [t.tenantId, t.series['305'], t.customers.b2b1, t.periods2026[7], t.ownerId]
      );
      const docId = d.rows[0]!.id;
      await c.query(
        `INSERT INTO ledger.document_lines (tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
           unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot, vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot)
         VALUES ($1,$2,1,'2','שירות סינתטי',10000,7000000000,0,700000,$3,1800,126000)`,
        [t.tenantId, docId, t.vatRules.output18]
      );
      const f = await c.query<{ final_status: string }>(`SELECT final_status FROM ledger.finalize_document($1,$2,$3)`, [
        t.tenantId,
        docId,
        t.ownerId,
      ]);
      expect(f.rows[0]!.final_status).toBe('PENDING_SHAAM');
      return (
        await c.query<{ request_payload: Record<string, unknown> }>(
          `SELECT request_payload FROM ledger.shaam_allocations WHERE tenant_id = $1 AND document_id = $2`,
          [t.tenantId, docId]
        )
      ).rows[0]!.request_payload;
    });
    expect(payload.invoice_date).toBe('2026-07-02');
    expect(payload.invoice_issuance_date).toMatch(/^\d{4}-\d{2}-\d{2}$/);
  });

  it('Approval and MultiApproval send invoice_date as YYYY-MM-DD', async () => {
    const cap: Record<string, unknown>[] = [];
    const client = capturingClient(cap);
    await client.requestInvoiceApproval(approval('2026-07-15'));
    await client.requestMultiInvoiceApproval([approval('2026-07-15')]);
    expect(cap[0]!.invoice_date).toBe('2026-07-15');
    expect((cap[1]!.invoices_list as Array<Record<string, unknown>>)[0]!.invoice_date).toBe('2026-07-15');
  });

  it('a timestamp invoice_date is refused before any call, not rewritten', async () => {
    const cap: Record<string, unknown>[] = [];
    const client = capturingClient(cap);
    await expect(client.requestInvoiceApproval(approval('2026-07-15T00:00:00Z'))).rejects.toThrow(/SHAAM_INVALID_DATE/);
    await expect(client.requestMultiInvoiceApproval([approval('2026-07-15T00:00:00Z')])).rejects.toThrow(/SHAAM_INVALID_DATE/);
    expect(cap).toHaveLength(0);
  });
});
