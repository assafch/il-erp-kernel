// Bug hunt 2026-12-12, round 2: BH-36 — ShaamClient.submitInvoiceDecision follows spec 04 section 4.4 table 4.1
// (raw israel-invoices-v2-en.pdf section 4.2, table 4.1):
//   path InvoiceDecisionApi/v1/{Cancel|Continue|FurtherObjection} (spec 04 lines 141-143);
//   body invoice_id (A50, M), vat_number (N9, M), authorized_company (N9, CM), user_id (N9, CM) or user_name (A25, CM)
//   with one of them mandatory (error 446), accounting_software_number (N9, M).
// Before the fix the path was Invoice-decision/v1 and the body held only invoice_id, vat_number and reason.
// Synthetic data only.
import { describe, expect, it } from 'vitest';
import { ShaamClient, shaamAccountingSoftwareNumber } from '../../src/ring2/shaam-client.js';

type Captured = { url: string; body: Record<string, unknown> };

function capturingClient(cap: Captured[]): ShaamClient {
  return new ShaamClient('SANDBOX', async () => 'tok', async (r) => {
    cap.push({ url: r.url, body: JSON.parse(String(r.body)) });
    return { status: 200, headers: {}, body: '{"status":200,"message":"Decision accepted"}' };
  });
}

describe('BH-36 SHAAM InvoiceDecisionApi/v1 path and body', () => {
  it('posts to InvoiceDecisionApi/v1/{decision} with the table 4.1 body', async () => {
    const cap: Captured[] = [];
    const client = capturingClient(cap);
    for (const d of ['Cancel', 'Continue', 'FurtherObjection'] as const) {
      await client.submitInvoiceDecision(d, {
        invoice_id: '305-SYN000001',
        vat_number: 510000037,
        user_name: 'synthetic.op',
        accounting_software_number: 510000037,
      });
    }
    expect(cap.map((c) => c.url)).toEqual([
      'https://ita-api.taxes.gov.il/shaam/tsandbox/InvoiceDecisionApi/v1/Cancel',
      'https://ita-api.taxes.gov.il/shaam/tsandbox/InvoiceDecisionApi/v1/Continue',
      'https://ita-api.taxes.gov.il/shaam/tsandbox/InvoiceDecisionApi/v1/FurtherObjection',
    ]);
    for (const c of cap) {
      expect(c.body).toEqual({
        invoice_id: '305-SYN000001',
        vat_number: 510000037,
        user_name: 'synthetic.op',
        accounting_software_number: 510000037,
      });
    }
  });

  it('sends authorized_company and user_id when given, and never a field outside table 4.1', async () => {
    const cap: Captured[] = [];
    await capturingClient(cap).submitInvoiceDecision('Continue', {
      invoice_id: '305-SYN000002',
      vat_number: 510000037,
      authorized_company: 510000045,
      user_id: 100000009,
      accounting_software_number: 123456,
      reason: 'not a table 4.1 field',
    } as never);
    expect(Object.keys(cap[0]!.body).sort()).toEqual(
      ['accounting_software_number', 'authorized_company', 'invoice_id', 'user_id', 'vat_number'].sort()
    );
    expect(cap[0]!.body.user_id).toBe(100000009);
  });

  it('refuses a body without user_id and user_name (SHAAM error 446), before any call', async () => {
    const cap: Captured[] = [];
    await expect(
      capturingClient(cap).submitInvoiceDecision('Cancel', {
        invoice_id: '305-SYN000003',
        vat_number: 510000037,
        accounting_software_number: 510000037,
      })
    ).rejects.toThrow(/SHAAM_OPERATOR_REQUIRED/);
    expect(cap).toHaveLength(0);
  });

  it('refuses a user_name above 25 characters, a user_id above 9 digits and a missing software number', async () => {
    const client = capturingClient([]);
    const base = { invoice_id: '305-SYN000004', vat_number: 510000037, accounting_software_number: 510000037 };
    await expect(client.submitInvoiceDecision('Cancel', { ...base, user_name: 'x'.repeat(26) })).rejects.toThrow(
      /SHAAM_INVALID_USER_NAME/
    );
    await expect(client.submitInvoiceDecision('Cancel', { ...base, user_id: 1_000_000_000 })).rejects.toThrow(
      /SHAAM_INVALID_USER_ID/
    );
    await expect(
      client.submitInvoiceDecision('Cancel', { invoice_id: '305-SYN000004', vat_number: 510000037, user_name: 'op' } as never)
    ).rejects.toThrow(/SHAAM_INVALID_ACCOUNTING_SOFTWARE_NUMBER/);
  });

  it('accounting_software_number: the registration certificate, else the issuer VAT id in self-use mode', () => {
    expect(shaamAccountingSoftwareNumber('00000000', '510000037')).toBe(510000037);
    expect(shaamAccountingSoftwareNumber('12345678', '510000037')).toBe(12345678);
    expect(shaamAccountingSoftwareNumber(null, '510000037')).toBe(510000037);
  });
});
