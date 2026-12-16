// Bug hunt 2026-12-12, round 2: BH-35 — the SHAAM Approval body built by the finalize core identifies the operator per
// spec 04 table 2.1 rows 6-7 (raw israel-invoices-v2-en.pdf table 2.1): user_id is an integer N9 (operator ID number),
// user_name is A25; one of them is mandatory (error 446). Before migration 0621 the body sent the kernel user UUID as
// user_id and the UUID text (36 characters) as the user_name fallback.
// Synthetic data only: synthetic tenant, customer and user names, invented amounts.
import crypto from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import { adminDbUrl, createFreshTestDatabase, dropTestDatabase } from '../ring1/db-harness.js';
import { Ring2TenantFixture, seedRing2Tenant, withRing2RoleTx } from '../ring2/db-harness.js';
import { ShaamClient } from '../../src/ring2/shaam-client.js';

const TEST_DB = 'il_erp_bughunt_bh35_test';

interface Alloc {
  status: string;
  payload: Record<string, unknown>;
  payloadText: string;
  sha: string;
}

/** A 305 of 10,000.00 + 18% VAT in July 2026 (above the SHAAM threshold): finalize -> PENDING_SHAAM + allocation row. */
async function finalizeAboveThreshold(t: Ring2TenantFixture): Promise<Alloc> {
  return withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, async (c) => {
    const d = await c.query<{ id: string }>(
      `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, customer_id, doc_date, posting_date, value_date,
         vat_period_id, amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
         amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot, created_by)
       VALUES ($1,'305',$2,'DRAFT',$3,'2026-07-01','2026-07-01','2026-07-01',$4,1000000,0,0,1000000,180000,1180000,0,$5)
       RETURNING id`,
      [t.tenantId, t.series['305'], t.customers.b2b1, t.periods2026[7], t.ownerId]
    );
    const docId = d.rows[0]!.id;
    await c.query(
      `INSERT INTO ledger.document_lines (tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
         unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot, vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot)
       VALUES ($1,$2,1,'2','שירות סינתטי',10000,10000000000,0,1000000,$3,1800,180000)`,
      [t.tenantId, docId, t.vatRules.output18]
    );
    const f = await c.query<{ final_status: string }>(`SELECT final_status FROM ledger.finalize_document($1,$2,$3)`, [
      t.tenantId,
      docId,
      t.ownerId,
    ]);
    const a = await c.query<{ request_payload: Record<string, unknown>; payload_text: string; sha: string }>(
      `SELECT request_payload, request_payload::text AS payload_text, encode(payload_sha256, 'hex') AS sha
         FROM ledger.shaam_allocations WHERE tenant_id = $1 AND document_id = $2`,
      [t.tenantId, docId]
    );
    return { status: f.rows[0]!.final_status, payload: a.rows[0]!.request_payload, payloadText: a.rows[0]!.payload_text, sha: a.rows[0]!.sha };
  });
}

async function setOwnerFullName(t: Ring2TenantFixture, fullName: string): Promise<void> {
  const c = new Client({ connectionString: adminDbUrl(TEST_DB) });
  await c.connect();
  try {
    await c.query(`UPDATE ledger.users SET full_name = $1 WHERE tenant_id = $2 AND id = $3`, [fullName, t.tenantId, t.ownerId]);
  } finally {
    await c.end();
  }
}

describe('BH-35 SHAAM Approval body: operator user_id (N9) / user_name (A25)', () => {
  let t: Ring2TenantFixture;

  beforeAll(async () => {
    await createFreshTestDatabase(TEST_DB);
    t = await seedRing2Tenant(TEST_DB, {
      environment: 'LIVE',
      vatId: '510000037',
      deductionsFileNo: '910000033',
      legalName: 'חברה סינתטית הקצאה בע"מ',
    });
  }, 120_000);

  afterAll(async () => {
    await dropTestDatabase(TEST_DB);
  });

  it('sends no UUID as user_id, and a user_name of 1-25 characters', async () => {
    await setOwnerFullName(t, 'בעלים סינתטי');
    const a = await finalizeAboveThreshold(t);
    expect(a.status).toBe('PENDING_SHAAM');
    expect('user_id' in a.payload).toBe(false);
    expect(a.payload.user_name).toBe('בעלים סינתטי');
    // payload_sha256 is still the digest of the stored payload
    expect(a.sha).toBe(crypto.createHash('sha256').update(a.payloadText, 'utf8').digest('hex'));
  });

  it('cuts a long full name to 25 characters', async () => {
    const longName = 'משתמש סינתטי עם שם ארוך מאוד לבדיקת אורך השדה';
    await setOwnerFullName(t, longName);
    const a = await finalizeAboveThreshold(t);
    expect('user_id' in a.payload).toBe(false);
    expect(a.payload.user_name).toBe([...longName].slice(0, 25).join(''));
    expect([...(a.payload.user_name as string)].length).toBe(25);
  });

  it('falls back to the username (never the UUID) when the full name is blank', async () => {
    await setOwnerFullName(t, '   ');
    const a = await finalizeAboveThreshold(t);
    const u = await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, async (c) =>
      (await c.query<{ username: string }>(`SELECT username FROM ledger.users WHERE id = $1`, [t.ownerId])).rows[0]!.username
    );
    expect(a.payload.user_name).toBe(u);
    expect(String(a.payload.user_name)).not.toContain(t.ownerId);
    expect('user_id' in a.payload).toBe(false);
  });

  it('ShaamClient forwards the stored payload unchanged', async () => {
    await setOwnerFullName(t, 'בעלים סינתטי');
    const a = await finalizeAboveThreshold(t);
    let wire: Record<string, unknown> | null = null;
    const client = new ShaamClient('SANDBOX', async () => 'tok', async (r) => {
      wire = JSON.parse(String(r.body));
      return { status: 200, headers: {}, body: '{"status":200,"approved":true,"confirmation_number":"000000000"}' };
    });
    await client.requestInvoiceApproval(a.payload as never);
    expect(wire).toEqual(a.payload);
  });
});
