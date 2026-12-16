// Bug hunt 2026-12-12, round 2: BH-41 — finalize must not deadlock (40P01) when concurrent requests each insert a
// draft and finalize it in the same transaction (C-02: 50 parallel requests give 50 consecutive numbers).
// The draft INSERT takes FOR KEY SHARE on the parent rows through the foreign keys (customer, document_series,
// credited source document and line). Before migration 0621 the finalize core asked FOR UPDATE on those rows, so two
// such transactions waited on each other.
// Synthetic data only: synthetic tenant, synthetic customers, invented amounts.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import { adminDbUrl, createFreshTestDatabase, directSqlDbUrl, dropTestDatabase } from '../ring1/db-harness.js';
import { Ring2TenantFixture, seedRing2Tenant, withRing2RoleTx } from '../ring2/db-harness.js';

const TEST_DB = 'il_erp_bughunt_bh41_test';
const PARALLEL = 50;

async function openTx(t: Ring2TenantFixture): Promise<Client> {
  const c = new Client({ connectionString: directSqlDbUrl(TEST_DB) });
  await c.connect();
  await c.query('BEGIN');
  await c.query('SET LOCAL ROLE il_erp_tier3_post');
  await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [t.tenantId]);
  return c;
}

/** A 305 draft: one line, qty 1, net 100.00 + 18% VAT, on the given customer and the default 305 series. */
async function insert305(c: Client, t: Ring2TenantFixture, customerId: string): Promise<{ docId: string; lineId: string }> {
  const d = await c.query<{ id: string }>(
    `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, customer_id, doc_date, posting_date, value_date,
       vat_period_id, amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
       amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot, created_by)
     VALUES ($1,'305',$2,'DRAFT',$3,'2026-06-15','2026-06-15','2026-06-15',$4,10000,0,0,10000,1800,11800,0,$5) RETURNING id`,
    [t.tenantId, t.series['305'], customerId, t.periods2026[6], t.ownerId]
  );
  const docId = d.rows[0]!.id;
  const l = await c.query<{ id: string }>(
    `INSERT INTO ledger.document_lines (tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
       unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot, vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot)
     VALUES ($1,$2,1,'2','פריט סינתטי',10000,100000000,0,10000,$3,1800,1800) RETURNING id`,
    [t.tenantId, docId, t.vatRules.output18]
  );
  return { docId, lineId: l.rows[0]!.id };
}

/** A 330 credit draft for 10.00 + VAT against one line of a finalized 305 (line link CREDIT_AGAINST). */
async function insert330(c: Client, t: Ring2TenantFixture, src: { docId: string; lineId: string }): Promise<string> {
  const d = await c.query<{ id: string }>(
    `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, customer_id, doc_date, posting_date, value_date,
       vat_period_id, amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
       amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot, created_by,
       credit_reason, original_document_id)
     VALUES ($1,'330',$2,'DRAFT',$3,'2026-06-20','2026-06-20','2026-06-20',$4,1000,0,0,1000,180,1180,0,$5,
       'החזרה סינתטית',$6) RETURNING id`,
    [t.tenantId, t.series['330'], t.customers.b2b1, t.periods2026[6], t.ownerId, src.docId]
  );
  const docId = d.rows[0]!.id;
  const l = await c.query<{ id: string }>(
    `INSERT INTO ledger.document_lines (tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
       unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot, vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot)
     VALUES ($1,$2,1,'2','זיכוי סינתטי',1000,100000000,0,1000,$3,1800,180) RETURNING id`,
    [t.tenantId, docId, t.vatRules.output18]
  );
  await c.query(
    `INSERT INTO ledger.document_line_links (tenant_id, source_doc_id, source_line_id, target_doc_id, target_line_id,
       link_kind, is_primary_base_doc, linked_qty_scaled4)
     VALUES ($1,$2,$3,$4,$5,'CREDIT_AGAINST',true,1000)`,
    [t.tenantId, src.docId, src.lineId, docId, l.rows[0]!.id]
  );
  return docId;
}

interface Outcome {
  ok: boolean;
  code?: string;
  message?: string;
  docId: string;
}

/**
 * Opens n transactions and runs "insert the draft, then finalize it, then COMMIT" in all of them at once.
 * preInsert = true inserts every draft first (all FK KEY SHARE locks held) and only then fires the finalizes; use it
 * when the draft inserts do not wait on each other. preInsert = false runs each whole request concurrently (a credit
 * line link serialises on its source line at INSERT time, trigger tg_r4_stock_link_qty, rank 27).
 */
async function raceCreateAndFinalize(
  t: Ring2TenantFixture,
  n: number,
  makeDraft: (c: Client) => Promise<string>,
  preInsert: boolean
): Promise<Outcome[]> {
  const clients: Client[] = [];
  try {
    for (let i = 0; i < n; i++) clients.push(await openTx(t));
    const docIds: (string | null)[] = [];
    if (preInsert) for (const c of clients) docIds.push(await makeDraft(c));
    return await Promise.all(
      clients.map(async (c, i) => {
        let docId = docIds[i] ?? '';
        try {
          if (!preInsert) docId = await makeDraft(c);
          await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [t.tenantId, docId, t.ownerId]);
          await c.query('COMMIT');
          return { ok: true, docId };
        } catch (e) {
          await c.query('ROLLBACK').catch(() => undefined);
          const err = e as { code?: string; message?: string };
          return { ok: false, code: err.code, message: err.message, docId };
        }
      })
    );
  } finally {
    await Promise.all(clients.map((c) => c.end().catch(() => undefined)));
  }
}

describe('BH-41 concurrent create-and-finalize does not deadlock (C-02)', () => {
  let t: Ring2TenantFixture;

  beforeAll(async () => {
    await createFreshTestDatabase(TEST_DB);
    t = await seedRing2Tenant(TEST_DB, {
      environment: 'LIVE',
      vatId: '510000037',
      deductionsFileNo: '910000033',
      legalName: 'חברה סינתטית מקביליות בע"מ',
    });
  }, 120_000);

  afterAll(async () => {
    await dropTestDatabase(TEST_DB);
  });

  it(`${PARALLEL} parallel transactions on one customer and one series: no 40P01, ${PARALLEL} consecutive numbers`, async () => {
    const before = await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, async (c) => {
      const s = await c.query<{ last_number: string }>(
        `SELECT last_number FROM ledger.document_series WHERE tenant_id = $1 AND id = $2`,
        [t.tenantId, t.series['305']]
      );
      return BigInt(s.rows[0]!.last_number);
    });

    const outcomes = await raceCreateAndFinalize(t, PARALLEL, async (c) => (await insert305(c, t, t.customers.b2b1)).docId, true);
    const failed = outcomes.filter((o) => !o.ok);
    expect(failed.map((f) => `${f.code} ${f.message}`)).toEqual([]);

    const rows = await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, async (c) =>
      (
        await c.query<{ doc_no_numeric: string; permanent_record_seq: string; status: string }>(
          `SELECT doc_no_numeric, permanent_record_seq, status FROM ledger.documents
            WHERE tenant_id = $1 AND id = ANY($2::uuid[]) ORDER BY doc_no_numeric`,
          [t.tenantId, outcomes.map((o) => o.docId)]
        )
      ).rows
    );
    expect(rows).toHaveLength(PARALLEL);
    expect(rows.every((r) => r.status === 'FINALIZED')).toBe(true);
    const nums = rows.map((r) => BigInt(r.doc_no_numeric));
    expect(nums).toEqual(Array.from({ length: PARALLEL }, (_, i) => before + 1n + BigInt(i)));
    const seqs = rows.map((r) => BigInt(r.permanent_record_seq)).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    for (let i = 1; i < seqs.length; i++) expect(seqs[i]! - seqs[i - 1]!).toBe(1n);
  }, 120_000);

  it('10 parallel 330 credits against one line of one invoice: no 40P01, all finalized', async () => {
    const src = await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, async (c) => {
      const s = await insert305(c, t, t.customers.b2b1);
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [t.tenantId, s.docId, t.ownerId]);
      return s;
    });
    const outcomes = await raceCreateAndFinalize(t, 10, (c) => insert330(c, t, src), false);
    const failed = outcomes.filter((o) => !o.ok);
    expect(failed.map((f) => `${f.code} ${f.message}`)).toEqual([]);
  }, 120_000);

  it('20 parallel 320 tax invoice-receipts with a payment line (the round-2 probe shape): no 40P01, consecutive numbers', async () => {
    const insert320 = async (c: Client): Promise<string> => {
      const d = await c.query<{ id: string }>(
        `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, customer_id, doc_date, posting_date, value_date,
           vat_period_id, amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
           amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot, created_by,
           recipient_signer_name)
         VALUES ($1,'320',$2,'DRAFT',$3,'2026-06-18','2026-06-18','2026-06-18',$4,2500,0,0,2500,450,2950,0,$5,'חותם סינתטי')
         RETURNING id`,
        [t.tenantId, t.series['320'], t.customers.b2b1, t.periods2026[6], t.ownerId]
      );
      const docId = d.rows[0]!.id;
      await c.query(
        `INSERT INTO ledger.document_lines (tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
           unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot, vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot)
         VALUES ($1,$2,1,'2','פריט סינתטי',10000,25000000,0,2500,$3,1800,450)`,
        [t.tenantId, docId, t.vatRules.output18]
      );
      await c.query(
        `INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, amount_agorot)
         VALUES ($1,$2,1,'4',2950)`,
        [t.tenantId, docId]
      );
      return docId;
    };
    const outcomes = await raceCreateAndFinalize(t, 20, insert320, true);
    const failed = outcomes.filter((o) => !o.ok);
    expect(failed.map((f) => `${f.code} ${f.message}`)).toEqual([]);
    const nums = await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, async (c) =>
      (
        await c.query<{ n: string }>(
          `SELECT doc_no_numeric AS n FROM ledger.documents WHERE tenant_id = $1 AND id = ANY($2::uuid[]) ORDER BY 1`,
          [t.tenantId, outcomes.map((o) => o.docId)]
        )
      ).rows.map((r) => BigInt(r.n))
    );
    expect(nums).toHaveLength(20);
    for (let i = 1; i < nums.length; i++) expect(nums[i]! - nums[i - 1]!).toBe(1n);
  }, 120_000);

  it('a second finalize of the same draft is still refused (concurrent-finalization guard kept)', async () => {
    const c1 = await openTx(t);
    try {
      const d = await insert305(c1, t, t.customers.b2b2);
      await c1.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [t.tenantId, d.docId, t.ownerId]);
      await expect(
        c1.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [t.tenantId, d.docId, t.ownerId])
      ).rejects.toThrow(/already FINALIZED/);
    } finally {
      await c1.query('ROLLBACK').catch(() => undefined);
      await c1.end();
    }
  });

  it('two connections finalize one committed draft: one FINALIZED, one 40001, one number used', async () => {
    const d = await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, (c) => insert305(c, t, t.customers.b2b2));
    const lastNumber = async (): Promise<bigint> =>
      withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, async (c) =>
        BigInt(
          (
            await c.query<{ n: string }>(`SELECT last_number AS n FROM ledger.document_series WHERE tenant_id = $1 AND id = $2`, [
              t.tenantId,
              t.series['305'],
            ])
          ).rows[0]!.n
        )
      );
    const before = await lastNumber();
    const c1 = await openTx(t);
    const c2 = await openTx(t);
    try {
      await c1.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [t.tenantId, d.docId, t.ownerId]);
      const pid2 = (await c2.query<{ pid: number }>('SELECT pg_backend_pid() AS pid')).rows[0]!.pid;
      const second = c2
        .query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [t.tenantId, d.docId, t.ownerId])
        .then(() => 'FINALIZED')
        .catch((e: { code?: string }) => String(e.code));
      // wait until the second request waits on the first one's row lock, then commit the first
      for (let i = 0; i < 200; i++) {
        const admin = new Client({ connectionString: adminDbUrl(TEST_DB) });
        await admin.connect();
        const w = (
          await admin.query<{ n: number }>(
            `SELECT count(*)::int AS n FROM pg_stat_activity WHERE pid = $1 AND wait_event_type = 'Lock'`,
            [pid2]
          )
        ).rows[0]!.n;
        await admin.end();
        if (w > 0) break;
        await new Promise((r) => setTimeout(r, 50));
      }
      await c1.query('COMMIT');
      expect(await second).toBe('40001');
      await c2.query('ROLLBACK');
    } finally {
      await c1.end().catch(() => undefined);
      await c2.end().catch(() => undefined);
    }
    expect(await lastNumber()).toBe(before + 1n);
  }, 60_000);
});
