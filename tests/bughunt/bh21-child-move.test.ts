// BH-21 (migration 0610): a child row of a FINALIZED document or a POSTED journal entry cannot be moved to a draft
// parent by an UPDATE of its parent key. Before 0610 the draft-only guards read only the NEW parent on UPDATE.
// Synthetic data only. Own database (il_erp_bh21_child_move_test + TEST_DB_SUFFIX).
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Client } from 'pg';
import { createFreshTestDatabase, dropTestDatabase, seedRing2Tenant, type Ring2TenantFixture, withRing2RoleTx } from '../ring2/db-harness.js';
import { admin, createApiKey } from '../layer5/l5-harness.js';
import { draftDoc, inRequest, type Key, refusal } from './bhfix5-harness.js';

const DB = 'il_erp_bh21_child_move_test';
let A: Ring2TenantFixture;
let t3: Key;
let dim: { d: string; v1: string; v2: string };

const asT3 = <T>(fn: (c: Client) => Promise<T>) => withRing2RoleTx(DB, 'il_erp_tier3_post', A.tenantId, fn);
const q = <T = Record<string, unknown>>(sql: string, args: unknown[] = []) => admin(DB, async (c) => (await c.query(sql, args)).rows as T[]);
const count = async (sql: string, args: unknown[]) => Number((await q<{ n: string }>(sql, args))[0]!.n);

async function draftJe(c: Client, day: string): Promise<{ je: string; l1: string; l2: string }> {
  const je = (await c.query<{ id: string }>(
    `INSERT INTO ledger.journal_entries (tenant_id, fiscal_year_id, fiscal_period_id, status, sign_mode, entry_mode, entry_type_label,
       posting_date, doc_date, value_date, description, created_by)
     VALUES ($1,$2,$3,'DRAFT','POSITIVE','GENERAL','פקודת יומן',$4,$4,$4,'synthetic',$5) RETURNING id`,
    [A.tenantId, A.fy2026Id, A.periods2026[6], day, A.ownerId])).rows[0]!.id;
  const ls = (await c.query<{ id: string }>(
    `INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
     VALUES ($1,$2,1,$3,'DEBIT',10000),($1,$2,2,$4,'CREDIT',10000) RETURNING id`,
    [A.tenantId, je, A.accounts.cash, A.accounts.accruedLiab])).rows.map((r) => r.id);
  return { je, l1: ls[0]!, l2: ls[1]! };
}

describe('BH-21 — child guards check the OLD parent too', () => {
  let fin: { docId: string; lineId: string };
  let order: { docId: string; lineId: string };
  let posted: { je: string; l1: string; l2: string };
  let postedFactId: string;

  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedRing2Tenant(DB, { environment: 'LIVE', vatId: '510000052', deductionsFileNo: '910000033', legalName: 'חברת בדיקה סינתטית בע"מ' });
    t3 = await createApiKey(DB, { tenantId: A.tenantId, env: 'LIVE' }, A.ownerId, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' });
    dim = await admin(DB, async (k) => {
      const d = (await k.query<{ id: string }>(`INSERT INTO ledger.dimensions (tenant_id, dim_code, dim_name) VALUES ($1,'DSYN','synthetic dim') RETURNING id`,
        [A.tenantId])).rows[0]!.id;
      const v = async (code: string) => (await k.query<{ id: string }>(
        `INSERT INTO ledger.dimension_values (tenant_id, dimension_id, value_code, value_name) VALUES ($1,$2,$3::text,$3::text) RETURNING id`,
        [A.tenantId, d, code])).rows[0]!.id;
      return { d, v1: await v('V1'), v2: await v('V2') };
    });
    await asT3(async (c) => {
      // a POSTED entry whose first line carries a dimension
      posted = await draftJe(c, '2026-06-10');
      await c.query(`INSERT INTO ledger.journal_line_dimensions (tenant_id, journal_line_id, dimension_id, dimension_value_id) VALUES ($1,$2,$3,$4)`,
        [A.tenantId, posted.l1, dim.d, dim.v1]);
      await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [A.tenantId, posted.je, A.ownerId]);
      // a FINALIZED order (100) and a FINALIZED 320 with a payment, a line dimension and a link (source = the order)
      order = await draftDoc(c, A, { docType: '100', net: 5_000n, vat: 900n });
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [A.tenantId, order.docId, A.ownerId]);
      fin = await draftDoc(c, A, { docType: '320', net: 1_000n, vat: 180n, payments: [1_180n] });
      await c.query(`INSERT INTO ledger.document_line_dimensions (tenant_id, document_line_id, dimension_id, dimension_value_id) VALUES ($1,$2,$3,$4)`,
        [A.tenantId, fin.lineId, dim.d, dim.v1]);
      await c.query(`INSERT INTO ledger.document_line_links (tenant_id, source_doc_id, target_doc_id, link_kind, linked_amount_agorot)
                     VALUES ($1,$2,$3,'FULFILLMENT',100)`, [A.tenantId, order.docId, fin.docId]);
      // the finalize path writes child rows itself (il_erp_guard): it must keep working
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [A.tenantId, fin.docId, A.ownerId]);
    });
    postedFactId = (await q<{ id: string }>(
      `SELECT f.id FROM ledger.journal_vat_facts f JOIN ledger.journal_entries je ON je.tenant_id = f.tenant_id AND je.id = f.journal_entry_id
        WHERE f.tenant_id = $1 AND je.status = 'POSTED' ORDER BY f.id LIMIT 1`, [A.tenantId]))[0]!.id;
  }, 300_000);

  afterAll(async () => {
    await dropTestDatabase(DB);
  });

  it('setup: the 320 is FINALIZED with its payment, dimension and link; the entry is POSTED with its dimension', async () => {
    expect((await q<{ s: string }>(`SELECT status s FROM ledger.documents WHERE id = $1`, [fin.docId]))[0]!.s).toBe('FINALIZED');
    expect((await q<{ s: string }>(`SELECT status s FROM ledger.journal_entries WHERE id = $1`, [posted.je]))[0]!.s).toBe('POSTED');
  });

  it('a tier3 request cannot move payments, lines, dimensions or links off a FINALIZED document', async () => {
    const drafts = await asT3(async (c) => ({
      a: await draftDoc(c, A, { docType: '320', net: 1_000n, vat: 180n }),
      b: await draftDoc(c, A, { docType: '320', net: 2_000n, vat: 360n }),
    }));
    const attempt = (sql: string, args: unknown[]) => refusal(inRequest(DB, t3, 'il_erp_tier3_post', (c) => c.query(sql, args)));

    const pay = await attempt(`UPDATE ledger.document_payments SET document_id = $2 WHERE document_id = $1`, [fin.docId, drafts.a.docId]);
    expect(pay.code).toBe('42501');
    expect(pay.message).toMatch(/document_payments cannot be moved off FINALIZED document/);

    const line = await attempt(`UPDATE ledger.document_lines SET document_id = $2, line_no = 7 WHERE id = $1`, [fin.lineId, drafts.a.docId]);
    expect(line.code).toBe('42501');
    expect(line.message).toMatch(/document_lines cannot be moved off FINALIZED document/);

    const dld = await attempt(`UPDATE ledger.document_line_dimensions SET document_line_id = $2 WHERE document_line_id = $1`,
      [fin.lineId, drafts.a.lineId]);
    expect(dld.code).toBe('42501');
    expect(dld.message).toMatch(/document_line_dimensions cannot be moved off FINALIZED document/);

    const link = await attempt(`UPDATE ledger.document_line_links SET target_doc_id = $2 WHERE target_doc_id = $1`, [fin.docId, drafts.a.docId]);
    expect(link.code).toBe('42501');
    expect(link.message).toMatch(/document_line_links cannot be moved off FINALIZED document/);

    // controls (unchanged): in-place UPDATE and DELETE are refused
    expect((await attempt(`UPDATE ledger.document_payments SET amount_agorot = 1 WHERE document_id = $1`, [fin.docId])).message)
      .toMatch(/cannot be UPDATE on FINALIZED/);
    expect((await attempt(`DELETE FROM ledger.document_payments WHERE document_id = $1`, [fin.docId])).message)
      .toMatch(/cannot be DELETE on FINALIZED/);

    // the FINALIZED document still holds every child row
    expect(await count(`SELECT count(*) n FROM ledger.document_payments WHERE document_id = $1 AND amount_agorot = 1180`, [fin.docId])).toBe(1);
    expect(await count(`SELECT count(*) n FROM ledger.document_lines WHERE document_id = $1`, [fin.docId])).toBe(1);
    expect(await count(`SELECT count(*) n FROM ledger.document_line_dimensions WHERE document_line_id = $1`, [fin.lineId])).toBe(1);
    expect(await count(`SELECT count(*) n FROM ledger.document_line_links WHERE target_doc_id = $1`, [fin.docId])).toBe(1);
  });

  it('a tier3 request cannot move line dimensions or VAT facts off a POSTED journal entry', async () => {
    const d = await asT3((c) => draftJe(c, '2026-06-11'));
    const attempt = (sql: string, args: unknown[]) => refusal(inRequest(DB, t3, 'il_erp_tier3_post', (c) => c.query(sql, args)));

    const jld = await attempt(`UPDATE ledger.journal_line_dimensions SET journal_line_id = $2 WHERE journal_line_id = $1`, [posted.l1, d.l1]);
    expect(jld.code).toBe('42501');
    expect(jld.message).toMatch(/journal_line_dimensions cannot be moved off a POSTED journal_entry/);

    const jvf = await attempt(`UPDATE ledger.journal_vat_facts SET journal_entry_id = $2, vat_line_id = NULL WHERE id = $1`, [postedFactId, d.je]);
    expect(jvf.code).toBe('42501');
    expect(jvf.message).toMatch(/journal_vat_facts cannot be moved off a POSTED journal_entry/);

    expect(await count(`SELECT count(*) n FROM ledger.journal_line_dimensions WHERE journal_line_id = $1`, [posted.l1])).toBe(1);
    expect((await q<{ s: string }>(
      `SELECT je.status s FROM ledger.journal_vat_facts f JOIN ledger.journal_entries je ON je.tenant_id = f.tenant_id AND je.id = f.journal_entry_id
        WHERE f.id = $1`, [postedFactId]))[0]!.s).toBe('POSTED');
  });

  it('draft editing stays open: children move between two drafts', async () => {
    await inRequest(DB, t3, 'il_erp_tier3_post', async (c) => {
      const a = await draftDoc(c, A, { docType: '320', net: 1_000n, vat: 180n, payments: [1_180n] });
      const b = await draftDoc(c, A, { docType: '320', net: 1_000n, vat: 180n });
      await c.query(`INSERT INTO ledger.document_line_dimensions (tenant_id, document_line_id, dimension_id, dimension_value_id) VALUES ($1,$2,$3,$4)`,
        [A.tenantId, a.lineId, dim.d, dim.v2]);
      expect((await c.query(`UPDATE ledger.document_payments SET document_id = $2 WHERE document_id = $1`, [a.docId, b.docId])).rowCount).toBe(1);
      expect((await c.query(`UPDATE ledger.document_line_dimensions SET document_line_id = $2 WHERE document_line_id = $1`,
        [a.lineId, b.lineId])).rowCount).toBe(1);
      expect((await c.query(`UPDATE ledger.document_lines SET document_id = $2, line_no = 2 WHERE id = $1`, [a.lineId, b.docId])).rowCount).toBe(1);
      const j1 = await draftJe(c, '2026-06-12');
      const j2 = await draftJe(c, '2026-06-12');
      await c.query(`INSERT INTO ledger.journal_line_dimensions (tenant_id, journal_line_id, dimension_id, dimension_value_id) VALUES ($1,$2,$3,$4)`,
        [A.tenantId, j1.l1, dim.d, dim.v2]);
      expect((await c.query(`UPDATE ledger.journal_line_dimensions SET journal_line_id = $2 WHERE journal_line_id = $1`, [j1.l1, j2.l1])).rowCount).toBe(1);
    });
  });
});
