// BH-23 + BH-40 (migrations 0640-0641): the tenant that the RLS policies use comes from the authenticated context, not
// from the settable GUC app.tenant_id.
//   BH-40: inside a gateway request of tenant A, set_config('app.tenant_id', B) must not show or change B's rows.
//   BH-23: on the gateway login with no request context, a tier role with a self-set app.tenant_id reads nothing.
// Every ledger policy calls ledger.current_tenant_id() once per statement, as a scalar sub-select. Synthetic data only.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Client } from 'pg';
import { createFreshTestDatabase, dropTestDatabase, seedRing2Tenant, type Ring2TenantFixture } from '../ring2/db-harness.js';
import { admin, createApiKey } from '../layer6/l6-harness.js';
import { ilId } from '../helpers/il-id.js';
import { draftDoc, inRequest, type Key, noContext, refusal } from './bhfix5-harness.js';

const DB = 'il_erp_bh23_bh40_rls_test';
const T1 = 'il_erp_tier1_ro';
const T3 = 'il_erp_tier3_post';
let A: Ring2TenantFixture;
let B: Ring2TenantFixture;
let keyA: Key;
let keyB: Key;

const q = <T = Record<string, unknown>>(sql: string, args: unknown[] = []) => admin(DB, async (c) => (await c.query(sql, args)).rows as T[]);

/** Rows of `tenantId` and rows in total that the current transaction sees in each table. */
async function visible(c: Client, tenantId: string): Promise<Record<string, { mine: number; all: number }>> {
  const out: Record<string, { mine: number; all: number }> = {};
  for (const t of ['documents', 'customers', 'users', 'journal_lines']) {
    const r = (await c.query<{ mine: number; all: number }>(
      `SELECT count(*) FILTER (WHERE tenant_id = $1)::int mine, count(*)::int "all" FROM ledger.${t}`, [tenantId])).rows[0]!;
    out[t] = r;
  }
  return out;
}

/** A gateway request of `key` that re-points app.tenant_id to `to` before fn runs. Rolls back. */
async function repointed<T>(key: Key, role: string, to: string, fn: (c: Client) => Promise<T>): Promise<T> {
  let out: T | undefined;
  const e = await refusal(inRequest(DB, key, role, async (c) => {
    await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [to]);
    out = await fn(c);
    throw new Error('ROLLBACK_PROBE');
  }));
  if (e.message !== 'ROLLBACK_PROBE') throw e;
  return out as T;
}

const bDraftSql = `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, customer_id, doc_date, posting_date, value_date,
     vat_period_id, amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot, amount_after_discount_agorot,
     vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot, created_by)
   VALUES ($1,'305',$2,'DRAFT',$3,'2026-06-15','2026-06-15','2026-06-15',$4,1000,0,0,1000,180,1180,0,$5) RETURNING id`;
const bDraftArgs = () => [B.tenantId, B.series['305'], B.customers.b2b1, B.periods2026[6], B.ownerId];

describe('BH-23 / BH-40 — RLS uses the authenticated tenant, not a settable app.tenant_id', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedRing2Tenant(DB, { environment: 'LIVE', vatId: ilId('51000081'), deductionsFileNo: '910000033', legalName: 'חברת בדיקה סינתטית א בע"מ' });
    B = await seedRing2Tenant(DB, { environment: 'SANDBOX', vatId: ilId('51000082'), deductionsFileNo: '910000041', legalName: 'חברת בדיקה סינתטית ב בע"מ' });
    keyA = await createApiKey(DB, { tenantId: A.tenantId, env: 'LIVE' }, A.ownerId, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' });
    keyB = await createApiKey(DB, { tenantId: B.tenantId, env: 'SANDBOX' }, B.ownerId, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' });
    // each tenant: one FINALIZED 320 (document, lines, payments, journal lines) through its own request
    for (const [T, k] of [[A, keyA], [B, keyB]] as const) {
      await inRequest(DB, k, T3, async (c) => {
        const d = await draftDoc(c, T, { docType: '320', net: 3_000n, vat: 540n, payments: [3_540n] });
        await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [T.tenantId, d.docId, T.ownerId]);
      });
    }
  }, 300_000);

  afterAll(async () => {
    await dropTestDatabase(DB);
  });

  it('two tenants, normal requests: each request sees only its own rows', async () => {
    for (const [T, k, other] of [[A, keyA, B], [B, keyB, A]] as const) {
      for (const role of [T1, T3]) {
        const v = await inRequest(DB, k, role, (c) => visible(c, T.tenantId));
        for (const [t, n] of Object.entries(v)) {
          expect(n.mine, `${role} ${t} own rows`).toBeGreaterThan(0);
          expect(n.all, `${role} ${t} only own rows`).toBe(n.mine);
        }
        const o = await inRequest(DB, k, role, (c) => visible(c, other.tenantId));
        for (const [t, n] of Object.entries(o)) expect(n.mine, `${role} ${t} other tenant rows`).toBe(0);
      }
    }
  });

  it('BH-40: inside a request of A, set_config(app.tenant_id, B) shows no row of B (documents, customers, users, journal_lines)', async () => {
    for (const role of [T1, T3]) {
      const v = await repointed(keyA, role, B.tenantId, (c) => visible(c, B.tenantId));
      for (const [t, n] of Object.entries(v)) expect(n.mine, `${role} ${t}: rows of B after re-point`).toBe(0);
    }
  });

  it('BH-40: inside a request of A, a worker role (SET LOCAL ROLE) is refused on il_erp_gateway (migration 1003)', async () => {
    for (const role of ['il_erp_shaam_worker', 'il_erp_backup_verifier']) {
      const e = await refusal(repointed(keyA, role, B.tenantId, async (c) => (await c.query<{ d: number; cu: number }>(
        `SELECT (SELECT count(*)::int FROM ledger.documents) d, (SELECT count(*)::int FROM ledger.customers) cu`)).rows[0]!));
      expect(e.code, `${role}: gateway cannot SET ROLE worker`).toBe('42501');
    }
  });

  it('BH-40: inside a request of A after the re-point, an INSERT of a B draft and an UPDATE of a B customer are refused', async () => {
    const ins = await refusal(inRequest(DB, keyA, T3, async (c) => {
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [B.tenantId]);
      return c.query(bDraftSql, bDraftArgs());
    }));
    expect(ins.code).toBe('42501');
    expect(ins.message).toMatch(/row-level security/);

    const before = (await q<{ email: string | null }>(`SELECT email FROM ledger.customers WHERE id = $1`, [B.customers.b2b1]))[0]!.email;
    const upd = await inRequest(DB, keyA, T3, async (c) => {
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [B.tenantId]);
      return c.query(`UPDATE ledger.customers SET email = 'repoint@synthetic.example' WHERE tenant_id = $1 AND id = $2`,
        [B.tenantId, B.customers.b2b1]);
    });
    expect(upd.rowCount).toBe(0);
    expect((await q<{ email: string | null }>(`SELECT email FROM ledger.customers WHERE id = $1`, [B.customers.b2b1]))[0]!.email).toBe(before);
    expect((await q<{ n: number }>(`SELECT count(*)::int n FROM ledger.documents WHERE tenant_id = $1`, [B.tenantId]))[0]!.n).toBe(1);
  });

  it('BH-40: l5_ctx() still refuses a re-pointed request (TENANT_CONTEXT_MISMATCH), and WITH CHECK still refuses a row of B', async () => {
    for (const role of [T1, T3]) {
      const f = await refusal(inRequest(DB, keyA, role, async (c) => {
        await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [B.tenantId]);
        return c.query(`SELECT (ledger.l5_ctx()).tenant_id`);
      }));
      expect(f.code).toBe('42501');
      expect(f.message).toMatch(/TENANT_CONTEXT_MISMATCH/);
    }

    const w = await refusal(inRequest(DB, keyA, T3, (c) =>
      c.query(`INSERT INTO ledger.dimensions (tenant_id, dim_code, dim_name) VALUES ($1, 'XB', 'synthetic') RETURNING id`, [B.tenantId])));
    expect(w.code).toBe('42501');
    expect(w.message).toMatch(/row-level security/);
    expect((await q<{ n: number }>(`SELECT count(*)::int n FROM ledger.dimensions WHERE tenant_id = $1 AND dim_code = 'XB'`, [B.tenantId]))[0]!.n).toBe(0);
  });

  it('BH-23: a gateway tier role with no request context and a self-set app.tenant_id reads nothing', async () => {
    for (const role of [T1, T3, 'il_erp_tier2_draft', 'il_erp_cpa_auditor']) {
      const v = await noContext(DB, role, B.tenantId, (c) => visible(c, B.tenantId));
      for (const [t, n] of Object.entries(v)) expect(n.all, `${role} ${t}: rows without a request context`).toBe(0);
    }
    const ins = await refusal(noContext(DB, T3, B.tenantId, (c) => c.query(bDraftSql, bDraftArgs())));
    expect(ins.code).toBe('42501');
  });

  it('a gateway session bound to an API key sees its bound tenant, and nothing after a re-point', async () => {
    const v = await noContext(DB, T3, B.tenantId, (c) => visible(c, B.tenantId), keyB);
    for (const [t, n] of Object.entries(v)) {
      expect(n.mine, `bound ${t}`).toBeGreaterThan(0);
      expect(n.all, `bound ${t} only own rows`).toBe(n.mine);
    }
    const r = await noContext(DB, T3, B.tenantId, async (c) => {
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [A.tenantId]);
      return visible(c, A.tenantId);
    }, keyB);
    for (const [t, n] of Object.entries(r)) expect(n.all, `bound to B, re-pointed to A: ${t}`).toBe(0);
  });

  it('catalog: no policy in schema ledger calls ledger.current_tenant_id() outside a scalar sub-select', async () => {
    const rows = await q<{ tablename: string; policyname: string; qual: string | null; with_check: string | null }>(
      `SELECT tablename, policyname, qual, with_check FROM pg_policies WHERE schemaname = 'ledger'`);
    expect(rows.length).toBeGreaterThan(200);
    const wrapped = /\(\s*SELECT (?:ledger\.)?current_tenant_id\(\) AS current_tenant_id\s*\)/g;
    const bare: string[] = [];
    let n = 0;
    for (const r of rows) {
      for (const e of [r.qual, r.with_check]) {
        if (!e) continue;
        n += (e.match(wrapped) ?? []).length;
        if (/current_tenant_id\s*\(/.test(e.replace(wrapped, ''))) bare.push(`${r.tablename}.${r.policyname}`);
      }
    }
    expect(bare).toEqual([]);
    expect(n).toBeGreaterThan(400);
  });
});
