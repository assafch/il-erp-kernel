// BH-25 (migration 0612): concurrent gateway requests that call open_fiscal_year / create_document_series no longer
// deadlock. begin_request() inserts request_context rows whose FK to ledger.tenants takes FOR KEY SHARE on the tenant row;
// a FOR UPDATE on that row in the writers then deadlocked two such requests (40P01). The writers now take
// FOR NO KEY UPDATE, which still serialises them but does not conflict with FOR KEY SHARE. Synthetic data only.
import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import { gatewayDbUrl } from '../ring1/db-harness.js';
import { createFreshTestDatabase, dropTestDatabase, seedRing2Tenant, type Ring2TenantFixture } from '../ring2/db-harness.js';
import { admin, createApiKey, LOOPBACK, sha } from '../layer5/l5-harness.js';
import type { Key } from './bhfix5-harness.js';

const DB = 'il_erp_bh25_writer_lock_test';
let A: Ring2TenantFixture;
let key: Key;

/** One open gateway transaction with a real request context (FOR KEY SHARE on the tenant row is held from here on). */
async function openRequest(): Promise<Client> {
  const c = new Client({ connectionString: gatewayDbUrl(DB) });
  await c.connect();
  await c.query('BEGIN');
  const prefix = key.token.slice(0, key.token.lastIndexOf('_'));
  const id = (await c.query<{ api_key_id: string }>(`SELECT api_key_id FROM ledger.authenticate_api_key($1,$2)`,
    [prefix, sha(key.token)])).rows[0]!.api_key_id;
  await c.query(`SELECT * FROM ledger.begin_request('API_KEY', $1, $2, 'REST', NULL, NULL, $3::inet)`, [id, randomUUID(), LOOPBACK]);
  await c.query(`SET LOCAL ROLE il_erp_tier3_post`);
  return c;
}

/** n requests are open first; then all call `sql` at the same time and commit. Returns each outcome or error code. */
async function race(n: number, sql: string, args: unknown[]): Promise<string[]> {
  const cs: Client[] = [];
  for (let i = 0; i < n; i++) cs.push(await openRequest());
  return Promise.all(cs.map(async (c) => {
    try {
      const r = await c.query<{ outcome: string }>(sql, args);
      await c.query('COMMIT');
      return r.rows[0]!.outcome;
    } catch (e) {
      await c.query('ROLLBACK').catch(() => undefined);
      const err = e as { code?: string; message: string };
      return `ERR ${err.code ?? ''} ${err.message}`;
    } finally {
      await c.end();
    }
  }));
}

const tally = (xs: string[]) => xs.reduce<Record<string, number>>((m, x) => ({ ...m, [x]: (m[x] ?? 0) + 1 }), {});

describe('BH-25 — tenant-row writers do not deadlock concurrent gateway requests', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedRing2Tenant(DB, { environment: 'LIVE', vatId: '510000052', deductionsFileNo: '910000033', legalName: 'חברת בדיקה סינתטית בע"מ' });
    key = await createApiKey(DB, { tenantId: A.tenantId, env: 'LIVE' }, A.ownerId, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' });
  }, 300_000);

  afterAll(async () => {
    await dropTestDatabase(DB);
  });

  const openFy = `SELECT * FROM ledger.open_fiscal_year($1, $2)`;
  const newSeries = `SELECT * FROM ledger.create_document_series($1, '305', $2, $3, 6, 0, false)`;

  it('2 concurrent requests: open_fiscal_year of an existing year and of a new year', async () => {
    expect(tally(await race(2, openFy, [A.tenantId, 2026]))).toEqual({ UNCHANGED: 2 });
    expect(tally(await race(2, openFy, [A.tenantId, 2027]))).toEqual({ INSERTED: 1, UNCHANGED: 1 });
  }, 120_000);

  it('20 concurrent requests: open_fiscal_year of a new year gives one INSERTED, the rest UNCHANGED', async () => {
    expect(tally(await race(20, openFy, [A.tenantId, 2028]))).toEqual({ INSERTED: 1, UNCHANGED: 19 });
    const n = await admin(DB, async (c) => (await c.query<{ n: string }>(
      `SELECT count(*) n FROM ledger.fiscal_years WHERE tenant_id = $1 AND tax_year = 2028`, [A.tenantId])).rows[0]!.n);
    expect(n).toBe('1');
  }, 120_000);

  it('2 and 20 concurrent requests: create_document_series of a new code gives one INSERTED, the rest UNCHANGED', async () => {
    expect(tally(await race(2, newSeries, [A.tenantId, 'Q305A', 'QA']))).toEqual({ INSERTED: 1, UNCHANGED: 1 });
    expect(tally(await race(20, newSeries, [A.tenantId, 'Q305B', 'QB']))).toEqual({ INSERTED: 1, UNCHANGED: 19 });
    const n = await admin(DB, async (c) => (await c.query<{ n: string }>(
      `SELECT count(*) n FROM ledger.document_series WHERE tenant_id = $1 AND series_code IN ('Q305A','Q305B')`, [A.tenantId])).rows[0]!.n);
    expect(n).toBe('2');
  }, 120_000);
});
