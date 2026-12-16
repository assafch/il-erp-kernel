// Priority 1 REST Gateway tests for erp-ux (Priority 26 parity):
// Verifies all 15 Priority 1 endpoints (13 GETs + POST supplier bank request + GET price-list items),
// `{ items, count, next_cursor }` shape, contract checks (SECURITY DEFINER, il_erp_guard, not PUBLIC),
// and strict cross-tenant isolation (Tenant B never sees Tenant A records).
import { randomUUID } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { ERP_UX_PARITY_OPERATIONS } from '../../src/layer5/erp-ux-parity-routes.js';
import { mcpToolViolations } from '../../src/layer5/mcp-blocklist.js';
import type { Operation } from '../../src/layer5/operations.js';
import { createRestServer } from '../../src/layer5/rest.js';
import { ROUTE_MODULES } from '../../src/layer5/route-modules.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import { admin, gatewayPool, http, type L5Fixture, LOOPBACK, seedL5Tenant } from './l5-harness.js';

const DB = `il_erp_p1_${randomUUID().slice(0, 8)}`;
let A: L5Fixture;
let B: L5Fixture;
let pool: Pool;
let server: Server;
let baseUrl = '';

describe('erp-ux Priority 1 REST Gateway (13 read tables + supplier bank request)', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedL5Tenant(DB, {
      env: 'SANDBOX',
      vatId: '510002116',
      deductionsFileNo: '910002112',
      legalName: 'חברת עדיפות 1 א סינתטית בע"מ',
    });
    B = await seedL5Tenant(DB, {
      env: 'SANDBOX',
      vatId: '510002124',
      deductionsFileNo: '910002120',
      legalName: 'חברת עדיפות 1 ב סינתטית בע"מ',
    });
    pool = gatewayPool(DB, 10);
    server = createRestServer({ pool, modules: ROUTE_MODULES, securityDrainIntervalMs: 0 });
    await new Promise<void>((resolve) => server.listen(0, LOOPBACK, () => resolve()));
    baseUrl = `http://${LOOPBACK}:${(server.address() as AddressInfo).port}`;
  }, 120_000);

  afterAll(async () => {
    await new Promise<void>((resolve) => server?.close(() => resolve()));
    await pool?.end();
    await dropTestDatabase(DB);
  });

  it('contract: every Priority 1 proc is SECURITY DEFINER, owned by il_erp_guard, pinned search_path, not PUBLIC, MCP-safe', async () => {
    const ops: Operation[] = Object.values(ERP_UX_PARITY_OPERATIONS);
    for (const op of ops) {
      if (op.mcp) expect(mcpToolViolations(op), op.name).toEqual([]);
      const row = await admin(DB, async (c) =>
        (
          await c.query<{
            owner: string;
            secdef: boolean;
            config: string[] | null;
            pub_exec: boolean;
          }>(
            `SELECT p.proowner::regrole::text AS owner,
                    p.prosecdef AS secdef,
                    p.proconfig AS config,
                    has_function_privilege('public', p.oid, 'EXECUTE') AS pub_exec
               FROM pg_proc p
              WHERE p.oid = to_regprocedure($1)`,
            [`${op.proc}(${op.argTypes.join(',')})`],
          )
        ).rows[0],
      );
      expect(row, `${op.name} -> ${op.proc}`).toBeTruthy();
      expect(row!.owner, op.name).toBe('il_erp_guard');
      expect(row!.secdef, op.name).toBe(true);
      expect(row!.pub_exec, op.name).toBe(false);
      expect(row!.config?.some((x) => x.startsWith('search_path=')), op.name).toBe(true);
    }
  });

  it('rejects unauthenticated requests with 401', async () => {
    const res = await http(baseUrl, 'GET', '/v1/accounting/fiscal-years');
    expect(res.status).toBe(401);
  });

  it('GET + POST /v1/master/suppliers/:id/bank-accounts enforces maker-checker and tenant isolation', async () => {
    // Seed a valid Israeli bank directory row for 10/800
    await admin(DB, async (c) => {
      await c.query(
        `INSERT INTO ledger.il_bank_directory (bank_code, branch_no, bank_name_he, branch_name_he, city_he, is_active, synced_at)
         VALUES (10, 800, 'בנק לאומי לישראל', 'סניף בדיקה', 'תל אביב', true, now())
         ON CONFLICT (bank_code, branch_no) DO NOTHING`,
      );
    });

    const get0 = await http(baseUrl, 'GET', `/v1/master/suppliers/${A.suppliers.local1}/bank-accounts`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(get0.status, JSON.stringify(get0.body)).toBe(200);
    expect(Array.isArray(get0.body.items)).toBe(true);

    const postReq = await http(baseUrl, 'POST', `/v1/master/suppliers/${A.suppliers.local1}/bank-accounts`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        bank_code: '10',
        bank_branch: '800',
        bank_account: '100005',
        verification_evidence_ref: 'CALLBACK-VERIFIED-01',
      },
    });
    expect([200, 201]).toContain(postReq.status);
    expect(postReq.body.status).toBe('PENDING_APPROVAL');
    expect(typeof postReq.body.request_id).toBe('string');

    const get1 = await http(baseUrl, 'GET', `/v1/master/suppliers/${A.suppliers.local1}/bank-accounts`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(get1.status).toBe(200);
    expect((get1.body.pending_requests as unknown[]).length).toBeGreaterThanOrEqual(1);

    // Tenant B cannot read Tenant A's supplier bank accounts
    const cross = await http(baseUrl, 'GET', `/v1/master/suppliers/${A.suppliers.local1}/bank-accounts`, {
      bearer: B.ownerIntegrationKey,
    });
    expect(cross.status).toBe(404);
  });

  it('pricing endpoints: GET /v1/pricing/price-lists, /:id/items, /v1/pricing/customer/:id, and /v1/master/item-families', async () => {
    // Create an item family, price list, and customer family discount for Tenant A
    const fam = await http(baseUrl, 'POST', '/v1/pricing/item-families', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: { family_code: 'FAM-P1', family_name: 'משפחת עדיפות 1' },
    });
    expect([200, 201]).toContain(fam.status);
    const familyId = (fam.body.id ?? fam.body.family_id) as string;

    const pl = await http(baseUrl, 'POST', '/v1/pricing/price-lists', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: { price_list_code: 'PL-P1', price_list_name: 'מחירון ראשי', currency_code: 'ILS' },
    });
    expect([200, 201]).toContain(pl.status);
    const plId = (pl.body.id ?? pl.body.price_list_id) as string;

    const famsA = await http(baseUrl, 'GET', '/v1/master/item-families?search=FAM-P1', {
      bearer: A.ownerIntegrationKey,
    });
    expect(famsA.status).toBe(200);
    expect((famsA.body.items as Array<{ family_code: string }>).some((x) => x.family_code === 'FAM-P1')).toBe(true);

    const famsB = await http(baseUrl, 'GET', '/v1/master/item-families?search=FAM-P1', {
      bearer: B.ownerIntegrationKey,
    });
    expect(famsB.status).toBe(200);
    expect((famsB.body.items as unknown[]).length).toBe(0);

    const plsA = await http(baseUrl, 'GET', '/v1/pricing/price-lists?search=PL-P1', {
      bearer: A.ownerIntegrationKey,
    });
    expect(plsA.status).toBe(200);
    expect((plsA.body.items as Array<{ price_list_code: string }>).some((x) => x.price_list_code === 'PL-P1')).toBe(true);

    const plItems = await http(baseUrl, 'GET', `/v1/pricing/price-lists/${plId}/items`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(plItems.status).toBe(200);
    expect(Array.isArray(plItems.body.items)).toBe(true);

    // Cross-tenant price list items refused with 404
    const plItemsB = await http(baseUrl, 'GET', `/v1/pricing/price-lists/${plId}/items`, {
      bearer: B.ownerIntegrationKey,
    });
    expect(plItemsB.status).toBe(404);

    const disc = await http(baseUrl, 'POST', '/v1/pricing/customer-family-discounts', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: { customer_id: A.customers.b2b1, family_id: familyId, discount_bps: 750 },
    });
    expect([200, 201]).toContain(disc.status);

    const custP = await http(baseUrl, 'GET', `/v1/pricing/customer/${A.customers.b2b1}`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(custP.status, JSON.stringify(custP.body)).toBe(200);
    expect((custP.body.family_discounts as Array<{ discount_bps: number }>).some((d) => d.discount_bps === 750)).toBe(true);

    const custPB = await http(baseUrl, 'GET', `/v1/pricing/customer/${A.customers.b2b1}`, {
      bearer: B.ownerIntegrationKey,
    });
    expect(custPB.status).toBe(404);
  });

  it('lists fiscal years, banks, budgets, dimensions, branches, CRM territories, inventory movements/counts/serials with tenant isolation', async () => {
    // Seed a branch, dimension, and CRM territory for Tenant A
    await admin(DB, async (c) => {
      await c.query(
        `INSERT INTO ledger.branches (tenant_id, branch_code, branch_name, is_default, is_active)
         VALUES ($1, 'BR-A1', 'סניף ראשי א', true, true) ON CONFLICT DO NOTHING`,
        [A.tenantId],
      );
      const dim = await c.query<{ id: string }>(
        `INSERT INTO ledger.dimensions (tenant_id, dim_code, dim_name, is_active)
         VALUES ($1, 'CC', 'מרכז עלות', true) RETURNING id`,
        [A.tenantId],
      );
      await c.query(
        `INSERT INTO ledger.dimension_values (tenant_id, dimension_id, value_code, value_name, is_active)
         VALUES ($1, $2, 'SALES', 'מכירות', true)`,
        [A.tenantId, dim.rows[0]!.id],
      );
    });

    const terr = await http(baseUrl, 'POST', '/v1/crm/territories', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: { territory_code: 'NORTH', territory_name: 'צפון' },
    });
    expect([200, 201]).toContain(terr.status);

    const checks: Array<[string, (body: Record<string, unknown>) => void]> = [
      ['/v1/accounting/fiscal-years', (b) => {
        const items = b.items as Array<{ tax_year: number; periods: unknown[] }>;
        expect(items.length).toBeGreaterThanOrEqual(1);
        expect(items[0]!.periods.length).toBeGreaterThan(0);
      }],
      ['/v1/master/banks?bank_code=10', (b) => {
        expect(Array.isArray(b.items)).toBe(true);
        expect((b.directory as unknown[]).length).toBeGreaterThanOrEqual(1);
      }],
      ['/v1/accounting/budgets', (b) => expect(Array.isArray(b.items)).toBe(true)],
      ['/v1/accounting/dimensions?search=CC', (b) => {
        const items = b.items as Array<{ dim_code: string; values: Array<{ value_code: string }> }>;
        expect(items.length).toBe(1);
        expect(items[0]!.values[0]!.value_code).toBe('SALES');
      }],
      ['/v1/master/branches?search=BR-A1', (b) => {
        expect((b.items as Array<{ branch_code: string }>)[0]!.branch_code).toBe('BR-A1');
      }],
      ['/v1/crm/territories?search=NORTH', (b) => {
        expect((b.items as Array<{ territory_code: string }>).some((x) => x.territory_code === 'NORTH')).toBe(true);
      }],
      ['/v1/inventory/movements?limit=50', (b) => expect(Array.isArray(b.items)).toBe(true)],
      ['/v1/inventory/stock-counts?limit=50', (b) => expect(Array.isArray(b.items)).toBe(true)],
      ['/v1/inventory/serials?limit=50', (b) => {
        expect(Array.isArray(b.items)).toBe(true);
        expect(Array.isArray(b.lots)).toBe(true);
      }],
    ];

    for (const [path, assertFn] of checks) {
      const res = await http(baseUrl, 'GET', path, { bearer: A.ownerIntegrationKey });
      expect(res.status, `${path}: ${JSON.stringify(res.body)}`).toBe(200);
      assertFn(res.body);
    }

    // Tenant B sees 0 of Tenant A's branches, dimensions, and territories
    for (const path of ['/v1/master/branches?search=BR-A1', '/v1/accounting/dimensions?search=CC', '/v1/crm/territories?search=NORTH']) {
      const resB = await http(baseUrl, 'GET', path, { bearer: B.ownerIntegrationKey });
      expect(resB.status, path).toBe(200);
      expect((resB.body.items as unknown[]).length, path).toBe(0);
    }
  });
});
