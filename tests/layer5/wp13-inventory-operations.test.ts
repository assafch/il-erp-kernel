// WP-13 (`pack-a-inventory-operations`) Integration Tests:
// - Contract checks for INVENTORY_OPS_MODULE (pg_proc, il_erp_guard, SECURITY DEFINER, pinned search_path, not PUBLIC, MCP-safe)
// - GET /v1/inventory/valuation, GET /v1/inventory/shortfalls, GET /v1/inventory/m100-feed (exact integer quantities & agorot + buildM100Record 298-byte check)
// - Stock count lifecycle: POST /v1/inventory/stock-counts (create + lines + lock) -> preview -> console approve -> post (840 variance update)
// - Assembly lifecycle: POST /v1/inventory/assemblies/:id/preview (COMPLETE_ASSEMBLY) -> console approve -> complete (910/900)
// - Periodic closing lifecycle: POST /v1/inventory/periodic-closings/preview -> console approve -> post
// - Console GET /inventory/counts renders HTTP 200 with stock count rows
import { randomUUID } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createConsoleServer } from '../../apps/console/src/server.js';
import { INVENTORY_OPS_MODULE, INVENTORY_OPS_OPERATIONS } from '../../src/layer5/inventory-ops-routes.js';
import { mcpToolViolations } from '../../src/layer5/mcp-blocklist.js';
import type { Operation } from '../../src/layer5/operations.js';
import { createRestServer } from '../../src/layer5/rest.js';
import { ROUTE_MODULES } from '../../src/layer5/route-modules.js';
import { buildM100Record } from '../../src/ring1/open-format-131.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import { adminTx, doc, newItem, seedPackA } from '../ring4/pack-a-harness.js';
import {
  admin,
  createApiKey,
  createConsoleSession,
  createUser,
  gatewayPool,
  http,
  type L5Fixture,
  LOOPBACK,
  receiveGoods,
  seedL5Tenant,
  UA,
} from './l5-harness.js';

const DB = `il_erp_wp13_${randomUUID().slice(0, 8)}`;
let A: L5Fixture;
let pool: Pool;
let restServer: Server;
let consoleServer: Server;
let baseUrl = '';
let consoleUrl = '';

describe('WP-13: Pack A Inventory Operations (valuation, shortfalls, M100 feed, counts, assembly, periodic close, console)', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedL5Tenant(DB, {
      env: 'SANDBOX',
      vatId: '510001316',
      deductionsFileNo: '910001312',
      legalName: 'חברת מלאי סינתטית בע"מ',
    });
    pool = gatewayPool(DB, 10);
    restServer = createRestServer({
      pool,
      modules: ROUTE_MODULES,
      securityDrainIntervalMs: 0,
    });
    await new Promise<void>((resolve) => restServer.listen(0, LOOPBACK, () => resolve()));
    baseUrl = `http://${LOOPBACK}:${(restServer.address() as AddressInfo).port}`;

    consoleServer = createConsoleServer({
      pool,
      devLogin: false,
    });
    await new Promise<void>((resolve) => consoleServer.listen(0, LOOPBACK, () => resolve()));
    consoleUrl = `http://${LOOPBACK}:${(consoleServer.address() as AddressInfo).port}`;
  }, 300_000);

  afterAll(async () => {
    if (consoleServer?.listening) await new Promise<void>((resolve) => consoleServer.close(() => resolve()));
    if (restServer?.listening) await new Promise<void>((resolve) => restServer.close(() => resolve()));
    await pool?.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  // ------------------------------------------------------------------ 1. Contract
  it('contract: INVENTORY_OPS_MODULE operations match pg_proc (jsonb, il_erp_guard, SECURITY DEFINER, pinned search_path, not PUBLIC, MCP-safe)', async () => {
    const ops = Object.values(INVENTORY_OPS_OPERATIONS) as Operation[];
    expect(ops.length).toBe(10);
    expect(ops.length).toBe(INVENTORY_OPS_MODULE.routes.length);

    const readOps = new Set(['inventory_valuation_asof', 'inventory_shortfalls_list', 'inventory_m100_feed']);
    const tier3OnlyOps = new Set([
      'stock_count_preview',
      'stock_count_post',
      'assembly_complete_preview',
      'assembly_complete',
      'periodic_close_preview',
      'periodic_close_post',
    ]);

    for (const op of ops) {
      expect(mcpToolViolations(op), op.name).toEqual([]);
      const sig = `${op.proc}(${op.argTypes.join(',')})`;
      const r = await admin(DB, (c) =>
        c.query<{
          ret: string;
          owner: string;
          sd: boolean;
          pub: boolean;
          cfg: string[] | null;
          roCan: boolean;
          t2Can: boolean;
          t3Can: boolean;
        }>(
          `SELECT p.prorettype::regtype::text ret, pg_get_userbyid(p.proowner) owner, p.prosecdef sd,
                  EXISTS (SELECT 1 FROM aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) x WHERE x.grantee = 0) pub,
                  p.proconfig cfg,
                  has_function_privilege('il_erp_tier1_ro', p.oid, 'EXECUTE') "roCan",
                  has_function_privilege('il_erp_tier2_draft', p.oid, 'EXECUTE') "t2Can",
                  has_function_privilege('il_erp_tier3_post', p.oid, 'EXECUTE') "t3Can"
             FROM pg_proc p WHERE p.oid = to_regprocedure($1)`,
          [sig],
        ),
      );
      expect(r.rows, `${op.name}: ${sig} missing in pg_proc`).toHaveLength(1);
      expect(r.rows[0], sig).toMatchObject({
        ret: 'jsonb',
        owner: 'il_erp_guard',
        sd: true,
        pub: false,
        roCan: readOps.has(op.name),
        t2Can: !tier3OnlyOps.has(op.name),
        t3Can: true,
      });
      expect((r.rows[0]!.cfg ?? []).some((x) => x.startsWith('search_path=')), `${sig} search_path`).toBe(true);
    }
  });

  // ------------------------------------------------------------------ 2. Valuation, Shortfalls, Live M100 Feed
  let stockItemId = '';

  it('GET /v1/inventory/valuation, /shortfalls, and /m100-feed return exact integer quantities and agorot matching live movements', async () => {
    // Receive 10 units @ 100.00 ILS (10,000 agorot/unit = 100,000 agorot) on 2026-06-10
    const gr = await receiveGoods(DB, A, 10, 10_000, '2026-06-10');
    stockItemId = gr.item;

    // Deliver 3 units on 2026-06-15 -> remaining 7 units @ 10,000 agorot = 70,000 agorot
    await doc(DB, A, {
      type: '200',
      date: '2026-06-15',
      customer: A.customers.b2b1,
      lines: [{ item: stockItemId, qty: 3, price: 15_000, wh: A.pa.wh.main }],
    });

    // 1. Valuation as-of 2026-06-30
    const valRes = await http(baseUrl, 'GET', `/v1/inventory/valuation?as_of=2026-06-30&item_id=${stockItemId}`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(valRes.status).toBe(200);
    const valBody = valRes.body as {
      as_of: string;
      item_count: number;
      total_value_agorot: number;
      rows: Array<{
        item_id: string;
        valuation_pool: string;
        qty_scaled4: number;
        unit_cost_micros: number;
        total_value_agorot: number;
      }>;
    };
    expect(valBody.as_of).toBe('2026-06-30');
    expect(valBody.item_count).toBe(1);
    expect(valBody.total_value_agorot).toBe(70_000);
    expect(valBody.rows[0]).toMatchObject({
      item_id: stockItemId,
      valuation_pool: 'NON_BONDED',
      qty_scaled4: 70_000,
      unit_cost_micros: 100_000_000,
      total_value_agorot: 70_000,
    });

    // 2. Shortfalls & costing exceptions read
    const sfRes = await http(baseUrl, 'GET', '/v1/inventory/shortfalls', {
      bearer: A.ownerIntegrationKey,
    });
    expect(sfRes.status).toBe(200);
    const sfBody = sfRes.body as {
      open_shortfall_count: number;
      costing_exception_count: number;
      shortfalls: unknown[];
      costing_exceptions: unknown[];
    };
    expect(sfBody.open_shortfall_count).toBe(0);
    expect(Array.isArray(sfBody.shortfalls)).toBe(true);
    expect(Array.isArray(sfBody.costing_exceptions)).toBe(true);

    // 3. Live M100 feed -> feed directly into buildM100Record (298-byte Open Format 1.31 record)
    const m100Res = await http(baseUrl, 'GET', '/v1/inventory/m100-feed?tax_year=2026', {
      bearer: A.ownerIntegrationKey,
    });
    expect(m100Res.status).toBe(200);
    const m100Body = m100Res.body as {
      tax_year: number;
      item_count: number;
      total_closing_value_agorot: number;
      rows: Array<{
        item_id: string;
        catalog_sku: string;
        universal_barcode: string;
        supplier_sku: string;
        item_name: string;
        category_code: string;
        category_desc: string;
        uom_name: string;
        opening_qty_scaled4: number;
        opening_qty_scaled2: number;
        total_in_qty_scaled4: number;
        total_in_qty_scaled2: number;
        total_out_qty_scaled4: number;
        total_out_qty_scaled2: number;
        closing_qty_scaled4: number;
        closing_qty_scaled2: number;
        unit_cost_agorot: number;
        bonded_unit_cost_agorot: number;
        closing_value_agorot: number;
      }>;
    };
    expect(m100Body.tax_year).toBe(2026);
    const row = m100Body.rows.find((r) => r.item_id === stockItemId);
    expect(row).toBeDefined();
    expect(row).toMatchObject({
      opening_qty_scaled4: 0,
      opening_qty_scaled2: 0,
      total_in_qty_scaled4: 100_000,
      total_in_qty_scaled2: 1_000,
      total_out_qty_scaled4: 30_000,
      total_out_qty_scaled2: 300,
      closing_qty_scaled4: 70_000,
      closing_qty_scaled2: 700,
      unit_cost_agorot: 10_000,
      bonded_unit_cost_agorot: 0,
      closing_value_agorot: 70_000,
    });

    const m100Buf = buildM100Record(1, A.tenantVatId, {
      catalogSku: row!.catalog_sku,
      universalBarcode: row!.universal_barcode,
      supplierSku: row!.supplier_sku,
      itemName: row!.item_name,
      categoryCode: row!.category_code,
      categoryDesc: row!.category_desc,
      uomName: row!.uom_name,
      openingQtyScaled2: BigInt(row!.opening_qty_scaled2),
      totalInQtyScaled2: BigInt(row!.total_in_qty_scaled2),
      totalOutQtyScaled2: BigInt(row!.total_out_qty_scaled2),
      unitCostAgorot: BigInt(row!.unit_cost_agorot),
      bondedUnitCostAgorot: BigInt(row!.bonded_unit_cost_agorot),
    });
    expect(m100Buf.length).toBe(298);
  });

  // ------------------------------------------------------------------ 3. Stock count create -> preview -> approve -> post
  let postedCountId = '';
  const countNo = 'CNT-2026-001';

  it('stock count create/lines -> preview -> console approve -> post updates inventory cleanly (840)', async () => {
    const verifierId = await createUser(DB, A, 'BOOKKEEPER', 'verifier');
    const fyId = await adminTx(DB, A.tenantId, async (c) =>
      (await c.query<{ id: string }>(`SELECT id FROM ledger.fiscal_years WHERE tenant_id = $1 AND tax_year = 2026`, [A.tenantId])).rows[0]!.id,
    );

    // Create AD_HOC stock count with counted qty = 6 units (60,000 scaled4; system has 70,000 -> variance -10,000 = -10,000 agorot)
    const createRes = await http(baseUrl, 'POST', '/v1/inventory/stock-counts', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        count_no: countNo,
        count_kind: 'AD_HOC',
        fiscal_year_id: fyId,
        count_date: '2026-06-20',
        warehouse_id: A.pa.wh.main,
        verified_by: verifierId,
        sheets: [
          {
            sheet_no: 1,
            location_desc: 'Aisle A',
            counter_names: 'Synthetic Counter',
            lines: [
              {
                line_no: 1,
                item_id: stockItemId,
                counted_qty_scaled4: 60_000,
                notes: '1 unit missing',
              },
            ],
          },
        ],
        lock_for_review: true,
      },
    });
    expect(createRes.status, JSON.stringify(createRes.body)).toBe(201);
    const sc = createRes.body as {
      id: string;
      status: string;
      reconciliation_count: number;
      reconciliations: Array<{ variance_qty_scaled4: number; variance_value_agorot: number }>;
    };
    postedCountId = sc.id;
    expect(sc.status).toBe('LOCKED_FOR_REVIEW');
    expect(sc.reconciliation_count).toBe(1);
    expect(sc.reconciliations[0]).toMatchObject({
      variance_qty_scaled4: -10_000,
      variance_value_agorot: -10_000,
    });

    // Open POST_STOCK_COUNT approval preview
    const prevRes = await http(baseUrl, 'POST', `/v1/inventory/stock-counts/${postedCountId}/preview`, {
      bearer: A.ownerIntegrationKey,
      body: {},
    });
    expect(prevRes.status).toBe(201);
    const prev = prevRes.body as { preview_id: string; action_type: string };
    expect(prev.action_type).toBe('POST_STOCK_COUNT');

    // Human verifier approves preview in a console session -> mints token
    const verifierSession = await createConsoleSession(DB, A, verifierId, { mfa: 'WEBAUTHN', stepup: 'WEBAUTHN' });
    const mintRes = await http(baseUrl, 'POST', '/v1/approvals/tokens', {
      cookie: verifierSession.cookie,
      body: { preview_id: prev.preview_id },
    });
    expect(mintRes.status).toBe(201);
    const tokenId = (mintRes.body as { approval_token_id: string }).approval_token_id;

    // Post stock count -> creates 840 adjustment movement + JE
    const postRes = await http(baseUrl, 'POST', `/v1/inventory/stock-counts/${postedCountId}/post`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: { approval_token_id: tokenId },
    });
    expect(postRes.status, JSON.stringify(postRes.body)).toBe(200);
    const posted = postRes.body as {
      stock_count_id: string;
      status: string;
      doc_840_id: string | null;
      adjustment_je_id: string | null;
    };
    expect(posted.status).toBe('POSTED');
    expect(posted.adjustment_je_id).toBeTruthy();

    // Verify valuation now reflects 6 units (60,000 scaled4, 60,000 agorot)
    const valAfter = await http(baseUrl, 'GET', `/v1/inventory/valuation?as_of=2026-06-30&item_id=${stockItemId}`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(valAfter.status).toBe(200);
    const valAfterBody = valAfter.body as {
      total_value_agorot: number;
      rows: Array<{ qty_scaled4: number; total_value_agorot: number }>;
    };
    expect(valAfterBody.total_value_agorot).toBe(60_000);
    expect(valAfterBody.rows[0]).toMatchObject({ qty_scaled4: 60_000, total_value_agorot: 60_000 });
  });

  // ------------------------------------------------------------------ 4. COMPLETE_ASSEMBLY preview & complete
  it('COMPLETE_ASSEMBLY preview -> console approve -> complete consumes components (910) and receives kit (900)', async () => {
    const kitItemId = await newItem(DB, A, 'PRE_ASSEMBLED_KIT');
    const assemblyId = await adminTx(DB, A.tenantId, async (c) => {
      const aRow = await c.query<{ id: string }>(
        `INSERT INTO ledger.warehouse_assemblies (
           tenant_id, assembly_no, kit_item_id, warehouse_id, assembly_date, planned_qty_scaled4, created_by
         ) VALUES ($1, 'ASM-2026-001', $2, $3, '2026-06-22', 10000, $4) RETURNING id`,
        [A.tenantId, kitItemId, A.pa.wh.main, A.ownerId],
      );
      const id = aRow.rows[0]!.id;
      await c.query(
        `INSERT INTO ledger.warehouse_assembly_lines (
           tenant_id, assembly_id, line_no, component_item_id, planned_qty_scaled4
         ) VALUES ($1, $2, 1, $3, 20000)`,
        [A.tenantId, id, stockItemId],
      );
      return id;
    });

    // Open COMPLETE_ASSEMBLY preview
    const prevRes = await http(baseUrl, 'POST', `/v1/inventory/assemblies/${assemblyId}/preview`, {
      bearer: A.ownerIntegrationKey,
      body: { actual_qty_scaled4: 10_000 },
    });
    expect(prevRes.status).toBe(201);
    const prev = prevRes.body as { preview_id: string; action_type: string };
    expect(prev.action_type).toBe('COMPLETE_ASSEMBLY');

    // Approve preview with a second user (bookkeeper)
    const approverId = await createUser(DB, A, 'BOOKKEEPER', 'asmapp');
    const approverSession = await createConsoleSession(DB, A, approverId, { mfa: 'WEBAUTHN', stepup: 'WEBAUTHN' });
    const mintRes = await http(baseUrl, 'POST', '/v1/approvals/tokens', {
      cookie: approverSession.cookie,
      body: { preview_id: prev.preview_id },
    });
    expect(mintRes.status).toBe(201);
    const tokenId = (mintRes.body as { approval_token_id: string }).approval_token_id;

    // Complete assembly
    const compRes = await http(baseUrl, 'POST', `/v1/inventory/assemblies/${assemblyId}/complete`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: { actual_qty_scaled4: 10_000, approval_token_id: tokenId },
    });
    expect(compRes.status, JSON.stringify(compRes.body)).toBe(200);
    const comp = compRes.body as {
      assembly_id: string;
      status: string;
      actual_qty_scaled4: number;
      total_components_cost_agorot: number;
    };
    expect(comp).toMatchObject({
      assembly_id: assemblyId,
      status: 'COMPLETED',
      actual_qty_scaled4: 10_000,
      total_components_cost_agorot: 20_000,
    });

    // Verify component is now 4 units (40,000) and kit is 1 unit (10,000, value 20,000)
    const valKit = await http(baseUrl, 'GET', `/v1/inventory/valuation?as_of=2026-06-30&item_id=${kitItemId}`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(valKit.status).toBe(200);
    expect((valKit.body as { rows: Array<{ qty_scaled4: number; total_value_agorot: number }> }).rows[0]).toMatchObject({
      qty_scaled4: 10_000,
      total_value_agorot: 20_000,
    });
  });

  // ------------------------------------------------------------------ 5. Periodic closing preview & post
  it('periodic closing preview -> console approve -> post works cleanly on a PERIODIC tenant', async () => {
    const P = await seedPackA(
      DB,
      {
        environment: 'SANDBOX',
        vatId: '510001324',
        deductionsFileNo: '910001320',
        legalName: 'חברת מלאי תקופתי סינתטית בע"מ',
      },
      { inventory_costing_method: 'FIFO', inventory_gl_mode: 'PERIODIC' },
    );
    const pInteg = await createApiKey(DB, { tenantId: P.tenantId, env: 'SANDBOX' }, P.ownerId, {
      keyClass: 'INTEGRATION',
      tier: 'TIER3_POST',
    });
    const pApproverId = await createUser(DB, P, 'BOOKKEEPER', 'perapp');

    const pFyId = await adminTx(DB, P.tenantId, async (c) =>
      (await c.query<{ id: string }>(`SELECT id FROM ledger.fiscal_years WHERE tenant_id = $1 AND tax_year = 2026`, [P.tenantId])).rows[0]!.id,
    );

    // Open POST_PERIODIC_CLOSE preview with explicit closing_inventory_agorot = 50,000
    const prevRes = await http(baseUrl, 'POST', '/v1/inventory/periodic-closings/preview', {
      bearer: pInteg.token,
      body: { fiscal_year_id: pFyId, closing_inventory_agorot: 50_000 },
    });
    expect(prevRes.status).toBe(201);
    const prev = prevRes.body as { preview_id: string; action_type: string; info: { closing_inventory_agorot: number } };
    expect(prev.action_type).toBe('POST_PERIODIC_CLOSE');
    expect(prev.info.closing_inventory_agorot).toBe(50_000);

    // Approve in console session
    const pSess = await createConsoleSession(DB, { tenantId: P.tenantId, env: 'SANDBOX' }, pApproverId, {
      mfa: 'WEBAUTHN',
      stepup: 'WEBAUTHN',
    });
    const mintRes = await http(baseUrl, 'POST', '/v1/approvals/tokens', {
      cookie: pSess.cookie,
      body: { preview_id: prev.preview_id },
    });
    expect(mintRes.status).toBe(201);
    const tokenId = (mintRes.body as { approval_token_id: string }).approval_token_id;

    // Post periodic closing
    const postRes = await http(baseUrl, 'POST', '/v1/inventory/periodic-closings/post', {
      bearer: pInteg.token,
      idem: randomUUID(),
      body: { fiscal_year_id: pFyId, closing_inventory_agorot: 50_000, approval_token_id: tokenId },
    });
    expect(postRes.status, JSON.stringify(postRes.body)).toBe(200);
    expect(postRes.body).toMatchObject({
      fiscal_year_id: pFyId,
      closing_inventory_agorot: 50_000,
      status: 'POSTED',
    });
  });

  // ------------------------------------------------------------------ 6. Console GET /inventory/counts
  it('Console GET /inventory/counts renders HTTP 200 with stock count rows', async () => {
    const ownerSession = await createConsoleSession(DB, A, A.ownerId, { mfa: 'WEBAUTHN' });
    const res = await fetch(`${consoleUrl}/inventory/counts`, {
      method: 'GET',
      headers: {
        cookie: ownerSession.cookie,
        'user-agent': UA,
      },
    });
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('ספירות מלאי');
    expect(html).toContain(`data-stock-count="${postedCountId}"`);
    expect(html).toContain(countNo);
    expect(html).toContain('POSTED');
  });
});
