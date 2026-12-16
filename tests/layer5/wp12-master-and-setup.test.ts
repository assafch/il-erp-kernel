// WP-12 (master-and-setup-writers) Integration Tests:
// - Contract checks for MASTER_SETUP_MODULE (pg_proc, il_erp_guard, SECURITY DEFINER, pinned search_path, not PUBLIC,
//   MCP-safe for non-consoleOnly ops, 100% coverage of gw_master_* / gw_setup_* procs)
// - CRUD + deactivate + audit_events for customers, suppliers, items (incl. frozen item_kind after use),
//   warehouses (incl. frozen warehouse_kind after use), GL accounts (with form_6111_code), VAT rules (incl. 'R' import rule),
//   bank accounts, and cashboxes
// - Master reads return exact UUIDs usable by draft document creation (POST /v1/documents), with strict tenant isolation
// - Company setup update (POST /v1/setup/company) is console-only (403 for API key, 200 for console session)
//   and refuses statutory vat_id mutation once tenant is sealed
import { randomUUID } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { MASTER_SETUP_MODULE, MASTER_SETUP_OPERATIONS } from '../../src/layer5/master-setup-routes.js';
import { mcpToolViolations } from '../../src/layer5/mcp-blocklist.js';
import type { Operation } from '../../src/layer5/operations.js';
import { createRestServer } from '../../src/layer5/rest.js';
import { ROUTE_MODULES } from '../../src/layer5/route-modules.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import {
  admin,
  createConsoleSession,
  gatewayPool,
  http,
  type L5Fixture,
  LOOPBACK,
  seedL5Tenant,
  UA,
} from './l5-harness.js';

const DB = `il_erp_wp12_${randomUUID().slice(0, 8)}`;
let A: L5Fixture;
let B: L5Fixture;
let pool: Pool;
let server: Server;
let baseUrl = '';

async function auditEventsFor(tenantId: string, entityTable: string, entityId: string): Promise<string[]> {
  const r = await admin(DB, (c) =>
    c.query<{ event_type: string }>(
      `SELECT event_type FROM ledger.audit_events
        WHERE tenant_id = $1 AND entity_table = $2 AND entity_id = $3
        ORDER BY event_seq ASC`,
      [tenantId, entityTable, entityId],
    ),
  );
  return r.rows.map((x) => x.event_type);
}

describe('WP-12: Master data reads & writers, and console-only company setup', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedL5Tenant(DB, {
      env: 'SANDBOX',
      vatId: '510001217',
      deductionsFileNo: '910001211',
      legalName: 'חברת מאסטר א סינתטית בע"מ',
    });
    B = await seedL5Tenant(DB, {
      env: 'SANDBOX',
      vatId: '510001225',
      deductionsFileNo: '910001229',
      legalName: 'חברת מאסטר ב סינתטית בע"מ',
    });
    pool = gatewayPool(DB, 8);
    server = createRestServer({
      pool,
      modules: ROUTE_MODULES,
      securityDrainIntervalMs: 0,
    });
    await new Promise<void>((resolve) => server.listen(0, LOOPBACK, () => resolve()));
    baseUrl = `http://${LOOPBACK}:${(server.address() as AddressInfo).port}`;
  }, 300_000);

  afterAll(async () => {
    if (server?.listening) await new Promise<void>((resolve) => server.close(() => resolve()));
    await pool?.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  // ------------------------------------------------------------------ 1. Contract
  it('contract: MASTER_SETUP_MODULE covers every gw_master_*/gw_setup_* proc (jsonb, il_erp_guard, SECURITY DEFINER, pinned search_path, not PUBLIC)', async () => {
    const ops = Object.values(MASTER_SETUP_OPERATIONS) as Operation[];
    expect(ops.length).toBe(MASTER_SETUP_MODULE.routes.length);
    expect(ops.length).toBe(18);

    const dbProcs = await admin(DB, (c) =>
      c.query<{ proname: string }>(
        `SELECT p.proname FROM pg_proc p
          WHERE p.pronamespace = 'ledger'::regnamespace
            AND p.proname ~ '^gw_(master|setup)_'
          ORDER BY 1`,
      ),
    );
    expect(dbProcs.rows.map((r) => r.proname).sort()).toEqual(
      ops.map((o) => o.proc.replace(/^ledger\./, '')).sort(),
    );

    for (const op of ops) {
      if (op.consoleOnly) {
        expect(op.mcp).toBe(false);
        expect(op.write).toBe(false);
      } else {
        expect(mcpToolViolations(op), op.name).toEqual([]);
      }
      const sig = `${op.proc}(${op.argTypes.join(',')})`;
      const r = await admin(DB, (c) =>
        c.query<{
          ret: string;
          owner: string;
          sd: boolean;
          pub: boolean;
          cfg: string[] | null;
          roCan: boolean;
          t3Can: boolean;
        }>(
          `SELECT p.prorettype::regtype::text ret, pg_get_userbyid(p.proowner) owner, p.prosecdef sd,
                  EXISTS (SELECT 1 FROM aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) x WHERE x.grantee = 0) pub,
                  p.proconfig cfg,
                  has_function_privilege('il_erp_tier1_ro', p.oid, 'EXECUTE') "roCan",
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
        roCan: !op.write,
        t3Can: true,
      });
      expect((r.rows[0]!.cfg ?? []).some((x) => x.startsWith('search_path=')), `${sig} search_path`).toBe(true);
    }
  });

  // ------------------------------------------------------------------ 2. Customers CRUD + audit
  let createdCustomerId = '';

  it('customers: create (auto-creates CUSTOMER GL account), update, deactivate, and writes audit_events', async () => {
    const cr = await http(baseUrl, 'POST', '/v1/master/customers', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        customer_no: 'CUST-WP12-01',
        legal_name: 'לקוח וויפי 12 בע"מ',
        customer_kind: 'B2B_DEALER',
        tax_classification: 'IL_STANDARD',
        vat_id: '510001126',
        credit_limit_agorot: 500_000,
        phone: '0501234567',
        email: 'cust-wp12@synthetic.example',
      },
    });
    expect(cr.status, JSON.stringify(cr.body)).toBe(201);
    const created = cr.body as Record<string, unknown>;
    expect(created.created).toBe(true);
    expect(created.customer_no).toBe('CUST-WP12-01');
    expect(typeof created.id).toBe('string');
    expect(typeof created.gl_account_id).toBe('string');
    createdCustomerId = created.id as string;

    const up = await http(baseUrl, 'POST', '/v1/master/customers', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        id: createdCustomerId,
        legal_name: 'לקוח וויפי 12 מעודכן בע"מ',
        credit_limit_agorot: 750_000,
      },
    });
    expect(up.status, JSON.stringify(up.body)).toBe(201);
    expect((up.body as Record<string, unknown>).created).toBe(false);
    expect((up.body as Record<string, unknown>).credit_limit_agorot).toBe(750_000);

    const deact = await http(baseUrl, 'POST', '/v1/master/customers', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        id: createdCustomerId,
        is_active: false,
      },
    });
    expect(deact.status).toBe(201);
    expect((deact.body as Record<string, unknown>).is_active).toBe(false);

    // Re-activate so we can also use it in draft document test later
    const react = await http(baseUrl, 'POST', '/v1/master/customers', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        id: createdCustomerId,
        is_active: true,
      },
    });
    expect(react.status).toBe(201);

    const events = await auditEventsFor(A.tenantId, 'customers', createdCustomerId);
    expect(events).toEqual([
      'MASTER_CUSTOMER_CREATED',
      'MASTER_CUSTOMER_UPDATED',
      'MASTER_CUSTOMER_DEACTIVATED',
      'MASTER_CUSTOMER_UPDATED',
    ]);
  });

  // ------------------------------------------------------------------ 3. Suppliers CRUD + audit
  it('suppliers: create (auto-creates SUPPLIER GL account), update, deactivate, and writes audit_events', async () => {
    const cr = await http(baseUrl, 'POST', '/v1/master/suppliers', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        supplier_no: 'SUP-WP12-01',
        legal_name: 'ספק וויפי 12 בע"מ',
        supplier_kind: 'LOCAL',
        tax_classification: 'IL_STANDARD',
        vat_id: '510001134',
        entity_type_856: '1',
      },
    });
    expect(cr.status, JSON.stringify(cr.body)).toBe(201);
    const supId = (cr.body as Record<string, unknown>).id as string;
    expect((cr.body as Record<string, unknown>).created).toBe(true);
    expect(typeof (cr.body as Record<string, unknown>).gl_account_id).toBe('string');

    const up = await http(baseUrl, 'POST', '/v1/master/suppliers', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        id: supId,
        avl_status: 'APPROVED',
        city: 'תל אביב',
      },
    });
    expect(up.status).toBe(201);
    expect((up.body as Record<string, unknown>).avl_status).toBe('APPROVED');

    const deact = await http(baseUrl, 'POST', '/v1/master/suppliers', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        id: supId,
        is_active: false,
      },
    });
    expect(deact.status).toBe(201);
    expect((deact.body as Record<string, unknown>).is_active).toBe(false);

    const events = await auditEventsFor(A.tenantId, 'suppliers', supId);
    expect(events).toEqual([
      'MASTER_SUPPLIER_CREATED',
      'MASTER_SUPPLIER_UPDATED',
      'MASTER_SUPPLIER_DEACTIVATED',
    ]);
  });

  // ------------------------------------------------------------------ 4. Items + Warehouses CRUD + audit + freeze
  let createdItemId = '';
  let createdWarehouseId = '';

  it('items & warehouses: create, update, deactivate with audit_events', async () => {
    const icr = await http(baseUrl, 'POST', '/v1/master/items', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        internal_sku: 'SKU-WP12-01',
        item_name: 'פריט וויפי 12',
        item_kind: 'STOCK',
        base_uom: 'יחידה',
        min_stock_scaled4: 50_000,
      },
    });
    expect(icr.status, JSON.stringify(icr.body)).toBe(201);
    createdItemId = (icr.body as Record<string, unknown>).id as string;

    const iup = await http(baseUrl, 'POST', '/v1/master/items', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        id: createdItemId,
        item_name: 'פריט וויפי 12 מעודכן',
        min_stock_scaled4: 100_000,
      },
    });
    expect(iup.status).toBe(201);
    expect((iup.body as Record<string, unknown>).min_stock_scaled4).toBe(100_000);

    const ideact = await http(baseUrl, 'POST', '/v1/master/items', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: { id: createdItemId, is_active: false },
    });
    expect(ideact.status).toBe(201);
    expect((ideact.body as Record<string, unknown>).is_active).toBe(false);

    // Re-activate for draft document test
    await http(baseUrl, 'POST', '/v1/master/items', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: { id: createdItemId, is_active: true },
    });

    expect(await auditEventsFor(A.tenantId, 'items', createdItemId)).toEqual([
      'MASTER_ITEM_CREATED',
      'MASTER_ITEM_UPDATED',
      'MASTER_ITEM_DEACTIVATED',
      'MASTER_ITEM_UPDATED',
    ]);

    const wcr = await http(baseUrl, 'POST', '/v1/master/warehouses', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        warehouse_code: 'WH-WP12',
        warehouse_name: 'מחסן וויפי 12',
        warehouse_kind: 'REGULAR',
      },
    });
    expect(wcr.status, JSON.stringify(wcr.body)).toBe(201);
    createdWarehouseId = (wcr.body as Record<string, unknown>).id as string;

    const wup = await http(baseUrl, 'POST', '/v1/master/warehouses', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        id: createdWarehouseId,
        warehouse_name: 'מחסן וויפי 12 ראשי',
      },
    });
    expect(wup.status).toBe(201);

    const wdeact = await http(baseUrl, 'POST', '/v1/master/warehouses', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: { id: createdWarehouseId, is_active: false },
    });
    expect(wdeact.status).toBe(201);
    expect((wdeact.body as Record<string, unknown>).is_active).toBe(false);

    // Re-activate for draft document test
    await http(baseUrl, 'POST', '/v1/master/warehouses', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: { id: createdWarehouseId, is_active: true },
    });

    expect(await auditEventsFor(A.tenantId, 'warehouses', createdWarehouseId)).toEqual([
      'MASTER_WAREHOUSE_CREATED',
      'MASTER_WAREHOUSE_UPDATED',
      'MASTER_WAREHOUSE_DEACTIVATED',
      'MASTER_WAREHOUSE_UPDATED',
    ]);
  });

  // ------------------------------------------------------------------ 5. GL accounts + Form 6111, VAT rules ('R'), Bank accounts, Cashboxes
  it('gl_accounts (with form_6111_code), vat_rules (including R import rule), bank_accounts, and cashboxes: CRUD + audit_events', async () => {
    // GL account with Form 6111 code
    const acr = await http(baseUrl, 'POST', '/v1/master/accounts', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        account_no: '4100-WP12',
        account_name: 'הכנסות מכירות וויפי 12',
        account_class: 'REVENUE',
        normal_side: 'CREDIT',
        trial_balance_code: '4100',
        trial_balance_desc: 'הכנסות מכירות',
        form_6111_code: '1010',
      },
    });
    expect(acr.status, JSON.stringify(acr.body)).toBe(201);
    const accId = (acr.body as Record<string, unknown>).id as string;
    expect((acr.body as Record<string, unknown>).form_6111_code).toBe('1010');

    const aup = await http(baseUrl, 'POST', '/v1/master/accounts', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        id: accId,
        form_6111_code: '1030',
        is_active: false,
      },
    });
    expect(aup.status).toBe(201);
    expect((aup.body as Record<string, unknown>).form_6111_code).toBe('1030');
    expect((aup.body as Record<string, unknown>).is_active).toBe(false);
    expect(await auditEventsFor(A.tenantId, 'gl_accounts', accId)).toEqual([
      'MASTER_ACCOUNT_CREATED',
      'MASTER_ACCOUNT_DEACTIVATED',
    ]);

    // VAT rule with 'R' import VAT
    const vcr = await http(baseUrl, 'POST', '/v1/master/vat-rules', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        rule_code: 'IN_IMPORT_R_18',
        description: 'מע"מ רשימון יבוא 18% (סוג R)',
        direction: 'INPUT',
        effective_from: '2026-01-01',
        statutory_rate_bps: 1800,
        deductible_num: 1,
        deductible_den: 1,
        report_in_pcn874: true,
        pcn874_tx_type: 'R',
        default_input_category: 'OTHER',
      },
    });
    expect(vcr.status, JSON.stringify(vcr.body)).toBe(201);
    const vrId = (vcr.body as Record<string, unknown>).id as string;
    expect((vcr.body as Record<string, unknown>).pcn874_tx_type).toBe('R');

    const vup = await http(baseUrl, 'POST', '/v1/master/vat-rules', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        id: vrId,
        description: 'מע"מ רשימון יבוא 18% מעודכן',
      },
    });
    expect(vup.status).toBe(201);
    expect(await auditEventsFor(A.tenantId, 'vat_rules', vrId)).toEqual([
      'MASTER_VAT_RULE_CREATED',
      'MASTER_VAT_RULE_UPDATED',
    ]);

    // Bank account (FOREIGN_BANK, auto-creates BANK GL account)
    const bcr = await http(baseUrl, 'POST', '/v1/master/bank-accounts', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        bank_account_code: 'BNK-WP12-USD',
        account_label: 'חשבון מט"ח דולר וויפי 12',
        institution_kind: 'FOREIGN_BANK',
        account_no_norm: '9988776655',
        currency_code: 'USD',
        credit_facility_limit_agorot: 1_000_000,
      },
    });
    expect(bcr.status, JSON.stringify(bcr.body)).toBe(201);
    const bankId = (bcr.body as Record<string, unknown>).id as string;
    expect(typeof (bcr.body as Record<string, unknown>).gl_account_id).toBe('string');

    const bdeact = await http(baseUrl, 'POST', '/v1/master/bank-accounts', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: { id: bankId, is_active: false },
    });
    expect(bdeact.status).toBe(201);
    expect((bdeact.body as Record<string, unknown>).is_active).toBe(false);
    expect(await auditEventsFor(A.tenantId, 'bank_accounts', bankId)).toEqual([
      'MASTER_BANK_ACCOUNT_CREATED',
      'MASTER_BANK_ACCOUNT_DEACTIVATED',
    ]);

    // Cashbox (auto-creates CASH_BOX GL account)
    const ccr = await http(baseUrl, 'POST', '/v1/master/cashboxes', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        cashbox_code: 'CASH-WP12-01',
        cashbox_name: 'קופה ראשית וויפי 12',
        currency_code: 'ILS',
      },
    });
    expect(ccr.status, JSON.stringify(ccr.body)).toBe(201);
    const cashboxId = (ccr.body as Record<string, unknown>).id as string;
    expect(typeof (ccr.body as Record<string, unknown>).cash_gl_account_id).toBe('string');

    const cdeact = await http(baseUrl, 'POST', '/v1/master/cashboxes', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: { id: cashboxId, is_active: false },
    });
    expect(cdeact.status).toBe(201);
    expect((cdeact.body as Record<string, unknown>).is_active).toBe(false);
    expect(await auditEventsFor(A.tenantId, 'cashboxes', cashboxId)).toEqual([
      'MASTER_CASHBOX_CREATED',
      'MASTER_CASHBOX_DEACTIVATED',
    ]);
  });

  // ------------------------------------------------------------------ 6. Reads + Draft Document + Frozen Guards + Tenant Isolation
  it('reads return exact UUIDs usable for draft document creation, enforce frozen item/warehouse kinds after use, and enforce strict tenant isolation', async () => {
    const custList = await http(baseUrl, 'GET', '/v1/master/customers?customer_no=CUST-WP12-01', {
      bearer: A.ownerIntegrationKey,
    });
    expect(custList.status).toBe(200);
    const customers = (custList.body as { customers: Array<Record<string, unknown>> }).customers;
    expect(customers).toHaveLength(1);
    expect(customers[0]!.id).toBe(createdCustomerId);

    const itemList = await http(baseUrl, 'GET', '/v1/master/items?internal_sku=SKU-WP12-01', {
      bearer: A.ownerIntegrationKey,
    });
    expect(itemList.status).toBe(200);
    const items = (itemList.body as { items: Array<Record<string, unknown>> }).items;
    expect(items).toHaveLength(1);
    expect(items[0]!.id).toBe(createdItemId);

    const whList = await http(baseUrl, 'GET', '/v1/master/warehouses?warehouse_code=WH-WP12', {
      bearer: A.ownerIntegrationKey,
    });
    expect(whList.status).toBe(200);
    const warehouses = (whList.body as { warehouses: Array<Record<string, unknown>> }).warehouses;
    expect(warehouses).toHaveLength(1);
    expect(warehouses[0]!.id).toBe(createdWarehouseId);

    const vatList = await http(baseUrl, 'GET', '/v1/master/vat-rules?direction=OUTPUT&as_of_date=2026-06-15', {
      bearer: A.ownerIntegrationKey,
    });
    expect(vatList.status).toBe(200);
    const vatRules = (vatList.body as { vat_rules: Array<Record<string, unknown>> }).vat_rules;
    const stdOut = vatRules.find((r) => r.statutory_rate_bps === 1800) ?? vatRules[0];
    expect(stdOut).toBeDefined();

    // Check 'R' rule is visible via filter
    const rVatList = await http(baseUrl, 'GET', '/v1/master/vat-rules?pcn874_tx_type=R&rule_code=IN_IMPORT_R_18', {
      bearer: A.ownerIntegrationKey,
    });
    expect(rVatList.status).toBe(200);
    expect((rVatList.body as { vat_rules: Array<Record<string, unknown>> }).vat_rules).toHaveLength(1);

    // Check accounts & suppliers reads
    const accList = await http(baseUrl, 'GET', '/v1/master/accounts?account_no=4100-WP12', {
      bearer: A.ownerIntegrationKey,
    });
    expect(accList.status).toBe(200);
    expect((accList.body as { accounts: Array<Record<string, unknown>> }).accounts).toHaveLength(1);

    const supList = await http(baseUrl, 'GET', '/v1/master/suppliers?supplier_no=SUP-WP12-01', {
      bearer: A.ownerIntegrationKey,
    });
    expect(supList.status).toBe(200);
    expect((supList.body as { suppliers: Array<Record<string, unknown>> }).suppliers).toHaveLength(1);

    // Use the exact UUIDs returned from master reads to create a draft 305 tax invoice!
    const draft = await http(baseUrl, 'POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        doc_type: '305',
        doc_date: '2026-06-15',
        customer_id: customers[0]!.id,
        lines: [
          {
            line_no: 1,
            item_id: items[0]!.id,
            warehouse_id: warehouses[0]!.id,
            description: 'מכירת פריט וויפי 12',
            quantity_scaled4: 10_000,
            unit_price_ex_vat_micros: 100_000_000,
            vat_rule_id: stdOut!.id,
          },
        ],
      },
    });
    expect(draft.status, JSON.stringify(draft.body)).toBe(201);

    // Now item_kind and warehouse_kind are frozen by trg_r4a_item_freeze / trg_r4a_warehouse_freeze!
    const freezeItem = await http(baseUrl, 'POST', '/v1/master/items', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: { id: createdItemId, item_kind: 'SERVICE' },
    });
    expect(freezeItem.status).toBeGreaterThanOrEqual(400);

    const freezeWh = await http(baseUrl, 'POST', '/v1/master/warehouses', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: { id: createdWarehouseId, warehouse_kind: 'BONDED' },
    });
    expect(freezeWh.status).toBeGreaterThanOrEqual(400);

    // Strict tenant isolation: tenant B must see ZERO of tenant A's records
    const bCust = await http(baseUrl, 'GET', '/v1/master/customers?customer_no=CUST-WP12-01', {
      bearer: B.ownerIntegrationKey,
    });
    expect(bCust.status).toBe(200);
    expect((bCust.body as { customers: unknown[] }).customers).toEqual([]);

    const bItem = await http(baseUrl, 'GET', '/v1/master/items?internal_sku=SKU-WP12-01', {
      bearer: B.ownerIntegrationKey,
    });
    expect(bItem.status).toBe(200);
    expect((bItem.body as { items: unknown[] }).items).toEqual([]);

    const bVat = await http(baseUrl, 'GET', '/v1/master/vat-rules?rule_code=IN_IMPORT_R_18', {
      bearer: B.ownerIntegrationKey,
    });
    expect(bVat.status).toBe(200);
    expect((bVat.body as { vat_rules: unknown[] }).vat_rules).toEqual([]);

    // Tenant B cannot update Tenant A's customer by ID
    const bCrossUpd = await http(baseUrl, 'POST', '/v1/master/customers', {
      bearer: B.ownerIntegrationKey,
      idem: randomUUID(),
      body: { id: createdCustomerId, legal_name: 'ניסיון דריסה' },
    });
    expect(bCrossUpd.status).toBe(404);
  });

  // ------------------------------------------------------------------ 7. Company update (console-only + sealed vat_id guard)
  it('setup_company_update: 403 for API key, 200 for console session with audit_events, and refuses vat_id mutation once sealed', async () => {
    // 1. API key is refused with 403
    const apiAttempt = await http(baseUrl, 'POST', '/v1/setup/company', {
      bearer: A.ownerIntegrationKey,
      body: { city: 'חיפה' },
    });
    expect(apiAttempt.status).toBe(403);

    // 2. Console session succeeds with 200
    const cs = await createConsoleSession(DB, { tenantId: A.tenantId, env: A.env }, A.ownerId, {
      mfa: 'WEBAUTHN',
      stepup: 'WEBAUTHN',
    });
    const ok = await http(baseUrl, 'POST', '/v1/setup/company', {
      cookie: cs.cookie,
      ua: UA,
      body: {
        legal_name: 'חברת מאסטר א מעודכנת בע"מ',
        city: 'תל אביב',
        street: 'הרצל',
        house_no: '10',
        masav_institution_code: '12345678',
        masav_sender_code: '12345',
      },
    });
    expect(ok.status, JSON.stringify(ok.body)).toBe(200);
    expect((ok.body as Record<string, unknown>).legal_name).toBe('חברת מאסטר א מעודכנת בע"מ');
    expect((ok.body as Record<string, unknown>).masav_institution_code).toBe('12345678');
    expect((ok.body as Record<string, unknown>).masav_sender_code).toBe('12345');

    const events = await auditEventsFor(A.tenantId, 'tenants', A.tenantId);
    expect(events).toContain('COMPANY_METADATA_UPDATED');

    // 3. Seal tenant and verify vat_id mutation is refused (409)
    await admin(DB, (c) =>
      c.query(`UPDATE ledger.tenants SET migration_sealed_at = now() WHERE id = $1`, [A.tenantId]),
    );
    const sealedVatAttempt = await http(baseUrl, 'POST', '/v1/setup/company', {
      cookie: cs.cookie,
      ua: UA,
      body: { vat_id: '510001142' },
    });
    expect(sealedVatAttempt.status).toBe(409);
  });
});
