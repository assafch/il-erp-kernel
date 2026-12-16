// Priority 2 & Priority 3 REST Gateway tests for erp-ux (Priority 26 parity):
// - Priority 2: suppliers (address, city, zip, country, language, website, fax),
//   items (hs_code, country_of_origin, duty_rate_bps, family_id, preferred_supplier_id),
//   import_cases (bl_number, vessel_name, container_number, etd, eta, port_of_loading, port_of_discharge).
// - Priority 3: sales_agents, shipping_ports, import_containers, purchase_requisitions (+ lines),
//   supplier_quotes (+ lines), crm.leads, crm.opportunities + cross-tenant RLS isolation.
import { randomUUID } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createRestServer } from '../../src/layer5/rest.js';
import { ROUTE_MODULES } from '../../src/layer5/route-modules.js';
import { createFreshTestDatabase, dropTestDatabase, enablePack } from '../ring4/db-harness.js';
import { gatewayPool, http, type L5Fixture, LOOPBACK, seedL5Tenant } from './l5-harness.js';

const DB = `il_erp_p23_${randomUUID().slice(0, 8)}`;
let A: L5Fixture;
let B: L5Fixture;
let pool: Pool;
let server: Server;
let baseUrl = '';

describe('erp-ux Priority 2 & Priority 3 REST Gateway (schema extensions + operational tables)', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedL5Tenant(DB, {
      env: 'SANDBOX',
      vatId: '510002314',
      deductionsFileNo: '910002310',
      legalName: 'חברת עדיפות 2-3 א סינתטית בע"מ',
    });
    B = await seedL5Tenant(DB, {
      env: 'SANDBOX',
      vatId: '510002322',
      deductionsFileNo: '910002328',
      legalName: 'חברת עדיפות 2-3 ב סינתטית בע"מ',
    });
    // Enable Pack B (Pack A is already enabled by seedL5Tenant)
    await enablePack(DB, A, 'PACK_IMPORT_LANDED_COST');
    pool = gatewayPool(DB, 10);
    server = createRestServer({ pool, modules: ROUTE_MODULES, securityDrainIntervalMs: 0 });
    await new Promise<void>((resolve) => server.listen(0, LOOPBACK, () => resolve()));
    baseUrl = `http://${LOOPBACK}:${(server.address() as AddressInfo).port}`;
  }, 120_000);

  afterAll(async () => {
    if (server?.listening) await new Promise<void>((resolve) => server.close(() => resolve()));
    await pool?.end();
    await dropTestDatabase(DB);
  });

  it('Priority 2: suppliers, items, and import_cases persist and return all new parity fields', async () => {
    // 1. Supplier
    const sup = await http(baseUrl, 'POST', '/v1/master/suppliers', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        supplier_no: 'SUP-P2-01',
        legal_name: 'ספק בדיקה עדיפות 2',
        vat_registration_status: 'UNREGISTERED',
        address: 'רחוב הרצל 15',
        city: 'חיפה',
        zip: '3100001',
        country: 'ישראל',
        country_code: 'IL',
        language: 'he',
        website: 'https://supplier.example.il',
        fax: '04-8123456',
      },
    });
    expect([200, 201], JSON.stringify(sup.body)).toContain(sup.status);
    expect(sup.body).toMatchObject({
      address: 'רחוב הרצל 15',
      city: 'חיפה',
      zip: '3100001',
      country: 'ישראל',
      language: 'he',
      website: 'https://supplier.example.il',
      fax: '04-8123456',
    });
    const supId = sup.body.id as string;

    const supList = await http(baseUrl, 'GET', '/v1/master/suppliers?supplier_no=SUP-P2-01', {
      bearer: A.ownerIntegrationKey,
    });
    expect(supList.status).toBe(200);
    expect((supList.body.suppliers as Array<Record<string, unknown>>)[0]).toMatchObject({
      address: 'רחוב הרצל 15',
      language: 'he',
      website: 'https://supplier.example.il',
      fax: '04-8123456',
    });

    // 2. Item (with hs_code, country_of_origin, duty_rate_bps, preferred_supplier_id)
    const item = await http(baseUrl, 'POST', '/v1/master/items', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        internal_sku: 'SKU-P2-01',
        item_name: 'פריט יבוא בדיקה',
        preferred_supplier_id: supId,
        hs_code: '3402909000',
        country_of_origin: 'DE',
        duty_rate_bps: 600,
      },
    });
    expect([200, 201], JSON.stringify(item.body)).toContain(item.status);
    expect(item.body).toMatchObject({
      hs_code: '3402909000',
      country_of_origin: 'DE',
      duty_rate_bps: 600,
      preferred_supplier_id: supId,
    });

    const itemList = await http(baseUrl, 'GET', '/v1/master/items?internal_sku=SKU-P2-01', {
      bearer: A.ownerIntegrationKey,
    });
    expect(itemList.status).toBe(200);
    expect((itemList.body.items as Array<Record<string, unknown>>)[0]).toMatchObject({
      hs_code: '3402909000',
      country_of_origin: 'DE',
      duty_rate_bps: 600,
    });

    // 3. Import case with shipping fields (bl_number, vessel_name, container_number, etd, eta, ports)
    const wh = await http(baseUrl, 'POST', '/v1/master/warehouses', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: { warehouse_code: 'WH-P2', warehouse_name: 'מחסן יבוא' },
    });
    expect([200, 201], JSON.stringify(wh.body)).toContain(wh.status);
    const whId = wh.body.id as string;

    const ic = await http(baseUrl, 'POST', '/v1/import/cases', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        import_no: 'IMP-P2-01',
        supplier_id: supId,
        incoterms: 'FOB',
        origin_country_code: 'DE',
        currency_code: 'EUR',
        destination_warehouse_id: whId,
        bl_number: 'MSCU1234567',
        vessel_name: 'MSC TEL AVIV',
        container_number: 'MSCU9876543',
        etd: '2026-06-01',
        eta: '2026-06-20',
        port_of_loading: 'Hamburg',
        port_of_discharge: 'Haifa',
      },
    });
    expect([200, 201], JSON.stringify(ic.body)).toContain(ic.status);
    expect(ic.body).toMatchObject({
      bl_number: 'MSCU1234567',
      vessel_name: 'MSC TEL AVIV',
      container_number: 'MSCU9876543',
      etd: '2026-06-01',
      eta: '2026-06-20',
      port_of_loading: 'Hamburg',
      port_of_discharge: 'Haifa',
    });
    const icId = ic.body.import_case_id as string;

    const icList = await http(baseUrl, 'GET', '/v1/import/cases?search=IMP-P2-01', {
      bearer: A.ownerIntegrationKey,
    });
    expect(icList.status).toBe(200);
    expect((icList.body.import_cases as Array<Record<string, unknown>>)[0]).toMatchObject({
      bl_number: 'MSCU1234567',
      vessel_name: 'MSC TEL AVIV',
      port_of_discharge: 'Haifa',
    });

    // Priority 3: Import ports + Import containers linked to icId
    const port = await http(baseUrl, 'POST', '/v1/import/ports', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: { port_code: 'ILHFA', port_name: 'נמל חיפה', country_code: 'IL', port_kind: 'SEA' },
    });
    expect([200, 201], JSON.stringify(port.body)).toContain(port.status);
    const portsList = await http(baseUrl, 'GET', '/v1/import/ports?search=ILHFA', { bearer: A.ownerIntegrationKey });
    expect(portsList.status).toBe(200);
    expect((portsList.body.items as unknown[]).length).toBe(1);

    const cont = await http(baseUrl, 'POST', '/v1/import/containers', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        import_case_id: icId,
        container_no: 'MSCU9876543',
        container_size: '40HC',
        seal_no: 'SEAL-77',
        gross_weight_kg_scaled3: 18_500_000,
        status: 'IN_TRANSIT',
      },
    });
    expect([200, 201], JSON.stringify(cont.body)).toContain(cont.status);
    const contList = await http(baseUrl, 'GET', `/v1/import/containers?import_case_id=${icId}`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(contList.status).toBe(200);
    expect((contList.body.items as Array<{ container_no: string }>)[0]!.container_no).toBe('MSCU9876543');

    // Tenant B cannot see Tenant A's ports or containers
    const portsB = await http(baseUrl, 'GET', '/v1/import/ports?search=ILHFA', { bearer: B.ownerIntegrationKey });
    expect((portsB.body.items as unknown[]).length).toBe(0);
    const contB = await http(baseUrl, 'GET', `/v1/import/containers?import_case_id=${icId}`, {
      bearer: B.ownerIntegrationKey,
    });
    expect((contB.body.items as unknown[]).length).toBe(0);
  });

  it('Priority 3: agents, purchase requisitions, supplier quotes, CRM leads & opportunities with tenant isolation', async () => {
    // 1. Sales agent
    const ag = await http(baseUrl, 'POST', '/v1/master/agents', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: { agent_code: 'AG-01', name: 'סוכן מכירות א', phone: '050-1234567', commission_bps: 350 },
    });
    expect([200, 201], JSON.stringify(ag.body)).toContain(ag.status);
    const agList = await http(baseUrl, 'GET', '/v1/master/agents?search=AG-01', { bearer: A.ownerIntegrationKey });
    expect((agList.body.items as Array<{ commission_bps: number }>)[0]!.commission_bps).toBe(350);

    // 2. Purchase requisition + lines
    const pr = await http(baseUrl, 'POST', '/v1/purchasing/requisitions', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        req_no: 'PR-2026-001',
        req_date: '2026-06-10',
        needed_by_date: '2026-06-25',
        status: 'SUBMITTED',
        lines: [{ description: 'חומר גלם א', qty_scaled4: 500_000, estimated_unit_price_micros: 120_000 }],
      },
    });
    expect([200, 201], JSON.stringify(pr.body)).toContain(pr.status);
    const prId = pr.body.id as string;
    const prList = await http(baseUrl, 'GET', '/v1/purchasing/requisitions?search=PR-2026-001', {
      bearer: A.ownerIntegrationKey,
    });
    expect(((prList.body.items as Array<{ lines: unknown[] }>)[0]!.lines).length).toBe(1);

    // 3. Supplier quote + lines
    const sq = await http(baseUrl, 'POST', '/v1/purchasing/supplier-quotes', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        quote_no: 'SQ-2026-001',
        supplier_id: A.suppliers.local1,
        requisition_id: prId,
        quote_date: '2026-06-11',
        valid_until: '2026-07-11',
        currency_code: 'ILS',
        status: 'RECEIVED',
        lines: [{ description: 'חומר גלם א', qty_scaled4: 500_000, unit_price_micros: 115_000, lead_time_days: 7 }],
      },
    });
    expect([200, 201], JSON.stringify(sq.body)).toContain(sq.status);
    const sqList = await http(baseUrl, 'GET', '/v1/purchasing/supplier-quotes?search=SQ-2026-001', {
      bearer: A.ownerIntegrationKey,
    });
    expect(((sqList.body.items as Array<{ lines: unknown[] }>)[0]!.lines).length).toBe(1);

    // 4. CRM Lead + Opportunity
    const lead = await http(baseUrl, 'POST', '/v1/crm/leads', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        lead_no: 'LD-001',
        company_name: 'רשת פארם חדשה בע"מ',
        contact_name: 'דנה כהן',
        source: 'WEBSITE',
        estimated_value_agorot: 5_000_000,
      },
    });
    expect([200, 201], JSON.stringify(lead.body)).toContain(lead.status);
    const leadId = lead.body.id as string;

    const opp = await http(baseUrl, 'POST', '/v1/crm/opportunities', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        opp_no: 'OPP-001',
        title: 'עסקת אספקה שנתית',
        customer_id: A.customers.b2b1,
        lead_id: leadId,
        stage: 'PROPOSAL',
        probability_pct: 60,
        expected_value_agorot: 12_000_000,
        expected_close_date: '2026-07-31',
      },
    });
    expect([200, 201], JSON.stringify(opp.body)).toContain(opp.status);

    const leadsA = await http(baseUrl, 'GET', '/v1/crm/leads?search=LD-001', { bearer: A.ownerIntegrationKey });
    expect((leadsA.body.items as unknown[]).length).toBe(1);
    const oppsA = await http(baseUrl, 'GET', '/v1/crm/opportunities?search=OPP-001', { bearer: A.ownerIntegrationKey });
    expect((oppsA.body.items as unknown[]).length).toBe(1);

    // Cross-tenant isolation: Tenant B sees 0 of Tenant A's Priority 3 records
    for (const path of [
      '/v1/master/agents?search=AG-01',
      '/v1/purchasing/requisitions?search=PR-2026-001',
      '/v1/purchasing/supplier-quotes?search=SQ-2026-001',
      '/v1/crm/leads?search=LD-001',
      '/v1/crm/opportunities?search=OPP-001',
    ]) {
      const resB = await http(baseUrl, 'GET', path, { bearer: B.ownerIntegrationKey });
      expect(resB.status, path).toBe(200);
      expect((resB.body.items as unknown[]).length, path).toBe(0);
    }
  });
});
