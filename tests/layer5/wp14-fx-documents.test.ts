// WP-14 (fx-documents) Integration Tests:
// - Contract checks for FX_MODULE (pg_proc, jsonb, il_erp_guard, SECURITY DEFINER, pinned search_path, not PUBLIC, MCP-safe)
// - Pure integer FX rate parsing (src/ring1/fx-rate-loader.ts): BOI XML, BOI JSON, CSV, JPY rate_unit=100, zero floats
// - REST CRUD for daily FX rates (POST /v1/fx/rates, GET /v1/fx/rates) for USD, EUR, JPY (rate_unit=100)
// - Creating & finalizing USD 305 sales invoice (auto-rate lookup + line upsert) and USD 700 supplier invoice via REST
//   passing documents_check8 with exact fx_total_minor and base ILS totals
// - Finalize consistency trigger blocking mismatched fx_total_minor on non-ILS documents
// - Reading open FX balances (GET /v1/fx/open-balances) for customer AR and supplier AP
// - Posting realized FX gain & loss journal entries (POST /v1/fx/realized-diff) on settlement at a changed rate
import { randomUUID } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { FX_MODULE, FX_OPERATIONS } from '../../src/layer5/fx-routes.js';
import { mcpToolViolations } from '../../src/layer5/mcp-blocklist.js';
import type { Operation } from '../../src/layer5/operations.js';
import { createRestServer } from '../../src/layer5/rest.js';
import { ROUTE_MODULES } from '../../src/layer5/route-modules.js';
import {
  loadFxRates,
  parseBoiJsonRates,
  parseBoiXmlRates,
  parseCsvFxRates,
  parseDecimalToMicros,
} from '../../src/ring1/fx-rate-loader.js';
import { adminDbUrl, createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import {
  admin,
  gatewayPool,
  http,
  type L5Fixture,
  LOOPBACK,
  seedL5Tenant,
} from './l5-harness.js';

const DB = `il_erp_wp14_${randomUUID().slice(0, 8)}`;
let A: L5Fixture;
let pool: Pool;
let adminPool: Pool;
let server: Server;
let baseUrl = '';

describe('WP-14: FX documents, daily FX rates, open FX balances, and realized FX diff', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedL5Tenant(DB, {
      env: 'SANDBOX',
      vatId: '510001415',
      deductionsFileNo: '910001411',
      legalName: 'חברת מט״ח סינתטית בע"מ',
    });
    pool = gatewayPool(DB, 8);
    adminPool = new Pool({ connectionString: adminDbUrl(DB), max: 4 });
    const modules = ROUTE_MODULES.some((m) => m.name === FX_MODULE.name)
      ? ROUTE_MODULES
      : [...ROUTE_MODULES, FX_MODULE];
    server = createRestServer({
      pool,
      modules,
      securityDrainIntervalMs: 0,
    });
    await new Promise<void>((resolve) => server.listen(0, LOOPBACK, () => resolve()));
    baseUrl = `http://${LOOPBACK}:${(server.address() as AddressInfo).port}`;
  }, 300_000);

  afterAll(async () => {
    if (server?.listening) await new Promise<void>((resolve) => server.close(() => resolve()));
    await pool?.end();
    await adminPool?.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  // ------------------------------------------------------------------ 1. Contract
  it('contract: FX_MODULE operations match pg_proc (jsonb, il_erp_guard, SECURITY DEFINER, pinned search_path, not PUBLIC, MCP-safe)', async () => {
    const ops = Object.values(FX_OPERATIONS) as Operation[];
    expect(ops.length).toBe(FX_MODULE.routes.length);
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

  // ------------------------------------------------------------------ 2. Pure-integer FX Rate Loader
  it('fx-rate-loader parses BOI XML, BOI JSON, and CSV into exact integer rate_micros (zero floats) and loads idempotently', async () => {
    expect(parseDecimalToMicros('3.7')).toBe(3_700_000);
    expect(parseDecimalToMicros('3.6543215')).toBe(3_654_322); // ROUND_HALF_UP
    expect(parseDecimalToMicros('2.4510')).toBe(2_451_000);
    expect(() => parseDecimalToMicros('-1.25')).toThrow(/INVALID_FX_RATE_DECIMAL/);
    expect(() => parseDecimalToMicros('0')).toThrow(/INVALID_FX_RATE_RANGE/);

    const xml = `<?xml version="1.0" encoding="UTF-8"?>
      <CURRENCIES>
        <LAST_UPDATE>2026-06-01</LAST_UPDATE>
        <CURRENCY>
          <NAME>Dollar</NAME><UNIT>1</UNIT><CURRENCYCODE>USD</CURRENCYCODE><RATE>3.7000</RATE>
        </CURRENCY>
        <CURRENCY>
          <NAME>Yen</NAME><UNIT>100</UNIT><CURRENCYCODE>JPY</CURRENCYCODE><RATE>2.4500</RATE>
        </CURRENCY>
      </CURRENCIES>`;
    const fromXml = parseBoiXmlRates(xml);
    expect(fromXml).toEqual([
      { currencyCode: 'USD', toCurrency: 'ILS', rateDate: '2026-06-01', rateMicros: 3_700_000, rateUnit: 1, source: 'BOI_OFFICIAL' },
      { currencyCode: 'JPY', toCurrency: 'ILS', rateDate: '2026-06-01', rateMicros: 2_450_000, rateUnit: 100, source: 'BOI_OFFICIAL' },
    ]);

    const fromJson = parseBoiJsonRates({
      exchangeRates: [
        { key: 'EUR', currentExchangeRate: '4.0250', unit: 1, lastUpdate: '2026-06-01T15:15:00Z' },
      ],
    });
    expect(fromJson).toEqual([
      { currencyCode: 'EUR', toCurrency: 'ILS', rateDate: '2026-06-01', rateMicros: 4_025_000, rateUnit: 1, source: 'BOI_OFFICIAL' },
    ]);

    const csv = `currency_code,rate_date,rate,rate_unit,source\nGBP,2026-06-01,4.6800,1,BOI_OFFICIAL\n`;
    const fromCsv = parseCsvFxRates(csv);
    expect(fromCsv).toEqual([
      { currencyCode: 'GBP', toCurrency: 'ILS', rateDate: '2026-06-01', rateMicros: 4_680_000, rateUnit: 1, source: 'BOI_OFFICIAL' },
    ]);

    const res1 = await loadFxRates(adminPool, A.tenantId, [...fromXml, ...fromJson, ...fromCsv]);
    expect(res1.loaded).toBe(4);
    // Idempotent reload
    const res2 = await loadFxRates(adminPool, A.tenantId, fromXml);
    expect(res2.loaded).toBe(2);
  });

  // ------------------------------------------------------------------ 3. FX Rates REST CRUD
  it('upserts and lists daily FX rates (USD, EUR, JPY with rate_unit=100) via REST', async () => {
    const usd = await http(baseUrl, 'POST', '/v1/fx/rates', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        currency_code: 'USD',
        rate_date: '2026-06-15',
        rate_micros: 3_700_000,
        rate_unit: 1,
        source: 'BOI_OFFICIAL',
      },
    });
    expect(usd.status, JSON.stringify(usd.body)).toBe(201);
    expect(usd.body).toMatchObject({
      currency_code: 'USD',
      to_currency: 'ILS',
      rate_date: '2026-06-15',
      rate_micros: 3_700_000,
      rate_unit: 1,
      source: 'BOI_OFFICIAL',
    });

    const eur = await http(baseUrl, 'POST', '/v1/fx/rates', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        currency_code: 'EUR',
        rate_date: '2026-06-15',
        rate_micros: 4_050_000,
        rate_unit: 1,
        source: 'BOI_OFFICIAL',
      },
    });
    expect(eur.status, JSON.stringify(eur.body)).toBe(201);

    const jpy = await http(baseUrl, 'POST', '/v1/fx/rates', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        currency_code: 'JPY',
        rate_date: '2026-06-15',
        rate_micros: 2_480_000,
        rate_unit: 100,
        source: 'BOI_OFFICIAL',
      },
    });
    expect(jpy.status, JSON.stringify(jpy.body)).toBe(201);
    expect(jpy.body).toMatchObject({
      currency_code: 'JPY',
      rate_unit: 100,
      rate_micros: 2_480_000,
    });

    const listJpy = await http(baseUrl, 'GET', '/v1/fx/rates?currency_code=JPY&from_date=2026-06-15&to_date=2026-06-15', {
      bearer: A.ownerIntegrationKey,
    });
    expect(listJpy.status, JSON.stringify(listJpy.body)).toBe(200);
    expect(listJpy.body.count).toBe(1);
    expect((listJpy.body.rates as Array<Record<string, unknown>>)[0]).toMatchObject({
      currency_code: 'JPY',
      rate_unit: 100,
      rate_micros: 2_480_000,
    });
  });

  // ------------------------------------------------------------------ 4. USD 305 Sales Invoice + Finalize
  let usd305DocId = '';
  let usd700DocId = '';

  it('creates and finalizes a USD 305 sales invoice via REST (auto-lookup rate, exact fx_total_minor & base ILS)', async () => {
    // Auto-lookup USD rate on 2026-06-15 (3.700000 ILS/USD)
    // Line 1: qty = 2 (20_000), fx_unit_price_micros = $100.00 (100_000_000) -> $200.00 = 20_000 cents = 740.00 ILS (74_000 agorot)
    // Export 0% VAT -> total = $200.00 (20_000 minor), 74_000 agorot
    const draft = await http(baseUrl, 'POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        doc_type: '305',
        doc_date: '2026-06-15',
        customer_id: A.customers.b2b1,
        currency_code: 'USD',
        lines: [
          {
            description: 'Export consulting USD',
            quantity_scaled4: 20_000,
            fx_unit_price_micros: 100_000_000,
            vat_rule_id: A.vatRules.outputExportY,
          },
        ],
      },
    });
    expect(draft.status, JSON.stringify(draft.body)).toBe(201);
    expect(draft.body).toMatchObject({
      doc_type: '305',
      status: 'DRAFT',
      currency_code: 'USD',
      fx_rate_micros: 3_700_000,
      fx_rate_unit: 1,
      fx_total_minor: 20_000,
      amount_after_discount_agorot: 74_000,
      vat_amount_agorot: 0,
      total_inc_vat_agorot: 74_000,
    });
    usd305DocId = draft.body.document_id as string;

    // Add Line 2 via POST /v1/documents/:id/lines: qty = 1 (10_000), $50.00 (50_000_000) -> $50.00 = 5_000 cents = 185.00 ILS (18_500 agorot)
    const addLine = await http(baseUrl, 'POST', `/v1/documents/${usd305DocId}/lines`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        description: 'Support add-on USD',
        quantity_scaled4: 10_000,
        fx_unit_price_micros: 50_000_000,
        vat_rule_id: A.vatRules.outputExportY,
      },
    });
    expect(addLine.status, JSON.stringify(addLine.body)).toBe(200);
    expect(addLine.body).toMatchObject({
      line_total_fx_minor: 5_000,
      line_total_ex_vat_agorot: 18_500,
      document_fx_total_minor: 25_000,
      document_total_inc_vat_agorot: 92_500,
    });

    // Finalize USD 305
    const fin = await http(baseUrl, 'POST', `/v1/documents/${usd305DocId}/finalize`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {},
    });
    expect(fin.status, JSON.stringify(fin.body)).toBe(200);
    expect(fin.body.final_status).toBe('FINALIZED');

    // Read back via GET /v1/documents/:id
    const got = await http(baseUrl, 'GET', `/v1/documents/${usd305DocId}`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(got.status, JSON.stringify(got.body)).toBe(200);
    expect(got.body).toMatchObject({
      status: 'FINALIZED',
      currency_code: 'USD',
      fx_rate_micros: 3_700_000,
      fx_rate_unit: 1,
      fx_total_minor: 25_000,
      total_inc_vat_agorot: 92_500,
    });
  });

  // ------------------------------------------------------------------ 5. USD 700 Supplier Invoice + Finalize
  it('creates and finalizes a USD 700 supplier invoice via REST passing documents_check8', async () => {
    // Explicit fx_rate_micros = 3_700_000 (3.70 ILS/USD)
    // Line: qty = 1 (10_000), $400.00 (400_000_000) -> $400.00 (40_000 minor) = 1,480.00 ILS (148_000 agorot)
    // VAT 18% input18Full: FX VAT = $72.00 (7_200 minor) -> fx_total_minor = 47_200; ILS VAT = 26_640 -> total = 174_640 agorot
    const draft = await http(baseUrl, 'POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        doc_type: '700',
        doc_date: '2026-06-15',
        supplier_id: A.suppliers.local1,
        supplier_doc_no: 'USD-SUP-1001',
        currency_code: 'USD',
        fx_rate_micros: 3_700_000,
        fx_rate_unit: 1,
        lines: [
          {
            description: 'Foreign software license',
            quantity_scaled4: 10_000,
            fx_unit_price_micros: 400_000_000,
            vat_rule_id: A.vatRules.input18Full,
          },
        ],
      },
    });
    expect(draft.status, JSON.stringify(draft.body)).toBe(201);
    expect(draft.body).toMatchObject({
      doc_type: '700',
      currency_code: 'USD',
      fx_rate_micros: 3_700_000,
      fx_total_minor: 47_200,
      amount_after_discount_agorot: 148_000,
      vat_amount_agorot: 26_640,
      total_inc_vat_agorot: 174_640,
    });
    usd700DocId = draft.body.document_id as string;

    const fin = await http(baseUrl, 'POST', `/v1/documents/${usd700DocId}/finalize`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {},
    });
    expect(fin.status, JSON.stringify(fin.body)).toBe(200);
    expect(fin.body.final_status).toBe('FINALIZED');
  });

  // ------------------------------------------------------------------ 6. Finalize consistency trigger guard
  it('blocks finalizing a non-ILS draft whose fx_total_minor was tampered with', async () => {
    const draft = await http(baseUrl, 'POST', '/v1/documents', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        doc_type: '305',
        doc_date: '2026-06-15',
        customer_id: A.customers.b2b1,
        currency_code: 'USD',
        fx_rate_micros: 3_700_000,
        lines: [
          {
            description: 'Tamper check line',
            quantity_scaled4: 10_000,
            fx_unit_price_micros: 100_000_000,
            vat_rule_id: A.vatRules.outputExportY,
          },
        ],
      },
    });
    expect(draft.status).toBe(201);
    const tamperedId = draft.body.document_id as string;

    // Tamper documents.fx_total_minor directly as admin
    await admin(DB, async (c) => {
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [A.tenantId]);
      await c.query(`UPDATE ledger.documents SET fx_total_minor = 99999 WHERE tenant_id = $1 AND id = $2`, [A.tenantId, tamperedId]);
    });

    const fin = await http(baseUrl, 'POST', `/v1/documents/${tamperedId}/finalize`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {},
    });
    expect(fin.status).toBe(422);
    expect(JSON.stringify(fin.body)).toMatch(/fx_total_minor=99999 does not match line FX total=10000/);
  });

  // ------------------------------------------------------------------ 7. Open FX Balances Read
  it('reads open foreign-currency balances for customer AR and supplier AP via GET /v1/fx/open-balances', async () => {
    const res = await http(baseUrl, 'GET', '/v1/fx/open-balances?as_of_date=2026-06-15&currency_code=USD', {
      bearer: A.ownerIntegrationKey,
    });
    expect(res.status, JSON.stringify(res.body)).toBe(200);
    const balances = res.body.balances as Array<Record<string, unknown>>;
    expect(balances.length).toBeGreaterThanOrEqual(2);

    const custBal = balances.find((b) => b.party_kind === 'CUSTOMER' && b.party_id === A.customers.b2b1);
    expect(custBal).toMatchObject({
      party_kind: 'CUSTOMER',
      currency_code: 'USD',
      open_fx_minor: 25_000,
      open_base_agorot: 92_500,
      latest_rate_micros: 3_700_000,
      latest_rate_unit: 1,
    });

    const suppBal = balances.find((b) => b.party_kind === 'SUPPLIER' && b.party_id === A.suppliers.local1);
    expect(suppBal).toMatchObject({
      party_kind: 'SUPPLIER',
      currency_code: 'USD',
      open_fx_minor: -47_200,
      open_base_agorot: -174_640,
      latest_rate_micros: 3_700_000,
      latest_rate_unit: 1,
    });
  });

  // ------------------------------------------------------------------ 8. Realized FX Gain & Loss Posting
  it('posts balanced realized FX gain (AR receipt) and FX loss (AP payment) journal entries via POST /v1/fx/realized-diff', async () => {
    // 1. AR receipt for USD 305 ($250.00 = 25_000 minor) settled at 3.80 ILS/USD (up from 3.70)
    //    Original base: 92_500 agorot; Settlement base: 95_000 agorot -> GAIN of +2_500 agorot (25.00 ILS)
    const arGain = await http(baseUrl, 'POST', '/v1/fx/realized-diff', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        posting_date: '2026-06-20',
        direction: 'AR_RECEIPT',
        document_id: usd305DocId,
        settlement_rate_micros: 3_800_000,
        ref_1: 'RCPT-USD-1',
      },
    });
    expect(arGain.status, JSON.stringify(arGain.body)).toBe(201);
    expect(arGain.body).toMatchObject({
      status: 'POSTED',
      entry_mode: 'FX_DIFF',
      direction: 'AR_RECEIPT',
      currency_code: 'USD',
      fx_amount_minor: 25_000,
      original_base_agorot: 92_500,
      settlement_base_agorot: 95_000,
      realized_diff_agorot: 2_500,
      gain_or_loss: 'GAIN',
    });

    // Verify JE is balanced in DB
    const je1 = await admin(DB, (c) =>
      c.query<{ side: string; base_amount_agorot: string; fx_currency_code: string | null; fx_amount_minor: string | null }>(
        `SELECT side, base_amount_agorot::text, btrim(fx_currency_code) fx_currency_code, fx_amount_minor::text
           FROM ledger.journal_lines WHERE tenant_id = $1 AND journal_entry_id = $2 ORDER BY line_no`,
        [A.tenantId, arGain.body.journal_entry_id],
      ),
    );
    expect(je1.rows).toEqual([
      { side: 'DEBIT', base_amount_agorot: '2500', fx_currency_code: 'USD', fx_amount_minor: '0' },
      { side: 'CREDIT', base_amount_agorot: '2500', fx_currency_code: null, fx_amount_minor: null },
    ]);

    // 2. AP payment for USD 700 ($472.00 = 47_200 minor) settled at 3.80 ILS/USD (up from 3.70)
    //    Original base: 174_640 agorot; Settlement base: 179_360 agorot -> LOSS of -4_720 agorot (-47.20 ILS)
    const apLoss = await http(baseUrl, 'POST', '/v1/fx/realized-diff', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        posting_date: '2026-06-20',
        direction: 'AP_PAYMENT',
        document_id: usd700DocId,
        settlement_rate_micros: 3_800_000,
        ref_1: 'PAY-USD-1',
      },
    });
    expect(apLoss.status, JSON.stringify(apLoss.body)).toBe(201);
    expect(apLoss.body).toMatchObject({
      status: 'POSTED',
      entry_mode: 'FX_DIFF',
      direction: 'AP_PAYMENT',
      currency_code: 'USD',
      fx_amount_minor: 47_200,
      original_base_agorot: 174_640,
      settlement_base_agorot: 179_360,
      realized_diff_agorot: -4_720,
      gain_or_loss: 'LOSS',
    });

    const je2 = await admin(DB, (c) =>
      c.query<{ side: string; base_amount_agorot: string }>(
        `SELECT side, base_amount_agorot::text
           FROM ledger.journal_lines WHERE tenant_id = $1 AND journal_entry_id = $2 ORDER BY line_no`,
        [A.tenantId, apLoss.body.journal_entry_id],
      ),
    );
    expect(je2.rows).toEqual([
      { side: 'CREDIT', base_amount_agorot: '4720' },
      { side: 'DEBIT', base_amount_agorot: '4720' },
    ]);
  });
});
