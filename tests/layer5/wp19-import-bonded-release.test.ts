// WP-19 (`import-and-bonded-release`) Integration Tests:
// - Contract checks for IMPORT_BONDED_MODULE (9 ops: pg_proc, il_erp_guard, SECURITY DEFINER,
//   pinned search_path, not PUBLIC, STABLE on read-only ops, MCP-safe)
// - Import case create + linking 600 GRN + ILS & FX cost lines across VALUE, WEIGHT, VOLUME,
//   QUANTITY, and CUSTOMS_DUTY allocation methods
// - Read-only POST /v1/import/cases/:id/allocation-preview returns exact integer agorot per line
//   summing to exact cost total (0 rounding loss) WITHOUT mutating DB
// - Customs declaration (14-digit -> 9-digit PCN874 R ref) + bonded warehouse release draft & lines
// - Approval previews & posting flow (POST_IMPORT_ESTIMATE, POST_BONDED_RELEASE, CLOSE_IMPORT_CASE)
// - Close guard blocking close when bonded stock remains unless acknowledge_remaining_bonded=true
// - Controlled reopen of CLOSED_FINAL case (gw_import_case_reopen, audited in audit_events)
// - Read-only GET /v1/import/cases/:id/report
import { randomUUID } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { IMPORT_BONDED_MODULE, IMPORT_BONDED_OPERATIONS } from '../../src/layer5/import-bonded-routes.js';
import { mcpToolViolations } from '../../src/layer5/mcp-blocklist.js';
import type { Operation } from '../../src/layer5/operations.js';
import { createRestServer } from '../../src/layer5/rest.js';
import { ROUTE_MODULES } from '../../src/layer5/route-modules.js';
import { createFreshTestDatabase, dropTestDatabase, enablePack } from '../ring4/db-harness.js';
import { adminTx, doc } from '../ring4/pack-a-harness.js';
import {
  admin,
  createConsoleSession,
  createUser,
  gatewayPool,
  http,
  type L5Fixture,
  LOOPBACK,
  seedL5Tenant,
} from './l5-harness.js';

const DB = `il_erp_wp19_${randomUUID().slice(0, 8)}`;
let A: L5Fixture;
let pool: Pool;
let restServer: Server;
let baseUrl = '';

// Pack B seeded fixtures
let whReg = '';
let whBond = '';
let brokerId = '';
let itemA = '';
let itemB = '';
let vatRuleR = '';
let approverCookie = '';

async function mintApprovalToken(previewId: string): Promise<string> {
  const res = await http(baseUrl, 'POST', '/v1/approvals/tokens', {
    cookie: approverCookie,
    body: { preview_id: previewId },
  });
  expect(res.status, `mint failed: ${JSON.stringify(res.body)}`).toBe(201);
  return (res.body as { approval_token_id: string }).approval_token_id;
}

describe('WP-19: Pack B Import & Bonded Release', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedL5Tenant(DB, {
      env: 'SANDBOX',
      vatId: '510001910',
      deductionsFileNo: '910001916',
      legalName: 'חברת יבוא סינתטית בע"מ',
    });

    // Enable Pack B (PACK_IMPORT_LANDED_COST; Pack A FIFO is already enabled by seedL5Tenant)
    await enablePack(DB, A, 'PACK_IMPORT_LANDED_COST');

    // Seed Pack B control accounts, customs broker, REGULAR + BONDED warehouses, items, authorizations, tariffs
    await adminTx(DB, A.tenantId, async (c) => {
      const acct = async (
        no: string,
        name: string,
        cls: string,
        role: string | null,
        sub = 'GENERAL',
        cpVat: string | null = null,
      ) => {
        if (role) {
          const existing = await c.query<{ id: string }>(
            `SELECT id FROM ledger.gl_accounts WHERE tenant_id = $1 AND system_role = $2`,
            [A.tenantId, role],
          );
          if (existing.rows[0]) return existing.rows[0].id;
        }
        const side = cls === 'ASSET' || cls === 'EXPENSE' ? 'DEBIT' : 'CREDIT';
        return (
          await c.query<{ id: string }>(
            `INSERT INTO ledger.gl_accounts (tenant_id, account_no, account_name, account_class, normal_side, subledger_kind, system_role,
               trial_balance_code, trial_balance_desc, default_currency, is_single_fx_currency, allow_manual_posting, counterparty_vat_id)
             VALUES ($1,$2,$3,$4,$5,$6,$7,'100','יבוא סינתטי','ILS',false,false,$8) RETURNING id`,
            [A.tenantId, no, name, cls, side, sub, role, cpVat],
          )
        ).rows[0]!.id;
      };

      await acct('1464', 'מלאי בערובה סינתטי', 'ASSET', 'INVENTORY_BONDED');
      const accrual = await acct('2402', 'עלויות יבוא לקבל סינתטי', 'LIABILITY', 'LANDED_COST_ACCRUAL');
      await acct('2403', 'רשות המכס לשלם סינתטי', 'LIABILITY', 'CUSTOMS_AUTHORITY_PAYABLE');
      await acct('5102', 'פחת מלאי סינתטי', 'EXPENSE', 'INVENTORY_SHRINKAGE_ADJ');
      await acct('5103', 'הפרשי מחיר רכש סינתטי', 'EXPENSE', 'PURCHASE_PRICE_VARIANCE');
      await acct('5104', 'ירידת ערך מלאי סינתטית', 'EXPENSE', 'INVENTORY_NRV_WRITEDOWN');
      const brokerVat = '510009996';
      const brokerAp = await acct('22010', 'עמיל מכס סינתטי', 'LIABILITY', null, 'SUPPLIER', brokerVat);

      brokerId = (
        await c.query<{ id: string }>(
          `INSERT INTO ledger.suppliers (tenant_id, supplier_no, form856_supplier_num, gl_account_id, supplier_kind, tax_classification,
             residency_code_856, entity_type_856, legal_name, vat_id, income_tax_file_no, occupation_856, default_deduction_type_856,
             default_system1000_section, assessing_office_name_code, street, house_no, city, country_code)
           VALUES ($1,'S-BRK19','200019',$2,'CUSTOMS_BROKER','IL_STANDARD','0','2','עמיל מכס סינתטי בע"מ',$3,$3,'עמילות','06',1,
                   'תל אביב 04','הנמל','1','חיפה','IL') RETURNING id`,
          [A.tenantId, brokerAp, brokerVat],
        )
      ).rows[0]!.id;

      whReg = (
        await c.query<{ id: string }>(
          `INSERT INTO ledger.warehouses (tenant_id, warehouse_code, warehouse_name, warehouse_kind)
           VALUES ($1,'WH-REG-19','מחסן רגיל סינתטי','REGULAR') RETURNING id`,
          [A.tenantId],
        )
      ).rows[0]!.id;

      whBond = (
        await c.query<{ id: string }>(
          `INSERT INTO ledger.warehouses (tenant_id, warehouse_code, warehouse_name, warehouse_kind)
           VALUES ($1,'WH-BOND-19','מחסן ערובה סינתטי','BONDED') RETURNING id`,
          [A.tenantId],
        )
      ).rows[0]!.id;

      // Two items with distinct weights and volumes so every allocation method produces distinct exact splits
      itemA = (
        await c.query<{ id: string }>(
          `INSERT INTO ledger.items (tenant_id, internal_sku, item_name, item_kind, unit_weight_grams, unit_volume_cm3)
           VALUES ($1,'IMP19-A','פריט יבוא א','STOCK',1000,2000) RETURNING id`,
          [A.tenantId],
        )
      ).rows[0]!.id;

      itemB = (
        await c.query<{ id: string }>(
          `INSERT INTO ledger.items (tenant_id, internal_sku, item_name, item_kind, unit_weight_grams, unit_volume_cm3)
           VALUES ($1,'IMP19-B','פריט יבוא ב','STOCK',3000,1000) RETURNING id`,
          [A.tenantId],
        )
      ).rows[0]!.id;

      vatRuleR = A.vatRules.input18ImportR;

      for (const [kind, brk] of [
        ['ANNUAL_IMPORTER_DECLARATION', null],
        ['CUSTOMS_BROKER_POA_168', brokerId],
      ] as const) {
        await c.query(
          `INSERT INTO ledger.importer_authorizations (tenant_id, auth_kind, customs_broker_supplier_id, auth_ref_no, smart_card_cert_ref,
             valid_from, valid_to, retain_until)
           VALUES ($1,$2,$3,$4,'CERT-WP19-001','2026-01-01','2027-12-31','2034-12-31')`,
          [A.tenantId, kind, brk, `AUTH19-${kind.slice(0, 6)}`],
        );
      }

      await c.query(
        `INSERT INTO ledger.gl_posting_rules (tenant_id, doc_type, counterparty_tax_class, item_family_code, line_role, target_gl_account_id, effective_from)
         VALUES ($1,'700','IL_STANDARD','IMPCOST','EXPENSE',$2,'2024-01-01')`,
        [A.tenantId, accrual],
      );

      await c.query(
        `INSERT INTO ledger.customs_tariffs (tenant_id, hs_code, description_he, general_duty_bps, purchase_tax_bps, specific_duty_agorot_per_unit)
         VALUES ($1,'3402200000','תכשירי ניקוי סינתטיים',1200,0,0),
                ($1,'3402900000','תכשיר כביסה סינתטי',800,0,0)`,
        [A.tenantId],
      );
    });

    const approverId = await createUser(DB, A, 'OWNER', 'wp19-approver');
    const sess = await createConsoleSession(DB, A, approverId, { mfa: 'WEBAUTHN', stepup: 'WEBAUTHN' });
    approverCookie = sess.cookie;

    pool = gatewayPool(DB, 10);
    restServer = createRestServer({
      pool,
      modules: ROUTE_MODULES,
      securityDrainIntervalMs: 0,
    });
    await new Promise<void>((resolve) => restServer.listen(0, LOOPBACK, () => resolve()));
    baseUrl = `http://${LOOPBACK}:${(restServer.address() as AddressInfo).port}`;
  }, 300_000);

  afterAll(async () => {
    if (restServer?.listening) await new Promise<void>((resolve) => restServer.close(() => resolve()));
    await pool?.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  // ------------------------------------------------------------------ 1. Contract
  it('contract: IMPORT_BONDED_MODULE operations match pg_proc (jsonb, il_erp_guard, SECURITY DEFINER, pinned search_path, not PUBLIC, MCP-safe)', async () => {
    const ops = Object.values(IMPORT_BONDED_OPERATIONS) as Operation[];
    expect(ops.length).toBe(10);
    expect(ops.length).toBe(IMPORT_BONDED_MODULE.routes.length);

    const readOps = new Set(['import_allocation_preview', 'import_case_report', 'import_cases_list']);
    const tier3OnlyOps = new Set(['import_action_preview', 'import_action_post', 'import_case_reopen']);

    for (const op of ops) {
      expect(mcpToolViolations(op), op.name).toEqual([]);
      const sig = `${op.proc}(${op.argTypes.join(',')})`;
      const r = await admin(DB, (c) =>
        c.query<{
          ret: string;
          owner: string;
          sd: boolean;
          vol: string;
          cfg: string[] | null;
          pub: boolean;
          t1: boolean;
          t2: boolean;
          t3: boolean;
        }>(
          `SELECT p.prorettype::regtype::text ret, pg_get_userbyid(p.proowner) owner, p.prosecdef sd,
                  p.provolatile::text vol, p.proconfig cfg,
                  (p.proacl IS NULL OR EXISTS (SELECT 1 FROM aclexplode(p.proacl) x WHERE x.grantee = 0)) pub,
                  has_function_privilege('il_erp_tier1_ro', p.oid, 'EXECUTE') t1,
                  has_function_privilege('il_erp_tier2_draft', p.oid, 'EXECUTE') t2,
                  has_function_privilege('il_erp_tier3_post', p.oid, 'EXECUTE') t3
             FROM pg_proc p WHERE p.oid = to_regprocedure($1)`,
          [sig],
        ),
      );
      expect(r.rows, sig).toHaveLength(1);
      const row = r.rows[0]!;
      expect(row.ret, sig).toBe('jsonb');
      expect(row.owner, sig).toBe('il_erp_guard');
      expect(row.sd, sig).toBe(true);
      expect((row.cfg ?? []).some((x) => x.startsWith('search_path=')), sig).toBe(true);
      expect(row.pub, sig).toBe(false);
      expect(row.t3, sig).toBe(true);
      if (readOps.has(op.name)) {
        expect(row.vol, `${sig} must be STABLE`).toBe('s');
        expect(row.t1, sig).toBe(true);
      } else if (tier3OnlyOps.has(op.name)) {
        expect(row.t1, sig).toBe(false);
        expect(row.t2, sig).toBe(false);
      } else {
        expect(row.t1, sig).toBe(false);
        expect(row.t2, sig).toBe(true);
      }
    }
  });

  // ------------------------------------------------------------------ 2. Case, GRN, Cost Lines (ILS+FX), Dry-Run Allocation Preview
  let caseId = '';
  let grnDocId = '';
  let layerAId = '';
  let layerBId = '';

  it('creates import case, links 600 GRN, adds ILS + FX cost lines, and runs read-only allocation preview across all 5 methods with 0 rounding loss', async () => {
    // Create import case directly into BONDED_STORED
    const createCaseRes = await http(baseUrl, 'POST', '/v1/import/cases', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        import_no: 'IMP-WP19-001',
        supplier_id: A.suppliers.foreign1,
        customs_broker_supplier_id: brokerId,
        incoterms: 'FOB',
        origin_country_code: 'DE',
        trade_agreement: 'NONE',
        transport_doc_kind: 'BL',
        transport_doc_no: 'BL-WP19-001',
        bl_awb_attachment_id: randomUUID(),
        currency_code: 'USD',
        destination_warehouse_id: whBond,
        status: 'BONDED_STORED',
        fob_total_fx_minor: 500_000,
        fob_total_base_agorot: 1_800_000,
      },
    });
    expect(createCaseRes.status, JSON.stringify(createCaseRes.body)).toBe(201);
    const createdCase = createCaseRes.body as { import_case_id: string; status: string };
    caseId = createdCase.import_case_id;
    expect(createdCase.status).toBe('BONDED_STORED');

    // Receive 600 GRN into BONDED warehouse with 2 lines stamped with import_case_id:
    //   Line 1 (itemA): qty 10 (100,000 scaled4), FOB 100,000 agorot (1,000 ILS), wt 1000g/unit -> 10kg, vol 2000cm3/unit -> 20,000cm3
    //   Line 2 (itemB): qty 20 (200,000 scaled4), FOB 300,000 agorot (3,000 ILS), wt 3000g/unit -> 60kg, vol 1000cm3/unit -> 20,000cm3
    const grn = await doc(DB, A, {
      type: '600',
      date: '2026-06-10',
      supplier: A.suppliers.foreign1,
      lines: [
        { item: itemA, wh: whBond, qty: 10, price: 10_000, importCase: caseId },
        { item: itemB, wh: whBond, qty: 20, price: 15_000, importCase: caseId },
      ],
    });
    grnDocId = grn.docId;

    // Link GRN document to the import case via gw_import_case_upsert
    const linkRes = await http(baseUrl, 'POST', '/v1/import/cases', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        id: caseId,
        grn_document_ids: [grnDocId],
      },
    });
    expect(linkRes.status, JSON.stringify(linkRes.body)).toBe(201);
    expect((linkRes.body as { linked_documents: Array<{ document_id: string }> }).linked_documents).toEqual(
      expect.arrayContaining([expect.objectContaining({ document_id: grnDocId, link_role: 'GOODS_RECEIPT' })]),
    );

    // Fetch created BONDED layers for later bonded release
    const layers = await adminTx(DB, A.tenantId, async (c) =>
      (
        await c.query<{ id: string; item_id: string }>(
          `SELECT id, item_id FROM ledger.inventory_cost_layers
            WHERE tenant_id = $1 AND import_case_id = $2 AND valuation_pool = 'BONDED'`,
          [A.tenantId, caseId],
        )
      ).rows,
    );
    layerAId = layers.find((l) => l.item_id === itemA)!.id;
    layerBId = layers.find((l) => l.item_id === itemB)!.id;

    // Add 4 cost lines: ILS (VALUE), FX USD (WEIGHT), ILS (VOLUME), ILS (QUANTITY)
    // Choose odd amounts (e.g. 10_001 agorot) to prove largest-remainder 0 rounding loss!
    const clVal = await http(baseUrl, 'POST', `/v1/import/cases/${caseId}/cost-lines`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        cost_category: 'INSURANCE',
        cost_stage: 'ESTIMATED_ACCRUAL',
        allocation_method: 'VALUE',
        amount_ex_vat_agorot: 10_001,
        notes: 'Marine insurance (VALUE)',
      },
    });
    expect(clVal.status, JSON.stringify(clVal.body)).toBe(201);
    expect((clVal.body as { allocation_method: string }).allocation_method).toBe('BY_FOB_VALUE');

    // FX USD cost line: $100.00 (10_000 cents) @ 3.650000 ILS/USD -> exact 36_500 agorot!
    const clFxWeight = await http(baseUrl, 'POST', `/v1/import/cases/${caseId}/cost-lines`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        cost_category: 'FREIGHT_SEA_AIR',
        cost_stage: 'ESTIMATED_ACCRUAL',
        allocation_method: 'WEIGHT',
        fx_currency_code: 'USD',
        fx_amount_minor: 10_000,
        fx_rate_micros: 3_650_000,
        notes: 'Ocean freight USD (WEIGHT)',
      },
    });
    expect(clFxWeight.status, JSON.stringify(clFxWeight.body)).toBe(201);
    expect(clFxWeight.body).toMatchObject({
      allocation_method: 'BY_WEIGHT',
      fx_currency_code: 'USD',
      fx_amount_minor: 10_000,
      fx_rate_micros: 3_650_000,
      amount_ex_vat_agorot: 36_500,
    });

    const clVol = await http(baseUrl, 'POST', `/v1/import/cases/${caseId}/cost-lines`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        cost_category: 'PORT_FEES',
        cost_stage: 'ESTIMATED_ACCRUAL',
        allocation_method: 'VOLUME',
        amount_ex_vat_agorot: 15_003,
        notes: 'Port handling (VOLUME)',
      },
    });
    expect(clVol.status, JSON.stringify(clVol.body)).toBe(201);

    const clQty = await http(baseUrl, 'POST', `/v1/import/cases/${caseId}/cost-lines`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        cost_category: 'LOCAL_TRUCKING',
        cost_stage: 'ESTIMATED_ACCRUAL',
        allocation_method: 'QUANTITY',
        amount_ex_vat_agorot: 9_001,
        notes: 'Inland trucking (QUANTITY)',
      },
    });
    expect(clQty.status, JSON.stringify(clQty.body)).toBe(201);

    // Dry-run allocation preview (read-only, no DB mutation!)
    const prevRes = await http(baseUrl, 'POST', `/v1/import/cases/${caseId}/allocation-preview`, {
      bearer: A.ownerIntegrationKey,
      body: {},
    });
    expect(prevRes.status, JSON.stringify(prevRes.body)).toBe(200);
    const prev = prevRes.body as {
      read_only: boolean;
      cost_line_count: number;
      total_cost_agorot: number;
      total_allocated_agorot: number;
      rounding_diff_agorot: number;
      by_cost_line: Array<{
        allocation_method: string;
        amount_ex_vat_agorot: number;
        allocations: Array<{ item_id: string; allocated_agorot: number }>;
      }>;
      by_target: Array<{ item_id: string; allocated_total_agorot: number }>;
    };
    const expectedTotal = 10_001 + 36_500 + 15_003 + 9_001; // 70,505 agorot
    expect(prev.read_only).toBe(true);
    expect(prev.cost_line_count).toBe(4);
    expect(prev.total_cost_agorot).toBe(expectedTotal);
    expect(prev.total_allocated_agorot).toBe(expectedTotal);
    expect(prev.rounding_diff_agorot).toBe(0);
    // Sum of by_target allocations equals exact total
    const targetSum = prev.by_target.reduce((acc, t) => acc + t.allocated_total_agorot, 0);
    expect(targetSum).toBe(expectedTotal);

    // Also verify zero DB rows were written to import_cost_allocations by the preview!
    const allocCount = await adminTx(DB, A.tenantId, async (c) =>
      Number(
        (
          await c.query<{ n: string }>(
            `SELECT count(*) AS n FROM ledger.import_cost_allocations WHERE tenant_id = $1 AND import_case_id = $2`,
            [A.tenantId, caseId],
          )
        ).rows[0]!.n,
      ),
    );
    expect(allocCount).toBe(0);
  });

  // ------------------------------------------------------------------ 3. Bonded Release + Ex-Bond Declaration + 5th Method (CUSTOMS_DUTY) + Close Guard + Reopen + Report
  let bondedReleaseId = '';
  let exBondDeclId = '';

  it('posts estimates, executes bonded release + 14->9 digit ex-bond declaration, enforces close guard, reopens case, and returns case report', async () => {
    // 1) Preview & post estimated landed cost (POST_IMPORT_ESTIMATE -> POST_ESTIMATED_LANDED_COST)
    const estPrevRes = await http(baseUrl, 'POST', `/v1/import/cases/${caseId}/action-preview`, {
      bearer: A.ownerIntegrationKey,
      body: {
        action_type: 'POST_IMPORT_ESTIMATE',
        posting_date: '2026-06-12',
      },
    });
    expect(estPrevRes.status, JSON.stringify(estPrevRes.body)).toBe(201);
    const estPrev = estPrevRes.body as { preview_id: string; action_type: string };
    expect(estPrev.action_type).toBe('POST_ESTIMATED_LANDED_COST');

    const estTok = await mintApprovalToken(estPrev.preview_id);
    const estPostRes = await http(baseUrl, 'POST', `/v1/import/cases/${caseId}/action-post`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        action_type: 'POST_IMPORT_ESTIMATE',
        posting_date: '2026-06-12',
        approval_token_id: estTok,
      },
    });
    expect(estPostRes.status, JSON.stringify(estPostRes.body)).toBe(200);
    expect((estPostRes.body as { journal_entry_id: string }).journal_entry_id).toBeTruthy();

    // 2) Draft partial bonded release (releasing 50% of itemA and 50% of itemB from WH-BOND to WH-REG)
    const relRes = await http(baseUrl, 'POST', `/v1/import/cases/${caseId}/bonded-releases`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        release_no: 'BREL-WP19-001',
        release_date: '2026-06-15',
        from_warehouse_id: whBond,
        to_warehouse_id: whReg,
        duty_settlement_mode: 'CUSTOMS_BROKER_AP',
        broker_supplier_id: brokerId,
        duty_paid_agorot: 18_000,
        purchase_tax_paid_agorot: 0,
        other_release_costs_agorot: 2_000,
        lines: [
          {
            line_no: 1,
            item_id: itemA,
            source_cost_layer_id: layerAId,
            released_qty_scaled4: 50_000,
          },
          {
            line_no: 2,
            item_id: itemB,
            source_cost_layer_id: layerBId,
            released_qty_scaled4: 100_000,
          },
        ],
      },
    });
    expect(relRes.status, JSON.stringify(relRes.body)).toBe(201);
    bondedReleaseId = (relRes.body as { bonded_release_id: string }).bonded_release_id;

    // 3) Create linked EX_BOND_RELEASE customs declaration (14-digit -> 9-digit PCN874 R ref)
    const scanJobId = await adminTx(DB, A.tenantId, async (c) => {
      await c.query(`SELECT set_config('app.actor_user_id', $1, true)`, [A.ownerId]);
      const r = await c.query<{ id: string }>(
        `SELECT ledger.l6d_scan_job_enqueue(
           'CUSTOMS_DECLARATION', NULL,
           's3://quarantine-syn/customs/' || gen_random_uuid() || '.pdf',
           'v1', public.digest(gen_random_uuid()::text, 'sha256'), 2048,
           (CURRENT_DATE + INTERVAL '8 years')::date
         ) ->> 'scan_job_id' AS id`,
      );
      return r.rows[0]!.id;
    });
    const declNo14 = '26041234567890';
    const declRes = await http(baseUrl, 'POST', `/v1/import/cases/${caseId}/declarations`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        declaration_no: declNo14,
        declaration_kind: 'EX_BOND_RELEASE',
        declaration_date: '2026-06-15',
        bonded_release_id: bondedReleaseId,
        attachment_scan_job_id: scanJobId,
        customs_exchange_rate_micros: 3_650_000,
        import_vat_rule_id: vatRuleR,
        input_category: 'OTHER',
        settlement_mode: 'CUSTOMS_BROKER_AP',
        broker_supplier_id: brokerId,
        lines: [
          {
            line_no: 1,
            item_id: itemA,
            hs_code: '3402200000',
            customs_value_agorot: 50_000,
            duty_agorot: 6_000,
            purchase_tax_agorot: 0,
            vat_agorot: 9_000,
          },
          {
            line_no: 2,
            item_id: itemB,
            hs_code: '3402900000',
            customs_value_agorot: 150_000,
            duty_agorot: 12_000,
            purchase_tax_agorot: 0,
            vat_agorot: 27_000,
          },
        ],
      },
    });
    expect(declRes.status, JSON.stringify(declRes.body)).toBe(201);
    const decl = declRes.body as { declaration_id: string; declaration_no: string; declaration_no_9: string };
    exBondDeclId = decl.declaration_id;
    expect(decl.declaration_no).toBe(declNo14);
    expect(decl.declaration_no_9).toBe('234567890');

    // 4) Preview allocation with override_allocation_method = CUSTOMS_DUTY (5th allocation method!)
    const dutyPrevRes = await http(baseUrl, 'POST', `/v1/import/cases/${caseId}/allocation-preview`, {
      bearer: A.ownerIntegrationKey,
      body: {
        override_allocation_method: 'CUSTOMS_DUTY',
      },
    });
    expect(dutyPrevRes.status, JSON.stringify(dutyPrevRes.body)).toBe(200);
    const dutyPrev = dutyPrevRes.body as {
      override_allocation_method: string;
      total_cost_agorot: number;
      total_allocated_agorot: number;
      rounding_diff_agorot: number;
    };
    expect(dutyPrev.override_allocation_method).toBe('BY_TARIFF_DUTY');
    expect(dutyPrev.rounding_diff_agorot).toBe(0);
    expect(dutyPrev.total_allocated_agorot).toBe(dutyPrev.total_cost_agorot);

    // 5) Approval preview & post for POST_BONDED_RELEASE -> RELEASE_BONDED_WAREHOUSE
    const relPrevRes = await http(baseUrl, 'POST', `/v1/import/cases/${caseId}/action-preview`, {
      bearer: A.ownerIntegrationKey,
      body: {
        action_type: 'POST_BONDED_RELEASE',
        bonded_release_id: bondedReleaseId,
      },
    });
    expect(relPrevRes.status, JSON.stringify(relPrevRes.body)).toBe(201);
    const relPrev = relPrevRes.body as { preview_id: string; action_type: string };
    expect(relPrev.action_type).toBe('RELEASE_BONDED_WAREHOUSE');

    const relTok = await mintApprovalToken(relPrev.preview_id);
    const relPostRes = await http(baseUrl, 'POST', `/v1/import/cases/${caseId}/action-post`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        action_type: 'POST_BONDED_RELEASE',
        bonded_release_id: bondedReleaseId,
        approval_token_id: relTok,
      },
    });
    expect(relPostRes.status, JSON.stringify(relPostRes.body)).toBe(200);
    expect(relPostRes.body).toMatchObject({
      action_type: 'RELEASE_BONDED_WAREHOUSE',
      status: 'RELEASED',
    });

    // 6) Close guard: closing with remaining bonded stock MUST fail unless acknowledge_remaining_bonded=true
    const closeBlockedRes = await http(baseUrl, 'POST', `/v1/import/cases/${caseId}/action-preview`, {
      bearer: A.ownerIntegrationKey,
      body: {
        action_type: 'CLOSE_IMPORT_CASE',
        posting_date: '2026-06-20',
      },
    });
    expect(closeBlockedRes.status).toBe(409);
    expect(JSON.stringify(closeBlockedRes.body)).toContain('IMPORT_CASE_BONDED_STOCK_REMAINING');

    // Acknowledge remaining bonded stock -> preview succeeds with warning -> approve -> close
    const closePrevRes = await http(baseUrl, 'POST', `/v1/import/cases/${caseId}/action-preview`, {
      bearer: A.ownerIntegrationKey,
      body: {
        action_type: 'CLOSE_IMPORT_CASE',
        posting_date: '2026-06-20',
        acknowledge_remaining_bonded: true,
      },
    });
    expect(closePrevRes.status, JSON.stringify(closePrevRes.body)).toBe(201);
    const closePrev = closePrevRes.body as { preview_id: string; info: { warning?: string } };
    expect(closePrev.info.warning).toBe('BONDED_STOCK_REMAINING_ACKNOWLEDGED');

    const closeTok = await mintApprovalToken(closePrev.preview_id);
    const closePostRes = await http(baseUrl, 'POST', `/v1/import/cases/${caseId}/action-post`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        action_type: 'CLOSE_IMPORT_CASE',
        posting_date: '2026-06-20',
        acknowledge_remaining_bonded: true,
        approval_token_id: closeTok,
      },
    });
    expect(closePostRes.status, JSON.stringify(closePostRes.body)).toBe(200);
    expect(closePostRes.body).toMatchObject({
      action_type: 'CLOSE_IMPORT_CASE',
      status: 'CLOSED_FINAL',
    });

    // 7) Controlled reopen of CLOSED_FINAL case (audited in audit_events)
    const reopenRes = await http(baseUrl, 'POST', `/v1/import/cases/${caseId}/reopen`, {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        reason: 'Reopen for remaining 50% ex-bond customs release',
      },
    });
    expect(reopenRes.status, JSON.stringify(reopenRes.body)).toBe(200);
    expect(reopenRes.body).toMatchObject({
      import_case_id: caseId,
      previous_status: 'CLOSED_FINAL',
      status: 'BONDED_STORED',
      reopen_count: 1,
      bonded_remaining_qty_scaled4: 150_000,
    });

    // Verify audit_events row for IMPORT_CASE_REOPENED
    const auditCnt = await adminTx(DB, A.tenantId, async (c) =>
      Number(
        (
          await c.query<{ n: string }>(
            `SELECT count(*) AS n FROM ledger.audit_events
              WHERE tenant_id = $1 AND event_type = 'IMPORT_CASE_REOPENED' AND entity_id = $2`,
            [A.tenantId, caseId],
          )
        ).rows[0]!.n,
      ),
    );
    expect(auditCnt).toBe(1);

    // 8) Read-only Case Report (GET /v1/import/cases/:id/report)
    const repRes = await http(baseUrl, 'GET', `/v1/import/cases/${caseId}/report`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(repRes.status, JSON.stringify(repRes.body)).toBe(200);
    const rep = repRes.body as {
      case: { status: string; reopen_count: number; import_no: string };
      linked_documents: Array<{ document_id: string }>;
      cost_lines: unknown[];
      declarations: Array<{ declaration_id: string; declaration_no_9: string; status: string }>;
      bonded_releases: Array<{ bonded_release_id: string; status: string; line_count: number }>;
      bonded_balance: {
        bonded_remaining_qty_scaled4: number;
        non_bonded_remaining_qty_scaled4: number;
      };
    };
    expect(rep.case).toMatchObject({
      import_no: 'IMP-WP19-001',
      status: 'BONDED_STORED',
      reopen_count: 1,
    });
    expect(rep.linked_documents.some((d) => d.document_id === grnDocId)).toBe(true);
    expect(rep.cost_lines.length).toBe(4);
    expect(rep.declarations).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          declaration_id: exBondDeclId,
          declaration_no_9: '234567890',
          status: 'POSTED',
        }),
      ]),
    );
    expect(rep.bonded_releases).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          bonded_release_id: bondedReleaseId,
          status: 'RELEASED',
          line_count: 2,
        }),
      ]),
    );
    expect(rep.bonded_balance.bonded_remaining_qty_scaled4).toBe(150_000);
    expect(rep.bonded_balance.non_bonded_remaining_qty_scaled4).toBe(150_000);
  });
});
