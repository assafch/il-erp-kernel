// WP-16 (management-reports) PostgreSQL 16 Integration Tests.
// 100% synthetic data. Verifies:
//   - Contract: every MANAGEMENT_REPORTS_MODULE operation matches pg_proc (jsonb, il_erp_guard,
//     SECURITY DEFINER, STABLE, pinned search_path, not PUBLIC, zero MCP blocklist violations).
//   - Keyset cursor pagination for documents (/v1/documents/paged) and General Ledger
//     (/v1/reports/general-ledger/paged) across multiple pages with zero duplicates and zero gaps.
//   - P&L (/v1/reports/pnl) and Balance Sheet (/v1/reports/balance-sheet) return exact balanced
//     integer agorot matching posted JEs.
//   - Sales summary (/v1/reports/sales-summary) by CUSTOMER, ITEM, AGENT, and PERIOD returns
//     exact net revenue, COGS (nullable for non-stock service lines), and gross profit.
//   - Aging (/v1/reports/aging) by DUE_DATE vs DOC_DATE and as_of_date places open AR/AP items
//     in exact buckets (current, 1_30, 31_60, 61_90, 90_plus).
//   - Unverified VAT-ID report (/v1/reports/unverified-vat-ids) detects missing, unverified
//     legacy, and unregistered VAT IDs and enforces strict tenant isolation.
import { randomUUID } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  MANAGEMENT_REPORTS_MODULE,
  MANAGEMENT_REPORTS_OPERATIONS,
} from '../../src/layer5/management-reports-routes.js';
import { mcpToolViolations } from '../../src/layer5/mcp-blocklist.js';
import type { Operation } from '../../src/layer5/operations.js';
import { createRestServer } from '../../src/layer5/rest.js';
import { ROUTE_MODULES } from '../../src/layer5/route-modules.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import { doc, draftDoc } from '../ring4/pack-a-harness.js';
import { admin, gatewayPool, type L5Fixture, seedL5Tenant } from './l5-harness.js';

const DB = `il_erp_wp16_${randomUUID().slice(0, 8)}`;

let A: L5Fixture;
let B: L5Fixture;
let pool: Pool;
let server: Server;
let baseUrl = '';
let keyA = '';
let keyB = '';

// Test entities seeded in tenant A
let secondCustomerId = '';
let agentDimId = '';
let agent1ValId = '';
let agent2ValId = '';
let unverifiedCustId = '';
let missingVatCustId = '';
let unregisteredSuppId = '';
let cashGlId = '';
let equityGlId = '';
let revGlId = '';
let cogsGlId = '';
let opexGlId = '';
let finGlId = '';
let arAgingCustId = '';
let arAgingGlId = '';
let apAgingSuppId = '';
let apAgingGlId = '';

async function httpGet(
  path: string,
  bearer: string,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const res = await fetch(`${baseUrl}${path}`, {
    method: 'GET',
    headers: { authorization: `Bearer ${bearer}` },
  });
  const body = (await res.json()) as Record<string, unknown>;
  return { status: res.status, body };
}

async function postBalancedJe(
  tenant: L5Fixture,
  opts: {
    postingDate: string;
    docDate?: string;
    valueDate?: string;
    description: string;
    lines: Array<{ accountId: string; side: 'DEBIT' | 'CREDIT'; amountAgorot: number; lineValueDate?: string }>;
  },
): Promise<string> {
  const month = Number(opts.postingDate.slice(5, 7));
  const periodId = tenant.periods2026[month]!;
  return admin(DB, async (c) => {
    await c.query(`SELECT set_config('app.tenant_id', $1, false)`, [tenant.tenantId]);
    await c.query(`SELECT set_config('app.actor_user_id', $1, false)`, [tenant.ownerId]);
    const jeRes = await c.query<{ id: string }>(
      `INSERT INTO ledger.journal_entries (
         tenant_id, fiscal_year_id, fiscal_period_id, status, entry_mode, sign_mode,
         entry_type_label, posting_date, doc_date, value_date, description, created_by
       ) VALUES ($1,$2,$3,'DRAFT','GENERAL','POSITIVE','MAN',$4,$5,$6,$7,$8) RETURNING id`,
      [
        tenant.tenantId,
        tenant.fy2026Id,
        periodId,
        opts.postingDate,
        opts.docDate ?? opts.postingDate,
        opts.valueDate ?? opts.postingDate,
        opts.description,
        tenant.ownerId,
      ],
    );
    const jeId = jeRes.rows[0]!.id;
    for (let i = 0; i < opts.lines.length; i++) {
      const l = opts.lines[i]!;
      await c.query(
        `INSERT INTO ledger.journal_lines (
           tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, line_value_date
         ) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
        [tenant.tenantId, jeId, i + 1, l.accountId, l.side, l.amountAgorot, l.lineValueDate ?? null],
      );
    }
    await c.query(`SELECT ledger.post_entry($1, $2, $3)`, [tenant.tenantId, jeId, tenant.ownerId]);
    return jeId;
  });
}

describe('WP-16 — Management Reports & Cursor-Paged Reads', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedL5Tenant(DB, {
      env: 'SANDBOX',
      vatId: '510000169',
      deductionsFileNo: '910000165',
      legalName: 'חברת דוחות הנהלה סינתטית א בע"מ',
    });
    B = await seedL5Tenant(DB, {
      env: 'SANDBOX',
      vatId: '510000177',
      deductionsFileNo: '910000173',
      legalName: 'חברת דוחות הנהלה סינתטית ב בע"מ',
    });

    keyA = A.ownerIntegrationKey;
    keyB = B.ownerIntegrationKey;

    // 1. Seed GL accounts (mapped to Form 6111), second customer, AGENT dimension,
    //    unverified/missing VAT customers & unregistered supplier, and aging parties.
    await admin(DB, async (c) => {
      await c.query(`SELECT set_config('app.tenant_id', $1, false)`, [A.tenantId]);

      const mkGl = async (
        no: string,
        name: string,
        cls: string,
        side: 'DEBIT' | 'CREDIT',
        subledger: string,
        f6111: string,
        opts: { vatId?: string; unregistered?: boolean } = {},
      ) =>
        (
          await c.query<{ id: string }>(
            `INSERT INTO ledger.gl_accounts (
               tenant_id, account_no, account_name, account_class, normal_side, subledger_kind,
               form_6111_code, trial_balance_code, trial_balance_desc, default_currency,
               is_single_fx_currency, allow_manual_posting, counterparty_vat_id, counterparty_unregistered
             ) VALUES ($1,$2,$3,$4,$5,$6,$7,'100','סינתטי','ILS',false,true,$8,$9) RETURNING id`,
            [A.tenantId, no, name, cls, side, subledger, f6111, opts.vatId ?? null, opts.unregistered ?? false],
          )
        ).rows[0]!.id;

      cashGlId = await mkGl('11901', 'קופה ומזומן 6111', 'ASSET', 'DEBIT', 'GENERAL', '7110');
      equityGlId = await mkGl('31901', 'הון מניות 6111', 'EQUITY', 'CREDIT', 'GENERAL', '9110');
      revGlId = await mkGl('41901', 'הכנסות מכירה 6111', 'REVENUE', 'CREDIT', 'GENERAL', '1010');
      cogsGlId = await mkGl('51901', 'עלות מכר 6111', 'COGS', 'DEBIT', 'GENERAL', '1310');
      opexGlId = await mkGl('61901', 'הוצאות שכירות 6111', 'EXPENSE', 'DEBIT', 'GENERAL', '3110');
      finGlId = await mkGl('69901', 'הוצאות מימון 6111', 'EXPENSE', 'DEBIT', 'GENERAL', '3610');

      // Second B2B customer for sales summary
      const cust2Gl = await mkGl('13902', 'לקוח סינתטי ב', 'ASSET', 'DEBIT', 'CUSTOMER', '7210', {
        vatId: '510000185',
      });
      secondCustomerId = (
        await c.query<{ id: string }>(
          `INSERT INTO ledger.customers (
             tenant_id, customer_no, gl_account_id, customer_kind, tax_classification, legal_name, vat_id
           ) VALUES ($1,'C-WP16-2',$2,'B2B_DEALER','IL_STANDARD','לקוח סינתטי שני בע"מ','510000185') RETURNING id`,
          [A.tenantId, cust2Gl],
        )
      ).rows[0]!.id;

      // Dedicated AR customer & AP supplier for aging tests
      arAgingGlId = await mkGl('13903', 'לקוח גיול סינתטי', 'ASSET', 'DEBIT', 'CUSTOMER', '7210', {
        vatId: '510000193',
      });
      arAgingCustId = (
        await c.query<{ id: string }>(
          `INSERT INTO ledger.customers (
             tenant_id, customer_no, gl_account_id, customer_kind, tax_classification, legal_name, vat_id
           ) VALUES ($1,'C-AGING-1',$2,'B2B_DEALER','IL_STANDARD','לקוח גיול סינתטי בע"מ','510000193') RETURNING id`,
          [A.tenantId, arAgingGlId],
        )
      ).rows[0]!.id;

      apAgingGlId = await mkGl('21903', 'ספק גיול סינתטי', 'LIABILITY', 'CREDIT', 'SUPPLIER', '8210', {
        vatId: '510000201',
      });
      apAgingSuppId = (
        await c.query<{ id: string }>(
          `INSERT INTO ledger.suppliers (
             tenant_id, supplier_no, form856_supplier_num, gl_account_id, supplier_kind,
             tax_classification, entity_type_856, legal_name, vat_id
           ) VALUES ($1,'S-AGING-1','85600001',$2,'LOCAL','IL_STANDARD','2','ספק גיול סינתטי בע"מ','510000201') RETURNING id`,
          [A.tenantId, apAgingGlId],
        )
      ).rows[0]!.id;

      // Unverified legacy VAT customer (fails is_valid_il_id -> stored in legacy_tax_no_unverified)
      const unvCustGl = await mkGl('13904', 'לקוח ח.פ לא מאומת', 'ASSET', 'DEBIT', 'CUSTOMER', '7210');
      unverifiedCustId = (
        await c.query<{ id: string }>(
          `INSERT INTO ledger.customers (
             tenant_id, customer_no, gl_account_id, customer_kind, tax_classification,
             legal_name, vat_id, legacy_tax_no_unverified
           ) VALUES ($1,'C-UNV-1',$2,'B2C_PRIVATE','IL_STANDARD','לקוח שגוי סינתטי',NULL,'123456789') RETURNING id`,
          [A.tenantId, unvCustGl],
        )
      ).rows[0]!.id;

      // Missing VAT customer (non-walkin B2C_PRIVATE with NULL vat_id)
      const missCustGl = await mkGl('13905', 'לקוח ללא ח.פ', 'ASSET', 'DEBIT', 'CUSTOMER', '7210');
      missingVatCustId = (
        await c.query<{ id: string }>(
          `INSERT INTO ledger.customers (
             tenant_id, customer_no, gl_account_id, customer_kind, tax_classification,
             legal_name, vat_id
           ) VALUES ($1,'C-MISS-1',$2,'B2C_PRIVATE','IL_STANDARD','לקוח ללא מזהה סינתטי',NULL) RETURNING id`,
          [A.tenantId, missCustGl],
        )
      ).rows[0]!.id;

      // Unregistered local supplier (migration 0470)
      const unregSuppGl = await mkGl('21904', 'ספק לא רשום', 'LIABILITY', 'CREDIT', 'SUPPLIER', '8210', {
        unregistered: true,
      });
      unregisteredSuppId = (
        await c.query<{ id: string }>(
          `INSERT INTO ledger.suppliers (
             tenant_id, supplier_no, form856_supplier_num, gl_account_id, supplier_kind,
             tax_classification, entity_type_856, legal_name, vat_id, vat_registration_status
           ) VALUES ($1,'S-UNREG-1','85600002',$2,'LOCAL','IL_STANDARD','1','ספק לא רשום סינתטי',NULL,'UNREGISTERED') RETURNING id`,
          [A.tenantId, unregSuppGl],
        )
      ).rows[0]!.id;

      // AGENT dimension + 2 agent values
      agentDimId = (
        await c.query<{ id: string }>(
          `INSERT INTO ledger.dimensions (tenant_id, dim_code, dim_name)
           VALUES ($1,'AGENT','סוכן מכירות') RETURNING id`,
          [A.tenantId],
        )
      ).rows[0]!.id;
      agent1ValId = (
        await c.query<{ id: string }>(
          `INSERT INTO ledger.dimension_values (tenant_id, dimension_id, value_code, value_name)
           VALUES ($1,$2,'AG1','סוכן א') RETURNING id`,
          [A.tenantId, agentDimId],
        )
      ).rows[0]!.id;
      agent2ValId = (
        await c.query<{ id: string }>(
          `INSERT INTO ledger.dimension_values (tenant_id, dimension_id, value_code, value_name)
           VALUES ($1,$2,'AG2','סוכן ב') RETURNING id`,
          [A.tenantId, agentDimId],
        )
      ).rows[0]!.id;
    });

    // 2. Seed stock opening balance (800) on 2026-01-05:
    //    item A: 20 units @ 4,000 agorot = 80,000 agorot
    //    item B: 10 units @ 6,000 agorot = 60,000 agorot
    await doc(DB, A, {
      type: '800',
      date: '2026-01-05',
      lines: [
        { item: A.pa.items.a, qty: 20, price: 4_000, wh: A.pa.wh.main },
        { item: A.pa.items.b, qty: 10, price: 6_000, wh: A.pa.wh.main },
      ],
    });

    // 3. Seed 3 finalized sales invoices (305) + 1 credit note (330) across 2 customers,
    //    2 stock items + 1 service item, 2 agents, and 2 months (2026-01 and 2026-02).
    const finalizeWithAgents = async (
      spec: Parameters<typeof draftDoc>[2],
      lineAgents: Array<string | null>,
    ) => {
      return admin(DB, async (c) => {
        await c.query(`SELECT set_config('app.tenant_id', $1, false)`, [A.tenantId]);
        await c.query(`SELECT set_config('app.actor_user_id', $1, false)`, [A.ownerId]);
        const { docId, lineIds } = await draftDoc(c, A, spec);
        for (let i = 0; i < lineIds.length; i++) {
          const valId = lineAgents[i];
          if (valId) {
            await c.query(
              `INSERT INTO ledger.document_line_dimensions (tenant_id, document_line_id, dimension_id, dimension_value_id)
               VALUES ($1,$2,$3,$4)`,
              [A.tenantId, lineIds[i], agentDimId, valId],
            );
          }
        }
        await c.query(`SELECT ledger.finalize_document($1, $2, $3)`, [A.tenantId, docId, A.ownerId]);
        return { docId, lineIds };
      });
    };

    // Inv 1 (2026-01-15, cust b2b1, agent AG1): 5 x item A @ 10,000 = 50,000 net (COGS 5 * 4,000 = 20,000)
    const inv1 = await finalizeWithAgents(
      {
        type: '305',
        date: '2026-01-15',
        customer: A.customers.b2b1,
        lines: [{ item: A.pa.items.a, qty: 5, price: 10_000, wh: A.pa.wh.main }],
      },
      [agent1ValId],
    );

    // Inv 2 (2026-01-20, cust2, agent AG2): 2 x item B @ 15,000 = 30,000 net (COGS 2 * 6,000 = 12,000)
    await finalizeWithAgents(
      {
        type: '305',
        date: '2026-01-20',
        customer: secondCustomerId,
        lines: [{ item: A.pa.items.b, qty: 2, price: 15_000, wh: A.pa.wh.main }],
      },
      [agent2ValId],
    );

    // Inv 3 (2026-02-10, cust b2b1, agent AG1): 1 x service item @ 25,000 = 25,000 net (NO stock movement -> COGS NULL!)
    await finalizeWithAgents(
      {
        type: '305',
        date: '2026-02-10',
        customer: A.customers.b2b1,
        lines: [{ item: A.pa.items.svc, qty: 1, price: 25_000 }],
      },
      [agent1ValId],
    );

    // Credit Note 330 (2026-02-15, cust b2b1, agent AG1): 1 x item A @ 10,000 = -10,000 net (COGS -4,000)
    await finalizeWithAgents(
      {
        type: '330',
        date: '2026-02-15',
        customer: A.customers.b2b1,
        lines: [{ item: A.pa.items.a, qty: 1, price: 10_000, wh: A.pa.wh.main }],
        links: [{ line: 0, source: inv1.lineIds[0]!, kind: 'CREDIT_AGAINST', qty: 1 }],
      },
      [agent1ValId],
    );

    // 4. Post clean JEs in March 2026 (isolated date range 2026-03-01..2026-03-31) for P&L & Balance Sheet checks:
    //    - Capital injection: DR Cash 500,000 / CR Equity 500,000
    //    - Revenue:           DR Cash 100,000 / CR Revenue 100,000
    //    - COGS:              DR COGS 35,000  / CR Cash 35,000
    //    - OpEx:              DR OpEx 20,000  / CR Cash 20,000
    //    - Finance expense:   DR Fin  5,000   / CR Cash 5,000
    //    March P&L: Revenue 100,000, COGS 35,000, Gross Profit 65,000, OpEx 20,000,
    //               Operating Profit 45,000, Finance 5,000, Net Profit 40,000.
    await postBalancedJe(A, {
      postingDate: '2026-03-01',
      description: 'השקעת הון סינתטית',
      lines: [
        { accountId: cashGlId, side: 'DEBIT', amountAgorot: 500_000 },
        { accountId: equityGlId, side: 'CREDIT', amountAgorot: 500_000 },
      ],
    });
    await postBalancedJe(A, {
      postingDate: '2026-03-10',
      description: 'הכנסה סינתטית מרץ',
      lines: [
        { accountId: cashGlId, side: 'DEBIT', amountAgorot: 100_000 },
        { accountId: revGlId, side: 'CREDIT', amountAgorot: 100_000 },
      ],
    });
    await postBalancedJe(A, {
      postingDate: '2026-03-15',
      description: 'עלות מכר סינתטית מרץ',
      lines: [
        { accountId: cogsGlId, side: 'DEBIT', amountAgorot: 35_000 },
        { accountId: cashGlId, side: 'CREDIT', amountAgorot: 35_000 },
      ],
    });
    await postBalancedJe(A, {
      postingDate: '2026-03-20',
      description: 'הוצאות שכירות מרץ',
      lines: [
        { accountId: opexGlId, side: 'DEBIT', amountAgorot: 20_000 },
        { accountId: cashGlId, side: 'CREDIT', amountAgorot: 20_000 },
      ],
    });
    await postBalancedJe(A, {
      postingDate: '2026-03-25',
      description: 'עמלת מימון מרץ',
      lines: [
        { accountId: finGlId, side: 'DEBIT', amountAgorot: 5_000 },
        { accountId: cashGlId, side: 'CREDIT', amountAgorot: 5_000 },
      ],
    });

    // 5. Post dedicated open AR & AP items for aging tests (as_of_date = 2026-06-30):
    //    AR Item 1: doc_date 2026-06-20 (age 10d -> 1_30), value/due_date 2026-07-15 (age -15d -> current), 11,000 agorot
    //    AR Item 2: doc_date 2026-05-15 (age 46d -> 31_60), value/due_date 2026-06-10 (age 20d -> 1_30), 22,000 agorot
    //    AR Item 3: doc_date 2026-02-01 (age 149d -> 90_plus), value/due_date 2026-03-01 (age 121d -> 90_plus), 33,000 agorot
    //    AP Item 1: doc_date 2026-04-15 (age 76d -> 61_90), value/due_date 2026-05-15 (age 46d -> 31_60), 44,000 agorot
    await postBalancedJe(A, {
      postingDate: '2026-06-20',
      docDate: '2026-06-20',
      valueDate: '2026-07-15',
      description: 'חוב לקוח 1',
      lines: [
        { accountId: arAgingGlId, side: 'DEBIT', amountAgorot: 11_000, lineValueDate: '2026-07-15' },
        { accountId: revGlId, side: 'CREDIT', amountAgorot: 11_000 },
      ],
    });
    await postBalancedJe(A, {
      postingDate: '2026-05-15',
      docDate: '2026-05-15',
      valueDate: '2026-06-10',
      description: 'חוב לקוח 2',
      lines: [
        { accountId: arAgingGlId, side: 'DEBIT', amountAgorot: 22_000, lineValueDate: '2026-06-10' },
        { accountId: revGlId, side: 'CREDIT', amountAgorot: 22_000 },
      ],
    });
    await postBalancedJe(A, {
      postingDate: '2026-02-01',
      docDate: '2026-02-01',
      valueDate: '2026-03-01',
      description: 'חוב לקוח 3',
      lines: [
        { accountId: arAgingGlId, side: 'DEBIT', amountAgorot: 33_000, lineValueDate: '2026-03-01' },
        { accountId: revGlId, side: 'CREDIT', amountAgorot: 33_000 },
      ],
    });
    await postBalancedJe(A, {
      postingDate: '2026-04-15',
      docDate: '2026-04-15',
      valueDate: '2026-05-15',
      description: 'חוב ספק 1',
      lines: [
        { accountId: opexGlId, side: 'DEBIT', amountAgorot: 44_000 },
        { accountId: apAgingGlId, side: 'CREDIT', amountAgorot: 44_000, lineValueDate: '2026-05-15' },
      ],
    });

    pool = gatewayPool(DB);
    server = createRestServer({
      pool,
      modules: ROUTE_MODULES,
      securityDrainIntervalMs: 0,
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const addr = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${addr.port}`;
  }, 240_000);

  afterAll(async () => {
    if (server) await new Promise<void>((resolve) => server.close(() => resolve()));
    if (pool) await pool.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  it('contract: all 7 MANAGEMENT_REPORTS_MODULE procs are SECURITY DEFINER, STABLE, owned by il_erp_guard, pinned search_path, not PUBLIC, and MCP-safe', async () => {
    const ops = Object.values(MANAGEMENT_REPORTS_OPERATIONS) as Operation[];
    expect(ops).toHaveLength(7);

    await admin(DB, async (c) => {
      for (const op of ops) {
        expect(op.write).toBe(false);
        expect(op.mcp).toBe(true);
        expect(mcpToolViolations(op)).toEqual([]);

        const sig = `${op.proc}(${op.argTypes.join(',')})`;
        const r = await c.query<{
          ret: string;
          owner: string;
          secdef: boolean;
          volatile: string;
          cfg: string[] | null;
          pub: boolean;
          can_ro: boolean;
          can_cpa: boolean;
        }>(
          `SELECT p.prorettype::regtype::text AS ret,
                  pg_get_userbyid(p.proowner) AS owner,
                  p.prosecdef AS secdef,
                  p.provolatile::text AS volatile,
                  p.proconfig AS cfg,
                  EXISTS (SELECT 1 FROM aclexplode(p.proacl) x WHERE x.grantee = 0) AS pub,
                  has_function_privilege('il_erp_tier1_ro', p.oid, 'EXECUTE') AS can_ro,
                  has_function_privilege('il_erp_cpa_auditor', p.oid, 'EXECUTE') AS can_cpa
             FROM pg_proc p
            WHERE p.oid = to_regprocedure($1)`,
          [sig],
        );
        expect(r.rows, sig).toHaveLength(1);
        expect(r.rows[0], sig).toMatchObject({
          ret: 'jsonb',
          owner: 'il_erp_guard',
          secdef: true,
          volatile: 's',
          pub: false,
          can_ro: true,
          can_cpa: true,
        });
        expect((r.rows[0]!.cfg ?? []).some((x) => x.startsWith('search_path='))).toBe(true);
      }

      // Ensure no WP-16 helper function is executable by PUBLIC
      const helpers = await c.query<{ proname: string }>(
        `SELECT p.proname FROM pg_proc p
          WHERE p.pronamespace = 'ledger'::regnamespace
            AND p.proname LIKE '_wp16_%'
            AND (p.proacl IS NULL OR EXISTS (SELECT 1 FROM aclexplode(p.proacl) x WHERE x.grantee = 0))`,
      );
      expect(helpers.rows).toEqual([]);
    });
  });

  it('GET /v1/documents/paged paginates across multiple pages with zero duplicates, zero gaps, and filter support', async () => {
    // Walk all documents for tenant A with limit=2
    const seenIds: string[] = [];
    const seenKeys: Array<[string, string]> = [];
    let cursor: string | null = null;
    let pages = 0;

    do {
      const qs = new URLSearchParams({ limit: '2' });
      if (cursor) qs.set('cursor', cursor);
      const res = await httpGet(`/v1/documents/paged?${qs.toString()}`, keyA);
      expect(res.status).toBe(200);
      const items = res.body.items as Array<{ id: string; doc_date: string }>;
      expect(res.body.count).toBe(items.length);
      expect(items.length).toBeLessThanOrEqual(2);
      for (const it of items) {
        seenIds.push(it.id);
        seenKeys.push([it.doc_date, it.id]);
      }
      cursor = (res.body.next_cursor as string | null) ?? null;
      pages++;
      if (!res.body.has_more) expect(cursor).toBeNull();
    } while (cursor !== null);

    expect(pages).toBeGreaterThanOrEqual(3); // we seeded at least 5 docs (800 + 3x305 + 330)
    // Zero duplicates
    expect(new Set(seenIds).size).toBe(seenIds.length);

    // Zero gaps compared to direct DB count for tenant A
    const dbCount = await admin(DB, async (c) => {
      const r = await c.query<{ n: number }>(
        `SELECT count(*)::int AS n FROM ledger.documents WHERE tenant_id = $1`,
        [A.tenantId],
      );
      return r.rows[0]!.n;
    });
    expect(seenIds.length).toBe(dbCount);

    // Strict descending (doc_date, id) order
    for (let i = 1; i < seenKeys.length; i++) {
      const [prevDate, prevId] = seenKeys[i - 1]!;
      const [currDate, currId] = seenKeys[i]!;
      expect(prevDate > currDate || (prevDate === currDate && prevId > currId)).toBe(true);
    }

    // Filter by doc_type=305 & customer_id
    const filtered = await httpGet(
      `/v1/documents/paged?doc_type=305&status=FINALIZED&customer_id=${secondCustomerId}`,
      keyA,
    );
    expect(filtered.status).toBe(200);
    expect(filtered.body.count).toBe(1);

    // Malformed cursor -> 400
    const bad = await httpGet('/v1/documents/paged?cursor=not_valid_base64!!!', keyA);
    expect(bad.status).toBe(400);
  });

  it('GET /v1/reports/general-ledger/paged paginates across multiple pages with zero duplicates and zero gaps', async () => {
    const seenLineIds: string[] = [];
    let cursor: string | null = null;
    let pages = 0;

    do {
      const qs = new URLSearchParams({ limit: '5', from_date: '2026-03-01', to_date: '2026-03-31' });
      if (cursor) qs.set('cursor', cursor);
      const res = await httpGet(`/v1/reports/general-ledger/paged?${qs.toString()}`, keyA);
      expect(res.status).toBe(200);
      expect(res.body.report_code).toBe('GENERAL_LEDGER');
      const rows = res.body.rows as Array<{ journal_line_id: string; debit_agorot: number; credit_agorot: number }>;
      expect(res.body.count).toBe(rows.length);
      for (const row of rows) {
        expect(Number.isInteger(row.debit_agorot)).toBe(true);
        expect(Number.isInteger(row.credit_agorot)).toBe(true);
        seenLineIds.push(row.journal_line_id);
      }
      cursor = (res.body.next_cursor as string | null) ?? null;
      pages++;
    } while (cursor !== null);

    // 5 balanced JEs in March => 10 journal lines => 2 pages of 5
    expect(seenLineIds.length).toBe(10);
    expect(new Set(seenLineIds).size).toBe(10);
    expect(pages).toBe(2);

    // Account filter returns only that account's lines
    const cashOnly = await httpGet(
      `/v1/reports/general-ledger/paged?account_id=${cashGlId}&from_date=2026-03-01&to_date=2026-03-31`,
      keyA,
    );
    expect(cashOnly.status).toBe(200);
    expect(cashOnly.body.count).toBe(5);
  });

  it('GET /v1/reports/pnl and /v1/reports/balance-sheet return exact balanced integer agorot matching posted JEs', async () => {
    const pnl = await httpGet('/v1/reports/pnl?from_date=2026-03-01&to_date=2026-03-31', keyA);
    expect(pnl.status).toBe(200);
    expect(pnl.body).toMatchObject({
      report_code: 'PNL',
      from_date: '2026-03-01',
      to_date: '2026-03-31',
      revenue_agorot: 100_000,
      cogs_agorot: 35_000,
      gross_profit_agorot: 65_000,
      operating_expenses_agorot: 20_000,
      operating_profit_agorot: 45_000,
      finance_net_agorot: 5_000,
      net_profit_agorot: 40_000,
      unmapped_accounts_count: 0,
    });

    const bs = await httpGet('/v1/reports/balance-sheet?as_of_date=2026-03-31', keyA);
    expect(bs.status).toBe(200);
    expect(bs.body.report_code).toBe('BALANCE_SHEET');
    expect(bs.body.as_of_date).toBe('2026-03-31');
    expect(bs.body.is_balanced).toBe(true);
    expect(bs.body.balance_diff_agorot).toBe(0);

    const assets = bs.body.assets_agorot as number;
    const liabilities = bs.body.liabilities_agorot as number;
    const equity = bs.body.equity_agorot as number;
    const curNetProfit = bs.body.current_period_net_profit_agorot as number;
    const totalLiabEq = bs.body.total_liabilities_and_equity_agorot as number;
    expect(Number.isInteger(assets)).toBe(true);
    expect(assets).toBe(totalLiabEq);
    expect(totalLiabEq).toBe(liabilities + equity + curNetProfit);
    expect(equity).toBeGreaterThanOrEqual(500_000);
  });

  it('GET /v1/reports/sales-summary groups accurately by CUSTOMER, ITEM, AGENT, and PERIOD with nullable COGS', async () => {
    // By CUSTOMER:
    //   b2b1: 50,000 + 25,000 - 10,000 = 65,000 net; COGS = 20,000 - 4,000 = 16,000; gross_profit = 49,000
    //   cust2: 30,000 net; COGS = 12,000; gross_profit = 18,000
    const byCust = await httpGet(
      '/v1/reports/sales-summary?group_by=CUSTOMER&from_date=2026-01-01&to_date=2026-02-28',
      keyA,
    );
    expect(byCust.status).toBe(200);
    const custRows = byCust.body.rows as Array<Record<string, unknown>>;
    const rB2b1 = custRows.find((r) => r.group_id === A.customers.b2b1);
    const rCust2 = custRows.find((r) => r.group_id === secondCustomerId);
    expect(rB2b1).toMatchObject({
      net_revenue_agorot: 65_000,
      cogs_agorot: 16_000,
      gross_profit_agorot: 49_000,
      doc_count: 3,
    });
    expect(rCust2).toMatchObject({
      net_revenue_agorot: 30_000,
      cogs_agorot: 12_000,
      gross_profit_agorot: 18_000,
      doc_count: 1,
    });

    // By ITEM:
    //   item A: 50,000 - 10,000 = 40,000 net; COGS = 20,000 - 4,000 = 16,000; gross_profit = 24,000
    //   item B: 30,000 net; COGS = 12,000; gross_profit = 18,000
    //   item svc: 25,000 net; NO stock movement -> cogs_agorot === null, gross_profit_agorot === null!
    const byItem = await httpGet(
      '/v1/reports/sales-summary?group_by=ITEM&from_date=2026-01-01&to_date=2026-02-28',
      keyA,
    );
    expect(byItem.status).toBe(200);
    const itemRows = byItem.body.rows as Array<Record<string, unknown>>;
    expect(itemRows.find((r) => r.group_id === A.pa.items.a)).toMatchObject({
      net_revenue_agorot: 40_000,
      cogs_agorot: 16_000,
      gross_profit_agorot: 24_000,
    });
    expect(itemRows.find((r) => r.group_id === A.pa.items.b)).toMatchObject({
      net_revenue_agorot: 30_000,
      cogs_agorot: 12_000,
      gross_profit_agorot: 18_000,
    });
    expect(itemRows.find((r) => r.group_id === A.pa.items.svc)).toMatchObject({
      net_revenue_agorot: 25_000,
      cogs_agorot: null,
      gross_profit_agorot: null,
      gross_margin_bps: null,
    });

    // By AGENT:
    //   AG1: 65,000 net, COGS 16,000, gross_profit 49,000
    //   AG2: 30,000 net, COGS 12,000, gross_profit 18,000
    const byAgent = await httpGet(
      '/v1/reports/sales-summary?group_by=AGENT&from_date=2026-01-01&to_date=2026-02-28',
      keyA,
    );
    expect(byAgent.status).toBe(200);
    const agentRows = byAgent.body.rows as Array<Record<string, unknown>>;
    expect(agentRows.find((r) => r.group_code === 'AG1')).toMatchObject({
      net_revenue_agorot: 65_000,
      cogs_agorot: 16_000,
      gross_profit_agorot: 49_000,
    });
    expect(agentRows.find((r) => r.group_code === 'AG2')).toMatchObject({
      net_revenue_agorot: 30_000,
      cogs_agorot: 12_000,
      gross_profit_agorot: 18_000,
    });

    // By PERIOD (MONTH):
    //   2026-01: 50,000 + 30,000 = 80,000 net, COGS 32,000, gross_profit 48,000
    //   2026-02: 25,000 - 10,000 = 15,000 net, COGS -4,000, gross_profit 19,000
    const byPeriod = await httpGet(
      '/v1/reports/sales-summary?group_by=PERIOD&period_granularity=MONTH&from_date=2026-01-01&to_date=2026-02-28',
      keyA,
    );
    expect(byPeriod.status).toBe(200);
    const periodRows = byPeriod.body.rows as Array<Record<string, unknown>>;
    expect(periodRows.find((r) => r.group_key === '2026-01')).toMatchObject({
      net_revenue_agorot: 80_000,
      cogs_agorot: 32_000,
      gross_profit_agorot: 48_000,
    });
    expect(periodRows.find((r) => r.group_key === '2026-02')).toMatchObject({
      net_revenue_agorot: 15_000,
      cogs_agorot: -4_000,
      gross_profit_agorot: 19_000,
    });
  });

  it('GET /v1/reports/aging places open AR & AP items in exact buckets by DUE_DATE vs DOC_DATE and as_of_date', async () => {
    // AR as_of 2026-06-30 by DUE_DATE:
    //   Item 1 (due 2026-07-15, age -15d) -> current: 11,000
    //   Item 2 (due 2026-06-10, age 20d)  -> 1_30:    22,000
    //   Item 3 (due 2026-03-01, age 121d) -> 90_plus: 33,000
    const arDue = await httpGet(
      `/v1/reports/aging?party_kind=CUSTOMER&basis=DUE_DATE&as_of_date=2026-06-30&party_id=${arAgingCustId}`,
      keyA,
    );
    expect(arDue.status).toBe(200);
    expect(arDue.body.totals).toMatchObject({
      current: 11_000,
      '1_30': 22_000,
      '31_60': 0,
      '61_90': 0,
      '90_plus': 33_000,
      total_open_agorot: 66_000,
    });

    // AR as_of 2026-06-30 by DOC_DATE:
    //   Item 1 (doc 2026-06-20, age 10d)  -> 1_30:    11,000
    //   Item 2 (doc 2026-05-15, age 46d)  -> 31_60:   22,000
    //   Item 3 (doc 2026-02-01, age 149d) -> 90_plus: 33,000
    const arDoc = await httpGet(
      `/v1/reports/aging?party_kind=CUSTOMER&basis=DOC_DATE&as_of_date=2026-06-30&party_id=${arAgingCustId}`,
      keyA,
    );
    expect(arDoc.status).toBe(200);
    expect(arDoc.body.totals).toMatchObject({
      current: 0,
      '1_30': 11_000,
      '31_60': 22_000,
      '61_90': 0,
      '90_plus': 33_000,
      total_open_agorot: 66_000,
    });

    // Historical as_of 2026-05-31 excludes Item 1 (posted 2026-06-20)
    const arHist = await httpGet(
      `/v1/reports/aging?party_kind=CUSTOMER&basis=DOC_DATE&as_of_date=2026-05-31&party_id=${arAgingCustId}`,
      keyA,
    );
    expect(arHist.status).toBe(200);
    expect(arHist.body.totals).toMatchObject({
      current: 0,
      '1_30': 22_000, // doc 2026-05-15 -> 16 days
      '31_60': 0,
      '61_90': 0,
      '90_plus': 33_000, // doc 2026-02-01 -> 119 days
      total_open_agorot: 55_000,
    });

    // AP as_of 2026-06-30 by DUE_DATE vs DOC_DATE:
    //   DUE_DATE (2026-05-15, age 46d) -> 31_60: 44,000
    //   DOC_DATE (2026-04-15, age 76d) -> 61_90: 44,000
    const apDue = await httpGet(
      `/v1/reports/aging?party_kind=SUPPLIER&basis=DUE_DATE&as_of_date=2026-06-30&party_id=${apAgingSuppId}`,
      keyA,
    );
    expect(apDue.status).toBe(200);
    expect(apDue.body.totals).toMatchObject({
      '31_60': 44_000,
      '61_90': 0,
      total_open_agorot: 44_000,
    });

    const apDoc = await httpGet(
      `/v1/reports/aging?party_kind=SUPPLIER&basis=DOC_DATE&as_of_date=2026-06-30&party_id=${apAgingSuppId}`,
      keyA,
    );
    expect(apDoc.status).toBe(200);
    expect(apDoc.body.totals).toMatchObject({
      '31_60': 0,
      '61_90': 44_000,
      total_open_agorot: 44_000,
    });
  });

  it('GET /v1/reports/unverified-vat-ids detects unverified/missing/unregistered VAT IDs and enforces tenant isolation', async () => {
    const resA = await httpGet('/v1/reports/unverified-vat-ids', keyA);
    expect(resA.status).toBe(200);
    expect(resA.body.report_code).toBe('UNVERIFIED_VAT_IDS');
    const rowsA = resA.body.rows as Array<Record<string, unknown>>;

    expect(rowsA.find((r) => r.party_id === unverifiedCustId)).toMatchObject({
      party_kind: 'CUSTOMER',
      unverified_tax_no: '123456789',
      issue_code: 'UNVERIFIED_LEGACY_VAT_ID',
    });
    expect(rowsA.find((r) => r.party_id === missingVatCustId)).toMatchObject({
      party_kind: 'CUSTOMER',
      vat_id: null,
      issue_code: 'MISSING_VAT_ID',
    });
    expect(rowsA.find((r) => r.party_id === unregisteredSuppId)).toMatchObject({
      party_kind: 'SUPPLIER',
      vat_registration_status: 'UNREGISTERED',
      issue_code: 'UNREGISTERED_SUPPLIER',
    });

    // Valid B2B customers/suppliers must NOT appear
    expect(rowsA.find((r) => r.party_id === A.customers.b2b1)).toBeUndefined();
    expect(rowsA.find((r) => r.party_id === secondCustomerId)).toBeUndefined();
    expect(rowsA.find((r) => r.party_id === apAgingSuppId)).toBeUndefined();

    // Filter by party_kind=SUPPLIER
    const suppOnly = await httpGet('/v1/reports/unverified-vat-ids?party_kind=SUPPLIER', keyA);
    expect(suppOnly.status).toBe(200);
    const suppRows = suppOnly.body.rows as Array<Record<string, unknown>>;
    expect(suppRows.every((r) => r.party_kind === 'SUPPLIER')).toBe(true);
    expect(suppRows.some((r) => r.party_id === unregisteredSuppId)).toBe(true);

    // Tenant B isolation: sees ZERO rows from tenant A
    const resB = await httpGet('/v1/reports/unverified-vat-ids', keyB);
    expect(resB.status).toBe(200);
    const rowsB = resB.body.rows as Array<Record<string, unknown>>;
    const leaked = rowsB.filter((r) =>
      [unverifiedCustId, missingVatCustId, unregisteredSuppId].includes(r.party_id as string),
    );
    expect(leaked).toEqual([]);
  });
});
