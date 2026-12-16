// WP-18 (`crm-pack`) Integration Tests:
// - Schema & security gates: ENABLE + FORCE RLS + p_tenant_iso on every `crm` table;
//   zero Core->Pack FKs or triggers from `ledger` to `crm`;
//   every `CRM_PACK_OPERATIONS` proc owned by `il_erp_guard`, SECURITY DEFINER, pinned search_path, not PUBLIC.
// - Territories, customer profiles, contacts (primary switch), activities, tasks (DONE sets completed_at),
//   collection cases (`CS-000001`, `CS-000002`), and payment promises with exact integer BIGINT agorot.
// - Strict cross-tenant isolation across all CRM endpoints (reads & writes).
// - Console `GET /crm` returns HTTP 200 with active contacts, open tasks, and collection cases/promises.
import { randomUUID } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createConsoleServer } from '../../apps/console/src/server.js';
import { CRM_PACK_MODULE, CRM_PACK_OPERATIONS } from '../../src/layer5/crm-pack-routes.js';
import { mcpToolViolations } from '../../src/layer5/mcp-blocklist.js';
import type { Operation } from '../../src/layer5/operations.js';
import { createRestServer } from '../../src/layer5/rest.js';
import { ROUTE_MODULES } from '../../src/layer5/route-modules.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import { adminTx } from '../ring4/pack-a-harness.js';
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

const DB = `il_erp_wp18_${randomUUID().slice(0, 8)}`;
let A: L5Fixture;
let B: L5Fixture;
let pool: Pool;
let restServer: Server;
let consoleServer: Server;
let baseUrl = '';
let consoleUrl = '';

describe('WP-18: CRM Pack (territories, profiles, contacts, activities, tasks, collections & console)', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedL5Tenant(DB, {
      env: 'SANDBOX',
      vatId: '510001811',
      deductionsFileNo: '910001817',
      legalName: 'חברת CRM א סינתטית בע"מ',
    });
    B = await seedL5Tenant(DB, {
      env: 'SANDBOX',
      vatId: '510001829',
      deductionsFileNo: '910001825',
      legalName: 'חברת CRM ב סינתטית בע"מ',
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

  // ------------------------------------------------------------------ 1. Schema isolation, RLS & proc contracts
  it('enforces ENABLE + FORCE RLS on all crm tables, zero Core->Pack FKs/triggers, and strict pg_proc contracts', async () => {
    const check = await adminTx(DB, A.tenantId, async (c) => {
      const rls = await c.query<{ relname: string; rls: boolean; force: boolean; pol: boolean }>(
        `SELECT cl.relname, cl.relrowsecurity rls, cl.relforcerowsecurity force,
                EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = cl.oid AND p.polname = 'p_tenant_iso') pol
           FROM pg_class cl
          WHERE cl.relnamespace = 'crm'::regnamespace AND cl.relkind = 'r'
          ORDER BY 1`,
      );
      const coreToPackFks = await c.query<{ conname: string }>(
        `SELECT con.conname
           FROM pg_constraint con
           JOIN pg_class src ON src.oid = con.conrelid
           JOIN pg_class dst ON dst.oid = con.confrelid
          WHERE con.contype = 'f'
            AND src.relnamespace = 'ledger'::regnamespace
            AND dst.relnamespace = 'crm'::regnamespace`,
      );
      const coreToPackTriggers = await c.query<{ tgname: string }>(
        `SELECT tg.tgname
           FROM pg_trigger tg
           JOIN pg_class cl ON cl.oid = tg.tgrelid
           JOIN pg_proc pr ON pr.oid = tg.tgfoid
          WHERE NOT tg.tgisinternal
            AND cl.relnamespace = 'ledger'::regnamespace
            AND pr.pronamespace = 'crm'::regnamespace`,
      );
      return { rls: rls.rows, coreToPackFks: coreToPackFks.rows, coreToPackTriggers: coreToPackTriggers.rows };
    });

    const expectedTables = [
      'collection_cases',
      'collection_promises',
      'crm_activities',
      'crm_contacts',
      'crm_customer_profiles',
      'crm_number_series',
      'crm_quote_lines',
      'crm_quotes',
      'crm_tasks',
      'leads',
      'opportunities',
      'sales_territories',
    ];
    expect(check.rls.map((r) => r.relname)).toEqual(expectedTables);
    for (const row of check.rls) {
      expect(row, row.relname).toMatchObject({ rls: true, force: true, pol: true });
    }
    expect(check.coreToPackFks).toEqual([]);
    expect(check.coreToPackTriggers).toEqual([]);

    const ops = Object.values(CRM_PACK_OPERATIONS) as Operation[];
    expect(ops.length).toBe(11);
    expect(ops.length).toBe(CRM_PACK_MODULE.routes.length);

    const readOps = new Set(['crm_contacts_list', 'crm_activities_list', 'crm_tasks_list', 'crm_collections_list']);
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
        t2Can: true,
        t3Can: true,
      });
      expect((r.rows[0]!.cfg ?? []).some((x) => x.startsWith('search_path=')), `${sig} search_path`).toBe(true);
    }
  });

  // ------------------------------------------------------------------ 2. End-to-end CRM workflow
  let territoryId = '';
  let contactId = '';
  let case1Id = '';
  let openTaskId = '';

  it('creates territory, customer profile, contacts, activities, tasks, collection cases (CS-000001) & promises in exact agorot', async () => {
    // 2a. Territory upsert
    const terrRes = await http(baseUrl, 'POST', '/v1/crm/territories', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        territory_code: 'NORTH-01',
        territory_name: 'אזור צפון',
        default_owner_user_id: A.ownerId,
      },
    });
    expect(terrRes.status, JSON.stringify(terrRes.body)).toBe(201);
    territoryId = terrRes.body.id as string;
    expect(terrRes.body.territory_code).toBe('NORTH-01');
    expect(terrRes.body.is_system_unassigned).toBe(false);

    // 2b. Customer profile upsert
    const profRes = await http(baseUrl, 'POST', '/v1/crm/customer-profiles', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        customer_id: A.customers.b2b1,
        primary_territory_id: territoryId,
        account_owner_user_id: A.ownerId,
        collection_owner_user_id: A.ownerId,
        customer_tier: 'VIP',
        preferred_channel: 'WHATSAPP',
        visit_cadence_days: 14,
        tags: ['vip', 'wholesale'],
      },
    });
    expect(profRes.status, JSON.stringify(profRes.body)).toBe(201);
    expect(profRes.body.primary_territory_id).toBe(territoryId);
    expect(profRes.body.customer_tier).toBe('VIP');
    expect(profRes.body.tags).toEqual(['vip', 'wholesale']);

    // 2c. Contacts upsert + primary promotion
    const c1Res = await http(baseUrl, 'POST', '/v1/crm/contacts', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        customer_id: A.customers.b2b1,
        contact_role: 'ACCOUNTING',
        full_name: 'דנה כהן',
        phone_e164: '+972501234567',
        whatsapp_e164: '+972501234567',
        email_norm: 'dana@synthetic-b2b.example',
        is_primary: true,
        is_billing_recipient: true,
      },
    });
    expect(c1Res.status, JSON.stringify(c1Res.body)).toBe(201);
    contactId = c1Res.body.id as string;
    expect(c1Res.body.territory_id).toBe(territoryId);
    expect(c1Res.body.is_primary).toBe(true);

    const contactsList = await http(baseUrl, 'GET', `/v1/crm/contacts?customer_id=${A.customers.b2b1}&is_active=true`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(contactsList.status).toBe(200);
    expect(contactsList.body.count).toBe(1);
    expect((contactsList.body.rows as Array<{ full_name: string }>)[0]!.full_name).toBe('דנה כהן');

    // 2d. Activity create + list
    const actRes = await http(baseUrl, 'POST', '/v1/crm/activities', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        customer_id: A.customers.b2b1,
        contact_id: contactId,
        activity_kind: 'COLLECTION_CALL',
        subject: 'שיחת גבייה ראשונה',
        body: 'הלקוחה אישרה העברה בנקאית בשבוע הבא',
      },
    });
    expect(actRes.status, JSON.stringify(actRes.body)).toBe(201);
    expect(actRes.body.created_by).toBe(A.ownerId);
    expect(actRes.body.activity_kind).toBe('COLLECTION_CALL');

    const actList = await http(baseUrl, 'GET', `/v1/crm/activities?customer_id=${A.customers.b2b1}`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(actList.status).toBe(200);
    expect(actList.body.count).toBe(1);

    // 2e. Collection case upsert (`CS-000001` & `CS-000002`)
    const case1Res = await http(baseUrl, 'POST', '/v1/crm/collections/cases', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        customer_id: A.customers.b2b1,
        trigger_reason: 'OVERDUE_INVOICE',
        priority: 'HIGH',
        opened_overdue_agorot: 125_450,
        current_overdue_agorot: 125_450,
        dunning_stage: 1,
      },
    });
    expect(case1Res.status, JSON.stringify(case1Res.body)).toBe(201);
    case1Id = case1Res.body.id as string;
    expect(case1Res.body.case_no).toBe('CS-000001');
    expect(case1Res.body.opened_overdue_agorot).toBe(125_450);
    expect(case1Res.body.current_overdue_agorot).toBe(125_450);
    expect(case1Res.body.status).toBe('OPEN');

    const case2Res = await http(baseUrl, 'POST', '/v1/crm/collections/cases', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        customer_id: A.customers.b2b2,
        trigger_reason: 'MANUAL',
        opened_overdue_agorot: 50_000,
      },
    });
    expect(case2Res.status, JSON.stringify(case2Res.body)).toBe(201);
    expect(case2Res.body.case_no).toBe('CS-000002');

    // 2f. Payment promise in exact integer agorot -> transitions case OPEN -> PROMISE_TO_PAY
    const promRes = await http(baseUrl, 'POST', '/v1/crm/collections/promises', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        collection_case_id: case1Id,
        promised_amount_agorot: 75_000,
        promised_date: '2026-07-15',
        expected_payment_method: 'BANK_TRANSFER',
        notes: 'תשלום ראשון מתוך שניים',
      },
    });
    expect(promRes.status, JSON.stringify(promRes.body)).toBe(201);
    expect(promRes.body.case_no).toBe('CS-000001');
    expect(promRes.body.promised_amount_agorot).toBe(75_000);
    expect(promRes.body.recorded_by).toBe(A.ownerId);
    expect(promRes.body.status).toBe('PENDING');

    const colList = await http(baseUrl, 'GET', `/v1/crm/collections?customer_id=${A.customers.b2b1}`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(colList.status).toBe(200);
    expect(colList.body.count).toBe(1);
    const listedCase = (colList.body.cases as Array<{
      case_no: string;
      status: string;
      current_overdue_agorot: number;
      promises: Array<{ promised_amount_agorot: number; status: string }>;
    }>)[0]!;
    expect(listedCase.case_no).toBe('CS-000001');
    expect(listedCase.status).toBe('PROMISE_TO_PAY');
    expect(listedCase.current_overdue_agorot).toBe(125_450);
    expect(listedCase.promises).toHaveLength(1);
    expect(listedCase.promises[0]!.promised_amount_agorot).toBe(75_000);

    // 2g. Tasks upsert (open task + completed task) & list
    const t1Res = await http(baseUrl, 'POST', '/v1/crm/tasks', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        customer_id: A.customers.b2b1,
        collection_case_id: case1Id,
        title: 'בדיקת העברה בנקאית מול דנה',
        priority: 'HIGH',
        due_date: '2026-07-16',
      },
    });
    expect(t1Res.status, JSON.stringify(t1Res.body)).toBe(201);
    openTaskId = t1Res.body.id as string;
    expect(t1Res.body.created_by).toBe(A.ownerId);
    expect(t1Res.body.status).toBe('OPEN');
    expect(t1Res.body.completed_at).toBeNull();

    const t2Res = await http(baseUrl, 'POST', '/v1/crm/tasks', {
      bearer: A.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        customer_id: A.customers.b2b1,
        title: 'שליחת כרטסת הנהלת חשבונות',
        status: 'DONE',
      },
    });
    expect(t2Res.status, JSON.stringify(t2Res.body)).toBe(201);
    expect(t2Res.body.completed_at).not.toBeNull();

    const taskList = await http(baseUrl, 'GET', `/v1/crm/tasks?status=OPEN`, {
      bearer: A.ownerIntegrationKey,
    });
    expect(taskList.status).toBe(200);
    expect(taskList.body.count).toBe(1);
    expect((taskList.body.rows as Array<{ id: string }>)[0]!.id).toBe(openTaskId);
  });

  // ------------------------------------------------------------------ 3. Strict Cross-Tenant Isolation
  it('enforces strict cross-tenant isolation across all CRM list and write endpoints', async () => {
    for (const path of ['/v1/crm/contacts', '/v1/crm/activities', '/v1/crm/tasks', '/v1/crm/collections']) {
      const res = await http(baseUrl, 'GET', path, { bearer: B.ownerIntegrationKey });
      expect(res.status, path).toBe(200);
      expect(res.body.count, path).toBe(0);
    }

    // Tenant B cannot attach a contact or promise to Tenant A's customer or collection case
    const crossContact = await http(baseUrl, 'POST', '/v1/crm/contacts', {
      bearer: B.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        customer_id: A.customers.b2b1,
        full_name: 'ניסיון חוצה דייר',
      },
    });
    expect(crossContact.status).toBe(404);

    const crossPromise = await http(baseUrl, 'POST', '/v1/crm/collections/promises', {
      bearer: B.ownerIntegrationKey,
      idem: randomUUID(),
      body: {
        collection_case_id: case1Id,
        promised_amount_agorot: 10_000,
        promised_date: '2026-07-20',
      },
    });
    expect(crossPromise.status).toBe(404);
  });

  // ------------------------------------------------------------------ 4. Console GET /crm
  it('Console GET /crm renders HTTP 200 with active contacts, open tasks, and collection cases/promises', async () => {
    const ownerSession = await createConsoleSession(DB, A, A.ownerId);
    const res = await fetch(`${consoleUrl}/crm`, {
      method: 'GET',
      headers: {
        cookie: ownerSession.cookie,
        'user-agent': UA,
      },
      redirect: 'manual',
    });
    const html = await res.text();
    expect(res.status, html).toBe(200);
    expect(html).toContain('href="/crm"');
    expect(html).toContain('CRM וגבייה');
    expect(html).toContain('דנה כהן');
    expect(html).toContain('בדיקת העברה בנקאית מול דנה');
    expect(html).toContain('CS-000001');
    expect(html).toContain('1,254.50');
    expect(html).toContain('750.00');
  });
});
