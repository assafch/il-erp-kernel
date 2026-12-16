// Layer 6 phase 2, lane S3 (0320): permission guards on the Ring 4 pack A and v1.4 regulatory functions.
// For each new permission code: one call by a holder that passes the guard, and one call by a non-holder that the guard
// refuses with L5403. One irreversible function is refused inside a break-glass session. 100% synthetic data; no network.
//
// The PG role of a call is only the mechanics (most S3 functions are granted to il_erp_tier3_post only). The guard
// decides on the request actor's tenant role, so a non-holder on il_erp_tier3_post stands for any custom role whose
// base tier reaches the function but which does not hold the code.
import { randomUUID } from 'node:crypto';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { LocalBreakGlassNotifier, openBreakGlass, StaticPrivacyOfficerResolver } from '../../src/layer6/c-security/break-glass.js';
import { sessions, type Sessions } from '../layer6-e/e-harness.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import { admin, type ConsoleSession, gatewayPool, type L6Tenant, seedL6Tenants, workerPool } from '../layer6/l6-harness.js';
import {
  appointPlatformOfficer, bgInput, enableS3Packs, guardOutcome, lightApprover, lightApproverSession, type Outcome,
  seedPlatformOperators,
} from './s3-harness.js';

const DB = 'il_erp_l6s3_guards_test';
const T3 = 'il_erp_tier3_post';
const T1 = 'il_erp_tier1_ro';

let S: L6Tenant;
let s: Sessions;
let la: ConsoleSession;
let pool: Pool;
let officer = '';

const U = () => randomUUID();

// The Ring 3 actor of the body (_r3_actor) is a TIER3_POST API key; a console session has none, so most bodies stop at
// R3_ACTOR_NOT_BOUND, the first body statement after the guard. Any body refusal proves the guard passed.
const R3_ACTOR = /^R3_ACTOR_NOT_BOUND: /;

/** the guard passed: the call succeeded (biz = null), or the body refused with the expected business error */
function passed(o: Outcome, biz: RegExp | null): void {
  if (biz === null) {
    expect(o, JSON.stringify(o)).toEqual({ kind: 'OK' });
    return;
  }
  expect(o.kind, JSON.stringify(o)).toBe('BUSINESS');
  expect((o as { message: string }).message).toMatch(biz);
}
function denied(o: Outcome, code: string): void {
  expect(o.kind, JSON.stringify(o)).toBe('DENIED');
  expect((o as { message: string }).message).toMatch(/^PERMISSION_DENIED: /);
  expect((o as { message: string }).message).toContain(code);
}

interface Case {
  code: string;
  fn: string;
  sql: string;
  args: () => unknown[];
  allow: () => [ConsoleSession, string];
  biz: RegExp | null;
  deny: () => [ConsoleSession, string];
}

const CASES: Case[] = [
  { code: 'inventory.manage_settings', fn: 'update_pack_settings',
    sql: `SELECT ledger.update_pack_settings($1, 'PACK_INVENTORY_COMMERCE', '{}'::jsonb, $2)`, args: () => [S.tenantId, U()],
    allow: () => [s.owner, T3], biz: R3_ACTOR, deny: () => [s.operator, T3] },
  { code: 'inventory.post_stock', fn: 'post_stock_count',
    sql: `SELECT ledger.post_stock_count($1, $2, NULL)`, args: () => [S.tenantId, U()],
    allow: () => [s.bookkeeper, T3], biz: R3_ACTOR, deny: () => [s.operator, T3] },
  { code: 'inventory.post_valuation', fn: 'post_inventory_nrv_writedown',
    sql: `SELECT ledger.post_inventory_nrv_writedown($1, $2, 'NON_BONDED', DATE '2026-06-30', 0, 'synthetic', NULL, NULL)`,
    args: () => [S.tenantId, U()], allow: () => [s.owner, T3], biz: R3_ACTOR, deny: () => [s.operator, T3] },
  { code: 'pricing.read', fn: 'resolve_item_price',
    sql: `SELECT * FROM ledger.resolve_item_price($1, NULL, $2, DATE '2026-06-30')`, args: () => [S.tenantId, U()],
    allow: () => [s.readonly, T1], biz: /^PRICE_ITEM_UNKNOWN: /, deny: () => [la, T1] },
  { code: 'sales.blanket_orders', fn: 'expire_blanket_orders',
    sql: `SELECT ledger.expire_blanket_orders($1, DATE '2026-06-30')`, args: () => [S.tenantId],
    allow: () => [s.operator, T3], biz: R3_ACTOR, deny: () => [s.readonly, T3] },
  { code: 'sales.rma', fn: 'advance_rma_status',
    sql: `SELECT ledger.advance_rma_status($1, $2, 'CLOSED')`, args: () => [S.tenantId, U()],
    allow: () => [s.operator, T3], biz: R3_ACTOR, deny: () => [s.readonly, T3] },
  { code: 'consumer.manage', fn: 'r4_record_consumer_price',
    sql: `SELECT ledger.r4_record_consumer_price($1, $2::jsonb)`,
    args: () => [S.tenantId, JSON.stringify({ item_id: U(), price_list_id: U(), price_kind: 'REGULAR', price_inc_vat_agorot: 1990,
      effective_from: '2026-06-01T00:00:00Z' })],
    allow: () => [s.operator, T3], biz: R3_ACTOR, deny: () => [s.readonly, T3] },
  { code: 'packaging.manage', fn: 'r4_set_tamir_profile',
    sql: `SELECT ledger.r4_set_tamir_profile($1, $2::jsonb)`,
    args: () => [S.tenantId, JSON.stringify({ reporting_year: 2026, first_reporting_year: 2026, household_method: 'DETAILED',
      local_turnover_agorot: 100000000 })],
    allow: () => [s.operator, T3], biz: R3_ACTOR, deny: () => [s.readonly, T3] },
  { code: 'packaging.file', fn: 'r4_advance_tamir_filing',
    sql: `SELECT ledger.r4_advance_tamir_filing($1, $2, 'SUBMITTED', '{}'::jsonb)`, args: () => [S.tenantId, U()],
    allow: () => [s.owner, T3], biz: R3_ACTOR, deny: () => [s.operator, T3] },
  { code: 'standards.read', fn: 'r4_standards_audit_manifest',
    sql: `SELECT ledger.r4_standards_audit_manifest($1, $2, NULL, DATE '2026-01-01', DATE '2026-06-30')`, args: () => [S.tenantId, U()],
    allow: () => [s.readonly, T3], biz: /^STANDARDS_AUDIT_PACKAGE_INCOMPLETE: /, deny: () => [la, T3] },
  { code: 'importer.manage', fn: 'r4_revoke_importer_authorization',
    sql: `SELECT ledger.r4_revoke_importer_authorization($1, $2, 'synthetic revocation')`, args: () => [S.tenantId, U()],
    allow: () => [s.bookkeeper, T3], biz: R3_ACTOR, deny: () => [s.operator, T3] },
  { code: 'payroll.manage', fn: 'r4_seed_payroll_import_templates',
    sql: `SELECT ledger.r4_seed_payroll_import_templates($1)`, args: () => [S.tenantId],
    allow: () => [s.owner, T3], biz: null, deny: () => [s.operator, T3] },
];

describe('Layer 6 phase 2 lane S3 - Ring 4 pack A + v1.4 regulatory guards (0320)', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    ({ sandbox: S } = await seedL6Tenants(DB));
    s = await sessions(DB, S);
    pool = gatewayPool(DB, 6);
    await enableS3Packs(DB, S);
    la = await lightApproverSession(DB, S, await lightApprover(DB, pool, S, s.owner, s.bookkeeper));
    await seedPlatformOperators(DB, 2);
    officer = await appointPlatformOfficer(DB);
  }, 300_000);

  afterAll(async () => {
    await pool?.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  it('the 12 new codes are in the catalog with domain_ring 4 and reach the system roles through the tier lattice', async () => {
    const rows = await admin(DB, async (c) => (await c.query<{ permission_code: string; domain_ring: number }>(
      `SELECT permission_code, domain_ring FROM ledger.permission_catalog WHERE permission_code = ANY ($1) ORDER BY 1`,
      [CASES.map((x) => x.code)])).rows);
    expect(rows.map((r) => r.permission_code)).toEqual([...CASES.map((x) => x.code)].sort());
    expect(new Set(rows.map((r) => r.domain_ring))).toEqual(new Set([4]));
    const grants = await admin(DB, async (c) => (await c.query<{ role_code: string; n: number }>(
      `SELECT r.role_code, count(*)::int n FROM ledger.tenant_role_permissions p
         JOIN ledger.tenant_roles r ON r.tenant_id = p.tenant_id AND r.id = p.tenant_role_id
        WHERE p.tenant_id = $1 AND p.permission_code = ANY ($2) GROUP BY 1 ORDER BY 1`, [S.tenantId, CASES.map((x) => x.code)])).rows);
    expect(grants).toEqual(expect.arrayContaining([{ role_code: 'OWNER', n: 12 }, { role_code: 'OPERATOR', n: 6 },
      { role_code: 'READONLY', n: 2 }]));
    expect(grants.find((g) => g.role_code === 'LIGHT_APPROVER')).toBeUndefined();
  });

  for (const k of CASES) {
    it(`${k.code}: a holder passes the guard of ${k.fn}`, async () => {
      const [ses, role] = k.allow();
      passed(await guardOutcome(pool, ses, role, k.sql, k.args()), k.biz);
    });
    it(`${k.code}: a non-holder is refused by the guard of ${k.fn} (L5403)`, async () => {
      const [ses, role] = k.deny();
      denied(await guardOutcome(pool, ses, role, k.sql, k.args()), k.code);
    });
  }

  it('payroll.manage: the OWNER seeds the built-in payroll import templates end to end', async () => {
    const o = await guardOutcome(pool, s.owner, T3, `SELECT ledger.r4_seed_payroll_import_templates($1) n`, [S.tenantId]);
    expect(o).toEqual({ kind: 'OK' });
  });

  it('reused codes: inventory.read (trace_serial), payroll.read (reconcile), docs.finalize_invoice (finalize_document)', async () => {
    passed(await guardOutcome(pool, s.readonly, T1, `SELECT * FROM ledger.trace_serial($1, $2, 'SN-0001')`, [S.tenantId, U()]), null);
    denied(await guardOutcome(pool, la, T1, `SELECT * FROM ledger.trace_serial($1, $2, 'SN-0001')`, [S.tenantId, U()]), 'inventory.read');
    passed(await guardOutcome(pool, s.bookkeeper, T3, `SELECT * FROM ledger.reconcile_payroll_statutory_due_dates($1, 2026, 6)`, [S.tenantId]),
      /^R3_CALENDAR_MISSING: /);
    denied(await guardOutcome(pool, s.operator, T3, `SELECT * FROM ledger.reconcile_payroll_statutory_due_dates($1, 2026, 6)`, [S.tenantId]),
      'payroll.read');
    passed(await guardOutcome(pool, s.owner, T3, `SELECT * FROM ledger.finalize_document($1, $2, $3)`, [S.tenantId, U(), S.ownerId]),
      /^Document [0-9a-f-]{36} not found$/);
    denied(await guardOutcome(pool, s.operator, T3, `SELECT * FROM ledger.finalize_document($1, $2, $3)`, [S.tenantId, U(), S.operatorId]),
      'docs.finalize_invoice');
  });

  // Every guarded S3 function (found by its 0320 marker) refuses a LIGHT_APPROVER, who holds none of the S3 codes.
  // The guard is the first statement, so no DECLARE initializer or argument check may raise before it.
  it('all 49 guarded functions refuse a LIGHT_APPROVER with L5403 before any body statement', async () => {
    const fns = await admin(DB, async (c) => (await c.query<{ proname: string; call: string; role: string; setof: boolean }>(
      `SELECT p.proname,
              format('ledger.%I(%s)', p.proname, string_agg(
                CASE WHEN a.n = 'p_tenant_id' THEN '$1::uuid'
                     WHEN a.t = 'uuid'::regtype THEN 'gen_random_uuid()'
                     ELSE format('NULL::%s', format_type(a.t, NULL)) END, ', ' ORDER BY a.ord)) AS call,
              CASE WHEN has_function_privilege('il_erp_tier3_post', p.oid, 'EXECUTE') THEN 'il_erp_tier3_post'
                   WHEN has_function_privilege('il_erp_tier2_issue', p.oid, 'EXECUTE') THEN 'il_erp_tier2_issue'
                   ELSE 'il_erp_tier1_ro' END AS role,
              p.proretset AS setof
         FROM pg_proc p JOIN pg_namespace ns ON ns.oid = p.pronamespace
         CROSS JOIN LATERAL unnest(p.proargtypes::oid[], p.proargnames[1:p.pronargs]) WITH ORDINALITY a(t, n, ord)
        WHERE ns.nspname = 'ledger' AND p.prosrc LIKE '%L6 S3 (0320)%'
        GROUP BY p.oid, p.proname ORDER BY 1`)).rows);
    expect(fns).toHaveLength(49);
    const bad: string[] = [];
    for (const f of fns) {
      const sql = f.setof ? `SELECT * FROM ${f.call}` : `SELECT ${f.call}`;
      const o = await guardOutcome(pool, la, f.role, sql, f.call.includes('$1') ? [S.tenantId] : []);
      const m = (o as { message?: string }).message ?? '';
      if (o.kind !== 'DENIED' || !/^PERMISSION_DENIED: /.test(m)) bad.push(`${f.proname}: ${JSON.stringify(o)}`);
    }
    expect(bad).toEqual([]);
  });

  it('INTERNAL helpers stay unguarded: require_tenant / pack_enabled answer a LIGHT_APPROVER caller', async () => {
    const o = await guardOutcome(pool, la, T1, `SELECT ledger.pack_enabled($1, 'PACK_INVENTORY_COMMERCE')`, [S.tenantId]);
    expect(o).toEqual({ kind: 'OK' });
  });

  it('IRREVERSIBLE inside a break-glass session: enable_pack is refused by the break-glass block before any permission check', async () => {
    const wp = workerPool(DB, 2);
    const g = await openBreakGlass(wp, bgInput(S), {
      notifier: new LocalBreakGlassNotifier(), privacyOfficers: new StaticPrivacyOfficerResolver(new Map([[S.tenantId, officer]])),
    }).finally(() => wp.end());
    // the superuser passes every grant and the (no-actor) permission branch, so only the break-glass block can refuse
    const e = await admin(DB, async (a) => {
      await a.query('BEGIN');
      try {
        await a.query('SELECT * FROM ledger.sec_begin_break_glass_session($1, $2, $3::inet)', [g.sessionToken, U(), '198.51.100.20']);
        await a.query(`SELECT ledger.enable_pack($1, 'PACK_FIXED_ASSETS', '{}'::jsonb, $2)`, [S.tenantId, U()]);
        return null;
      } catch (err) {
        return err as { code?: string; message: string };
      } finally {
        await a.query('ROLLBACK');
      }
    });
    expect(e?.code).toBe('42501');
    expect(e?.message).toMatch(/^BREAK_GLASS_IRREVERSIBLE_BLOCKED: ENABLE_PACK /);
  });
});
