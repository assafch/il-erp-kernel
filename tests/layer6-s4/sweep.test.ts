// Layer 6 phase 2, lane S4: permission guards on Ring 4 packs B / C / D and v14 reg17 / reg18 (0330-0334).
// Every guarded S4 function is called through a real gateway request (begin_request, API key, REST):
//   - allowed: the OWNER passes the guard (the call then fails or succeeds on its own rules, never on a permission),
//   - refused: a custom TIER3_POST role that holds only ledger.read gets L5403 PERMISSION_DENIED for the exact code,
//     before any other check of the function runs (the guard is the first statement).
// Plus: the catalog lattice for the system roles, the approver rows (0240) and break-glass refusal of irreversible calls.
// 100% synthetic data; no network.
import { randomBytes, randomUUID } from 'node:crypto';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { RBAC_MODULE } from '../../src/layer6/b-rbac/routes.js';
import {
  LocalBreakGlassNotifier, openBreakGlass, StaticPrivacyOfficerResolver,
} from '../../src/layer6/c-security/break-glass.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import {
  admin, call, type ConsoleSession, consoleCred, consoleSession, createApiKey, createUser, gatewayPool, type L6Key, type L6Tenant, workerPool,
  mintToken, rawInRequest, seedL6Tenants,
} from '../layer6/l6-harness.js';

const DB = 'il_erp_l6s4_sweep_test';
const OPS = RBAC_MODULE.operations;

let S: L6Tenant;
let L: L6Tenant;
let pool: Pool;
let clerkId: string;
let clerkKey: L6Key;

type Refusal = { code?: string; message: string };
const outcome = async (p: Promise<unknown>): Promise<Refusal | null> => {
  try {
    await p;
    return null;
  } catch (e) {
    return e as Refusal;
  }
};

/** one statement inside a gateway request for `key` (REST, il_erp_tier3_post); always rolled back */
const inRequest = (key: L6Key, sql: string, params: unknown[]) =>
  rawInRequest(pool, { kind: 'API_KEY', key }, 'REST', 'il_erp_tier3_post', (c) => c.query(sql, params));

// ---------------------------------------------------------------------------------------------- the 43 guarded calls
// $1 is always the tenant id; every other $n is a fresh random uuid (the guard runs before any lookup).
interface Case { fn: string; code: string; sql: string; irreversible: boolean }
const C = (fn: string, code: string, args: string, irreversible = false, from = 'SELECT ledger.'): Case =>
  ({ fn, code, sql: `${from}${fn}(${args})`, irreversible });
const CASES: Case[] = [
  // pack B
  C('calc_customs_duty', 'customs.read', `$1,'8471.30','GENERAL','2026-06-01',100000,10000`, false, 'SELECT * FROM ledger.'),
  C('post_estimated_landed_cost', 'import.post_landed_cost', `$1,$2,$3,'2026-06-30'`, true),
  C('post_supplementary_import_cost', 'import.post_landed_cost', `$1,$2,$3,'2026-06-30'`, true),
  C('close_import_case_landed_cost', 'import.post_landed_cost', `$1,$2,$3,'2026-06-30'`, true),
  C('release_from_bonded_warehouse', 'customs.release_bonded', `$1,$2,$3`, true),
  C('post_import_vat_declaration', 'customs.post_declaration', `$1,$2,$3,'2026-06-30'`, true),
  C('post_broker_import_settlement', 'customs.post_declaration', `$1,$2,$3,$4,'2026-06-30'`, true),
  // pack C
  C('read_form_1342_fixed_assets', 'assets.read', `$1,2026`, false, 'SELECT * FROM ledger.'),
  C('preview_depreciation_run', 'assets.manage', `$1,$2`),
  C('activate_fixed_asset', 'assets.post', `$1,$2,$3`, true),
  C('dispose_fixed_asset', 'assets.post', `$1,$2,'2026-06-30',0,NULL,NULL,$3`, true),
  C('post_depreciation_run', 'assets.post', `$1,$2,$3`, true),
  C('reverse_depreciation_run', 'assets.post', `$1,$2,$3`, true),
  // pack D + tax advance
  C('create_budget', 'finance.budget_manage', `$1,'S4B1','תקציב סינתטי',$2,1::smallint`),
  C('set_budget_line', 'finance.budget_manage', `$1,$2,$3,$4,NULL,100`),
  C('approve_budget', 'finance.budget_approve', `$1,$2`, true),
  C('read_budget_vs_actual', 'finance.budget_read', `$1,$2`, false, 'SELECT * FROM ledger.'),
  C('post_deferral_line', 'finance.deferrals_post', `$1,$2,$3`, true),
  C('cancel_deferral_schedule', 'finance.deferrals_post', `$1,$2,'ACCELERATE_TO_PNL','2026-06-30',NULL,$3`, true),
  C('post_loan_installment', 'finance.loans_post', `$1,$2,'2026-06-30',100,0,0,0,NULL,NULL,$3`, true),
  C('match_loan_installment_bank_line', 'finance.loans', `$1,$2,$3`, true),
  C('match_loan_drawdown_bank_line', 'finance.loans', `$1,$2,$3`, true),
  C('post_loan_current_portion_reclass', 'finance.loans', `$1,$2`, true, 'SELECT * FROM ledger.'),
  C('set_payroll_batch_lines', 'finance.payroll_edit', `$1,$2,'[]'::jsonb`),
  C('post_payroll_batch', 'finance.payroll_post', `$1,$2,$3`, true),
  C('reverse_payroll_batch', 'finance.payroll_post', `$1,$2,$3`, true),
  C('pay_payroll_wages', 'finance.payroll_post', `$1,$2,$3`, true),
  C('post_tax_advance_accrual', 'finance.tax_advance_post', `$1,'202606',0,NULL`, true),
  // reg17
  C('r4_check_chemical_label_render', 'chemicals.read', `$1,$2`),
  C('r4_check_chemical_release', 'chemicals.read', `$1,$2`),
  C('check_poison_permit_headroom', 'chemicals.read', `$1,$2,1`),
  { fn: 'v_annual_hazardous_waste_report', code: 'chemicals.read', irreversible: false,
    sql: `SELECT * FROM ledger.v_annual_hazardous_waste_report(2026) WHERE $1::uuid IS NOT NULL` },
  C('r4_post_poison_ledger_for_document', 'chemicals.manage', `$1,$2`),
  C('r4_register_sds_version', 'chemicals.manage', `$1,jsonb_build_object('item_id',$2::text,'version_no','1','language','he')`),
  C('r4_verify_sds_hebrew_label', 'chemicals.manage', `$1,$2`),
  C('r4_hazwaste_filing_action', 'chemicals.hazwaste_file', `$1,2026,'VALIDATE'`),
  // reg18
  C('allocate_fefo_lots', 'inventory.read', `$1,$2,$3,10000,'2026-06-01'`, false, 'SELECT * FROM ledger.'),
  C('r4_check_cosmetic_compliance', 'quality.read', `$1,$2,'2026-06-01'`),
  C('r4_record_incoming_qc', 'quality.manage', `$1,$2,$3,'PASS'`),
  C('r4_record_recall_return', 'quality.manage', `$1,$2,$3,10000,$4`),
  C('r4_update_recall_notification', 'quality.manage', `$1,$2,'NOTIFIED'`),
  C('execute_recall_drill', 'quality.recall_execute', `$1,ARRAY[$2]::uuid[],'DRY_RUN','תרגיל סינתטי',$3`),
  C('close_recall_event', 'quality.recall_close', `$1,$2,$3`, true),
];
const params = (sql: string, tenantId: string): unknown[] => {
  const n = Math.max(...[...sql.matchAll(/\$(\d+)/g)].map((m) => Number(m[1])));
  return [tenantId, ...Array.from({ length: n - 1 }, () => randomUUID())];
};

/** the 21 codes 0330 adds, with the tiers they allow */
const NEW_CODES: Record<string, 'ALL' | 'T3'> = {
  'customs.read': 'ALL', 'import.post_landed_cost': 'T3', 'customs.release_bonded': 'T3', 'customs.post_declaration': 'T3',
  'assets.read': 'ALL', 'assets.post': 'T3', 'finance.budget_read': 'ALL', 'finance.budget_manage': 'T3',
  'finance.budget_approve': 'T3', 'finance.deferrals_post': 'T3', 'finance.loans_post': 'T3', 'finance.payroll_edit': 'T3',
  'finance.payroll_post': 'T3', 'finance.tax_advance_post': 'T3', 'chemicals.read': 'ALL', 'chemicals.manage': 'T3',
  'chemicals.hazwaste_file': 'T3', 'quality.read': 'ALL', 'quality.manage': 'T3', 'quality.recall_execute': 'T3',
  'quality.recall_close': 'T3',
};

// ---------------------------------------------------------------------------------------------- IAM fixture
async function iamChange(requester: ConsoleSession, approver: ConsoleSession, input: Record<string, unknown>) {
  const pv = (await call(pool, consoleCred(requester), 'CONSOLE', OPS.iam_change_set_preview!, input)).body as Record<string, string>;
  const tok = await mintToken(pool, approver, pv.preview_id!);
  return (await call(pool, consoleCred(requester), 'CONSOLE', OPS.iam_change_set_commit!, {
    change_request_id: pv.change_request_id, approval_token_id: tok,
  })).body as Record<string, unknown>;
}
const roleId = async (t: L6Tenant, code: string) => admin(DB, async (c) =>
  (await c.query<{ id: string }>(`SELECT id FROM ledger.tenant_roles WHERE tenant_id = $1 AND role_code = $2`, [t.tenantId, code])).rows[0]!.id);
const allowed = (t: L6Tenant, user: string, code: string) => admin(DB, async (c) =>
  (await c.query<{ ok: boolean }>(`SELECT ledger.has_permission($1, $2, $3, '{}'::jsonb) ok`, [t.tenantId, user, code])).rows[0]!.ok);

describe('Layer 6 phase 2 lane S4 - guards on Ring 4 packs B / C / D and v14 reg17 / reg18', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    ({ sandbox: S, live: L } = await seedL6Tenants(DB));
    pool = gatewayPool(DB, 6);
    // a custom TIER3_POST role that holds ledger.read only, assigned to a fresh BOOKKEEPER-class user (real IAM path)
    const owner = await consoleSession(DB, S, S.ownerId, { stepup: true });
    const bk = await consoleSession(DB, S, S.approverId, { stepup: true });
    await iamChange(bk, owner, { request_kind: 'ROLE_CREATE', spec: {
      role_code: 'S4_CLERK', role_name: 'פקיד סינתטי', base_pg_tier: 'TIER3_POST', legacy_role_class: 'BOOKKEEPER',
      scope_branch_mode: 'ALL', scope_warehouse_mode: 'ALL', permissions: ['ledger.read'] } });
    clerkId = await createUser(DB, S, 'BOOKKEEPER', 's4clerk');
    await iamChange(bk, owner, { request_kind: 'USER_ROLE_CHANGE', target_role_id: await roleId(S, 'S4_CLERK'),
      beneficiary_user_id: clerkId, spec: {} });
    clerkKey = await createApiKey(DB, { tenantId: S.tenantId, env: S.env }, clerkId, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' });
  }, 300_000);

  afterAll(async () => {
    await pool?.end();
    await dropTestDatabase(DB);
  });

  it('covers 43 guarded functions with 21 new codes (+ assets.manage, finance.loans, inventory.read)', () => {
    expect(new Set(CASES.map((x) => x.fn)).size).toBe(43);
    expect(Object.keys(NEW_CODES)).toHaveLength(21);
    for (const code of Object.keys(NEW_CODES)) expect(CASES.some((x) => x.code === code), code).toBe(true);
  });

  it('every guarded function: the OWNER passes the guard; a TIER3_POST role without the code is refused first (L5403)', async () => {
    for (const k of CASES) {
      const ok = await outcome(inRequest(S.keys.integration, k.sql, params(k.sql, S.tenantId)));
      expect(ok?.message ?? 'OK', `${k.fn} (owner)`).not.toMatch(/^(PERMISSION_DENIED|SCOPE_DENIED|REQUEST_CONTEXT_REQUIRED|L6_GUARD|BREAK_GLASS)/);
      const no = await outcome(inRequest(clerkKey, k.sql, params(k.sql, S.tenantId)));
      expect(no, `${k.fn} (clerk)`).not.toBeNull();
      expect(no!.code, `${k.fn} (clerk)`).toBe('L5403');
      expect(no!.message, `${k.fn} (clerk)`).toBe(`PERMISSION_DENIED: role S4_CLERK does not hold ${k.code}`);
    }
  });

  it('r4_hazwaste_filing_action: SUBMIT is guarded as an irreversible statutory filing, VALIDATE as a write', async () => {
    const sql = `SELECT ledger.r4_hazwaste_filing_action($1,2026,'SUBMIT','RCPT-SYN-1',repeat('ab',32))`;
    const no = await outcome(inRequest(clerkKey, sql, [S.tenantId]));
    expect([no?.code, no?.message]).toEqual(['L5403', 'PERMISSION_DENIED: role S4_CLERK does not hold chemicals.hazwaste_file']);
    const ok = await outcome(inRequest(S.keys.integration, sql, [S.tenantId]));
    expect(ok?.message ?? 'OK').not.toMatch(/^PERMISSION_DENIED/);
  });

  it('cross-tenant: the guard uses the request tenant, never p_tenant_id, and passes no lookup (only the caller\'s own arguments)', async () => {
    // a SANDBOX key passes the LIVE tenant id: the guard judges the SANDBOX role and its message carries nothing of the LIVE tenant
    for (const k of CASES) {
      const no = await outcome(inRequest(clerkKey, k.sql, params(k.sql, L.tenantId)));
      expect([no?.code, no?.message], k.fn).toEqual(['L5403', `PERMISSION_DENIED: role S4_CLERK does not hold ${k.code}`]);
    }
    // the S4 guard calls take no subquery as a scope argument, so nothing is read by p_tenant_id before the body's tenant check
    const defs = await admin(DB, async (c) => (await c.query<{ src: string }>(
      `SELECT prosrc src FROM pg_proc WHERE pronamespace = 'ledger'::regnamespace AND proname = ANY ($1)`,
      [CASES.map((x) => x.fn)])).rows);
    expect(defs).toHaveLength(43);
    for (const d of defs) for (const g of d.src.match(/l6_guard(_irreversible)?\([^;]*\);/g) ?? []) expect(g).not.toMatch(/SELECT/i);
  });

  it('allocate_fefo_lots passes the warehouse to the ABAC scope (a NULL warehouse is never in scope)', async () => {
    const no = await outcome(inRequest(S.keys.integration, `SELECT * FROM ledger.allocate_fefo_lots($1,$2,NULL,10000,'2026-06-01')`,
      [S.tenantId, randomUUID()]));
    expect([no?.code, no?.message]).toEqual(['L5403', 'SCOPE_DENIED: a NULL warehouse id is never in scope']);
  });

  it('system roles get the new codes through allowed_pg_tiers: OWNER / BOOKKEEPER all, OPERATOR / READONLY the read codes only', async () => {
    const readonlyId = await createUser(DB, S, 'READONLY', 's4ro');
    for (const [code, tiers] of Object.entries(NEW_CODES)) {
      expect(await allowed(S, S.ownerId, code), `OWNER ${code}`).toBe(true);
      expect(await allowed(S, S.approverId, code), `BOOKKEEPER ${code}`).toBe(true);
      expect(await allowed(S, S.operatorId, code), `OPERATOR ${code}`).toBe(tiers === 'ALL');
      expect(await allowed(S, readonlyId, code), `READONLY ${code}`).toBe(tiers === 'ALL');
      expect(await allowed(S, clerkId, code), `S4_CLERK ${code}`).toBe(false);
    }
  });

  it('approver rows (0240): an S4 action type is approved only by a holder of its code', async () => {
    // every action type the 21 new codes approve (read from the catalog, so a typo cannot hide), and each one is a token
    // literal that an S4 function consumes
    const rows = await admin(DB, async (c) => (await c.query<{ t: string; code: string }>(
      `SELECT t, permission_code code FROM ledger.permission_catalog, unnest(approves_action_types) t
        WHERE permission_code = ANY ($1) ORDER BY t`, [Object.keys(NEW_CODES)])).rows);
    expect(rows.map((r) => r.t)).toEqual([
      'ACTIVATE_FIXED_ASSET', 'CANCEL_DEFERRAL', 'CLOSE_IMPORT_CASE', 'CLOSE_RECALL_EVENT', 'DISPOSE_FIXED_ASSET',
      'POST_BROKER_IMPORT_SETTLEMENT', 'POST_DEFERRAL_LINE', 'POST_DEPRECIATION_RUN', 'POST_ESTIMATED_LANDED_COST', 'POST_IMPORT_VAT',
      'POST_LOAN_INSTALLMENT', 'POST_PAYROLL_BATCH', 'POST_SUPPLEMENTARY_IMPORT_COST', 'POST_TAX_ADVANCE_ACCRUAL',
      'RELEASE_BONDED_WAREHOUSE', 'REVERSE_DEPRECIATION_RUN', 'REVERSE_PAYROLL_BATCH']);
    const dup = await admin(DB, async (c) => (await c.query(
      `SELECT t FROM ledger.permission_catalog, unnest(approves_action_types) t GROUP BY t HAVING count(*) > 1`)).rows);
    expect(dup).toEqual([]);
    const types = Object.fromEntries(rows.map((r) => [r.t, r.code]));
    for (const [type, code] of Object.entries(types)) {
      const r = await admin(DB, async (c) => (await c.query<{ o: boolean; b: boolean; k: boolean; listed: boolean }>(
        `SELECT ledger._approval_approver_permitted($1,$2,$5) o, ledger._approval_approver_permitted($1,$3,$5) b,
                ledger._approval_approver_permitted($1,$4,$5) k,
                EXISTS (SELECT 1 FROM ledger.permission_catalog WHERE permission_code = $6 AND $5 = ANY (approves_action_types)) listed`,
        [S.tenantId, S.ownerId, S.approverId, clerkId, type, code])).rows[0]!);
      expect(r, type).toEqual({ o: true, b: true, k: false, listed: true });
    }
  });

  it('break-glass: every irreversible S4 call is refused inside a break-glass session; a read passes the guard', async () => {
    // platform operators + a platform privacy officer (fixture, as lane C)
    const ops = await admin(DB, async (c) => {
      await c.query(`INSERT INTO ledger.oidc_issuers (issuer, jwks_uri)
                     VALUES ('https://idp.synthetic.example', 'https://idp.synthetic.example/jwks') ON CONFLICT DO NOTHING`);
      const out: string[] = [];
      for (let i = 0; i < 2; i++) {
        const g = (await c.query<{ id: string }>(
          `INSERT INTO ledger.global_identities (oidc_issuer, oidc_subject, primary_email_norm, email_verified)
           VALUES ('https://idp.synthetic.example', $1, $2, true) RETURNING id`, [`op-${randomUUID()}`, `s4op${i}@synthetic.example`])).rows[0]!.id;
        out.push((await c.query<{ id: string }>(
          `INSERT INTO ledger.platform_operators (global_identity_id, operator_code, full_name, operator_role, hw_webauthn_credential_id,
                                                  hw_public_key_cose, hw_aaguid)
           VALUES ($1, $2, 'מפעיל סינתטי', 'PLATFORM_SECOPS', $3, $4, $5) RETURNING id`,
          [g, `OP-S4-${i}`, randomBytes(32), randomBytes(64), randomUUID()])).rows[0]!.id);
      }
      return out;
    });
    const officer = await admin(DB, async (c) => {
      await c.query('BEGIN');
      await c.query('SET LOCAL ROLE il_erp_security_officer');
      const r = (await c.query<{ r: { id: string } }>(
        `SELECT ledger.privacy_platform_officer_appoint('ממונה פלטפורמה סינתטי','dpo@platform.example','03-0000000','2026-01-01') r`)).rows[0]!.r.id;
      await c.query('COMMIT');
      return r;
    });
    const wp = workerPool(DB, 2);
    const g = await openBreakGlass(wp, {
      targetTenantId: L.tenantId, scopeKind: 'TENANT_EMERGENCY_WRITE', operatorId: ops[0]!, coApproverId: ops[1]!,
      operatorChallengeSha256: randomBytes(32), coApproverChallengeSha256: randomBytes(32), incidentTicketRef: 'SOC-TICKET-S4',
      justification: 'synthetic emergency: S4 break-glass refusal test', ttlMinutes: 15, clientIp: '198.51.100.20',
    }, { notifier: new LocalBreakGlassNotifier(), privacyOfficers: new StaticPrivacyOfficerResolver(new Map([[L.tenantId, officer]])) }).finally(() => wp.end());
    // the break-glass role has no EXECUTE on these functions, so the guard is probed from a superuser session that carries
    // the BREAK_GLASS request context (always rolled back), as lane C does for the statutory block
    const inBreakGlass = (sql: string, p: unknown[]) => admin(DB, async (a) => {
      await a.query('BEGIN');
      try {
        await a.query('SELECT * FROM ledger.sec_begin_break_glass_session($1, $2, $3::inet)', [g.sessionToken, randomUUID(), '198.51.100.20']);
        return await a.query(sql, p);
      } finally {
        await a.query('ROLLBACK');
      }
    });
    for (const k of CASES.filter((x) => x.irreversible)) {
      const e = await outcome(inBreakGlass(k.sql, params(k.sql, L.tenantId)));
      expect(e?.message, k.fn).toMatch(/^BREAK_GLASS_IRREVERSIBLE_BLOCKED: [A-Z_]+ is not allowed inside a break-glass session/);
    }
    const sub = await outcome(inBreakGlass(`SELECT ledger.r4_hazwaste_filing_action($1,2026,'SUBMIT','RCPT-SYN-1',repeat('ab',32))`, [L.tenantId]));
    expect(sub?.message).toMatch(/^BREAK_GLASS_IRREVERSIBLE_BLOCKED: HAZWASTE_SUBMIT/);
    const read = await outcome(inBreakGlass(`SELECT * FROM ledger.read_form_1342_fixed_assets($1, 2026)`, [L.tenantId]));
    expect(read?.message ?? 'OK').not.toMatch(/^(BREAK_GLASS|PERMISSION_DENIED)/);
  });
});
