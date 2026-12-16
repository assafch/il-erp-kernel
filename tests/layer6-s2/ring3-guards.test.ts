// Layer 6 phase 2, lane S2: permission guards on the Ring 3 functions (0310 catalog rows, 0311 guards).
// 100% synthetic data; no network. Classification table: SWEEP.md.
import { randomBytes, randomUUID } from 'node:crypto';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  LocalBreakGlassNotifier, openBreakGlass, StaticPrivacyOfficerResolver, withBreakGlassSession,
} from '../../src/layer6/c-security/break-glass.js';
import { RBAC_MODULE } from '../../src/layer6/b-rbac/routes.js';
import { type Ring3TenantFixture, seedRing3Tenant, withR3 } from '../ring3/db-harness.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import {
  admin, call, consoleCred, consoleSession, type ConsoleSession, createUser, gatewayPool, type L6Tenant, mintToken, workerPool,
  rawInRequest, seedL6Tenants,
} from '../layer6/l6-harness.js';
import { asRole } from '../layer6-a/l6a-harness.js';

const DB = 'il_erp_l6s2_ring3_guards_test';
const OPS = RBAC_MODULE.operations;

let A: Ring3TenantFixture;
let AT: L6Tenant;
let pool: Pool;
let owner: ConsoleSession;
let bk: ConsoleSession;          // BOOKKEEPER (system role, all TIER3_POST codes)
let op: ConsoleSession;          // OPERATOR (system role, TIER2_DRAFT codes only)
let ro: ConsoleSession;          // READONLY
let clerk: ConsoleSession;       // custom role S2_CLERK: recon.match + payments.approve_masav, payment-run cap 100 000 agorot
let clerkId = '';
let clerkS: ConsoleSession;      // the same custom role in another tenant (S), same cap

const NEW_CODES = ['payments.settle', 'payments.debit_approve', 'payments.bank_file', 'payments.override_payee_checks',
  'treasury.transfers', 'treasury.statutory', 'bank.checks', 'bank.feed_review', 'bank.accounts_link', 'recon.match',
  'recon.approve', 'cards.cycles', 'fx.revalue'];

const q = <T = Record<string, unknown>>(sql: string, args: unknown[] = []) =>
  admin(DB, async (c) => (await c.query(sql, args)).rows as T[]);

const refusal = async (p: Promise<unknown>): Promise<{ code?: string; message: string }> => {
  try {
    await p;
  } catch (e) {
    return e as { code?: string; message: string };
  }
  throw new Error('expected a refusal, the call succeeded');
};

/** One Ring 3 call inside a real console request; the PG role is tier 3 so EXECUTE never decides the outcome. */
const inReq = (s: ConsoleSession, sql: string, args: unknown[]) =>
  rawInRequest(pool, { kind: 'CONSOLE_SESSION', session: s }, 'CONSOLE', 'il_erp_tier3_post', (c) => c.query(sql, args));

/** lane B change set: BOOKKEEPER requests, OWNER approves, BOOKKEEPER commits */
async function iamChange(input: Record<string, unknown>, by: { bk: ConsoleSession; owner: ConsoleSession } = { bk, owner }) {
  const pv = (await call(pool, consoleCred(by.bk), 'CONSOLE', OPS.iam_change_set_preview!, input)).body as Record<string, string>;
  const tok = await mintToken(pool, by.owner, pv.preview_id!);
  return (await call(pool, consoleCred(by.bk), 'CONSOLE', OPS.iam_change_set_commit!, {
    change_request_id: pv.change_request_id, approval_token_id: tok })).body as Record<string, unknown>;
}

/** A DRAFT payment run with one item of `net` agorot (the Ring 3 tests build runs the same way: no builder function). */
async function draftRun(net: number): Promise<string> {
  return withR3(DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1, async (c) => {
    const run = (await c.query<{ id: string }>(
      `INSERT INTO ledger.payment_runs (tenant_id, rail, source_bank_account_id, payment_date, currency_code)
       VALUES ($1,'MASAV_IL',$2,'2026-03-10','ILS') RETURNING id`, [A.tenantId, A.bank.ils])).rows[0]!.id;
    await c.query(
      `INSERT INTO ledger.payment_run_items (tenant_id, payment_run_id, item_seq, masav_seq, supplier_id, wht_system1000_section_no,
         wht_deduction_type_code, wht_withheld_by, wht_base_mode, wht_basis, wht_rate_pct_applied, net_ex_vat_agorot, vat_agorot,
         gross_agorot, wht_agorot, net_payable_agorot, payee_reference_20)
       VALUES ($1,$2,1,1,$3,1,'01','PAYER','INC_VAT','GROSS',0,$4,0,$4,0,$4,$5)`,
      [A.tenantId, run, A.suppliers.local1, net, `0001${run.replace(/\D/g, '').slice(0, 12)}`]);
    return run;
  });
}

// one function per guard code; random ids: an allowed caller passes the guard and then hits the function's own checks
const U = () => randomUUID();
const CASES: Array<{ code: string; fn: string; sql: string; args: () => unknown[] }> = [
  { code: 'payments.settle', fn: 'settle_masav_debit_run', sql: 'SELECT ledger.settle_masav_debit_run($1,$2,$3)', args: () => [A.tenantId, U(), U()] },
  { code: 'payments.debit_approve', fn: 'approve_masav_debit_run', sql: 'SELECT ledger.approve_masav_debit_run($1,$2,$3)', args: () => [A.tenantId, U(), U()] },
  { code: 'payments.bank_file', fn: 'read_masav_debit_file_input', sql: `SELECT ledger.read_masav_debit_file_input($1,$2,'2026-03-01')`, args: () => [A.tenantId, U()] },
  { code: 'treasury.transfers', fn: 'start_treasury_transfer', sql: 'SELECT ledger.start_treasury_transfer($1,$2,$3)', args: () => [A.tenantId, U(), U()] },
  { code: 'treasury.statutory', fn: 'record_statutory_tax_payment', sql: 'SELECT ledger.record_statutory_tax_payment($1,$2,$3)', args: () => [A.tenantId, U(), U()] },
  { code: 'bank.checks', fn: 'reverse_check_maturity', sql: `SELECT ledger.reverse_check_maturity($1,$2,'2026-03-01','synthetic')`, args: () => [A.tenantId, U()] },
  { code: 'bank.feed_review', fn: 'decide_feed_overlap', sql: 'SELECT ledger.decide_feed_overlap($1,$2,true,NULL,NULL)', args: () => [A.tenantId, U()] },
  { code: 'bank.accounts_link', fn: 'exclude_external_account', sql: 'SELECT ledger.exclude_external_account($1,$2)', args: () => [A.tenantId, U()] },
  { code: 'recon.match', fn: 'dismiss_recon_suggestion', sql: 'SELECT ledger.dismiss_recon_suggestion($1,$2)', args: () => [A.tenantId, U()] },
  { code: 'recon.approve', fn: 'approve_recon_rule', sql: 'SELECT ledger.approve_recon_rule($1,$2,$3)', args: () => [A.tenantId, U(), U()] },
  { code: 'cards.cycles', fn: 'close_card_cycle', sql: 'SELECT ledger.close_card_cycle($1,$2,$3)', args: () => [A.tenantId, U(), U()] },
  { code: 'fx.revalue', fn: 'void_fx_revaluation', sql: 'SELECT ledger.void_fx_revaluation($1,$2,$3)', args: () => [A.tenantId, U(), U()] },
];

describe('Layer 6 phase 2 lane S2 — Ring 3 permission guards', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    const { sandbox: S } = await seedL6Tenants(DB);
    A = await seedRing3Tenant(DB, { environment: 'SANDBOX', vatId: '510000011', deductionsFileNo: '910000017',
      legalName: 'חברה סינתטית אוצר בע"מ' });
    AT = { ...S, tenantId: A.tenantId, env: 'SANDBOX', ownerId: A.ownerId, approverId: A.u3Id, operatorId: A.operatorId };
    pool = gatewayPool(DB, 6);
    owner = await consoleSession(DB, AT, A.ownerId, { stepup: true });
    bk = await consoleSession(DB, AT, A.u3Id, { stepup: true });
    op = await consoleSession(DB, AT, A.operatorId, { stepup: true });
    ro = await consoleSession(DB, AT, await createUser(DB, AT, 'READONLY', 's2ro'));
    const clerkIn = async (t: L6Tenant, by: { bk: ConsoleSession; owner: ConsoleSession }, tag: string): Promise<string> => {
      await iamChange({ request_kind: 'ROLE_CREATE', spec: {
        role_code: 'S2_CLERK', role_name: 'פקיד/ת אוצר סינתטי/ת', base_pg_tier: 'TIER3_POST', legacy_role_class: 'BOOKKEEPER',
        scope_branch_mode: 'ALL', scope_warehouse_mode: 'ALL', default_max_payment_run_agorot: 100000,
        default_max_payments_daily_agorot: 10000000, permissions: ['recon.match', 'payments.approve_masav'] } }, by);
      const id = await createUser(DB, t, 'BOOKKEEPER', tag);
      const roleId = (await q<{ id: string }>(`SELECT id FROM ledger.tenant_roles WHERE tenant_id = $1 AND role_code = 'S2_CLERK'`,
        [t.tenantId]))[0]!.id;
      await iamChange({ request_kind: 'USER_ROLE_CHANGE', target_role_id: roleId, beneficiary_user_id: id, spec: {} }, by);
      return id;
    };
    clerkId = await clerkIn(AT, { bk, owner }, 's2clerk');
    clerk = await consoleSession(DB, AT, clerkId, { stepup: true });
    const sBy = { bk: await consoleSession(DB, S, S.approverId, { stepup: true }), owner: await consoleSession(DB, S, S.ownerId, { stepup: true }) };
    clerkS = await consoleSession(DB, S, await clerkIn(S, sBy, 's2clerks'), { stepup: true });
  }, 300_000);

  afterAll(async () => {
    await pool?.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  it('catalog: 13 new Ring 3 codes, TIER3_POST only; every Ring 3 approval action type now has an approving code', async () => {
    const rows = await q<{ permission_code: string; domain_ring: number; allowed_pg_tiers: string[] }>(
      `SELECT permission_code, domain_ring, allowed_pg_tiers FROM ledger.permission_catalog WHERE permission_code = ANY ($1)
        ORDER BY 1`, [NEW_CODES]);
    expect(rows.map((r) => r.permission_code)).toEqual([...NEW_CODES].sort());
    for (const r of rows) expect(r).toMatchObject({ domain_ring: 3, allowed_pg_tiers: ['TIER3_POST'] });
    // the Ring 3 approval types (tg_r3_token_mint_by_approver) without any approving catalog row: only SOLO_OWNER_STEPUP,
    // which 0240 checks at consume time against the action it serves
    const r3Types = ['APPROVE_SUPPLIER_BANK_CHANGE', 'REVERIFY_SUPPLIER_BANK_CHANGE', 'APPROVE_PAYMENT_RUN', 'DISPATCH_PAYMENT_RUN',
      'APPROVE_AND_DISPATCH_PAYMENT_RUN', 'SETTLE_PAYMENT_RUN', 'APPROVE_FX_REVAL', 'VOID_FX_REVAL', 'OVERRIDE_RESTRICTED_ACCOUNT',
      'MANUAL_BANK_MATCH_OVERRIDE', 'LINK_NON_BUSINESS_BANK_ACCOUNT', 'DECIDE_FEED_OVERLAP', 'APPROVE_RECON_RULE', 'VOID_MASAV_BATCH',
      'REVERSE_WHT_CROSS_YEAR', 'CREATE_RECON', 'CREATE_EXTERNAL_RECON', 'CANCEL_EXTERNAL_RECON', 'POST_TAX_ADVANCE_ACCRUAL',
      'APPROVE_DUPLICATE_SUPPLIER_VAT', 'SOLO_OWNER_STEPUP', 'APPROVE_MASAV_DEBIT_RUN'];
    const uncovered = await q<{ t: string }>(`SELECT t FROM unnest($1::text[]) t
        WHERE NOT EXISTS (SELECT 1 FROM ledger.permission_catalog c WHERE t = ANY (c.approves_action_types)) ORDER BY t`, [r3Types]);
    expect(uncovered.map((r) => r.t)).toEqual([]);
  });

  it('approvers: a Ring 3 action type no longer passes for every approver (OPERATOR and a custom role without the code are refused)', async () => {
    const permitted = (u: string, a: string) => asRole<boolean>(DB, 'il_erp_guard', 'ledger._approval_approver_permitted($1, $2, $3)',
      [A.tenantId, u, a]);
    for (const t of ['APPROVE_FX_REVAL', 'DECIDE_FEED_OVERLAP', 'APPROVE_RECON_RULE', 'OVERRIDE_RESTRICTED_ACCOUNT', 'APPROVE_MASAV_DEBIT_RUN',
      'SETTLE_PAYMENT_RUN', 'POST_TAX_ADVANCE_ACCRUAL', 'LINK_NON_BUSINESS_BANK_ACCOUNT']) {
      expect(await permitted(A.operatorId, t)).toBe(false);
      expect(await permitted(clerkId, t)).toBe(false);
      expect(await permitted(A.u3Id, t)).toBe(true);
      expect(await permitted(A.ownerId, t)).toBe(true);
    }
    expect(await permitted(clerkId, 'APPROVE_PAYMENT_RUN')).toBe(true);   // payments.approve_masav is held
  });

  for (const k of CASES) {
    it(`${k.code}: ${k.fn} refuses the OPERATOR (L5403) and passes the BOOKKEEPER through the guard`, async () => {
      const e = await refusal(inReq(op, k.sql, k.args()));
      expect(e.code).toBe('L5403');
      expect(e.message).toMatch(new RegExp(k.code.replace('.', '\\.')));
      // allowed: the guard passes, the function then refuses the synthetic ids with its own check (never L5403)
      const ok = await refusal(inReq(bk, k.sql, k.args()));
      expect(ok.message).toMatch(/^R3_/);   // the call reached the function body
    });
  }

  it('treasury.read: the cash flow reads run inside a request for READONLY and are refused for a role without the code', async () => {
    const r = await inReq(ro, `SELECT * FROM ledger.read_cashflow_forecast_consolidated_ils($1,'2026-01-01','2026-12-31','2026-01-01',NULL,'BOI_OFFICIAL')`,
      [A.tenantId]);
    expect(Array.isArray(r.rows)).toBe(true);
    expect((await inReq(ro, `SELECT count(*)::int n FROM ledger.read_cashflow_actuals($1,'2026-01-01','2026-12-31')`, [A.tenantId])).rows[0])
      .toMatchObject({ n: expect.any(Number) });
    const e = await refusal(inReq(clerk, `SELECT * FROM ledger.read_cashflow_actuals($1,'2026-01-01','2026-12-31')`, [A.tenantId]));
    expect(e.code).toBe('L5403');
  });

  it('custom role: same PG tier as a BOOKKEEPER, but only its own codes (recon.match yes, cards.cycles and bank.checks no)', async () => {
    const ok = await refusal(inReq(clerk, 'SELECT ledger.dismiss_recon_suggestion($1,$2)', [A.tenantId, U()]));
    expect(ok.message).toMatch(/^R3_/);
    for (const [sql, args] of [
      ['SELECT ledger.close_card_cycle($1,$2,$3)', [A.tenantId, U(), U()]],
      [`SELECT ledger.reverse_check_maturity($1,$2,'2026-03-01','synthetic')`, [A.tenantId, U()]],
    ] as const) {
      expect((await refusal(inReq(clerk, sql, [...args]))).code).toBe('L5403');
    }
  });

  it('payments: approve_payment_run passes the run amount (PAYMENT_RUN) -> the approver\'s MAX_PAYMENT_RUN_AGOROT cap applies', async () => {
    const small = await draftRun(50_000);
    const big = await draftRun(5_000_000);
    // under the cap: the guard passes, the run is still DRAFT so the function refuses it itself
    const ok = await refusal(inReq(clerk, 'SELECT ledger.approve_payment_run($1,$2,$3)', [A.tenantId, small, U()]));
    expect(ok.message).toMatch(/^R3_/);
    // over the cap: refused by the guard before any Ring 3 check
    const e = await refusal(inReq(clerk, 'SELECT ledger.approve_payment_run($1,$2,$3)', [A.tenantId, big, U()]));
    expect(e.code).toBe('L5403');
    expect(e.message).toMatch(/^OWNER_APPROVAL_REQUIRED: 5000000 agorot exceeds MAX_PAYMENT_RUN_AGOROT = 100000/);
    // the system BOOKKEEPER is unlimited
    expect((await refusal(inReq(bk, 'SELECT ledger.approve_payment_run($1,$2,$3)', [A.tenantId, big, U()]))).message).toMatch(/^R3_/);
  });

  it('cross-tenant: the scope lookup uses the request tenant, so a foreign run total never reaches the check or its message', async () => {
    const big = await draftRun(7_000_000);
    // a capped clerk of ANOTHER tenant names tenant A and A's run: the guard sees no run (amount 0) and the tenant check refuses
    const e = await refusal(inReq(clerkS, 'SELECT ledger.approve_payment_run($1,$2,$3)', [A.tenantId, big, U()]));
    expect(e.message).toMatch(/^R3_TENANT_CONTEXT_MISMATCH/);
    expect(e.message).not.toMatch(/7000000/);
  });

  it('a TIER2 key bound into a tier-3 session is still not a Ring 3 actor (_r3_actor, behind the guard since 0311)', async () => {
    const e = await refusal(withR3(DB, 'il_erp_tier3_post', A.tenantId, A.keys.u2, (c) =>
      c.query('SELECT ledger._r3_actor($1)', [A.tenantId])));
    expect(e).toMatchObject({ code: '42501' });
    expect(e.message).toMatch(/^R3_ACTOR_NOT_BOUND/);
  });

  it('break-glass: an irreversible Ring 3 function is refused inside a break-glass session even with a tier-3 PG role', async () => {
    const ops = await admin(DB, async (c) => {
      await c.query(`INSERT INTO ledger.oidc_issuers (issuer, jwks_uri)
                     VALUES ('https://idp.synthetic.example', 'https://idp.synthetic.example/jwks') ON CONFLICT DO NOTHING`);
      const out: string[] = [];
      for (let i = 0; i < 2; i++) {
        const g = (await c.query<{ id: string }>(
          `INSERT INTO ledger.global_identities (oidc_issuer, oidc_subject, primary_email_norm, email_verified)
           VALUES ('https://idp.synthetic.example', $1, $2, true) RETURNING id`, [`op-${randomUUID()}`, `s2op${i}@synthetic.example`])).rows[0]!.id;
        out.push((await c.query<{ id: string }>(
          `INSERT INTO ledger.platform_operators (global_identity_id, operator_code, full_name, operator_role, hw_webauthn_credential_id,
                                                  hw_public_key_cose, hw_aaguid)
           VALUES ($1, $2, 'מפעיל סינתטי', 'PLATFORM_SECOPS', $3, $4, $5) RETURNING id`,
          [g, `OP-S2-${i}`, randomBytes(32), randomBytes(64), randomUUID()])).rows[0]!.id);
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
      targetTenantId: A.tenantId, scopeKind: 'TENANT_READ_ONLY', operatorId: ops[0]!, coApproverId: ops[1]!,
      operatorChallengeSha256: randomBytes(32), coApproverChallengeSha256: randomBytes(32), incidentTicketRef: 'SOC-TICKET-S2',
      justification: 'synthetic emergency: treasury balances look wrong', ttlMinutes: 15, clientIp: '198.51.100.20',
    }, { notifier: new LocalBreakGlassNotifier(), privacyOfficers: new StaticPrivacyOfficerResolver(new Map([[A.tenantId, officer]])) }).finally(() => wp.end());
    const run = await draftRun(10_000);
    const e = await refusal(admin(DB, async (c) => {
      await c.query('BEGIN');
      try {
        await c.query('SELECT * FROM ledger.sec_begin_break_glass_session($1, $2, $3::inet)', [g.sessionToken, randomUUID(), '198.51.100.20']);
        await c.query('SET LOCAL ROLE il_erp_tier3_post');   // defence in depth: even a role with EXECUTE is stopped by the guard
        return await c.query('SELECT ledger.approve_payment_run($1,$2,$3)', [A.tenantId, run, U()]);
      } finally {
        await c.query('ROLLBACK');
      }
    }));
    expect(e.code).toBe('42501');
    expect(e.message).toMatch(/^BREAK_GLASS_IRREVERSIBLE_BLOCKED: APPROVE_PAYMENT_RUN/);
  });
});
