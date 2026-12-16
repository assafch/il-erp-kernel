// Layer 6 phase 2, lane S1: permission guards on the Ring 1-2 functions (0300-0303). 100% synthetic data; no network.
//
// For every guarded function (SWEEP.md) and through a real request context (rawInRequest):
//   - an actor whose role holds the code passes the guard: the call then succeeds or fails on the function's own checks,
//     never with L5403;
//   - an actor whose role lacks the code is refused by the guard with L5403 PERMISSION_DENIED naming the code.
// The guard is the first statement, so the refusal comes before any data is read. Also: an irreversible function is
// refused inside a break-glass session, a read is not; a context-less call from the gateway login is refused (L5401).
import { randomBytes, randomUUID } from 'node:crypto';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { LocalBreakGlassNotifier, openBreakGlass, StaticPrivacyOfficerResolver } from '../../src/layer6/c-security/break-glass.js';
import { RBAC_MODULE } from '../../src/layer6/b-rbac/routes.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import { adminTx } from '../ring4/pack-a-harness.js';
import { createDraftJE } from '../ring1/db-harness.js';
import {
  admin, call, type ConsoleSession, consoleCred, consoleSession, createUser, gatewayPool, type L6Tenant, mintToken, rawInRequest, workerPool,
  seedL6Tenants,
} from '../layer6/l6-harness.js';
import { GUARDED, INTERNAL, NEW_CODES, type Guarded } from './sweep.js';

const DB = 'il_erp_l6s1_ring12_guards_test';
let S: L6Tenant;
let L: L6Tenant;
let pool: Pool;
let bk: ConsoleSession;
let owner: ConsoleSession;
let operator: ConsoleSession;
let cpa: ConsoleSession;
let portal: ConsoleSession;
let OFFICER = '';
const OPS: string[] = [];

interface Sig { args: string[]; names: string[] }
const SIG = new Map<string, Sig>();

const refusal = async (p: Promise<unknown>): Promise<{ code?: string; message: string }> => {
  try {
    await p;
  } catch (e) {
    return e as { code?: string; message: string };
  }
  throw new Error('expected a refusal, the call succeeded');
};

/** What the call ended with: 'OK' or the SQLSTATE + message of its error. */
const outcome = async (p: Promise<unknown>): Promise<{ code: string; message: string }> => {
  try {
    await p;
    return { code: 'OK', message: '' };
  } catch (e) {
    const x = e as { code?: string; message: string };
    return { code: x.code ?? '?', message: x.message };
  }
};

/** SELECT * FROM ledger.fn(...): p_tenant_id = the tenant, every other argument a typed NULL. */
function callSql(fn: string): string {
  const s = SIG.get(fn)!;
  const args = s.args.map((t, i) => (s.names[i] === 'p_tenant_id' ? '$1::uuid' : `NULL::${t}`));
  return `SELECT * FROM ledger.${fn}(${args.join(', ')})`;
}
const params = (fn: string): unknown[] => (SIG.get(fn)!.names.includes('p_tenant_id') ? [S.tenantId] : []);

/** Highest-tier PG role that may EXECUTE the function (the database grant must not be what refuses). */
const pgRole = (g: Guarded): string =>
  ['il_erp_tier3_post', 'il_erp_cpa_auditor', 'il_erp_tier2_issue', 'il_erp_tier1_ro'].find((r) => g.callableBy.includes(r))!;

const tiersOf = (code: string): string[] => NEW_CODES[code]?.tiers ?? EXISTING_TIERS[code]!;
const EXISTING_TIERS: Record<string, string[]> = {
  'ledger.read': ['TIER1_READ', 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST', 'CPA_AUDITOR'],
  'docs.read': ['TIER1_READ', 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST', 'CPA_AUDITOR'],
  'ledger.post_je': ['TIER3_POST'],
  'ledger.close_period': ['TIER3_POST'],
};
/** allowed actor: OWNER holds every TIER3_POST code, the CPA auditor the CPA-only ones */
const allowedActor = (code: string): ConsoleSession => (tiersOf(code).includes('TIER3_POST') ? owner : cpa);
/** refused actor: a role outside the code's tier lattice (portal for codes open to every tier) */
function refusedActor(code: string): ConsoleSession {
  const t = tiersOf(code);
  if (!t.includes('TIER2_DRAFT')) return t.includes('TIER3_POST') ? operator : owner;
  return portal;
}

describe('Layer 6 phase 2 S1 - Ring 1-2 permission guards', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    ({ sandbox: S, live: L } = await seedL6Tenants(DB));
    owner = await consoleSession(DB, S, S.ownerId, { stepup: true });
    operator = await consoleSession(DB, S, S.operatorId, { stepup: true });
    const cpaId = await createUser(DB, S, 'CPA_AUDITOR', 'cpa');
    await adminTx(DB, S.tenantId, (c) => c.query(
      `INSERT INTO ledger.cpa_engagements (tenant_id, user_id, engagement_ref, starts_at, ends_at, allowed_scopes, granted_by)
       VALUES ($1, $2, 'SYN-ENG-S1', now() - interval '30 days', now() + interval '30 days', ARRAY['REPORTS','EXPORTS'], $3)`,
      [S.tenantId, cpaId, S.ownerId]));
    cpa = await consoleSession(DB, S, cpaId);
    pool = gatewayPool(DB, 6);
    // a portal user: created READONLY, then moved to the PORTAL_CUSTOMER system role (holds only portal.customer_read)
    // through a USER_ROLE_CHANGE change set: BOOKKEEPER previews, OWNER mints, BOOKKEEPER commits (lane B's flow)
    const portalId = await createUser(DB, S, 'READONLY', 'portal');
    const portalRole = await admin(DB, async (c) => (await c.query<{ id: string }>(
      `SELECT id FROM ledger.tenant_roles WHERE tenant_id = $1 AND role_code = 'PORTAL_CUSTOMER'`, [S.tenantId])).rows[0]!.id);
    bk = await consoleSession(DB, S, S.approverId, { stepup: true });
    const pv = (await call(pool, consoleCred(bk), 'CONSOLE', RBAC_MODULE.operations.iam_change_set_preview!, {
      request_kind: 'USER_ROLE_CHANGE', target_role_id: portalRole, beneficiary_user_id: portalId, spec: {},
    })).body as Record<string, string>;
    const tok = await mintToken(pool, owner, pv.preview_id!);
    await call(pool, consoleCred(bk), 'CONSOLE', RBAC_MODULE.operations.iam_change_set_commit!, {
      change_request_id: pv.change_request_id, approval_token_id: tok,
    });
    portal = await consoleSession(DB, S, portalId);
    await admin(DB, async (c) => {
      const r = await c.query<{ proname: string; args: string[]; names: string[] }>(
        `SELECT p.proname, ARRAY(SELECT format_type(t, NULL) FROM unnest(p.proargtypes) t) args,
                COALESCE(p.proargnames[1:p.pronargs], ARRAY[]::text[]) names
           FROM pg_proc p WHERE p.pronamespace = 'ledger'::regnamespace AND p.proname = ANY ($1)`,
        [GUARDED.map((g) => g.fn)]);
      for (const x of r.rows) SIG.set(x.proname, { args: x.args, names: x.names });
      // break-glass fixture (as lane C does it): platform operators + a platform privacy officer
      await c.query(`INSERT INTO ledger.oidc_issuers (issuer, jwks_uri)
                     VALUES ('https://idp.synthetic.example', 'https://idp.synthetic.example/jwks') ON CONFLICT DO NOTHING`);
      for (let i = 0; i < 2; i++) {
        const g = (await c.query<{ id: string }>(
          `INSERT INTO ledger.global_identities (oidc_issuer, oidc_subject, primary_email_norm, email_verified)
           VALUES ('https://idp.synthetic.example', $1, $2, true) RETURNING id`, [`op-${randomUUID()}`, `s1op${i}@synthetic.example`])).rows[0]!.id;
        OPS.push((await c.query<{ id: string }>(
          `INSERT INTO ledger.platform_operators (global_identity_id, operator_code, full_name, operator_role, hw_webauthn_credential_id,
                                                  hw_public_key_cose, hw_aaguid)
           VALUES ($1, $2, 'מפעיל סינתטי', 'PLATFORM_SECOPS', $3, $4, $5) RETURNING id`,
          [g, `OP-S1-${i}`, randomBytes(32), randomBytes(64), randomUUID()])).rows[0]!.id);
      }
      await c.query('BEGIN');
      await c.query('SET LOCAL ROLE il_erp_security_officer');
      OFFICER = (await c.query<{ r: { id: string } }>(
        `SELECT ledger.privacy_platform_officer_appoint('ממונה פלטפורמה סינתטי','dpo@platform.example','03-0000000','2026-01-01') r`)).rows[0]!.r.id;
      await c.query('COMMIT');
    });
  }, 180_000);

  afterAll(async () => {
    await pool?.end();
    await dropTestDatabase(DB);
  });

  it('the sweep table covers the 103 S1 functions; every guarded body starts with the guard, no INTERNAL body has one', async () => {
    expect(GUARDED.length + INTERNAL.length).toBe(103);
    const r = await admin(DB, (c) => c.query<{ proname: string; src: string }>(
      `SELECT p.proname, p.prosrc src FROM pg_proc p WHERE p.pronamespace = 'ledger'::regnamespace AND p.proname = ANY ($1)`,
      [[...GUARDED.map((g) => g.fn), ...INTERNAL]]));
    expect(r.rows.length).toBe(103);
    for (const { proname, src } of r.rows) {
      const g = GUARDED.find((x) => x.fn === proname);
      const first = src.replace(/^[\s\S]*?\n\s*BEGIN\s*\n/, '').trimStart();   // plpgsql: after BEGIN; sql: as is
      if (!g) {
        expect(src, proname).not.toMatch(/l6_guard/);
      } else if (g.cls === 'IRREVERSIBLE') {
        expect(first.startsWith(`PERFORM ledger.l6_guard_irreversible('${g.action}', '${g.code}'`)
          || first.startsWith(`SELECT ledger.l6_guard_irreversible('${g.action}', '${g.code}'`), proname).toBe(true);
      } else {
        expect(first.startsWith(`PERFORM ledger.l6_guard('${g.code}'`) || first.startsWith(`SELECT ledger.l6_guard('${g.code}'`),
          proname).toBe(true);
      }
    }
  });

  it('every new code is in the catalog with its tiers and ring; the system roles hold exactly the codes of their tier', async () => {
    const r = await admin(DB, (c) => c.query<{ permission_code: string; domain_ring: number; allowed_pg_tiers: string[] }>(
      `SELECT permission_code, domain_ring, allowed_pg_tiers FROM ledger.permission_catalog WHERE permission_code = ANY ($1)`,
      [Object.keys(NEW_CODES)]));
    expect(r.rows.length).toBe(Object.keys(NEW_CODES).length);
    for (const row of r.rows) {
      expect([...row.allowed_pg_tiers].sort(), row.permission_code).toEqual([...NEW_CODES[row.permission_code]!.tiers].sort());
      expect(row.domain_ring).toBe(/^(ledger|period13)\./.test(row.permission_code) ? 1 : 2);
    }
    const held = await admin(DB, (c) => c.query<{ role_code: string; permission_code: string }>(
      `SELECT r.role_code, p.permission_code FROM ledger.tenant_role_permissions p
         JOIN ledger.tenant_roles r ON r.tenant_id = p.tenant_id AND r.id = p.tenant_role_id
        WHERE p.tenant_id = $1 AND p.permission_code = ANY ($2)`, [S.tenantId, Object.keys(NEW_CODES)]));
    const by = (role: string) => new Set(held.rows.filter((x) => x.role_code === role).map((x) => x.permission_code));
    for (const [code, v] of Object.entries(NEW_CODES)) {
      expect(by('OWNER').has(code), code).toBe(v.tiers.includes('TIER3_POST'));
      expect(by('CPA_AUDITOR').has(code), code).toBe(v.tiers.includes('CPA_AUDITOR'));
      expect(by('OPERATOR').has(code), code).toBe(v.tiers.includes('TIER2_DRAFT'));
    }
  });

  describe.each(GUARDED.map((g) => [g.fn, g] as const))('%s', (fn, g) => {
    it(`${g.cls} ${g.code}: an actor with the code passes the guard`, async () => {
      const o = await outcome(rawInRequest(pool, { kind: 'CONSOLE_SESSION', session: allowedActor(g.code) }, 'CONSOLE', pgRole(g),
        (c) => c.query(callSql(fn), params(fn))));
      expect(o.code, `${fn}: ${o.message}`).not.toBe('L5403');
      // the request itself was valid (no authentication error), and nothing in the guard refused it
      expect(o.message).not.toMatch(/AUTH_|REQUEST_CONTEXT|PERMISSION_DENIED|SCOPE_DENIED|OWNER_APPROVAL_REQUIRED|L6_GUARD_UNKNOWN_PERMISSION|BREAK_GLASS/);
      expect(o.message).not.toMatch(/permission denied for function/);
    });

    it(`${g.cls} ${g.code}: an actor without the code is refused (L5403)`, async () => {
      const e = await refusal(rawInRequest(pool, { kind: 'CONSOLE_SESSION', session: refusedActor(g.code) }, 'CONSOLE', pgRole(g),
        (c) => c.query(callSql(fn), params(fn))));
      expect(e.code, `${fn}: ${e.message}`).toBe('L5403');
      expect(e.message).toContain(g.code);
    });
  });

  it('post_entry: the OPERATOR is refused by ledger.post_je; the OWNER passes the guard and reaches post_entry itself', async () => {
    const e = await refusal(rawInRequest(pool, { kind: 'CONSOLE_SESSION', session: operator }, 'CONSOLE', 'il_erp_tier3_post',
      (c) => c.query(`SELECT ledger.post_entry($1, $2, $3)`, [S.tenantId, randomUUID(), S.operatorId])));
    expect(e.code).toBe('L5403');
    expect(e.message).toMatch(/PERMISSION_DENIED.*ledger\.post_je/);
    // the OWNER passes the guard; the unknown entry is then refused by post_entry itself (not by the guard)
    const o = await outcome(rawInRequest(pool, { kind: 'CONSOLE_SESSION', session: owner }, 'CONSOLE', 'il_erp_tier3_post',
      (c) => c.query(`SELECT ledger.post_entry($1, $2, $3)`, [S.tenantId, randomUUID(), S.ownerId])));
    expect(o.code).not.toBe('L5403');
    expect(o.code).not.toBe('OK');
  });

  it('JE cap: the amount is read in the caller\'s tenant only; another tenant\'s entry never leaks into the refusal', async () => {
    // a draft entry of 9,876,543.21 ILS in each tenant (synthetic accounts of the tenant's own chart)
    const draft = (t: L6Tenant) => admin(DB, async (k) => {
      await k.query(`SELECT set_config('app.tenant_id', $1, false)`, [t.tenantId]);
      const p = (await k.query<{ fy: string; fp: string }>(
        `SELECT fiscal_year_id fy, id fp FROM ledger.fiscal_periods
          WHERE tenant_id = $1 AND DATE '2026-06-16' BETWEEN start_date AND end_date ORDER BY period_seq LIMIT 1`, [t.tenantId])).rows[0]!;
      const a = (await k.query<{ id: string }>(
        `SELECT id FROM ledger.gl_accounts WHERE tenant_id = $1 AND subledger_kind = 'GENERAL' AND system_role IS NULL AND allow_manual_posting ORDER BY account_no LIMIT 2`,
        [t.tenantId])).rows.map((x) => x.id);
      return (await createDraftJE(k, {
        tenantId: t.tenantId, fyId: p.fy, fpId: p.fp, postingDate: '2026-06-16', createdBy: t.ownerId,
        lines: [{ accountId: a[0]!, side: 'DEBIT', amount: 987_654_321n }, { accountId: a[1]!, side: 'CREDIT', amount: 987_654_321n }],
      })).jeId;
    });
    const jeS = await draft(S);
    const jeL = await draft(L);
    // a BOOKKEEPER of S with MAX_JE_AGOROT = 100 (USER_SCOPE_CHANGE change set: BOOKKEEPER previews, OWNER mints)
    const capped = await createUser(DB, S, 'BOOKKEEPER', 'capped');
    const pv = (await call(pool, consoleCred(bk), 'CONSOLE', RBAC_MODULE.operations.iam_change_set_preview!, {
      request_kind: 'USER_SCOPE_CHANGE', beneficiary_user_id: capped,
      spec: { add: [{ scope_kind: 'MAX_JE_AGOROT', max_amount_agorot: 100 }] },
    })).body as Record<string, string>;
    await call(pool, consoleCred(bk), 'CONSOLE', RBAC_MODULE.operations.iam_change_set_commit!, {
      change_request_id: pv.change_request_id, approval_token_id: await mintToken(pool, owner, pv.preview_id!),
    });
    const cs = await consoleSession(DB, S, capped, { stepup: true });
    // own tenant: the cap refuses the large entry
    const own = await refusal(rawInRequest(pool, { kind: 'CONSOLE_SESSION', session: cs }, 'CONSOLE', 'il_erp_tier3_post',
      (c) => c.query(`SELECT ledger.post_entry($1, $2, $3)`, [S.tenantId, jeS, capped])));
    expect(own.code).toBe('L5403');
    expect(own.message).toMatch(/^OWNER_APPROVAL_REQUIRED: 987654321 agorot exceeds MAX_JE_AGOROT = 100/);
    // tenant L's id and entry: the guard sees no amount; post_entry then refuses the foreign tenant; L's amount never shows
    for (const sql of ['SELECT ledger.post_entry($1, $2, $3)', 'SELECT * FROM ledger.reverse_journal_entry($1, $2, NULL, NULL, $3)']) {
      const e = await refusal(rawInRequest(pool, { kind: 'CONSOLE_SESSION', session: cs }, 'CONSOLE', 'il_erp_tier3_post',
        (c) => c.query(sql, [L.tenantId, jeL, capped])));
      expect(e.message, sql).not.toMatch(/987654321|9876543/);
      expect(e.message, sql).not.toMatch(/OWNER_APPROVAL_REQUIRED/);
    }
  });

  it('a real read: v_trial_balance returns for READONLY-tier roles; a portal user is refused', async () => {
    const r = await rawInRequest(pool, { kind: 'CONSOLE_SESSION', session: cpa }, 'CONSOLE', 'il_erp_cpa_auditor',
      (c) => c.query(`SELECT count(*)::int n FROM ledger.v_trial_balance('2026-01-01', '2026-12-31')`));
    expect(r.rows[0].n).toBeGreaterThanOrEqual(0);
    const e = await refusal(rawInRequest(pool, { kind: 'CONSOLE_SESSION', session: portal }, 'CONSOLE', 'il_erp_tier1_ro',
      (c) => c.query(`SELECT count(*) FROM ledger.v_trial_balance('2026-01-01', '2026-12-31')`)));
    expect(e.code).toBe('L5403');
  });

  it('break-glass: an irreversible S1 function is refused even for the superuser; a guarded read is not', async () => {
    const wp = workerPool(DB, 2);
    try {
    const g = await openBreakGlass(wp, {
      targetTenantId: S.tenantId, scopeKind: 'TENANT_EMERGENCY_WRITE', operatorId: OPS[0]!, coApproverId: OPS[1]!,
      operatorChallengeSha256: randomBytes(32), coApproverChallengeSha256: randomBytes(32), incidentTicketRef: 'SOC-TICKET-S1',
      justification: 'synthetic emergency: verify the S1 break-glass block', ttlMinutes: 15, clientIp: '198.51.100.20',
    }, { notifier: new LocalBreakGlassNotifier(), privacyOfficers: new StaticPrivacyOfficerResolver(new Map([[S.tenantId, OFFICER]])) });
    const inBreakGlass = (sql: string, args: unknown[]) => admin(DB, async (a) => {
      await a.query('BEGIN');
      try {
        await a.query('SELECT * FROM ledger.sec_begin_break_glass_session($1, $2, $3::inet)', [g.sessionToken, randomUUID(), '198.51.100.20']);
        return await a.query(sql, args);
      } finally {
        await a.query('ROLLBACK');
      }
    });
    for (const fn of ['post_entry', 'close_period', 'lock_vat_period', 'void_order', 'claim_document_original']) {
      const e = await refusal(inBreakGlass(callSql(fn), params(fn)));
      expect(e.message, fn).toMatch(/^BREAK_GLASS_IRREVERSIBLE_BLOCKED/);
    }
    const r = await inBreakGlass(`SELECT count(*)::int n FROM ledger.v_trial_balance('2026-01-01', '2026-12-31')`, []);
    expect(r.rows[0].n).toBeGreaterThanOrEqual(0);
    } finally {
      await wp.end();
    }
  });

  it('no request context on the gateway login: a guarded S1 function is refused (L5401), fail closed', async () => {
    const c = await pool.connect();
    try {
      await c.query('BEGIN');
      await c.query('SET LOCAL ROLE il_erp_tier3_post');
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [S.tenantId]);
      const e = await refusal(c.query(`SELECT ledger.post_entry($1, $2, $3)`, [S.tenantId, randomUUID(), S.ownerId]));
      expect(e.code).toBe('L5401');
    } finally {
      await c.query('ROLLBACK').catch(() => undefined);
      c.release();
    }
  });
});
