// Layer 6 phase 2, lane S5: the permission sweep of the Layer 5 functions (migrations 0340-0342).
// 0340 catalog rows, 0341 l6_guard / l6_guard_irreversible as the first statement, 0342 OWNER marking of the legacy previews.
// This file: catalog + grants, one allowed and one refused call per new code, cpa_report_gate, break-glass, approver codes
// for MANAGE_WEBHOOK / MATCH_AR_PAYMENT, and a structure check against main. 100% synthetic data; no network.
import { randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { RBAC_MODULE } from '../../src/layer6/b-rbac/routes.js';
import {
  LocalBreakGlassNotifier, openBreakGlass, StaticPrivacyOfficerResolver,
} from '../../src/layer6/c-security/break-glass.js';
import { withR3 } from '../ring3/db-harness.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import {
  admin, call, consoleCred, consoleSession, type ConsoleSession, createApiKey, createUser, gatewayPool, type L6Key, type L6Tenant,
  mintToken, rawInRequest, seedL6Tenants, workerPool,
} from '../layer6/l6-harness.js';

const DB = 'il_erp_l6s5_sweep_test';
const OPS = RBAC_MODULE.operations;
let S: L6Tenant;
let L: L6Tenant;
let pool: Pool;
let ownerS: ConsoleSession;
let bkS: ConsoleSession;
let x: string;          // S user with the custom role S5_NARROW (TIER3_POST, BOOKKEEPER class, docs.read + docs.finalize_invoice)
let xKey: L6Key;
let bkKey: L6Key;       // the system BOOKKEEPER approver of S
let OFFICER = '';

const NEW_CODES = ['ar.read', 'ar.match_payment', 'ar.commit_payment_match', 'webhooks.manage', 'portal.manage_accessibility',
  'console.statutory_notices'];

const q = <T = Record<string, unknown>>(sql: string, args: unknown[] = []) =>
  admin(DB, async (c) => (await c.query(sql, args)).rows as T[]);
const roleId = async (t: { tenantId: string }, code: string) =>
  (await q<{ id: string }>(`SELECT id FROM ledger.tenant_roles WHERE tenant_id = $1 AND role_code = $2`, [t.tenantId, code]))[0]!.id;

/** 'OK' or the error message. */
const outcome = (p: Promise<unknown>): Promise<string> => p.then(() => 'OK', (e: Error) => e.message);
/** a message that a permission guard produced (any of the 0299 seam refusals) */
const GUARD_REFUSAL = /^(PERMISSION_DENIED|TIER_INSUFFICIENT|SCOPE_DENIED|OWNER_APPROVAL_REQUIRED|REQUEST_CONTEXT_REQUIRED|L6_GUARD_)/;

/** one SQL call in a gateway request bound to an API key, as il_erp_tier3_post; always rolled back */
const asKey = (key: L6Key, sql: string, args: unknown[] = []) =>
  outcome(rawInRequest(pool, { kind: 'API_KEY', key }, 'REST', 'il_erp_tier3_post', (c) => c.query(sql, args)));

/** lane B change set: BOOKKEEPER requests, OWNER approves, BOOKKEEPER commits */
async function iamChange(input: Record<string, unknown>) {
  const pv = (await call(pool, consoleCred(bkS), 'CONSOLE', OPS.iam_change_set_preview!, input)).body as Record<string, string>;
  const tok = await mintToken(pool, ownerS, pv.preview_id!);
  return (await call(pool, consoleCred(bkS), 'CONSOLE', OPS.iam_change_set_commit!, {
    change_request_id: pv.change_request_id, approval_token_id: tok })).body as Record<string, unknown>;
}

/** Ring 3 path: a token inserted by a bound API-key actor. Always rolled back; returns 'OK' or the error message. */
async function boundTokenInsert(keyToken: string, action: string, approvedBy: string): Promise<string> {
  const done = 'S5_ROLLED_BACK';
  const r = await outcome(withR3(DB, 'il_erp_tier3_post', S.tenantId, keyToken, async (c) => {
    await c.query(
      `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at)
       VALUES ($1, $2, gen_random_uuid(), $3, $4, now() + interval '10 minutes')`,
      [S.tenantId, action, randomBytes(32), approvedBy]);
    throw new Error(done);
  }));
  return r === done ? 'OK' : r;
}

describe('Layer 6 phase 2 lane S5 — Layer 5 permission sweep', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    ({ sandbox: S, live: L } = await seedL6Tenants(DB));
    pool = gatewayPool(DB, 6);
    ownerS = await consoleSession(DB, S, S.ownerId, { stepup: true });
    bkS = await consoleSession(DB, S, S.approverId, { stepup: true });
    await iamChange({ request_kind: 'ROLE_CREATE', spec: {
      role_code: 'S5_NARROW', role_name: 'תפקיד סינתטי צר', base_pg_tier: 'TIER3_POST', legacy_role_class: 'BOOKKEEPER',
      scope_branch_mode: 'ALL', scope_warehouse_mode: 'ALL', permissions: ['docs.read', 'docs.finalize_invoice'] } });
    x = await createUser(DB, S, 'BOOKKEEPER', 's5x');
    await iamChange({ request_kind: 'USER_ROLE_CHANGE', target_role_id: await roleId(S, 'S5_NARROW'), beneficiary_user_id: x, spec: {} });
    xKey = await createApiKey(DB, S, x, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' });
    bkKey = await createApiKey(DB, S, S.approverId, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' });
    // break-glass needs two synthetic platform operators and a platform privacy officer
    OFFICER = await admin(DB, async (c) => {
      await c.query('BEGIN');
      await c.query('SET LOCAL ROLE il_erp_security_officer');
      const r = (await c.query<{ r: { id: string } }>(
        `SELECT ledger.privacy_platform_officer_appoint('ממונה פלטפורמה סינתטי','dpo@platform.example','03-0000000','2026-01-01') r`)).rows[0]!.r.id;
      await c.query('COMMIT');
      return r;
    });
  }, 300_000);

  afterAll(async () => {
    await pool?.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  it('0340: six new codes in domain ring 5; the two approving codes name MATCH_AR_PAYMENT and MANAGE_WEBHOOK', async () => {
    const rows = await q<{ permission_code: string; domain_ring: number; allowed_pg_tiers: string[]; approves_action_types: string[];
      requires_approval_token: boolean }>(
      `SELECT permission_code, domain_ring, allowed_pg_tiers, approves_action_types, requires_approval_token
         FROM ledger.permission_catalog WHERE permission_code = ANY ($1) ORDER BY permission_code`, [NEW_CODES]);
    expect(rows.map((r) => r.permission_code)).toEqual([...NEW_CODES].sort());
    for (const r of rows) expect(r.domain_ring).toBe(5);
    const by = Object.fromEntries(rows.map((r) => [r.permission_code, r]));
    expect(by['ar.commit_payment_match']).toMatchObject({ approves_action_types: ['MATCH_AR_PAYMENT'], requires_approval_token: true,
      allowed_pg_tiers: ['TIER3_POST'] });
    expect(by['webhooks.manage']).toMatchObject({ approves_action_types: ['MANAGE_WEBHOOK'], requires_approval_token: true,
      allowed_pg_tiers: ['TIER3_POST'] });
    // only these two catalog rows approve the two action types
    const approvers = await q<{ permission_code: string }>(
      `SELECT permission_code FROM ledger.permission_catalog
        WHERE approves_action_types && ARRAY['MATCH_AR_PAYMENT','MANAGE_WEBHOOK'] ORDER BY 1`);
    expect(approvers.map((r) => r.permission_code)).toEqual(['ar.commit_payment_match', 'webhooks.manage']);
  });

  it('0340: system roles of a new tenant get the codes by tier (OWNER / BOOKKEEPER all, OPERATOR drafts, READONLY / CPA read)', async () => {
    const held = async (role: string) => (await q<{ c: string }>(
      `SELECT pc.permission_code c FROM ledger.tenant_role_permissions p
         JOIN ledger.tenant_roles r ON r.tenant_id = p.tenant_id AND r.id = p.tenant_role_id
         JOIN ledger.permission_catalog pc ON pc.permission_code = p.permission_code
        WHERE p.tenant_id = $1 AND r.role_code = $2 AND pc.permission_code = ANY ($3) ORDER BY 1`,
      [S.tenantId, role, NEW_CODES])).map((r) => r.c);
    expect(await held('OWNER')).toEqual([...NEW_CODES].sort());
    expect(await held('BOOKKEEPER')).toEqual([...NEW_CODES].sort());
    expect(await held('OPERATOR')).toEqual(['ar.match_payment', 'ar.read']);
    expect(await held('READONLY')).toEqual(['ar.read']);
    expect(await held('CPA_AUDITOR')).toEqual(['ar.read']);
    expect(await held('S5_NARROW')).toEqual([]);
  });

  it('each new code: the owner passes the guard; a TIER3_POST role without the code gets PERMISSION_DENIED', async () => {
    const T = S.tenantId;
    const enc = randomBytes(48);
    const cases: Array<[string, string, unknown[]]> = [
      ['ar.read', `SELECT ledger.l5_ar_bank_credits_list(5)`, []],
      ['ar.read', `SELECT ledger.l5_ar_payment_match_get($1)`, [randomUUID()]],
      ['ar.read', `SELECT ledger.l5_ar_open_items($1)`, [randomUUID()]],
      ['ar.match_payment', `SELECT ledger.l5_ar_payment_match($1)`, [randomUUID()]],
      ['ar.commit_payment_match', `SELECT ledger.commit_ar_payment_match($1, $2)`, [randomUUID(), randomUUID()]],
      ['webhooks.manage', `SELECT ledger.rotate_webhook_endpoint_secret($1, $2, $3, 1, 86400)`, [T, randomUUID(), enc]],
      ['webhooks.manage', `SELECT ledger.set_webhook_endpoint_active($1, $2, false)`, [T, randomUUID()]],
      ['webhooks.manage', `SELECT ledger.set_webhook_endpoint_active($1, $2, true)`, [T, randomUUID()]],
      ['webhooks.manage', `SELECT ledger.register_webhook_endpoint($1, 'https://hooks.synthetic.example/s5', ARRAY['document.finalized'], $2, $3)`,
        [T, randomUUID(), enc]],
      ['portal.manage_accessibility', `SELECT ledger.upsert_tenant_accessibility_settings($1, 'רכז סינתטי', '03-0000000',
          'a11y@synthetic.example', '2026-06-01', ARRAY['NVDA'], 'הצהרה סינתטית', 'לוגו סינתטי')`, [T]],
      ['console.statutory_notices', `SELECT ledger.append_tenant_statutory_notice($1, 'S25_A_PRIMARY', current_date + 2, 'RR000000000IL',
          'משרד סינתטי')`, [T]],
      ['approvals.review (reused)', `SELECT ledger.l5_preview_get($1)`, [randomUUID()]],
      ['finance.loans (reused)', `SELECT ledger.post_loan_drawdown($1, $2, '2026-06-01', 100000, 0, 0, 1, $3)`,
        [T, randomUUID(), randomUUID()]],
    ];
    for (const [code, sql, args] of cases) {
      const own = await asKey(S.keys.integration, sql, args);
      expect(own, `${code}: owner`).not.toMatch(GUARD_REFUSAL);
      const nar = await asKey(xKey, sql, args);
      expect(nar, `${code}: S5_NARROW`).toMatch(/^PERMISSION_DENIED/);
    }
  });

  it('the guard runs before the body: an owner reaches the body errors, a narrow role never does', async () => {
    // statutory notice in the future: body error for the owner, guard error for the narrow role
    const sql = `SELECT ledger.append_tenant_statutory_notice($1, 'S25_A_PRIMARY', current_date + 2, 'RR000000000IL', 'משרד סינתטי')`;
    expect(await asKey(S.keys.integration, sql, [S.tenantId])).toMatch(/NOTICE_FUTURE_DATE/);
    expect(await asKey(xKey, sql, [S.tenantId])).toMatch(/^PERMISSION_DENIED: .*console\.statutory_notices/);
    // a match of an unknown bank line: NOT_FOUND for the owner
    expect(await asKey(S.keys.integration, `SELECT ledger.l5_ar_payment_match($1)`, [randomUUID()])).toMatch(/NOT_FOUND|UNKNOWN/);
    // a held code passes: S5_NARROW holds docs.finalize_invoice, so commit_ap_inbox_booking reaches its body
    expect(await asKey(xKey, `SELECT ledger.commit_ap_inbox_booking($1, $2)`, [randomUUID(), randomUUID()])).not.toMatch(GUARD_REFUSAL);
    // and READ codes the role holds (docs.read) pass too
    expect(await asKey(xKey, `SELECT ledger.l5_ap_inbox_list(NULL, 5)`)).toBe('OK');
  });

  it('cpa_report_gate: true for the owner, false for a role without exports.read_reports, false for the bare gateway login', async () => {
    expect(await rawInRequest(pool, { kind: 'API_KEY', key: S.keys.integration }, 'REST', 'il_erp_tier3_post',
      async (c) => (await c.query<{ g: boolean }>(`SELECT ledger.cpa_report_gate(current_user::text) g`)).rows[0]!.g)).toBe(true);
    expect(await rawInRequest(pool, { kind: 'API_KEY', key: xKey }, 'REST', 'il_erp_tier3_post',
      async (c) => (await c.query<{ g: boolean }>(`SELECT ledger.cpa_report_gate(current_user::text) g`)).rows[0]!.g)).toBe(false);
    const c = await pool.connect();
    try {
      await c.query('BEGIN');
      await c.query('SET LOCAL ROLE il_erp_tier3_post');
      expect((await c.query<{ g: boolean }>(`SELECT ledger.cpa_report_gate(current_user::text) g`)).rows[0]!.g).toBe(false);
    } finally {
      await c.query('ROLLBACK').catch(() => undefined);
      c.release();
    }
    // a legacy session bound by API key (0299 seam rule): that user is checked
    const bound = async (token: string) => {
      const b = await pool.connect();
      try {
        await b.query('BEGIN');
        await b.query('SET LOCAL ROLE il_erp_tier3_post');
        await b.query(`SELECT set_config('app.tenant_id', $1, true)`, [S.tenantId]);
        await b.query(`SELECT ledger.bind_authenticated_session($1, $2)`, [S.tenantId, token]);
        return (await b.query<{ g: boolean }>(`SELECT ledger.cpa_report_gate(current_user::text) g`)).rows[0]!.g;
      } finally {
        await b.query('ROLLBACK').catch(() => undefined);
        b.release();
      }
    };
    expect(await bound(S.keys.integration.token)).toBe(true);
    expect(await bound(xKey.token)).toBe(false);
  });

  it('break-glass: IRREVERSIBLE functions are blocked (BREAK_GLASS_IRREVERSIBLE_BLOCKED); a WRITE guard lets it through', async () => {
    const ops: string[] = await admin(DB, async (c) => {
      await c.query(`INSERT INTO ledger.oidc_issuers (issuer, jwks_uri)
                     VALUES ('https://idp.synthetic.example', 'https://idp.synthetic.example/jwks') ON CONFLICT DO NOTHING`);
      const out: string[] = [];
      for (let i = 0; i < 2; i++) {
        const g = (await c.query<{ id: string }>(
          `INSERT INTO ledger.global_identities (oidc_issuer, oidc_subject, primary_email_norm, email_verified)
           VALUES ('https://idp.synthetic.example', $1, $2, true) RETURNING id`, [`op-${randomUUID()}`, `s5op${i}@synthetic.example`])).rows[0]!.id;
        out.push((await c.query<{ id: string }>(
          `INSERT INTO ledger.platform_operators (global_identity_id, operator_code, full_name, operator_role, hw_webauthn_credential_id,
                                                  hw_public_key_cose, hw_aaguid)
           VALUES ($1, $2, 'מפעיל סינתטי', 'PLATFORM_SECOPS', $3, $4, $5) RETURNING id`,
          [g, `OP-S5-${i}`, randomBytes(32), randomBytes(64), randomUUID()])).rows[0]!.id);
      }
      return out;
    });
    const wp = workerPool(DB, 2);
    const g = await openBreakGlass(wp, {
      targetTenantId: L.tenantId, scopeKind: 'TENANT_EMERGENCY_WRITE', operatorId: ops[0]!, coApproverId: ops[1]!,
      operatorChallengeSha256: randomBytes(32), coApproverChallengeSha256: randomBytes(32), incidentTicketRef: 'SOC-TICKET-0005',
      justification: 'synthetic emergency: S5 sweep test', ttlMinutes: 15, clientIp: '198.51.100.20',
    }, { notifier: new LocalBreakGlassNotifier(), privacyOfficers: new StaticPrivacyOfficerResolver(new Map([[L.tenantId, OFFICER]])) }).finally(() => wp.end());
    const inBreakGlass = (sql: string, args: unknown[]) => outcome(admin(DB, async (a) => {
      await a.query('BEGIN');
      try {
        await a.query('SELECT * FROM ledger.sec_begin_break_glass_session($1, $2, $3::inet)', [g.sessionToken, randomUUID(), '198.51.100.20']);
        await a.query(sql, args);
      } finally {
        await a.query('ROLLBACK');
      }
    }));
    for (const [sql, args] of [
      [`SELECT ledger.commit_ap_inbox_booking($1, $2)`, [randomUUID(), randomUUID()]],
      [`SELECT ledger.commit_ar_payment_match($1, $2)`, [randomUUID(), randomUUID()]],
      [`SELECT ledger.post_loan_drawdown($1, $2, '2026-06-01', 100000, 0, 0, 1, $3)`, [L.tenantId, randomUUID(), randomUUID()]],
      [`SELECT ledger.register_webhook_endpoint($1, 'https://hooks.synthetic.example/bg', ARRAY['document.finalized'], $2, $3)`,
        [L.tenantId, randomUUID(), randomBytes(48)]],
      [`SELECT ledger.set_webhook_endpoint_active($1, $2, true)`, [L.tenantId, randomUUID()]],
      [`SELECT ledger.append_tenant_statutory_notice($1, 'S25_A_PRIMARY', current_date, 'RR000000000IL', 'משרד סינתטי')`, [L.tenantId]],
    ] as Array<[string, unknown[]]>) {
      expect(await inBreakGlass(sql, args), sql).toMatch(/^BREAK_GLASS_IRREVERSIBLE_BLOCKED/);
    }
    // WRITE: deactivating an endpoint is not irreversible; the guard passes and the body answers
    const w = await inBreakGlass(`SELECT ledger.set_webhook_endpoint_active($1, $2, false)`, [L.tenantId, randomUUID()]);
    expect(w).not.toMatch(/BREAK_GLASS_IRREVERSIBLE_BLOCKED/);
    expect(w).not.toMatch(GUARD_REFUSAL);
  });

  it('approver codes: MATCH_AR_PAYMENT and MANAGE_WEBHOOK need ar.commit_payment_match / webhooks.manage (before 0340: any approver)', async () => {
    const permitted = async (u: string, a: string) => (await q<{ p: boolean }>(
      `SELECT ledger._approval_approver_permitted($1, $2, $3) p`, [S.tenantId, u, a]))[0]!.p;
    for (const a of ['MATCH_AR_PAYMENT', 'MANAGE_WEBHOOK']) {
      expect(await permitted(x, a), `S5_NARROW ${a}`).toBe(false);
      expect(await permitted(S.approverId, a), `BOOKKEEPER ${a}`).toBe(true);
      expect(await permitted(S.ownerId, a), `OWNER ${a}`).toBe(true);
    }
    expect(await permitted(x, 'FINALIZE_DOCUMENT')).toBe(true);   // docs.finalize_invoice is held
    // the mint trigger (trg_approval_tokens_i2_approver_permission) on the bound-actor path
    expect(await boundTokenInsert(xKey.token, 'MANAGE_WEBHOOK', x)).toMatch(/^APPROVAL_PERMISSION_DENIED/);
    expect(await boundTokenInsert(xKey.token, 'MATCH_AR_PAYMENT', x)).toMatch(/^APPROVAL_PERMISSION_DENIED/);
    expect(await boundTokenInsert(bkKey.token, 'MANAGE_WEBHOOK', S.approverId)).toBe('OK');
    expect(await boundTokenInsert(bkKey.token, 'MATCH_AR_PAYMENT', S.approverId)).toBe('OK');
  });

  it('structure: owner, SECURITY DEFINER, volatility, search_path and grants equal main; guards are the first statement', async () => {
    const snap = JSON.parse(readFileSync(new URL('./main-proc-snapshot.json', import.meta.url), 'utf8')) as {
      functions: Record<string, { owner: string; security_definer: boolean; volatility: string; config: string | null; acl: string }>;
    };
    const names = Object.keys(snap.functions);
    expect(names.length).toBe(37);
    const rows = await q<{ f: string; owner: string; sd: boolean; vol: string; cfg: string | null; acl: string[]; d: string }>(
      `SELECT p.oid::regprocedure::text f, p.proowner::regrole::text owner, p.prosecdef sd, p.provolatile::text vol,
              p.proconfig::text cfg, ARRAY(SELECT a::text FROM unnest(p.proacl) a) acl, pg_get_functiondef(p.oid) d
         FROM pg_proc p WHERE p.oid::regprocedure::text = ANY ($1)`, [names]);
    expect(rows.length).toBe(37);
    const aclOf = (s: string) => s.replace(/^\{|\}$/g, '').split(',').filter(Boolean).sort();
    for (const r of rows) {
      const m = snap.functions[r.f]!;
      expect({ owner: r.owner, sd: r.sd, vol: r.vol, cfg: r.cfg, acl: [...r.acl].sort() }, r.f)
        .toEqual({ owner: m.owner, sd: m.security_definer, vol: m.volatility, cfg: m.config, acl: aclOf(m.acl) });
    }
    const def = Object.fromEntries(rows.map((r) => [r.f, r.d]));
    // the first statement after BEGIN (comments skipped) is the guard
    const firstStmt = (d: string) => {
      const body = d.slice(d.search(/\n\s*BEGIN\s*\n/i)).replace(/^\s*BEGIN\s*/i, '');
      return body.split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('--')).join(' ').trimStart();
    };
    const guarded: Record<string, RegExp> = {
      'ledger.l5_ap_inbox_get(uuid)': /^PERFORM ledger\.l6_guard\('docs\.read'\)/,
      'ledger.l5_ap_inbox_list(text,integer)': /^PERFORM ledger\.l6_guard\('docs\.read'\)/,
      'ledger.l5_grni_unbilled(uuid)': /^PERFORM ledger\.l6_guard\('docs\.read', p_counterparty_id => p_supplier_id\)/,
      'ledger.l5_preview_get(uuid)': /^PERFORM ledger\.l6_guard\('approvals\.review'\)/,
      'ledger.l5_ar_bank_credits_list(integer)': /^PERFORM ledger\.l6_guard\('ar\.read'\)/,
      'ledger.l5_ar_payment_match_get(uuid)': /^PERFORM ledger\.l6_guard\('ar\.read'\)/,
      'ledger.l5_ar_open_items(uuid)': /^PERFORM ledger\.l6_guard\('ar\.read', p_counterparty_id => p_customer_id\)/,
      'ledger.l5_ap_inbox_match(uuid,uuid,jsonb)': /^PERFORM ledger\.l6_guard\('docs\.draft_invoice', p_doc_type => '700'\)/,
      'ledger._l5_set_draft_totals(uuid,uuid,bigint,bigint)': /^PERFORM ledger\.l6_guard\('docs\.draft_invoice'\)/,
      'ledger.l5_put_resource_metadata(text,uuid,jsonb)': /^PERFORM ledger\.l6_guard\('docs\.draft_invoice'\)/,
      'ledger.l5_ar_payment_match(uuid,uuid,jsonb)': /^PERFORM ledger\.l6_guard\('ar\.match_payment', p_doc_type => '400', p_counterparty_id => p_customer_id\)/,
      'ledger._l5_ar_receipt_bank_gl(uuid,text,date)': /^PERFORM ledger\.l6_guard\('ar\.match_payment'\)/,
      'ledger._l5_ar_draft_fee_entry(uuid)': /^PERFORM ledger\.l6_guard\('ar\.match_payment'\)/,
      'ledger.commit_ap_inbox_booking(uuid,uuid,bigint)': /^PERFORM ledger\.l6_guard_irreversible\('FINALIZE_DOCUMENT', 'docs\.finalize_invoice', p_doc_type => '700'\)/,
      'ledger.commit_ar_payment_match(uuid,uuid,uuid,bigint)': /^PERFORM ledger\.l6_guard_irreversible\('MATCH_AR_PAYMENT', 'ar\.commit_payment_match', p_doc_type => '400'\)/,
      'ledger.post_loan_drawdown(uuid,uuid,date,bigint,bigint,bigint,integer,uuid)': /^PERFORM ledger\.l6_guard_irreversible\('POST_LOAN_DRAWDOWN', 'finance\.loans'\)/,
      'ledger.register_webhook_endpoint(uuid,text,text[],uuid,bytea,integer)': /^PERFORM ledger\.l6_guard_irreversible\('MANAGE_WEBHOOK', 'webhooks\.manage'\)/,
      'ledger.set_webhook_endpoint_active(uuid,uuid,boolean)': /^IF p_active THEN PERFORM ledger\.l6_guard_irreversible\('ACTIVATE_WEBHOOK_ENDPOINT', 'webhooks\.manage'\); ELSE PERFORM ledger\.l6_guard\('webhooks\.manage'\); END IF;/,
      'ledger.rotate_webhook_endpoint_secret(uuid,uuid,bytea,integer,integer)': /^PERFORM ledger\.l6_guard\('webhooks\.manage'\)/,
      'ledger.upsert_tenant_accessibility_settings(uuid,text,text,text,date,text[],text,text)': /^PERFORM ledger\.l6_guard\('portal\.manage_accessibility'\)/,
      'ledger.append_tenant_statutory_notice(uuid,text,date,text,text,text,date)': /^PERFORM ledger\.l6_guard_irreversible\('APPEND_STATUTORY_NOTICE', 'console\.statutory_notices'\)/,
    };
    for (const [f, re] of Object.entries(guarded)) expect(firstStmt(def[f]!), f).toMatch(re);
    // guard arguments are parameters or literals only: no lookup by p_tenant_id runs before the body's tenant check
    // (il_erp_guard has BYPASSRLS; a cross-tenant id must never put another tenant's amount or ids in a refusal)
    for (const f of Object.keys(guarded)) {
      const calls = def[f]!.match(/l6_guard(_irreversible)?\([^;]*\);/g) ?? [];
      expect(calls.length, f).toBeGreaterThan(0);
      for (const c of calls) expect(c, f).not.toMatch(/SELECT|p_tenant_id|p_amount_agorot/i);
    }
    // cpa_report_gate: predicate form (iam_evaluate_access on exports.read_reports), never the raising guard
    expect(def['ledger.cpa_report_gate(text)']).toMatch(/iam_evaluate_access\(c\.tenant_id, c\.actor_user_id, 'exports\.read_reports'\)/);
    expect(def['ledger.cpa_report_gate(text)']).not.toMatch(/l6_guard/);
    // INTERNAL: no guard
    for (const f of ['ledger.l5_ctx()', 'ledger.l5_current_context()', 'ledger.authenticate_api_key(text,bytea)',
      'ledger.idem_acquire(character varying,text,text,bytea)', 'ledger.idem_complete(character varying,text,smallint,jsonb,uuid)',
      'ledger.idem_release(character varying)', 'ledger.jcs(jsonb)', 'ledger.jcs_sha256(jsonb)',
      'ledger._l5_require_tier(ledger.request_context,text[])', 'ledger._l5_ar_norm(text)',
      'ledger.webhook_registration_payload_sha256(text,text[])', 'ledger.post_loan_drawdown(uuid,uuid,date,bigint,bigint,bigint,integer)']) {
      expect(def[f], f).not.toMatch(/l6_guard/);
    }
    // the legacy previews (no manifest lane) only gained the 0342 OWNER marking
    for (const f of ['ledger.preview_ap_inbox_booking(uuid)', 'ledger.preview_ar_payment_match(uuid)',
      'ledger.loan_drawdown_preview(uuid,date,bigint,bigint,bigint,integer)']) {
      expect(def[f], f).toMatch(/_approvals_mark_legacy_preview_owner\(v_id, '/);
      expect(def[f], f).not.toMatch(/l6_guard/);
    }
  });
});
