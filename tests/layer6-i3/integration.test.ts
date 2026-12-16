// Layer 6 integration lane I3 — cross-lane FKs, durable security records, lane E <-> lane B / C, PII archive export,
// AP inbox URI grants, legacy re-scan and the cdr worker role (migrations 0250-0255).
// 100% synthetic data. No external service: notifier, scanner and object store are local stubs.
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import type { Client, Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  DbPrivacyOfficerResolver, LocalBreakGlassNotifier, openBreakGlass, type OpenBreakGlassInput, revokeBreakGlassByOperator,
  withBreakGlassSession,
} from '../../src/layer6/c-security/break-glass.js';
import { RBAC_MODULE } from '../../src/layer6/b-rbac/routes.js';
import {
  durableRefusalOf, type LaneAEmittedEvent, reRecordLaneASecurityEvent, recordDurableRefusal,
} from '../../src/layer6/c-security/durable-refusals.js';
import { drainSecurityEvents, recordLoginFailure } from '../../src/layer6/c-security/security-events.js';
import { requeueLegacyCleanFiles } from '../../src/layer6/d-kms-network/legacy-rescan.js';
import { MemoryQuarantineStore, type ScanSql, ScanWorker, StubScanner } from '../../src/layer6/d-kms-network/scanner.js';
import { LocalPiiArchiveSink, piiArchiveAck, runPiiArchiveExport } from '../../src/layer6/e-privacy/pii-archive.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import { asRole } from '../layer6-d/l6d-harness.js';
import { adminTx, asPlatform, mkCustomer, P, run, sessions, type Sessions, validIlIds } from '../layer6-e/e-harness.js';
import {
  admin, call, consoleCred, consoleSession, createUser, gatewayPool, type L6Tenant, mintToken, rawInRequest, seedL6Tenants, workerPool,
} from '../layer6/l6-harness.js';

const DB = 'il_erp_l6i3_integration_test';
const RBAC = RBAC_MODULE.operations;

let S: L6Tenant;
let L: L6Tenant;
let s: Sessions;
let pool: Pool;
let wPool: Pool;
let ids: string[];

const refusal = async (p: Promise<unknown>): Promise<{ code?: string; message: string; detail?: string; constraint?: string }> => {
  try {
    await p;
  } catch (e) {
    return e as { code?: string; message: string; detail?: string };
  }
  throw new Error('expected a refusal, the call succeeded');
};
const q = async <T = Record<string, unknown>>(sql: string, args: unknown[] = []): Promise<T[]> =>
  admin(DB, async (c) => (await c.query(sql, args)).rows as T[]);
const logCount = async (t: L6Tenant) =>
  Number((await q<{ n: string }>('SELECT count(*) n FROM ledger.pii_access_logs WHERE tenant_id = $1', [t.tenantId]))[0]!.n);

/** Request context of the current transaction, read before the refused call (what the gateway knows). */
async function ctxOf(c: { query: Client['query'] }) {
  return (await c.query<{ tenant_id: string; actor_user_id: string | null; credential_kind: string; credential_id: string;
    request_id: string; client_ip: string | null }>(
    'SELECT tenant_id, actor_user_id, credential_kind, credential_id, request_id, host(client_ip) client_ip FROM ledger.l5_ctx()')).rows[0]!;
}

let opSeq = 0;
/** A real platform operator (global identity + hardware key), so the 0250 FKs accept it. */
async function mkOperator(): Promise<string> {
  opSeq += 1;
  return admin(DB, async (c) => {
    await c.query(`INSERT INTO ledger.oidc_issuers (issuer, jwks_uri) VALUES ('https://idp.synthetic.example', 'https://idp.synthetic.example/jwks')
                   ON CONFLICT DO NOTHING`);
    const g = (await c.query<{ id: string }>(
      `INSERT INTO ledger.global_identities (oidc_issuer, oidc_subject, primary_email_norm, email_verified)
       VALUES ('https://idp.synthetic.example', $1, $2, true) RETURNING id`,
      [`op-${randomUUID()}`, `op${opSeq}.${randomUUID().slice(0, 8)}@synthetic.example`])).rows[0]!.id;
    return (await c.query<{ id: string }>(
      `INSERT INTO ledger.platform_operators (global_identity_id, operator_code, full_name, operator_role, hw_webauthn_credential_id,
                                              hw_public_key_cose, hw_aaguid)
       VALUES ($1, $2, 'מפעיל סינתטי', 'PLATFORM_SECOPS', $3, $4, $5) RETURNING id`,
      [g, `OP-${randomUUID().slice(0, 8)}`, randomBytes(32), randomBytes(64), randomUUID()])).rows[0]!.id;
  });
}

async function bgInput(t: L6Tenant, o: Partial<OpenBreakGlassInput> = {}): Promise<OpenBreakGlassInput> {
  return {
    targetTenantId: t.tenantId, scopeKind: 'TENANT_READ_ONLY', operatorId: await mkOperator(), coApproverId: await mkOperator(),
    operatorChallengeSha256: randomBytes(32), coApproverChallengeSha256: randomBytes(32), incidentTicketRef: 'SOC-TICKET-I3-0001',
    justification: 'synthetic emergency: tenant reports wrong payroll totals', ttlMinutes: 15, clientIp: '198.51.100.30', ...o,
  };
}

const store = new MemoryQuarantineStore();
const cdrSql: ScanSql = (sql, params) => asRole(DB, 'il_erp_cdr_worker', null, async (c) => (await c.query(sql, params)).rows);
const pdf = (tag: string) => Buffer.from(`%PDF-1.7\n% synthetic ${tag} ${randomUUID()}\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n` +
  `2 0 obj << /Type /Pages /Count 1 >> endobj\n3 0 obj << /Type /Page /Parent 2 0 R >> endobj\n%%EOF\n`, 'latin1');

describe('Layer 6 integration lane I3 — links, persistence, privacy hooks', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    ({ sandbox: S, live: L } = await seedL6Tenants(DB));
    s = await sessions(DB, S);
    ids = await validIlIds(DB, 10);
    pool = gatewayPool(DB, 6);
    wPool = workerPool(DB, 6);
    await asPlatform(DB, null, 'il_erp_security_officer',
      `SELECT ledger.privacy_platform_officer_appoint('ממונה פלטפורמה סינתטי','dpo@platform.example','03-0000000','2026-01-01') r`);
  }, 300_000);
  afterAll(async () => {
    if (wPool) await wPool.end();
    if (pool) await pool.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  // ------------------------------------------------------------------------------------------------ task 1: FKs
  it('FKs: every I3 constraint exists and is VALIDATED; a forged operator id is refused; MFA keys exist and are never SHREDDED (#20)', async () => {
    const fks = await q<{ conname: string; convalidated: boolean }>(
      `SELECT conname, convalidated FROM pg_constraint WHERE conname LIKE 'fk_l6i3_%' AND contype = 'f' ORDER BY 1`);
    expect(fks.map((f) => f.conname)).toEqual([
      'fk_l6i3_bgal_co_approver', 'fk_l6i3_bgal_operator', 'fk_l6i3_bgr_operator', 'fk_l6i3_cd_scan_job', 'fk_l6i3_iabg_hw_factor',
      'fk_l6i3_mrb_kms_key', 'fk_l6i3_pal_break_glass', 'fk_l6i3_se_global_identity', 'fk_l6i3_si_dpo', 'fk_l6i3_sie_co_operator',
      'fk_l6i3_sie_operator', 'fk_l6i3_umf_kms_key']);
    expect(fks.every((f) => f.convalidated)).toBe(true);
    // composite where the target is a tenant table
    const composite = await q<{ conname: string; n: number }>(
      `SELECT conname, cardinality(conkey) n FROM pg_constraint
        WHERE conname IN ('fk_l6i3_iabg_hw_factor','fk_l6i3_cd_scan_job','fk_l6i3_umf_kms_key','fk_l6i3_mrb_kms_key') ORDER BY 1`);
    expect(composite.every((c) => c.n >= 2)).toBe(true);

    const forged = await refusal(openBreakGlass(wPool, await bgInput(S, { operatorId: randomUUID() }),
      { notifier: new LocalBreakGlassNotifier(), privacyOfficers: new DbPrivacyOfficerResolver(wPool) }));
    expect(forged.message).toMatch(/fk_l6i3_bgal_operator/);

    // MFA_SECRETS v1: P3 (0364) seeds it with the tenant (lane D's seed); I3's lazy function is now a no-op
    for (const t of [S, L]) {
      await admin(DB, (c) => c.query('SELECT ledger._l6i3_seed_mfa_kms_key($1, $2)', [t.tenantId, t.env]));
    }
    const keys = await q<{ tenant_id: string; key_version: number; status: string }>(
      `SELECT tenant_id, key_version, status FROM ledger.tenant_kms_keys WHERE key_purpose = 'MFA_SECRETS' AND tenant_id IN ($1, $2)`,
      [S.tenantId, L.tenantId]);
    expect(keys).toHaveLength(2);
    expect(keys.every((k) => k.key_version === 1 && k.status === 'ACTIVE')).toBe(true);
    const shred = await refusal(adminTx(DB, S.tenantId, (c) => c.query(
      `UPDATE ledger.tenant_kms_keys SET status = 'SHREDDED' WHERE tenant_id = $1 AND key_purpose = 'MFA_SECRETS'`, [S.tenantId])));
    expect(shred.message).toMatch(/KMS_SHRED_FORBIDDEN|check constraint|KMS_/);
  });

  it('FKs: a LOGIN_FAILED for an unknown identity is still recorded (identity NULL, note_code UNKNOWN_GLOBAL_IDENTITY)', async () => {
    const ghost = randomUUID();
    const ev = await recordLoginFailure(pool, ghost, 'BAD_PASSWORD', '198.51.100.40');
    const [row] = await q<{ global_identity_id: string | null; note: string; event_type: string }>(
      `SELECT global_identity_id, details_jsonb ->> 'note_code' note, event_type FROM ledger.security_events WHERE event_id = $1`,
      [ev.event_id]);
    expect(row).toEqual({ global_identity_id: null, note: 'UNKNOWN_GLOBAL_IDENTITY', event_type: 'LOGIN_FAILED' });
  });

  // ------------------------------------------------------------------------------------------------ task 2: persistence
  it('refused read -> transaction fails -> the DENY row and the PII_READ_REFUSED event exist (own transaction, security writer)', async () => {
    const n0 = await logCount(S);
    let ctx: Awaited<ReturnType<typeof ctxOf>> | null = null;
    const e = await refusal(rawInRequest(pool, { kind: 'CONSOLE_SESSION', session: s.operator }, 'CONSOLE', 'il_erp_tier2_draft',
      async (c) => {
        ctx = await ctxOf(c);
        return c.query(`SELECT ledger.read_payroll_batches(NULL, 10)`);
      }));
    expect(e.code).toBe('L5403');
    expect(e.message).toMatch(/^PERMISSION_DENIED: payroll\.read/);
    expect(await logCount(S)).toBe(n0);   // the request rolled back: its DENY row is gone
    const r = durableRefusalOf(e);
    expect(r).toMatchObject({ l6_durable: 'PII_READ_REFUSED', dataset_kind: 'PAYROLL', permission: 'payroll.read' });
    const c0 = ctx!;
    const rec = await recordDurableRefusal(pool, {
      tenantId: c0.tenant_id, actorUserId: c0.actor_user_id, credentialKind: 'CONSOLE_SESSION', credentialId: c0.credential_id,
      requestId: c0.request_id, clientIp: c0.client_ip }, r!);
    expect(rec.incident_opened).toBe(false);
    const [log] = await q<{ outcome: string; dataset_kind: string; request_id: string; actor_user_id: string; console_session_id: string }>(
      `SELECT outcome, dataset_kind, request_id, actor_user_id, console_session_id FROM ledger.pii_access_logs WHERE id = $1`,
      [rec.pii_access_log_id]);
    expect(log).toEqual({ outcome: 'DENY', dataset_kind: 'PAYROLL', request_id: c0.request_id, actor_user_id: S.operatorId,
      console_session_id: c0.credential_id });
    const [ev] = await q<{ event_type: string; severity: string; tenant_id: string; actor_user_id: string }>(
      `SELECT event_type, severity, tenant_id, actor_user_id FROM ledger.security_events WHERE event_id = $1`, [rec.event_id]);
    expect(ev).toEqual({ event_type: 'PII_READ_REFUSED', severity: 'WARN', tenant_id: S.tenantId, actor_user_id: S.operatorId });
    // the writer refuses a credential that is not this tenant's
    const bad = await refusal(recordDurableRefusal(pool, {
      tenantId: L.tenantId, actorUserId: c0.actor_user_id, credentialKind: 'CONSOLE_SESSION', credentialId: c0.credential_id,
      requestId: randomUUID(), clientIp: null }, r!));
    expect(bad.message).toMatch(/^CREDENTIAL_MISMATCH/);
    // tier roles cannot call the writer
    const tier = await refusal(asRole(DB, 'il_erp_tier3_post', S.tenantId, (c) => c.query(
      `SELECT ledger.l6e_record_refusal($1, NULL, 'WORKER', NULL, NULL, $2, NULL, '{}'::jsonb)`, [S.tenantId, randomUUID()])));
    expect(tier.message).toMatch(/permission denied/);
  });

  it('DLP auto-block -> transaction fails -> the flagged DENY row, the CRITICAL incident and the DLP_AUTO_BLOCKED event exist', async () => {
    const custA = await mkCustomer(DB, S, { vatId: ids[0]! });
    const custB = await mkCustomer(DB, S, { vatId: ids[1]! });
    await adminTx(DB, S.tenantId, (c) => c.query(
      `INSERT INTO ledger.dlp_alert_policies (tenant_id, resource_component, dataset_kind, max_rows_per_query, max_rows_rolling_24h,
                                              max_pct_of_table_24h, auto_block_on_breach)
       VALUES ($1,'GET /v1/customers/{id}/identity','CUSTOMERS',1,1,100,true)`, [S.tenantId]));
    const read = (cust: string, onCtx?: (x: Awaited<ReturnType<typeof ctxOf>>) => void) =>
      rawInRequest(pool, { kind: 'CONSOLE_SESSION', session: s.owner }, 'CONSOLE', 'il_erp_tier3_post', async (c) => {
        onCtx?.(await ctxOf(c));
        await c.query(`SELECT ledger.read_customer_identity($1)`, [cust]);
        await c.query('COMMIT');   // rawInRequest always rolls back; keep the first read (rolling window)
        await c.query('BEGIN');
      });
    await read(custA);
    const incidents = async () => Number((await q<{ n: string }>(
      `SELECT count(*) n FROM ledger.security_incidents WHERE tenant_id = $1 AND incident_kind = 'DLP_ANOMALY_BREACH' AND severity = 'CRITICAL'`,
      [S.tenantId]))[0]!.n);
    const inc0 = await incidents();
    const n0 = await logCount(S);
    let ctx: Awaited<ReturnType<typeof ctxOf>> | null = null;
    const e = await refusal(read(custB, (x) => { ctx = x; }));
    expect(e.message).toMatch(/^DLP_POLICY_AUTO_BLOCKED/);
    expect([await logCount(S), await incidents()]).toEqual([n0, inc0]);   // rolled back
    const r = durableRefusalOf(e)!;
    expect(r).toMatchObject({ l6_durable: 'DLP_AUTO_BLOCKED', dataset_kind: 'CUSTOMER_ID_VAT', target: custB });
    const c0 = ctx!;
    const rec = await recordDurableRefusal(pool, {
      tenantId: c0.tenant_id, actorUserId: c0.actor_user_id, credentialKind: 'CONSOLE_SESSION', credentialId: c0.credential_id,
      requestId: c0.request_id, clientIp: c0.client_ip }, r);
    expect(rec.incident_opened).toBe(true);
    const [log] = await q<{ outcome: string; dlp_anomaly_flag: boolean; target_resource_id: string }>(
      `SELECT outcome, dlp_anomaly_flag, target_resource_id FROM ledger.pii_access_logs WHERE id = $1`, [rec.pii_access_log_id]);
    expect(log).toEqual({ outcome: 'DENY', dlp_anomaly_flag: true, target_resource_id: custB });
    expect(await incidents()).toBe(inc0 + 1);
    const [ev] = await q<{ event_type: string; severity: string }>(
      `SELECT event_type, severity FROM ledger.security_events WHERE event_id = $1`, [rec.event_id]);
    expect(ev).toEqual({ event_type: 'DLP_AUTO_BLOCKED', severity: 'CRITICAL' });
  });

  it('lane A seam: l6a_emit_security_event stages the event; it commits with its caller and the drain chains it', async () => {
    const out = await adminTx(DB, S.tenantId, async (c) => {
      await c.query('SET LOCAL ROLE il_erp_guard');
      return (await c.query<{ r: Record<string, unknown> }>(
        `SELECT ledger.l6a_emit_security_event($1, 'MFA_CLONE_DETECTED', 'CRITICAL', '{"code":"SIGN_COUNT_REGRESSION"}'::jsonb) r`,
        [S.tenantId])).rows[0]!.r;
    });
    expect(out).toMatchObject({ event_type: 'MFA_CLONE_DETECTED', severity: 'CRITICAL', delivered: true, delivery: 'STAGED' });
    await drainSecurityEvents(pool);
    const count = async () => Number((await q<{ n: string }>(
      `SELECT count(*) n FROM ledger.security_events WHERE tenant_id = $1 AND event_type = 'MFA_CLONE_DETECTED'`, [S.tenantId]))[0]!.n);
    expect(await count()).toBe(1);
    // a caller that rolls back: the staged row is gone, the re-record (own transaction, security writer) keeps the event
    const lost = await admin(DB, async (c) => {
      await c.query('BEGIN');
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [S.tenantId]);
      await c.query('SET LOCAL ROLE il_erp_guard');
      const r = (await c.query<{ r: LaneAEmittedEvent }>(
        `SELECT ledger.l6a_emit_security_event($1, 'MFA_CLONE_DETECTED', 'CRITICAL', '{"code":"SIGN_COUNT_REGRESSION"}'::jsonb) r`,
        [S.tenantId])).rows[0]!.r;
      await c.query('ROLLBACK');
      return r;
    });
    await drainSecurityEvents(pool);
    expect(await count()).toBe(1);
    await reRecordLaneASecurityEvent(pool, lost);
    expect(await count()).toBe(2);
  });

  // ------------------------------------------------------------------------------------------------ task 4: lane B gate
  it('lane E -> lane B: a BOOKKEEPER whose lane B role lacks payroll.read passes lane E\'s map but is denied (fail-closed)', async () => {
    const ok = await rawInRequest(pool, { kind: 'CONSOLE_SESSION', session: s.bookkeeper }, 'CONSOLE', 'il_erp_tier3_post',
      async (c) => (await c.query<{ r: { count: number } }>(`SELECT ledger.read_payroll_batches(NULL, 10) r`)).rows[0]!.r);
    expect(ok.count).toBe(0);
    // a custom role (legacy class BOOKKEEPER, no payroll.read) through a real IAM change set: preview -> OWNER mints -> commit
    const iam = async (input: Record<string, unknown>) => {
      const pv = (await call(pool, consoleCred(s.bookkeeper), 'CONSOLE', RBAC.iam_change_set_preview!, input)).body as Record<string, string>;
      const tok = await mintToken(pool, s.owner, pv.preview_id!);
      return (await call(pool, consoleCred(s.bookkeeper), 'CONSOLE', RBAC.iam_change_set_commit!,
        { change_request_id: pv.change_request_id, approval_token_id: tok })).body as Record<string, unknown>;
    };
    await iam({ request_kind: 'ROLE_CREATE', spec: {
      role_code: 'BK_NO_PAYROLL', role_name: 'מנהל חשבונות ללא שכר', base_pg_tier: 'TIER3_POST', legacy_role_class: 'BOOKKEEPER',
      scope_branch_mode: 'ALL', scope_warehouse_mode: 'ALL', permissions: ['docs.read'] } });
    const [role] = await q<{ id: string }>(`SELECT id FROM ledger.tenant_roles WHERE tenant_id = $1 AND role_code = 'BK_NO_PAYROLL'`,
      [S.tenantId]);
    const userId = await createUser(DB, S, 'BOOKKEEPER', 'nopay');
    await iam({ request_kind: 'USER_ROLE_CHANGE', target_role_id: role!.id, beneficiary_user_id: userId, spec: {} });
    const [u] = await q<{ role: string }>('SELECT role FROM ledger.users WHERE id = $1', [userId]);
    expect(u!.role).toBe('BOOKKEEPER');   // lane E's map alone would allow payroll.read
    const sess = await consoleSession(DB, S, userId, { stepup: true });
    const n0 = await logCount(S);
    const e = await refusal(rawInRequest(pool, { kind: 'CONSOLE_SESSION', session: sess }, 'CONSOLE', 'il_erp_tier3_post',
      (c) => c.query(`SELECT ledger.read_payroll_batches(NULL, 10)`)));
    expect([e.code, e.message]).toEqual(['L5403', expect.stringMatching(/^PERMISSION_DENIED: payroll\.read/)]);
    expect(durableRefusalOf(e)).toMatchObject({ l6_durable: 'PII_READ_REFUSED', permission: 'payroll.read' });
    expect(await logCount(S)).toBe(n0);
    const fn = await q<{ volatile: string; secdef: boolean; owner: string; acl: string }>(
      `SELECT provolatile volatile, prosecdef secdef, pg_get_userbyid(proowner) owner, proacl::text acl FROM pg_proc
        WHERE oid = 'ledger._l6e_role_allows(text,text)'::regprocedure`);
    expect(fn[0]).toEqual({ volatile: 'v', secdef: true, owner: 'il_erp_guard', acl: '{il_erp_guard=X/il_erp_guard}' });
  });

  // ------------------------------------------------------------------------------------------------ task 3: lane E <-> C
  it('break-glass: the DPO resolver feeds the notice; payroll is refused without an officer grant (P3); a live session reads cash flow through lane E and the read is logged with break_glass_id; revoked = refused', async () => {
    const officer = await admin(DB, async (c) => (await c.query<{ r: string }>(
      `SELECT ledger.l6e_resolve_privacy_officer($1) r`, [S.tenantId])).rows[0]!.r);
    expect(officer).toMatch(/^[0-9a-f-]{36}$/);
    const notifier = new LocalBreakGlassNotifier();
    const input = await bgInput(S);
    const g = await openBreakGlass(wPool, input, { notifier, privacyOfficers: new DbPrivacyOfficerResolver(wPool) });
    expect(g.notified).toBe(true);
    expect(notifier.sent.map((n) => n.recipientRef)).toContain(`PRIVACY_OFFICER:${officer}`);
    // P3 (0361), owner decision 1: payroll needs the tenant privacy officer's grant (tests/layer6-p3 covers the grant)
    const noGrant = await refusal(withBreakGlassSession(wPool, g.sessionToken, randomUUID(), '198.51.100.30', (c) =>
      c.query(`SELECT ledger.read_payroll_batches(NULL, 10)`)));
    expect([noGrant.code, noGrant.message]).toEqual(['L5403', expect.stringMatching(/^BREAK_GLASS_PII_GRANT_REQUIRED/)]);
    // P3 (0362), owner decision 2: S has no own officer, so the platform DPO took the notice and S got a DPO_MISSING warning
    await drainSecurityEvents(wPool);
    const [miss] = await q<{ n: string }>(
      `SELECT count(*) n FROM ledger.security_events WHERE tenant_id = $1 AND break_glass_id = $2 AND event_type = 'DPO_MISSING'`,
      [S.tenantId, g.breakGlassId]);
    expect(Number(miss!.n)).toBe(1);
    const n0 = await logCount(S);
    const got = await withBreakGlassSession(wPool, g.sessionToken, randomUUID(), '198.51.100.30', async (c) =>
      (await c.query<{ r: unknown }>(`SELECT ledger.read_bank_cashflow_actuals(current_date - 7, current_date) r`)).rows[0]!.r);
    expect(got).toBeTruthy();
    expect(await logCount(S)).toBe(n0 + 1);
    const [log] = await q<{ credential_kind: string; break_glass_id: string; outcome: string; actor_user_id: string | null }>(
      `SELECT credential_kind, break_glass_id, outcome, actor_user_id FROM ledger.pii_access_logs
        WHERE tenant_id = $1 ORDER BY chain_seq DESC LIMIT 1`, [S.tenantId]);
    expect(log).toEqual({ credential_kind: 'BREAK_GLASS', break_glass_id: g.breakGlassId, outcome: 'ALLOW', actor_user_id: null });
    const [ev] = await q<{ n: string }>(
      `SELECT count(*) n FROM ledger.security_events WHERE break_glass_id = $1 AND event_type = 'BREAK_GLASS_READ'`, [g.breakGlassId]);
    expect(Number(ev!.n)).toBeGreaterThanOrEqual(1);
    // privacy.manage is never a break-glass permission
    const manage = await refusal(withBreakGlassSession(wPool, g.sessionToken, randomUUID(), '198.51.100.30', (c) =>
      c.query(`SELECT ledger.privacy_read_pii_access_log(NULL, NULL, 10)`)));
    expect(manage.message).toMatch(/permission denied|PERMISSION_DENIED/);
    // a platform-scope session (no tenant) gets no tenant PII
    const pg = await openBreakGlass(wPool, await bgInput(S, { targetTenantId: null, scopeKind: 'PLATFORM_CLUSTER_MAINT' }),
      { notifier: new LocalBreakGlassNotifier(), privacyOfficers: new DbPrivacyOfficerResolver(wPool) });
    const plat = await refusal(withBreakGlassSession(wPool, pg.sessionToken, randomUUID(), '198.51.100.30', (c) =>
      c.query(`SELECT ledger.read_payroll_batches(NULL, 10)`)));
    // lane C refuses it at session start; 0252's _l6e_require refuses a tenant-less break-glass context as a second wall
    expect([plat.code, plat.message]).toEqual(['L5403', expect.stringMatching(/^BREAK_GLASS_SCOPE_NOT_SERVED|^PERMISSION_DENIED/)]);
    await revokeBreakGlassByOperator(wPool, g.breakGlassId, input.operatorId, 'operator closes the ticket');
    const revoked = await refusal(withBreakGlassSession(wPool, g.sessionToken, randomUUID(), '198.51.100.30', (c) =>
      c.query(`SELECT ledger.read_payroll_batches(NULL, 10)`)));
    expect(revoked.message).toMatch(/BREAK_GLASS_REVOKED|BREAK_GLASS_/);
  });

  it('PII_ACCESS_ARCHIVE: every pii_access_logs row is exported once per tenant cursor; a stale or forged ack is refused', async () => {
    const sink = new LocalPiiArchiveSink();
    const run1 = await runPiiArchiveExport(wPool, sink, { batchSize: 3 });
    const [total] = await q<{ n: string }>('SELECT count(*) n FROM ledger.pii_access_logs');
    expect(run1.rows).toBe(Number(total!.n));
    expect(sink.rows.size).toBe(Number(total!.n));
    expect([...sink.rows.values()].every((r) => !('query_filter_jsonb' in r) && !('subjects' in r))).toBe(true);
    const run2 = await runPiiArchiveExport(wPool, sink);
    expect(run2.rows).toBe(0);
    const [cur] = await q<{ last_chain_seq: string; last_row_hash: Buffer }>(
      'SELECT last_chain_seq, last_row_hash FROM ledger.pii_access_archive_cursors WHERE tenant_id = $1', [S.tenantId]);
    const stale = await refusal(piiArchiveAck(wPool, S.tenantId, 0, Number(cur!.last_chain_seq), cur!.last_row_hash.toString('hex'), 1));
    expect(stale.message).toMatch(/^SIEM_WATERMARK_CONFLICT/);
    // a new row, then an ack with a forged hash
    await rawInRequest(pool, { kind: 'CONSOLE_SESSION', session: s.owner }, 'CONSOLE', 'il_erp_tier3_post', async (c) => {
      await c.query(`SELECT ledger.read_payroll_batches(NULL, 10)`);
      await c.query('COMMIT');
      await c.query('BEGIN');
    });
    const forged = await refusal(piiArchiveAck(wPool, S.tenantId, Number(cur!.last_chain_seq), Number(cur!.last_chain_seq) + 1,
      '00'.repeat(32), 1));
    expect(forged.message).toMatch(/^SIEM_ACK_MISMATCH/);
    expect((await runPiiArchiveExport(wPool, sink)).rows).toBe(1);
    // tier roles cannot read the stream
    const tier = await refusal(asRole(DB, 'il_erp_tier3_post', S.tenantId, (c) => c.query('SELECT ledger.l6e_pii_archive_fetch(10)')));
    expect(tier.message).toMatch(/permission denied/);
  });

  // ------------------------------------------------------------------------------------------------ tasks 5-7: AP inbox
  it('ap_inbox_files: tier roles and the CPA auditor cannot SELECT any object URI column; other columns stay readable', async () => {
    for (const role of ['il_erp_tier1_ro', 'il_erp_tier2_draft', 'il_erp_tier2_issue', 'il_erp_tier3_post', 'il_erp_cpa_auditor']) {
      for (const col of ['storage_uri', 'quarantine_uri', 'clean_uri', 'original_worm_uri']) {
        const e = await refusal(asRole(DB, role, S.tenantId, (c) => c.query(`SELECT ${col} FROM ledger.ap_inbox_files LIMIT 1`)));
        expect(e.code, `${role}.${col}`).toBe('42501');
      }
      await asRole(DB, role, S.tenantId, (c) => c.query('SELECT id, scan_status, file_sha256, retain_until FROM ledger.ap_inbox_files LIMIT 1'));
      const star = await refusal(asRole(DB, role, S.tenantId, (c) => c.query('SELECT * FROM ledger.ap_inbox_files LIMIT 1')));
      expect(star.code, role).toBe('42501');
    }
    const acl = await q<{ n: number }>(
      `SELECT count(*)::int n FROM aclexplode((SELECT relacl FROM pg_class WHERE oid = 'ledger.ap_inbox_files'::regclass)) a
        WHERE a.privilege_type = 'SELECT' AND a.grantee::regrole::text IN
              ('il_erp_tier1_ro','il_erp_tier2_draft','il_erp_tier2_issue','il_erp_tier3_post','il_erp_cpa_auditor')`);
    expect(acl[0]!.n).toBe(0);
  });

  it('legacy CLEAN_CDR_READY without clean_uri: never served (servable + download grant refuse), re-scanned by the cdr worker, then served clean', async () => {
    const bytes = pdf('legacy');
    const uri = `s3://il-erp-quarantine/${S.tenantId}/legacy-${randomUUID()}.pdf`;
    store.put(uri, bytes, 'v-legacy-1');
    const fileId = await adminTx(DB, S.tenantId, async (c) => {
      await c.query('SET LOCAL ROLE il_erp_guard');
      return (await c.query<{ id: string }>(
        `INSERT INTO ledger.ap_inbox_files (tenant_id, environment, source_channel, file_sha256, quarantine_uri, uploaded_by,
                                            scan_status)
         VALUES ($1, $2, 'EMAIL', $3, $4, $5, 'CLEAN_CDR_READY') RETURNING id`,
        [S.tenantId, S.env, createHash('sha256').update(bytes).digest(), uri, S.ownerId])).rows[0]!.id;
    });
    const servable = () => asRole(DB, 'il_erp_tier1_ro', S.tenantId, async (c) =>
      (await c.query<{ r: { clean_uri: string } }>(`SELECT ledger.l6d_attachment_servable($1) r`, [fileId])).rows[0]!.r);
    const e = await refusal(servable());
    expect([e.code, e.message]).toEqual(['L5409', expect.stringMatching(/^ATTACHMENT_RESCAN_REQUIRED/)]);
    const dl = await refusal(rawInRequest(pool, { kind: 'CONSOLE_SESSION', session: s.owner }, 'CONSOLE', 'il_erp_tier3_post',
      (c) => c.query(`SELECT ledger.privacy_issue_attachment_download($1)`, [fileId])));
    expect([dl.code, dl.message]).toEqual(['L5409', expect.stringMatching(/^ATTACHMENT_RESCAN_REQUIRED/)]);

    const queued = await requeueLegacyCleanFiles(cdrSql, store);
    expect(queued).toEqual([{ ap_inbox_file_id: fileId, scan_job_id: expect.stringMatching(/^[0-9a-f-]{36}$/) }]);
    const [mid] = await q<{ scan_status: string }>('SELECT scan_status FROM ledger.ap_inbox_files WHERE id = $1', [fileId]);
    expect(mid!.scan_status).toBe('QUARANTINED');
    expect((await refusal(servable())).message).toMatch(/^ATTACHMENT_NOT_SERVABLE/);
    const done = await new ScanWorker(cdrSql, new StubScanner(), store, 'i3-cdr-1').runOnce();
    expect(done).toEqual([expect.objectContaining({ scan_status: 'CLEAN_CDR_READY' })]);
    expect((await servable()).clean_uri).toMatch(/^s3:\/\/il-erp-cdr-clean\//);
    expect(await requeueLegacyCleanFiles(cdrSql, store)).toEqual([]);
  });

  it('il_erp_cdr_worker: owns the scan-worker functions; il_erp_sig_verifier no longer leases or completes scan jobs', async () => {
    for (const fn of ['ledger.l6d_scan_job_lease(text,integer,integer)', 'ledger.l6d_scan_job_complete(uuid,text,jsonb)',
      'ledger.l6d_scan_job_expire_stale()', 'ledger.l6d_scan_job_enqueue(text,uuid,text,text,bytea,bigint,date)',
      'ledger.l6d_legacy_rescan_list(integer)', 'ledger.l6d_legacy_rescan_enqueue(uuid,uuid,text,text,bigint)']) {
      const [r] = await q<{ cdr: boolean; sig: boolean }>(
        `SELECT has_function_privilege('il_erp_cdr_worker', $1, 'EXECUTE') cdr, has_function_privilege('il_erp_sig_verifier', $1, 'EXECUTE') sig`,
        [fn]);
      expect(r, fn).toEqual({ cdr: true, sig: false });
    }
    const e = await refusal(asRole(DB, 'il_erp_sig_verifier', null, (c) => c.query(`SELECT ledger.l6d_scan_job_lease('x', 60, 1)`)));
    expect(e.code).toBe('42501');
    const [role] = await q<{ rolcanlogin: boolean; rolinherit: boolean; rolbypassrls: boolean }>(
      `SELECT rolcanlogin, rolinherit, rolbypassrls FROM pg_roles WHERE rolname = 'il_erp_cdr_worker'`);
    expect(role).toEqual({ rolcanlogin: false, rolinherit: false, rolbypassrls: false });
  });

  it('gateway: a refused PII read through the real gateway rolls back, then the gateway records the DENY row and the PII_READ_REFUSED event', async () => {
    const before = await q<{ n: string }>(
      `SELECT count(*) n FROM ledger.security_events WHERE tenant_id = $1 AND event_type = 'PII_READ_REFUSED'`, [S.tenantId]);
    const denies0 = await q<{ n: string }>(
      `SELECT count(*) n FROM ledger.pii_access_logs WHERE tenant_id = $1 AND outcome = 'DENY' AND dataset_kind = 'PAYROLL'`, [S.tenantId]);
    const e = await run(pool, s.operator, P.privacy_read_payroll_batches, {}).then(() => null, (x: { status: number; code: string }) => x);
    expect(e).toMatchObject({ status: 403 });
    expect(JSON.stringify(e)).not.toMatch(/l6_durable/);   // DETAIL never reaches the client
    const after = await q<{ n: string }>(
      `SELECT count(*) n FROM ledger.security_events WHERE tenant_id = $1 AND event_type = 'PII_READ_REFUSED'`, [S.tenantId]);
    const denies1 = await q<{ n: string }>(
      `SELECT count(*) n FROM ledger.pii_access_logs WHERE tenant_id = $1 AND outcome = 'DENY' AND dataset_kind = 'PAYROLL'`, [S.tenantId]);
    expect(Number(after[0]!.n)).toBe(Number(before[0]!.n) + 1);
    expect(Number(denies1[0]!.n)).toBe(Number(denies0[0]!.n) + 1);
  });
});
