// Layer 6 phase 2 lane P3 — privacy owner decisions and the lane C/D/E leftovers (migrations 0360-0364).
//   decision 1: a break-glass session reads payroll / supplier bank / ID numbers only with the tenant privacy
//               officer's grant for one named incident (0361)
//   decision 2: the platform DPO gets notices only; DPO steps need the tenant's own officer; DPO_MISSING warning (0362)
//   catalog:    approver codes for 5 action types + lane E read codes; lane E relies on the catalog (0360)
//   leftovers:  purge keeps unexported rows, SIEM serves PII_ACCESS_ARCHIVE (0363); MFA key seed + 2 FKs (0364)
// 100% synthetic data. No external service: the notifier and the archive sink are local stubs.
import { randomBytes, randomUUID } from 'node:crypto';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { RBAC_MODULE } from '../../src/layer6/b-rbac/routes.js';
import {
  LocalBreakGlassNotifier, openBreakGlass, type OpenBreakGlassInput, withBreakGlassSession, DbPrivacyOfficerResolver,
  revokeBreakGlassByOperator,
  StaticPrivacyOfficerResolver,
} from '../../src/layer6/c-security/break-glass.js';
import { SECURITY_OPERATIONS as SEC } from '../../src/layer6/c-security/routes.js';
import { drainSecurityEvents } from '../../src/layer6/c-security/security-events.js';
import { LocalPiiArchiveSink, runPiiArchiveExport } from '../../src/layer6/e-privacy/pii-archive.js';
import { createFreshTestDatabase, dropTestDatabase, enablePack, seedRing4Tenant, t3 } from '../ring4/db-harness.js';
import { syntheticVat } from '../layer6-a/l6a-harness.js';
import { asRole } from '../layer6-d/l6d-harness.js';
import {
  adminTx, asPlatform, mkCustomer, mkSupplier, P, refusal, run, seedBankDirectory, sessions, type Sessions,
  validBankAccounts,
  validIlIds,
} from '../layer6-e/e-harness.js';
import {
  admin, call, consoleCred, consoleSession, createUser, gatewayPool, type L6Tenant, mintToken, rawInRequest, seedL6Tenant, workerPool,
  seedL6Tenants,
} from '../layer6/l6-harness.js';

const DB = 'il_erp_l6p3_privacy_test';
const RBAC = RBAC_MODULE.operations;
const IP = '198.51.100.60';

let S: L6Tenant;   // gets its own privacy officer (linked to its OWNER)
let L: L6Tenant;   // never gets one: the platform DPO serves it for notices only
let s: Sessions;
let pool: Pool;
let wPool: Pool;
let platformDpo = '';
let supplierS = '';
let customerS = '';

const q = async <T = Record<string, unknown>>(sql: string, args: unknown[] = []): Promise<T[]> =>
  admin(DB, async (c) => (await c.query(sql, args)).rows as T[]);
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const codeOf = (e: { code?: string; message: string }) => `${e.code ?? ''} ${e.message}`;

let opSeq = 0;
/** A real platform operator (global identity + hardware key), as lane I3's tests make one. */
async function mkOperator(): Promise<string> {
  opSeq += 1;
  return admin(DB, async (c) => {
    await c.query(`INSERT INTO ledger.oidc_issuers (issuer, jwks_uri) VALUES ('https://idp.synthetic.example', 'https://idp.synthetic.example/jwks')
                   ON CONFLICT DO NOTHING`);
    const g = (await c.query<{ id: string }>(
      `INSERT INTO ledger.global_identities (oidc_issuer, oidc_subject, primary_email_norm, email_verified)
       VALUES ('https://idp.synthetic.example', $1, $2, true) RETURNING id`,
      [`op-${randomUUID()}`, `p3op${opSeq}.${randomUUID().slice(0, 8)}@synthetic.example`])).rows[0]!.id;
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
    operatorChallengeSha256: randomBytes(32), coApproverChallengeSha256: randomBytes(32), incidentTicketRef: 'SOC-TICKET-P3-0001',
    justification: 'synthetic emergency: tenant reports a broken payroll export', ttlMinutes: 15, clientIp: IP, ...o,
  };
}

/** A break-glass session opened with the DEFAULT privacy-officer resolver (P3: openBreakGlass builds the DB one). */
async function openSession(t: L6Tenant) {
  const g = await openBreakGlass(wPool, await bgInput(t), { notifier: new LocalBreakGlassNotifier() });
  expect(g.notified).toBe(true);
  return g;
}
const inSession = <T>(token: string, sql: string, args: unknown[] = []) =>
  withBreakGlassSession(wPool, token, randomUUID(), IP, async (c) => (await c.query<{ r: T }>(sql, args)).rows[0]!.r);
const readPayroll = (token: string) => inSession<{ count: number }>(token, 'SELECT ledger.read_payroll_batches(NULL, 10) r');
const readSupplier = (token: string) => inSession(token, 'SELECT ledger.read_supplier_bank($1, NULL) r', [supplierS]);
const readCustomer = (token: string) => inSession(token, 'SELECT ledger.read_customer_identity($1, NULL) r', [customerS]);

async function openIncident(t: L6Tenant, title: string): Promise<string> {
  return asRole(DB, 'il_erp_security_writer', null, async (c) => (await c.query<{ r: { incident_id: string } }>(
    `SELECT ledger.sec_incident_open_by_system($1,'DETECTOR','DATA_EXFILTRATION','MEDIUM','MEDIUM',$2,now(),'{payroll}',NULL,NULL) r`,
    [t.tenantId, title])).rows[0]!.r.incident_id);
}

/** incident transition: preview (BOOKKEEPER step-up) -> OWNER mints -> commit */
async function transition(t: L6Tenant, incidentId: string, tr: Record<string, unknown>) {
  const bk = await consoleSession(DB, t, t.approverId, { stepup: true });
  const owner = await consoleSession(DB, t, t.ownerId);
  const pv = (await call(pool, consoleCred(bk), 'CONSOLE', SEC.sec_incident_transition_preview,
    { incident_id: incidentId, transition: tr })).body as { preview_id: string };
  const token = await mintToken(pool, owner, pv.preview_id);
  return (await call(pool, consoleCred(bk), 'CONSOLE', SEC.sec_incident_transition_commit,
    { incident_id: incidentId, transition: tr, approval_token_id: token })).body as Record<string, unknown>;
}

const grant = (sess: Sessions['owner'], input: Record<string, unknown>) =>
  run<Record<string, unknown>>(pool, sess, P.privacy_break_glass_pii_grant!, {
    reason: 'synthetic: the officer approves this read for the incident', ...input });

describe('Layer 6 phase 2 lane P3 — privacy decisions, catalog, archive, KMS seed, FKs', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    ({ sandbox: S, live: L } = await seedL6Tenants(DB));
    s = await sessions(DB, S);
    pool = gatewayPool(DB, 6);
    wPool = workerPool(DB, 6);
    platformDpo = (await asPlatform<{ r: { id: string } }>(DB, null, 'il_erp_security_officer',
      `SELECT ledger.privacy_platform_officer_appoint('ממונה פלטפורמה סינתטי','dpo@platform.example','03-0000000','2026-01-01') r`)).r.id;
    await seedBankDirectory(DB);
    const [vat] = await validIlIds(DB, 1, 300_000_000);
    const [acct] = await validBankAccounts(DB, 1);
    supplierS = await mkSupplier(DB, S, vat!, acct!);
    const [cid] = await validIlIds(DB, 1, 310_000_000);
    customerS = await mkCustomer(DB, S, { vatId: cid! });
    // no payroll row: payroll_batches needs PACK_FINANCE_OPS; the read is still checked and logged with 0 rows
  }, 300_000);
  afterAll(async () => {
    if (wPool) await wPool.end();
    if (pool) await pool.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  // ================================================================================================ task 3: catalog
  it('P3-01 catalog: the 5 approver codes list their action types; the 7 lane E codes exist', async () => {
    const rows = await q<{ permission_code: string; tiers: string[]; types: string[]; pii: boolean }>(
      `SELECT permission_code, allowed_pg_tiers tiers, approves_action_types types, is_sensitive_pii pii
         FROM ledger.permission_catalog WHERE permission_code = ANY ($1) ORDER BY 1`,
      [['iam.approve_mfa_recovery', 'kms.rotate_key', 'security.manage_ip_allowlist', 'security.declare_incident',
        'iam.owner_stepup_self_approval', 'suppliers.bank_read', 'customers.id_read', 'attachments.download', 'privacy.read',
        'privacy.manage', 'privacy.dsar_manage', 'privacy.break_glass_approve']]);
    const by = Object.fromEntries(rows.map((r) => [r.permission_code, r]));
    expect(rows).toHaveLength(12);
    expect(by['iam.approve_mfa_recovery']!.types).toEqual(['ENROLL_MFA_RECOVERY']);
    expect(by['kms.rotate_key']!.types).toEqual(['ROTATE_KMS_KEY']);
    expect(by['security.manage_ip_allowlist']!.types).toEqual(['MANAGE_IP_ALLOWLIST']);
    expect(by['security.declare_incident']!.types).toEqual(['DECLARE_SECURITY_INCIDENT']);
    expect(by['iam.owner_stepup_self_approval']!.types).toEqual(['OWNER_STEPUP_SELF_APPROVAL', 'SOLO_OWNER_STEPUP']);
    expect(by['attachments.download']!.tiers).toEqual(['TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST']);
    expect(by['privacy.read']!.tiers).toEqual(['TIER3_POST', 'CPA_AUDITOR']);
    expect([by['suppliers.bank_read']!.pii, by['customers.id_read']!.pii]).toEqual([true, true]);
    // each action type is approved by exactly one catalog code now (no longer "any approver passes")
    const [one] = await q<{ n: number }>(
      `SELECT count(*)::int n FROM ledger.permission_catalog c, unnest(c.approves_action_types) t
        WHERE t IN ('ENROLL_MFA_RECOVERY','ROTATE_KMS_KEY','MANAGE_IP_ALLOWLIST','DECLARE_SECURITY_INCIDENT','OWNER_STEPUP_SELF_APPROVAL')`);
    expect(one!.n).toBe(5);
  });

  it('P3-02 approvers per code: OWNER and BOOKKEEPER pass every new approver code; OPERATOR, READONLY and a BOOKKEEPER-class role without the code are refused', async () => {
    const types = ['ENROLL_MFA_RECOVERY', 'ROTATE_KMS_KEY', 'MANAGE_IP_ALLOWLIST', 'DECLARE_SECURITY_INCIDENT', 'OWNER_STEPUP_SELF_APPROVAL'];
    const permitted = async (userId: string, type: string) => (await q<{ ok: boolean }>(
      'SELECT ledger._approval_approver_permitted($1, $2, $3) ok', [S.tenantId, userId, type]))[0]!.ok;
    for (const type of types) {
      expect(await permitted(S.ownerId, type), `OWNER ${type}`).toBe(true);
      expect(await permitted(S.approverId, type), `BOOKKEEPER ${type}`).toBe(true);
      expect(await permitted(S.operatorId, type), `OPERATOR ${type}`).toBe(false);
      expect(await permitted(s.readonlyId, type), `READONLY ${type}`).toBe(false);
    }
    // the registry still narrows four of them to OWNER; ENROLL_MFA_RECOVERY stays OWNER or BOOKKEEPER
    const reg = await q<{ action_type: string; roles: string[] | null }>(
      `SELECT action_type, allowed_approver_roles roles FROM ledger.approval_action_registry WHERE action_type = ANY ($1) ORDER BY 1`,
      [types]);
    expect(Object.fromEntries(reg.map((r) => [r.action_type, r.roles]))).toEqual({
      DECLARE_SECURITY_INCIDENT: ['OWNER'], ENROLL_MFA_RECOVERY: null, MANAGE_IP_ALLOWLIST: ['OWNER'],
      OWNER_STEPUP_SELF_APPROVAL: ['OWNER'], ROTATE_KMS_KEY: ['OWNER'] });
  });

  it('P3-03 lane E relies on the catalog for every code: a BOOKKEEPER-class role without suppliers.bank_read / customers.id_read / iam.approve_mfa_recovery is refused (lane E map alone would allow)', async () => {
    // matrix of the lane B side for every lane E code (system roles)
    const cpaId = await createUser(DB, S, 'CPA_AUDITOR', 'p3cpa');
    const allowed = async (userId: string, code: string) => (await q<{ a: boolean }>(
      `SELECT COALESCE((ledger.iam_evaluate_access($1, $2, $3) ->> 'allowed')::boolean, false) a`, [S.tenantId, userId, code]))[0]!.a;
    const users = { OWNER: S.ownerId, BOOKKEEPER: S.approverId, OPERATOR: S.operatorId, READONLY: s.readonlyId, CPA: cpaId };
    const want: Record<string, string[]> = {
      'suppliers.bank_read': ['OWNER', 'BOOKKEEPER'], 'customers.id_read': ['OWNER', 'BOOKKEEPER'],
      'attachments.download': ['OWNER', 'BOOKKEEPER', 'OPERATOR'], 'privacy.read': ['OWNER', 'BOOKKEEPER', 'CPA'],
      'privacy.manage': ['OWNER', 'BOOKKEEPER'], 'privacy.dsar_manage': ['OWNER', 'BOOKKEEPER'],
      'privacy.break_glass_approve': ['OWNER', 'BOOKKEEPER'],
    };
    for (const [code, roles] of Object.entries(want)) {
      for (const [role, id] of Object.entries(users)) {
        expect(await allowed(id, code), `${role} ${code}`).toBe(roles.includes(role));
      }
    }
    // functional: system roles through the real read functions
    const read = (sess: Sessions['owner'], role: string, sql: string, args: unknown[]) =>
      rawInRequest(pool, { kind: 'CONSOLE_SESSION', session: sess }, 'CONSOLE', role, async (c) => (await c.query(sql, args)).rows);
    await read(s.owner, 'il_erp_tier3_post', 'SELECT ledger.read_supplier_bank($1, NULL)', [supplierS]);
    await read(s.bookkeeper, 'il_erp_tier3_post', 'SELECT ledger.read_customer_identity($1, NULL)', [customerS]);
    const op = await refusal(read(s.operator, 'il_erp_tier2_draft', 'SELECT ledger.read_supplier_bank($1, NULL)', [supplierS]));
    expect(op.message).toMatch(/^PERMISSION_DENIED: suppliers\.bank_read/);

    // a custom role (legacy class BOOKKEEPER) with docs.read only, through a real IAM change set
    const iam = async (input: Record<string, unknown>) => {
      const pv = (await call(pool, consoleCred(s.bookkeeper), 'CONSOLE', RBAC.iam_change_set_preview!, input)).body as Record<string, string>;
      const tok = await mintToken(pool, s.owner, pv.preview_id!);
      return (await call(pool, consoleCred(s.bookkeeper), 'CONSOLE', RBAC.iam_change_set_commit!,
        { change_request_id: pv.change_request_id, approval_token_id: tok })).body as Record<string, unknown>;
    };
    await iam({ request_kind: 'ROLE_CREATE', spec: {
      role_code: 'BK_NO_PII', role_name: 'מנהל חשבונות ללא מידע רגיש', base_pg_tier: 'TIER3_POST', legacy_role_class: 'BOOKKEEPER',
      scope_branch_mode: 'ALL', scope_warehouse_mode: 'ALL', permissions: ['docs.read'] } });
    const [role] = await q<{ id: string }>(`SELECT id FROM ledger.tenant_roles WHERE tenant_id = $1 AND role_code = 'BK_NO_PII'`,
      [S.tenantId]);
    const userId = await createUser(DB, S, 'BOOKKEEPER', 'p3nopii');
    await iam({ request_kind: 'USER_ROLE_CHANGE', target_role_id: role!.id, beneficiary_user_id: userId, spec: {} });
    expect((await q<{ role: string }>('SELECT role FROM ledger.users WHERE id = $1', [userId]))[0]!.role).toBe('BOOKKEEPER');
    const sess = await consoleSession(DB, S, userId, { stepup: true });
    for (const [sql, args, code] of [
      ['SELECT ledger.read_supplier_bank($1, NULL)', [supplierS], 'suppliers.bank_read'],
      ['SELECT ledger.read_customer_identity($1, NULL)', [customerS], 'customers.id_read'],
    ] as const) {
      const e = await refusal(read(sess, 'il_erp_tier3_post', sql, [...args]));
      expect([e.code, e.message], code).toEqual(['L5403', expect.stringMatching(new RegExp(`^PERMISSION_DENIED: ${code.replace('.', '\\.')}`))]);
    }
    const dsar = await refusal(run(pool, sess, P.privacy_dsar_list!, {}));
    expect(codeOf(dsar)).toMatch(/PERMISSION_DENIED|privacy\./);
    // the approver side relies on the catalog too
    expect((await q<{ ok: boolean }>('SELECT ledger._approval_approver_permitted($1, $2, $3) ok',
      [S.tenantId, userId, 'ENROLL_MFA_RECOVERY']))[0]!.ok).toBe(false);
  });

  // ================================================================================================ decision 1
  it('P3-04 decision 1: by default a break-glass session reads NO payroll, supplier bank or ID numbers; cash flow stays readable', async () => {
    const g = await openSession(S);
    for (const [read, ds] of [[readPayroll, 'PAYROLL'], [readSupplier, 'SUPPLIER_BANK'], [readCustomer, 'CUSTOMER_ID_VAT']] as const) {
      const e = await refusal(read(g.sessionToken));
      expect([e.code, e.message], ds).toEqual(['L5403', expect.stringMatching(new RegExp(`^BREAK_GLASS_PII_GRANT_REQUIRED: .*\\(${ds}\\)`))]);
      expect((e as { detail?: string }).detail).toMatch(/"l6_durable": ?"PII_READ_REFUSED"/);
    }
    const cash = await inSession(g.sessionToken, 'SELECT ledger.read_bank_cashflow_actuals(current_date - 7, current_date) r');
    expect(cash).toBeTruthy();
  });

  it('P3-05 decision 1 + 2: the grant needs the tenant\'s OWN officer: none -> DPO_MISSING (the platform DPO cannot approve); a non-officer -> DPO_APPROVAL_REQUIRED; a break-glass session cannot approve', async () => {
    const g = await openSession(S);
    const inc = await openIncident(S, 'synthetic payroll export fault');
    const none = await refusal(grant(s.owner, { break_glass_id: g.breakGlassId, incident_id: inc, dataset_kinds: ['PAYROLL'] }));
    expect(codeOf(none)).toMatch(/DPO_MISSING/);
    // appoint S's own officer, linked to the OWNER user
    const off = await run<{ id: string }>(pool, s.owner, P.privacy_officer_appoint!,
      { full_name: 'ממונה פרטיות סינתטי', email: 'dpo@tenant-s.example', is_external: false, linked_user_id: S.ownerId });
    expect((await q<{ r: string }>('SELECT ledger.l6e_tenant_privacy_officer($1) r', [S.tenantId]))[0]!.r).toBe(off.id);
    // the resolver: own officer for steps, own-or-platform for notices
    const res = new DbPrivacyOfficerResolver(wPool);
    expect(await res.resolveOwn(S.tenantId)).toBe(`PRIVACY_OFFICER:${off.id}`);
    expect(await res.resolveOwn(L.tenantId)).toBeNull();
    expect(await res.resolve(L.tenantId)).toBe(`PRIVACY_OFFICER:${platformDpo}`);
    const st = new StaticPrivacyOfficerResolver(new Map([[S.tenantId, off.id]]), platformDpo);
    expect([await st.resolveOwn(L.tenantId), await st.resolve(L.tenantId)]).toEqual([null, `PRIVACY_OFFICER:${platformDpo}`]);
    // a BOOKKEEPER holds privacy.break_glass_approve but is not the officer
    const bk = await refusal(grant(s.bookkeeper, { break_glass_id: g.breakGlassId, incident_id: inc, dataset_kinds: ['PAYROLL'] }));
    expect(codeOf(bk)).toMatch(/DPO_APPROVAL_REQUIRED/);
    // tier 3 only: an OPERATOR session (tier 2) has no EXECUTE
    const op = await refusal(grant(s.operator, { break_glass_id: g.breakGlassId, incident_id: inc, dataset_kinds: ['PAYROLL'] }));
    expect(op.status ?? 0).toBeGreaterThanOrEqual(400);
    // the break-glass session itself cannot grant itself access
    const self = await refusal(withBreakGlassSession(wPool, g.sessionToken, randomUUID(), IP, (c) => c.query(
      `SELECT ledger.privacy_break_glass_pii_grant_approve($1, $2, ARRAY['PAYROLL'], 'synthetic self approval attempt', NULL)`,
      [g.breakGlassId, inc])));
    expect(self.message).toMatch(/permission denied|PERMISSION_DENIED/);
    // nothing was written
    expect(await q('SELECT 1 FROM ledger.privacy_break_glass_pii_grants')).toHaveLength(0);
  });

  it('P3-06 decision 1: an approved grant opens ONLY the named datasets of THAT session; every read is logged with break_glass_id and the incident', async () => {
    const a = await openSession(S);
    const b = await openSession(S);
    const inc = await openIncident(S, 'synthetic payroll incident A');
    const out = await grant(s.owner, { break_glass_id: a.breakGlassId, incident_id: inc, dataset_kinds: ['PAYROLL', 'PAYROLL'] });
    expect(out).toMatchObject({ break_glass_id: a.breakGlassId, incident_id: inc, dataset_kinds: ['PAYROLL'], officer_attested: false,
      approved_by_user_id: S.ownerId });
    const [row] = await q<{ expires_at: Date; bg_exp: Date }>(
      `SELECT g.expires_at, b.expires_at bg_exp FROM ledger.privacy_break_glass_pii_grants g
         JOIN ledger.break_glass_access_logs b ON b.id = g.break_glass_id WHERE g.id = $1`, [out.grant_id]);
    expect(row!.expires_at.getTime()).toBe(row!.bg_exp.getTime());   // the grant dies with the session

    const n0 = (await q<{ n: string }>('SELECT count(*) n FROM ledger.pii_access_logs WHERE tenant_id = $1', [S.tenantId]))[0]!.n;
    const got = await readPayroll(a.sessionToken);
    expect(got.count).toBe(0);
    const [log] = await q<{ credential_kind: string; break_glass_id: string; outcome: string; dataset_kind: string }>(
      `SELECT credential_kind, break_glass_id, outcome, dataset_kind FROM ledger.pii_access_logs
        WHERE tenant_id = $1 ORDER BY chain_seq DESC LIMIT 1`, [S.tenantId]);
    expect(log).toEqual({ credential_kind: 'BREAK_GLASS', break_glass_id: a.breakGlassId, outcome: 'ALLOW', dataset_kind: 'PAYROLL' });
    expect(Number((await q<{ n: string }>('SELECT count(*) n FROM ledger.pii_access_logs WHERE tenant_id = $1', [S.tenantId]))[0]!.n))
      .toBe(Number(n0) + 1);
    // not named: still refused in the same session
    expect((await refusal(readSupplier(a.sessionToken))).message).toMatch(/^BREAK_GLASS_PII_GRANT_REQUIRED/);
    expect((await refusal(readCustomer(a.sessionToken))).message).toMatch(/^BREAK_GLASS_PII_GRANT_REQUIRED/);
    // another session of the same tenant: the grant is bound to session A
    expect((await refusal(readPayroll(b.sessionToken))).message).toMatch(/^BREAK_GLASS_PII_GRANT_REQUIRED/);
    await drainSecurityEvents(pool);
    const ev = await q<{ event_type: string; incident_id: string | null; dataset: string }>(
      `SELECT event_type, details_jsonb ->> 'incident_id' incident_id, details_jsonb ->> 'dataset' dataset FROM ledger.security_events
        WHERE break_glass_id = $1 AND event_type IN ('BREAK_GLASS_READ','BREAK_GLASS_PII_GRANT_APPROVED') ORDER BY event_seq`,
      [a.breakGlassId]);
    expect(ev).toEqual([
      { event_type: 'BREAK_GLASS_PII_GRANT_APPROVED', incident_id: inc, dataset: 'PAYROLL' },
      { event_type: 'BREAK_GLASS_READ', incident_id: inc, dataset: 'PAYROLL' },
    ]);
    // the grant table: FORCE RLS, append-only even for the admin, no PUBLIC
    const [t] = await q<{ rls: boolean; force: boolean; pub: boolean }>(
      `SELECT relrowsecurity rls, relforcerowsecurity force,
              EXISTS (SELECT 1 FROM aclexplode(relacl) x WHERE x.grantee = 0) pub
         FROM pg_class WHERE oid = 'ledger.privacy_break_glass_pii_grants'::regclass`);
    expect(t).toEqual({ rls: true, force: true, pub: false });
    expect((await refusal(admin(DB, (c) => c.query(
      `UPDATE ledger.privacy_break_glass_pii_grants SET dataset_kinds = ARRAY['PAYROLL','SUPPLIER_BANK'] WHERE id = $1`,
      [out.grant_id])))).message).toMatch(/L6E_APPEND_ONLY/);
  });

  it('P3-07 decision 1: an expired grant, an incident that is closed, another tenant\'s session or incident: all refused', async () => {
    const a = await openSession(S);
    // expiry: a grant valid for 2 s
    const incA = await openIncident(S, 'synthetic customer id incident');
    await grant(s.owner, { break_glass_id: a.breakGlassId, incident_id: incA, dataset_kinds: ['CUSTOMER_ID_VAT'], valid_seconds: 2 });
    await readCustomer(a.sessionToken);
    await sleep(2500);
    expect((await refusal(readCustomer(a.sessionToken))).message).toMatch(/^BREAK_GLASS_PII_GRANT_REQUIRED/);

    // a closed incident kills its grant
    const incB = await openIncident(S, 'synthetic supplier bank incident');
    await grant(s.owner, { break_glass_id: a.breakGlassId, incident_id: incB, dataset_kinds: ['SUPPLIER_BANK'] });
    await readSupplier(a.sessionToken);
    await transition(S, incB, { kind: 'STATUS', to: 'CONTAINED', contained_at: new Date(Date.now() - 60_000).toISOString() });
    await transition(S, incB, { kind: 'DPO_REVIEWED' });
    await transition(S, incB, { kind: 'STATUS', to: 'CLOSED', remediation_summary: 'synthetic remediation done' });
    expect((await refusal(readSupplier(a.sessionToken))).message).toMatch(/^BREAK_GLASS_PII_GRANT_REQUIRED/);
    // and no new grant for a closed incident
    expect(codeOf(await refusal(grant(s.owner, { break_glass_id: a.breakGlassId, incident_id: incB, dataset_kinds: ['SUPPLIER_BANK'] }))))
      .toMatch(/INCIDENT_TERMINAL/);

    // another tenant's incident, another tenant's session, a bad dataset kind
    const incL = await openIncident(L, 'synthetic incident of the other tenant');
    expect(codeOf(await refusal(grant(s.owner, { break_glass_id: a.breakGlassId, incident_id: incL, dataset_kinds: ['PAYROLL'] }))))
      .toMatch(/NOT_FOUND/);
    const gl = await openSession(L);
    const incS = await openIncident(S, 'synthetic incident for the cross check');
    expect(codeOf(await refusal(grant(s.owner, { break_glass_id: gl.breakGlassId, incident_id: incS, dataset_kinds: ['PAYROLL'] }))))
      .toMatch(/NOT_FOUND/);
    expect((await refusal(rawInRequest(pool, { kind: 'CONSOLE_SESSION', session: s.owner }, 'CONSOLE', 'il_erp_tier3_post', (c) => c.query(
      `SELECT ledger.privacy_break_glass_pii_grant_approve($1, $2, ARRAY['BANK_FEED'], 'synthetic wrong dataset kind', NULL)`,
      [a.breakGlassId, incS])))).message).toMatch(/^VALIDATION/);
  });

  // ================================================================================================ decision 2
  it('P3-08 decision 2: L has no own officer -> the platform DPO gets the break-glass notice, L gets DPO_MISSING; DPO_REVIEWED is refused (DPO_MISSING / DPO_TENANT_OFFICER_REQUIRED)', async () => {
    const notifier = new LocalBreakGlassNotifier();
    const g = await openBreakGlass(wPool, await bgInput(L), { notifier });
    expect(notifier.sent.map((n) => n.recipientRef)).toContain(`PRIVACY_OFFICER:${platformDpo}`);
    const inc = await openIncident(L, 'synthetic incident without an officer');
    await drainSecurityEvents(pool);
    const ev = await q<{ source: string; reason: string }>(
      `SELECT details_jsonb ->> 'source' source, details_jsonb ->> 'reason' reason FROM ledger.security_events
        WHERE tenant_id = $1 AND event_type = 'DPO_MISSING' AND (break_glass_id = $2 OR details_jsonb ->> 'incident_id' = $3::text)
        ORDER BY event_seq`, [L.tenantId, g.breakGlassId, inc]);
    expect(ev).toEqual([
      { source: 'BREAK_GLASS_NOTICE', reason: 'PLATFORM_DPO_NOTICE_ONLY' },
      { source: 'INCIDENT_OPENED', reason: 'NO_TENANT_PRIVACY_OFFICER' },
    ]);
    // S has its own officer (P3-05): no DPO_MISSING for its new incidents
    const incS = await openIncident(S, 'synthetic incident with an officer');
    await drainSecurityEvents(pool);
    expect(await q(`SELECT 1 FROM ledger.security_events WHERE event_type = 'DPO_MISSING' AND details_jsonb ->> 'incident_id' = $1::text`,
      [incS])).toHaveLength(0);

    const bk = await consoleSession(DB, L, L.approverId, { stepup: true });
    const preview = (tr: Record<string, unknown>) => refusal(call(pool, consoleCred(bk), 'CONSOLE', SEC.sec_incident_transition_preview,
      { incident_id: inc, transition: tr }));
    expect((await preview({ kind: 'DPO_REVIEWED' })).code).toBe('DPO_MISSING');
    expect((await preview({ kind: 'DPO_REVIEWED', dpo_id: platformDpo })).code).toBe('DPO_TENANT_OFFICER_REQUIRED');
    const sOfficer = (await q<{ r: string }>('SELECT ledger.l6e_tenant_privacy_officer($1) r', [S.tenantId]))[0]!.r;
    expect((await preview({ kind: 'DPO_REVIEWED', dpo_id: sOfficer })).code).toBe('DPO_TENANT_OFFICER_REQUIRED');
  });

  it('P3-09 decision 2: the compliance controls show tenant_status DPO_MISSING (PRIV-03A/B) and a warning for L; OK and no warning for S', async () => {
    const ctl = async (t: L6Tenant) => (await call(pool, consoleCred(await consoleSession(DB, t, t.ownerId)), 'CONSOLE',
      SEC.sec_compliance_controls, {})).body as { controls: Array<{ control_id: string; tenant_status: string | null }>;
      warnings: Array<{ code: string; control_ids: string[] }> };
    const l = await ctl(L);
    const status = (r: typeof l) => Object.fromEntries(r.controls.filter((c) => c.tenant_status !== null).map((c) => [c.control_id, c.tenant_status]));
    expect(status(l)).toEqual({ 'PRIV-03A': 'DPO_MISSING', 'PRIV-03B': 'DPO_MISSING' });
    expect(l.warnings).toEqual([expect.objectContaining({ code: 'DPO_MISSING', control_ids: ['PRIV-03A', 'PRIV-03B'] })]);
    const sres = await ctl(S);
    expect(status(sres)).toEqual({ 'PRIV-03A': 'OK', 'PRIV-03B': 'OK' });
    expect(sres.warnings).toEqual([]);
    // the global catalog itself is not written per tenant
    expect(await q(`SELECT 1 FROM pg_attribute WHERE attrelid = 'ledger.compliance_controls'::regclass AND attname = 'tenant_status'`))
      .toHaveLength(0);
  });

  // ================================================================================================ task 4
  it('P3-10 retention purge skips rows the archive has not acknowledged; SIEM fetch serves PII_ACCESS_ARCHIVE and the single-watermark ack routes it', async () => {
    const T = await seedL6Tenant(DB, 'SANDBOX', syntheticVat('51000307'), 'חברה סינתטית ארכיון בע"מ');
    // Deliberate fixture: rows created 26 months ago. No guard function can backdate a row (created_at is the server
    // clock), so the admin inserts them with the same row hash the logger computes (_l6e_pii_row_hash).
    const backdate = (n: number) => admin(DB, (c) => c.query(`DO $$
      DECLARE r ledger.pii_access_logs; k bytea := ledger._security_audit_hmac_key('${T.tenantId}');
              prev ledger.pii_access_logs; t timestamptz := now() - interval '26 months';
      BEGIN
        FOR i IN 1..${n} LOOP
          SELECT * INTO prev FROM ledger.pii_access_logs l WHERE l.tenant_id = '${T.tenantId}' ORDER BY l.chain_seq DESC LIMIT 1;
          r := NULL;
          r.id := ledger.gen_uuid_v7(); r.tenant_id := '${T.tenantId}';
          r.chain_seq := COALESCE(prev.chain_seq, 0) + 1; r.prev_hash := COALESCE(prev.row_hash, decode(repeat('00', 32), 'hex'));
          r.actor_user_id := '${T.ownerId}'; r.credential_kind := 'WORKER'; r.source_ip_hash := 'WORKER_INTERNAL';
          r.action_kind := 'READ'; r.outcome := 'ALLOW'; r.dataset_kind := 'PAYROLL'; r.endpoint_or_screen := 'synthetic-backdated';
          r.row_count := 0; r.subjects_sha256 := public.digest('', 'sha256'); r.dlp_anomaly_flag := false;
          r.created_at := t; r.retain_until := t + interval '24 months';
          r.row_hash := ledger._l6e_pii_row_hash(r, k);
          INSERT INTO ledger.pii_access_logs SELECT (r).*;
        END LOOP;
      END $$`));
    const purge = () => asPlatform<{ r: { purged: number; skipped_unexported: number; archived_through_seq: number } }>(
      DB, T.tenantId, 'il_erp_retention_worker', 'SELECT ledger.privacy_purge_pii_access_logs($1) r', [T.tenantId]);
    const count = async () => Number((await q<{ n: string }>('SELECT count(*) n FROM ledger.pii_access_logs WHERE tenant_id = $1',
      [T.tenantId]))[0]!.n);
    await backdate(3);
    expect((await purge()).r).toEqual({ purged: 0, skipped_unexported: 3, archived_through_seq: 0 });
    expect(await count()).toBe(3);
    // the exporter (through lane C's SIEM fetch) acks them; then the purge deletes them, and no gap is ever reported
    const sink = new LocalPiiArchiveSink();
    await runPiiArchiveExport(wPool, sink);
    expect([...sink.rows.keys()].filter((k) => k.startsWith(T.tenantId))).toHaveLength(3);
    await backdate(1);   // chain_seq 4: expired but not exported
    expect((await purge()).r).toEqual({ purged: 3, skipped_unexported: 1, archived_through_seq: 3 });
    expect(await count()).toBe(1);
    await runPiiArchiveExport(wPool, sink);
    expect((await purge()).r).toEqual({ purged: 1, skipped_unexported: 0, archived_through_seq: 4 });
    expect(await q(`SELECT 1 FROM ledger.security_events WHERE tenant_id = $1 AND event_type = 'PII_ARCHIVE_GAP'`, [T.tenantId]))
      .toHaveLength(0);

    // SIEM: served (rows + cursors + ack_with), the generic ack routes it to the per-tenant ack
    const f = await asRole(DB, 'il_erp_siem_exporter', null, async (c) => (await c.query<{ r: Record<string, unknown> }>(
      `SELECT ledger.sec_siem_fetch('PII_ACCESS_ARCHIVE', 10) r`)).rows[0]!.r);
    expect(f).toMatchObject({ stream: 'PII_ACCESS_ARCHIVE', ack_with: expect.stringMatching(/l6e_pii_archive_ack/),
      cursors: expect.objectContaining({ [T.tenantId]: 4 }) });
    const ack = await refusal(asRole(DB, 'il_erp_siem_exporter', null, (c) => c.query(
      `SELECT ledger.sec_siem_ack('PII_ACCESS_ARCHIVE', 0, 1, decode(repeat('00', 32), 'hex'), 1)`)));
    expect((ack as { code?: string }).code).toBe('0A000');
    expect(ack.message).toMatch(/^SIEM_STREAM_ROUTED/);
  });

  // ================================================================================================ task 5
  it('P3-11 lane D: every tenant has MFA_SECRETS v1 from its first transaction; I3\'s lazy seed inserts nothing any more', async () => {
    const T = await seedL6Tenant(DB, 'SANDBOX', syntheticVat('51000315'), 'חברה סינתטית מפתחות בע"מ');
    const keys = await q<{ key_purpose: string; key_version: number; status: string; kms_key_ref: string }>(
      `SELECT key_purpose, key_version, status, kms_key_ref FROM ledger.tenant_kms_keys WHERE tenant_id = $1 ORDER BY 1`, [T.tenantId]);
    expect(keys.map((k) => `${k.key_purpose}:${k.key_version}:${k.status}`)).toEqual(
      ['AP_ATTACHMENTS:1:ACTIVE', 'MFA_SECRETS:1:ACTIVE', 'OAUTH_SECRETS:1:ACTIVE', 'SECRETS_VAULT:1:ACTIVE']);
    expect(keys.find((k) => k.key_purpose === 'MFA_SECRETS')!.kms_key_ref)
      .toBe(`pkcs11:token=il-erp-local;object=${T.tenantId}-mfa_secrets-v1`);
    const all = async () => Number((await q<{ n: string }>(`SELECT count(*) n FROM ledger.tenant_kms_keys WHERE key_purpose = 'MFA_SECRETS'`))[0]!.n);
    const before = await all();
    for (const t of [S, L, T]) await admin(DB, (c) => c.query('SELECT ledger._l6i3_seed_mfa_kms_key($1, $2)', [t.tenantId, t.env]));
    expect(await all()).toBe(before);
    // no tenant lacks the key (the 0364 backfill + the seed)
    expect(await q(`SELECT t.id FROM ledger.tenants t WHERE NOT EXISTS (SELECT 1 FROM ledger.tenant_kms_keys k
                      WHERE k.tenant_id = t.id AND k.key_purpose = 'MFA_SECRETS' AND k.key_version = 1)`)).toHaveLength(0);
    // the lazy trigger stays (never DROP); it is a no-op now
    expect(await q(`SELECT 1 FROM pg_trigger WHERE tgname = 'trg_l6i3_mfa_kms_fill'`)).not.toHaveLength(0);
  });

  it('P3-12 lane D FKs: both are VALIDATED, RESTRICT, composite with tenant_id where the target is a tenant table; fake ids are refused', async () => {
    const fks = await q<{ conname: string; validated: boolean; del: string; cols: string[]; target: string }>(
      `SELECT conname, convalidated validated, confdeltype::text del,
              ARRAY(SELECT a.attname::text FROM unnest(conkey) WITH ORDINALITY k(n, o)
                      JOIN pg_attribute a ON a.attrelid = conrelid AND a.attnum = k.n ORDER BY k.o) cols,
              confrelid::regclass::text target
         FROM pg_constraint WHERE conname LIKE 'fk_p3_%' AND conname IN ('fk_p3_importer_auth_scan_job','fk_p3_identity_auth_locks_ip_key')
        ORDER BY 1`);
    expect(fks).toEqual([
      { conname: 'fk_p3_identity_auth_locks_ip_key', validated: true, del: 'r', cols: ['ip_hash_key_version'], target: 'ledger.security_ip_hash_keys' },
      { conname: 'fk_p3_importer_auth_scan_job', validated: true, del: 'r', cols: ['tenant_id', 'attachment_scan_job_id'], target: 'ledger.attachment_scan_jobs' },
    ]);
    // a fake scan job id through the guard function (Ring 4 tenant with the import pack, as tests/ring4/v14-reg15 does)
    const R = await seedRing4Tenant(DB, { environment: 'SANDBOX', vatId: syntheticVat('51000323'), deductionsFileNo: '910000017',
      legalName: 'יבואן סינתטי P3 בע"מ' });
    await enablePack(DB, R, 'PACK_INVENTORY_COMMERCE');
    await enablePack(DB, R, 'PACK_IMPORT_LANDED_COST');
    const reg = (scanJob: string | null) => t3(DB, R, (c) => c.query(`SELECT ledger.r4_register_importer_authorization($1, $2::jsonb)`,
      [R.tenantId, JSON.stringify({ auth_kind: 'ANNUAL_IMPORTER_DECLARATION', auth_ref_no: `AID-P3-${randomUUID().slice(0, 8)}`,
        smart_card_cert_ref: 'CERT-SYNTH-P3', valid_from: '2026-01-01', valid_to: '2026-12-31',
        ...(scanJob ? { attachment_scan_job_id: scanJob } : {}) })]));
    const imp = await refusal(reg(randomUUID()));
    expect(imp.message).toMatch(/fk_p3_importer_auth_scan_job/);
    await reg(null);   // without a scan job the row is accepted (the column stays nullable)
    // an unknown IP-hash key version on a pre-auth lock (refusal proof only: the insert never succeeds)
    const lock = await refusal(admin(DB, (c) => c.query(
      `INSERT INTO ledger.identity_auth_locks (scope_kind, ip_hash, ip_hash_key_version, failed_count, locked_until)
       VALUES ('PRE_AUTH_IP', $1, 9999, 5, now() + interval '5 minutes')`, [randomBytes(32)])));
    expect(lock.message).toMatch(/fk_p3_identity_auth_locks_ip_key/);
  });

  // ================================================================================================ review follow-ups
  it('P3-13 decision 1: a revoked session loses its live grant; other lane E codes stay closed to break-glass even with a grant', async () => {
    const inp = await bgInput(S);
    const g = await openBreakGlass(wPool, inp, { notifier: new LocalBreakGlassNotifier() });
    const inc = await openIncident(S, 'synthetic revoke incident');
    const out = await grant(s.owner, { break_glass_id: g.breakGlassId, incident_id: inc, dataset_kinds: ['PAYROLL'], valid_seconds: 3600 });
    await readPayroll(g.sessionToken);
    // a grant opens only its dataset codes: a privacy.read function is still refused in the session
    expect(codeOf(await refusal(inSession(g.sessionToken, 'SELECT ledger.privacy_officer_list() r')))).toMatch(/PERMISSION_DENIED|permission denied/i);
    await revokeBreakGlassByOperator(wPool, g.breakGlassId, inp.operatorId, 'synthetic: incident handled, revoke the session now');
    const [row] = await q<{ live: boolean }>('SELECT expires_at > clock_timestamp() live FROM ledger.privacy_break_glass_pii_grants WHERE id = $1',
      [out.grant_id]);
    expect(row!.live).toBe(true);   // the grant row has not expired yet ...
    const e = codeOf(await refusal(readPayroll(g.sessionToken)));
    expect(e).not.toMatch(/BREAK_GLASS_PII_GRANT_REQUIRED/);   // ... but the revoked session is refused before the grant is checked
    expect(e).toMatch(/REVOKED|NOT_LIVE|EXPIRED|revoked/i);
  });

  it('P3-14 decision 2: the platform DPO is accepted on a PPA notice only; DSAR steps of a tenant without its own officer refuse it', async () => {
    const sl = await sessions(DB, L);
    const cust = await mkCustomer(DB, L, {});
    const d = await run<{ id: string }>(pool, sl.bookkeeper, P.privacy_dsar_open,
      { request_kind: 'INSPECTION_13', subject_kind: 'CUSTOMER', subject_id: cust });
    expect((await refusal(run(pool, sl.bookkeeper, P.privacy_dsar_transition,
      { request_id: d.id, to_status: 'IN_REVIEW', dpo_id: platformDpo }))).code).toBe('DPO_TENANT_OFFICER_REQUIRED');
    const n = await run<{ id: string }>(pool, sl.owner, P.privacy_ppa_record_notice, { notice_kind: 'DIRECT_MARKETING_OVER_10K',
      subject_count: 10_001, threshold_crossed_at: '2026-11-01T10:00:00+02:00', counting_snapshot: { natural_persons: 0 }, dpo_id: platformDpo });
    expect((await q<{ dpo_id: string }>('SELECT dpo_id FROM ledger.ppa_database_notices WHERE id = $1', [n.id]))[0]!.dpo_id).toBe(platformDpo);
  });
});
