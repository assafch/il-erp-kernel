// BH-88 (migration 0812). Synthetic data only.
//   Four SECURITY DEFINER functions took a tenant id argument and never compared it with the authenticated request:
//   a gateway request of tenant A read tenant B's role row id (_iam_role_class), retention years
//   (_get_tenant_retention_years), export type (_get_statutory_export_type) and pack flag (pack_enabled). 0812 makes the
//   first three refuse another tenant with TENANT_CONTEXT_MISMATCH and pack_enabled answer false (it runs inside 93
//   WITH CHECK policies, so it never raises).
//   Catalog (widens the BH-66 catalog, which covered only helper callers): every definer in schema ledger that a request
//   role can execute and that has a uuid argument named like a tenant id is called from a request of tenant A with tenant
//   B in that argument. It must refuse with the canonical TENANT_CONTEXT_MISMATCH; any other outcome is pinned in a
//   reviewed list with its reason, and the test checks that each reviewed function still answers that way.
import { randomBytes, randomUUID } from 'node:crypto';
import { type Client } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createFreshTestDatabase, dropTestDatabase } from '../ring1/db-harness.js';
import { enablePack, type Ring4TenantFixture, seedRing4Tenant } from '../ring4/db-harness.js';
import { admin, createApiKey } from '../layer6/l6-harness.js';
import { ilId } from '../helpers/il-id.js';
import { inRequest, type Key, noContext, noContextWorker, refusal } from './bhfix5-harness.js';

const DB = 'il_erp_bh88_definer_tenant_arg_test';
const T1 = 'il_erp_tier1_ro';
const T3 = 'il_erp_tier3_post';
const REQUEST_ROLES = [T1, 'il_erp_tier2_draft', 'il_erp_tier2_issue', T3, 'il_erp_cpa_auditor', 'il_erp_preview'];
const PACK = 'PACK_INVENTORY_COMMERCE';
let A: Ring4TenantFixture;
let B: Ring4TenantFixture;
let keyA: Key;
let keyAudA: Key;   // CPA_AUDITOR tier: the lattice of the audit-log readers
let keyB: Key;
let bOwnerRole = '';
let aOwnerRole = '';
let bExport = '';

const q = <T = Record<string, unknown>>(sql: string, args: unknown[] = []) => admin(DB, async (c) => (await c.query(sql, args)).rows as T[]);
const MISMATCH = ['42501', expect.stringMatching(/^TENANT_CONTEXT_MISMATCH: function called for tenant/)];

class Probe extends Error {
  constructor(readonly rows: unknown[]) { super('PROBE'); }
}
type Outcome = { ok: true; rows: unknown[] } | { ok: false; code?: string; message: string };
/** Runs fn in a request of `key` as `role` and rolls back; returns the rows or the refusal. */
async function outcome(key: Key, role: string, fn: (c: Client) => Promise<unknown[]>, repointTo?: string): Promise<Outcome> {
  try {
    await inRequest(DB, key, role, async (c) => {
      if (repointTo) await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [repointTo]);
      throw new Probe(await fn(c));
    });
  } catch (e) {
    if (e instanceof Probe) return { ok: true, rows: e.rows };
    const x = e as { code?: string; message: string };
    return { ok: false, code: x.code, message: x.message };
  }
  throw new Error('unreachable');
}
const rows = (sql: string, args: unknown[]) => (c: Client) => c.query(sql, args).then((r) => r.rows);

describe('BH-88 — definer functions with a tenant argument take the tenant from the request', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedRing4Tenant(DB, { environment: 'SANDBOX', vatId: ilId('51000121'), deductionsFileNo: '910000033', legalName: 'חברה סינתטית א בע"מ' });
    B = await seedRing4Tenant(DB, { environment: 'LIVE', vatId: ilId('51000122'), deductionsFileNo: '910000041', legalName: 'חברה סינתטית ב בע"מ' });
    keyA = await createApiKey(DB, { tenantId: A.tenantId, env: 'SANDBOX' }, A.ownerId, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' });
    keyAudA = await createApiKey(DB, { tenantId: A.tenantId, env: 'SANDBOX' }, A.ownerId, { keyClass: 'INTEGRATION', tier: 'CPA_AUDITOR', channels: ['REST'], expiresInSec: 3600 });
    keyB = await createApiKey(DB, { tenantId: B.tenantId, env: 'LIVE' }, B.ownerId, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' });
    // tenant B differs from A: retention 12 years (A keeps the default 10), one statutory export, the finance pack on
    await q(`INSERT INTO ledger.tenant_residency_and_retention (tenant_id, accounting_retention_years) VALUES ($1, 12)
             ON CONFLICT (tenant_id) DO UPDATE SET accounting_retention_years = 12`, [B.tenantId]);
    bExport = (await q<{ id: string }>(`INSERT INTO ledger.statutory_exports (tenant_id, export_type, period_from, period_to,
         registered_edition, build_id, record_counts, summary_totals, file_sha256_map, audit_chain_head_hash, exported_by)
       VALUES ($1, 'PCN874', '2026-06-01', '2026-06-30', 'SYN-ED-1', 'syn-build', '{}', '{}', '{}', $2, $3) RETURNING id`,
      [B.tenantId, randomBytes(32), B.ownerId]))[0]!.id;
    await enablePack(DB, B, PACK);
    const ownerRole = async (t: { tenantId: string }) => (await q<{ id: string }>(
      `SELECT id FROM ledger.tenant_roles WHERE tenant_id = $1 AND is_system_role AND role_code = 'OWNER'`, [t.tenantId]))[0]!.id;
    aOwnerRole = await ownerRole(A);
    bOwnerRole = await ownerRole(B);
  }, 300_000);

  afterAll(async () => {
    await dropTestDatabase(DB);
  });

  it('the tester case: a request of A (tier3) gets no role row, retention years or export type of B', async () => {
    const role = await outcome(keyA, T3, rows(`SELECT (ledger._iam_role_class($1, NULL, 'OWNER')).*`, [B.tenantId]));
    expect(role.ok ? role.rows : [role.code, role.message]).toEqual(MISMATCH);
    const years = await outcome(keyA, T3, rows(`SELECT ledger._get_tenant_retention_years($1) y`, [B.tenantId]));
    expect(years.ok ? years.rows : [years.code, years.message]).toEqual(MISMATCH);
    // 0812 revokes the export type from the request roles (its only caller runs as il_erp_guard)
    const exp = await outcome(keyA, T3, rows(`SELECT ledger._get_statutory_export_type($1, $2) t`, [B.tenantId, bExport]));
    expect(exp.ok ? exp.rows : [exp.code, exp.message]).toEqual(['42501', 'permission denied for function _get_statutory_export_type']);
    // tier1: the retention years are revoked too (tier1 cannot insert the rows whose trigger needs them)
    const t1 = await outcome(keyA, T1, rows(`SELECT ledger._get_tenant_retention_years($1) y`, [B.tenantId]));
    expect(t1.ok ? t1.rows : [t1.code, t1.message]).toEqual(['42501', 'permission denied for function _get_tenant_retention_years']);
    // the control: the direct read of the same table is refused by RLS (no row)
    const direct = await outcome(keyA, T3, rows(`SELECT id FROM ledger.tenant_roles WHERE tenant_id = $1`, [B.tenantId]));
    expect(direct.ok ? direct.rows : [direct.code, direct.message]).toEqual(['42501', 'permission denied for table tenant_roles']);
  });

  it('keep: each tenant reads its own values in its own request', async () => {
    expect(await outcome(keyA, T3, rows(`SELECT (ledger._iam_role_class($1, NULL, 'OWNER')).role_id r`, [A.tenantId])))
      .toEqual({ ok: true, rows: [{ r: aOwnerRole }] });
    expect(await outcome(keyB, T3, rows(`SELECT (ledger._iam_role_class($1, NULL, 'OWNER')).role_id r`, [B.tenantId])))
      .toEqual({ ok: true, rows: [{ r: bOwnerRole }] });
    expect(await outcome(keyA, T3, rows(`SELECT ledger._get_tenant_retention_years($1) y`, [A.tenantId]))).toEqual({ ok: true, rows: [{ y: 10 }] });
    expect(await outcome(keyB, T3, rows(`SELECT ledger._get_tenant_retention_years($1) y`, [B.tenantId]))).toEqual({ ok: true, rows: [{ y: 12 }] });
    expect(await outcome(keyB, T3, rows(`SELECT ledger.pack_enabled($1, $2) p`, [B.tenantId, PACK]))).toEqual({ ok: true, rows: [{ p: true }] });
    // the admin login (migrations, the Ring harnesses) and il_erp_guard keep the old answers with no setting at all
    expect(await q(`SELECT ledger._get_tenant_retention_years($1) y, ledger._get_statutory_export_type($1, $2) t,
                           ledger.pack_enabled($1, $3) p, (ledger._iam_role_class($1, NULL, 'OWNER')).role_id r`,
      [B.tenantId, bExport, PACK])).toEqual([{ y: 12, t: 'PCN874', p: true, r: bOwnerRole }]);
  });

  it('pack_enabled answers false (never raises) for another tenant: request, re-pointed request, no context', async () => {
    expect(await outcome(keyA, T3, rows(`SELECT ledger.pack_enabled($1, $2) p`, [B.tenantId, PACK]))).toEqual({ ok: true, rows: [{ p: false }] });
    expect(await outcome(keyA, T1, rows(`SELECT ledger.pack_enabled($1, $2) p`, [B.tenantId, PACK]))).toEqual({ ok: true, rows: [{ p: false }] });
    expect(await outcome(keyA, T3, rows(`SELECT ledger.pack_enabled($1, $2) p`, [B.tenantId, PACK]), B.tenantId))
      .toEqual({ ok: true, rows: [{ p: false }] });
    for (const role of REQUEST_ROLES.filter((r) => r !== 'il_erp_preview')) {   // il_erp_preview has no EXECUTE
      const r = await noContext(DB, role, B.tenantId, (c) => c.query(`SELECT ledger.pack_enabled($1, $2) p`, [B.tenantId, PACK]));
      expect([role, r.rows]).toEqual([role, [{ p: false }]]);
    }
  });

  it('keep: pack_enabled is true in the bound-session, worker and admin shapes of the pack tenant (OD-05 not changed)', async () => {
    // a session bound by API key (the history loader and cut-over shape)
    const bound = await noContext(DB, T3, B.tenantId, (c) => c.query(`SELECT ledger.pack_enabled($1, $2) p`, [B.tenantId, PACK]), keyB);
    expect(bound.rows).toEqual([{ p: true }]);
    // the same bound session asking for another tenant
    const boundOther = await noContext(DB, T3, A.tenantId, (c) => c.query(`SELECT ledger.pack_enabled($1, $2) p`, [B.tenantId, PACK]), keyA);
    expect(boundOther.rows).toEqual([{ p: false }]);
    // a worker role on il_erp_worker (1003, OD-05 resolved) keeps its answer; il_erp_gateway cannot take it
    const worker = await noContextWorker(DB, 'il_erp_treasury_worker', B.tenantId, (c) => c.query(`SELECT ledger.pack_enabled($1, $2) p`, [B.tenantId, PACK]));
    expect(worker.rows).toEqual([{ p: true }]);
    expect(await q(`SELECT ledger.pack_enabled($1, $2) p`, [B.tenantId, PACK])).toEqual([{ p: true }]);
  });

  it('keep: a WITH CHECK policy that calls pack_enabled still accepts the pack tenant\'s own row and refuses another tenant\'s', async () => {
    // items: policy WITH CHECK (tenant_id = current tenant AND pack_enabled(tenant_id, 'PACK_INVENTORY_COMMERCE'))
    const ins = (t: Ring4TenantFixture) => (c: Client) => c.query(`INSERT INTO ledger.items (tenant_id, internal_sku, item_name, item_kind)
        VALUES ($1, $2, 'פריט סינתטי', 'STOCK') RETURNING tenant_id`, [t.tenantId, `SYN-${randomUUID().slice(0, 8)}`]).then((r) => r.rows);
    expect(await outcome(keyB, 'il_erp_tier2_draft', ins(B))).toEqual({ ok: true, rows: [{ tenant_id: B.tenantId }] });
    // tenant A has the pack off: its own item is refused by the same policy (pack_enabled false), as before
    const offA = await outcome(keyA, 'il_erp_tier2_draft', ins(A));
    expect(offA.ok ? offA.rows : [offA.code, offA.message]).toEqual(['42501', expect.stringMatching(/row-level security/)]);
    const other = await outcome(keyA, 'il_erp_tier2_draft', ins(B));
    expect(other.ok ? other.rows : [other.code, other.message]).toEqual(['42501', expect.stringMatching(/row-level security/)]);
  });

  it.each(['repoint', 'noctx'] as const)('the three refusing functions refuse in the %s shape', async (shape) => {
    for (const [name, sql, args] of [
      ['_iam_role_class', `SELECT (ledger._iam_role_class($1, NULL, 'OWNER')).*`, [B.tenantId]],
      ['_get_tenant_retention_years', `SELECT ledger._get_tenant_retention_years($1)`, [B.tenantId]],
    ] as const) {
      const e = shape === 'repoint'
        ? await outcome(keyA, T3, rows(sql, [...args]), B.tenantId)
        : await refusal(noContext(DB, T3, B.tenantId, (c) => c.query(sql, [...args])))
          .then((x) => ({ ok: false as const, code: x.code, message: x.message }));
      expect(e.ok ? e.rows : [e.code, e.message], name).toEqual(shape === 'repoint'
        ? ['42501', expect.stringMatching(/^TENANT_CONTEXT_MISMATCH/)]
        : ['L5401', expect.stringMatching(/^REQUEST_CONTEXT_REQUIRED/)]);
    }
  });

  it('keep: grants and definer settings of the four functions (0812 revokes only the two listed grants)', async () => {
    const r = await q<{ f: string; owner: string; sd: boolean; vol: string; cfg: string[]; lang: string; roles: string[] }>(`
      SELECT p.oid::regprocedure::text f, pg_get_userbyid(p.proowner) owner, p.prosecdef sd, p.provolatile vol, p.proconfig cfg,
             l.lanname::text lang,
             ARRAY(SELECT a.grantee::regrole::text FROM aclexplode(p.proacl) a WHERE a.privilege_type = 'EXECUTE' ORDER BY 1) roles
        FROM pg_proc p JOIN pg_language l ON l.oid = p.prolang
       WHERE p.oid IN ('ledger._iam_role_class(uuid,uuid,text)'::regprocedure, 'ledger._get_tenant_retention_years(uuid)'::regprocedure,
                       'ledger._get_statutory_export_type(uuid,uuid)'::regprocedure, 'ledger.pack_enabled(uuid,text)'::regprocedure)
       ORDER BY 1`);
    const cfg = ['search_path=pg_catalog, ledger'];
    expect(r).toEqual([
      { f: 'ledger._get_statutory_export_type(uuid,uuid)', owner: 'il_erp_guard', sd: true, vol: 's', cfg, lang: 'sql',
        roles: ['il_erp_backup_verifier', 'il_erp_guard', 'il_erp_owner', 'il_erp_security_officer', 'il_erp_shaam_worker',
          'il_erp_sig_verifier', 'il_erp_vendor_admin'] },
      { f: 'ledger._get_tenant_retention_years(uuid)', owner: 'il_erp_guard', sd: true, vol: 's', cfg, lang: 'sql',
        roles: ['il_erp_backup_verifier', 'il_erp_guard', 'il_erp_owner', 'il_erp_security_officer', 'il_erp_shaam_worker',
          'il_erp_sig_verifier', 'il_erp_tier2_draft', 'il_erp_tier2_issue', 'il_erp_tier3_post', 'il_erp_vendor_admin'] },
      { f: 'ledger._iam_role_class(uuid,uuid,text)', owner: 'il_erp_guard', sd: true, vol: 's', cfg, lang: 'plpgsql',
        roles: ['il_erp_guard', 'il_erp_owner', 'il_erp_tier3_post'] },
      { f: 'ledger.pack_enabled(uuid,text)', owner: 'il_erp_guard', sd: true, vol: 's', cfg, lang: 'sql',
        roles: ['il_erp_cpa_auditor', 'il_erp_guard', 'il_erp_owner', 'il_erp_shaam_worker', 'il_erp_tier1_ro', 'il_erp_tier2_draft',
          'il_erp_tier2_issue', 'il_erp_tier3_post', 'il_erp_treasury_worker'] },
    ]);
  });

  // ---------------------------------------------------------------- catalog: the whole class
  type Fn = { name: string; sig: string; argnames: string[] | null; argtypes: string[]; grantees: string[]; rettype: string };
  /** Typed dummy arguments: tenant B for every tenant argument, random ids, plain values elsewhere (as the BH-66 sweep). */
  function argFor(name: string | undefined, type: string): unknown {
    const n = (name ?? '').replace(/^p_/, '');
    if (type === 'uuid') return /tenant/.test(n) ? B.tenantId : randomUUID();
    if (type === 'uuid[]' || type === 'text[]') return [];
    if (type === 'date') return '2026-06-15';
    if (type === 'timestamp with time zone') return '2026-06-15T10:00:00Z';
    if (['bigint', 'integer', 'smallint', 'numeric'].includes(type)) return /year/.test(n) ? 2026 : /month/.test(n) ? 6 : 1;
    if (type === 'boolean') return false;
    if (type === 'bytea') return randomBytes(32);
    if (/subject_ref/.test(n)) return JSON.stringify({ kind: 'CUSTOMER', id: B.customers.b2b1 });
    if (type === 'jsonb' || type === 'json') return '{}';
    if (type === 'inet') return '127.0.0.1';
    if (type.startsWith('ledger.')) return JSON.stringify({ tenant_id: B.tenantId, id: randomUUID() });
    if (/pack_code/.test(n)) return PACK;
    if (/report_code|period_code|year_month/.test(n)) return '202606';
    if (/doc_type/.test(n)) return '305';
    return 'X';
  }
  const callSql = (f: Fn) => `SELECT ${f.rettype === 'record' ? '(' : ''}ledger.${f.name}(${f.argtypes.map((t, i) => (t.startsWith('ledger.')
    ? `jsonb_populate_record(NULL::${t}, $${i + 1}::jsonb)` : `$${i + 1}::${t === 'character' ? 'bpchar' : t}`)).join(',')})${f.rettype === 'record' ? ').*' : ' AS r'}`;

  // Reviewed: a definer of the class that does not answer TENANT_CONTEXT_MISMATCH for tenant B from a request of A. Each
  // entry pins the outcome (a refusal code + message start, or the exact answer) and the reason it holds no data of B.
  const REVIEWED: Record<string, { expect: RegExp; reason: string }> = {
    'ledger.pack_enabled(uuid,text)': { expect: /^ok \[\{"r":false\}\]$/,
      reason: '0812: false for a tenant that is not the request tenant (tenant B has the pack on); never raises (93 WITH CHECK policies)' },
    'ledger.anonymize_non_statutory_pii(uuid,jsonb,uuid)': { expect: /^L5403 TENANT_MISMATCH: anonymization runs for the caller's tenant only$/,
      reason: 'refuses with its own code: the body compares the argument with the request tenant before it reads the subject' },
    'ledger.export_dsar_bundle(uuid,jsonb,uuid)': { expect: /^L5403 TENANT_MISMATCH: the bundle is exported for the caller's tenant only$/,
      reason: 'refuses with its own code: the body compares the argument with the request tenant before it reads the subject' },
    'ledger.current_verified_session_actor(uuid)': { expect: /^ok \[\{"r":null\}\]$/,
      reason: 'reads only the _session_auth_contexts row of this backend and transaction; a request of A has no row for tenant B' },
    'ledger.post_loan_drawdown(uuid,uuid,date,bigint,bigint,bigint,integer)': {
      expect: /^L5403 APPROVAL_TOKEN_REQUIRED: a loan drawdown needs a human-approved POST_LOAN_DRAWDOWN token for loan [0-9a-f-]{36}$/,
      reason: 'the 7-argument form passes no approval token, so it always refuses before any tenant read; the 8-argument form is canonical' },
    'ledger.read_security_audit_log(uuid,integer,integer)': { expect: /^L5401 AUTH_INVALID: no active cpa_engagements row for this auditor$/,
      reason: 'the CPA_AUDITOR lattice and engagement check refuse first; the body then compares the argument with the request tenant (TENANT_CONTEXT_MISMATCH)' },
    'ledger.record_security_audit_head_anchor(uuid,text,bigint,bytea)': { expect: /^L5401 AUTH_INVALID: no active cpa_engagements row for this auditor$/,
      reason: 'the CPA_AUDITOR lattice and engagement check refuse first; the body then compares the argument with the request tenant' },
    // pre-authentication: EXECUTE only for the gateway login, which calls these before a request context exists
    'ledger.l6a_login_begin(text,text,uuid,text,bytea,text,text,integer)': { expect: /^L5401 AUTH_INVALID: unknown or suspended identity$/,
      reason: 'pre-authentication login step; the tenant comes from the login request; the answer names no data of the tenant' },
    'ledger.l6a_recovery_enroll_begin(text,text,uuid,text,text,bytea,text,text)': { expect: /^L5401 AUTH_INVALID: unknown or suspended identity$/,
      reason: 'pre-authentication recovery step; the tenant comes from the request; the answer names no data of the tenant' },
    'ledger.l6d_assert_client_ip(uuid,text,uuid,inet)': { expect: /^L5403 IP_BLOCKED: the client address is not on this tenant's X allowlist$/,
      reason: 'pre-authentication IP check of the key tenant; it answers allow or block only' },
    'ledger.l6d_ip_allowed(uuid,text,uuid,inet)': { expect: /^ok \[\{"r":false\}\]$/,
      reason: 'pre-authentication IP check of the key tenant; it answers a boolean only' },
  };

  it('catalog: every request-executable definer with a tenant uuid argument refuses tenant B from a request of A (reviewed list pinned)', async () => {
    const fns = await q<Fn>(`
      SELECT p.proname::text AS name, p.oid::regprocedure::text AS sig, p.proargnames AS argnames,
             ARRAY(SELECT format_type(t, NULL) FROM unnest(p.proargtypes::oid[]) WITH ORDINALITY u(t, o) ORDER BY o) AS argtypes,
             ARRAY(SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE a.grantee::regrole::text END
                     FROM aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a WHERE a.privilege_type = 'EXECUTE') AS grantees,
             format_type(p.prorettype, NULL) AS rettype
        FROM pg_proc p
       WHERE p.pronamespace = 'ledger'::regnamespace AND p.prokind = 'f' AND p.prosecdef
         AND p.prorettype <> 'trigger'::regtype
         AND EXISTS (SELECT 1 FROM unnest(p.proargtypes::oid[]) WITH ORDINALITY u(t, o)
                      WHERE t = 'uuid'::regtype AND COALESCE(p.proargnames[o], '') ~ 'tenant')
       ORDER BY 2`);
    const reachable = new Set([...REQUEST_ROLES, 'il_erp_gateway', 'PUBLIC']);
    const cls = fns.filter((f) => f.grantees.some((g) => reachable.has(g)));
    expect(cls.length).toBeGreaterThan(100);
    const seen: Record<string, string> = {};
    const bad: string[] = [];
    for (const f of cls) {
      // the first request role that may run it; the bare gateway login for the pre-authentication functions
      const role = REQUEST_ROLES.find((r) => f.grantees.includes(r) || f.grantees.includes('PUBLIC'))
        ?? (f.grantees.includes('il_erp_gateway') ? 'il_erp_gateway' : T1);
      const args = f.argtypes.map((t, i) => argFor(f.argnames?.[i], t));
      const o = await outcome(role === 'il_erp_cpa_auditor' ? keyAudA : keyA, role, (c) => c.query(callSql(f), args).then((r) => r.rows));
      const text = o.ok ? `ok ${JSON.stringify(o.rows)}` : `${o.code} ${o.message.slice(0, 160)}`;
      const canonical = !o.ok && o.code === '42501' && /^(R3_)?TENANT_CONTEXT_MISMATCH/.test(o.message);
      if (canonical) {
        expect(REVIEWED[f.sig], `${f.sig} refuses canonically; drop it from REVIEWED`).toBeUndefined();
        continue;
      }
      seen[f.sig] = text;
      if (!REVIEWED[f.sig]) bad.push(`${f.sig} as ${role}: ${text}`);
      else if (!REVIEWED[f.sig]!.expect.test(text)) bad.push(`${f.sig} as ${role}: changed outcome ${text}`);
      // no answer of a reviewed function may carry a tenant B id
      expect(text, f.sig).not.toContain(bOwnerRole);
      expect(text, f.sig).not.toContain(bExport);
    }
    expect(bad).toEqual([]);
    expect(Object.keys(seen).sort()).toEqual(Object.keys(REVIEWED).sort());
  }, 600_000);
});
