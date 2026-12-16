// BH-66 / BH-67 / BH-73 (migrations 0730-0733). Synthetic data only.
//   BH-66: ledger.require_tenant / ledger.r3_require_tenant are SECURITY INVOKER and compared their argument with
//          current_tenant_id(). Inside a definer body (current_user il_erp_guard) that is the raw app.tenant_id (0640), so a
//          definer whose only tenant check is one of these helpers trusted a setting the caller can change. 0730 makes the
//          helpers take the tenant from ledger._l6_definer_tenant_id() (0691); 0731 puts the check first in
//          _r4b_cost_line_checks, which read another tenant's rows before its only (deep) helper call.
//          Sweep: every gateway-reachable definer function that reaches a helper through any chain of calls is called in
//          both attack shapes and must refuse with the context error. The catalog test follows calls through helper
//          functions and fails when a new function of the class appears.
//   BH-67: the software-house customer book (C-08, gap-free) is written only through record_vendor_customer_entry.
//   BH-73: the REST gateway login is not a member of il_erp_vendor_admin.
// Shapes: "repoint" = a valid gateway request of tenant A, then set_config('app.tenant_id', B); "noctx" = the gateway login,
// SET LOCAL ROLE <request role>, a self-set app.tenant_id = B, no begin_request.
import { randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { type Client } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createFreshTestDatabase, dropTestDatabase, seedRing2Tenant, type Ring2TenantFixture } from '../ring2/db-harness.js';
import { admin, createApiKey } from '../layer6/l6-harness.js';
import { ilId } from '../helpers/il-id.js';
import { inRequest, type Key, noContext, noContextWorker, refusal } from './bhfix5-harness.js';

const DB = 'il_erp_bh66_67_73_helpers_vendor_test';
const T1 = 'il_erp_tier1_ro';
const T3 = 'il_erp_tier3_post';
const REQUEST_ROLES = [T1, 'il_erp_tier2_draft', 'il_erp_tier2_issue', T3, 'il_erp_cpa_auditor', 'il_erp_preview'];
let A: Ring2TenantFixture;
let B: Ring2TenantFixture;
let keyA: Key;
let keyB: Key;
let bDoc700 = '';
let bItem = '';

const q = <T = Record<string, unknown>>(sql: string, args: unknown[] = []) => admin(DB, async (c) => (await c.query(sql, args)).rows as T[]);
const MISMATCH = ['42501', expect.stringMatching(/^TENANT_CONTEXT_MISMATCH/)];
const NO_CONTEXT = ['L5401', expect.stringMatching(/^REQUEST_CONTEXT_REQUIRED/)];

type Shape = 'repoint' | 'noctx';
/** Runs fn as `role` in the attack shape against tenant B; rolls back. Returns the refusal (throws when fn succeeds). */
async function attack(shape: Shape, role: string, fn: (c: Client) => Promise<unknown>): Promise<{ code?: string; message: string }> {
  const probe = async (c: Client) => {
    const v = await fn(c);
    throw Object.assign(new Error(`CALL_SUCCEEDED ${JSON.stringify(v)}`), { code: 'PROBE' });
  };
  if (shape === 'repoint') {
    return refusal(inRequest(DB, keyA, role, async (c) => {
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [B.tenantId]);
      return probe(c);
    }));
  }
  return refusal(noContext(DB, role, B.tenantId, probe));
}
const expected = (shape: Shape) => (shape === 'repoint' ? MISMATCH : NO_CONTEXT);

/** An admin-login transaction (the vendor side, migrations, the Ring harnesses): optional setting, SET LOCAL ROLE; rolls back. */
async function adminAs<T>(role: string, tenantId: string | null, fn: (c: Client) => Promise<T>, commit = false): Promise<T> {
  return admin(DB, async (c) => {
    await c.query('BEGIN');
    try {
      if (tenantId) await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [tenantId]);
      await c.query(`SET LOCAL ROLE ${role}`);
      const r = await fn(c);
      await c.query(commit ? 'COMMIT' : 'ROLLBACK');
      return r;
    } catch (e) {
      await c.query('ROLLBACK').catch(() => undefined);
      throw e;
    }
  });
}

// ---------------------------------------------------------------- call graph of schema ledger (built in TypeScript)
type Fn = { oid: number; name: string; sig: string; src: string; sd: boolean; trig: boolean; argnames: string[] | null;
  argtypes: string[]; grantees: string[] };
const GATEWAY_REACHABLE = new Set([...REQUEST_ROLES, 'il_erp_gateway', 'PUBLIC']);
const GUARDS = ['_l6_definer_tenant_id', 'l5_ctx', 'l6_guard', 'l6_guard_irreversible'];

async function loadGraph() {
  const fns = await q<Fn>(`
    SELECT p.oid::int AS oid, p.proname::text AS name, p.oid::regprocedure::text AS sig, p.prosrc AS src, p.prosecdef AS sd,
           p.prorettype = 'trigger'::regtype AS trig, p.proargnames AS argnames,
           ARRAY(SELECT format_type(t, NULL) FROM unnest(p.proargtypes::oid[]) WITH ORDINALITY u(t, o) ORDER BY o) AS argtypes,
           ARRAY(SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE a.grantee::regrole::text END
                   FROM aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a WHERE a.privilege_type = 'EXECUTE') AS grantees
      FROM pg_proc p WHERE p.pronamespace = 'ledger'::regnamespace AND p.prokind IN ('f','p')`);
  const names = new Set(fns.map((f) => f.name));
  const byName = new Map<string, Fn[]>();
  for (const f of fns) byName.set(f.name, [...(byName.get(f.name) ?? []), f]);
  // f calls g when f's body has the token g followed by "(" (every overload of g counts: conservative)
  const callees = new Map<number, string[]>();
  for (const f of fns) {
    const s = new Set<string>();
    for (const m of f.src.matchAll(/[A-Za-z_][A-Za-z0-9_]*(?=\s*\()/g)) if (names.has(m[0]) && m[0] !== f.name) s.add(m[0]);
    callees.set(f.oid, [...s]);
  }
  const calls = (f: Fn, n: string) => callees.get(f.oid)!.includes(n);
  const gatewayDefiner = (f: Fn) => f.sd && f.grantees.some((g) => GATEWAY_REACHABLE.has(g));

  /** f reaches any function named in `targets` through calls (no guard filter). */
  const memo = new Map<string, Map<number, boolean>>();
  const reaches = (f: Fn, targets: Set<string>, key: string, path = new Set<number>()): boolean => {
    const m = memo.get(key) ?? new Map<number, boolean>();
    memo.set(key, m);
    if (m.has(f.oid)) return m.get(f.oid)!;
    if (path.has(f.oid)) return false;
    path.add(f.oid);
    const r = callees.get(f.oid)!.some((n) => targets.has(n) || (byName.get(n) ?? []).some((g) => reaches(g, targets, key, path)));
    path.delete(f.oid);
    m.set(f.oid, r);
    return r;
  };
  /** f reads the tenant setting on a path where no function on the way calls a context guard. */
  const unguardedMemo = new Map<number, boolean>();
  const unguarded = (f: Fn, path = new Set<number>()): boolean => {
    if (unguardedMemo.has(f.oid)) return unguardedMemo.get(f.oid)!;
    if (path.has(f.oid)) return false;
    if (GUARDS.some((g) => calls(f, g))) { unguardedMemo.set(f.oid, false); return false; }
    if (f.name !== 'current_tenant_id' && (/current_tenant_id\s*\(/.test(f.src) || /app\.tenant_id/.test(f.src))) {
      unguardedMemo.set(f.oid, true);
      return true;
    }
    path.add(f.oid);
    const r = callees.get(f.oid)!.some((n) => (byName.get(n) ?? []).some((g) => unguarded(g, path)));
    path.delete(f.oid);
    unguardedMemo.set(f.oid, r);
    return r;
  };
  return { fns, byName, gatewayDefiner, reaches, unguarded };
}

/** Typed dummy arguments: tenant B for every tenant argument, random ids, plain values elsewhere. */
function argFor(name: string | undefined, type: string): unknown {
  const n = (name ?? '').replace(/^p_/, '');
  if (type === 'uuid') return /tenant/.test(n) ? B.tenantId : randomUUID();
  if (type === 'uuid[]' || type === 'text[]') return [];
  if (type === 'date') return '2026-06-15';
  if (type === 'timestamp with time zone') return '2026-06-15T10:00:00Z';
  if (['bigint', 'integer', 'smallint', 'numeric'].includes(type)) return /year/.test(n) ? 2026 : /month/.test(n) ? 6 : 1;
  if (type === 'boolean') return false;
  if (type === 'bytea') return randomBytes(32);
  if (type === 'jsonb') return '{}';
  if (type === 'inet') return '127.0.0.1';
  if (type.startsWith('ledger.')) return JSON.stringify({ tenant_id: B.tenantId, id: randomUUID() });
  if (/report_code|period_code|year_month/.test(n)) return '202606';
  if (/doc_type/.test(n)) return '305';
  return 'X';
}
const callSql = (f: Fn) => `SELECT ledger.${f.name}(${f.argtypes.map((t, i) => (t.startsWith('ledger.')
  ? `jsonb_populate_record(NULL::${t}, $${i + 1}::jsonb)` : `$${i + 1}::${t === 'character' ? 'bpchar' : t}`)).join(',')}) AS r`;

describe('BH-66 / BH-67 / BH-73 — tenant helpers in definer bodies; gap-free vendor customer book; vendor role off the gateway', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedRing2Tenant(DB, { environment: 'LIVE', vatId: ilId('51000093'), deductionsFileNo: '910000033', legalName: 'חברה סינתטית א בע"מ' });
    B = await seedRing2Tenant(DB, { environment: 'SANDBOX', vatId: ilId('51000094'), deductionsFileNo: '910000041', legalName: 'חברה סינתטית ב בע"מ' });
    keyA = await createApiKey(DB, { tenantId: A.tenantId, env: 'LIVE' }, A.ownerId, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' });
    keyB = await createApiKey(DB, { tenantId: B.tenantId, env: 'SANDBOX' }, B.ownerId, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' });
    // tenant B: one finalized 700 supplier invoice (an open AP balance) and an item with no compliance file
    bDoc700 = await inRequest(DB, keyB, T3, async (c) => {
      const d = (await c.query<{ id: string }>(`INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, supplier_id,
           supplier_doc_no, doc_date, posting_date, value_date, vat_period_id, currency_code, fx_rate_unit, amount_before_discount_agorot,
           doc_discount_agorot, rounding_adjustment_agorot, amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot,
           withholding_tax_agorot, created_by)
         VALUES ($1,'700',$2,'DRAFT',$3,'SYN-700-1','2026-06-10','2026-06-10','2026-06-10',$4,'ILS',1,10000,0,0,10000,1800,11800,0,$5)
         RETURNING id`, [B.tenantId, B.series['700'] ?? null, B.suppliers.local1, B.periods2026[6], B.ownerId])).rows[0]!.id;
      await c.query(`INSERT INTO ledger.document_lines (tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
           unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot, vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot)
         VALUES ($1,$2,1,'2','שירות סינתטי',10000,100000000,0,10000,$3,1800,1800)`, [B.tenantId, d, B.vatRules.input18Full]);
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [B.tenantId, d, B.ownerId]);
      return d;
    });
    bItem = (await q<{ id: string }>(`INSERT INTO ledger.items (tenant_id, internal_sku, item_name, item_kind)
      VALUES ($1,'SYN-SKU-B-SECRET','פריט סינתטי ב','STOCK') RETURNING id`, [B.tenantId]))[0]!.id;
  }, 300_000);

  afterAll(async () => {
    await dropTestDatabase(DB);
  });

  // ---------------------------------------------------------------- BH-66: the tester's cases
  const ap = (c: Client) => c.query(`SELECT ledger._r3_doc_ap_open($1,$2) r`, [B.tenantId, bDoc700]).then((r) => r.rows);
  const ready = (c: Client) => c.query(`SELECT ledger.r4_check_compliance_readiness($1,$2,DATE '2026-06-10') r`, [B.tenantId, bItem]);
  const pack = (c: Client) => c.query(`SELECT ledger.pack_cd_token_payload($1,'ACTIVATE_FIXED_ASSET',$2,'{}') r`, [B.tenantId, bItem]);

  it.each(['repoint', 'noctx'] as const)('BH-66 _r3_doc_ap_open / r4_check_compliance_readiness / pack_cd_token_payload refuse tenant B (%s)',
    async (shape) => {
      for (const [name, fn] of [['_r3_doc_ap_open', ap], ['r4_check_compliance_readiness', ready], ['pack_cd_token_payload', pack]] as const) {
        const e = await attack(shape, T3, fn);
        expect([e.code, e.message], name).toEqual(expected(shape));
        expect(e.message, name).not.toContain('SYN-SKU-B-SECRET');
      }
    });

  it('BH-66 keep: tenant B in its own request gets its AP balance; the item check runs; A without a re-point keeps the helper error', async () => {
    expect(await inRequest(DB, keyB, T3, ap)).toEqual([{ r: '11800' }]);
    const own = await refusal(inRequest(DB, keyB, T3, ready));
    expect([own.code, own.message]).toEqual(['23514', expect.stringMatching(/^STANDARDS_COMPLIANCE_NOT_READY: item SYN-SKU-B-SECRET/)]);
    const r3 = await refusal(inRequest(DB, keyA, T3, ap));
    expect([r3.code, r3.message]).toEqual(['42501',
      `R3_TENANT_CONTEXT_MISMATCH: function called for tenant ${B.tenantId} from context ${A.tenantId}`]);
    const r4 = await refusal(inRequest(DB, keyA, T3, ready));
    expect([r4.code, r4.message]).toEqual(['42501',
      `TENANT_CONTEXT_MISMATCH: function called for tenant ${B.tenantId} from context ${A.tenantId}`]);
  });

  it('BH-66 helpers called directly: own tenant passes, a wrong tenant keeps its error, both attack shapes refuse', async () => {
    for (const h of ['require_tenant', 'r3_require_tenant']) {
      const prefix = h === 'r3_require_tenant' ? 'R3_' : '';
      await inRequest(DB, keyA, T3, (c) => c.query(`SELECT ledger.${h}($1)`, [A.tenantId]));
      const wrong = await refusal(inRequest(DB, keyA, T3, (c) => c.query(`SELECT ledger.${h}($1)`, [B.tenantId])));
      expect([wrong.code, wrong.message], h).toEqual(['42501',
        `${prefix}TENANT_CONTEXT_MISMATCH: function called for tenant ${B.tenantId} from context ${A.tenantId}`]);
      const nul = await refusal(inRequest(DB, keyA, T3, (c) => c.query(`SELECT ledger.${h}(NULL)`)));
      expect([nul.code, nul.message], h).toEqual(['42501', expect.stringMatching(new RegExp(`^${prefix}TENANT_CONTEXT_MISMATCH`))]);
      for (const shape of ['repoint', 'noctx'] as const) {
        const e = await attack(shape, T3, (c) => c.query(`SELECT ledger.${h}($1)`, [B.tenantId]));
        expect([e.code, e.message], `${h} ${shape}`).toEqual(expected(shape));
      }
    }
  });

  it('BH-66 keep: every role that may run a helper may run _l6_definer_tenant_id; each passes for its own setting on the admin login', async () => {
    const acl = await q<{ helper: string; role: string; ok: boolean }>(`
      SELECT p.proname::text helper, a.grantee::regrole::text role,
             has_function_privilege(a.grantee, 'ledger._l6_definer_tenant_id()', 'EXECUTE') ok
        FROM pg_proc p, aclexplode(p.proacl) a
       WHERE p.oid IN ('ledger.require_tenant(uuid)'::regprocedure, 'ledger.r3_require_tenant(uuid)'::regprocedure)
         AND a.privilege_type = 'EXECUTE' AND a.grantee <> 0`);
    expect(acl.length).toBeGreaterThan(10);
    expect(acl.filter((r) => !r.ok)).toEqual([]);
    for (const { helper, role } of acl) {
      await adminAs(role, B.tenantId, (c) => c.query(`SELECT ledger.${helper}($1)`, [B.tenantId]));
    }
  });

  it('BH-66 keep: a worker role runs on il_erp_worker (1003, OQ-23/OQ-25) and is refused on il_erp_gateway; a bound session keeps its tenant', async () => {
    // il_erp_gateway can no longer take worker roles (OQ-23/OQ-25)
    const gw = await refusal(noContext(DB, 'il_erp_treasury_worker', B.tenantId, (c) => c.query(`SELECT 1`)));
    expect(gw.code).toBe('42501');
    // a definer body for the worker on il_erp_worker: the tenant check passes, the body runs to its own business error
    const w = await refusal(noContextWorker(DB, 'il_erp_treasury_worker', B.tenantId, (c) => c.query(
      `SELECT ledger._r3_check_external_shape($1,$2)`, [B.tenantId, randomUUID()])));
    expect([w.code, w.message]).toEqual(['23514', expect.stringMatching(/^R3_EXT_ONESIDED_SHAPE/)]);
    await noContextWorker(DB, 'il_erp_treasury_worker', B.tenantId, (c) => c.query(`SELECT ledger.r3_require_tenant($1)`, [B.tenantId]));
    await noContextWorker(DB, 'il_erp_shaam_worker', B.tenantId, (c) => c.query(`SELECT ledger.require_tenant($1)`, [B.tenantId]));
    // a session bound by API key (the history loader and cut-over shape): own tenant passes, a re-point is refused
    await noContext(DB, T3, A.tenantId, (c) => c.query(`SELECT ledger.r3_require_tenant($1)`, [A.tenantId]), keyA);
    const e = await refusal(noContext(DB, T3, A.tenantId, async (c) => {
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [B.tenantId]);
      return c.query(`SELECT ledger._r3_doc_ap_open($1,$2)`, [B.tenantId, bDoc700]);
    }, keyA));
    expect([e.code, e.message]).toEqual(MISMATCH);
  });

  it.each(['repoint', 'noctx'] as const)('BH-66 (0731) _r4b_cost_line_checks refuses a forged tenant B row before it reads (%s)', async (shape) => {
    const e = await attack(shape, 'il_erp_tier2_draft', (c) => c.query(
      `SELECT ledger._r4b_cost_line_checks(jsonb_populate_record(NULL::ledger.import_case_cost_lines, $1::jsonb), false)`,
      [JSON.stringify({ tenant_id: B.tenantId, id: randomUUID(), import_case_id: randomUUID() })]));
    expect([e.code, e.message]).toEqual(expected(shape));
    const noRepoint = await refusal(inRequest(DB, keyA, 'il_erp_tier2_draft', (c) => c.query(
      `SELECT ledger._r4b_cost_line_checks(jsonb_populate_record(NULL::ledger.import_case_cost_lines, $1::jsonb), false)`,
      [JSON.stringify({ tenant_id: B.tenantId, id: randomUUID(), import_case_id: randomUUID() })])));
    expect([noRepoint.code, noRepoint.message]).toEqual(['42501', expect.stringMatching(/^R3_TENANT_CONTEXT_MISMATCH/)]);
  });

  // ---------------------------------------------------------------- BH-66 sweep: the whole class, both shapes
  it('BH-66 sweep: every gateway-reachable definer function that reaches a tenant helper refuses tenant B in both shapes', async () => {
    const g = await loadGraph();
    const helpers = new Set(['require_tenant', 'r3_require_tenant']);
    const cls = g.fns.filter((f) => g.gatewayDefiner(f) && g.reaches(f, helpers, 'helpers'));
    expect(cls.length).toBeGreaterThan(150);
    // trigger functions cannot be called; they fire on the writer's DML and reach the helpers, which refuse (0730)
    expect(cls.filter((f) => f.trig).map((f) => f.name).sort()).toEqual([
      'tg_r3_allocation_open_balance', 'tg_r3_cashbox_count', 'tg_r3_external_recon_shape', 'tg_r4r_chem_poison_release_gate',
      'tg_r4r_import_case_readiness_gate', 'tg_r4r_lot_status_guard', 'tg_r4r_poison_ledger_on_finalize', 'tg_r4r_recall_event_guard',
      'tg_wht_ledger_guard']);
    const bad: string[] = [];
    for (const f of cls.filter((x) => !x.trig)) {
      const role = [...REQUEST_ROLES, 'il_erp_gateway'].find((r) => f.grantees.includes(r) || f.grantees.includes('PUBLIC'))!;
      const args = f.argtypes.map((t, i) => argFor(f.argnames?.[i], t));
      for (const shape of ['repoint', 'noctx'] as const) {
        const e = await attack(shape, role === 'il_erp_gateway' ? T1 : role, (c) => c.query(callSql(f), args));
        const [code, re] = shape === 'repoint' ? ['42501', /^TENANT_CONTEXT_MISMATCH/] : ['L5401', /^REQUEST_CONTEXT_REQUIRED/];
        if (e.code !== code || !re.test(e.message)) bad.push(`${f.sig} ${shape} ${role}: ${e.code} ${e.message.slice(0, 120)}`);
      }
    }
    expect(bad).toEqual([]);
  }, 300_000);

  it('BH-66 catalog: no gateway-reachable definer function reaches the tenant setting through any unguarded call chain (reviewed list pinned)', async () => {
    const g = await loadGraph();
    const rows = [...new Set(g.fns.filter((f) => g.gatewayDefiner(f) && g.unguarded(f)).map((f) => f.name))].sort();
    // Reviewed: each one is safe without a context guard on the chain, for the reason given. A new function fails here.
    const REVIEWED: Record<string, string> = {
      _l6_definer_tenant_id: '0691 guard itself (EXECUTE for the helper roles since 0730): the context tenant, a refusal or the own setting',
      _l6_gateway_tenant_id: '0640 helper: returns the caller\'s own GUC or the tenant of the caller\'s own context',
      begin_request: 'writes the setting from the authenticated credential (_l6i_begin_request_core); it never trusts it',
      bind_authenticated_session: 'needs the plaintext API key of the tenant it binds',
      cpa_report_gate: 'compares current_tenant_id() with the request context; no context on the gateway login gives false',
      l5_ctx: 'the context guard itself',
      l6_guard: 'the permission guard itself: every path with a request context compares the setting with it (0690)',
      log_security_access: 'needs a session bound by API key (_session_auth_contexts) to the same tenant',
      privacy_dsar_export: 'every path reaches _l6e_require -> l5_ctx before it returns data (same refusal found / unknown)',
      privacy_dsar_restrict: 'every path reaches _l6e_require -> l5_ctx before it writes (same refusal found / unknown)',
      privacy_dsar_transition: 'its DECLARE takes c := _l6e_require(...) (l5_ctx) before the body reads the request',
      privacy_redeem_download_grant: 'bearer token names its tenant; the setting is written, not read',
      // sec_begin_break_glass_session was moved off il_erp_gateway to il_erp_worker in migration 1003
    };
    expect(rows).toEqual(Object.keys(REVIEWED).sort());
  });

  it('BH-66 catalog: privacy_dsar_transition refuses in both shapes (reviewed above)', async () => {
    for (const shape of ['repoint', 'noctx'] as const) {
      const e = await attack(shape, T3, (c) => c.query(`SELECT ledger.privacy_dsar_transition($1,'IN_REVIEW',$2)`, [randomUUID(), B.ownerId]));
      expect([e.code, e.message], shape).toEqual(expected(shape));
    }
  });

  // ---------------------------------------------------------------- BH-67
  const entry = (c: Client, n: number) => c.query<{ n: string }>(
    `SELECT ledger.record_vendor_customer_entry('לקוח סינתטי ${n}','כתובת סינתטית ${n}',$1,'03-0000000','v1.0') n`, [ilId('51000102')]);

  it('BH-67 il_erp_vendor_admin cannot move the counter or insert a book row; the writer keeps the numbers gap-free', async () => {
    const jump = await refusal(adminAs('il_erp_vendor_admin', null, (c) =>
      c.query(`UPDATE ledger.vendor_customers_seq_counter SET last_seq = last_seq + 5 WHERE id`)));
    expect([jump.code, jump.message]).toEqual(['42501', 'permission denied for table vendor_customers_seq_counter']);
    const ins = await refusal(adminAs('il_erp_vendor_admin', null, (c) => c.query(
      `INSERT INTO ledger.vendor_customers_ledger (customer_seq, customer_legal_name, business_address, vat_id, phone, software_edition)
       VALUES (1000,'לקוח סינתטי','כתובת סינתטית',$1,'03-0000000','v1.0')`, [ilId('51000102')])));
    expect([ins.code, ins.message]).toEqual(['42501', 'permission denied for table vendor_customers_ledger']);
    const seqs = await adminAs('il_erp_vendor_admin', null, async (c) => {
      const a = (await entry(c, 1)).rows[0]!.n;
      const b = (await entry(c, 2)).rows[0]!.n;
      const book = (await c.query<{ s: string }>(`SELECT customer_seq::text s FROM ledger.vendor_customers_ledger ORDER BY 1`)).rows;
      const ctr = (await c.query<{ l: string }>(`SELECT last_seq::text l FROM ledger.vendor_customers_seq_counter`)).rows;
      return { a, b, book: book.map((r) => r.s), ctr };
    }, true);
    expect(seqs).toEqual({ a: '1', b: '2', book: ['1', '2'], ctr: [{ l: '2' }] });
  });

  it('BH-67 catalog: only il_erp_owner and il_erp_guard may write the counter or the book; il_erp_vendor_admin keeps SELECT', async () => {
    const writers = await q<{ t: string; role: string; p: string }>(`
      SELECT t.t, r.rolname::text role, p.p
        FROM unnest(ARRAY['ledger.vendor_customers_seq_counter','ledger.vendor_customers_ledger']) t(t),
             pg_roles r, unnest(ARRAY['INSERT','UPDATE','DELETE','TRUNCATE']) p(p)
       WHERE r.rolname LIKE 'il_erp_%' AND r.rolname NOT IN ('il_erp_owner','il_erp_guard')
         AND has_table_privilege(r.oid, t.t, p.p)
       ORDER BY 1, 2, 3`);
    expect(writers).toEqual([]);
    expect(await q(`SELECT has_table_privilege('il_erp_vendor_admin','ledger.vendor_customers_ledger','SELECT') a,
                           has_table_privilege('il_erp_vendor_admin','ledger.vendor_customers_seq_counter','SELECT') b,
                           has_function_privilege('il_erp_vendor_admin',
                             'ledger.record_vendor_customer_entry(character varying,character varying,character,character varying,character varying,text,bigint,text)','EXECUTE') c`))
      .toEqual([{ a: true, b: true, c: true }]);
  });

  // ---------------------------------------------------------------- BH-73
  // Role memberships are cluster-wide: every fresh migrate on this PostgreSQL (any checkout, any database) replays
  // 0011 line 56 (GRANT il_erp_vendor_admin TO il_erp_gateway) until it reaches its own 0733. So the test does not read the
  // committed cluster state: in one rolled-back admin transaction it sets the 0011 state, runs 0733 from disk and checks.
  it('BH-73 (0733) the gateway login is not a member of il_erp_vendor_admin (directly or through another role) and cannot take it', async () => {
    const m0733 = readFileSync(new URL('../../db/migrations/0733_bh73_gateway_not_vendor_admin.sql', import.meta.url), 'utf8');
    const out = await admin(DB, async (c) => {
      const member = async () => (await c.query<{ member: boolean; set: boolean; usage: boolean; walk: boolean }>(`
        WITH RECURSIVE m(r) AS (SELECT 'il_erp_gateway'::regrole::oid
                                UNION SELECT am.roleid FROM pg_auth_members am JOIN m ON am.member = m.r)
        SELECT pg_has_role('il_erp_gateway','il_erp_vendor_admin','MEMBER') member,
               pg_has_role('il_erp_gateway','il_erp_vendor_admin','SET') "set",
               pg_has_role('il_erp_gateway','il_erp_vendor_admin','USAGE') usage,
               'il_erp_vendor_admin'::regrole::oid IN (SELECT r FROM m) walk`)).rows[0]!;
      const setRole = async () => {
        await c.query('SAVEPOINT s');
        try {
          await c.query('SET LOCAL SESSION AUTHORIZATION il_erp_gateway');
          await c.query('SET LOCAL ROLE il_erp_vendor_admin');
          return 'SET_ROLE_OK';
        } catch (e) {
          const x = e as { code?: string; message: string };
          return `${x.code} ${x.message}`;
        } finally {
          await c.query('ROLLBACK TO SAVEPOINT s');
        }
      };
      await c.query('BEGIN');
      try {
        await c.query('GRANT il_erp_vendor_admin TO il_erp_gateway');   // the 0011 state (a no-op when present)
        const before = { ...(await member()), setRole: await setRole() };
        await c.query(m0733);
        const after = { ...(await member()), setRole: await setRole() };
        const kept = (await c.query<{ rs: string[] }>(`SELECT array_agg(r ORDER BY r) rs FROM unnest(ARRAY['il_erp_tier1_ro',
            'il_erp_tier3_post','il_erp_preview','il_erp_shaam_worker','il_erp_security_officer','il_erp_backup_verifier',
            'il_erp_sig_verifier','il_erp_treasury_worker','il_erp_webhook_worker','il_erp_cdr_worker']) r
           WHERE pg_has_role('il_erp_gateway', r, 'MEMBER')`)).rows[0]!.rs;
        return { before, after, kept };
      } finally {
        await c.query('ROLLBACK');
      }
    });
    expect(out.before).toEqual({ member: true, set: true, usage: false, walk: true, setRole: 'SET_ROLE_OK' });
    expect(out.after).toEqual({ member: false, set: false, usage: false, walk: false,
      setRole: '42501 permission denied to set role "il_erp_vendor_admin"' });
    // kept: the request roles only (OQ-23/OQ-25/1003 moved all worker and security roles to il_erp_worker)
    expect(out.kept).toEqual(['il_erp_preview', 'il_erp_tier1_ro', 'il_erp_tier3_post']);
  });
});
