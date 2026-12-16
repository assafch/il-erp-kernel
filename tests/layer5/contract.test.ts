// Layer 5 contract tests: the operation manifest <-> pg_proc (spec §8 #43), JCS byte-equality between the database
// and the gateway, and the structural security gates on everything 0095-0097 added.
import { Client } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { jcs, jcsSha256 } from '../../src/layer5/jcs.js';
import { MCP_TOOL_NAMES, type Operation, OPERATIONS } from '../../src/layer5/operations.js';
import { ROUTES } from '../../src/layer5/rest.js';
import { adminDbUrl, createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';

const DB = 'il_erp_l5_contract_test';
let c: Client;
const ops = Object.values(OPERATIONS) as Operation[];
const ch = (n: number) => String.fromCharCode(n);

/** Least-privileged role that must be able to call each operation, and one that must not. */
const ACCESS: Record<string, { can: string; cannot: string | null }> = {
  ap_inbox_list: { can: 'il_erp_tier1_ro', cannot: 'il_erp_preview' },
  ap_inbox_get: { can: 'il_erp_tier1_ro', cannot: 'il_erp_preview' },
  grni_unbilled: { can: 'il_erp_tier1_ro', cannot: 'il_erp_preview' },
  preview_get: { can: 'il_erp_tier1_ro', cannot: 'il_erp_preview' },
  ap_inbox_match: { can: 'il_erp_tier2_draft', cannot: 'il_erp_tier1_ro' },
  resource_metadata_put: { can: 'il_erp_tier2_draft', cannot: 'il_erp_tier1_ro' },
  ap_booking_commit: { can: 'il_erp_tier3_post', cannot: 'il_erp_tier2_issue' },
  ap_booking_preview: { can: 'il_erp_preview', cannot: 'il_erp_tier3_post' },
  approval_mint: { can: 'il_erp_gateway', cannot: 'il_erp_tier3_post' },
  ar_bank_credits_list: { can: 'il_erp_tier1_ro', cannot: 'il_erp_preview' },
  ar_open_items: { can: 'il_erp_tier1_ro', cannot: 'il_erp_preview' },
  ar_payment_match_get: { can: 'il_erp_tier1_ro', cannot: 'il_erp_preview' },
  ar_payment_match: { can: 'il_erp_tier2_draft', cannot: 'il_erp_tier1_ro' },
  ar_payment_commit: { can: 'il_erp_tier3_post', cannot: 'il_erp_tier2_issue' },
  ar_payment_preview: { can: 'il_erp_preview', cannot: 'il_erp_tier3_post' },
  pack_action_preview: { can: 'il_erp_preview', cannot: 'il_erp_tier3_post' },
};

describe('Layer 5 — contracts', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    c = new Client({ connectionString: adminDbUrl(DB) });
    await c.connect();
  }, 240_000);
  afterAll(async () => {
    await c.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  it('#43 every manifest operation is a pg_proc entry with the same argument types, returns jsonb, is owned by il_erp_guard, is not PUBLIC, and is callable by exactly the intended role', async () => {
    expect(Object.keys(ACCESS).sort()).toEqual(ops.map((o) => o.name).sort());
    for (const op of ops) {
      const sig = `${op.proc}(${op.argTypes.join(',')})`;
      const r = await c.query<{ oid: string | null; ret: string; owner: string; pub: boolean; can: boolean; cannot: boolean; nargs: number }>(
        `SELECT p.oid::text, p.prorettype::regtype::text ret, pg_get_userbyid(p.proowner) owner, p.pronargs nargs,
                EXISTS (SELECT 1 FROM aclexplode(p.proacl) x WHERE x.grantee = 0) pub,
                has_function_privilege($2, p.oid, 'EXECUTE') can,
                COALESCE(has_function_privilege($3, p.oid, 'EXECUTE'), false) cannot
           FROM pg_proc p WHERE p.oid = to_regprocedure($1)`, [sig, ACCESS[op.name]!.can, ACCESS[op.name]!.cannot ?? 'il_erp_guard']);
      expect(r.rows, `${op.name}: ${sig} is not in pg_proc`).toHaveLength(1);
      expect(r.rows[0], sig).toMatchObject({ ret: 'jsonb', owner: 'il_erp_guard', pub: false, can: true, cannot: false, nargs: op.argTypes.length });
    }
  });

  it('#43 every REST route and MCP tool is a manifest operation, and every Layer 5 API function in the database is in the manifest', async () => {
    const names = new Set(ops.map((o) => o.name));
    for (const r of ROUTES) expect(names.has(r.op.name)).toBe(true);
    expect(new Set(ROUTES.map((r) => r.op.name))).toEqual(names);
    for (const t of MCP_TOOL_NAMES) expect(names.has(t)).toBe(true);
    expect(MCP_TOOL_NAMES).not.toContain('approval_mint');
    const db = await c.query<{ proname: string }>(
      `SELECT p.proname FROM pg_proc p WHERE p.pronamespace = 'ledger'::regnamespace
          AND p.proname ~ '^(l5_|preview_|commit_|mint_)'
          -- helpers, and Ring 4 functions that predate Layer 5 and are not exposed by the gateway
          AND p.proname NOT IN ('l5_current_context', 'l5_ctx', 'preview_depreciation_run') ORDER BY 1`);
    expect(db.rows.map((x) => x.proname).sort()).toEqual(ops.map((o) => o.proc.replace(/^ledger\./, '')).sort());
  });

  it('JCS: ledger.jcs() and src/layer5/jcs.ts print byte-identical canonical JSON (and SHA-256) for a Hebrew payload; both refuse floats and unsafe integers', async () => {
    const payload = {
      supplier: 'ספק סינתטי "א" בע״מ',
      lines: [{ description: `שורה${ch(10)}שנייה${ch(9)}טאב${ch(1)}`, quantity_scaled4: 30_000, line_total_ex_vat_agorot: -1 }],
      zeta: null, alpha: true, beta: false, empty: '', max: 9_007_199_254_740_991, nested: { b: [], a: {} },
      emoji: `x${ch(0xd83d)}${ch(0xde00)}`, slash: 'a/b\\c',
    };
    const r = await c.query<{ t: string; h: Buffer }>(`SELECT ledger.jcs($1::jsonb) t, ledger.jcs_sha256($1::jsonb) h`, [JSON.stringify(payload)]);
    expect(r.rows[0]!.t).toBe(jcs(payload));
    expect(r.rows[0]!.h.equals(jcsSha256(payload))).toBe(true);
    for (const bad of ['1.5', '9007199254740993', '{"a":1e400}']) {
      const e = await c.query(`SELECT ledger.jcs($1::jsonb)`, [bad]).then(() => null, (x: { code: string }) => x.code);
      expect(e, bad).toBe('L5422');
    }
    expect(() => jcs({ a: 1.5 })).toThrow(/JCS_UNSUPPORTED/);
    expect(() => jcs({ a: 2 ** 53 })).toThrow(/JCS_UNSUPPORTED/);
    expect(() => jcs({ ['מפתח']: 1 })).toThrow(/JCS_UNSUPPORTED/);
  });

  it('FORCE RLS + tenant isolation policy on every new tenant table; request_context is UNLOGGED with zero grants; no ledger function is executable by PUBLIC', async () => {
    const t = await c.query<{ relname: string; rls: boolean; force: boolean; pol: boolean; persistence: string }>(
      `SELECT c.relname, c.relrowsecurity rls, c.relforcerowsecurity force, c.relpersistence persistence,
              EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid AND p.polname = 'p_tenant_iso') pol
         FROM pg_class c WHERE c.relnamespace = 'ledger'::regnamespace
          AND c.relname IN ('request_context','console_sessions','cpa_engagements','approval_previews','resource_metadata','tenant_approval_policies')
        ORDER BY 1`);
    expect(t.rows).toHaveLength(6);
    for (const row of t.rows.filter((x) => x.relname !== 'request_context')) expect(row, row.relname).toMatchObject({ rls: true, force: true, pol: true });
    expect(t.rows.find((x) => x.relname === 'request_context')).toMatchObject({ rls: true, force: true, persistence: 'u' });
    const loose = await c.query(
      `SELECT c.relname FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'tenant_id' AND NOT a.attisdropped
        WHERE c.relnamespace = 'ledger'::regnamespace AND c.relkind IN ('r','p') AND NOT (c.relrowsecurity AND c.relforcerowsecurity)`);
    expect(loose.rows).toEqual([]);
    const grants = await c.query(
      `SELECT grantee, privilege_type FROM information_schema.role_table_grants
        WHERE table_schema = 'ledger' AND table_name IN ('request_context','console_sessions') AND grantee NOT IN ('il_erp_owner','il_erp_guard')`);
    expect(grants.rows).toEqual([]);
    const pub = await c.query(
      `SELECT p.oid::regprocedure::text FROM pg_proc p WHERE p.pronamespace = 'ledger'::regnamespace
          AND (p.proacl IS NULL OR EXISTS (SELECT 1 FROM aclexplode(p.proacl) x WHERE x.grantee = 0))`);
    expect(pub.rows).toEqual([]);
    const definers = await c.query<{ sig: string; cfg: string[] | null; owner: string }>(
      `SELECT p.oid::regprocedure::text sig, p.proconfig cfg, pg_get_userbyid(p.proowner) owner FROM pg_proc p
        WHERE p.pronamespace = 'ledger'::regnamespace AND p.prosecdef
          AND p.proname ~ '^(_?l5_|begin_request|authenticate_|idem_|require_human_approval|preview_|commit_|mint_|jcs)'`);
    expect(definers.rows.length).toBeGreaterThan(10);
    for (const d of definers.rows) {
      expect(d.owner, d.sig).toBe('il_erp_guard');
      expect((d.cfg ?? []).some((x) => x.startsWith('search_path=')), `${d.sig} search_path pinned`).toBe(true);
    }
  });
});
