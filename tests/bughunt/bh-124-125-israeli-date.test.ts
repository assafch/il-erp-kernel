// BH-124, BH-125 (bug hunt round 6): the IAM scope limits and the privacy officer lookups used the SESSION date.
//
// BH-124: the IAM change-set functions (_iam_validate_spec, iam_preview_change_set, iam_commit_change_set, _iam_user_json)
//         and the column default of user_scope_limits.effective_from took CURRENT_DATE (the session time zone); access
//         evaluation (iam_evaluate_access) uses the Israeli date. On a session east of Israel a new limit started on a
//         later date: for hours near midnight the new MAX_JE_AGOROT cap was not applied.
// BH-125: l6e_tenant_privacy_officer / l6e_resolve_privacy_officer compared the DATE columns appointed_at / ended_at with
//         now(): the date was cast to midnight of the session time zone. West of Israel a new officer was not found;
//         east of Israel an officer whose end date is tomorrow was already gone. _l6e_tg_dpo_scope used CURRENT_DATE.
// Rule: every statutory date of the kernel is an Israeli date (BH-12, C-25). Fix: migrations 0890, 0891, 0892, 0894.
// OQ-47 (owner question, not decided here): the meaning of an end date equal to today. The two lookups keep their present
// meaning: an officer whose end date is today is not active today. This test asserts that meaning so a change is visible.
//
// Clock independence: each check sets the time zone of its own PostgreSQL session only (never process.env.TZ). The zones
// are 50 hours east and 50 hours west of UTC: the session date then differs from the Israeli date at every hour of the
// day, so no check waits for midnight. A check that reads the Israeli date reads it before and after the action and
// accepts either value (a run that crosses Israeli midnight still passes).
// Synthetic data only.
import { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { RBAC_MODULE } from '../../src/layer6/b-rbac/routes.js';
import { createDraftJE, gatewayDbUrl } from '../ring1/db-harness.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import {
  admin, call, type ConsoleSession, consoleCred, consoleSession, createUser, type L6Tenant, mintToken, rawInRequest,
  seedL6Tenants,
} from '../layer6/l6-harness.js';

const DB = 'il_erp_bh124_125_israeli_date';
const ZONES = { east: '<+50>-50', west: '<-50>+50' } as const;
type Zone = keyof typeof ZONES;
const IL_TODAY = `(now() AT TIME ZONE 'Asia/Jerusalem')::date`;

let S: L6Tenant;
let L: L6Tenant;
let owner: ConsoleSession;
let bk: ConsoleSession;
const pools: Partial<Record<Zone, Pool>> = {};

/** A gateway pool whose PostgreSQL sessions run in the given zone (the session time zone only). */
function zonePool(z: Zone): Pool {
  pools[z] ??= new Pool({ connectionString: gatewayDbUrl(DB), max: 3, options: `-c timezone=${ZONES[z]}` });
  return pools[z]!;
}

/** The Israeli date as text, read from the database. */
const ilToday = async (): Promise<string> =>
  admin(DB, async (c) => (await c.query<{ d: string }>(`SELECT ${IL_TODAY}::text d`)).rows[0]!.d);

/** Runs fn as the admin client inside a transaction whose session time zone is the given zone; always rolls back. */
async function inZone<T>(z: Zone, fn: (c: import('pg').Client) => Promise<T>): Promise<T> {
  return admin(DB, async (c) => {
    await c.query('BEGIN');
    try {
      await c.query(`SELECT set_config('timezone', $1, true)`, [ZONES[z]]);
      return await fn(c);
    } finally {
      await c.query('ROLLBACK');
    }
  });
}

describe('BH-124 / BH-125: IAM scope limits and privacy officer lookups use the Israeli date, not the session date', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    ({ sandbox: S, live: L } = await seedL6Tenants(DB));
    owner = await consoleSession(DB, S, S.ownerId, { stepup: true });
    bk = await consoleSession(DB, S, await createUser(DB, S, 'BOOKKEEPER', 'bh124bk'), { stepup: true });
  }, 240_000);

  afterAll(async () => {
    for (const p of Object.values(pools)) await p.end();
    await dropTestDatabase(DB);
  }, 60_000);

  it('the test zones really move the session date away from the Israeli date (east: later, west: earlier)', async () => {
    for (const z of ['east', 'west'] as const) {
      const r = await inZone(z, async (c) => (await c.query<{ s: string; il: string }>(
        `SELECT CURRENT_DATE::text s, ${IL_TODAY}::text il`)).rows[0]!);
      if (z === 'east') expect(r.s > r.il, JSON.stringify(r)).toBe(true);
      else expect(r.s < r.il, JSON.stringify(r)).toBe(true);
    }
  });

  // -------------------------------------------------------------------------------------------------------- BH-124
  for (const z of ['east', 'west'] as const) {
    it(`BH-124 (${z}): a new MAX_JE_AGOROT limit starts on the Israeli date and is applied at once`, async () => {
      const pool = zonePool(z);
      // a draft entry of 9,876,543.21 ILS in S (synthetic accounts of S's own chart)
      const je = await admin(DB, async (k) => {
        await k.query(`SELECT set_config('app.tenant_id', $1, false)`, [S.tenantId]);
        const p = (await k.query<{ fy: string; fp: string }>(
          `SELECT fiscal_year_id fy, id fp FROM ledger.fiscal_periods
            WHERE tenant_id = $1 AND DATE '2026-06-16' BETWEEN start_date AND end_date ORDER BY period_seq LIMIT 1`,
          [S.tenantId])).rows[0]!;
        const a = (await k.query<{ id: string }>(
          `SELECT id FROM ledger.gl_accounts WHERE tenant_id = $1 AND subledger_kind = 'GENERAL' AND system_role IS NULL
              AND allow_manual_posting ORDER BY account_no LIMIT 2`, [S.tenantId])).rows.map((x) => x.id);
        return (await createDraftJE(k, {
          tenantId: S.tenantId, fyId: p.fy, fpId: p.fp, postingDate: '2026-06-16', createdBy: S.ownerId,
          lines: [{ accountId: a[0]!, side: 'DEBIT', amount: 987_654_321n }, { accountId: a[1]!, side: 'CREDIT', amount: 987_654_321n }],
        })).jeId;
      });
      // a BOOKKEEPER of S gets MAX_JE_AGOROT = 100 (no effective_from: the commit picks the start date)
      const capped = await createUser(DB, S, 'BOOKKEEPER', `cap${z}`);
      const before = await ilToday();
      const pv = (await call(pool, consoleCred(bk), 'CONSOLE', RBAC_MODULE.operations.iam_change_set_preview!, {
        request_kind: 'USER_SCOPE_CHANGE', beneficiary_user_id: capped,
        spec: { add: [{ scope_kind: 'MAX_JE_AGOROT', max_amount_agorot: 100 }] },
      })).body as Record<string, string>;
      expect(pv.change_request_id, JSON.stringify(pv)).toBeTruthy();
      await call(pool, consoleCred(bk), 'CONSOLE', RBAC_MODULE.operations.iam_change_set_commit!, {
        change_request_id: pv.change_request_id, approval_token_id: await mintToken(pool, owner, pv.preview_id!),
      });
      const after = await ilToday();
      // the stored start date is the Israeli date, not the session date
      const rows = await admin(DB, async (c) => (await c.query<{ f: string; t: string | null }>(
        `SELECT effective_from::text f, effective_to::text t FROM ledger.user_scope_limits
          WHERE tenant_id = $1 AND user_id = $2 AND scope_kind = 'MAX_JE_AGOROT'`, [S.tenantId, capped])).rows);
      expect(rows).toHaveLength(1);
      expect([before, after]).toContain(rows[0]!.f);
      expect(rows[0]!.t).toBeNull();
      // the cap is applied at once, on a session in the same zone
      const cs = await consoleSession(DB, S, capped, { stepup: true });
      let refused: { code?: string; message: string } | null = null;
      try {
        await rawInRequest(pool, { kind: 'CONSOLE_SESSION', session: cs }, 'CONSOLE', 'il_erp_tier3_post',
          (c) => c.query(`SELECT ledger.post_entry($1, $2, $3)`, [S.tenantId, je, capped]));
      } catch (e) {
        refused = e as { code?: string; message: string };
      }
      expect(refused, 'the new cap was not applied').not.toBeNull();
      expect(refused!.code).toBe('L5403');
      expect(refused!.message).toMatch(/^OWNER_APPROVAL_REQUIRED: 987654321 agorot exceeds MAX_JE_AGOROT = 100/);
    }, 120_000);
  }

  it('BH-124: the user_scope_limits.effective_from default is the Israeli date on a session east and west of Israel', async () => {
    for (const z of ['east', 'west'] as const) {
      const r = await inZone(z, async (c) => (await c.query<{ d: string; il: string; s: string }>(
        `SELECT pg_get_expr(d.adbin, d.adrelid) d, ${IL_TODAY}::text il, CURRENT_DATE::text s
           FROM pg_attrdef d JOIN pg_attribute a ON a.attrelid = d.adrelid AND a.attnum = d.adnum
          WHERE d.adrelid = 'ledger.user_scope_limits'::regclass AND a.attname = 'effective_from'`)).rows[0]!);
      expect(r.d).toMatch(/Asia\/Jerusalem/);
      expect(r.d).not.toMatch(/CURRENT_DATE/i);
      // evaluate the default expression itself in this session
      const v = await inZone(z, async (c) => (await c.query<{ v: string; il: string }>(
        `SELECT (${r.d})::text v, ${IL_TODAY}::text il`)).rows[0]!);
      expect(v.v).toBe(v.il);
    }
  });

  // -------------------------------------------------------------------------------------------------------- BH-125
  /** Inserts an officer for tenant t inside the zone transaction; returns its id. */
  async function officer(c: import('pg').Client, t: L6Tenant, appointedOffset: number, endedOffset: number | null): Promise<string> {
    return (await c.query<{ id: string }>(
      `INSERT INTO ledger.privacy_officers (tenant_id, full_name, email, is_external, appointed_at, ended_at)
       VALUES ($1, 'ממונה סינתטי', 'dpo@synthetic.example', true, ${IL_TODAY} + $2::int,
               CASE WHEN $3::int IS NULL THEN NULL ELSE ${IL_TODAY} + $3::int END)
       RETURNING id`, [t.tenantId, appointedOffset, endedOffset])).rows[0]!.id;
  }
  const lookups = async (c: import('pg').Client, t: L6Tenant) => (await c.query<{ own: string | null; any: string | null }>(
    `SELECT ledger.l6e_tenant_privacy_officer($1) own, ledger.l6e_resolve_privacy_officer($1) "any"`, [t.tenantId])).rows[0]!;

  it('BH-125: the tenants of this test start with no privacy officer of their own', async () => {
    const n = await admin(DB, async (c) => (await c.query<{ n: number }>(
      `SELECT count(*)::int n FROM ledger.privacy_officers WHERE tenant_id = ANY($1::uuid[])`, [[S.tenantId, L.tenantId]])).rows[0]!.n);
    expect(n).toBe(0);
  });

  for (const z of ['east', 'west'] as const) {
    it(`BH-125 (${z}): an officer appointed today (Israeli date) is found by both lookups`, async () => {
      await inZone(z, async (c) => {
        const id = await officer(c, S, 0, null);
        expect(await lookups(c, S)).toEqual({ own: id, any: id });
      });
    });

    it(`BH-125 (${z}): an officer whose end date is tomorrow (Israeli date) is still active today`, async () => {
      await inZone(z, async (c) => {
        const id = await officer(c, S, -10, 1);
        expect(await lookups(c, S)).toEqual({ own: id, any: id });
      });
    });

    it(`BH-125 (${z}): an officer appointed tomorrow (Israeli date) is not active yet`, async () => {
      await inZone(z, async (c) => {
        const id = await officer(c, S, 1, null);
        const r = await lookups(c, S);
        expect(r.own).toBeNull();
        expect(r.any).not.toBe(id);
      });
    });

    it(`BH-125 / OQ-47 (${z}): an officer whose end date is today (Israeli date) stays active through the end date, and one ended yesterday is inactive`, async () => {
      await inZone(z, async (c) => {
        const endsToday = await officer(c, S, -10, 0);
        expect(await lookups(c, S)).toEqual({ own: endsToday, any: endsToday });
      });
      await inZone(z, async (c) => {
        const endedYesterday = await officer(c, S, -10, -1);
        const r = await lookups(c, S);
        expect(r.own).toBeNull();
        expect(r.any).not.toBe(endedYesterday);
      });
    });

    it(`BH-125 (${z}): the DPO scope trigger accepts an officer whose end date is today and refuses one ended yesterday`, async () => {
      await inZone(z, async (c) => {
        // privacy_minimization_reviews names its DPO through ledger._l6e_tg_dpo_scope (as do DSAR requests, database
        // definitions and incidents); one row per year, so each case uses its own year
        const review = (dpo: string, year: number) => c.query(
          `INSERT INTO ledger.privacy_minimization_reviews (tenant_id, review_year, excess_records_found, findings_jsonb, dpo_id)
           VALUES ($1, $2, 0, '{}'::jsonb, $3)`, [S.tenantId, year, dpo]);
        const endsToday = await officer(c, S, -10, 0);
        await review(endsToday, 2091); // OQ-47 (the trigger's reading): an end date of today is still accepted
        const endedYesterday = await officer(c, S, -10, -1);
        await c.query('SAVEPOINT s');
        const e = await review(endedYesterday, 2092).then(() => null, (x: { code?: string; message: string }) => x);
        await c.query('ROLLBACK TO SAVEPOINT s');
        expect(e, 'an officer who ended yesterday was accepted').not.toBeNull();
        expect(e!.code).toBe('L5409');
        expect(e!.message).toMatch(/^DPO_ENDED: /);
      });
    });
  }

  // -------------------------------------------------------------------------------------------------------- catalog
  it('catalog: no IAM or privacy function reads CURRENT_DATE or compares a DATE column with now(); no column default reads CURRENT_DATE', async () => {
    const bad = await admin(DB, async (c) => (await c.query<{ kind: string; name: string; col: string | null }>(`
      WITH area AS (
        SELECT p.oid, p.proname, p.prosrc FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
         WHERE n.nspname = 'ledger' AND (p.proname ~ '^_?(iam|l6e|privacy)_' OR p.proname = 'assert_permission_and_scope')
      ), refs AS (
        SELECT DISTINCT a.oid, a.proname, a.prosrc, t[1] AS tbl FROM area a, regexp_matches(a.prosrc, 'ledger\\.([a-z_0-9]+)', 'g') t
      ), datecols AS (
        SELECT DISTINCT r.proname, r.prosrc, c.column_name FROM refs r
          JOIN information_schema.columns c ON c.table_schema = 'ledger' AND c.table_name = r.tbl AND c.data_type = 'date'
      ), nowish AS (SELECT '(now\\(\\)|current_timestamp|clock_timestamp\\(\\)|statement_timestamp\\(\\)|transaction_timestamp\\(\\)|localtimestamp)' AS re)
      SELECT 'CURRENT_DATE' kind, proname AS name, NULL AS col FROM area WHERE prosrc ~* '\\mcurrent_date\\M'
      UNION ALL
      SELECT 'DATE_VS_NOW', proname, column_name FROM datecols, nowish
       WHERE prosrc ~* ('\\m' || column_name || '\\M\\s*(<=|>=|<>|<|>|=)\\s*' || nowish.re)
          OR prosrc ~* (nowish.re || '\\s*(<=|>=|<>|<|>|=)\\s*([a-z_0-9]+\\.)?' || column_name || '\\M')
      UNION ALL
      SELECT 'DEFAULT', cl.relname, a.attname FROM pg_attrdef d JOIN pg_class cl ON cl.oid = d.adrelid
        JOIN pg_namespace n ON n.oid = cl.relnamespace JOIN pg_attribute a ON a.attrelid = d.adrelid AND a.attnum = d.adnum
       WHERE n.nspname = 'ledger' AND pg_get_expr(d.adbin, d.adrelid) ~* '\\mcurrent_date\\M'
      ORDER BY 1, 2, 3`)).rows);
    expect(bad).toEqual([]);
    // the area is not empty: the scan sees the functions this fix replaced
    const seen = await admin(DB, async (c) => (await c.query<{ n: number }>(
      `SELECT count(*)::int n FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = 'ledger' AND p.proname IN ('_iam_validate_spec', 'iam_preview_change_set', 'iam_commit_change_set',
              '_iam_user_json', 'l6e_tenant_privacy_officer', 'l6e_resolve_privacy_officer', '_l6e_tg_dpo_scope',
              'privacy_minimization_review_run')`)).rows[0]!.n);
    expect(seen).toBe(8);
  });
});
