// Layer 6 phase 2 integration (0392): a tenant that existed before a permission code was added gets it on its system
// roles through ledger.iam_backfill_system_role_permissions(). 100% synthetic data; no network.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import { admin, type L6Tenant, seedL6Tenants } from '../layer6/l6-harness.js';

const DB = 'il_erp_l6p2_backfill_test';
let S: L6Tenant;

const holders = (code: string) => admin(DB, async (c) => (await c.query<{ role_code: string }>(
  `SELECT r.role_code FROM ledger.tenant_role_permissions p
     JOIN ledger.tenant_roles r ON r.tenant_id = p.tenant_id AND r.id = p.tenant_role_id
    WHERE p.tenant_id = $1 AND p.permission_code = $2 ORDER BY r.role_code`, [S.tenantId, code])).rows.map((r) => r.role_code));

describe('Layer 6 phase 2 integration - system-role backfill (0392)', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    ({ sandbox: S } = await seedL6Tenants(DB));
  }, 120_000);

  afterAll(async () => {
    await dropTestDatabase(DB);
  });

  it('a code added after the tenant was bootstrapped reaches exactly the system roles of its tiers; a second run adds nothing', async () => {
    await admin(DB, (c) => c.query(
      `INSERT INTO ledger.permission_catalog (permission_code, domain_ring, allowed_pg_tiers, approves_action_types,
                                              is_sensitive_pii, requires_approval_token, description_he)
       VALUES ('ledger.synthetic_backfill_probe', 1, ARRAY['TIER1_READ','TIER3_POST'], '{}', false, false, 'בדיקת השלמה סינתטית')`));
    expect(await holders('ledger.synthetic_backfill_probe')).toEqual([]);

    const n1 = await admin(DB, async (c) => {
      await c.query('BEGIN');
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [S.tenantId]);
      const r = (await c.query<{ n: number }>(`SELECT ledger.iam_backfill_system_role_permissions($1) AS n`, [S.tenantId])).rows[0]!.n;
      await c.query('COMMIT');
      return r;
    });
    expect(n1).toBe(3);   // OWNER + BOOKKEEPER (TIER3_POST) and READONLY (TIER1_READ)
    expect(await holders('ledger.synthetic_backfill_probe')).toEqual(['BOOKKEEPER', 'OWNER', 'READONLY']);

    const n2 = await admin(DB, async (c) => {
      await c.query('BEGIN');
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [S.tenantId]);
      const r = (await c.query<{ n: number }>(`SELECT ledger.iam_backfill_system_role_permissions($1) AS n`, [S.tenantId])).rows[0]!.n;
      await c.query('COMMIT');
      return r;
    });
    expect(n2).toBe(0);
  });

  it('no tier role may run the backfill', async () => {
    const rows = await admin(DB, async (c) => (await c.query<{ r: string; ok: boolean }>(
      `SELECT r, has_function_privilege(r, 'ledger.iam_backfill_system_role_permissions(uuid)', 'EXECUTE') ok
         FROM unnest(ARRAY['il_erp_tier1_ro','il_erp_tier2_draft','il_erp_tier2_issue','il_erp_tier3_post','il_erp_gateway']) r`)).rows);
    expect(rows.filter((x) => x.ok)).toEqual([]);
  });
});
