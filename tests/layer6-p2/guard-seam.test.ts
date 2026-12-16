// Layer 6 phase 2 seam (0299): ledger.l6_guard / l6_guard_irreversible, the single permission entry point that the
// Ring 1-5 sweep lanes call. 100% synthetic data; no network.
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import { sessions, type Sessions } from '../layer6-e/e-harness.js';
import { admin, createApiKey, gatewayPool, type L6Tenant, rawInRequest, seedL6Tenants } from '../layer6/l6-harness.js';

const DB = 'il_erp_l6p2_guard_seam_test';
let S: L6Tenant;
let s: Sessions;
let pool: Pool;

const refusal = async (p: Promise<unknown>): Promise<{ code?: string; message: string }> => {
  try {
    await p;
  } catch (e) {
    return e as { code?: string; message: string };
  }
  throw new Error('expected a refusal');
};

describe('Layer 6 phase 2 seam - l6_guard', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    ({ sandbox: S } = await seedL6Tenants(DB));
    s = await sessions(DB, S);
    pool = gatewayPool(DB, 4);
  }, 120_000);

  afterAll(async () => {
    await pool?.end();
    await dropTestDatabase(DB);
  });

  it('in a gateway request: a role that holds the permission passes; a role without it gets L5403', async () => {
    await rawInRequest(pool, { kind: 'CONSOLE_SESSION', session: s.owner }, 'CONSOLE', 'il_erp_tier3_post',
      (c) => c.query(`SELECT ledger.l6_guard('ledger.post_je')`));
    const e = await refusal(rawInRequest(pool, { kind: 'CONSOLE_SESSION', session: s.readonly }, 'CONSOLE', 'il_erp_tier1_ro',
      (c) => c.query(`SELECT ledger.l6_guard('ledger.post_je')`)));
    expect(e.code).toBe('L5403');
  });

  it('an unknown permission code is a build error, never a pass', async () => {
    const e = await refusal(rawInRequest(pool, { kind: 'CONSOLE_SESSION', session: s.owner }, 'CONSOLE', 'il_erp_tier3_post',
      (c) => c.query(`SELECT ledger.l6_guard('nope.not_a_code')`)));
    expect(e.message).toMatch(/^L6_GUARD_UNKNOWN_PERMISSION/);
  });

  it('no request context: the gateway login is refused (L5401); an admin session passes', async () => {
    const c = await pool.connect();
    try {
      await c.query('BEGIN');
      await c.query('SET LOCAL ROLE il_erp_tier3_post');
      const e = await refusal(c.query(`SELECT ledger.l6_guard('ledger.post_je')`));
      expect(e.code).toBe('L5401');
    } finally {
      await c.query('ROLLBACK').catch(() => undefined);
      c.release();
    }
    await admin(DB, async (a) => {
      await a.query('BEGIN');
      await a.query('SET LOCAL ROLE il_erp_tier3_post');
      await a.query(`SELECT ledger.l6_guard('ledger.post_je')`);
      await a.query('ROLLBACK');
    });
  });

  it('l6_guard_irreversible applies the same permission check', async () => {
    const e = await refusal(rawInRequest(pool, { kind: 'CONSOLE_SESSION', session: s.readonly }, 'CONSOLE', 'il_erp_tier1_ro',
      (c) => c.query(`SELECT ledger.l6_guard_irreversible('POST_JE', 'ledger.post_je')`)));
    expect(e.code).toBe('L5403');
    await rawInRequest(pool, { kind: 'CONSOLE_SESSION', session: s.owner }, 'CONSOLE', 'il_erp_tier3_post',
      (c) => c.query(`SELECT ledger.l6_guard_irreversible('POST_JE', 'ledger.post_je')`));
  });

  it('no request context, session bound by API key (Priority importer path): that user is checked', async () => {
    const own = await createApiKey(DB, S, S.ownerId, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' });
    const ro = await createApiKey(DB, S, s.readonlyId, { keyClass: 'INTEGRATION', tier: 'TIER1_READ' });
    const bound = async (token: string) => {
      const c = await pool.connect();
      try {
        await c.query('BEGIN');
        await c.query('SET LOCAL ROLE il_erp_tier3_post');
        await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [S.tenantId]);
        await c.query(`SELECT ledger.bind_authenticated_session($1, $2)`, [S.tenantId, token]);
        await c.query(`SELECT ledger.l6_guard('ledger.post_je')`);
      } finally {
        await c.query('ROLLBACK').catch(() => undefined);
        c.release();
      }
    };
    await bound(own.token);
    const e = await refusal(bound(ro.token));
    expect(e.code).toBe('L5403');
  });
});
