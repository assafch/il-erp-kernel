// BH-24 (C-16, CLAUDE.md "SHAAM OAuth2 Safety"): the refresh token is single-use. A rotation must survive a ROLLBACK of
// the caller's transaction, 20 concurrent callers must cause exactly one refresh call, a refused refresh token must set
// the row to NEEDS_REAUTH (durably), and no token text may appear in an error. Fake token endpoint; no real call.
import crypto from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import {
  adminDbUrl,
  createFreshTestDatabase,
  dropTestDatabase,
  workerDbUrl,
  seedSyntheticTenant,
  TenantFixture,
} from '../ring1/db-harness.js';
import { ShaamOAuthTokenVault } from '../../src/ring2/shaam-client.js';

const TEST_DB = 'bh_fix_2_r1_bh24_shaam_vault';
const NOW = new Date('2026-07-10T00:00:00Z');

describe('BH-24 SHAAM token vault keeps the rotated refresh token (PG16)', () => {
  let t: TenantFixture;
  const key = crypto.randomBytes(32);
  let aad: string;

  /** (Re)seeds the token row of `scope`: access token expired, refresh token `refreshPlain` valid until September. */
  async function seedRow(scope: string, refreshPlain: string) {
    const admin = new Client({ connectionString: adminDbUrl(TEST_DB) });
    await admin.connect();
    try {
      await admin.query('BEGIN');
      await admin.query(`SELECT set_config('app.tenant_id', $1, true)`, [t.tenantId]);
      await admin.query(
        `INSERT INTO ledger.shaam_oauth_tokens (tenant_id, shaam_env, scope, access_token_enc, access_token_expires_at,
           refresh_token_enc, refresh_token_issued_at, refresh_token_expires_at, status)
         VALUES ($1,'PRODUCTION',$2,$3,'2026-07-05T00:00:00Z',$4,'2026-07-02T00:00:00Z','2026-09-30T00:00:00Z','ACTIVE')
         ON CONFLICT (tenant_id, shaam_env, scope) DO UPDATE
           SET access_token_enc = EXCLUDED.access_token_enc, access_token_expires_at = EXCLUDED.access_token_expires_at,
               refresh_token_enc = EXCLUDED.refresh_token_enc, status = 'ACTIVE', refresh_count = 0`,
        [
          t.tenantId,
          scope,
          ShaamOAuthTokenVault.encryptToken('expired-access', key, aad),
          ShaamOAuthTokenVault.encryptToken(refreshPlain, key, aad),
        ]
      );
      await admin.query('COMMIT');
    } finally {
      await admin.end();
    }
  }

  async function stored(scope: string): Promise<{ refresh: string; status: string; refreshCount: number }> {
    const admin = new Client({ connectionString: adminDbUrl(TEST_DB) });
    await admin.connect();
    try {
      await admin.query('BEGIN');
      await admin.query(`SELECT set_config('app.tenant_id', $1, true)`, [t.tenantId]);
      const r = await admin.query<{ e: Buffer; status: string; refresh_count: number }>(
        `SELECT refresh_token_enc AS e, status, refresh_count FROM ledger.shaam_oauth_tokens
          WHERE tenant_id = $1 AND shaam_env = 'PRODUCTION' AND scope = $2`,
        [t.tenantId, scope]
      );
      await admin.query('COMMIT');
      return {
        refresh: ShaamOAuthTokenVault.decryptToken(r.rows[0]!.e, key, aad),
        status: r.rows[0]!.status,
        refreshCount: r.rows[0]!.refresh_count,
      };
    } finally {
      await admin.end();
    }
  }

  /** Fake ITA token endpoint with single-use refresh tokens; the error body echoes the refused token. */
  function fakeIta(first = 'rt-1') {
    let gen = Number(first.slice(3));
    const valid = new Set<string>([first]);
    const calls: string[] = [];
    const transport = async (req: { body?: string }) => {
      const rt = new URLSearchParams(String(req.body)).get('refresh_token')!;
      calls.push(rt);
      await new Promise((r) => setTimeout(r, 100));
      if (!valid.has(rt)) {
        return { status: 400, headers: {}, body: JSON.stringify({ error: 'invalid_grant', reused: rt }) };
      }
      valid.delete(rt);
      gen += 1;
      valid.add(`rt-${gen}`);
      return {
        status: 200,
        headers: {},
        body: JSON.stringify({ access_token: `at-${gen}`, refresh_token: `rt-${gen}`, expires_in: 600 }),
      };
    };
    return { transport, calls };
  }

  /** A worker-login session as the SHAAM worker (session-level role and tenant), like the runtime worker. */
  async function worker(): Promise<Client> {
    const c = new Client({ connectionString: workerDbUrl(TEST_DB) });
    await c.connect();
    await c.query('SET ROLE il_erp_shaam_worker');
    await c.query(`SELECT set_config('app.tenant_id', $1, false)`, [t.tenantId]);
    return c;
  }

  beforeAll(async () => {
    await createFreshTestDatabase(TEST_DB);
    t = await seedSyntheticTenant(TEST_DB, { environment: 'LIVE', vatId: '510000011', legalName: 'חברה סינתטית לבדיקה בע"מ' });
    aad = ShaamOAuthTokenVault.buildAad(t.tenantId, 'PRODUCTION');
  }, 60_000);
  afterAll(async () => {
    await dropTestDatabase(TEST_DB);
  });

  it('caller rolls back after the refresh: the rotated token is stored, the next call makes no refresh call', async () => {
    await seedRow('S-ROLLBACK', 'rt-1');
    const ita = fakeIta();
    const vault = new ShaamOAuthTokenVault({ masterKey: key, transport: ita.transport as never, nowFn: () => NOW });
    const c = await worker();
    try {
      await c.query('BEGIN');
      expect(await vault.getValidAccessToken(c, t.tenantId, 'PRODUCTION', 'S-ROLLBACK')).toBe('at-2');
      await c.query('ROLLBACK');

      expect(await stored('S-ROLLBACK')).toEqual({ refresh: 'rt-2', status: 'ACTIVE', refreshCount: 1 });

      // later calls, in a transaction and in autocommit, use the stored access token: no second refresh
      await c.query('BEGIN');
      expect(await vault.getValidAccessToken(c, t.tenantId, 'PRODUCTION', 'S-ROLLBACK')).toBe('at-2');
      await c.query('ROLLBACK');
      expect(await vault.getValidAccessToken(c, t.tenantId, 'PRODUCTION', 'S-ROLLBACK')).toBe('at-2');
      expect(ita.calls).toEqual(['rt-1']);
    } finally {
      await c.end();
    }
  });

  it('when the access token expires again, the next refresh uses the rotated token (no invalid_grant)', async () => {
    await seedRow('S-NEXT', 'rt-1');
    const ita = fakeIta();
    let now = NOW;
    const vault = new ShaamOAuthTokenVault({ masterKey: key, transport: ita.transport as never, nowFn: () => now });
    const c = await worker();
    try {
      await c.query('BEGIN');
      expect(await vault.getValidAccessToken(c, t.tenantId, 'PRODUCTION', 'S-NEXT')).toBe('at-2');
      await c.query('ROLLBACK');
      now = new Date(NOW.getTime() + 3600_000); // access token (600 s) expired again
      await c.query('BEGIN');
      expect(await vault.getValidAccessToken(c, t.tenantId, 'PRODUCTION', 'S-NEXT')).toBe('at-3');
      await c.query('ROLLBACK');
      expect(ita.calls).toEqual(['rt-1', 'rt-2']);
      expect(await stored('S-NEXT')).toEqual({ refresh: 'rt-3', status: 'ACTIVE', refreshCount: 2 });
    } finally {
      await c.end();
    }
  });

  it('20 concurrent callers make exactly one refresh call (autocommit callers and in-transaction callers)', async () => {
    for (const inTx of [false, true]) {
      const scope = inTx ? 'S-CONC-TX' : 'S-CONC-AUTO';
      await seedRow(scope, 'rt-1');
      const ita = fakeIta();
      const vault = new ShaamOAuthTokenVault({ masterKey: key, transport: ita.transport as never, nowFn: () => NOW });
      const clients = await Promise.all(Array.from({ length: 20 }, worker));
      try {
        if (inTx) await Promise.all(clients.map((c) => c.query('BEGIN')));
        const res = await Promise.all(
          clients.map((c) =>
            vault.getValidAccessToken(c, t.tenantId, 'PRODUCTION', scope).then(
              (tok) => `OK ${tok}`,
              (e: Error) => `ERR ${e.message}`
            )
          )
        );
        if (inTx) await Promise.all(clients.map((c) => c.query('ROLLBACK')));
        expect(res).toEqual(Array.from({ length: 20 }, () => 'OK at-2'));
        expect(ita.calls).toEqual(['rt-1']);
        expect(await stored(scope)).toEqual({ refresh: 'rt-2', status: 'ACTIVE', refreshCount: 1 });
      } finally {
        await Promise.all(clients.map((c) => c.end()));
      }
    }
  });

  it('a refused refresh token sets NEEDS_REAUTH durably (also after a caller rollback); no token text in the error', async () => {
    for (const inTx of [false, true]) {
      const scope = inTx ? 'S-REFUSED-TX' : 'S-REFUSED-AUTO';
      await seedRow(scope, 'rt-1');
      const ita = fakeIta('rt-7'); // the endpoint no longer accepts rt-1 (already consumed)
      const vault = new ShaamOAuthTokenVault({ masterKey: key, transport: ita.transport as never, nowFn: () => NOW });
      const c = await worker();
      try {
        if (inTx) await c.query('BEGIN');
        const err = await vault.getValidAccessToken(c, t.tenantId, 'PRODUCTION', scope).then(
          () => null,
          (e: Error) => e
        );
        if (inTx) await c.query('ROLLBACK');
        expect(err?.message).toMatch(/^SHAAM_OAUTH_REAUTH_REQUIRED: .*invalid_grant.*NEEDS_REAUTH/);
        expect(err?.message).not.toMatch(/rt-|reused/);
        expect((await stored(scope)).status).toBe('NEEDS_REAUTH');

        // the next call refuses without another endpoint call
        await expect(vault.getValidAccessToken(c, t.tenantId, 'PRODUCTION', scope)).rejects.toThrow(
          /^SHAAM_OAUTH_REAUTH_REQUIRED: /
        );
        expect(ita.calls).toEqual(['rt-1']);
      } finally {
        await c.end();
      }
    }
  });

  it('a server error leaves the row ACTIVE and keeps the response body out of the error', async () => {
    await seedRow('S-5XX', 'rt-1');
    const vault = new ShaamOAuthTokenVault({
      masterKey: key,
      nowFn: () => NOW,
      transport: (async () => ({ status: 503, headers: {}, body: 'upstream echo refresh_token=rt-1' })) as never,
    });
    const c = await worker();
    try {
      const err = await vault.getValidAccessToken(c, t.tenantId, 'PRODUCTION', 'S-5XX').then(
        () => null,
        (e: Error) => e
      );
      expect(err?.message).toBe('SHAAM_OAUTH_REFRESH_FAILED: HTTP 503');
      expect(await stored('S-5XX')).toEqual({ refresh: 'rt-1', status: 'ACTIVE', refreshCount: 0 });
    } finally {
      await c.end();
    }
  });
});
