// Layer 6 lane D — IP allowlists (#30), bypass grants (#31), MANAGE_IP_ALLOWLIST approvals, the enforcement predicate
// and the self-lockout guard. Torture items: #31, #32 (+ partial #38). The client address is real: every console call
// goes through the gateway with the address the session is bound to, and the gateway passes it to the 7-argument
// begin_request() (lane I1). The HTTP edge (trusted proxies, X-Forwarded-For) is proven in tests/layer6-i1/.
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import { call, consoleCred, consoleSession, gatewayPool, keyCred, type L6Tenant, seedL6Tenants } from '../layer6/l6-harness.js';
import {
  type Actors, actors, addMfaFactor, asGuard, asRole, consoleCall, expectSqlError, installStubMfaFactors,
  ipalChange, M, refusal,
} from './l6d-harness.js';

const DB = 'il_erp_l6d_ipal_test';
const OFFICE = '203.0.113.0/24';      // TEST-NET-3: documentation range, never routed
const OFFICE_IP = '203.0.113.10';
const OUTSIDE_IP = '198.51.100.77';   // TEST-NET-2

let S: L6Tenant;
let L: L6Tenant;
let pool: Pool;
let A: Actors;

const decision = (t: L6Tenant, channel: string, userId: string, ip: string) =>
  asGuard(DB, null, async (c) =>
    (await c.query<{ d: string }>(`SELECT ledger._l6d_ip_decision($1, $2, $3, $4::inet) AS d`, [t.tenantId, channel, userId, ip])).rows[0]!.d);

describe('Layer 6 lane D — IP allowlists, bypass grants and self-lockout', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    ({ sandbox: S, live: L } = await seedL6Tenants(DB));
    await installStubMfaFactors(DB);
    pool = gatewayPool(DB);
    A = await actors(DB, S, OFFICE_IP);   // both console sessions are bound to, and send from, the office address
  }, 180_000);

  afterAll(async () => {
    await pool?.end();
    await dropTestDatabase(DB);
  });

  it('#31 the CHECK refuses private ranges and too-wide networks (10.0.0.0/8, 0.0.0.0/0, ::/0)', async () => {
    for (const cidr of ['10.0.0.0/8', '0.0.0.0/0', '192.168.1.0/24', '127.0.0.1/32', '::/0', 'fc00::/7']) {
      const r = await refusal(ipalChange(pool, A, { op: 'ADD', channel: 'REST', cidr, label: 'bad range' }));
      expect(r.status).toBe(422);
    }
    // a host address with host bits set is not a CIDR
    const host = await refusal(call(pool, consoleCred(A.requester, A.ip), 'CONSOLE', M.l6d_ipal_preview!,
      { change: { op: 'ADD', channel: 'REST', cidr: '203.0.113.10/24', label: 'x' } }));
    expect(host).toMatchObject({ status: 422, code: 'VALIDATION_FAILED' });
  });

  it('#32 ENFORCE needs an active row first (IPAL_LAST_ACTIVE_ROW)', async () => {
    const r = await refusal(ipalChange(pool, A, { op: 'SET_MODE', channel: 'CONSOLE', mode: 'ENFORCE' }));
    expect(r).toMatchObject({ status: 409, code: 'IPAL_LAST_ACTIVE_ROW' });
  });

  it('#32 self-lockout: ENFORCE that excludes the acting user\'s own address is refused; including it works', async () => {
    const other = await ipalChange(pool, A, { op: 'ADD', channel: 'CONSOLE', cidr: '192.0.2.0/24', label: 'branch office' });
    expect(other.body).toMatchObject({ op: 'ADD', channel: 'CONSOLE' });
    const lock = await refusal(ipalChange(pool, A, { op: 'SET_MODE', channel: 'CONSOLE', mode: 'ENFORCE' }));
    expect(lock).toMatchObject({ status: 409, code: 'IPAL_SELF_LOCKOUT' });

    await ipalChange(pool, A, { op: 'ADD', channel: 'CONSOLE', cidr: OFFICE, label: 'head office' });
    const on = await ipalChange(pool, A, { op: 'SET_MODE', channel: 'CONSOLE', mode: 'ENFORCE' });
    expect(on.body).toMatchObject({ op: 'SET_MODE', channel: 'CONSOLE', mode: 'ENFORCE' });

    expect(await decision(S, 'CONSOLE', S.ownerId, OFFICE_IP)).toBe('ALLOW');
    expect(await decision(S, 'CONSOLE', S.ownerId, OUTSIDE_IP)).toBe('DENY');
    expect(await decision(S, 'REST', S.ownerId, OUTSIDE_IP)).toBe('ALLOW');   // REST is still OFF
  });

  it('#32 deactivating the row that admits the acting user, or the last row, under ENFORCE is refused', async () => {
    const list = (await consoleCall(pool, A.owner, 'l6d_ipal_list', {}, A.ip)).body as {
      modes: Record<string, string>; rows: Array<{ allowlist_id: string; cidr: string; is_active: boolean }>;
    };
    expect(list.modes.CONSOLE).toBe('ENFORCE');
    const office = list.rows.find((r) => r.cidr === OFFICE && r.is_active)!;
    const branch = list.rows.find((r) => r.cidr === '192.0.2.0/24' && r.is_active)!;
    const self = await refusal(ipalChange(pool, A, { op: 'DEACTIVATE', allowlist_id: office.allowlist_id }));
    expect(self).toMatchObject({ status: 409, code: 'IPAL_SELF_LOCKOUT' });
    // the branch row can go: the office row still admits the actor
    await ipalChange(pool, A, { op: 'DEACTIVATE', allowlist_id: branch.allowlist_id });
    // from the branch address nothing is possible any more: the gateway wiring is lane C, the predicate is here
    expect(await decision(S, 'CONSOLE', S.approverId, '192.0.2.5')).toBe('DENY');
    // a raw guard deactivation of the last row is refused at COMMIT (deferred constraint trigger, no request context)
    await expectSqlError(asGuard(DB, null, (c) => c.query(
      `UPDATE ledger.tenant_ip_allowlists SET is_active = false, deactivated_at = now(), deactivated_by = $2,
              deactivation_approval_token_id = approval_token_id
        WHERE id = $1`, [office.allowlist_id, S.ownerId])), /IPAL_LAST_ACTIVE_ROW/);
  });

  it('#31 enforcement predicate: an outside client address is refused with IP_BLOCKED (spoofed X-Forwarded-For never reaches it)', async () => {
    await expectSqlError(asRole(DB, 'il_erp_gateway', null, (c) =>
      c.query(`SELECT ledger.l6d_assert_client_ip($1, 'CONSOLE', $2, $3::inet)`, [S.tenantId, S.ownerId, OUTSIDE_IP])),
    /IP_BLOCKED/);
    await asRole(DB, 'il_erp_gateway', null, (c) =>
      c.query(`SELECT ledger.l6d_assert_client_ip($1, 'CONSOLE', $2, $3::inet)`, [S.tenantId, S.ownerId, OFFICE_IP]));
    // the other tenant has no allowlist and mode OFF: everything passes there
    await asRole(DB, 'il_erp_gateway', null, (c) =>
      c.query(`SELECT ledger.l6d_assert_client_ip($1, 'CONSOLE', $2, $3::inet)`, [L.tenantId, L.ownerId, OUTSIDE_IP]));
  });

  it('#32 the mode changes only through an approved commit (direct tenants UPDATE refused)', async () => {
    await expectSqlError(asGuard(DB, null, (c) =>
      c.query(`UPDATE ledger.tenants SET ipal_console_mode = 'OFF' WHERE id = $1`, [S.tenantId])), /IPAL_MODE_NEEDS_APPROVAL/);
    await expectSqlError(asGuard(DB, null, (c) =>
      c.query(`UPDATE ledger.tenants SET network_policy_revision = 0 WHERE id = $1`, [S.tenantId])), /POLICY_REVISION_MONOTONIC/);
  });

  it('#32 bypass grant: OWNER + verified hardware key only; usable 24 h later for 2 h; dates cannot be forged', async () => {
    // no hardware factor -> refused
    const none = await refusal(consoleCall(pool, A.owner, 'l6d_ipal_bypass_request', { hw_mfa_factor_id: S.ownerId }, A.ip));
    expect(none).toMatchObject({ status: 403, code: 'IPAL_BYPASS_HW_FACTOR_REQUIRED' });
    // a synced passkey (backup eligible) is not a hardware key
    const synced = await addMfaFactor(DB, S, S.ownerId, { backupEligible: true });
    const sp = await refusal(consoleCall(pool, A.owner, 'l6d_ipal_bypass_request', { hw_mfa_factor_id: synced }, A.ip));
    expect(sp.code).toBe('IPAL_BYPASS_HW_FACTOR_REQUIRED');
    // a BOOKKEEPER cannot hold a grant
    const bkKey = await addMfaFactor(DB, S, S.approverId);
    const bk = await refusal(consoleCall(pool, A.requester, 'l6d_ipal_bypass_request', { hw_mfa_factor_id: bkKey }, A.ip));
    expect(bk).toMatchObject({ status: 403, code: 'SECURITY_ROLE_REQUIRED' });

    const hw = await addMfaFactor(DB, S, S.ownerId);
    const g = (await consoleCall(pool, A.owner, 'l6d_ipal_bypass_request', { hw_mfa_factor_id: hw }, A.ip)).body as {
      bypass_grant_id: string; requested_at: string; usable_from: string; expires_at: string;
    };
    const req = Date.parse(g.requested_at);
    expect(Date.parse(g.usable_from) - req).toBe(24 * 3600_000);
    expect(Date.parse(g.expires_at) - Date.parse(g.usable_from)).toBe(2 * 3600_000);
    // not usable yet: outside address is still denied
    expect(await decision(S, 'CONSOLE', S.ownerId, OUTSIDE_IP)).toBe('DENY');

    // #38 (partial) forged dates on a raw insert are replaced by server time
    const forged = await asGuard(DB, null, (c) => c.query<{ requested_at: Date; usable_from: Date }>(
      `INSERT INTO ledger.ip_allowlist_bypass_grants (tenant_id, user_id, hw_mfa_factor_id, requested_at, usable_from, expires_at)
       VALUES ($1, $2, $3, now() - interval '3 days', now() - interval '2 days', now() - interval '2 days' + interval '1 hour')
       RETURNING requested_at, usable_from`, [S.tenantId, S.ownerId, hw]));
    expect(Date.now() - forged.rows[0]!.requested_at.getTime()).toBeLessThan(60_000);
    expect(forged.rows[0]!.usable_from.getTime() - forged.rows[0]!.requested_at.getTime()).toBe(24 * 3600_000);
    // a grant cannot be moved earlier
    await expectSqlError(asGuard(DB, null, (c) => c.query(
      `UPDATE ledger.ip_allowlist_bypass_grants SET usable_from = now() WHERE id = $1`, [g.bypass_grant_id])), /IPAL_BYPASS_IMMUTABLE/);

    // any OWNER can cancel a pending grant; cancelling twice is refused
    const c1 = await consoleCall(pool, A.owner, 'l6d_ipal_bypass_cancel', { bypass_grant_id: g.bypass_grant_id }, A.ip);
    expect(c1.body).toMatchObject({ bypass_grant_id: g.bypass_grant_id });
    const c2 = await refusal(consoleCall(pool, A.owner, 'l6d_ipal_bypass_cancel', { bypass_grant_id: g.bypass_grant_id }, A.ip));
    expect(c2).toMatchObject({ status: 409, code: 'IPAL_BYPASS_CLOSED' });
  });

  it('MANAGE_IP_ALLOWLIST is console-only and OWNER-approved; an agent key never reaches it', async () => {
    const ag = await refusal(call(pool, keyCred(S.keys.agent), 'MCP', M.l6d_ipal_preview!,
      { change: { op: 'SET_MODE', channel: 'REST', mode: 'ENFORCE' } }));
    expect(ag).toMatchObject({ status: 403, code: 'CONSOLE_ONLY_OPERATION' });
    // lane P2 (owner decision 3): an INTEGRATION key stops at the gateway; the operator's console session reaches the DB rule
    const viaKey = await refusal(call(pool, keyCred(S.keys.operatorIntegration), 'REST', M.l6d_ipal_list!, {}));
    expect(viaKey).toMatchObject({ status: 403, code: 'CONSOLE_ONLY_OPERATION' });
    const opS = await consoleSession(DB, S, S.operatorId, { ip: A.ip });
    const op = await refusal(call(pool, consoleCred(opS, A.ip), 'CONSOLE', M.l6d_ipal_list!, {}));
    expect(op).toMatchObject({ status: 403, code: 'SECURITY_ROLE_REQUIRED' });
  });

  it('#31 #32 the same users outside the allowlist: every console request is refused in begin_request (403 IP_BLOCKED)', async () => {
    // a new login from the outside address (sessions are bound to their address)
    const outside = await actors(DB, S, OUTSIDE_IP);
    const r = await refusal(ipalChange(pool, outside, { op: 'ADD', channel: 'REST', cidr: '192.0.2.0/24', label: 'from outside' }));
    expect(r).toMatchObject({ status: 403, code: 'IP_BLOCKED' });
    const list = await refusal(consoleCall(pool, outside.owner, 'l6d_ipal_list', {}, outside.ip));
    expect(list).toMatchObject({ status: 403, code: 'IP_BLOCKED' });
    // from the office the same users still work
    const ok = (await consoleCall(pool, A.owner, 'l6d_ipal_list', {}, A.ip)).body as { modes: Record<string, string> };
    expect(ok.modes.CONSOLE).toBe('ENFORCE');
  });
});
