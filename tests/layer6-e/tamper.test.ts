// Layer 6 lane E — #46 audit-log tamper detection. Own database: this file weakens controls by DDL and restores them.
// No trigger is disabled: the append-only trigger is moved from ENABLE ALWAYS to plain ENABLE (origin mode only), which is
// the weakening a session_replication_role = replica attacker needs. FORCE RLS is switched off and back on.
// A real chain break (row edit) needs a bypass of the append-only trigger, so it is not staged here (PARTIAL, TORTURE-MAP).
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import { admin, gatewayPool, type L6Tenant, seedL6Tenants } from '../layer6/l6-harness.js';
import { asPlatform, mkSupplier, P, rows, run, seedBankDirectory, sessions, validBankAccounts, validIlIds } from './e-harness.js';

const DB = 'il_erp_l6e_tamper_test';
let S: L6Tenant;
let pool: Pool;

type Watch = { ok: boolean; alert?: string; findings?: string[]; incident_id?: string; rows_checked: number };
const watchdog = async () =>
  (await asPlatform<{ r: Watch }>(DB, S.tenantId, 'il_erp_security_officer', `SELECT ledger.privacy_audit_watchdog($1) r`, [S.tenantId])).r;

describe('Layer 6 lane E — audit-log tamper watchdog', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    ({ sandbox: S } = await seedL6Tenants(DB));
    await seedBankDirectory(DB);
    pool = gatewayPool(DB, 2);
    const s = await sessions(DB, S);
    const [vat] = await validIlIds(DB, 1);
    const [acct] = await validBankAccounts(DB, 1);
    const sup = await mkSupplier(DB, S, vat!, acct!);
    await run(pool, s.bookkeeper, P.privacy_read_supplier_bank, { supplier_id: sup });
    await run(pool, s.bookkeeper, P.privacy_read_supplier_bank, { supplier_id: sup });
  }, 300_000);
  afterAll(async () => {
    // restore the controls even when a test failed half-way
    await admin(DB, async (c) => {
      await c.query('ALTER TABLE ledger.pii_access_logs ENABLE ALWAYS TRIGGER trg_l6e_pii_logs_append_only');
      await c.query('ALTER TABLE ledger.pii_access_log_subjects FORCE ROW LEVEL SECURITY');
    }).catch(() => {});
    if (pool) await pool.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  it('#46 a weakened append-only trigger (origin mode) and FORCE RLS off raise AUDIT_LOG_TAMPER_OR_DISABLED with a CRITICAL incident; restoring the controls clears it', async () => {
    expect(await watchdog()).toMatchObject({ ok: true, rows_checked: 2 });

    await admin(DB, async (c) => {
      await c.query('ALTER TABLE ledger.pii_access_logs ENABLE TRIGGER trg_l6e_pii_logs_append_only');
      await c.query('ALTER TABLE ledger.pii_access_log_subjects NO FORCE ROW LEVEL SECURITY');
    });
    const w = await watchdog();
    expect(w).toMatchObject({ ok: false, alert: 'AUDIT_LOG_TAMPER_OR_DISABLED', rows_checked: 2 });
    expect(w.findings).toEqual(expect.arrayContaining([
      'control: trigger trg_l6e_pii_logs_append_only on pii_access_logs is missing or not ENABLE ALWAYS',
      'control: FORCE RLS is off on pii_access_log_subjects',
    ]));
    const inc = await rows<{ severity: string; status: string; summary: string }>(DB, S.tenantId,
      `SELECT severity, status, summary FROM ledger.security_incidents WHERE id = $1`, [w.incident_id]);
    expect(inc).toHaveLength(1);
    expect(inc[0]).toMatchObject({ severity: 'CRITICAL', status: 'OPEN' });
    expect(inc[0]!.summary).toMatch(/^AUDIT_LOG_TAMPER_OR_DISABLED: /);

    await admin(DB, async (c) => {
      await c.query('ALTER TABLE ledger.pii_access_logs ENABLE ALWAYS TRIGGER trg_l6e_pii_logs_append_only');
      await c.query('ALTER TABLE ledger.pii_access_log_subjects FORCE ROW LEVEL SECURITY');
    });
    expect(await watchdog()).toMatchObject({ ok: true, rows_checked: 2 });
  });
});
