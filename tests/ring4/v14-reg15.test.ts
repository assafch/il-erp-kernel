// Ring 4 v1.4 — REG-15 importer / customs-broker authorizations (spec §5.2 #2, torture test §5.3 #46).
// 100% synthetic data. Pack B (customs_declarations freeze, #89 deferred reconcile, R-line guard) is not
// built here; its share of #46 is listed as OPEN in the report. Here: il_customs_decl_ok, the HS CHECK,
// #70 lifecycle + expiry job + re-arm, the smart-card gate Pack B calls, WORM anchors, 0 Core->Pack FKs.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import {
  adminDbUrl,
  createFreshTestDatabase,
  dropTestDatabase,
  enablePack,
  expectPgError,
  Ring4TenantFixture,
  seedRing4Tenant,
  t3,
  withGuard,
  withRole,
} from './db-harness.js';

const TEST_DB = 'il_erp_ring4_v14_reg15_test';
let A: Ring4TenantFixture;
let B: Ring4TenantFixture;
let broker: string;

async function admin<T>(fn: (c: Client) => Promise<T>, tenantId?: string): Promise<T> {
  const c = new Client({ connectionString: adminDbUrl(TEST_DB) });
  await c.connect();
  try {
    await c.query('BEGIN');
    if (tenantId) await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [tenantId]);
    const r = await fn(c);
    await c.query('COMMIT');
    return r;
  } catch (e) {
    await c.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    await c.end();
  }
}

const register = (p: Record<string, unknown>, f: Ring4TenantFixture = A) =>
  t3(TEST_DB, f, async (c) => (await c.query<{ id: string }>(
    `SELECT ledger.r4_register_importer_authorization($1, $2::jsonb) AS id`, [f.tenantId, JSON.stringify(p)])).rows[0]!.id);

const annual = (validTo: string, extra: Record<string, unknown> = {}) => register({
  auth_kind: 'ANNUAL_IMPORTER_DECLARATION', auth_ref_no: `AID-${validTo}-${Math.random().toString(36).slice(2, 7)}`,
  smart_card_cert_ref: 'CERT-SYNTH-001', valid_from: '2026-01-01', valid_to: validTo, ...extra });
const poa = (validTo: string, extra: Record<string, unknown> = {}) => register({
  auth_kind: 'CUSTOMS_BROKER_POA_168', customs_broker_supplier_id: broker, auth_ref_no: `POA-${validTo}-${Math.random().toString(36).slice(2, 7)}`,
  smart_card_cert_ref: 'CERT-SYNTH-002', valid_from: '2026-01-01', valid_to: validTo, ...extra });

const runAlerts = (asOf: string) => t3(TEST_DB, A, async (c) => (await c.query<{
  authorization_id: string; auth_kind: string; days_remaining: number; alert_tier: string; new_status: string }>(
  `SELECT * FROM ledger.check_importer_authorization_expiry_alerts($1, $2::date) ORDER BY authorization_id`, [A.tenantId, asOf])).rows);

const gate = (date: string, mode: string, brokerId: string | null, f: Ring4TenantFixture = A) =>
  t3(TEST_DB, f, (c) => c.query(`SELECT ledger.r4_check_importer_authorization($1, $2::date, $3, $4)`, [A.tenantId, date, mode, brokerId]));

const authRow = (id: string) => admin(async (c) => (await c.query<{ status: string; a30: boolean; a7: boolean; retain_until: string }>(
  `SELECT status, alert_30d_sent_at IS NOT NULL a30, alert_7d_sent_at IS NOT NULL a7, to_char(retain_until,'YYYY-MM-DD') retain_until
     FROM ledger.importer_authorizations WHERE id = $1`, [id])).rows[0]!, A.tenantId);

describe('Ring 4 v1.4 — REG-15 importer authorizations', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(TEST_DB);
    A = await seedRing4Tenant(TEST_DB, { environment: 'LIVE', vatId: '510000011', deductionsFileNo: '910000017', legalName: 'יבואן סינתטי בע"מ' });
    B = await seedRing4Tenant(TEST_DB, { environment: 'SANDBOX', vatId: '510000029', deductionsFileNo: '910000025', legalName: 'יבואן סנדבוקס בע"מ' });
    await enablePack(TEST_DB, A, 'PACK_INVENTORY_COMMERCE');
    await enablePack(TEST_DB, A, 'PACK_IMPORT_LANDED_COST');
    broker = A.suppliers.local1;
  }, 240_000);

  afterAll(async () => {
    await dropTestDatabase(TEST_DB);
  });

  it('#46 il_customs_decl_ok positives/negatives and the 8-10 digit HS CHECK on #30', async () => {
    const ok = await admin(async (c) => (await c.query<{ v: string; ok: boolean | null }>(
      `SELECT v, ledger.il_customs_decl_ok(v) AS ok
         FROM unnest(ARRAY['26000123456789','260012345','ABC','000000000','10000000000000','12345678',NULL]::text[]) WITH ORDINALITY u(v, o)
        ORDER BY o`)).rows);
    expect(ok.map((r) => r.ok === true)).toEqual([true, true, false, false, false, false, false]);
    await enablePack(TEST_DB, B, 'PACK_INVENTORY_COMMERCE');
    await enablePack(TEST_DB, B, 'PACK_IMPORT_LANDED_COST');
    await expectPgError(withGuard(TEST_DB, B.tenantId, (c) => c.query(
      `INSERT INTO ledger.customs_tariffs (tenant_id, hs_code, description_he) VALUES ($1, '3402', 'חומרי ניקוי')`, [B.tenantId])),
      { code: '23514', msg: /customs_tariffs_hs_code_check/ });
    await withGuard(TEST_DB, B.tenantId, (c) => c.query(
      `INSERT INTO ledger.customs_tariffs (tenant_id, hs_code, description_he) VALUES ($1, '3402209000', 'חומרי ניקוי')`, [B.tenantId]));
  });

  it('#46 expiry job: T-25 -> DAYS_30 once, T-5 -> DAYS_7 once, T+1 -> EXPIRED (+audit); renewal re-arms both alerts', async () => {
    const a1 = await annual('2026-12-31');
    const p1 = await poa('2026-12-31');
    expect((await authRow(a1)).retain_until).toBe('2033-12-31');   // WORM anchor: FY_end(valid_to) + 7y
    const t25 = await runAlerts('2026-12-06');
    expect(t25.map((r) => [r.authorization_id, r.alert_tier, r.days_remaining, r.new_status]).sort())
      .toEqual([[a1, 'DAYS_30', 25, 'ACTIVE'], [p1, 'DAYS_30', 25, 'ACTIVE']].sort());
    expect(await runAlerts('2026-12-06')).toEqual([]);        // once only
    expect(await runAlerts('2026-12-20')).toEqual([]);        // 11 days left: 30d already sent
    const t5 = await runAlerts('2026-12-26');
    expect(t5.map((r) => r.alert_tier)).toEqual(['DAYS_7', 'DAYS_7']);
    expect(await runAlerts('2026-12-27')).toEqual([]);
    expect(await authRow(a1)).toMatchObject({ status: 'ACTIVE', a30: true, a7: true });

    // renewal before expiry re-arms (valid_to change nulls both stamps), the next cycle alerts again
    await t3(TEST_DB, A, (c) => c.query(`SELECT ledger.r4_renew_importer_authorization($1, $2, '2027-12-31')`, [A.tenantId, p1]));
    expect(await authRow(p1)).toMatchObject({ status: 'ACTIVE', a30: false, a7: false, retain_until: '2034-12-31' });

    const tPlus1 = await runAlerts('2027-01-01');
    expect(tPlus1).toEqual([{ authorization_id: a1, auth_kind: 'ANNUAL_IMPORTER_DECLARATION', days_remaining: -1, alert_tier: 'EXPIRED', new_status: 'EXPIRED' }]);
    expect((await authRow(a1)).status).toBe('EXPIRED');
    const audits = await admin(async (c) => (await c.query<{ event_type: string }>(
      `SELECT event_type FROM ledger.audit_events WHERE tenant_id = $1 AND entity_id = $2 ORDER BY event_seq`, [A.tenantId, a1])).rows, A.tenantId);
    expect(audits.map((a) => a.event_type)).toEqual(['IMPORTER_AUTHORIZATION_REGISTERED', 'IMPORTER_AUTHORIZATION_EXPIRING',
      'IMPORTER_AUTHORIZATION_EXPIRING', 'IMPORTER_AUTHORIZATION_EXPIRED']);
    const t3cycle = await runAlerts('2027-12-06');
    expect(t3cycle.map((r) => [r.authorization_id, r.alert_tier])).toEqual([[p1, 'DAYS_30']]);
    // straight into the 7-day band without a 30-day alert: DAYS_7 stamps both
    const late = await annual('2027-01-04');
    const r = await runAlerts('2027-01-01');
    expect(r.filter((x) => x.authorization_id === late).map((x) => x.alert_tier)).toEqual(['DAYS_7']);
    expect(await authRow(late)).toMatchObject({ a30: true, a7: true });
    // an expired authorization is terminal
    await expectPgError(t3(TEST_DB, A, (c) => c.query(`SELECT ledger.r4_renew_importer_authorization($1, $2, '2028-12-31')`, [A.tenantId, a1])),
      { code: '23514', msg: /IMPORTER_AUTH_TERMINAL: a EXPIRED authorization/ });
  });

  it('#46 hostile #70 writes: blank / NBSP certificate, early retain_until, forged alert stamps, broker on an annual declaration', async () => {
    // the BEFORE trigger answers first with the spec code; the btrim CHECK stays as the backstop
    await expectPgError(annual('2027-06-30', { smart_card_cert_ref: '   ' }), { code: '23514', msg: /CUSTOMS_SMART_CARD_CERT_REQUIRED/ });
    await expectPgError(annual('2027-06-30', { smart_card_cert_ref: ' ​\t' }), { code: '23514', msg: /CUSTOMS_SMART_CARD_CERT_REQUIRED/ });
    await expectPgError(annual('2027-06-30', { smart_card_cert_ref: null }), { code: '23514', msg: /CUSTOMS_SMART_CARD_CERT_REQUIRED/ });
    await expectPgError(withGuard(TEST_DB, A.tenantId, (c) => c.query(
      `INSERT INTO ledger.importer_authorizations (tenant_id, auth_kind, auth_ref_no, smart_card_cert_ref, valid_from, valid_to, retain_until)
       VALUES ($1, 'ANNUAL_IMPORTER_DECLARATION', 'AID-EARLY', 'CERT', '2026-01-01', '2026-12-31', '2033-12-30')`, [A.tenantId])),
      { code: '23514', msg: /importer_authorizations_retain_until_check|importer_authorizations_check/ });
    const a = await annual('2027-06-30');
    await expectPgError(withGuard(TEST_DB, A.tenantId, (c) => c.query(
      `UPDATE ledger.importer_authorizations SET alert_30d_sent_at = now(), alert_7d_sent_at = now() WHERE id = $1`, [a])),
      { code: '42501', msg: /IMPORTER_AUTH_ALERT_SERVER_SIDE/ });
    await expectPgError(withGuard(TEST_DB, A.tenantId, (c) => c.query(
      `INSERT INTO ledger.importer_authorizations (tenant_id, auth_kind, auth_ref_no, smart_card_cert_ref, valid_from, valid_to, retain_until, alert_30d_sent_at)
       VALUES ($1, 'ANNUAL_IMPORTER_DECLARATION', 'AID-STAMP', 'CERT', '2026-01-01', '2026-12-31', '2033-12-31', now())`, [A.tenantId])),
      { code: '42501', msg: /IMPORTER_AUTH_ALERT_SERVER_SIDE/ });
    await expectPgError(annual('2027-06-30', { customs_broker_supplier_id: broker }), { code: '23514', msg: /IMPORTER_AUTH_BROKER_MISPLACED/ });
    await expectPgError(register({ auth_kind: 'CUSTOMS_BROKER_POA_168', auth_ref_no: 'POA-NOBROKER', smart_card_cert_ref: 'C',
      valid_from: '2026-01-01', valid_to: '2026-12-31' }), { code: '23514', msg: /importer_authorizations_check/ });
    // tier-2 cannot run the job or register (SECURITY DEFINER RPCs are tier-3 only)
    await expectPgError(withRole(TEST_DB, 'il_erp_tier2_draft', A.tenantId, (c) =>
      c.query(`SELECT * FROM ledger.check_importer_authorization_expiry_alerts($1, '2026-12-01')`, [A.tenantId])), { code: '42501' });
  });

  it('#46 smart-card gate for post_customs_declaration: annual + broker 168 POA must cover the declaration date', async () => {
    // fresh window: 2028 only
    await expectPgError(gate('2028-03-01', 'DIRECT_CUSTOMS_PAYABLE', null), { code: '23514', msg: /CUSTOMS_POA_OR_ANNUAL_DECL_EXPIRED: no ACTIVE annual importer declaration covers 2028-03-01/ });
    const a28 = await register({ auth_kind: 'ANNUAL_IMPORTER_DECLARATION', auth_ref_no: 'AID-2028', smart_card_cert_ref: 'CERT-28',
      valid_from: '2028-01-01', valid_to: '2028-12-31' });
    await gate('2028-03-01', 'DIRECT_CUSTOMS_PAYABLE', null);
    await expectPgError(gate('2028-03-01', 'CUSTOMS_BROKER_AP', broker), { code: '23514', msg: /no ACTIVE 168 power of attorney for broker/ });
    await expectPgError(gate('2028-03-01', 'CUSTOMS_BROKER_AP', null), { code: '23514', msg: /broker settlement without a broker/ });
    const p28 = await register({ auth_kind: 'CUSTOMS_BROKER_POA_168', customs_broker_supplier_id: broker, auth_ref_no: 'POA-2028',
      smart_card_cert_ref: 'CERT-28B', valid_from: '2028-01-01', valid_to: '2028-06-30' });
    await gate('2028-03-01', 'CUSTOMS_BROKER_AP', broker);
    await expectPgError(gate('2028-07-01', 'CUSTOMS_BROKER_AP', broker), { code: '23514', msg: /power of attorney/ });   // POA lapsed
    await expectPgError(gate('2028-03-01', 'CUSTOMS_BROKER_AP', A.suppliers.local2), { code: '23514', msg: /power of attorney/ });   // other broker
    await t3(TEST_DB, A, (c) => c.query(`SELECT ledger.r4_revoke_importer_authorization($1, $2, 'ייפוי כוח בוטל')`, [A.tenantId, p28]));
    await expectPgError(gate('2028-03-01', 'CUSTOMS_BROKER_AP', broker), { code: '23514', msg: /power of attorney/ });
    expect(a28).toBeTruthy();
    // tenant B cannot probe tenant A's authorizations
    await expectPgError(gate('2028-03-01', 'DIRECT_CUSTOMS_PAYABLE', null, B), { code: '42501', msg: /TENANT_CONTEXT_MISMATCH/ });
  });

  it('#46 0 Core->Pack foreign keys in the PG16 catalog', async () => {
    const n = await admin(async (c) => (await c.query<{ n: number }>(
      `SELECT count(*)::int AS n
         FROM pg_constraint k
         JOIN pg_class src ON src.oid = k.conrelid JOIN pg_namespace ns ON ns.oid = src.relnamespace AND ns.nspname = 'ledger'
         JOIN pg_class dst ON dst.oid = k.confrelid
        WHERE k.contype = 'f'
          AND dst.relname IN (SELECT table_name FROM ledger._r4_pack_tables)
          AND src.relname NOT IN (SELECT table_name FROM ledger._r4_pack_tables)
          AND src.relname NOT IN (SELECT table_name FROM ledger._r4_pack_aux_tables)`)).rows[0]!.n);
    expect(n).toBe(0);
    // the pack-owned auxiliary tables excluded above are registered, tenant-scoped, FORCE RLS and gated on their own pack
    const aux = await admin(async (c) => (await c.query<{ table_name: string; pack_code: string; forced: boolean; gated: boolean; tenant_col: boolean }>(
      `SELECT a.table_name, a.pack_code, (c.relrowsecurity AND c.relforcerowsecurity) AS forced,
              EXISTS (SELECT 1 FROM pg_policies p WHERE p.schemaname = 'ledger' AND p.tablename = a.table_name
                         AND p.with_check LIKE '%pack_enabled%' || a.pack_code || '%') AS gated,
              EXISTS (SELECT 1 FROM information_schema.columns k WHERE k.table_schema = 'ledger' AND k.table_name = a.table_name
                         AND k.column_name = 'tenant_id') AS tenant_col
         FROM ledger._r4_pack_aux_tables a
         JOIN pg_class c ON c.relname = a.table_name JOIN pg_namespace ns ON ns.oid = c.relnamespace AND ns.nspname = 'ledger'
        ORDER BY a.table_name`)).rows);
    expect(aux.map((r) => [r.table_name, r.pack_code])).toEqual([
      ['r4b_stock_cost_adjustment_staging', 'PACK_IMPORT_LANDED_COST'], ['r4r_payroll_import_staging', 'PACK_FINANCE_OPS']]);
    expect(aux.every((r) => r.forced && r.gated && r.tenant_col)).toBe(true);
    // both registered auxiliary tables do point into pack tables (Pack -> Pack), which is why they are registered
    const auxWithFks = await admin(async (c) => (await c.query<{ n: number }>(
      `SELECT count(DISTINCT src.relname)::int AS n FROM pg_constraint k
         JOIN pg_class src ON src.oid = k.conrelid JOIN pg_namespace ns ON ns.oid = src.relnamespace AND ns.nspname = 'ledger'
         JOIN pg_class dst ON dst.oid = k.confrelid
        WHERE k.contype = 'f' AND dst.relname IN (SELECT table_name FROM ledger._r4_pack_tables)
          AND src.relname IN (SELECT table_name FROM ledger._r4_pack_aux_tables)`)).rows[0]!.n);
    expect(auxWithFks).toBe(2);
  });
});
