// Layer 6 lane E — privacy (Amendment 13, the 2017 information-security regulations, REG-21). 100% synthetic data.
// Torture numbers are spec 06 (§5.3 / §1.3) unless the title says "Ring 3 #36". See TORTURE-MAP.md.
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createRestServer } from '../../src/layer5/rest.js';
import { LocalStubSigner, redeemDownload } from '../../src/layer6/e-privacy/storage.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import { admin, gatewayPool, http, type L6Tenant, LOOPBACK, rawInRequest, seedL6Tenants } from '../layer6/l6-harness.js';
import {
  adminTx, asPlatform, mkCheck, seedBankDirectory, mkCustomer, mkEsignConsent, mkInboxFile, mkSupplier, P, refusal, rows, run,
  type Sessions, sessions, validBankAccounts, validIlIds,
} from './e-harness.js';

const DB = 'il_erp_l6e_privacy_test';
const TIERS = ['il_erp_tier1_ro', 'il_erp_tier2_draft', 'il_erp_tier2_issue', 'il_erp_tier3_post', 'il_erp_cpa_auditor'];
const WRITE_TIERS = ['il_erp_tier2_draft', 'il_erp_tier2_issue', 'il_erp_tier3_post'];
const TIER3_OPS = new Set(['privacy_break_glass_pii_grant']);
const READ_OPS = new Set([
  'privacy_read_supplier_bank', 'privacy_read_customer_identity', 'privacy_read_payroll_batches', 'privacy_read_payroll_batch_lines',
  'privacy_read_cashflow_actuals', 'privacy_read_cashflow_forecast', 'privacy_attachment_download', 'privacy_pii_access_log',
  'privacy_overview', 'privacy_officer_list', 'privacy_dsar_list', 'privacy_ppa_subject_count', 'privacy_audit_cycle_alerts',
]);

let S: L6Tenant;
let L: L6Tenant;
let s: Sessions;
let ls: Sessions;
let pool: Pool;
let rest: Server;
let base: string;
let ids: string[];
let accts: string[];
let platformDpo: string;
let tenantDpo: string;

interface LogRow {
  id: string; chain_seq: string; actor_user_id: string; credential_kind: string; console_session_id: string | null;
  action_kind: string; outcome: string; dataset_kind: string; endpoint_or_screen: string; target_resource_id: string | null;
  row_count: number; source_ip_hash: string; ip_hash_key_version: number | null; dlp_anomaly_flag: boolean; created_at: Date;
}
const lastLog = async (t: L6Tenant) =>
  (await rows<LogRow>(DB, t.tenantId, `SELECT * FROM ledger.pii_access_logs WHERE tenant_id = $1 ORDER BY chain_seq DESC LIMIT 1`, [t.tenantId]))[0]!;
const logCount = async (t: L6Tenant) =>
  Number((await rows<{ n: string }>(DB, t.tenantId, `SELECT count(*) n FROM ledger.pii_access_logs WHERE tenant_id = $1`, [t.tenantId]))[0]!.n);
const subjectsOf = async (t: L6Tenant, logId: string) =>
  rows<{ subject_kind: string; subject_id: string }>(DB, t.tenantId,
    `SELECT subject_kind, subject_id FROM ledger.pii_access_log_subjects WHERE tenant_id = $1 AND log_id = $2 ORDER BY 1, 2`, [t.tenantId, logId]);
const jerusalemYear = async () => Number((await admin(DB, (c) => c.query<{ y: string }>(
  `SELECT extract(year FROM now() AT TIME ZONE 'Asia/Jerusalem')::int y`))).rows[0]!.y);

describe('Layer 6 lane E — privacy', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    ({ sandbox: S, live: L } = await seedL6Tenants(DB));
    await seedBankDirectory(DB);
    s = await sessions(DB, S);
    ls = await sessions(DB, L);
    ids = await validIlIds(DB, 40);
    accts = await validBankAccounts(DB, 10);
    pool = gatewayPool(DB, 4);
    rest = createRestServer({ pool });
    await new Promise<void>((r) => rest.listen(0, LOOPBACK, r));
    base = `http://${LOOPBACK}:${(rest.address() as AddressInfo).port}`;
    platformDpo = (await asPlatform<{ r: { id: string } }>(DB, null, 'il_erp_security_officer',
      `SELECT ledger.privacy_platform_officer_appoint('ממונה פלטפורמה סינתטי','dpo@platform.example','03-0000000','2026-01-01') r`)).r.id;
  }, 300_000);
  afterAll(async () => {
    if (rest) await new Promise<void>((r) => rest.close(() => r()));
    if (pool) await pool.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  // ------------------------------------------------------------------------------------------------ manifest
  it('manifest: every privacy operation is a pg_proc entry (same argument types, jsonb, owner il_erp_guard, no PUBLIC); console-only, never MCP; reads run on every tier, writes only on tier 2/3', async () => {
    for (const op of Object.values(P)) {
      expect(op, op.name).toMatchObject({ roleKind: 'TIER', consoleOnly: true, mcp: false, write: false });
      const sig = `${op.proc}(${op.argTypes.join(',')})`;
      const r = await admin(DB, (c) => c.query<{ ret: string; owner: string; pub: boolean; secdef: boolean; cfg: string[] | null }>(
        `SELECT p.prorettype::regtype::text ret, pg_get_userbyid(p.proowner) owner, p.prosecdef secdef, p.proconfig cfg,
                EXISTS (SELECT 1 FROM aclexplode(p.proacl) x WHERE x.grantee = 0) pub
           FROM pg_proc p WHERE p.oid = to_regprocedure($1)`, [sig]));
      expect(r.rows, `${sig} is not in pg_proc`).toHaveLength(1);
      expect(r.rows[0], sig).toMatchObject({ ret: 'jsonb', owner: 'il_erp_guard', pub: false, secdef: true });
      expect(r.rows[0]!.cfg?.some((x) => x.startsWith('search_path=')), sig).toBe(true);
      const can = await admin(DB, (c) => c.query<{ role: string; ok: boolean }>(
        `SELECT r role, has_function_privilege(r, to_regprocedure($1), 'EXECUTE') ok FROM unnest($2::text[]) r`, [sig, TIERS]));
      for (const x of can.rows) {
        // P3 (0361): the officer's break-glass PII grant is tier 3 only (step-up console session)
        const expected = TIER3_OPS.has(op.name) ? x.role === 'il_erp_tier3_post'
          : READ_OPS.has(op.name) || WRITE_TIERS.includes(x.role);
        expect(x.ok, `${op.name} as ${x.role}`).toBe(expected);
      }
    }
    // the function-name rule of the lane: no l5_ / preview_ / commit_ / mint_ prefixes
    for (const op of Object.values(P)) expect(op.proc.replace(/^ledger\./, '')).not.toMatch(/^(l5_|preview_|commit_|mint_)/);
  });

  // ------------------------------------------------------------------------------------------------ revokes (#39, #1, #6)
  it('#39 #6 tier roles and the CPA auditor cannot read pii_access_logs, payroll tables or supplier bank columns; v_suppliers_public works', async () => {
    const sup = await mkSupplier(DB, S, ids[0]!, accts[0]!);
    // no payroll row: payroll_batches needs PACK_FINANCE_OPS (approval-token flow of Ring 4); the grants are checked without rows
    for (const role of TIERS) {
      await adminTx(DB, S.tenantId, async (c) => {
        await c.query(`SET LOCAL ROLE ${role}`);
        for (const sql of [
          'SELECT count(*) FROM ledger.pii_access_logs', 'SELECT count(*) FROM ledger.pii_access_log_subjects',
          'SELECT count(*) FROM ledger.privacy_dsar_requests', 'SELECT * FROM ledger.payroll_batch_lines LIMIT 1',
          'SELECT payroll_year FROM ledger.payroll_batches LIMIT 1',
        ]) {
          await c.query('SAVEPOINT x');
          const e = await c.query(sql).then(() => null, (x: { code: string }) => x.code);
          await c.query('ROLLBACK TO SAVEPOINT x');
          expect(e, `${role}: ${sql}`).toBe('42501');
        }
        await c.query('SAVEPOINT y');
        const bank = await c.query('SELECT bank_account FROM ledger.suppliers LIMIT 1').then(() => null, (x: { code: string }) => x.code);
        await c.query('ROLLBACK TO SAVEPOINT y');
        // tier3_post keeps the bank columns (Ring 3 payment gate; INTEGRATION NEEDED)
        expect(bank, role).toBe(role === 'il_erp_tier3_post' ? null : '42501');
        const pub = await c.query<{ legal_name: string }>('SELECT * FROM ledger.v_suppliers_public WHERE id = $1', [sup]);
        expect(pub.rows).toHaveLength(1);
        expect(Object.keys(pub.rows[0]!)).not.toContain('bank_account');
        expect(Object.keys(pub.rows[0]!)).not.toContain('iban');
      });
    }
    // READONLY user in the console: the log read is refused (security.read is OWNER only)
    expect((await refusal(run(pool, s.readonly, P.privacy_pii_access_log, {}))).status).toBe(403);
    expect((await refusal(run(pool, s.operator, P.privacy_pii_access_log, {}))).status).toBe(403);
  });

  // ------------------------------------------------------------------------------------------------ logged reads (#33 #34)
  it('table #33 #34 (#5 #46) every logged read writes the six regulation-10 fields, the subject rows and the hash chain; the owner can read the log back (and that read is logged)', async () => {
    const sup = await mkSupplier(DB, S, ids[1]!, accts[1]!);
    const cust = await mkCustomer(DB, S, { vatId: ids[2]!, email: 'a@synthetic.example', phone: '050-0000001' });
    const before = await logCount(S);

    const bank = await run<{ bank_account: string }>(pool, s.bookkeeper, P.privacy_read_supplier_bank, { supplier_id: sup, purpose: 'תשלום ספק' });
    expect(bank.bank_account).toBe(accts[1]);
    const l1 = await lastLog(S);
    expect(l1).toMatchObject({
      actor_user_id: S.approverId, credential_kind: 'CONSOLE_SESSION', console_session_id: s.bookkeeper.id, action_kind: 'READ',
      outcome: 'ALLOW', dataset_kind: 'SUPPLIER_BANK', endpoint_or_screen: 'GET /v1/suppliers/{id}/bank', target_resource_id: sup,
      row_count: 1, ip_hash_key_version: 1, dlp_anomaly_flag: false,
    });
    expect(l1.source_ip_hash).toMatch(/^[0-9a-f]{64}$/);
    expect(await subjectsOf(S, l1.id)).toEqual([{ subject_kind: 'SUPPLIER', subject_id: sup }]);

    const idn = await run<{ vat_id: string }>(pool, s.owner, P.privacy_read_customer_identity, { customer_id: cust });
    expect(idn.vat_id).toBe(ids[2]);
    expect(await lastLog(S)).toMatchObject({ dataset_kind: 'CUSTOMER_ID_VAT', target_resource_id: cust });

    const batches = await run<{ count: number }>(pool, s.owner, P.privacy_read_payroll_batches, { payroll_year: 2026 });
    expect(batches.count).toBe(0);   // PARTIAL: no payroll rows in this fixture (pack gate), the log row is still written
    expect(await lastLog(S)).toMatchObject({ dataset_kind: 'PAYROLL', action_kind: 'READ', endpoint_or_screen: 'GET /v1/payroll-batches' });
    const nl = await logCount(S);
    const miss = await refusal(run(pool, s.owner, P.privacy_read_payroll_batch_lines, { payroll_batch_id: '00000000-0000-7000-8000-0000000000ff' }));
    expect(miss.status).toBe(404);
    // the 404 is "not found" (P0002 from the function body), not a missing grant or a broken query (42501 / 42P01)
    const raw = await rawInRequest(pool, { kind: 'CONSOLE_SESSION', session: s.ownerRead }, 'CONSOLE', 'il_erp_tier1_ro', (c) =>
      c.query(`SELECT ledger.read_payroll_batch_lines('00000000-0000-7000-8000-0000000000ff')`)
        .then(() => null, (x: { code: string; message: string }) => ({ code: x.code, message: x.message })));
    expect(raw).toEqual({ code: 'P0002', message: 'NOT_FOUND: payroll batch 00000000-0000-7000-8000-0000000000ff' });
    expect(await logCount(S)).toBe(nl);   // a refused read rolls back its log row with it (PARTIAL: durable DENY is lane C)

    const log = await run<{ items: Array<{ chain_seq: number; subjects: unknown[] }> }>(pool, s.ownerRead, P.privacy_pii_access_log,
      { subject_kind: 'SUPPLIER', subject_id: sup });
    expect(log.items).toHaveLength(1);
    expect(await lastLog(S)).toMatchObject({ dataset_kind: 'SECURITY_TELEMETRY', endpoint_or_screen: 'GET /v1/security/pii-access-logs' });
    expect(await logCount(S)).toBe(before + 4);

    // chain: consecutive seq, prev_hash = previous row_hash
    const chain = await rows<{ seq: string; ok: boolean }>(DB, S.tenantId,
      `SELECT chain_seq seq, prev_hash = lag(row_hash) OVER (ORDER BY chain_seq) ok FROM ledger.pii_access_logs WHERE tenant_id = $1 ORDER BY chain_seq`,
      [S.tenantId]);
    chain.forEach((r, i) => { expect(Number(r.seq)).toBe(i + 1); if (i > 0) expect(r.ok).toBe(true); });

    // a role without the permission is refused before any data is read (403)
    expect((await refusal(run(pool, s.operator, P.privacy_read_supplier_bank, { supplier_id: sup }))).status).toBe(403);
    expect((await refusal(run(pool, s.readonly, P.privacy_read_payroll_batches, {}))).status).toBe(403);
  });

  it('Ring 3 #36 cash-flow reads through the gateway are logged (BANK_FEED, READ, filter recorded)', async () => {
    const before = await logCount(S);
    const a = await run<{ count: number }>(pool, s.ownerRead, P.privacy_read_cashflow_actuals, { from: '2026-01-01', to: '2026-12-31' });
    expect(a.count).toBeGreaterThanOrEqual(0);
    const la = await lastLog(S);
    expect(la).toMatchObject({ dataset_kind: 'BANK_FEED', action_kind: 'READ', outcome: 'ALLOW', endpoint_or_screen: 'GET /v1/treasury/cashflow/actuals' });
    const f = await rows<{ q: Record<string, unknown> }>(DB, S.tenantId, `SELECT query_filter_jsonb q FROM ledger.pii_access_logs WHERE id = $1`, [la.id]);
    expect(f[0]!.q).toEqual({ from: '2026-01-01', to: '2026-12-31' });
    await run(pool, s.bookkeeper, P.privacy_read_cashflow_forecast, { from: '2026-01-01', to: '2026-03-31' });
    expect(await lastLog(S)).toMatchObject({ dataset_kind: 'BANK_FEED', endpoint_or_screen: 'GET /v1/treasury/cashflow/forecast' });
    expect(await logCount(S)).toBe(before + 2);
    // an OPERATOR has no treasury.cashflow_read
    expect((await refusal(run(pool, s.operator, P.privacy_read_cashflow_actuals, { from: '2026-01-01', to: '2026-01-31' }))).status).toBe(403);
    // REST: the same route through the HTTP gateway needs a console cookie; a bearer API key is not CONSOLE-only-eligible
    const r = await http(base, 'GET', '/v1/treasury/cashflow/actuals?from=2026-01-01&to=2026-01-31', { cookie: s.ownerRead.cookie });
    expect(r.status).toBe(200);
    expect(await lastLog(S)).toMatchObject({ dataset_kind: 'BANK_FEED', credential_kind: 'CONSOLE_SESSION' });
  });

  // ------------------------------------------------------------------------------------------------ immutability (#1 #5)
  it('#1 #5 the PII access log is append-only: UPDATE, DELETE and TRUNCATE are refused even for the admin; the purge keeps rows inside 24 months', async () => {
    const id = (await lastLog(S)).id;
    for (const sql of [
      `UPDATE ledger.pii_access_logs SET row_count = 0 WHERE id = '${id}'`,
      `DELETE FROM ledger.pii_access_logs WHERE id = '${id}'`,
      `DELETE FROM ledger.pii_access_log_subjects WHERE tenant_id = '${S.tenantId}'`,
      `TRUNCATE ledger.pii_access_logs CASCADE`,
    ]) {
      const e = await adminTx(DB, S.tenantId, (c) => c.query(sql)).then(() => null, (x: { message: string }) => x.message);
      expect(e, sql).toMatch(/APPEND_ONLY|truncate|TRUNCATE/i);
    }
    // retain_until is at least 24 months (CHECK) and the retention worker purges nothing younger
    const r = await rows<{ ok: boolean }>(DB, S.tenantId,
      `SELECT bool_and(retain_until >= created_at + interval '24 months') ok FROM ledger.pii_access_logs WHERE tenant_id = $1`, [S.tenantId]);
    expect(r[0]!.ok).toBe(true);
    const before = await logCount(S);
    const p = await asPlatform<{ r: { purged: number } }>(DB, S.tenantId, 'il_erp_retention_worker',
      `SELECT ledger.privacy_purge_pii_access_logs($1) r`, [S.tenantId]);
    expect(p.r.purged).toBe(0);
    expect(await logCount(S)).toBe(before);
    // the purge refuses a tenant context that is not the one asked for
    const e = await asPlatform(DB, L.tenantId, 'il_erp_retention_worker', `SELECT ledger.privacy_purge_pii_access_logs($1) r`, [S.tenantId])
      .then(() => null, (x: { message: string }) => x.message);
    expect(e).toMatch(/TENANT_CONTEXT_MISMATCH/);
  });

  // ------------------------------------------------------------------------------------------------ watchdog (#46)
  it('#46 watchdog: a clean chain is ok; a WORM anchor is recorded and checked; the watchdog needs the tenant context; the security officer only', async () => {
    const w = await asPlatform<{ r: { ok: boolean; rows_checked: number } }>(DB, S.tenantId, 'il_erp_security_officer',
      `SELECT ledger.privacy_audit_watchdog($1) r`, [S.tenantId]);
    expect(w.r.ok).toBe(true);
    expect(w.r.rows_checked).toBe(await logCount(S));
    const a = await asPlatform<{ r: { head_chain_seq: number } }>(DB, S.tenantId, 'il_erp_siem_exporter',
      `SELECT ledger.privacy_record_pii_log_anchor($1, 'worm://pii-archive/sandbox/day-1') r`, [S.tenantId]);
    expect(a.r.head_chain_seq).toBe(await logCount(S));
    await run(pool, s.owner, P.privacy_read_payroll_batches, {});
    const w2 = await asPlatform<{ r: { ok: boolean } }>(DB, S.tenantId, 'il_erp_security_officer',
      `SELECT ledger.privacy_audit_watchdog($1) r`, [S.tenantId]);
    expect(w2.r.ok).toBe(true);
    const wrongCtx = await asPlatform(DB, L.tenantId, 'il_erp_security_officer', `SELECT ledger.privacy_audit_watchdog($1) r`, [S.tenantId])
      .then(() => null, (x: { message: string }) => x.message);
    expect(wrongCtx).toMatch(/TENANT_CONTEXT_MISMATCH/);
    for (const role of TIERS) {
      const e = await asPlatform(DB, S.tenantId, role, `SELECT ledger.privacy_audit_watchdog($1) r`, [S.tenantId])
        .then(() => null, (x: { code: string }) => x.code);
      expect(e, role).toBe('42501');
    }
    // the anchor rows are append-only too
    const e = await adminTx(DB, S.tenantId, (c) => c.query(`UPDATE ledger.pii_access_log_anchors SET external_worm_ref = 'x://y'`))
      .then(() => null, (x: { message: string }) => x.message);
    expect(e).toMatch(/APPEND_ONLY/);
  });

  // ------------------------------------------------------------------------------------------------ zero public URLs (#51)
  it('#51 zero public attachment URLs: no credential -> 401, wrong role -> 403; an allowed download is logged and gives a single-use grant that signs a URL valid <= 120 s', async () => {
    const file = await mkInboxFile(DB, S);
    const anon = await http(base, 'GET', `/v1/attachments/${file}/presigned-download`);
    expect(anon.status).toBe(401);
    expect(JSON.stringify(anon.body)).not.toMatch(/s3:\/\/|https?:\/\/objects/);
    expect((await refusal(run(pool, s.readonly, P.privacy_attachment_download, { file_id: file }))).status).toBe(403);

    const g = await run<{ download_token: string; ttl_seconds: number; expires_at: string; pii_access_log_id: string }>(
      pool, s.operator, P.privacy_attachment_download, { file_id: file });
    expect(g.ttl_seconds).toBe(120);
    expect(g.download_token).toMatch(/^[0-9a-f]{96}$/);
    expect(JSON.stringify(g)).not.toMatch(/s3:\/\/|clean-bucket/);
    expect(await lastLog(S)).toMatchObject({ id: g.pii_access_log_id, action_kind: 'DOWNLOAD', dataset_kind: 'AP_INBOX_DOWNLOAD', target_resource_id: file });

    const signer = new LocalStubSigner(Buffer.alloc(32, 7));
    const edge = gatewayPool(DB, 1);
    try {
      const now = new Date();
      const u = await redeemDownload(edge, g.download_token, signer, now);
      expect(u.expiresAt.getTime() - now.getTime()).toBeLessThanOrEqual(120_000);
      expect(signer.verify(u.url, now)).toBe(true);
      expect(signer.verify(u.url, new Date(now.getTime() + 121_000))).toBe(false);
      expect(signer.verify(u.url.replace(/X-Signature=[0-9a-f]{4}/, 'X-Signature=0000'), now)).toBe(false);
      // single use
      expect((await refusal(redeemDownload(edge, g.download_token, signer))).status).toBe(403);
      // a forged token (right shape, right tenant prefix) is refused
      const forged = g.download_token.slice(0, 32) + 'f'.repeat(64);
      expect((await refusal(redeemDownload(edge, forged, signer))).status).toBe(403);
      expect((await refusal(redeemDownload(edge, 'not-a-token', signer))).status).toBe(403);
    } finally {
      await edge.end();
    }
    // the grant row is single-use and short-lived by CHECK
    const gr = await rows<{ ok: boolean; red: boolean }>(DB, S.tenantId,
      `SELECT expires_at <= issued_at + interval '120 seconds' ok, redeemed_at IS NOT NULL red FROM ledger.privacy_download_grants WHERE pii_access_log_id = $1`,
      [g.pii_access_log_id]);
    expect(gr).toEqual([{ ok: true, red: true }]);
    // tier roles cannot see grants at all
    const e = await asPlatform(DB, S.tenantId, 'il_erp_tier3_post', `SELECT count(*) FROM ledger.privacy_download_grants`)
      .then(() => null, (x: { code: string }) => x.code);
    expect(e).toBe('42501');
  });

  // ------------------------------------------------------------------------------------------------ officers (#11)
  it('table #11 privacy officers: the platform DPO is visible to every tenant; a tenant OWNER appoints and ends the tenant DPO; other roles are refused', async () => {
    const appointed = await run<{ id: string; tenant_id: string }>(pool, s.owner, P.privacy_officer_appoint,
      { full_name: 'ממונה פרטיות סינתטי', email: 'dpo@tenant.example', is_external: false, linked_user_id: S.approverId });
    tenantDpo = appointed.id;
    expect(appointed.tenant_id).toBe(S.tenantId);
    const list = await run<Array<{ id: string; scope: string }>>(pool, s.ownerRead, P.privacy_officer_list, {});
    expect(list.map((o) => o.scope).sort()).toEqual(['PLATFORM', 'TENANT']);
    expect(list.find((o) => o.scope === 'PLATFORM')!.id).toBe(platformDpo);
    // the other tenant sees the platform DPO but not this tenant's
    const other = await run<Array<{ id: string }>>(pool, ls.ownerRead, P.privacy_officer_list, {});
    expect(other.map((o) => o.id)).toEqual([platformDpo]);
    expect((await refusal(run(pool, s.bookkeeper, P.privacy_officer_appoint,
      { full_name: 'ניסיון', email: 'x@tenant.example', is_external: true }))).status).toBe(403);
    // a write needs a step-up session: without it the console tier is TIER1_READ, which has no EXECUTE (-> 404)
    expect((await refusal(run(pool, s.ownerRead, P.privacy_officer_appoint,
      { full_name: 'ניסיון', email: 'x@tenant.example', is_external: true }))).status).toBe(404);
    // a tier role cannot create a platform officer
    const e = await asPlatform(DB, S.tenantId, 'il_erp_tier3_post',
      `SELECT ledger.privacy_platform_officer_appoint('x','x@y.example','1','2026-01-01')`).then(() => null, (x: { code: string }) => x.code);
    expect(e).toBe('42501');
  });

  // ------------------------------------------------------------------------------------------------ DSAR (#35 #50 #37)
  it('#50 table #35 inspection DSAR: due date = received + 30 days; closing needs the bundle and a DPO; the export is logged as EXPORT with the subject', async () => {
    const cust = await mkCustomer(DB, S, { vatId: ids[3]!, email: 'insp@synthetic.example', phone: '050-0000002' });
    await mkCheck(DB, S, cust, '2026-03-01', accts[2]!);
    const d = await run<{ id: string; request_no: string; received_at: string; statutory_due_at: string; status: string; handled_by: string }>(
      pool, s.bookkeeper, P.privacy_dsar_open, { request_kind: 'INSPECTION_13', subject_kind: 'CUSTOMER', subject_id: cust });
    expect(d.request_no).toMatch(/^DSAR-\d{4}-00001$/);
    expect(d.status).toBe('OPEN');
    expect(d.handled_by).toBe(S.approverId);
    expect(new Date(d.statutory_due_at).getTime() - new Date(d.received_at).getTime()).toBe(30 * 86_400_000);

    expect((await refusal(run(pool, s.owner, P.privacy_dsar_transition, { request_id: d.id, to_status: 'FULFILLED', dpo_id: tenantDpo }))).code)
      .toBe('DSAR_BUNDLE_REQUIRED');
    const b = await run<{ bundle_sha256: string; data: { customer: { id: string }; checks: unknown[] }; retention: { blocks_erasure: boolean } }>(
      pool, s.owner, P.privacy_dsar_export, { request_id: d.id });
    expect(b.data.customer.id).toBe(cust);
    expect(b.data.checks).toHaveLength(1);
    expect(b.bundle_sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(JSON.stringify(b)).not.toMatch(/s3:\/\//);
    const l = await lastLog(S);
    expect(l).toMatchObject({ action_kind: 'EXPORT', dataset_kind: 'CUSTOMER_CONTACT', target_resource_id: cust });
    expect(await subjectsOf(S, l.id)).toEqual([{ subject_kind: 'CUSTOMER', subject_id: cust }]);

    const closed = await run<{ status: string; dpo_id: string; response_bundle_sha256: string }>(pool, s.owner, P.privacy_dsar_transition,
      { request_id: d.id, to_status: 'FULFILLED', dpo_id: tenantDpo });
    expect(closed).toMatchObject({ status: 'FULFILLED', dpo_id: tenantDpo, response_bundle_sha256: b.bundle_sha256 });
    expect((await refusal(run(pool, s.owner, P.privacy_dsar_transition, { request_id: d.id, to_status: 'REJECTED' }))).code).toBe('DSAR_CLOSED');
    const list = await run<Array<{ id: string; overdue: boolean }>>(pool, s.ownerRead, P.privacy_dsar_list, {});
    expect(list.find((x) => x.id === d.id)!.overdue).toBe(false);
    // the other tenant does not see it
    expect(await run<unknown[]>(pool, ls.ownerRead, P.privacy_dsar_list, {})).toEqual([]);
    // OPERATOR / READONLY cannot open or read DSARs. An OPERATOR console session stays TIER1_READ (step-up lifts only OWNER
    // and BOOKKEEPER); TIER1 has no EXECUTE on write functions -> 42501 -> 404 before the role check runs.
    expect((await refusal(run(pool, s.operator, P.privacy_dsar_open,
      { request_kind: 'INSPECTION_13', subject_kind: 'CUSTOMER', subject_id: cust }))).status).toBe(404);
    expect((await refusal(run(pool, s.readonly, P.privacy_dsar_list, {}))).status).toBe(403);
  });

  it('#50 erasure without statutory activity: contact data cleared, processing restricted (one-way), DSAR FULFILLED; documents and journal entries untouched', async () => {
    const cust = await mkCustomer(DB, S, { email: 'erase@synthetic.example', phone: '050-0000003' });
    const counts = async () => (await rows<{ d: string; j: string }>(DB, S.tenantId,
      `SELECT (SELECT count(*) FROM ledger.documents WHERE tenant_id = $1) d, (SELECT count(*) FROM ledger.journal_entries WHERE tenant_id = $1) j`,
      [S.tenantId]))[0]!;
    const before = await counts();
    const d = await run<{ id: string }>(pool, s.bookkeeper, P.privacy_dsar_open,
      { request_kind: 'ERASURE_OR_RESTRICTION', subject_kind: 'CUSTOMER', subject_id: cust });
    expect((await refusal(run(pool, s.bookkeeper, P.privacy_dsar_restrict, { request_id: d.id }))).code).toBe('DPO_REQUIRED');
    expect((await refusal(run(pool, s.bookkeeper, P.privacy_dsar_transition, { request_id: d.id, to_status: 'FULFILLED', dpo_id: tenantDpo }))).code)
      .toBe('DSAR_USE_RESTRICT');
    await run(pool, s.bookkeeper, P.privacy_dsar_transition, { request_id: d.id, to_status: 'IN_REVIEW', dpo_id: tenantDpo });
    const r = await run<{ status: string; cleared_fields: string[]; retention: { blocks_erasure: boolean } }>(pool, s.bookkeeper,
      P.privacy_dsar_restrict, { request_id: d.id });
    expect(r).toMatchObject({ status: 'FULFILLED', cleared_fields: ['customers.phone', 'customers.email'], retention: { blocks_erasure: false } });
    const c = (await rows<{ phone: string | null; email: string | null; restricted: boolean; legal_name: string }>(DB, S.tenantId,
      `SELECT phone, email, processing_restricted_at IS NOT NULL restricted, legal_name FROM ledger.customers WHERE id = $1`, [cust]))[0]!;
    expect(c).toMatchObject({ phone: null, email: null, restricted: true, legal_name: 'לקוח פרטי סינתטי' });
    expect(await counts()).toEqual(before);
    expect(await lastLog(S)).toMatchObject({ action_kind: 'UPDATE', dataset_kind: 'CUSTOMER_CONTACT', target_resource_id: cust });
    const anon = await rows(DB, S.tenantId, `SELECT retention_blocked FROM ledger.privacy_anonymization_log WHERE dsar_request_id = $1`, [d.id]);
    expect(anon).toEqual([{ retention_blocked: false }]);
    const ea = await adminTx(DB, S.tenantId, (c2) => c2.query(
      `UPDATE ledger.privacy_anonymization_log SET retention_blocked = true WHERE dsar_request_id = $1`, [d.id]))
      .then(() => null, (x: { message: string }) => x.message);
    expect(ea).toMatch(/APPEND_ONLY/);
    // the public projection hides the restricted customer
    const pub = await asPlatform<{ n: string }>(DB, S.tenantId, 'il_erp_tier1_ro', `SELECT count(*) n FROM ledger.v_customers_public WHERE id = $1`, [cust]);
    expect(pub.n).toBe('0');
    // one-way: nobody clears or sets processing_restricted_at outside a DSAR (admin included)
    const e1 = await adminTx(DB, S.tenantId, (c2) => c2.query(`UPDATE ledger.customers SET processing_restricted_at = NULL WHERE id = $1`, [cust]))
      .then(() => null, (x: { message: string }) => x.message);
    expect(e1).toMatch(/PROCESSING_RESTRICTION_ONE_WAY/);
    const other = await mkCustomer(DB, S, {});
    const e2 = await adminTx(DB, S.tenantId, (c2) => c2.query(`UPDATE ledger.customers SET processing_restricted_at = now() WHERE id = $1`, [other]))
      .then(() => null, (x: { message: string }) => x.message);
    expect(e2).toMatch(/PROCESSING_RESTRICTION_DSAR_ONLY/);
    // unsupported subject kinds are refused (payroll / access records are kept)
    const du = await run<{ id: string }>(pool, s.bookkeeper, P.privacy_dsar_open,
      { request_kind: 'ERASURE_OR_RESTRICTION', subject_kind: 'USER', subject_id: s.readonlyId });
    await run(pool, s.bookkeeper, P.privacy_dsar_transition, { request_id: du.id, to_status: 'IN_REVIEW', dpo_id: tenantDpo });   // P3: DSAR steps need the tenant officer
    expect((await refusal(run(pool, s.bookkeeper, P.privacy_dsar_restrict, { request_id: du.id }))).code).toBe('UNSUPPORTED_SUBJECT_KIND');
  });

  it('#37 retention vs erasure: activity in year Y-6 blocks erasure (RESTRICTED_BY_TAX_RETENTION until FY end + 7 years); activity in Y-8 does not', async () => {
    const y = await jerusalemYear();
    const recent = await mkCustomer(DB, S, { email: 'recent@synthetic.example' });
    const old = await mkCustomer(DB, S, { email: 'old@synthetic.example' });
    await mkCheck(DB, S, recent, `${y - 6}-06-15`, accts[3]!);
    await mkCheck(DB, S, old, `${y - 8}-06-15`, accts[4]!);
    const erase = async (cust: string) => {
      const d = await run<{ id: string }>(pool, s.owner, P.privacy_dsar_open,
        { request_kind: 'ERASURE_OR_RESTRICTION', subject_kind: 'CUSTOMER', subject_id: cust });
      await run(pool, s.owner, P.privacy_dsar_transition, { request_id: d.id, to_status: 'IN_REVIEW', dpo_id: tenantDpo });
      return run<{ status: string; retention_override_until: string | null; retention: { retain_until: string; reason: string } }>(
        pool, s.owner, P.privacy_dsar_restrict, { request_id: d.id });
    };
    const blocked = await erase(recent);
    expect(blocked).toMatchObject({ status: 'RESTRICTED_BY_TAX_RETENTION', retention_override_until: `${y + 1}-12-31`,
      retention: { retain_until: `${y + 1}-12-31`, reason: 'STATUTORY_RETENTION_7Y_6Y' } });
    const free = await erase(old);
    expect(free).toMatchObject({ status: 'FULFILLED', retention_override_until: null, retention: { retain_until: `${y - 1}-12-31`, reason: 'NONE' } });
    // both are restricted for processing; the check rows (books) stay
    const n = await rows<{ n: string }>(DB, S.tenantId, `SELECT count(*) n FROM ledger.checks WHERE customer_id = ANY($1::uuid[])`, [[recent, old]]);
    expect(n[0]!.n).toBe('2');
    // the SQL predicate agrees (callable by the tiers, scoped to the request tenant)
    const p = await adminTx(DB, S.tenantId, async (c) => {
      await c.query('SET LOCAL ROLE il_erp_tier1_ro');
      return (await c.query<{ a: boolean; b: boolean }>(
        `SELECT ledger.retention_blocks_erasure('CUSTOMER', $1) a, ledger.retention_blocks_erasure('CUSTOMER', $2) b`, [recent, old])).rows[0]!;
    });
    expect(p).toEqual({ a: true, b: false });
  });

  it('#50 #37 supplier DSAR: inspection bundle carries the supplier row and is logged; erasure clears nothing (Form 856 / payables) but restricts processing', async () => {
    const sup = await mkSupplier(DB, S, ids[30]!, accts[8]!);
    const insp = await run<{ id: string }>(pool, s.bookkeeper, P.privacy_dsar_open,
      { request_kind: 'INSPECTION_13', subject_kind: 'SUPPLIER', subject_id: sup });
    const b = await run<{ data: { supplier: { id: string; bank_account: string } }; retention: { blocks_erasure: boolean; reason: string } }>(
      pool, s.bookkeeper, P.privacy_dsar_export, { request_id: insp.id });
    expect(b.data.supplier).toMatchObject({ id: sup, bank_account: accts[8] });
    expect(b.retention).toMatchObject({ blocks_erasure: false, reason: 'NONE' });
    expect(await lastLog(S)).toMatchObject({ action_kind: 'EXPORT', target_resource_id: sup });
    await run(pool, s.bookkeeper, P.privacy_dsar_transition, { request_id: insp.id, to_status: 'FULFILLED', dpo_id: tenantDpo });

    const ret = await adminTx(DB, S.tenantId, async (c) => {
      await c.query('SET LOCAL ROLE il_erp_tier1_ro');
      return (await c.query<{ u: string | null; b: boolean }>(
        `SELECT ledger.privacy_retention_until('SUPPLIER', $1)::text u, ledger.retention_blocks_erasure('SUPPLIER', $1) b`, [sup])).rows[0]!;
    });
    expect(ret.b).toBe(false);

    const er = await run<{ id: string }>(pool, s.bookkeeper, P.privacy_dsar_open,
      { request_kind: 'ERASURE_OR_RESTRICTION', subject_kind: 'SUPPLIER', subject_id: sup });
    await run(pool, s.bookkeeper, P.privacy_dsar_transition, { request_id: er.id, to_status: 'IN_REVIEW', dpo_id: tenantDpo });
    const r = await run<{ status: string; cleared_fields: string[] }>(pool, s.bookkeeper, P.privacy_dsar_restrict, { request_id: er.id });
    expect(r).toMatchObject({ status: 'FULFILLED', cleared_fields: [] });
    const row = (await rows<{ bank_account: string; restricted: boolean }>(DB, S.tenantId,
      `SELECT bank_account, processing_restricted_at IS NOT NULL restricted FROM ledger.suppliers WHERE id = $1`, [sup]))[0]!;
    expect(row).toEqual({ bank_account: accts[8], restricted: true });
    expect(await lastLog(S)).toMatchObject({ action_kind: 'UPDATE', target_resource_id: sup });
  });

  it('routes: query strings, path ids and JSON bodies reach the privacy operations over HTTP (console cookie)', async () => {
    const pb = await http(base, 'GET', '/v1/payroll-batches?payroll_year=2026&limit=5', { cookie: s.owner.cookie });
    expect(pb.status).toBe(200);
    expect(pb.body).toMatchObject({ count: 0 });
    const lg = await http(base, 'GET', '/v1/security/pii-access-logs?limit=5', { cookie: s.ownerRead.cookie });
    expect(lg.status).toBe(200);
    expect((lg.body.items as unknown[]).length).toBe(5);
    const cust = await mkCustomer(DB, S, {});
    const d = await http(base, 'POST', '/v1/privacy/dsar', { cookie: s.owner.cookie,
      body: { request_kind: 'RECTIFICATION_14', subject_kind: 'CUSTOMER', subject_id: cust } });
    expect(d.status, JSON.stringify(d.body)).toBeLessThan(300);
    const t = await http(base, 'POST', `/v1/privacy/dsar/${d.body.id as string}/transition`, { cookie: s.owner.cookie,
      body: { to_status: 'IN_REVIEW', dpo_id: tenantDpo } });
    expect(t.status, JSON.stringify(t.body)).toBeLessThan(300);
    expect(t.body).toMatchObject({ id: d.body.id, status: 'IN_REVIEW', dpo_id: tenantDpo });
    // a bad query integer is a 400 from the input schema, not a 500
    expect((await http(base, 'GET', '/v1/payroll-batches?limit=abc', { cookie: s.owner.cookie })).status).toBe(400);
  });

  // ------------------------------------------------------------------------------------------------ PPA (#38 #48)
  it('#48 PPA thresholds: 9,999 / 10,000 refused and 10,001 accepted (direct marketing); 99,999 / 100,000 refused and 100,001 accepted; due date = crossing (Jerusalem) + 30 days even when detected late', async () => {
    const snap = { natural_persons: 0 };
    const rec = (kind: string, count: number, crossed: string) => run<{ id: string; statutory_due_date: string; triggered_at: string }>(
      pool, s.owner, P.privacy_ppa_record_notice, { notice_kind: kind, subject_count: count, threshold_crossed_at: crossed, counting_snapshot: snap });
    for (const n of [9_999, 10_000]) expect((await refusal(rec('DIRECT_MARKETING_OVER_10K', n, '2026-11-01T10:00:00+02:00'))).status, String(n)).toBe(422);
    const dm = await rec('DIRECT_MARKETING_OVER_10K', 10_001, '2026-11-01T10:00:00+02:00');
    expect(dm.statutory_due_date).toBe('2026-12-01');
    for (const n of [99_999, 100_000]) expect((await refusal(rec('AMENDMENT_13_SENSITIVE_OVER_100K', n, '2026-11-01T10:00:00+02:00'))).status, String(n)).toBe(422);
    // crossed at 23:30 Jerusalem on 31 Oct (21:30 UTC): the Jerusalem date counts; detected (triggered) weeks later
    const big = await rec('AMENDMENT_13_SENSITIVE_OVER_100K', 100_001, '2026-10-31T21:30:00Z');
    expect(big.statutory_due_date).toBe('2026-11-30');
    expect(new Date(big.triggered_at).getTime()).toBeGreaterThan(new Date('2026-10-31T21:30:00Z').getTime());
    // the anchor is fixed: no one moves threshold_crossed_at (admin included); the snapshot carries the same instant
    const e = await adminTx(DB, S.tenantId, (c) => c.query(
      `UPDATE ledger.ppa_database_notices SET threshold_crossed_at = threshold_crossed_at + interval '20 days' WHERE id = $1`, [big.id]))
      .then(() => null, (x: { message: string }) => x.message);
    expect(e).toMatch(/PPA_THRESHOLD_ANCHOR_IMMUTABLE/);
    const sn = await rows<{ t: string }>(DB, S.tenantId, `SELECT (counting_snapshot_jsonb->>'threshold_crossed_at') t FROM ledger.ppa_database_notices WHERE id = $1`, [big.id]);
    expect(new Date(sn[0]!.t).toISOString()).toBe('2026-10-31T21:30:00.000Z');
    // submit: needs a receipt reference (CHECK), then ACKNOWLEDGED
    expect((await refusal(run(pool, s.owner, P.privacy_ppa_mark, { notice_id: big.id, to_status: 'SUBMITTED' }))).status).toBe(422);
    expect(await run(pool, s.owner, P.privacy_ppa_mark, { notice_id: big.id, to_status: 'SUBMITTED', ppa_receipt_ref: 'PPA-SYN-1' }))
      .toMatchObject({ status: 'SUBMITTED', ppa_receipt_ref: 'PPA-SYN-1' });
    expect(await run(pool, s.owner, P.privacy_ppa_mark, { notice_id: big.id, to_status: 'ACKNOWLEDGED' })).toMatchObject({ status: 'ACKNOWLEDGED' });
    expect((await refusal(run(pool, s.bookkeeper, P.privacy_ppa_mark, { notice_id: dm.id, to_status: 'SUBMITTED', ppa_receipt_ref: 'x' }))).status).toBe(403);
  });

  it('#48 canonical subject count (LIVE tenant): verified id / consented e-mail merge to one person; a shared unverified phone never merges; anonymized records are excluded', async () => {
    const t = L;
    // person 1: two customer records with the same valid Israeli id + one more record linked by an e-sign consented e-mail
    const p1a = await mkCustomer(DB, t, { vatId: ids[10]!, phone: '050-1111111' });
    await mkCustomer(DB, t, { vatId: ids[10]!, phone: '050-1111112' });
    await mkEsignConsent(DB, t, p1a, 'Person.One@Synthetic.example');
    await mkCustomer(DB, t, { email: 'person.one@synthetic.example' });
    // persons 2 and 3: no id, no verified e-mail, the same phone number
    await mkCustomer(DB, t, { phone: '050-2222222' });
    await mkCustomer(DB, t, { phone: '050-2222222' });
    // person 4: a tourist with a passport, two records
    await mkCustomer(DB, t, { kind: 'TOURIST', passport: 'P12345678', name: 'תייר סינתטי' });
    await mkCustomer(DB, t, { kind: 'TOURIST', passport: 'p12345678', name: 'תייר סינתטי' });
    // a business customer is not a natural person
    await mkCustomer(DB, t, { kind: 'B2B_DEALER', vatId: ids[11]!, name: 'חברה סינתטית' });
    // person 5: anonymized through a DSAR -> excluded
    const gone = await mkCustomer(DB, t, { vatId: ids[12]!, email: 'gone@synthetic.example' });
    const dpo = (await run<{ id: string }>(pool, ls.owner, P.privacy_officer_appoint,
      { full_name: 'ממונה חי סינתטי', email: 'dpo@live.example', is_external: true })).id;
    const d = await run<{ id: string }>(pool, ls.owner, P.privacy_dsar_open,
      { request_kind: 'ERASURE_OR_RESTRICTION', subject_kind: 'CUSTOMER', subject_id: gone });
    await run(pool, ls.owner, P.privacy_dsar_transition, { request_id: d.id, to_status: 'IN_REVIEW', dpo_id: dpo });
    await run(pool, ls.owner, P.privacy_dsar_restrict, { request_id: d.id });

    const c = await run<Record<string, number>>(pool, ls.ownerRead, P.privacy_ppa_subject_count, {});
    expect(c).toMatchObject({ natural_persons: 4, records: 7, unverified_records: 2, anonymized_excluded: 1 });
  });

  // ------------------------------------------------------------------------------------------------ registries (#49)
  it('#49 database definitions (regulation 2): versions count up, annual review = effective + 1 year, sub-processors snapshotted, rows immutable, storage URI must be private', async () => {
    const sp = await run<{ id: string }>(pool, s.owner, P.privacy_subprocessor_register, {
      vendor_name: 'ענן סינתטי', service_purpose_he: 'אחסון גיבויים', hosting_country_code: 'il', dpa_signed_at: '2026-01-10',
      dpa_valid_until: '2028-01-10', dpa_file_attachment_id: '00000000-0000-7000-8000-000000000001',
    });
    const def = {
      security_level: 'MEDIUM', purposes_he: 'ניהול לקוחות וספקים', data_categories: ['זיהוי', 'קשר', 'פיננסי'], legal_bases_he: 'חוזה וחובה חוקית',
      retention_policy: { books_years: 7 }, risk_summary_he: 'סיכון בינוני', dpo_id: tenantDpo, effective_from: '2026-02-01',
      pdf_storage_uri: 'vault://privacy-docs/dbdef-v1.pdf',
    };
    const v1 = await run<{ version_no: number; next_annual_review_due_at: string; subprocessors_snapshot_jsonb: Array<{ id: string }> }>(
      pool, s.owner, P.privacy_dbdef_publish, def);
    expect(v1).toMatchObject({ version_no: 1, next_annual_review_due_at: '2027-02-01' });
    expect(v1.subprocessors_snapshot_jsonb.map((x) => x.id)).toEqual([sp.id]);
    const v2 = await run<{ version_no: number; id: string }>(pool, s.owner, P.privacy_dbdef_publish, { ...def, effective_from: '2026-06-01' });
    expect(v2.version_no).toBe(2);
    expect((await refusal(run(pool, s.owner, P.privacy_dbdef_publish, { ...def, pdf_storage_uri: 'https://public.example/x.pdf' }))).status).toBe(422);
    const e = await adminTx(DB, S.tenantId, (c) => c.query(`UPDATE ledger.privacy_database_definitions SET risk_summary_he = 'x' WHERE id = $1`, [v2.id]))
      .then(() => null, (x: { message: string }) => x.message);
    expect(e).toMatch(/APPEND_ONLY/);
    // an ended DPO cannot be named
    const ended = await run<{ id: string }>(pool, s.owner, P.privacy_officer_appoint,
      { full_name: 'ממונה לשעבר', email: 'old-dpo@tenant.example', is_external: true, appointed_at: '2025-01-01' });
    await run(pool, s.owner, P.privacy_officer_end, { officer_id: ended.id, ended_at: '2025-12-31' });
    expect((await refusal(run(pool, s.owner, P.privacy_dbdef_publish, { ...def, dpo_id: ended.id }))).code).toBe('DPO_ENDED');
    // the other tenant's DPO is not usable here
    const liveDpo = (await run<Array<{ id: string; scope: string }>>(pool, ls.ownerRead, P.privacy_officer_list, {})).find((o) => o.scope === 'TENANT')!.id;
    expect((await refusal(run(pool, s.owner, P.privacy_dbdef_publish, { ...def, dpo_id: liveDpo }))).code).toBe('DPO_NOT_FOUND');
  });

  it('#49 minimization review (regulation 2(c)): the scan finds excess PII without a retention duty; sign-off needs a DPO; a signed-off year is closed', async () => {
    await mkCustomer(DB, S, { email: 'inactive@synthetic.example', active: false });
    const m = await run<{ id: string; excess_records_found: number; findings_jsonb: Record<string, { count: number }> }>(
      pool, s.owner, P.privacy_minimization_run, { review_year: 2026 });
    expect(m.findings_jsonb.customers_inactive_with_contact!.count).toBe(1);
    expect(m.excess_records_found).toBeGreaterThanOrEqual(1);
    expect(await run(pool, s.owner, P.privacy_minimization_advance, { review_id: m.id, to_status: 'REMEDIATED' })).toMatchObject({ remediation_status: 'REMEDIATED' });
    expect((await refusal(run(pool, s.owner, P.privacy_minimization_advance, { review_id: m.id, to_status: 'SIGNED_OFF' }))).status).toBe(422);
    const signed = await run<{ remediation_status: string; signed_off_at: string; reviewed_by: string }>(pool, s.owner,
      P.privacy_minimization_advance, { review_id: m.id, to_status: 'SIGNED_OFF', dpo_id: tenantDpo });
    expect(signed).toMatchObject({ remediation_status: 'SIGNED_OFF', reviewed_by: S.ownerId });
    expect((await refusal(run(pool, s.owner, P.privacy_minimization_run, { review_year: 2026 }))).code).toBe('REVIEW_SIGNED_OFF');
  });

  it('#49 sub-processors (regulation 15) and audit cycles (regulation 16): one active row per vendor + purpose; 24 / 18-month cycles; sign-off only with zero critical findings; 60/30/7-day alerts', async () => {
    const reg = { vendor_name: 'סליקה סינתטית', service_purpose_he: 'סליקת אשראי', hosting_country_code: 'IE', dpa_signed_at: '2026-01-01',
      dpa_file_attachment_id: '00000000-0000-7000-8000-000000000002' };
    const sp = await run<{ id: string }>(pool, s.owner, P.privacy_subprocessor_register, reg);
    expect((await refusal(run(pool, s.owner, P.privacy_subprocessor_register, reg))).status).toBe(409);
    expect(await run(pool, s.owner, P.privacy_subprocessor_report, { subprocessor_id: sp.id, received_at: '2026-11-01' }))
      .toMatchObject({ annual_compliance_report_received_at: '2026-11-01' });
    expect((await refusal(run(pool, s.owner, P.privacy_subprocessor_report, { subprocessor_id: sp.id, received_at: '2025-06-01' }))).status).toBe(422);
    await run(pool, s.owner, P.privacy_subprocessor_deactivate, { subprocessor_id: sp.id });
    await run(pool, s.owner, P.privacy_subprocessor_register, reg);   // a new active row is allowed after deactivation

    const y = await jerusalemYear();
    const audit = await run<{ id: string; next_due_at: string }>(pool, s.owner, P.privacy_audit_cycle_record, {
      cycle_kind: 'PERIODIC_AUDIT_24M', auditor_firm_name: 'מבקרים סינתטיים', completed_at: '2026-01-15',
      report_attachment_id: '00000000-0000-7000-8000-000000000003', open_critical_findings: 2,
    });
    expect(audit.next_due_at).toBe('2028-01-15');
    expect((await refusal(run(pool, s.owner, P.privacy_audit_cycle_record, {
      cycle_kind: 'PENETRATION_TEST_18M', auditor_firm_name: 'בודקי חדירה', completed_at: '2026-01-15',
      report_attachment_id: '00000000-0000-7000-8000-000000000004', next_due_at: '2027-08-15',
    }))).status).toBe(422);   // 19 months > 18
    expect((await refusal(run(pool, s.owner, P.privacy_audit_cycle_signoff, { cycle_id: audit.id }))).code).toBe('CRITICAL_FINDINGS_OPEN');
    await run(pool, s.owner, P.privacy_audit_cycle_findings, { cycle_id: audit.id, open_critical_findings: 0 });
    expect(await run<{ remediation_signed_off_at: string | null }>(pool, s.owner, P.privacy_audit_cycle_signoff, { cycle_id: audit.id }))
      .toMatchObject({ remediation_signed_off_at: expect.any(String) });

    // risk assessment due in 5 days -> DUE_7D; penetration test never done -> MISSING; audit due in 2028 -> OK
    const asOf = `${y}-06-10`;
    await run(pool, s.owner, P.privacy_audit_cycle_record, {
      cycle_kind: 'RISK_ASSESSMENT_18M', auditor_firm_name: 'סוקרי סיכונים', completed_at: `${y - 1}-01-15`,
      report_attachment_id: '00000000-0000-7000-8000-000000000005', next_due_at: `${y}-06-15`,
    });
    const alerts = await run<Array<{ cycle_kind: string; alert: string; days_left: number | null }>>(pool, s.ownerRead,
      P.privacy_audit_cycle_alerts, { as_of: asOf });
    const by = Object.fromEntries(alerts.map((a) => [a.cycle_kind, a]));
    expect(by.RISK_ASSESSMENT_18M).toMatchObject({ alert: 'DUE_7D', days_left: 5 });
    expect(by.PENETRATION_TEST_18M).toMatchObject({ alert: 'MISSING' });
    for (const [d, want] of [[`${y}-05-01`, 'DUE_60D'], [`${y}-05-20`, 'DUE_30D'], [`${y}-06-16`, 'OVERDUE']] as const) {
      const a = await run<Array<{ cycle_kind: string; alert: string }>>(pool, s.ownerRead, P.privacy_audit_cycle_alerts, { as_of: d });
      expect(a.find((x) => x.cycle_kind === 'RISK_ASSESSMENT_18M')!.alert, d).toBe(want);
    }
  });

  it('#49 collection notices (section 11): each channel versions from 1; rows are immutable; the overview reports every registry', async () => {
    const n = { is_mandatory_or_voluntary_he: 'מסירת המידע אינה חובה', purpose_and_recipients_he: 'לצורך הזמנות; לא יועבר לצד ג',
      rights_notice_he: 'זכות עיון ותיקון לפי סעיפים 13-14' };
    expect(await run(pool, s.owner, P.privacy_collection_notice_publish, { channel_code: 'B2B_PORTAL', ...n })).toMatchObject({ version_no: 1 });
    expect(await run(pool, s.owner, P.privacy_collection_notice_publish, { channel_code: 'B2B_PORTAL', ...n })).toMatchObject({ version_no: 2 });
    expect(await run(pool, s.owner, P.privacy_collection_notice_publish, { channel_code: 'PAYROLL_FORM', ...n })).toMatchObject({ version_no: 1 });
    const e = await adminTx(DB, S.tenantId, (c) => c.query(`UPDATE ledger.privacy_collection_notices SET rights_notice_he = 'x'`))
      .then(() => null, (x: { message: string }) => x.message);
    expect(e).toMatch(/APPEND_ONLY/);
    const o = await run<Record<string, unknown>>(pool, s.ownerRead, P.privacy_overview, {});
    expect(o).toMatchObject({
      officers_active: 2, database_definition: { version_no: 2, review_overdue: false }, collection_notice_channels: 2,
      minimization_review_this_year: expect.anything(),
    });
    expect((await refusal(run(pool, s.operator, P.privacy_overview, {}))).status).toBe(403);
  });

  // ------------------------------------------------------------------------------------------------ DLP (#47) — last: it opens incidents
  it('#47 #6 DLP: a read over max_rows_per_query / rolling 24h is flagged (dlp_anomaly_flag) and opens a DLP_ANOMALY_BREACH incident; auto_block refuses the read (42501 -> 404)', async () => {
    const sups = [await mkSupplier(DB, S, ids[20]!, accts[5]!), await mkSupplier(DB, S, ids[21]!, accts[6]!), await mkSupplier(DB, S, ids[22]!, accts[7]!)];
    await adminTx(DB, S.tenantId, (c) => c.query(
      `INSERT INTO ledger.dlp_alert_policies (tenant_id, resource_component, dataset_kind, max_rows_per_query, max_rows_rolling_24h, max_pct_of_table_24h)
       VALUES ($1,'GET /v1/suppliers/{id}/bank','SUPPLIERS',1,3,100), ($1,'GET /v1/customers/{id}/identity','CUSTOMERS',1,1,100)`, [S.tenantId]));
    await adminTx(DB, S.tenantId, (c) => c.query(
      `UPDATE ledger.dlp_alert_policies SET auto_block_on_breach = true WHERE tenant_id = $1 AND resource_component = 'GET /v1/customers/{id}/identity'`,
      [S.tenantId]));
    const incidents = async () => Number((await rows<{ n: string }>(DB, S.tenantId,
      `SELECT count(*) n FROM ledger.security_incidents WHERE tenant_id = $1 AND incident_kind = 'DLP_ANOMALY_BREACH'`, [S.tenantId]))[0]!.n);
    const inc0 = await incidents();
    // the bookkeeper already read 1 supplier bank row in #33; 2 more reach the rolling limit (3); the next one breaks it
    await run(pool, s.bookkeeper, P.privacy_read_supplier_bank, { supplier_id: sups[0] });
    await run(pool, s.bookkeeper, P.privacy_read_supplier_bank, { supplier_id: sups[1] });
    expect((await lastLog(S)).dlp_anomaly_flag).toBe(false);
    await run(pool, s.bookkeeper, P.privacy_read_supplier_bank, { supplier_id: sups[2] });
    expect((await lastLog(S)).dlp_anomaly_flag).toBe(true);
    expect(await incidents()).toBe(inc0 + 1);
    const inc = (await rows<{ severity: string; status: string; summary: string; actor_id: string }>(DB, S.tenantId,
      `SELECT severity, status, summary, actor_id FROM ledger.security_incidents WHERE tenant_id = $1 AND incident_kind = 'DLP_ANOMALY_BREACH' ORDER BY opened_at DESC LIMIT 1`,
      [S.tenantId]))[0]!;
    expect(inc).toMatchObject({ severity: 'HIGH', status: 'OPEN', actor_id: S.approverId });
    expect(inc.summary).toMatch(/DLP_ANOMALY_ALERT pii_access_logs/);
    // auto-block: the owner's second identity read in 24 h is refused; nothing is returned and no ALLOW row is written
    const cust = await mkCustomer(DB, S, { vatId: ids[23]! });
    // the owner read one identity in #33; a second read in 24 h breaks max_rows_rolling_24h = 1 -> 42501 -> 404
    const n0 = await logCount(S);
    const inc1 = await incidents();
    const e = await refusal(run(pool, s.owner, P.privacy_read_customer_identity, { customer_id: cust }));
    expect(e.status).toBe(404);
    // the refused request rolls back, then the gateway records it in its own transaction (I3 0251 + gateway wiring):
    // one flagged DENY row and one CRITICAL DLP incident survive; no ALLOW row
    expect(await logCount(S)).toBe(n0 + 1);
    expect(await lastLog(S)).toMatchObject({ outcome: 'DENY', dlp_anomaly_flag: true });
    expect(await incidents()).toBe(inc1 + 1);
    // #6: an open security incident freezes the whole log against the retention purge
    const p = await asPlatform<{ r: { purged: number; skipped: string } }>(DB, S.tenantId, 'il_erp_retention_worker',
      `SELECT ledger.privacy_purge_pii_access_logs($1) r`, [S.tenantId]);
    expect(p.r).toEqual({ purged: 0, skipped: 'OPEN_SECURITY_INCIDENT' });
  });
});
