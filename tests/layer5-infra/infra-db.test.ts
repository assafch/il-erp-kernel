// Layer 5 infrastructure lane — DB tests on PostgreSQL 16 (#29 / #32 + RLS, roles, immutability, lease).
// All fixtures are synthetic: VAT ids are check-digit-valid but invented, hosts are *.synthetic.example.
import crypto from 'node:crypto';
import { Client } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  recordClusterBackupRun,
  startClusterBackupRun,
  tenantResultFromQuarterlyVerification,
} from '../../src/layer5/backup/cluster-backup-recorder.js';
import { verifyWebhookSignature } from '../../src/layer5/webhooks/signature.js';
import { runWebhookWorkerOnce } from '../../src/layer5/webhooks/sender.js';
import {
  createFreshTestDatabase,
  dropTestDatabase,
  expectPgError,
  gatewayDbUrl,
  workerDbUrl,
  inSavepoint,
  mintWebhookToken,
  openSession,
  seedL5Tenant,
  sha256,
  testDecrypt,
  testEncrypt,
  withAdmin,
  withSession,
  type L5Role,
  type L5Tenant,
} from './harness.js';
import { STUB_HOST, STUB_PUBLIC_IP, startTlsStub, type TlsStub } from './tls-stub.js';

const DB = 'l5i_infra';
let A: L5Tenant; // LIVE, solo-owner mode
let B: L5Tenant; // SANDBOX, DUAL mode

const TENANT_TABLES = [
  'backup_verification_tenant_results',
  'tenant_statutory_notices',
  'tenant_accessibility_settings',
  'webhook_endpoints',
  'webhook_endpoint_secrets',
  'webhook_deliveries',
];
const CLUSTER_TABLES = ['kernel_vendor_identity', 'backup_verification_runs'];
const NEW_TABLES = [...CLUSTER_TABLES, ...TENANT_TABLES];
const NEW_FUNCTIONS = [
  '_l5i_actor', 'set_kernel_vendor_identity', 'backup_run_start', 'backup_run_record_tenant_result',
  'backup_run_complete', 'append_tenant_statutory_notice', 'upsert_tenant_accessibility_settings',
  'register_webhook_endpoint', 'mark_webhook_challenge_verified', 'set_webhook_endpoint_active',
  'rotate_webhook_endpoint_secret', 'enqueue_webhook_event', 'webhook_claim_deliveries',
  'webhook_mark_delivered', 'webhook_mark_failed', 'webhook_purge_expired',
];

const SECRET_1 = Buffer.alloc(32, 0x31);
const SECRET_2 = Buffer.alloc(32, 0x32);

/** Tier-3 session with the tenant owner's verified key bound. */
function asOwner<T>(t: L5Tenant, fn: (c: Client) => Promise<T>, role: L5Role = 'il_erp_tier3_post'): Promise<T> {
  return withSession(DB, role, t.tenantId, t.ownerKey, fn);
}
function asRole<T>(role: L5Role, tenantId: string | null, fn: (c: Client) => Promise<T>): Promise<T> {
  return withSession(DB, role, tenantId, null, fn);
}

async function registerEndpoint(t: L5Tenant, url: string, events: string[], secret = SECRET_1): Promise<string> {
  return asOwner(t, async (c) => {
    const tok = await mintWebhookToken(c, t.tenantId, t.ownerId, 'SOLO_OWNER_STEPUP', url, events);
    const r = await c.query<{ id: string }>(
      `SELECT ledger.register_webhook_endpoint($1, $2, $3::text[], $4, $5) AS id`,
      [t.tenantId, url, events, tok, testEncrypt(secret)]
    );
    return r.rows[0]!.id;
  });
}

async function enqueue(tenantId: string, eventType: string, resourceId: string, status: string, eventId?: string): Promise<number> {
  return withAdmin(
    DB,
    async (c) =>
      (await c.query<{ n: number }>(`SELECT ledger.enqueue_webhook_event($1,$2,$3,$4,NULL,$5) AS n`, [
        tenantId, eventType, resourceId, status, eventId ?? null,
      ])).rows[0]!.n,
    { asGuard: true, tenantId }
  );
}

interface Claimed {
  delivery_id: string;
  attempt_count: number;
  endpoint_id: string;
  primary_secret_enc: Buffer;
  secondary_secret_enc: Buffer | null;
}
async function claim(c: Client, batch = 25, lease = 60): Promise<Claimed[]> {
  return (await c.query<Claimed>(`SELECT * FROM ledger.webhook_claim_deliveries($1, $2)`, [batch, lease])).rows;
}

async function deliveryRow(id: string): Promise<Record<string, unknown>> {
  return withAdmin(DB, async (c) => (await c.query(`SELECT * FROM ledger.webhook_deliveries WHERE id = $1`, [id])).rows[0]);
}

/** A valid audit-chain head for the tenant (any live event hash, else the genesis digest). */
async function auditHead(tenantId: string): Promise<Buffer> {
  return withAdmin(DB, async (c) => {
    const r = await c.query<{ h: Buffer }>(`SELECT event_hash AS h FROM ledger.audit_events WHERE tenant_id = $1 LIMIT 1`, [tenantId]);
    return r.rows[0]?.h ?? sha256(`${tenantId}:GENESIS_AUDIT_CHAIN`);
  });
}

describe('Layer 5 infra tables — PostgreSQL 16', () => {
  let stub: TlsStub;

  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedL5Tenant(DB, { env: 'LIVE', vatId: '510000011', legalName: 'חברה סינתטית שכבה 5 א בע"מ', soloOwnerMode: true });
    B = await seedL5Tenant(DB, { env: 'SANDBOX', vatId: '510000029', legalName: 'חברה סינתטית שכבה 5 ב בע"מ', soloOwnerMode: false });
    stub = await startTlsStub();
  }, 180_000);

  afterAll(async () => {
    await stub?.close();
    await dropTestDatabase(DB);
  });

  // ------------------------------------------------------------------ catalog
  describe('catalog', () => {
    it('every new tenant table has ENABLE + FORCE RLS, the p_tenant_iso policy and a TRUNCATE block; cluster tables block TRUNCATE', async () => {
      const rows = await withAdmin(DB, async (c) =>
        (await c.query<{ relname: string; rls: boolean; force: boolean; pol: boolean; trunc: boolean; tenant_col: boolean }>(
          `SELECT c.relname, c.relrowsecurity AS rls, c.relforcerowsecurity AS force,
                  EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid AND p.polname = 'p_tenant_iso') AS pol,
                  EXISTS (SELECT 1 FROM pg_trigger t WHERE t.tgrelid = c.oid AND (t.tgtype & 32) <> 0 AND t.tgenabled = 'A') AS trunc,
                  EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attname = 'tenant_id' AND NOT a.attisdropped) AS tenant_col
             FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'ledger' AND c.relname = ANY ($1)`,
          [NEW_TABLES]
        )).rows
      );
      expect(rows).toHaveLength(NEW_TABLES.length);
      for (const r of rows) {
        expect(r.trunc, r.relname).toBe(true);
        if (TENANT_TABLES.includes(r.relname)) {
          expect({ t: r.relname, rls: r.rls, force: r.force, pol: r.pol, col: r.tenant_col }).toEqual({ t: r.relname, rls: true, force: true, pol: true, col: true });
        } else {
          expect(r.tenant_col, r.relname).toBe(false);
        }
      }
    });

    it('no ledger function is executable by PUBLIC; every new function is SECURITY DEFINER, owned by il_erp_guard, search_path pinned', async () => {
      const pub = await withAdmin(DB, async (c) =>
        (await c.query<{ proname: string }>(
          `SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace,
                  aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a
            WHERE n.nspname = 'ledger' AND a.grantee = 0 AND a.privilege_type = 'EXECUTE'`
        )).rows
      );
      expect(pub.map((r) => r.proname)).toEqual([]);
      const fns = await withAdmin(DB, async (c) =>
        (await c.query<{ proname: string; definer: boolean; owner: string; cfg: string[] | null }>(
          `SELECT p.proname, p.prosecdef AS definer, pg_get_userbyid(p.proowner) AS owner, p.proconfig AS cfg
             FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = 'ledger' AND p.proname = ANY ($1)`,
          [NEW_FUNCTIONS]
        )).rows
      );
      expect(new Set(fns.map((f) => f.proname))).toEqual(new Set(NEW_FUNCTIONS));
      for (const f of fns) {
        expect({ f: f.proname, definer: f.definer, owner: f.owner }).toEqual({ f: f.proname, definer: true, owner: 'il_erp_guard' });
        expect(f.cfg ?? [], f.proname).toContain('search_path=pg_catalog, public, ledger');
      }
    });
  });

  // ------------------------------------------------------------- role matrix
  describe('role matrix', () => {
    const anyPriv = 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER';

    it('il_erp_webhook_worker reaches exactly webhook_endpoints / _secrets / _deliveries among ALL ledger tables (SELECT only)', async () => {
      const rows = await withAdmin(DB, async (c) =>
        (await c.query<{ relname: string; sel: boolean; ins: boolean; upd: boolean; del: boolean }>(
          `SELECT c.relname,
                  has_table_privilege('il_erp_webhook_worker', c.oid, 'SELECT') AS sel,
                  has_table_privilege('il_erp_webhook_worker', c.oid, 'INSERT') AS ins,
                  has_table_privilege('il_erp_webhook_worker', c.oid, 'UPDATE') AS upd,
                  has_table_privilege('il_erp_webhook_worker', c.oid, 'DELETE') AS del
             FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'ledger' AND c.relkind IN ('r','p','v','m')
              AND has_table_privilege('il_erp_webhook_worker', c.oid, $1)
            ORDER BY 1`,
          [anyPriv]
        )).rows
      );
      expect(rows.map((r) => r.relname)).toEqual(['webhook_deliveries', 'webhook_endpoint_secrets', 'webhook_endpoints']);
      for (const r of rows) expect([r.sel, r.ins, r.upd, r.del]).toEqual([true, false, false, false]);
    });

    it('il_erp_backup_verifier reaches only #4/#15 and il_erp_vendor_admin only #1 among the new tables', async () => {
      const reach = async (role: string) =>
        withAdmin(DB, async (c) =>
          (await c.query<{ relname: string }>(
            `SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
              WHERE n.nspname = 'ledger' AND c.relname = ANY ($1) AND has_table_privilege($2, c.oid, $3) ORDER BY 1`,
            [NEW_TABLES, role, anyPriv]
          )).rows.map((r) => r.relname)
        );
      expect(await reach('il_erp_backup_verifier')).toEqual(['backup_verification_runs', 'backup_verification_tenant_results']);
      expect(await reach('il_erp_vendor_admin')).toEqual(['kernel_vendor_identity']);
    });

    it('#11 webhook_endpoint_secrets: no tier, CPA, other worker, verifier or the gateway login has any table or column privilege', async () => {
      const roles = [
        'il_erp_tier1_ro', 'il_erp_tier2_draft', 'il_erp_tier2_issue', 'il_erp_tier3_post', 'il_erp_cpa_auditor',
        'il_erp_shaam_worker', 'il_erp_treasury_worker', 'il_erp_backup_verifier', 'il_erp_vendor_admin',
        'il_erp_sig_verifier', 'il_erp_security_officer', 'il_erp_gateway', 'public',
      ];
      const rows = await withAdmin(DB, async (c) =>
        (await c.query<{ r: string; t: boolean; col: boolean }>(
          `SELECT r, has_table_privilege(r, 'ledger.webhook_endpoint_secrets', $2) AS t,
                  has_any_column_privilege(r, 'ledger.webhook_endpoint_secrets', 'SELECT,INSERT,UPDATE,REFERENCES') AS col
             FROM unnest($1::text[]) r`,
          [roles, anyPriv]
        )).rows
      );
      for (const row of rows) expect({ r: row.r, t: row.t, col: row.col }).toEqual({ r: row.r, t: false, col: false });
      // runtime: a bound tier-3 owner cannot read secrets; the CPA cannot read endpoints or deliveries at all
      await expectPgError(asOwner(A, (c) => c.query(`SELECT * FROM ledger.webhook_endpoint_secrets`)), { code: '42501' });
      await expectPgError(asRole('il_erp_cpa_auditor', A.tenantId, (c) => c.query(`SELECT * FROM ledger.webhook_endpoints`)), { code: '42501' });
      await expectPgError(asRole('il_erp_cpa_auditor', A.tenantId, (c) => c.query(`SELECT * FROM ledger.webhook_deliveries`)), { code: '42501' });
    });

    it('no role writes a new table directly: tier-3, worker, verifier and vendor admin get 42501 on raw DML', async () => {
      await expectPgError(asOwner(A, (c) => c.query(
        `INSERT INTO ledger.tenant_statutory_notices (tenant_id, notice_kind, sent_date, registered_mail_ref, location_desc, recorded_by)
         VALUES ($1, 'S25_A_PRIMARY', current_date, 'RR000000000IL', 'synthetic', $2)`, [A.tenantId, A.ownerId])), { code: '42501' });
      await expectPgError(asRole('il_erp_webhook_worker', A.tenantId, (c) => c.query(`UPDATE ledger.webhook_deliveries SET status = 'DELIVERED'`)), { code: '42501' });
      await expectPgError(asRole('il_erp_backup_verifier', null, (c) => c.query(`UPDATE ledger.backup_verification_runs SET status = 'VERIFIED'`)), { code: '42501' });
      await expectPgError(asRole('il_erp_vendor_admin', null, (c) => c.query(`DELETE FROM ledger.kernel_vendor_identity`)), { code: '42501' });
      // superuser without the guard role is still refused by ENABLE ALWAYS guard triggers
      await expectPgError(withAdmin(DB, (c) => c.query(
        `INSERT INTO ledger.kernel_vendor_identity (id, software_name, software_name_131, vendor_vat_id, vendor_name, vendor_name_131)
         VALUES (true, 'X', 'X', '510000037', 'X', 'X')`)), { msg: /L5I_GUARDED_WRITE/ });
    });
  });

  // ------------------------------------------------------- #1 vendor identity
  describe('#1 kernel_vendor_identity', () => {
    it('single global row, upserted only through set_kernel_vendor_identity by il_erp_vendor_admin; never deleted', async () => {
      await asRole('il_erp_vendor_admin', null, (c) =>
        c.query(`SELECT ledger.set_kernel_vendor_identity('Synthetic Kernel', 'SYNKERNEL', '510000037', 'ספק סינתטי בע"מ', 'SYNVENDOR')`));
      await asRole('il_erp_vendor_admin', null, (c) =>
        c.query(`SELECT ledger.set_kernel_vendor_identity('Synthetic Kernel 2', 'SYNKERNEL2', '510000037', 'ספק סינתטי בע"מ', 'SYNVENDOR', 's3://synthetic-bucket/ita-cert.pdf')`));
      const rows = await asRole('il_erp_tier1_ro', A.tenantId, async (c) => (await c.query(`SELECT * FROM ledger.kernel_vendor_identity`)).rows);
      expect(rows).toHaveLength(1);
      expect(rows[0]).toMatchObject({ id: true, software_name: 'Synthetic Kernel 2' });
      await expectPgError(asRole('il_erp_vendor_admin', null, (c) =>
        c.query(`SELECT ledger.set_kernel_vendor_identity('X', 'X', '123456789', 'X', 'X')`)), { code: '23514' }); // bad check digit
      await expectPgError(asRole('il_erp_tier3_post', A.tenantId, (c) =>
        c.query(`SELECT ledger.set_kernel_vendor_identity('X', 'X', '510000037', 'X', 'X')`)), { code: '42501' });
      await expectPgError(withAdmin(DB, (c) => c.query(`DELETE FROM ledger.kernel_vendor_identity`), { asGuard: true }), { msg: /L5I_NO_DELETE/ });
      await expectPgError(withAdmin(DB, (c) => c.query(
        `INSERT INTO ledger.kernel_vendor_identity (id, software_name, software_name_131, vendor_vat_id, vendor_name, vendor_name_131)
         VALUES (false, 'X', 'X', '510000037', 'X', 'X')`), { asGuard: true }), { code: '23514' });
    });
  });

  // ------------------------------------------------------------ #32 backups
  describe('#32 backup verification (#4 runs + #15 per-tenant results)', () => {
    const run = {
      clusterId: 'l5i-synthetic-cluster',
      backupKind: 'QUARTERLY_PRIMARY_SECONDARY' as const,
      quarterCode: '2026-Q4',
      primaryRegion: 'il-central-1',
      secondaryRegion: 'me-west1',
      verifierServiceId: 'l5i-synthetic-verifier',
    };
    const completion = {
      artifactSha256: sha256('synthetic-artifact'),
      wormManifestSha256: sha256('synthetic-worm-manifest'),
      backupStorageUri: 's3://synthetic-bucket/l5i/run',
      restoreVerified: true,
    };
    let verifiedRunId = '';

    it('#32 the quarterly verifier result feeds a cluster run: one #15 row per tenant, run sealed VERIFIED', async () => {
      const counts = { documents: 0, journal_entries: 0, audit_events: 3 };
      const resA = tenantResultFromQuarterlyVerification(A.tenantId, {
        rowCounts: counts, restoredRowCounts: counts, auditChainHeadHashHex: (await auditHead(A.tenantId)).toString('hex'),
      } as never);
      const resB = tenantResultFromQuarterlyVerification(B.tenantId, {
        rowCounts: counts, restoredRowCounts: counts, auditChainHeadHashHex: (await auditHead(B.tenantId)).toString('hex'),
      } as never);
      expect([resA.verifiedOk, resB.verifiedOk]).toEqual([true, true]);
      const out = await asRole('il_erp_backup_verifier', null, (c) => recordClusterBackupRun(c, run, [resA, resB], completion));
      expect(out.status).toBe('VERIFIED');
      verifiedRunId = out.runId;
      const r = await asRole('il_erp_backup_verifier', null, async (c) =>
        (await c.query(`SELECT status, completed_at, restore_verified FROM ledger.backup_verification_runs WHERE id = $1`, [out.runId])).rows[0]);
      expect(r).toMatchObject({ status: 'VERIFIED', restore_verified: true });
      // RLS on #15: each tenant (and its CPA) sees only its own row
      for (const t of [A, B]) {
        const seen = await asRole('il_erp_cpa_auditor', t.tenantId, async (c) =>
          (await c.query<{ tenant_id: string }>(`SELECT tenant_id FROM ledger.backup_verification_tenant_results`)).rows);
        expect(seen.map((x) => x.tenant_id)).toEqual([t.tenantId]);
      }
    });

    it('#32 a VERIFIED run is sealed: no UPDATE / DELETE even by il_erp_guard, no more tenant results, no re-completion', async () => {
      await expectPgError(withAdmin(DB, (c) => c.query(`UPDATE ledger.backup_verification_runs SET backup_storage_uri = 's3://x' WHERE id = $1`, [verifiedRunId]), { asGuard: true }), { msg: /L5I_BACKUP_RUN_SEALED/ });
      await expectPgError(withAdmin(DB, (c) => c.query(`DELETE FROM ledger.backup_verification_runs WHERE id = $1`, [verifiedRunId]), { asGuard: true }), { msg: /L5I_BACKUP_RUN_IMMUTABLE/ });
      await expectPgError(withAdmin(DB, (c) => c.query(`UPDATE ledger.backup_verification_runs SET status = 'FAILED' WHERE id = $1`, [verifiedRunId])), { msg: /L5I_BACKUP_RUN_SEALED|L5I_GUARDED_WRITE/ });
      await expectPgError(asRole('il_erp_backup_verifier', null, (c) =>
        c.query(`SELECT ledger.backup_run_record_tenant_result($1, $2, '{"documents":0}'::jsonb, $3, NULL, NULL, false)`,
          [verifiedRunId, A.tenantId, sha256('x')])), { msg: /L5I_BACKUP_RUN_SEALED/ });
      await expectPgError(asRole('il_erp_backup_verifier', null, (c) =>
        c.query(`SELECT ledger.backup_run_complete($1, 'FAILED', NULL, NULL, NULL, false)`, [verifiedRunId])), { msg: /L5I_BACKUP_RUN_SEALED/ });
      // #15 rows are append-only
      await expectPgError(withAdmin(DB, (c) => c.query(`UPDATE ledger.backup_verification_tenant_results SET verified_ok = false`), { asGuard: true }), { msg: /L5I_APPEND_ONLY/ });
      await expectPgError(withAdmin(DB, (c) => c.query(`DELETE FROM ledger.backup_verification_tenant_results`), { asGuard: true }), { msg: /L5I_APPEND_ONLY/ });
    });

    it('#32 an audit head not in the live chain, a count mismatch, or zero results can never seal VERIFIED', async () => {
      // forged head with verified_ok = true is refused outright
      await expectPgError(asRole('il_erp_backup_verifier', null, async (c) => {
        const id = await startClusterBackupRun(c, { ...run, backupKind: 'ON_DEMAND', quarterCode: null });
        await c.query(`SELECT ledger.backup_run_record_tenant_result($1, $2, '{"documents":1}'::jsonb, $3, NULL, NULL, true)`,
          [id, A.tenantId, sha256('forged-head')]);
      }), { msg: /L5I_BACKUP_AUDIT_HEAD_UNKNOWN/ });
      // count mismatch -> the adapter records verified_ok=false and the run completes FAILED
      const bad = tenantResultFromQuarterlyVerification(A.tenantId, {
        rowCounts: { documents: 5 }, restoredRowCounts: { documents: 4 }, auditChainHeadHashHex: (await auditHead(A.tenantId)).toString('hex'),
      } as never);
      expect(bad.verifiedOk).toBe(false);
      const failed = await asRole('il_erp_backup_verifier', null, (c) => recordClusterBackupRun(c, { ...run, quarterCode: '2026-Q3' }, [bad], completion));
      expect(failed.status).toBe('FAILED');
      // forcing VERIFIED over a failed tenant result, or with no results at all, is refused
      await expectPgError(asRole('il_erp_backup_verifier', null, async (c) => {
        const id = await startClusterBackupRun(c, { ...run, backupKind: 'ON_DEMAND', quarterCode: null });
        await c.query(`SELECT ledger.backup_run_record_tenant_result($1, $2, '{"documents":4}'::jsonb, $3, NULL, NULL, false)`,
          [id, A.tenantId, sha256('x')]);
        await c.query(`SELECT ledger.backup_run_complete($1, 'VERIFIED', $2, $3, 's3://x', true)`, [id, sha256('a'), sha256('b')]);
      }), { msg: /L5I_BACKUP_NOT_VERIFIABLE/ });
      await expectPgError(asRole('il_erp_backup_verifier', null, async (c) => {
        const id = await startClusterBackupRun(c, { ...run, backupKind: 'ON_DEMAND', quarterCode: null });
        await c.query(`SELECT ledger.backup_run_complete($1, 'VERIFIED', $2, $3, 's3://x', true)`, [id, sha256('a'), sha256('b')]);
      }), { msg: /L5I_BACKUP_NOT_VERIFIABLE/ });
    });

    it('#32 both sites must be distinct Israeli regions; quarterly kinds need a quarter code; drills need documents + journal_entries', async () => {
      for (const [p, s] of [['il-central-1', 'il-central-1'], ['il-central-1', 'eu-west-1'], ['us-east-1', 'me-west1']]) {
        await expectPgError(asRole('il_erp_backup_verifier', null, (c) =>
          startClusterBackupRun(c, { ...run, primaryRegion: p!, secondaryRegion: s! })), { code: '23514' });
      }
      await expectPgError(asRole('il_erp_backup_verifier', null, (c) => startClusterBackupRun(c, { ...run, quarterCode: null })), { code: '23514' });
      await expectPgError(asRole('il_erp_backup_verifier', null, async (c) => {
        const id = await startClusterBackupRun(c, { ...run, backupKind: 'RESTORE_DRILL', quarterCode: null });
        await c.query(`SELECT ledger.backup_run_record_tenant_result($1, $2, '{"documents":1}'::jsonb, $3, NULL, NULL, false)`, [id, A.tenantId, sha256('x')]);
      }), { msg: /L5I_BACKUP_DRILL_EVIDENCE/ });
      await expectPgError(asRole('il_erp_tier3_post', A.tenantId, (c) => startClusterBackupRun(c, run)), { code: '42501' });
      // spec #32: tier-3 writing status='VERIFIED' directly
      await expectPgError(asOwner(A, (c) => c.query(
        `INSERT INTO ledger.backup_verification_runs (cluster_id, backup_kind, primary_region, secondary_region, status, verifier_service_id,
           artifact_sha256, worm_manifest_sha256, completed_at)
         VALUES ('x', 'ON_DEMAND', 'il-central-1', 'me-west1', 'VERIFIED', 'x', $1, $1, now())`, [sha256('x')])), { code: '42501' });
    });
  });

  // ------------------------------------------------------ #16 statutory notices
  describe('#16 tenant_statutory_notices', () => {
    it('append-only, verified actor required, no future dates, invisible across tenants', async () => {
      const id = await asOwner(A, async (c) =>
        (await c.query<{ id: string }>(
          `SELECT ledger.append_tenant_statutory_notice($1, 'S25_A_PRIMARY', current_date - 3, 'RR000000001IL', 'שרת סינתטי, אזור il-central-1') AS id`,
          [A.tenantId])).rows[0]!.id);
      expect(id).toMatch(/^[0-9a-f-]{36}$/);
      await expectPgError(asOwner(A, (c) =>
        c.query(`SELECT ledger.append_tenant_statutory_notice($1, 'S25_A_PRIMARY', current_date + 2, 'RR000000002IL', 'x')`, [A.tenantId])),
        { msg: /L5I_NOTICE_FUTURE_DATE/ });
      // unbound tier-3 session: no verified actor
      await expectPgError(asRole('il_erp_tier3_post', A.tenantId, (c) =>
        c.query(`SELECT ledger.append_tenant_statutory_notice($1, 'S25_A_PRIMARY', current_date, 'RR000000003IL', 'x')`, [A.tenantId])),
        { code: '42501' });
      // B's owner cannot write into A
      await expectPgError(asOwner(B, (c) =>
        c.query(`SELECT ledger.append_tenant_statutory_notice($1, 'S25_A_PRIMARY', current_date, 'RR000000004IL', 'x')`, [A.tenantId])));
      await expectPgError(withAdmin(DB, (c) => c.query(`UPDATE ledger.tenant_statutory_notices SET location_desc = 'y' WHERE id = $1`, [id]), { asGuard: true }), { msg: /L5I_APPEND_ONLY/ });
      await expectPgError(withAdmin(DB, (c) => c.query(`DELETE FROM ledger.tenant_statutory_notices WHERE id = $1`, [id]), { asGuard: true }), { msg: /L5I_APPEND_ONLY/ });
      const seenA = await asRole('il_erp_cpa_auditor', A.tenantId, async (c) => (await c.query(`SELECT id FROM ledger.tenant_statutory_notices`)).rows);
      const seenB = await asRole('il_erp_tier1_ro', B.tenantId, async (c) => (await c.query(`SELECT id FROM ledger.tenant_statutory_notices`)).rows);
      expect(seenA.map((r) => r.id)).toEqual([id]);
      expect(seenB).toEqual([]);
      const audit = await withAdmin(DB, async (c) =>
        (await c.query(`SELECT 1 FROM ledger.audit_events WHERE tenant_id = $1 AND event_type = 'STATUTORY_NOTICE_RECORDED'`, [A.tenantId])).rowCount);
      expect(audit).toBe(1);
    });
  });

  // -------------------------------------------------- #19 accessibility settings
  describe('#19 tenant_accessibility_settings', () => {
    const upsert = (t: L5Tenant, name: string, phone = '+972 3 000 0000', email = 'a11y@synthetic.example') =>
      asOwner(t, (c) => c.query(
        `SELECT ledger.upsert_tenant_accessibility_settings($1, $2, $3, $4, current_date, NULL, 'הצהרת נגישות סינתטית', 'לוגו סינתטי')`,
        [t.tenantId, name, phone, email]));

    it('one row per tenant (upsert), format CHECKs, guarded writes, RLS isolation', async () => {
      await upsert(A, 'רכזת סינתטית');
      await upsert(A, 'רכז סינתטי');
      await upsert(B, 'רכז ב סינתטי');
      const rowsA = await asRole('il_erp_tier1_ro', A.tenantId, async (c) => (await c.query(`SELECT tenant_id, coordinator_name, tested_assistive_tech FROM ledger.tenant_accessibility_settings`)).rows);
      expect(rowsA).toEqual([{ tenant_id: A.tenantId, coordinator_name: 'רכז סינתטי', tested_assistive_tech: ['NVDA', 'JAWS', 'VoiceOver', 'TalkBack'] }]);
      await expectPgError(upsert(A, 'x', 'not-a-phone'), { code: '23514' });
      await expectPgError(upsert(A, 'x', '+972 3 000 0000', 'no-at-sign'), { code: '23514' });
      await expectPgError(withAdmin(DB, (c) => c.query(`DELETE FROM ledger.tenant_accessibility_settings`), { asGuard: true }), { msg: /L5I_NO_DELETE/ });
      await expectPgError(asOwner(A, (c) => c.query(`UPDATE ledger.tenant_accessibility_settings SET coordinator_name = 'y'`)), { code: '42501' });
    });
  });

  // --------------------------------------------------------- #29 webhooks
  describe('#29 webhook endpoints, secrets and outbox', () => {
    const EVENTS = ['document.finalized', 'document.draft_created'];
    const LEASE_URL = `https://${STUB_HOST}/lease`;
    let leaseEndpoint = '';

    it('URL CHECK rejects http, explicit ports, userinfo, IP literals and local names (even with a valid approval)', async () => {
      const bad = [
        'http://hooks.synthetic.example/x',
        `https://${STUB_HOST}:8443/x`,
        `https://${STUB_HOST}:443/x`,
        `https://user@${STUB_HOST}/x`,
        `https://user:pw@${STUB_HOST}/x`,
        'https://169.254.169.254/latest/meta-data',
        'https://10.0.0.1/x',
        'https://metadata.synthetic.internal/x',
        'https://printer.local/x',
        'https://localhost/x',
        'https://[::1]/x',
      ];
      await asOwner(A, async (c) => {
        for (const url of bad) {
          const tok = await mintWebhookToken(c, A.tenantId, A.ownerId, 'SOLO_OWNER_STEPUP', url, EVENTS);
          await expectPgError(
            inSavepoint(c, () => c.query(`SELECT ledger.register_webhook_endpoint($1, $2, $3::text[], $4, $5)`,
              [A.tenantId, url, EVENTS, tok, testEncrypt(SECRET_1)])),
            { code: '23514' }
          );
        }
      });
    });

    it('#29 registration needs an approval bound to the exact URL + events; tokens are single-use; DUAL tenants cannot use the solo step-up', async () => {
      leaseEndpoint = await registerEndpoint(A, LEASE_URL, EVENTS);
      const ep = await asRole('il_erp_tier1_ro', A.tenantId, async (c) =>
        (await c.query(`SELECT is_active, subscribed_events, environment FROM ledger.webhook_endpoints WHERE id = $1`, [leaseEndpoint])).rows[0]);
      expect(ep).toEqual({ is_active: false, subscribed_events: ['document.draft_created', 'document.finalized'], environment: 'LIVE' });

      await asOwner(A, async (c) => {
        const tok = await mintWebhookToken(c, A.tenantId, A.ownerId, 'SOLO_OWNER_STEPUP', `https://${STUB_HOST}/one`, EVENTS);
        // approval was for /one, request is for /two
        await expectPgError(inSavepoint(c, () => c.query(`SELECT ledger.register_webhook_endpoint($1, $2, $3::text[], $4, $5)`,
          [A.tenantId, `https://${STUB_HOST}/two`, EVENTS, tok, testEncrypt(SECRET_1)])), { msg: /L5I_WEBHOOK_TOKEN_PAYLOAD_MISMATCH/ });
        // approval was for 2 events, request adds a third
        await expectPgError(inSavepoint(c, () => c.query(`SELECT ledger.register_webhook_endpoint($1, $2, $3::text[], $4, $5)`,
          [A.tenantId, `https://${STUB_HOST}/one`, [...EVENTS, 'document.updated'], tok, testEncrypt(SECRET_1)])), { msg: /L5I_WEBHOOK_TOKEN_PAYLOAD_MISMATCH/ });
        await inSavepoint(c, () => c.query(`SELECT ledger.register_webhook_endpoint($1, $2, $3::text[], $4, $5)`,
          [A.tenantId, `https://${STUB_HOST}/one`, EVENTS, tok, testEncrypt(SECRET_1)]));
        await expectPgError(inSavepoint(c, () => c.query(`SELECT ledger.register_webhook_endpoint($1, $2, $3::text[], $4, $5)`,
          [A.tenantId, `https://${STUB_HOST}/one`, EVENTS, tok, testEncrypt(SECRET_1)])), { msg: /R3_TOKEN_REPLAY/ });
        // a token id of another tenant is "not found" here
        await expectPgError(inSavepoint(c, () => c.query(`SELECT ledger.register_webhook_endpoint($1, $2, $3::text[], $4, $5)`,
          [A.tenantId, `https://${STUB_HOST}/one`, EVENTS, crypto.randomUUID(), testEncrypt(SECRET_1)])), { msg: /L5I_WEBHOOK_TOKEN_REQUIRED/ });
      });
      // unbound session: no actor
      await expectPgError(asRole('il_erp_tier3_post', A.tenantId, (c) => c.query(`SELECT ledger.register_webhook_endpoint($1, $2, $3::text[], $4, $5)`,
        [A.tenantId, `https://${STUB_HOST}/x`, EVENTS, crypto.randomUUID(), testEncrypt(SECRET_1)])), { code: '42501' });
      // DUAL tenant: the solo step-up is refused (DUAL registration needs MANAGE_WEBHOOK from the core lane)
      await expectPgError(registerEndpoint(B, `https://${STUB_HOST}/b`, EVENTS), { msg: /R3_SOLO_STEPUP_DENIED/ });
      // URL / events of an endpoint never change
      await expectPgError(withAdmin(DB, (c) => c.query(`UPDATE ledger.webhook_endpoints SET endpoint_url = 'https://evil.synthetic.example/x' WHERE id = $1`, [leaseEndpoint]), { asGuard: true }), { msg: /L5I_WEBHOOK_ENDPOINT_IMMUTABLE/ });
      const audit = await withAdmin(DB, async (c) =>
        (await c.query(`SELECT 1 FROM ledger.audit_events WHERE tenant_id = $1 AND event_type = 'WEBHOOK_ENDPOINT_REGISTERED'`, [A.tenantId])).rowCount);
      expect(audit).toBe(2);
    });

    it('#29 RLS on webhook_endpoints / webhook_endpoint_secrets: direct reads never cross tenants', async () => {
      const count = (role: L5Role, tenantId: string, table: string) =>
        asRole(role, tenantId, async (c) => Number((await c.query(`SELECT count(*) AS n FROM ledger.${table}`)).rows[0].n));
      expect(await count('il_erp_tier1_ro', A.tenantId, 'webhook_endpoints')).toBeGreaterThan(0);
      expect(await count('il_erp_tier1_ro', B.tenantId, 'webhook_endpoints')).toBe(0);
      for (const table of ['webhook_endpoints', 'webhook_endpoint_secrets']) {
        expect(await count('il_erp_webhook_worker', A.tenantId, table), table).toBeGreaterThan(0);
        expect(await count('il_erp_webhook_worker', B.tenantId, table), table).toBe(0);
      }
      // tier-3 owner of B cannot even target A's endpoint by id
      const n = await asOwner(B, async (c) => (await c.query(`SELECT 1 FROM ledger.webhook_endpoints WHERE id = $1`, [leaseEndpoint])).rowCount);
      expect(n).toBe(0);
    });

    it('#29 composite FKs stop cross-tenant injection; the thin-DTO CHECK refuses PII-bearing payloads', async () => {
      // B-tenant secrets / deliveries pointing at A's endpoint
      await expectPgError(withAdmin(DB, (c) => c.query(
        `INSERT INTO ledger.webhook_endpoint_secrets (tenant_id, environment, endpoint_id, kms_key_version, primary_secret_enc)
         VALUES ($1, 'SANDBOX', $2, 1, $3)`, [B.tenantId, leaseEndpoint, testEncrypt(SECRET_1)]), { asGuard: true, tenantId: B.tenantId }), { code: '23503' });
      const ev = crypto.randomUUID();
      const dto = { event_id: ev, type: 'document.finalized', resource_id: crypto.randomUUID(), status: 'FINALIZED', occurred_at: '2026-12-01T00:00:00.000000Z' };
      await expectPgError(withAdmin(DB, (c) => c.query(
        `INSERT INTO ledger.webhook_deliveries (tenant_id, environment, endpoint_id, event_id, event_type, payload_jsonb)
         VALUES ($1, 'SANDBOX', $2, $3, 'document.finalized', $4)`, [B.tenantId, leaseEndpoint, ev, dto]), { asGuard: true }), { code: '23503' });
      // same tenant but the wrong environment is also refused
      await expectPgError(withAdmin(DB, (c) => c.query(
        `INSERT INTO ledger.webhook_deliveries (tenant_id, environment, endpoint_id, event_id, event_type, payload_jsonb)
         VALUES ($1, 'SANDBOX', $2, $3, 'document.finalized', $4)`, [A.tenantId, leaseEndpoint, ev, dto]), { asGuard: true }), { code: '23503' });
      for (const payload of [
        { ...dto, customer_name: 'Synthetic Person' },
        { ...dto, status: 'finalized' },
        { ...dto, event_id: crypto.randomUUID() },
        { event_id: ev, type: 'document.finalized', status: 'FINALIZED', occurred_at: dto.occurred_at },
      ]) {
        await expectPgError(withAdmin(DB, (c) => c.query(
          `INSERT INTO ledger.webhook_deliveries (tenant_id, environment, endpoint_id, event_id, event_type, payload_jsonb)
           VALUES ($1, 'LIVE', $2, $3, 'document.finalized', $4)`, [A.tenantId, leaseEndpoint, ev, payload]), { asGuard: true }), { code: '23514' });
      }
      await expectPgError(enqueue(A.tenantId, 'customer.created', crypto.randomUUID(), 'NEW'), { msg: /L5I_WEBHOOK_EVENT_UNKNOWN/ });
      await expectPgError(enqueue(A.tenantId, 'document.finalized', crypto.randomUUID(), 'Some Name'), { msg: /L5I_WEBHOOK_DTO_INVALID/ });
      // enqueue for tenant A under tenant B's context is refused
      await expectPgError(withAdmin(DB, (c) => c.query(`SELECT ledger.enqueue_webhook_event($1, 'document.finalized', $2, 'FINALIZED')`,
        [A.tenantId, crypto.randomUUID()]), { asGuard: true, tenantId: B.tenantId }));
      // only the guard may enqueue
      await expectPgError(asOwner(A, (c) => c.query(`SELECT ledger.enqueue_webhook_event($1, 'document.finalized', $2, 'FINALIZED')`,
        [A.tenantId, crypto.randomUUID()])), { code: '42501' });
    });

    it('#29 enqueue reaches only active, subscribed endpoints; activation needs the challenge; enqueue is idempotent per event_id', async () => {
      expect(await enqueue(A.tenantId, 'document.finalized', crypto.randomUUID(), 'FINALIZED')).toBe(0); // inactive
      await expectPgError(asOwner(A, (c) => c.query(`SELECT ledger.set_webhook_endpoint_active($1, $2, true)`, [A.tenantId, leaseEndpoint])), { msg: /L5I_WEBHOOK_CHALLENGE_PENDING/ });
      await expectPgError(asOwner(A, (c) => c.query(`SELECT ledger.mark_webhook_challenge_verified($1, $2)`, [A.tenantId, leaseEndpoint])), { code: '42501' });
      await asRole('il_erp_webhook_worker', null, (c) => c.query(`SELECT ledger.mark_webhook_challenge_verified($1, $2)`, [A.tenantId, leaseEndpoint]));
      // the "/one" endpoint stays inactive and must receive nothing
      await asOwner(A, (c) => c.query(`SELECT ledger.set_webhook_endpoint_active($1, $2, true)`, [A.tenantId, leaseEndpoint]));
      expect(await enqueue(A.tenantId, 'document.updated', crypto.randomUUID(), 'UPDATED')).toBe(0); // not subscribed
      const ev = crypto.randomUUID();
      expect(await enqueue(A.tenantId, 'document.finalized', crypto.randomUUID(), 'FINALIZED', ev)).toBe(1);
      expect(await enqueue(A.tenantId, 'document.finalized', crypto.randomUUID(), 'FINALIZED', ev)).toBe(0); // same event id
      const seen = await asRole('il_erp_tier1_ro', B.tenantId, async (c) => (await c.query(`SELECT id FROM ledger.webhook_deliveries`)).rowCount);
      expect(seen).toBe(0); // RLS: B sees none of A's deliveries
    });

    it('#29 lease safety: two concurrent claimers get disjoint rows (SKIP LOCKED)', async () => {
      for (let i = 0; i < 5; i++) await enqueue(A.tenantId, 'document.draft_created', crypto.randomUUID(), 'DRAFT');
      const c1 = await openSession(DB, 'il_erp_webhook_worker', null);
      const c2 = await openSession(DB, 'il_erp_webhook_worker', null);
      try {
        const r1 = await claim(c1, 3);
        const r2 = await claim(c2, 50);
        await c1.query('COMMIT');
        await c2.query('COMMIT');
        const ids1 = r1.map((r) => r.delivery_id);
        const ids2 = r2.map((r) => r.delivery_id);
        expect(ids1).toHaveLength(3);
        expect(ids2).toHaveLength(3); // 6 queued in total
        expect(ids1.filter((id) => ids2.includes(id))).toEqual([]);
        for (const r of [...r1, ...r2]) expect(r.attempt_count).toBe(1);
      } finally {
        await c1.end();
        await c2.end();
      }
      // nothing left to claim while the leases are live
      expect(await asRole('il_erp_webhook_worker', null, (c) => claim(c))).toEqual([]);
    });

    it('#29 fencing: after a lease expires and is re-claimed, the stale holder cannot mark it; backoff and terminal rows', async () => {
      const leased = await withAdmin(DB, async (c) =>
        (await c.query<{ id: string }>(`SELECT id FROM ledger.webhook_deliveries WHERE endpoint_id = $1 AND status = 'PROCESSING' ORDER BY id`, [leaseEndpoint])).rows.map((r) => r.id));
      expect(leased).toHaveLength(6);
      const [d1, d2, ...rest] = leased as [string, string, ...string[]];
      // lease of d1 runs out (simulated clock)
      await withAdmin(DB, (c) => c.query(`UPDATE ledger.webhook_deliveries SET locked_until = now() - INTERVAL '1 second' WHERE id = $1`, [d1]), { asGuard: true });
      const again = await asRole('il_erp_webhook_worker', null, (c) => claim(c));
      expect(again.map((r) => [r.delivery_id, r.attempt_count])).toEqual([[d1, 2]]);
      await expectPgError(asRole('il_erp_webhook_worker', null, (c) => c.query(`SELECT ledger.webhook_mark_delivered($1, 1::smallint, 200)`, [d1])), { msg: /L5I_WEBHOOK_LEASE_LOST/ });
      await expectPgError(asRole('il_erp_webhook_worker', null, (c) => c.query(`SELECT ledger.webhook_mark_failed($1, 1::smallint, 500, 'x')`, [d1])), { msg: /L5I_WEBHOOK_LEASE_LOST/ });
      await expectPgError(asRole('il_erp_webhook_worker', null, (c) => c.query(`SELECT ledger.webhook_mark_delivered($1, 2::smallint, 500)`, [d1])), { msg: /L5I_WEBHOOK_NOT_2XX/ });
      // the current holder fails it: RETRYING with backoff 30 s * 2^(2-1) = 60 s
      const s = await asRole('il_erp_webhook_worker', null, async (c) =>
        (await c.query<{ s: string }>(`SELECT ledger.webhook_mark_failed($1, 2::smallint, 503, $2) AS s`, [d1, 'HTTP_503\nsecret=abc'])).rows[0]!.s);
      expect(s).toBe('RETRYING');
      const row = await withAdmin(DB, async (c) =>
        (await c.query<{ secs: number; last_error: string; status: string }>(
          `SELECT EXTRACT(EPOCH FROM next_attempt_at - now())::float AS secs, last_error, status FROM ledger.webhook_deliveries WHERE id = $1`, [d1])).rows[0]!);
      expect(row.status).toBe('RETRYING');
      expect(row.secs).toBeGreaterThan(50);
      expect(row.secs).toBeLessThan(70);
      expect(row.last_error).not.toMatch(/\n/);
      expect(await asRole('il_erp_webhook_worker', null, (c) => claim(c))).toEqual([]); // not due yet
      // d2 delivered; a delivered row is terminal even for il_erp_guard
      await asRole('il_erp_webhook_worker', null, (c) => c.query(`SELECT ledger.webhook_mark_delivered($1, 1::smallint, 204)`, [d2]));
      expect(await deliveryRow(d2)).toMatchObject({ status: 'DELIVERED', last_http_status: 204, locked_until: null });
      await expectPgError(withAdmin(DB, (c) => c.query(`UPDATE ledger.webhook_deliveries SET status = 'PENDING', delivered_at = NULL WHERE id = $1`, [d2]), { asGuard: true }), { msg: /L5I_WEBHOOK_DELIVERY_TERMINAL/ });
      await expectPgError(asRole('il_erp_webhook_worker', null, (c) => c.query(`SELECT ledger.webhook_mark_delivered($1, 1::smallint, 200)`, [d2])), { msg: /L5I_WEBHOOK_LEASE_LOST/ });
      // payload / attempt counter can never be rewritten
      await expectPgError(withAdmin(DB, (c) => c.query(`UPDATE ledger.webhook_deliveries SET attempt_count = 0 WHERE id = $1`, [rest[0]]), { asGuard: true }), { msg: /L5I_WEBHOOK_DELIVERY_IDENTITY/ });
      for (const id of rest) await asRole('il_erp_webhook_worker', null, (c) => c.query(`SELECT ledger.webhook_mark_delivered($1, 1::smallint, 200)`, [id]));
    });

    it('#29 DEAD_LETTER after max attempts, incl. a lease that expires on the last attempt', async () => {
      const mk = async () => {
        const ev = crypto.randomUUID();
        return withAdmin(DB, async (c) =>
          (await c.query<{ id: string }>(
            `INSERT INTO ledger.webhook_deliveries (tenant_id, environment, endpoint_id, event_id, event_type, payload_jsonb, max_attempts)
             VALUES ($1, 'LIVE', $2, $3, 'document.finalized', $4, 1) RETURNING id`,
            [A.tenantId, leaseEndpoint, ev, { event_id: ev, type: 'document.finalized', resource_id: crypto.randomUUID(), status: 'FINALIZED', occurred_at: '2026-12-01T00:00:00.000000Z' }]
          )).rows[0]!.id, { asGuard: true });
      };
      const x = await mk();
      const y = await mk();
      const got = await asRole('il_erp_webhook_worker', null, (c) => claim(c));
      expect(new Set(got.map((r) => r.delivery_id))).toEqual(new Set([x, y]));
      const s = await asRole('il_erp_webhook_worker', null, async (c) =>
        (await c.query<{ s: string }>(`SELECT ledger.webhook_mark_failed($1, 1::smallint, NULL, 'TIMEOUT_TOTAL') AS s`, [x])).rows[0]!.s);
      expect(s).toBe('DEAD_LETTER');
      await withAdmin(DB, (c) => c.query(`UPDATE ledger.webhook_deliveries SET locked_until = now() - INTERVAL '1 second' WHERE id = $1`, [y]), { asGuard: true });
      expect(await asRole('il_erp_webhook_worker', null, (c) => claim(c))).toEqual([]);
      expect(await deliveryRow(y)).toMatchObject({ status: 'DEAD_LETTER', last_error: 'LEASE_EXPIRED_AFTER_LAST_ATTEMPT', attempt_count: 1 });
      await expectPgError(withAdmin(DB, (c) => c.query(`UPDATE ledger.webhook_deliveries SET status = 'PENDING' WHERE id = $1`, [x]), { asGuard: true }), { msg: /L5I_WEBHOOK_DELIVERY_TERMINAL/ });
    });

    it('#29 retention: only rows past retain_until (<= 30 days) are purged, by the worker function', async () => {
      const ev = crypto.randomUUID();
      const old = await withAdmin(DB, async (c) =>
        (await c.query<{ id: string }>(
          `INSERT INTO ledger.webhook_deliveries (tenant_id, environment, endpoint_id, event_id, event_type, payload_jsonb, status, created_at, retain_until)
           VALUES ($1, 'LIVE', $2, $3, 'document.finalized', $4, 'DEAD_LETTER', now() - INTERVAL '40 days', now() - INTERVAL '10 days') RETURNING id`,
          [A.tenantId, leaseEndpoint, ev, { event_id: ev, type: 'document.finalized', resource_id: crypto.randomUUID(), status: 'FINALIZED', occurred_at: '2026-11-01T00:00:00.000000Z' }]
        )).rows[0]!.id, { asGuard: true });
      // a retention longer than 30 days is refused
      const ev2 = crypto.randomUUID();
      await expectPgError(withAdmin(DB, (c) => c.query(
        `INSERT INTO ledger.webhook_deliveries (tenant_id, environment, endpoint_id, event_id, event_type, payload_jsonb, retain_until)
         VALUES ($1, 'LIVE', $2, $3, 'document.finalized', $4, now() + INTERVAL '31 days')`,
        [A.tenantId, leaseEndpoint, ev2, { event_id: ev2, type: 'document.finalized', resource_id: crypto.randomUUID(), status: 'FINALIZED', occurred_at: '2026-12-01T00:00:00.000000Z' }]), { asGuard: true }), { code: '23514' });
      // fresh rows cannot be deleted, not even by il_erp_guard; the worker has no DELETE privilege
      await expectPgError(withAdmin(DB, (c) => c.query(`DELETE FROM ledger.webhook_deliveries WHERE id <> $1`, [old]), { asGuard: true }), { msg: /L5I_NO_DELETE/ });
      await expectPgError(asRole('il_erp_webhook_worker', null, (c) => c.query(`DELETE FROM ledger.webhook_deliveries WHERE id = $1`, [old])), { code: '42501' });
      const before = await withAdmin(DB, async (c) => Number((await c.query(`SELECT count(*) AS n FROM ledger.webhook_deliveries`)).rows[0].n));
      const n = await asRole('il_erp_webhook_worker', null, async (c) => (await c.query<{ n: number }>(`SELECT ledger.webhook_purge_expired() AS n`)).rows[0]!.n);
      expect(n).toBe(1);
      expect(await deliveryRow(old)).toBeUndefined();
      const after = await withAdmin(DB, async (c) => Number((await c.query(`SELECT count(*) AS n FROM ledger.webhook_deliveries`)).rows[0].n));
      expect(after).toBe(before - 1);
    });

    it('#29 secret rotation keeps two valid secrets during the grace window; bad rotations are refused', async () => {
      await expectPgError(asOwner(A, (c) => c.query(`SELECT ledger.rotate_webhook_endpoint_secret($1, $2, $3, 1, 10)`, [A.tenantId, leaseEndpoint, testEncrypt(SECRET_2)])), { msg: /L5I_WEBHOOK_GRACE_RANGE/ });
      await expectPgError(asOwner(A, (c) => c.query(`SELECT ledger.rotate_webhook_endpoint_secret($1, $2, $3, 2)`, [A.tenantId, leaseEndpoint, testEncrypt(SECRET_2)])), { msg: /L5I_WEBHOOK_KMS_VERSION/ });
      await expectPgError(asOwner(A, (c) => c.query(`SELECT ledger.rotate_webhook_endpoint_secret($1, $2, $3, 1)`, [A.tenantId, leaseEndpoint, testEncrypt(SECRET_1)])), { msg: /L5I_WEBHOOK_SECRET_REUSE/ });
      await expectPgError(asOwner(B, (c) => c.query(`SELECT ledger.rotate_webhook_endpoint_secret($1, $2, $3, 1)`, [B.tenantId, leaseEndpoint, testEncrypt(SECRET_2)])), { msg: /L5I_WEBHOOK_ENDPOINT_UNKNOWN/ });
      const until = await asOwner(A, async (c) =>
        (await c.query<{ u: Date }>(`SELECT ledger.rotate_webhook_endpoint_secret($1, $2, $3, 1, 3600) AS u`, [A.tenantId, leaseEndpoint, testEncrypt(SECRET_2)])).rows[0]!.u);
      expect(until.getTime()).toBeGreaterThan(Date.now() + 3500_000);
      await enqueue(A.tenantId, 'document.finalized', crypto.randomUUID(), 'FINALIZED');
      const got = await asRole('il_erp_webhook_worker', null, (c) => claim(c));
      expect(got).toHaveLength(1);
      expect(testDecrypt(got[0]!.primary_secret_enc)).toEqual(SECRET_2);
      expect(testDecrypt(got[0]!.secondary_secret_enc!)).toEqual(SECRET_1);
      await asRole('il_erp_webhook_worker', null, (c) => c.query(`SELECT ledger.webhook_mark_delivered($1, 1::smallint, 200)`, [got[0]!.delivery_id]));
      // secret row identity is fixed
      await expectPgError(withAdmin(DB, (c) => c.query(`UPDATE ledger.webhook_endpoint_secrets SET endpoint_id = gen_random_uuid() WHERE endpoint_id = $1`, [leaseEndpoint]), { asGuard: true }));
      await asOwner(A, (c) => c.query(`SELECT ledger.set_webhook_endpoint_active($1, $2, false)`, [A.tenantId, leaseEndpoint]));
    });

    it('#29/#30/#31 end to end: the worker claims, signs with both secrets, pins the IP and marks DELIVERED; a bogon answer is a retry, never a dial', async () => {
      const url = `https://${STUB_HOST}/erp/hooks?src=kernel`;
      const ep = await registerEndpoint(A, url, ['document.finalized'], SECRET_1);
      await asRole('il_erp_webhook_worker', null, (c) => c.query(`SELECT ledger.mark_webhook_challenge_verified($1, $2)`, [A.tenantId, ep]));
      await asOwner(A, async (c) => {
        await c.query(`SELECT ledger.set_webhook_endpoint_active($1, $2, true)`, [A.tenantId, ep]);
        await c.query(`SELECT ledger.rotate_webhook_endpoint_secret($1, $2, $3, 1, 3600)`, [A.tenantId, ep, testEncrypt(SECRET_2)]);
      });
      const resource = crypto.randomUUID();
      expect(await enqueue(A.tenantId, 'document.finalized', resource, 'FINALIZED')).toBe(1);
      stub.setHandler((_req, res) => {
        res.writeHead(200);
        res.end('ok');
      });
      const worker = new Client({ connectionString: workerDbUrl(DB) });
      await worker.connect();
      try {
        await worker.query(`SET ROLE il_erp_webhook_worker`);
        const before = stub.requests.length;
        const out = await runWebhookWorkerOnce(worker, {
          decrypt: (enc) => testDecrypt(enc),
          deps: { resolver: async () => [{ address: STUB_PUBLIC_IP, family: 4 }], connect: stub.connector },
        });
        expect(out.map((o) => o.outcome)).toEqual(['DELIVERED']);
        expect(stub.requests.length).toBe(before + 1);
        expect(stub.connects.at(-1)).toEqual({ host: STUB_PUBLIC_IP, port: 443, servername: STUB_HOST });
        const req = stub.requests.at(-1)!;
        expect(req.url).toBe('/erp/hooks?src=kernel');
        const body = JSON.parse(req.body.toString('utf8')) as Record<string, string>;
        expect(Object.keys(body).sort()).toEqual(['event_id', 'occurred_at', 'resource_id', 'status', 'type']);
        expect(body).toMatchObject({ type: 'document.finalized', resource_id: resource, status: 'FINALIZED' });
        for (const secret of [SECRET_1, SECRET_2]) {
          expect(verifyWebhookSignature({
            header: String(req.headers['x-il-erp-signature']), eventIdHeader: String(req.headers['x-il-erp-event-id']),
            canonicalPath: '/erp/hooks?src=kernel', rawBody: req.body, secret,
          })).toBe(true);
        }
        expect(await deliveryRow(out[0]!.deliveryId)).toMatchObject({ status: 'DELIVERED', attempt_count: 1 });

        // DNS now answers with the metadata address: nothing is dialled, the delivery is retried later
        expect(await enqueue(A.tenantId, 'document.finalized', crypto.randomUUID(), 'FINALIZED')).toBe(1);
        const connectsBefore = stub.connects.length;
        const out2 = await runWebhookWorkerOnce(worker, {
          decrypt: (enc) => testDecrypt(enc),
          deps: { resolver: async () => [{ address: '169.254.169.254', family: 4 }], connect: stub.connector },
        });
        expect(out2.map((o) => [o.outcome, o.result.error])).toEqual([['RETRYING', 'DNS_BOGON']]);
        expect(stub.connects.length).toBe(connectsBefore);
        expect(await deliveryRow(out2[0]!.deliveryId)).toMatchObject({ status: 'RETRYING', last_error: 'DNS_BOGON' });
      } finally {
        await worker.end();
      }
    });
  });
});

