// Layer 6 lane C — break-glass, security events, SIEM export, security incidents, compliance controls.
// 06-iam spec §1.3 #4 #8-#15, §2.3, §1.5; torture tests #33-#36, #38-#40, #42, #48(d) (see TORTURE-MAP.md).
// 100% synthetic data. No external service: the notifier, the privacy-officer resolver and the SIEM sink are stubs.
import { createHash, createHmac, randomBytes, randomUUID } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { Pool, type PoolClient } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { mcpBlockedReferences } from '../../src/layer5/mcp-blocklist.js';
import { createMcpServer } from '../../src/layer5/mcp.js';
import { createRestServer } from '../../src/layer5/rest.js';
import { ROUTE_MODULES } from '../../src/layer5/route-modules.js';
import {
  LocalBreakGlassNotifier, openBreakGlass, type OpenBreakGlassInput, revokeBreakGlassByOperator, StaticPrivacyOfficerResolver,
  withBreakGlassSession,
} from '../../src/layer6/c-security/break-glass.js';
import { SECURITY_MODULE, SECURITY_OPERATIONS as SEC } from '../../src/layer6/c-security/routes.js';
import {
  drainSecurityEvents, recordGatewayTelemetry, recordLoginFailure, recordSecurityEvent,
} from '../../src/layer6/c-security/security-events.js';
import { LocalSiemSink, runSiemExport, siemAck, siemFetch } from '../../src/layer6/c-security/siem.js';
import { PRIVACY_MODULE } from '../../src/layer6/e-privacy/routes.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import {
  admin, call, consoleCred, consoleSession, createUser, gatewayPool, http, keyCred, type L6Tenant, LOOPBACK, mintToken,
  seedL6Tenants, sha, UA,
} from '../layer6/l6-harness.js';

const DB = 'il_erp_l6c_security_test';

let S: L6Tenant;
let L: L6Tenant;
let pool: Pool;
let workerPool: Pool;
let rest: Server;
let base: string;

const refusal = async (p: Promise<unknown>): Promise<{ status?: number; code?: string; message: string }> => {
  try {
    await p;
  } catch (e) {
    return e as { status?: number; code?: string; message: string };
  }
  throw new Error('expected a refusal, the call succeeded');
};

/** One transaction on a gateway connection with one SET LOCAL ROLE; rolled back unless `commit`. */
async function asRole<T>(role: string, fn: (c: PoolClient) => Promise<T>, commit = true): Promise<T> {
  const isWorkerRole = /^il_erp_(siem_exporter|break_glass(_admin)?|security_officer|backup_verifier|sig_verifier|.*_worker)$/.test(role);
  const c = await (isWorkerRole ? workerPool : pool).connect();
  try {
    await c.query('BEGIN');
    await c.query(`SET LOCAL ROLE ${role}`);
    const out = await fn(c);
    await c.query(commit ? 'COMMIT' : 'ROLLBACK');
    return out;
  } catch (e) {
    await c.query('ROLLBACK').catch(() => undefined);
    throw e;
  } finally {
    c.release();
  }
}

/** Superuser transaction that is ALWAYS rolled back (attack simulations only; nothing persists). */
async function adminRolledBack<T>(fn: (c: import('pg').Client) => Promise<T>): Promise<T> {
  return admin(DB, async (c) => {
    await c.query('BEGIN');
    try {
      return await fn(c);
    } finally {
      await c.query('ROLLBACK');
    }
  });
}

const q1 = async <T>(sql: string, args: unknown[] = []): Promise<T> =>
  admin(DB, async (c) => (await c.query(sql, args)).rows[0] as T);

const bgInput = (t: L6Tenant | null, o: Partial<OpenBreakGlassInput> = {}): OpenBreakGlassInput => ({
  targetTenantId: t ? t.tenantId : null,
  scopeKind: t ? 'TENANT_READ_ONLY' : 'PLATFORM_CLUSTER_MAINT',
  operatorId: nextOp(),
  coApproverId: nextOp(),
  operatorChallengeSha256: randomBytes(32),
  coApproverChallengeSha256: randomBytes(32),
  incidentTicketRef: 'SOC-TICKET-0001',
  justification: 'synthetic emergency: tenant reports wrong balances',
  ttlMinutes: 15,
  clientIp: '198.51.100.20',
  ...o,
});

let OFFICER = '';   // a real privacy officer (0250: security_incidents.dpo_id FK + scope trigger)

// 0250: break-glass operator columns reference platform_operators; the fixture registers real (synthetic) operators
const OPS: string[] = [];
const nextOp = (): string => {
  const id = OPS.shift();
  if (!id) throw new Error('fixture: no platform operator left; raise OP_COUNT');
  return id;
};
const OP_COUNT = 40;
async function seedPlatformOperators(n: number): Promise<void> {
  await admin(DB, async (c) => {
    await c.query(`INSERT INTO ledger.oidc_issuers (issuer, jwks_uri)
                   VALUES ('https://idp.synthetic.example', 'https://idp.synthetic.example/jwks') ON CONFLICT DO NOTHING`);
    for (let i = 0; i < n; i++) {
      const g = (await c.query<{ id: string }>(
        `INSERT INTO ledger.global_identities (oidc_issuer, oidc_subject, primary_email_norm, email_verified)
         VALUES ('https://idp.synthetic.example', $1, $2, true) RETURNING id`, [`op-${randomUUID()}`, `op${i}@synthetic.example`])).rows[0]!.id;
      OPS.push((await c.query<{ id: string }>(
        `INSERT INTO ledger.platform_operators (global_identity_id, operator_code, full_name, operator_role, hw_webauthn_credential_id,
                                                hw_public_key_cose, hw_aaguid)
         VALUES ($1, $2, 'מפעיל סינתטי', 'PLATFORM_SECOPS', $3, $4, $5) RETURNING id`,
        [g, `OP-C-${i}`, randomBytes(32), randomBytes(64), randomUUID()])).rows[0]!.id);
    }
  });
}
const officers = () => new StaticPrivacyOfficerResolver(new Map([[S.tenantId, OFFICER], [L.tenantId, OFFICER]]));

/** keyed API-key credential id, for direct begin_request calls */
async function apiKeyId(c: PoolClient, token: string): Promise<string> {
  const prefix = token.slice(0, token.lastIndexOf('_'));
  return (await c.query<{ api_key_id: string }>('SELECT api_key_id FROM ledger.authenticate_api_key($1,$2)',
    [prefix, sha(token)])).rows[0]!.api_key_id;
}

async function openIncident(t: L6Tenant, userId: string, input: Record<string, unknown>) {
  const s = await consoleSession(DB, t, userId);
  return (await call(pool, consoleCred(s), 'CONSOLE', SEC.sec_incident_open, input)).body as Record<string, unknown>;
}

/** preview (BOOKKEEPER console) -> OWNER mints in the console -> BOOKKEEPER step-up commits */
async function transition(t: L6Tenant, incidentId: string, tr: Record<string, unknown>, o: { approverId?: string } = {}) {
  const bk = await consoleSession(DB, t, t.approverId, { stepup: true });
  const owner = await consoleSession(DB, t, o.approverId ?? t.ownerId);
  const pv = (await call(pool, consoleCred(bk), 'CONSOLE', SEC.sec_incident_transition_preview,
    { incident_id: incidentId, transition: tr })).body as { preview_id: string };
  const token = await mintToken(pool, owner, pv.preview_id);
  const r = await call(pool, consoleCred(bk), 'CONSOLE', SEC.sec_incident_transition_commit,
    { incident_id: incidentId, transition: tr, approval_token_id: token });
  return { token, body: r.body as Record<string, unknown>, bk };
}

describe('Layer 6 lane C — break-glass, security events, SIEM, incidents, compliance controls', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    ({ sandbox: S, live: L } = await seedL6Tenants(DB));
    await seedPlatformOperators(OP_COUNT);
    OFFICER = await admin(DB, async (c) => {
      await c.query('BEGIN');
      await c.query('SET LOCAL ROLE il_erp_security_officer');
      const r = (await c.query<{ r: { id: string } }>(
        `SELECT ledger.privacy_platform_officer_appoint('ממונה פלטפורמה סינתטי','dpo@platform.example','03-0000000','2026-01-01') r`)).rows[0]!.r.id;
      await c.query('COMMIT');
      return r;
    });
    pool = gatewayPool(DB, 12);
    workerPool = new Pool({ connectionString: (pool.options.connectionString ?? '').replace('il_erp_gateway:il_erp_gateway_dev@', 'il_erp_worker:il_erp_worker_dev@'), max: 8 });
    rest = createRestServer({ pool });
    await new Promise<void>((r) => rest.listen(0, LOOPBACK, r));
    base = `http://${LOOPBACK}:${(rest.address() as AddressInfo).port}`;
  }, 300_000);
  afterAll(async () => {
    if (rest) await new Promise<void>((r) => rest.close(() => r()));
    if (workerPool) await workerPool.end();
    if (pool) await pool.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  // ============================================================================================ request_context
  describe('request_context: client_ip, the 7-argument begin_request and the WORKER rule', () => {
    it('the 7-argument begin_request stores client_ip (GATEWAY); the 6-argument overload is gone (lane P2, 0350)', async () => {
      const c = await pool.connect();
      try {
        await c.query('BEGIN');
        const id = await apiKeyId(c, L.keys.integration.token);
        await c.query('SELECT * FROM ledger.begin_request($1,$2,$3,$4,$5,$6,$7::inet)',
          ['API_KEY', id, randomUUID(), 'REST', null, null, '203.0.113.9']);
        const rc = (await c.query(`SELECT host((ledger.l5_ctx()).client_ip) ip, (ledger.l5_ctx()).client_ip_source src`)).rows[0];
        expect(rc).toEqual({ ip: '203.0.113.9', src: 'GATEWAY' });
        await c.query('ROLLBACK');

        await c.query('BEGIN');
        const id2 = await apiKeyId(c, L.keys.integration.token);
        // the former 6-argument call no longer resolves: every request names its client address
        const e = await refusal(c.query('SELECT * FROM ledger.begin_request($1, $2, $3, $4, $5, $6)', ['API_KEY', id2, randomUUID(), 'REST', null, null]));
        expect(e.message).toMatch(/does not exist/);
        await c.query('ROLLBACK');
      } finally {
        await c.query('ROLLBACK').catch(() => undefined);
        c.release();
      }
    });

    it('#4 (part) the 7-argument begin_request refuses a missing client_ip, and channel WORKER from il_erp_gateway', async () => {
      const c = await pool.connect();
      try {
        for (const [channel, ip] of [['REST', null], ['WORKER', '203.0.113.9']] as const) {
          await c.query('BEGIN');
          const id = await apiKeyId(c, L.keys.integration.token);
          const e = await refusal(c.query('SELECT * FROM ledger.begin_request($1,$2,$3,$4,$5,$6,$7::inet)',
            ['API_KEY', id, randomUUID(), channel, null, null, ip]));
          expect(e.message).toMatch(/CLIENT_IP_REQUIRED|CHANNEL|WORKER|invalid/i);
          await c.query('ROLLBACK');
        }
      } finally {
        await c.query('ROLLBACK').catch(() => undefined);
        c.release();
      }
      // the table CHECK: a row needs an IP unless the channel is WORKER (lane P2, 0350: the LEGACY_6ARG exemption is gone)
      const def = await q1<{ d: string }>(`SELECT pg_get_constraintdef(oid) d FROM pg_constraint
         WHERE conrelid = 'ledger.request_context'::regclass AND conname = 'ck_rc_client_ip'`);
      expect(def.d).toMatch(/WORKER/);
      expect(def.d).toMatch(/client_ip IS NOT NULL/);
      expect(def.d).not.toMatch(/LEGACY_6ARG/);
    });
  });

  // ============================================================================================ security_events
  describe('security_events (#12): append-only, guard-written, survives rollback, no PII', () => {
    it('#33 CROSS_TENANT_PROBE is kept after the request transaction rolls back, and never reaches audit_events', async () => {
      const auditBefore = await q1<{ n: string }>('SELECT count(*) n FROM ledger.audit_events');
      const c = await pool.connect();
      let seq = 0;
      try {
        await c.query('BEGIN');
        const id = await apiKeyId(c, S.keys.integration.token);
        await c.query('SELECT * FROM ledger.begin_request($1,$2,$3,$4,$5,$6,$7::inet)',
          ['API_KEY', id, randomUUID(), 'REST', null, null, '203.0.113.50']);
        // the gateway answers 404 for another tenant's id and records the probe on its own connection
        const ev = await recordGatewayTelemetry(pool, {
          eventType: 'CROSS_TENANT_PROBE', tenantId: S.tenantId, actorUserId: S.ownerId, clientIp: '203.0.113.50',
          details: { route: '/v1/documents/{id}', method: 'GET', http_status: 404 },
        });
        seq = Number(ev.event_seq);
        await c.query('ROLLBACK');
      } finally {
        await c.query('ROLLBACK').catch(() => undefined);
        c.release();
      }
      const row = await q1<{ event_type: string; severity: string; tenant_id: string }>(
        'SELECT event_type, severity, tenant_id FROM ledger.security_events WHERE event_seq = $1', [seq]);
      expect(row).toEqual({ event_type: 'CROSS_TENANT_PROBE', severity: 'HIGH', tenant_id: S.tenantId });
      const rl = await recordGatewayTelemetry(pool, { eventType: 'RATE_LIMIT_HIT', tenantId: S.tenantId, details: { limit: 60 } });
      expect(Number(rl.event_seq)).toBeGreaterThan(seq);
      const auditAfter = await q1<{ n: string }>('SELECT count(*) n FROM ledger.audit_events');
      expect(auditAfter.n).toBe(auditBefore.n);
      // only the two telemetry types are accepted on this path
      await expect(recordGatewayTelemetry(pool, { eventType: 'LOGIN_FAILED' as 'RATE_LIMIT_HIT', tenantId: S.tenantId }))
        .rejects.toThrow(/SEC_|TELEMETRY|event type/i);
    });

    it('#33 LOGIN_FAILED has no tenant (PLATFORM); 500 concurrent failures: 0 errors, 0 deadlocks, one contiguous hash chain', async () => {
      const before = await q1<{ m: string | null }>('SELECT max(event_seq) m FROM ledger.security_events');
      const results = await Promise.allSettled(Array.from({ length: 500 }, (_, i) =>
        recordLoginFailure(pool, randomUUID(), i % 2 ? 'BAD_PASSWORD' : 'MFA_FAILED', `198.51.100.${(i % 200) + 1}`)));
      expect(results.filter((r) => r.status === 'rejected')).toEqual([]);
      const chk = await q1<{ n: string; platform: string; gaps: string; bad_hash: string; bad_link: string }>(`
        WITH s AS (SELECT e AS r, e.event_seq, e.scope, e.tenant_id, e.event_type, e.row_hash, e.prev_hash,
                          lag(e.row_hash) OVER (ORDER BY e.event_seq) prev_row FROM ledger.security_events e)
        SELECT count(*) FILTER (WHERE event_seq > $1) n,
               count(*) FILTER (WHERE event_seq > $1 AND scope = 'PLATFORM' AND tenant_id IS NULL AND event_type = 'LOGIN_FAILED') platform,
               (SELECT max(event_seq) - min(event_seq) + 1 - count(*) FROM ledger.security_events) gaps,
               count(*) FILTER (WHERE ledger._sec_event_hash(s.r) <> row_hash) bad_hash,
               count(*) FILTER (WHERE prev_row IS NOT NULL AND prev_hash <> prev_row) bad_link
          FROM s`, [Number(before.m ?? 0)]);
      expect(chk).toEqual({ n: '500', platform: '500', gaps: '0', bad_hash: '0', bad_link: '0' });
    });

    it('#34 UPDATE / DELETE / TRUNCATE are refused for every role, the guard included; no role inserts directly', async () => {
      for (const sql of [
        'UPDATE ledger.security_events SET severity = $$INFO$$',
        'DELETE FROM ledger.security_events',
        'TRUNCATE ledger.security_events',
      ]) {
        const e = await refusal(adminRolledBack(async (a) => {
          await a.query('SET LOCAL ROLE il_erp_guard');
          await a.query(sql);
        }));
        // the guard has no UPDATE or TRUNCATE grant; its DELETE grant is stopped by the trigger outside the purge window
        expect(e.message).toMatch(/permission denied|SEC_APPEND_ONLY/);
      }
      // the superuser (no grant check) is stopped by the trigger too
      for (const sql of ['UPDATE ledger.security_events SET severity = $$INFO$$', 'DELETE FROM ledger.security_events']) {
        expect((await refusal(adminRolledBack((a) => a.query(sql)))).message).toMatch(/SEC_APPEND_ONLY/);
      }
      for (const role of ['il_erp_security_writer', 'il_erp_tier3_post', 'il_erp_security_officer', 'il_erp_break_glass']) {
        const e = await refusal(asRole(role, (c) => c.query(
          `INSERT INTO ledger.security_events (scope, event_type, severity, details_jsonb, prev_hash, row_hash)
           VALUES ('PLATFORM','FORGED_EVENT','INFO','{}', '\\x00'::bytea, '\\x00'::bytea)`), false));
        expect(e.message).toMatch(/permission denied/);
        const o = await refusal(asRole(role, (c) => c.query(
          `INSERT INTO ledger.security_event_outbox (scope, event_type, severity, details_clean) VALUES ('PLATFORM','FORGED_EVENT','INFO','{}')`),
          false));
        expect(o.message).toMatch(/permission denied/);
      }
      // the superuser itself is still refused by the guard trigger
      const e = await refusal(adminRolledBack((a) => a.query(
        `INSERT INTO ledger.security_events (scope, event_type, severity, details_jsonb, prev_hash, row_hash)
         VALUES ('PLATFORM','FORGED_EVENT','INFO','{}', decode(repeat('00',32),'hex'), decode(repeat('00',32),'hex'))`)));
      expect(e.message).toMatch(/SEC_GUARDED_WRITE/);
    });

    it('#34 ip_hash is HMAC-SHA256 with a key version (not a bare SHA-256); a rotated key hashes new events', async () => {
      const ip = '203.0.113.77';
      const ev = await recordSecurityEvent(pool, { scope: 'TENANT', tenantId: L.tenantId, eventType: 'SYNTHETIC_PROBE',
        severity: 'INFO', clientIp: ip, details: { route: '/v1/x' } });
      const row = await q1<{ h: Buffer; v: number; k: Buffer }>(`
        SELECT e.ip_hash h, e.ip_hash_key_version v, k.key_bytes k FROM ledger.security_events e
          JOIN ledger.security_ip_hash_keys k ON k.key_version = e.ip_hash_key_version WHERE e.event_seq = $1`, [ev.event_seq]);
      expect(row.h.equals(createHash('sha256').update(ip).digest())).toBe(false);
      expect(row.h.equals(createHmac('sha256', row.k).update(`il-erp-ip-v1\u0000${ip}`).digest())).toBe(true);
      const v2 = await asRole('il_erp_break_glass_admin', async (c) =>
        Number((await c.query<{ v: number }>('SELECT ledger.sec_rotate_ip_hash_key() v')).rows[0]!.v));
      expect(v2).toBe(row.v + 1);
      const ev2 = await recordSecurityEvent(pool, { scope: 'TENANT', tenantId: L.tenantId, eventType: 'SYNTHETIC_PROBE',
        severity: 'INFO', clientIp: ip });
      const r2 = await q1<{ h: Buffer; v: number }>('SELECT ip_hash h, ip_hash_key_version v FROM ledger.security_events WHERE event_seq = $1',
        [ev2.event_seq]);
      expect(r2.v).toBe(v2);
      expect(r2.h.equals(row.h)).toBe(false);
      // the address itself is stored nowhere in the row
      const raw = await q1<{ t: string }>('SELECT row_to_json(e)::text t FROM ledger.security_events e WHERE event_seq = $1', [ev2.event_seq]);
      expect(raw.t).not.toContain(ip);
    });

    it('#42 details are allow-listed: a national id, an IBAN, an sk_live_ key, an e-mail and an IP never reach the row', async () => {
      const ev = await recordGatewayTelemetry(pool, {
        eventType: 'RATE_LIMIT_HIT', tenantId: L.tenantId,
        details: {
          route: '/v1/suppliers', reason: 'IL620108000000099999999', code: 'sk_live_abcdef123456', note_code: 'ops@synthetic.example',
          result: 'client 192.0.2.44', national_id: '000000018', iban: 'IL620108000000099999999', password: 'x', nested: { a: 1 },
        },
      });
      const d = (await q1<{ d: Record<string, unknown> }>('SELECT details_jsonb d FROM ledger.security_events WHERE event_seq = $1',
        [ev.event_seq])).d;
      expect(d).toMatchObject({ route: '/v1/suppliers', reason: '[REDACTED]', code: '[REDACTED]', note_code: '[REDACTED]',
        result: '[REDACTED]', _dropped_fields: 4, _redacted_fields: 4 });
      const text = JSON.stringify(d);
      for (const bad of ['000000018', 'IL62', 'sk_live', '@', '192.0.2.44', 'password']) expect(text).not.toContain(bad);
    });
  });

  // ============================================================================================ SIEM export
  describe('SIEM export (#13): watermark, exactly once by sequence', () => {
    it('#34 a crash between delivery and ack loses nothing and duplicates nothing at the sink; the watermark moves forward only', async () => {
      const sink = new LocalSiemSink();
      let crashed = false;
      await expect(runSiemExport(workerPool, sink, 'SIEM_PRIMARY', {
        batchSize: 100,
        afterDeliver: async () => {
          if (!crashed) {
            crashed = true;
            throw new Error('synthetic crash after delivery, before ack');
          }
        },
      })).rejects.toThrow(/synthetic crash/);
      // new events arrive while the exporter is down: the re-sent range is LONGER than the first send
      await recordLoginFailure(pool, null, 'BAD_PASSWORD', '198.51.100.9');
      const r = await runSiemExport(workerPool, sink, 'SIEM_PRIMARY', { batchSize: 100 });
      const head = Number((await q1<{ m: string }>('SELECT max(event_seq) m FROM ledger.security_events')).m);
      expect(r.lastSeq).toBe(head);
      expect(sink.duplicates).toBeGreaterThan(0);
      const seqs = sink.seqs('SIEM_PRIMARY');
      const all = (await admin(DB, async (c) => (await c.query<{ s: string }>(
        'SELECT event_seq s FROM ledger.security_events ORDER BY 1')).rows)).map((x) => Number(x.s));
      expect(seqs).toEqual(all);
      const w = await q1<{ s: string }>(`SELECT last_event_seq s FROM ledger.siem_export_watermarks WHERE stream_name = 'SIEM_PRIMARY'`);
      expect(Number(w.s)).toBe(head);
      // a direct watermark move (even by the guard) is refused: only sec_siem_ack() moves it, and only forward
      const e = await refusal(adminRolledBack(async (a) => {
        await a.query('SET LOCAL ROLE il_erp_guard');
        await a.query(`UPDATE ledger.siem_export_watermarks SET last_event_seq = 0 WHERE stream_name = 'SIEM_PRIMARY'`);
      }));
      expect(e.message).toMatch(/SIEM_WATERMARK_MONOTONIC/);
    });

    it('two exporters on one stream: one ack wins, the other gets 409 SIEM_WATERMARK_CONFLICT; a wrong count or hash is refused', async () => {
      await recordLoginFailure(pool, null, 'BAD_PASSWORD', '198.51.100.10');
      const a = await siemFetch(workerPool, 'SOC_ARCHIVE', 50);
      const b = await siemFetch(workerPool, 'SOC_ARCHIVE', 50);
      expect(a.events.length).toBeGreaterThan(0);
      const lastA = a.events[a.events.length - 1]!;
      // wrong count and wrong through-hash are refused before anything moves
      expect((await refusal(siemAck(workerPool, 'SOC_ARCHIVE', a.from_seq, lastA.event_seq, lastA.row_hash, a.events.length - 1))).message)
        .toMatch(/SIEM_ACK_NOT_CONTIGUOUS/);
      expect((await refusal(siemAck(workerPool, 'SOC_ARCHIVE', a.from_seq, lastA.event_seq, '00'.repeat(32), a.events.length))).message)
        .toMatch(/SIEM_ACK_HASH_MISMATCH/);
      const ok = await siemAck(workerPool, 'SOC_ARCHIVE', a.from_seq, lastA.event_seq, lastA.row_hash, a.events.length);
      expect(ok.acknowledged).toBe(a.events.length);
      const lastB = b.events[b.events.length - 1]!;
      expect((await refusal(siemAck(workerPool, 'SOC_ARCHIVE', b.from_seq, lastB.event_seq, lastB.row_hash, b.events.length))).message)
        .toMatch(/SIEM_WATERMARK_CONFLICT/);
      // P3 (0363): the PII archive stream is served from lane E's per-tenant chains (never from security_events) and
      // acknowledged per tenant by l6e_pii_archive_ack, so the single-watermark ack routes it there
      const pii = await siemFetch(workerPool, 'PII_ACCESS_ARCHIVE' as 'SOC_ARCHIVE') as unknown as { stream: string; ack_with: string; events?: unknown };
      expect(pii).toMatchObject({ stream: 'PII_ACCESS_ARCHIVE', ack_with: expect.stringMatching(/l6e_pii_archive_ack/) });
      expect(pii.events).toBeUndefined();
      expect((await refusal(siemAck(workerPool, 'PII_ACCESS_ARCHIVE' as 'SOC_ARCHIVE', 0, 1, '00'.repeat(32), 1))).message)
        .toMatch(/SIEM_STREAM_ROUTED/);
    });

    it('#6 (part) purge deletes nothing younger than 24 months; the exporter role cannot delete directly', async () => {
      const r = await asRole('il_erp_siem_exporter', async (c) =>
        (await c.query<{ r: { purged: number } }>('SELECT ledger.sec_purge_security_events(1000) r')).rows[0]!.r);
      expect(r.purged).toBe(0);
      expect((await refusal(asRole('il_erp_siem_exporter', (c) => c.query('DELETE FROM ledger.security_events'), false))).message)
        .toMatch(/permission denied/);
    });
  });

  // ============================================================================================ break-glass
  describe('break-glass (#8-#10, §2.3)', () => {
    it('#35 opening needs two different operators, two challenges and 1..60 minutes', async () => {
      const notifier = new LocalBreakGlassNotifier();
      const same = nextOp();
      for (const bad of [
        bgInput(L, { operatorId: same, coApproverId: same }),
        bgInput(L, { ttlMinutes: 61 }),
        bgInput(L, { ttlMinutes: 0 }),
      ]) {
        await expect(openBreakGlass(workerPool, bad, { notifier, privacyOfficers: officers() })).rejects.toThrow(/BREAK_GLASS_/);
      }
      const ch = randomBytes(32);
      await expect(openBreakGlass(workerPool, bgInput(L, { operatorChallengeSha256: ch, coApproverChallengeSha256: ch }),
        { notifier, privacyOfficers: officers() })).rejects.toThrow(/ck_bgal_two_challenges/);
      // only the platform admin role opens a grant: no tenant tier role can call it
      const e = await refusal(asRole('il_erp_tier3_post', (c) => c.query(
        `SELECT ledger.sec_break_glass_open(NULL,'PLATFORM_CLUSTER_MAINT',gen_random_uuid(),gen_random_uuid(),
                decode(repeat('01',32),'hex'),decode(repeat('02',32),'hex'),'T','synthetic justification text',5,'198.51.100.1')`), false));
      expect(e.message).toMatch(/permission denied/);
      expect(notifier.sent).toEqual([]);
    });

    it('#35 the session starts only after the tenant OWNER and the privacy officer were notified; a FAILED notice or no officer blocks it', async () => {
      // privacy officer notice fails -> blocked
      const failing = new LocalBreakGlassNotifier(new Set(['PRIVACY_OFFICER']));
      const g1 = await openBreakGlass(workerPool, bgInput(L), { notifier: failing, privacyOfficers: officers() });
      expect(g1.requiredRoles.sort()).toEqual(['PRIVACY_OFFICER', 'TENANT_OWNER']);
      expect(g1.notified).toBe(false);
      expect(failing.sent.map((n) => n.recipientRef)).toEqual(expect.arrayContaining([L.ownerId, `PRIVACY_OFFICER:${OFFICER}`]));
      await expect(withBreakGlassSession(workerPool, g1.sessionToken, randomUUID(), '198.51.100.20', async () => 1))
        .rejects.toThrow(/BREAK_GLASS_NOTIFICATION_REQUIRED/);
      // no privacy officer appointed (lane E seam returns null) -> blocked
      const g2 = await openBreakGlass(workerPool, bgInput(L), {
        notifier: new LocalBreakGlassNotifier(), privacyOfficers: new StaticPrivacyOfficerResolver(new Map()) });
      expect(g2.notified).toBe(false);
      await expect(withBreakGlassSession(workerPool, g2.sessionToken, randomUUID(), '198.51.100.20', async () => 1))
        .rejects.toThrow(/BREAK_GLASS_NOTIFICATION_REQUIRED/);
      // a recipient reference is never an address
      await expect(adminRolledBack(async (a) => {
        await a.query('SET LOCAL ROLE il_erp_guard');
        await a.query(`INSERT INTO ledger.break_glass_notifications (break_glass_id, channel, recipient_role, recipient_ref, delivery_status)
                       VALUES ($1,'EMAIL','PRIVACY_OFFICER','dpo@synthetic.example','DISPATCHED')`, [g2.breakGlassId]);
      })).rejects.toThrow(/recipient_ref|check constraint/);
      // every open is in security_events (staged in the open transaction, chained by the drain), without the token
      await drainSecurityEvents(pool);
      const ev = await q1<{ n: string; leak: string }>(`SELECT count(*) n, count(*) FILTER (WHERE details_jsonb::text LIKE '%bg\\_%') leak
        FROM ledger.security_events WHERE event_type = 'BREAK_GLASS_OPENED' AND break_glass_id IN ($1,$2)`, [g1.breakGlassId, g2.breakGlassId]);
      expect(ev).toEqual({ n: '2', leak: '0' });
    });

    it('#35 a notified grant reads through guard functions only; a refused action is logged; revocation stops the open session at once', async () => {
      const notifier = new LocalBreakGlassNotifier();
      const g = await openBreakGlass(workerPool, bgInput(L), { notifier, privacyOfficers: officers() });
      expect(g.notified).toBe(true);
      const sum = await withBreakGlassSession(workerPool, g.sessionToken, randomUUID(), '198.51.100.20', async (c) =>
        (await c.query<{ r: Record<string, unknown> }>('SELECT ledger.sec_bg_tenant_summary() r')).rows[0]!.r);
      expect(sum).toMatchObject({ tenant_id: L.tenantId });
      // the break-glass role has no table grants at all
      await expect(withBreakGlassSession(workerPool, g.sessionToken, randomUUID(), '198.51.100.20', (c) =>
        c.query('SELECT count(*) FROM ledger.documents'))).rejects.toThrow(/permission denied/);
      // the refused request rolled back, but the refusal is on an independent line
      const refused = await q1<{ n: string; code: string | null }>(`SELECT count(*)::text n, max(details_jsonb->>'code') code
        FROM ledger.security_events WHERE event_type = 'BREAK_GLASS_ACTION_REFUSED' AND break_glass_id = $1`, [g.breakGlassId]);
      expect(refused).toEqual({ n: '1', code: '42501' });

      // revoke from the tenant OWNER console while a session is open: the next read in that session is refused
      const owner = await consoleSession(DB, L, L.ownerId);
      await expect(withBreakGlassSession(workerPool, g.sessionToken, randomUUID(), '198.51.100.20', async (c) => {
        await c.query('SELECT ledger.sec_bg_tenant_summary()');
        await call(pool, consoleCred(owner), 'CONSOLE', SEC.sec_break_glass_revoke,
          { break_glass_id: g.breakGlassId, reason: 'owner did not expect access' });
        await c.query('SELECT ledger.sec_bg_tenant_summary()');
      })).rejects.toThrow(/BREAK_GLASS_REVOKED/);
      await expect(withBreakGlassSession(workerPool, g.sessionToken, randomUUID(), '198.51.100.20', async () => 1))
        .rejects.toThrow(/BREAK_GLASS_REVOKED/);
      const list = (await call(pool, consoleCred(owner), 'CONSOLE', SEC.sec_break_glass_list, {})).body as { grants: Array<Record<string, unknown>> };
      expect(list.grants.find((x) => x.break_glass_id === g.breakGlassId)).toMatchObject({ status: 'REVOKED' });
      // a non-OWNER cannot list or revoke (uniform 404)
      const bk = await consoleSession(DB, L, L.approverId, { stepup: true });
      expect((await refusal(call(pool, consoleCred(bk), 'CONSOLE', SEC.sec_break_glass_list, {}))).status).toBe(404);
      // the platform operator path also revokes, and a second revocation is refused
      const g3 = await openBreakGlass(workerPool, bgInput(L), { notifier, privacyOfficers: officers() });
      await revokeBreakGlassByOperator(workerPool, g3.breakGlassId, nextOp(), 'operator closes the ticket');
      await expect(revokeBreakGlassByOperator(workerPool, g3.breakGlassId, nextOp(), 'second revoke'))
        .rejects.toThrow(/duplicate key|BREAK_GLASS_/);
    });

    it('#35 no irreversible action from a break-glass context: journal / document writes are refused even for the superuser', async () => {
      const g = await openBreakGlass(workerPool, bgInput(L, { scopeKind: 'TENANT_EMERGENCY_WRITE' }),
        { notifier: new LocalBreakGlassNotifier(), privacyOfficers: officers() });
      // through the break-glass role: no grant (42501)
      await expect(withBreakGlassSession(workerPool, g.sessionToken, randomUUID(), '198.51.100.20', (c) =>
        c.query(`UPDATE ledger.journal_entries SET tenant_id = tenant_id WHERE false`))).rejects.toThrow(/permission denied/);
      // with a BREAK_GLASS context bound to the transaction, the statutory block refuses every role, the superuser too
      for (const sql of [
        'UPDATE ledger.journal_entries SET tenant_id = tenant_id WHERE false',
        'DELETE FROM ledger.journal_lines WHERE false',
        'UPDATE ledger.documents SET tenant_id = tenant_id WHERE false',
        'DELETE FROM ledger.document_lines WHERE false',
      ]) {
        const e = await refusal(adminRolledBack(async (a) => {
          await a.query('SELECT * FROM ledger.sec_begin_break_glass_session($1, $2, $3::inet)', [g.sessionToken, randomUUID(), '198.51.100.20']);
          await a.query(sql);
        }));
        expect(e.message).toMatch(/BREAK_GLASS_IRREVERSIBLE_BLOCKED/);
      }
      const e = await refusal(adminRolledBack(async (a) => {
        await a.query('SELECT * FROM ledger.sec_begin_break_glass_session($1, $2, $3::inet)', [g.sessionToken, randomUUID(), '198.51.100.20']);
        await a.query(`SELECT ledger.sec_assert_not_break_glass('DISPATCH_PAYMENT_RUN')`);
      }));
      expect(e.message).toMatch(/BREAK_GLASS_IRREVERSIBLE_BLOCKED/);
    });

    it('#38 (break-glass part) a forged granted_at is overwritten by now(), so the 60-minute TTL cannot be stretched', async () => {
      const r = await adminRolledBack(async (a) => {
        await a.query('SET LOCAL ROLE il_erp_guard');
        const e = await refusal(a.query(`INSERT INTO ledger.break_glass_access_logs (target_tenant_id, scope_kind, operator_id, co_approver_id,
              operator_webauthn_challenge_sha256, co_approver_webauthn_challenge_sha256, pg_session_token_hash, incident_ticket_ref,
              justification, granted_at, expires_at)
            VALUES ($1,'TENANT_READ_ONLY',gen_random_uuid(),gen_random_uuid(),decode(repeat('01',32),'hex'),decode(repeat('02',32),'hex'),
                    decode(repeat('03',32),'hex'),'T-1','forged future grant for the test',now() + interval '30 days',
                    now() + interval '30 days 30 minutes')`, [L.tenantId]));
        return e.message;
      });
      expect(r).toMatch(/ck_bgal_ttl|check constraint/);
      const ok = await adminRolledBack(async (a) => {
        await a.query('SET LOCAL ROLE il_erp_guard');
        return (await a.query<{ drift: number }>(`INSERT INTO ledger.break_glass_access_logs (target_tenant_id, scope_kind, operator_id,
              co_approver_id, operator_webauthn_challenge_sha256, co_approver_webauthn_challenge_sha256, pg_session_token_hash,
              incident_ticket_ref, justification, granted_at, expires_at)
            VALUES ($1,'TENANT_READ_ONLY',$2,$3,decode(repeat('01',32),'hex'),decode(repeat('02',32),'hex'),
                    decode(repeat('04',32),'hex'),'T-2','forged past grant for the test',now() - interval '1 day', now() + interval '10 minutes')
            RETURNING extract(epoch FROM (granted_at - now()))::int drift`, [L.tenantId, nextOp(), nextOp()])).rows[0]!.drift;
      });
      expect(ok).toBe(0);
    });
  });

  // ============================================================================================ incidents
  describe('security incidents (#14/#15) + DECLARE_SECURITY_INCIDENT', () => {
    it('#36 DETECTOR and VENDOR_SOC open an incident without a token; any other opener is refused', async () => {
      for (const sys of ['DETECTOR', 'VENDOR_SOC']) {
        const r = await asRole('il_erp_security_writer', async (c) => (await c.query<{ r: Record<string, unknown> }>(
          `SELECT ledger.sec_incident_open_by_system($1,$2,'DATA_EXFILTRATION','HIGH','MEDIUM','synthetic exfiltration alert',
                  now(),'{customers.contacts}',NULL,NULL) r`, [L.tenantId, sys])).rows[0]!.r);
        expect(r).toMatchObject({ created_by_system: sys, status: 'OPEN', category: 'DATA_EXFILTRATION' });
        expect(r.incident_no).toMatch(/^SI-\d{4}-\d{6}$/);
      }
      await expect(asRole('il_erp_security_writer', (c) => c.query(
        `SELECT ledger.sec_incident_open_by_system($1,'ROBOT','OTHER','LOW','BASIC','synthetic','${new Date().toISOString()}',NULL,NULL,NULL)`,
        [L.tenantId]))).rejects.toThrow(/DETECTOR or VENDOR_SOC/);
      // the 0011 DLP detector path (a plain guard INSERT with the 0011 columns) still works and is filled in
      const legacy = await adminRolledBack(async (a) => {
        await a.query('SET LOCAL ROLE il_erp_guard');
        return (await a.query(`INSERT INTO ledger.security_incidents (tenant_id, incident_kind, severity, status, summary)
             VALUES ($1,'DLP_ANOMALY_BREACH','HIGH','OPEN','DLP threshold crossed (synthetic)')
             RETURNING created_by_system, incident_category, incident_no ~ '^SI-' ok, title`, [L.tenantId])).rows[0];
      });
      expect(legacy).toEqual({ created_by_system: 'DETECTOR', incident_category: 'DATA_EXFILTRATION', ok: true,
        title: 'DLP threshold crossed (synthetic)' });
    });

    it('#48(d) an unauthorized view without a copy on a MEDIUM/HIGH database is forced to SEVERE_PPA_REPORTABLE, due on detection', async () => {
      const med = await openIncident(L, L.approverId, { category: 'UNAUTHORIZED_VIEW_WITHOUT_COPY', severity: 'LOW',
        database_security_level: 'MEDIUM', title: 'synthetic unauthorized view' });
      expect(med).toMatchObject({ severity: 'SEVERE_PPA_REPORTABLE', status: 'OPEN', created_by: L.approverId });
      expect(med.report_due_at).toBe(med.detected_at);
      const basic = await openIncident(L, L.approverId, { category: 'UNAUTHORIZED_VIEW_WITHOUT_COPY', severity: 'LOW',
        database_security_level: 'BASIC', title: 'synthetic view on a basic db' });
      expect(basic).toMatchObject({ severity: 'LOW', report_due_at: null });
      // a downgrade below SEVERE needs a DPO review first
      const bk = await consoleSession(DB, L, L.approverId, { stepup: true });
      const e = await refusal(call(pool, consoleCred(bk), 'CONSOLE', SEC.sec_incident_transition_preview,
        { incident_id: med.incident_id, transition: { kind: 'SEVERITY', to: 'HIGH' } }));
      expect(e).toMatchObject({ status: 422, code: 'INCIDENT_PPA_REVIEW_REQUIRED' });
      // a future detection time is capped at now(); occurred after detected is refused
      const fut = await openIncident(L, L.approverId, { category: 'OTHER', title: 'synthetic future detection',
        detected_at: new Date(Date.now() + 86_400_000).toISOString() });
      expect(Date.parse(fut.detected_at as string)).toBeLessThanOrEqual(Date.now() + 5_000);
      expect((await refusal(openIncident(L, L.approverId, { category: 'OTHER', title: 'synthetic bad timeline',
        occurred_at: new Date(Date.now() + 86_400_000).toISOString(), detected_at: new Date(Date.now() - 1000).toISOString() }))).code)
        .toBe('INCIDENT_TIMELINE');
    });

    it('#36 every transition needs an OWNER token: preview -> OWNER mints -> commit; #15 gets one row per token; replay refused; full close path', async () => {
      const inc = await openIncident(L, L.approverId, { category: 'UNAUTHORIZED_VIEW_WITHOUT_COPY', database_security_level: 'HIGH',
        title: 'synthetic severe view to close' });
      const id = inc.incident_id as string;
      // close is refused while contained_at, DPO review and PPA report are missing
      const bk0 = await consoleSession(DB, L, L.approverId, { stepup: true });
      expect((await refusal(call(pool, consoleCred(bk0), 'CONSOLE', SEC.sec_incident_transition_preview,
        { incident_id: id, transition: { kind: 'STATUS', to: 'CLOSED', remediation_summary: 'synthetic remediation done' } })))
        .code).toBe('INCIDENT_CLOSE_REQUIREMENTS');
      // a commit with a token that was never minted is refused
      expect((await refusal(call(pool, consoleCred(bk0), 'CONSOLE', SEC.sec_incident_transition_commit,
        { incident_id: id, transition: { kind: 'STATUS', to: 'INVESTIGATING' }, approval_token_id: randomUUID() }))).status).toBe(403);

      const t1 = await transition(L, id, { kind: 'STATUS', to: 'INVESTIGATING' });
      expect(t1.body).toMatchObject({ status: 'INVESTIGATING', event_kind: 'STATUS_CHANGED', revision: 1 });
      // the same token again: replay refused
      expect((await refusal(call(pool, consoleCred(t1.bk), 'CONSOLE', SEC.sec_incident_transition_commit,
        { incident_id: id, transition: { kind: 'STATUS', to: 'INVESTIGATING' }, approval_token_id: t1.token }))).status)
        .toBeGreaterThanOrEqual(403);
      const contained = new Date(Date.now() - 60_000).toISOString();
      await transition(L, id, { kind: 'STATUS', to: 'CONTAINED', contained_at: contained });
      // P3 (0362), owner decision 2: DPO_REVIEWED needs the tenant's OWN officer; the platform DPO (OFFICER) is refused
      expect((await refusal(transition(L, id, { kind: 'DPO_REVIEWED', dpo_id: OFFICER }))).code).toBe('DPO_TENANT_OFFICER_REQUIRED');
      const lOwner = await consoleSession(DB, L, L.ownerId, { stepup: true });
      const lOfficer = ((await call(pool, consoleCred(lOwner), 'CONSOLE', PRIVACY_MODULE.operations.privacy_officer_appoint!,
        { full_name: 'ממונה פרטיות סינתטי', email: 'dpo@tenant-l.example', is_external: false, linked_user_id: L.ownerId }))
        .body as { id: string }).id;
      await transition(L, id, { kind: 'DPO_REVIEWED' });   // dpo_id omitted = the tenant's own officer
      await transition(L, id, { kind: 'PPA_REPORTED', ppa_reference_no: 'PPA-SYN-0001', ppa_notified_at: new Date(Date.now() - 1000).toISOString() });
      await transition(L, id, { kind: 'CONTROLLER_NOTIFIED', at: new Date(Date.now() - 1000).toISOString() });
      await transition(L, id, { kind: 'STATUS', to: 'REPORTED_TO_PPA' });
      const closed = await transition(L, id, { kind: 'STATUS', to: 'CLOSED', remediation_summary: 'synthetic remediation done' });
      expect(closed.body).toMatchObject({ status: 'CLOSED', dpo_id: lOfficer, ppa_reference_no: 'PPA-SYN-0001' });
      // closed is terminal
      const bk = await consoleSession(DB, L, L.approverId, { stepup: true });
      expect((await refusal(call(pool, consoleCred(bk), 'CONSOLE', SEC.sec_incident_transition_preview,
        { incident_id: id, transition: { kind: 'SEVERITY', to: 'LOW' } }))).code).toBe('INCIDENT_TERMINAL');

      const owner = await consoleSession(DB, L, L.ownerId);
      const got = (await call(pool, consoleCred(owner), 'CONSOLE', SEC.sec_incident_get, { incident_id: id })).body as {
        events: Array<{ event_kind: string; approval_token_id: string | null }>; closing_approval_token_id?: string };
      expect(got.events.map((e) => e.event_kind)).toEqual(['OPENED', 'STATUS_CHANGED', 'STATUS_CHANGED', 'DPO_REVIEWED',
        'PPA_REPORTED', 'CONTROLLER_NOTIFIED', 'STATUS_CHANGED', 'STATUS_CHANGED']);
      expect(got.events.slice(1).every((e) => e.approval_token_id)).toBe(true);
      expect(new Set(got.events.slice(1).map((e) => e.approval_token_id)).size).toBe(7);
      await drainSecurityEvents(pool);
      const db = await q1<{ tok: string; ev: string }>(`SELECT closing_approval_token_id tok,
          (SELECT count(*) FROM ledger.security_events e WHERE e.event_type = 'INCIDENT_TRANSITION' AND e.details_jsonb->>'incident_id' = $1::text) ev
        FROM ledger.security_incidents WHERE id = $1::uuid`, [id]);
      expect(db).toEqual({ tok: closed.token, ev: '7' });
    });

    it('#36 the subject of an incident cannot approve it; a payload that differs from the approved preview is refused', async () => {
      const inc = await openIncident(S, S.approverId, { category: 'UNAUTHORIZED_MODIFICATION', title: 'synthetic owner misuse',
        subject_user_id: S.ownerId });
      const e = await refusal(transition(S, inc.incident_id as string, { kind: 'STATUS', to: 'INVESTIGATING' }));
      expect(e).toMatchObject({ status: 403, code: 'APPROVAL_APPROVER_UNDER_INVESTIGATION' });
      // payload swap: approve INVESTIGATING, commit CONTAINED with that token
      const inc2 = await openIncident(S, S.approverId, { category: 'OTHER', title: 'synthetic payload swap' });
      const bk = await consoleSession(DB, S, S.approverId, { stepup: true });
      const owner = await consoleSession(DB, S, S.ownerId);
      const pv = (await call(pool, consoleCred(bk), 'CONSOLE', SEC.sec_incident_transition_preview,
        { incident_id: inc2.incident_id, transition: { kind: 'STATUS', to: 'INVESTIGATING' } })).body as { preview_id: string };
      const tok = await mintToken(pool, owner, pv.preview_id);
      const sw = await refusal(call(pool, consoleCred(bk), 'CONSOLE', SEC.sec_incident_transition_commit, {
        incident_id: inc2.incident_id, approval_token_id: tok,
        transition: { kind: 'STATUS', to: 'CONTAINED', contained_at: new Date(Date.now() - 1000).toISOString() } }));
      expect(sw).toMatchObject({ code: 'APPROVAL_PAYLOAD_MISMATCH' });
      // a BOOKKEEPER cannot mint DECLARE_SECURITY_INCIDENT (allowed approver roles = OWNER)
      const bk2 = await consoleSession(DB, S, S.approverId);
      const pv2 = (await call(pool, consoleCred(owner), 'CONSOLE', SEC.sec_incident_transition_preview,
        { incident_id: inc2.incident_id, transition: { kind: 'STATUS', to: 'INVESTIGATING' } })).body as { preview_id: string };
      expect((await refusal(mintToken(pool, bk2, pv2.preview_id))).status).toBe(403);
    });

    it('#36 direct writes are refused: UPDATE / DELETE on #14 for the guard, a token-less #15 row, any #15 change', async () => {
      const inc = await openIncident(S, S.approverId, { category: 'OTHER', title: 'synthetic direct write target' });
      const id = inc.incident_id as string;
      const tries: Array<[string, RegExp]> = [
        [`UPDATE ledger.security_incidents SET severity = 'LOW' WHERE id = '${id}'`, /INCIDENT_GUARDED_WRITE/],
        [`DELETE FROM ledger.security_incidents WHERE id = '${id}'`, /INCIDENT_APPEND_ONLY/],
        [`INSERT INTO ledger.security_incident_events (tenant_id, incident_id, event_kind, new_value)
          VALUES ('${S.tenantId}','${id}','STATUS_CHANGED','CLOSED')`, /APPROVAL_TOKEN_REQUIRED/],
        [`UPDATE ledger.security_incident_events SET new_value = 'x' WHERE incident_id = '${id}'`, /permission denied|SEC_APPEND_ONLY/],
        [`DELETE FROM ledger.security_incident_events WHERE incident_id = '${id}'`, /permission denied|SEC_APPEND_ONLY/],
      ];
      for (const [sql, re] of tries) {
        const e = await refusal(adminRolledBack(async (a) => {
          await a.query('SET LOCAL ROLE il_erp_guard');
          await a.query(`SELECT set_config('app.tenant_id', $1, true)`, [S.tenantId]);
          await a.query(sql);
        }));
        expect(e.message, sql).toMatch(re);
      }
      // tier roles have no write grant on either table
      for (const sql of [`UPDATE ledger.security_incidents SET severity = 'LOW'`, `DELETE FROM ledger.security_incident_events`]) {
        expect((await refusal(asRole('il_erp_tier3_post', (c) => c.query(sql), false))).message).toMatch(/permission denied/);
      }
    });

    it('#39 (security tables) a READONLY or BOOKKEEPER user of the same tenant sees no security rows; another tenant gets 404; composite FKs hold', async () => {
      const ro = await createUser(DB, L, 'READONLY', 'roview');
      const roS = await consoleSession(DB, L, ro);
      const bk = await consoleSession(DB, L, L.approverId, { stepup: true });
      for (const s of [roS, bk]) {
        expect((await refusal(call(pool, consoleCred(s), 'CONSOLE', SEC.sec_events_list, {}))).status).toBe(404);
        expect((await refusal(call(pool, consoleCred(s), 'CONSOLE', SEC.sec_incident_list, {}))).status).toBe(404);
      }
      for (const role of ['il_erp_tier1_ro', 'il_erp_tier2_draft', 'il_erp_tier3_post', 'il_erp_cpa_auditor']) {
        for (const tbl of ['security_events', 'security_incident_events', 'break_glass_access_logs', 'siem_export_watermarks']) {
          expect((await refusal(asRole(role, (c) => c.query(`SELECT 1 FROM ledger.${tbl} LIMIT 1`), false))).message, `${role} ${tbl}`)
            .toMatch(/permission denied/);
        }
      }
      // the LIVE OWNER sees LIVE events only, never SANDBOX ones; a SANDBOX incident id is 404 for the LIVE OWNER
      const owner = await consoleSession(DB, L, L.ownerId);
      const evs = (await call(pool, consoleCred(owner), 'CONSOLE', SEC.sec_events_list, { limit: 200 })).body as { events: unknown[] };
      expect(evs.events.length).toBeGreaterThan(0);
      const sandboxSeqs = (await admin(DB, async (c) => (await c.query<{ s: string }>(
        'SELECT event_seq s FROM ledger.security_events WHERE tenant_id = $1', [S.tenantId])).rows)).map((r) => Number(r.s));
      expect((evs.events as Array<{ event_seq: number }>).some((e) => sandboxSeqs.includes(Number(e.event_seq)))).toBe(false);
      const sInc = await openIncident(S, S.approverId, { category: 'OTHER', title: 'synthetic sandbox only' });
      expect((await refusal(call(pool, consoleCred(owner), 'CONSOLE', SEC.sec_incident_get, { incident_id: sInc.incident_id }))).status).toBe(404);
      // a #15 row for tenant LIVE that points at a SANDBOX incident fails the composite FK
      const e = await refusal(adminRolledBack(async (a) => {
        await a.query('SET LOCAL ROLE il_erp_guard');
        await a.query(`INSERT INTO ledger.security_incident_events (tenant_id, incident_id, event_kind) VALUES ($1,$2,'EVIDENCE_ADDED')`,
          [L.tenantId, sInc.incident_id]);
      }));
      expect(e.message).toMatch(/fk_sie_incident|foreign key/);
      // every *_id / *_by / *_token_id column of the lane-C tables has an FK, or is a named seam
      const SEAMS = new Set([
        'break_glass_access_logs.operator_id', 'break_glass_access_logs.co_approver_id', 'break_glass_revocations.revoked_by_operator_id',
        'security_events.global_identity_id', 'security_incidents.dpo_id', 'security_incident_events.platform_operator_id',
        'security_incident_events.co_approving_operator_id',
        'break_glass_notifications.provider_message_id',   // an external provider's message id, not a row reference
      ]);
      const missing = await admin(DB, async (c) => (await c.query<{ col: string }>(`
        SELECT c.table_name || '.' || c.column_name col FROM information_schema.columns c
         WHERE c.table_schema = 'ledger'
           AND c.table_name IN ('break_glass_access_logs','break_glass_revocations','break_glass_notifications','security_events',
                                'security_event_outbox',
                                'siem_export_watermarks','security_incidents','security_incident_events','compliance_controls')
           AND (c.column_name ~ '_(id|by|token_id)$' OR c.column_name = 'created_by') AND c.column_name NOT IN ('id','event_id','control_id')
           AND NOT EXISTS (SELECT 1 FROM pg_constraint k JOIN pg_attribute a ON a.attrelid = k.conrelid AND a.attnum = ANY (k.conkey)
                            WHERE k.contype = 'f' AND k.conrelid = ('ledger.' || c.table_name)::regclass AND a.attname = c.column_name)
         ORDER BY 1`)).rows.map((r) => r.col));
      expect(missing.filter((m) => !SEAMS.has(m))).toEqual([]);
    });

    it('evidence: the OWNER links a security event of the same tenant without a token; another tenant\'s event is 404', async () => {
      const owner = await consoleSession(DB, L, L.ownerId);
      const inc = await openIncident(L, L.ownerId, { category: 'OTHER', title: 'synthetic evidence target' });
      const ev = await recordSecurityEvent(pool, { scope: 'TENANT', tenantId: L.tenantId, eventType: 'SYNTHETIC_PROBE', severity: 'WARN' });
      const evId = (await q1<{ id: string }>('SELECT event_id id FROM ledger.security_events WHERE event_seq = $1', [ev.event_seq])).id;
      const r = await call(pool, consoleCred(owner), 'CONSOLE', SEC.sec_incident_add_evidence,
        { incident_id: inc.incident_id, security_event_id: evId });
      expect(r.body).toMatchObject({ event_kind: 'EVIDENCE_ADDED' });
      const sev = await recordSecurityEvent(pool, { scope: 'TENANT', tenantId: S.tenantId, eventType: 'SYNTHETIC_PROBE', severity: 'WARN' });
      const sId = (await q1<{ id: string }>('SELECT event_id id FROM ledger.security_events WHERE event_seq = $1', [sev.event_seq])).id;
      expect((await refusal(call(pool, consoleCred(owner), 'CONSOLE', SEC.sec_incident_add_evidence,
        { incident_id: inc.incident_id, security_event_id: sId }))).status).toBe(404);
    });
  });

  // ============================================================================================ compliance + routes
  describe('compliance_controls (#4) and the console routes', () => {
    it('compliance_controls (table 4) catalog: PRIV-01..PRIV-12 (split rows A/B), read-only for every role, sign-offs never owned by the kernel', async () => {
      const rows = await admin(DB, async (c) => (await c.query<{ control_id: string; verification_status: string; control_owner: string }>(
        'SELECT control_id, verification_status, control_owner FROM ledger.compliance_controls ORDER BY 1')).rows);
      const base = new Set(rows.map((r) => r.control_id.replace(/[AB]$/, '')));
      expect([...base]).toEqual(Array.from({ length: 12 }, (_, i) => `PRIV-${String(i + 1).padStart(2, '0')}`));
      expect(rows.filter((r) => r.verification_status === 'ORG_LEGAL_SIGNOFF_PENDING').every((r) => r.control_owner !== 'KERNEL_DB')).toBe(true);
      for (const role of ['il_erp_guard', 'il_erp_security_officer']) {
        expect((await refusal(asRole(role, (c) => c.query(`UPDATE ledger.compliance_controls SET legal_ref = 'x'`), false))).message)
          .toMatch(/permission denied|READ_ONLY/);
      }
      const owner = await consoleSession(DB, L, L.ownerId);
      const r = (await call(pool, consoleCred(owner), 'CONSOLE', SEC.sec_compliance_controls,
        { legal_framework: 'ITA_BOOKKEEPING_1973' })).body as { controls: Array<{ control_id: string }> };
      expect(r.controls.map((x) => x.control_id)).toEqual(['PRIV-10B', 'PRIV-12B']);
    });

    it('#40 every lane-C operation is console-only: no MCP tool, MCP and AGENT keys get 403, the security tables are MCP-blocked', async () => {
      expect(ROUTE_MODULES).toContain(SECURITY_MODULE);
      for (const op of Object.values(SEC)) {
        expect(op, op.name).toMatchObject({ consoleOnly: true, mcp: false });
      }
      expect(Object.values(SEC).filter((o) => o.name !== 'sec_compliance_controls').every((o) => mcpBlockedReferences(o).length > 0)).toBe(true);
      // createMcpServer with the module registered exposes none of them
      const server = createMcpServer({ pool, bearer: L.keys.agent.token, agentId: 'synthetic-agent', agentSessionId: randomUUID(),
        modules: [SECURITY_MODULE] });
      expect(server).toBeTruthy();
      for (const [cred, channel] of [[keyCred(L.keys.agent), 'MCP'], [keyCred(L.keys.agent), 'REST']] as const) {
        const e = await refusal(call(pool, cred, channel, SEC.sec_incident_list, {}));
        expect(e.status).toBe(403);
      }
    });

    it('REST: the lane routes are served (GET compliance controls, POST an incident, preview path under /v1/previews)', async () => {
      const owner = await consoleSession(DB, L, L.ownerId);
      const g = await http(base, 'GET', '/v1/security/compliance-controls', { cookie: owner.cookie });
      expect(g.status, JSON.stringify(g.body)).toBe(200);
      expect((g.body.controls as unknown[]).length).toBe(20);
      const p = await http(base, 'POST', '/v1/security/incidents', { cookie: owner.cookie,
        body: { category: 'MISDIRECTED_DISCLOSURE', title: 'synthetic misdirected e-mail' } });
      expect(p.status, JSON.stringify(p.body)).toBe(201);
      const pv = await http(base, 'POST', '/v1/previews/declare-security-incident', { cookie: owner.cookie,
        body: { incident_id: p.body.incident_id, transition: { kind: 'STATUS', to: 'INVESTIGATING' } } });
      expect(pv.status, JSON.stringify(pv.body)).toBe(201);
      expect(pv.body).toMatchObject({ action_type: 'DECLARE_SECURITY_INCIDENT', console_only: true });
      const dry = await http(base, 'POST', '/v1/security/incidents?dry_run=1', { cookie: owner.cookie, body: { category: 'OTHER', title: 'x' } });
      expect(dry.status).toBe(400);
      // the AGENT key over REST is refused before the body is read
      const ag = await http(base, 'GET', '/v1/security/incidents', { bearer: L.keys.agent.token });
      expect(ag.status).toBe(403);
      void UA;
    });
  });
});
