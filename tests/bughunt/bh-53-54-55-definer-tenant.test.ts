// BH-53 / BH-54 / BH-55 (migrations 0690-0692): a SECURITY DEFINER body must not trust a tenant setting that the caller can
// change. Inside a definer owned by il_erp_guard, ledger.current_tenant_id() returns the raw GUC app.tenant_id (0640).
//   BH-54: claim_idempotency_key / complete_idempotency_key wrote tenant B rows from a tenant A request after
//          set_config('app.tenant_id', B), and with no request context. complete also overwrote a COMPLETED row.
//   BH-55: effective_wht_rate returned tenant B's withholding certificate in the same two shapes.
//   BH-53: a break-glass session of tenant A, SET LOCAL ROLE <reader>, then the setting pointed at B: the 0650 readers
//          returned B's rows. l6_guard returned at once for BREAK_GLASS and skipped the tenant check.
//   Sweep: every other definer function of the class (gateway-reachable, reads the tenant, no context guard) is fixed or
//          on a reviewed list. The catalog test fails when a new function of the class appears.
// Shapes: "repoint" = a valid gateway request of tenant A, then set_config('app.tenant_id', B); "noctx" = the gateway login,
// SET LOCAL ROLE <tier>, a self-set app.tenant_id = B, no begin_request. Synthetic data only.
import { randomBytes, randomUUID } from 'node:crypto';
import pg, { type Client } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { adminDbUrl, workerDbUrl } from '../ring1/db-harness.js';
import { createFreshTestDatabase, dropTestDatabase, seedRing2Tenant, type Ring2TenantFixture } from '../ring2/db-harness.js';
import { admin, createApiKey } from '../layer6/l6-harness.js';
import { ilId } from '../helpers/il-id.js';
import { LocalBreakGlassNotifier, openBreakGlass, StaticPrivacyOfficerResolver } from '../../src/layer6/c-security/break-glass.js';
import { draftDoc, inRequest, type Key, noContext, noContextWorker, refusal } from './bhfix5-harness.js';

const DB = 'il_erp_bh53_54_55_definer_tenant_test';
const T1 = 'il_erp_tier1_ro';
const T2 = 'il_erp_tier2_draft';
const T3 = 'il_erp_tier3_post';
let A: Ring2TenantFixture;
let B: Ring2TenantFixture;
let keyA: Key;
let keyB: Key;
let bgToken = '';
let bFileId = '';
let bDsarId = '';

const q = <T = Record<string, unknown>>(sql: string, args: unknown[] = []) => admin(DB, async (c) => (await c.query(sql, args)).rows as T[]);
const MISMATCH = ['42501', expect.stringMatching(/^TENANT_CONTEXT_MISMATCH/)];
const NO_CONTEXT = ['L5401', expect.stringMatching(/^REQUEST_CONTEXT_REQUIRED/)];

type Shape = 'repoint' | 'noctx';
/** Runs fn as `role` in the attack shape against tenant B; rolls back. Returns the refusal (throws when fn succeeds). */
async function attack(shape: Shape, role: string, fn: (c: Client) => Promise<unknown>): Promise<{ code?: string; message: string }> {
  if (shape === 'repoint') {
    return refusal(inRequest(DB, keyA, role, async (c) => {
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [B.tenantId]);
      const v = await fn(c);
      throw Object.assign(new Error(`CALL_SUCCEEDED ${JSON.stringify(v)}`), { code: 'PROBE' });
    }));
  }
  return refusal(noContext(DB, role, B.tenantId, async (c) => {
    const v = await fn(c);
    throw Object.assign(new Error(`CALL_SUCCEEDED ${JSON.stringify(v)}`), { code: 'PROBE' });
  }));
}
const expected = (shape: Shape) => (shape === 'repoint' ? MISMATCH : NO_CONTEXT);

/** A transaction inside the break-glass session of tenant A, SET LOCAL ROLE `role`; rolls back. */
async function inBreakGlass<T>(role: string, fn: (c: Client) => Promise<T>): Promise<T> {
  const isWorkerRole = role === 'il_erp_break_glass' || role === 'il_erp_shaam_worker';
  const c = new pg.Client({ connectionString: isWorkerRole ? workerDbUrl(DB) : adminDbUrl(DB) });
  await c.connect();
  try {
    await c.query('BEGIN');
    await c.query('SELECT * FROM ledger.sec_begin_break_glass_session($1,$2,$3::inet)', [bgToken, randomUUID(), '198.51.100.20']);
    await c.query(`SET LOCAL ROLE ${role}`);
    return await fn(c);
  } finally {
    await c.query('ROLLBACK').catch(() => undefined);
    await c.end();
  }
}

describe('BH-53 / BH-54 / BH-55 — definer functions take the tenant from the authenticated context', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedRing2Tenant(DB, { environment: 'LIVE', vatId: ilId('51000093'), deductionsFileNo: '910000033', legalName: 'חברה סינתטית א בע"מ' });
    B = await seedRing2Tenant(DB, { environment: 'SANDBOX', vatId: ilId('51000094'), deductionsFileNo: '910000041', legalName: 'חברה סינתטית ב בע"מ' });
    keyA = await createApiKey(DB, { tenantId: A.tenantId, env: 'LIVE' }, A.ownerId, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' });
    keyB = await createApiKey(DB, { tenantId: B.tenantId, env: 'SANDBOX' }, B.ownerId, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' });
    let bDraftId = '';
    await inRequest(DB, keyB, T3, async (c) => { bDraftId = (await draftDoc(c, B, { docType: '305', net: 1_000n, vat: 180n })).docId; });
    let aDraftId = '';
    await inRequest(DB, keyA, T3, async (c) => { aDraftId = (await draftDoc(c, A, { docType: '305', net: 2_000n, vat: 360n })).docId; });
    await admin(DB, async (c) => {
      await c.query('BEGIN');
      await c.query(`SET LOCAL session_replication_role = replica`); // fixture only: rows a history load / upload would write
      for (const [T, sku, doc] of [[A, 'SYN-A-1', aDraftId], [B, 'SYN-B-1', bDraftId]] as const) {
        await c.query(`INSERT INTO ledger.legacy_m100_records (tenant_id, import_batch_id, tax_year, record_seq, source_date_from,
             source_date_to, internal_sku, opening_qty_scaled2, in_qty_scaled2, out_qty_scaled2, unit_cost_agorot,
             bonded_unit_cost_agorot, created_by)
           VALUES ($1, gen_random_uuid(), 2026, 1, '2026-01-01', '2026-12-31', $2, 100, 0, 0, 500, 0, $3)`, [T.tenantId, sku, T.ownerId]);
        await c.query(`UPDATE ledger.documents SET legacy_blank_name = true WHERE id = $1`, [doc]);
      }
      await c.query(`INSERT INTO ledger.supplier_withholding_certs (tenant_id, supplier_id, system1000_section_no, cert_status,
           withholding_rate_pct, wht_valid_from, wht_valid_to, has_valid_bookkeeping_cert)
         VALUES ($1,$2,1,'REDUCED_RATE',7,'2026-01-01','2026-12-31',true)`, [B.tenantId, B.suppliers.local1]);
      await c.query(`INSERT INTO ledger.idempotency_keys (tenant_id, api_key_id, idem_key, request_hash, status, expires_at, result_id,
           response_payload)
         VALUES ($1,$2,'b-done',$3,'COMPLETED', now()+interval '1 day', gen_random_uuid(), '{"by":"tenant-B"}')`,
        [B.tenantId, keyB.id, randomBytes(32)]);
      await c.query('SET LOCAL ROLE il_erp_guard'); // a CDR-clean file: as the scan pipeline writes it (layer6-i3 pattern)
      bFileId = (await c.query<{ id: string }>(`INSERT INTO ledger.ap_inbox_files (tenant_id, environment, source_channel, file_sha256,
           quarantine_uri, uploaded_by, scan_status, clean_uri)
         VALUES ($1,'SANDBOX','EMAIL',$2,'s3://synthetic-quarantine/b-1','${B.ownerId}','CLEAN_CDR_READY','s3://synthetic-clean/b-1')
         RETURNING id`, [B.tenantId, randomBytes(32)])).rows[0]!.id;
      await c.query('RESET ROLE');
      bDsarId = (await c.query<{ id: string }>(`INSERT INTO ledger.privacy_dsar_requests (tenant_id, request_no, request_kind,
           subject_kind, subject_id, statutory_due_at, handled_by)
         VALUES ($1,'DSAR-SYN-1','INSPECTION_13','CUSTOMER',$2, now() + interval '30 days',$3) RETURNING id`,
        [B.tenantId, B.customers.b2b1, B.ownerId])).rows[0]!.id;
      // tenant A: a 410 series and its posting rules (as tests/compliance/reg-compliance-2026.test.ts seeds them)
      await c.query(`INSERT INTO ledger.document_series (tenant_id, doc_type, series_code, series_purpose, prefix, padding_width, is_default)
                     VALUES ($1,'410','S410','STANDARD','410',6,true)`, [A.tenantId]);
      await c.query(`INSERT INTO ledger.gl_accounts (tenant_id, account_no, account_name, account_class, normal_side, subledger_kind,
           system_role, trial_balance_code, trial_balance_desc, form_6111_code, default_currency, is_single_fx_currency, allow_manual_posting)
         VALUES ($1,'2295','ניכוי מס במקור לשלם','LIABILITY','CREDIT','GENERAL','WHT_PAYABLE','240','מסים לשלם','8420','ILS',false,true)`,
        [A.tenantId]);
      for (const tc of ['IL_STANDARD', 'FOREIGN_IMPORT']) {
        for (const [role, acct] of [['CASH', A.accounts.cash], ['CHECK_BOX', A.r2Accounts.checkBox],
          ['CARD_CLEARING', A.r2Accounts.cardClearing], ['BANK', A.accounts.bank]] as const) {
          await c.query(`INSERT INTO ledger.gl_posting_rules (tenant_id, doc_type, counterparty_tax_class, line_role, target_gl_account_id,
                           effective_from) VALUES ($1,'410',$2,$3,$4,'2020-01-01')`, [A.tenantId, tc, role, acct]);
        }
      }
      await c.query('COMMIT');
    });
    // a break-glass grant for tenant A (two synthetic operators, the platform privacy officer notified)
    const ops: string[] = [];
    let officer = '';
    await admin(DB, async (c) => {
      await c.query(`INSERT INTO ledger.oidc_issuers (issuer, jwks_uri) VALUES ('https://idp.synthetic.example','https://idp.synthetic.example/jwks')
                     ON CONFLICT DO NOTHING`);
      for (let i = 0; i < 2; i++) {
        const g = (await c.query<{ id: string }>(`INSERT INTO ledger.global_identities (oidc_issuer, oidc_subject, primary_email_norm, email_verified)
          VALUES ('https://idp.synthetic.example',$1,$2,true) RETURNING id`, [`op-${randomUUID()}`, `bh53op${i}@synthetic.example`])).rows[0]!.id;
        ops.push((await c.query<{ id: string }>(`INSERT INTO ledger.platform_operators (global_identity_id, operator_code, full_name,
            operator_role, hw_webauthn_credential_id, hw_public_key_cose, hw_aaguid)
          VALUES ($1,$2,'מפעיל סינתטי','PLATFORM_SECOPS',$3,$4,$5) RETURNING id`,
          [g, `OP-BH53-${i}`, randomBytes(32), randomBytes(64), randomUUID()])).rows[0]!.id);
      }
      await c.query('BEGIN');
      await c.query('SET LOCAL ROLE il_erp_security_officer');
      officer = (await c.query<{ r: { id: string } }>(
        `SELECT ledger.privacy_platform_officer_appoint('ממונה סינתטי','dpo@platform.example','03-0000000','2026-01-01') r`)).rows[0]!.r.id;
      await c.query('COMMIT');
    });
    const pool = new pg.Pool({ connectionString: adminDbUrl(DB), max: 2 });
    try {
      const g = await openBreakGlass(pool, {
        targetTenantId: A.tenantId, scopeKind: 'TENANT_EMERGENCY_WRITE', operatorId: ops[0]!, coApproverId: ops[1]!,
        operatorChallengeSha256: randomBytes(32), coApproverChallengeSha256: randomBytes(32), incidentTicketRef: 'SOC-TICKET-BH53',
        justification: 'synthetic emergency: bughunt r3 BH-53 test', ttlMinutes: 15, clientIp: '198.51.100.20',
      } as Parameters<typeof openBreakGlass>[1],
      { notifier: new LocalBreakGlassNotifier(), privacyOfficers: new StaticPrivacyOfficerResolver(new Map([[A.tenantId, officer]])) });
      bgToken = g.sessionToken;
    } finally {
      await pool.end();
    }
  }, 300_000);

  afterAll(async () => {
    await dropTestDatabase(DB);
  });

  // ---------------------------------------------------------------- BH-54
  it.each(['repoint', 'noctx'] as const)('BH-54 idempotency functions refuse a tenant B write (%s) and leave B rows unchanged', async (shape) => {
    const key = `forged-${shape}`;
    const claim = await attack(shape, T3, (c) => c.query(`SELECT * FROM ledger.claim_idempotency_key($1,$2,$3,$4)`,
      [B.tenantId, keyB.id, key, randomBytes(32)]));
    expect([claim.code, claim.message]).toEqual(expected(shape));
    const done = await attack(shape, T3, (c) => c.query(
      `SELECT ledger.complete_idempotency_key($1,$2,'b-done',gen_random_uuid(),'{"by":"attacker"}'::jsonb)`, [B.tenantId, keyB.id]));
    expect([done.code, done.message]).toEqual(expected(shape));
    const st = await q<{ ins: number; by: string }>(`SELECT
        (SELECT count(*)::int FROM ledger.idempotency_keys WHERE tenant_id = $1 AND idem_key = $2) ins,
        (SELECT response_payload->>'by' FROM ledger.idempotency_keys WHERE tenant_id = $1 AND idem_key = 'b-done') "by"`, [B.tenantId, key]);
    expect(st).toEqual([{ ins: 0, by: 'tenant-B' }]);
  });

  it('BH-54 own tenant: claim + complete work; a COMPLETED row is never changed (an identical replay is a no-op)', async () => {
    const hash = randomBytes(32);
    const result = randomUUID();
    await inRequest(DB, keyB, T3, async (c) => {
      const r = (await c.query(`SELECT * FROM ledger.claim_idempotency_key($1,$2,'b-own',$3)`, [B.tenantId, keyB.id, hash])).rows[0];
      expect(r).toMatchObject({ acquired: true, existing_status: 'IN_PROGRESS' });
      await c.query(`SELECT ledger.complete_idempotency_key($1,$2,'b-own',$3,'{"ok":1}'::jsonb)`, [B.tenantId, keyB.id, result]);
      // the retry of the same request completes with the same answer: no change, no error
      await c.query(`SELECT ledger.complete_idempotency_key($1,$2,'b-own',$3,'{"ok":1}'::jsonb)`, [B.tenantId, keyB.id, result]);
    });
    const e = await refusal(inRequest(DB, keyB, T3, (c) => c.query(
      `SELECT ledger.complete_idempotency_key($1,$2,'b-own',gen_random_uuid(),'{"ok":2}'::jsonb)`, [B.tenantId, keyB.id])));
    expect([e.code, e.message]).toEqual(['L5409', expect.stringMatching(/^IDEMPOTENCY_KEY_COMPLETED/)]);
    const e2 = await refusal(inRequest(DB, keyB, T3, (c) => c.query(
      `SELECT ledger.complete_idempotency_key($1,$2,'b-done',gen_random_uuid(),'{"by":"own-overwrite"}'::jsonb)`, [B.tenantId, keyB.id])));
    expect([e2.code, e2.message]).toEqual(['L5409', expect.stringMatching(/^IDEMPOTENCY_KEY_COMPLETED/)]);
    expect(await q(`SELECT idem_key, status, result_id::text, response_payload FROM ledger.idempotency_keys
                     WHERE tenant_id = $1 AND idem_key IN ('b-own','b-done') ORDER BY idem_key`, [B.tenantId]))
      .toEqual([
        { idem_key: 'b-done', status: 'COMPLETED', result_id: expect.any(String), response_payload: { by: 'tenant-B' } },
        { idem_key: 'b-own', status: 'COMPLETED', result_id: result, response_payload: { ok: 1 } },
      ]);
  });

  // ---------------------------------------------------------------- BH-55
  it.each(['repoint', 'noctx'] as const)('BH-55 effective_wht_rate refuses tenant B (%s) from every request role', async (shape) => {
    for (const role of [T1, T2, 'il_erp_tier2_issue', T3, 'il_erp_cpa_auditor']) {
      const e = await attack(shape, role, async (c) => (await c.query(
        `SELECT * FROM ledger.effective_wht_rate($1,$2,1::smallint,'01',DATE '2026-06-01')`, [B.tenantId, B.suppliers.local1])).rows);
      expect([e.code, e.message], role).toEqual(expected(shape));
    }
  });

  it('BH-55 keep: own request, a 410 finalize through the gateway, a worker role and the admin login still get the rate', async () => {
    const own = await inRequest(DB, keyB, T1, async (c) => (await c.query(
      `SELECT required_rate_pct, rate_reason FROM ledger.effective_wht_rate($1,$2,1::smallint,'01',DATE '2026-06-01')`,
      [B.tenantId, B.suppliers.local1])).rows);
    expect(own).toEqual([{ required_rate_pct: 7, rate_reason: 'REDUCED_RATE' }]);
    // internal caller: a 410 supplier payment finalized inside a real request reaches effective_wht_rate as il_erp_guard
    const fin = await inRequest(DB, keyA, T3, async (c) => {
      const d = (await c.query<{ id: string }>(`INSERT INTO ledger.documents (tenant_id, doc_type, status, supplier_id, doc_date,
           posting_date, value_date, vat_period_id, amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
           amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot, created_by)
         VALUES ($1,'410','DRAFT',$2,'2026-07-06','2026-07-06','2026-07-06',$3,7000,0,0,7000,0,7000,3000,$4) RETURNING id`,
        [A.tenantId, A.suppliers.local1, A.periods2026[7], A.ownerId])).rows[0]!.id;
      await c.query(`INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, amount_agorot)
                     VALUES ($1,$2,1,'4',7000)`, [A.tenantId, d]);
      return (await c.query(`SELECT final_status FROM ledger.finalize_document($1,$2,$3)`, [A.tenantId, d, A.ownerId])).rows;
    });
    expect(fin).toEqual([{ final_status: 'FINALIZED' }]);
    expect(await q(`SELECT tax_withheld_agorot::text t, withholding_rate_pct_applied r FROM ledger.withholding_tax_ledger WHERE tenant_id = $1`,
      [A.tenantId])).toEqual([{ t: '3000', r: 30 }]);
    // 0640 + 1003 by design: a worker role on il_erp_worker with no request context keeps the raw setting
    const worker = await noContextWorker(DB, 'il_erp_shaam_worker', B.tenantId, async (c) => (await c.query(
      `SELECT required_rate_pct FROM ledger.effective_wht_rate($1,$2,1::smallint,'01',DATE '2026-06-01')`,
      [B.tenantId, B.suppliers.local1])).rows);
    expect(worker).toEqual([{ required_rate_pct: 7 }]);
    // the admin login (migrations, Ring harnesses): the setting, as before
    const adm = await admin(DB, async (c) => {
      await c.query('BEGIN');
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [B.tenantId]);
      await c.query(`SET LOCAL ROLE ${T1}`);
      const r = (await c.query(`SELECT required_rate_pct FROM ledger.effective_wht_rate($1,$2,1::smallint,'01',DATE '2026-06-01')`,
        [B.tenantId, B.suppliers.local1])).rows;
      await c.query('ROLLBACK');
      return r;
    });
    expect(adm).toEqual([{ required_rate_pct: 7 }]);
  });

  it('BH-55 a session bound by API key (history loader shape): own tenant works, a re-point to B is refused', async () => {
    const wht = (c: Client, t: Ring2TenantFixture) => c.query(
      `SELECT required_rate_pct FROM ledger.effective_wht_rate($1,$2,1::smallint,'01',DATE '2026-06-01')`, [t.tenantId, t.suppliers.local1]);
    expect(await noContext(DB, T1, A.tenantId, async (c) => (await wht(c, A)).rows, keyA)).toHaveLength(1);
    const e = await refusal(noContext(DB, T1, A.tenantId, async (c) => {
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [B.tenantId]);
      return (await wht(c, B)).rows;
    }, keyA));
    expect([e.code, e.message]).toEqual(MISMATCH);
    const r = await refusal(noContext(DB, T1, A.tenantId, async (c) => {
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [B.tenantId]);
      return (await c.query(`SELECT internal_sku FROM ledger.v_legacy_export_m100('2026-01-01','2026-12-31')`)).rows;
    }, keyA));
    expect([r.code, r.message]).toEqual(NO_CONTEXT);
  });

  // ---------------------------------------------------------------- BH-53
  const readers: Array<[string, string]> = [
    ['v_legacy_m100_sources', `SELECT tax_year, records FROM ledger.v_legacy_m100_sources('2026-01-01','2026-12-31')`],
    ['v_legacy_blank_name_docs', `SELECT document_id FROM ledger.v_legacy_blank_name_docs('2026-01-01','2026-12-31')`],
    ['v_legacy_export_m100', `SELECT internal_sku FROM ledger.v_legacy_export_m100('2026-01-01','2026-12-31')`],
  ];

  it.each([T1, 'il_erp_cpa_auditor', 'il_erp_shaam_worker'])('BH-53 break-glass of A, role %s: own reads work, a re-point to B is refused', async (role) => {
    for (const [name, sql] of readers) {
      const own = await inBreakGlass(role, async (c) => (await c.query(sql)).rows);
      expect(own.length, `${name} own rows`).toBe(1);
      if (name === 'v_legacy_export_m100') expect(own).toEqual([{ internal_sku: 'SYN-A-1' }]);
      const e = await refusal(inBreakGlass(role, async (c) => {
        await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [B.tenantId]);
        return (await c.query(sql)).rows;
      }));
      expect([e.code, e.message], name).toEqual(MISMATCH);
    }
  });

  it('BH-53 l6_guard: every early return (break-glass, the amount path) checks the tenant of the request', async () => {
    // amount path: iam_evaluate_access allows the owner key, the guard returned before any tenant check
    const e = await attack('repoint', T1, (c) => c.query(`SELECT ledger.l6_guard('ledger.read', NULL, NULL, 'JE', 100)`));
    expect([e.code, e.message]).toEqual(MISMATCH);
    await inRequest(DB, keyA, T1, (c) => c.query(`SELECT ledger.l6_guard('ledger.read', NULL, NULL, 'JE', 100)`));
    const bg = await refusal(inBreakGlass(T1, async (c) => {
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [B.tenantId]);
      return c.query(`SELECT ledger.l6_guard('ledger.read')`);
    }));
    expect([bg.code, bg.message]).toEqual(MISMATCH);
    await inBreakGlass(T1, (c) => c.query(`SELECT ledger.l6_guard('ledger.read')`));
  });

  // ---------------------------------------------------------------- sweep of the class
  const sweep: Array<{ fn: string; role: string; sql: (c: Client) => Promise<unknown>; after?: () => Promise<void> }> = [
    { fn: 'append_audit_event', role: T3, sql: (c) => c.query(
      `SELECT * FROM ledger.append_audit_event($1,'SYNTHETIC_PROBE','documents',gen_random_uuid(),$2)`, [B.tenantId, B.ownerId]),
      after: async () => expect(await q(`SELECT count(*)::int n FROM ledger.audit_events WHERE tenant_id = $1 AND event_type = 'SYNTHETIC_PROBE'`,
        [B.tenantId])).toEqual([{ n: 0 }]) },
    { fn: 'resolve_statutory_vat_rule', role: T1, sql: async (c) => (await c.query(
      `SELECT * FROM ledger.resolve_statutory_vat_rule($1,'OUTPUT',DATE '2026-06-01')`, [B.tenantId])).rows },
    { fn: 'assert_no_unregistered_856', role: T1, sql: (c) => c.query(`SELECT ledger.assert_no_unregistered_856(2026::smallint)`) },
    { fn: 'l6d_attachment_servable', role: T1, sql: async (c) => (await c.query(`SELECT ledger.l6d_attachment_servable($1) r`, [bFileId])).rows },
    { fn: 'l6d_scan_job_enqueue', role: T2, sql: (c) => c.query(
      `SELECT ledger.l6d_scan_job_enqueue('SUPPORT_ATTACHMENT', NULL, 's3://synthetic-quarantine/probe', 'v1', $1, 10)`, [randomBytes(32)]),
      after: async () => expect(await q(`SELECT count(*)::int n FROM ledger.attachment_scan_jobs WHERE tenant_id = $1`, [B.tenantId]))
        .toEqual([{ n: 0 }]) },
    { fn: 'privacy_retention_until', role: T1, sql: async (c) => (await c.query(
      `SELECT ledger.privacy_retention_until('CUSTOMER', $1) r`, [B.customers.b2b1])).rows },
    { fn: 'retention_blocks_erasure', role: T1, sql: async (c) => (await c.query(
      `SELECT ledger.retention_blocks_erasure('CUSTOMER', $1) r`, [B.customers.b2b1])).rows },
    { fn: 'privacy_dsar_export', role: T3, sql: (c) => c.query(`SELECT ledger.privacy_dsar_export($1)`, [bDsarId]) },
    { fn: 'privacy_dsar_restrict', role: T3, sql: (c) => c.query(`SELECT ledger.privacy_dsar_restrict($1)`, [bDsarId]) },
  ];

  it.each(sweep.flatMap((s) => (['repoint', 'noctx'] as const).map((shape) => [s.fn, shape, s] as const)))(
    'sweep %s (%s): refused with the context error, tenant B unchanged', async (_fn, shape, s) => {
      const e = await attack(shape, s.role, s.sql);
      expect([e.code, e.message]).toEqual(expected(shape));
      await s.after?.();
    });

  it('sweep keep: each function still works for the own tenant inside a request', async () => {
    await inRequest(DB, keyB, T3, async (c) => {
      expect((await c.query(`SELECT event_seq FROM ledger.append_audit_event($1,'SYNTHETIC_OWN','documents',gen_random_uuid(),$2)`,
        [B.tenantId, B.ownerId])).rows).toHaveLength(1);
      expect((await c.query(`SELECT rule_code FROM ledger.resolve_statutory_vat_rule($1,'OUTPUT',DATE '2026-06-01')`, [B.tenantId])).rows)
        .toEqual([{ rule_code: 'IL_STATUTORY_OUT_STD' }]);
      await c.query(`SELECT ledger.assert_no_unregistered_856(2026::smallint)`);
      expect((await c.query(`SELECT ledger.l6d_attachment_servable($1) r`, [bFileId])).rows[0].r)
        .toMatchObject({ clean_uri: 's3://synthetic-clean/b-1' });
      expect((await c.query(`SELECT ledger.retention_blocks_erasure('CUSTOMER', $1) r`, [B.customers.b2b1])).rows).toHaveLength(1);
      expect((await c.query(`SELECT ledger.privacy_retention_until('CUSTOMER', $1) r`, [B.customers.b2b1])).rows).toHaveLength(1);
      throw Object.assign(new Error('ROLLBACK_PROBE'), { code: 'PROBE' });
    }).catch((e: Error) => { if (e.message !== 'ROLLBACK_PROBE') throw e; });
    await inRequest(DB, keyB, T2, async (c) => {
      expect((await c.query(`SELECT ledger.l6d_scan_job_enqueue('SUPPORT_ATTACHMENT', NULL, 's3://synthetic-quarantine/own', 'v1', $1, 10) r`,
        [randomBytes(32)])).rows[0].r).toMatchObject({ scan_status: 'QUARANTINED' });
      throw Object.assign(new Error('ROLLBACK_PROBE'), { code: 'PROBE' });
    }).catch((e: Error) => { if (e.message !== 'ROLLBACK_PROBE') throw e; });
  });

  it('sweep: privacy_dsar_export / _restrict give the same refusal for a found and an unknown request (no existence oracle)', async () => {
    for (const fn of ['privacy_dsar_export', 'privacy_dsar_restrict']) {
      for (const shape of ['repoint', 'noctx'] as const) {
        const found = await attack(shape, T3, (c) => c.query(`SELECT ledger.${fn}($1)`, [bDsarId]));
        const unknown = await attack(shape, T3, (c) => c.query(`SELECT ledger.${fn}($1)`, [randomUUID()]));
        expect([found.code, found.message], `${fn} ${shape}`).toEqual([unknown.code, unknown.message]);
      }
    }
  });

  // ---------------------------------------------------------------- catalog
  it('catalog: no gateway-reachable definer function reads the tenant without a context guard (reviewed list pinned)', async () => {
    const rows = await q<{ fn: string }>(`
      SELECT p.proname::text AS fn
        FROM pg_proc p
       WHERE p.pronamespace = 'ledger'::regnamespace AND p.prosecdef
         AND (p.prosrc ~ 'current_tenant_id\\(' OR p.prosrc ~ 'app\\.tenant_id')
         AND p.prosrc !~ '(l5_ctx|l6_guard|l6_guard_irreversible|_l6_definer_tenant_id)\\('
         AND EXISTS (SELECT 1 FROM aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a
                      WHERE a.privilege_type = 'EXECUTE'
                        AND (a.grantee = 0 OR a.grantee IN (SELECT r.oid FROM pg_roles r WHERE r.rolname IN
                              ('il_erp_tier1_ro','il_erp_tier2_draft','il_erp_tier2_issue','il_erp_tier3_post','il_erp_cpa_auditor',
                               'il_erp_preview','il_erp_gateway'))))
       ORDER BY 1`);
    // Reviewed: each one is safe without the guard, for the reason given.
    const REVIEWED: Record<string, string> = {
      _l6_definer_tenant_id: '0691 guard itself; EXECUTE for the tenant helper roles since 0730 (BH-66): context tenant, refusal or own setting',
      _l6_gateway_tenant_id: '0640 helper: returns the caller\'s own GUC or the tenant of the caller\'s own context',
      bind_authenticated_session: 'needs the plaintext API key of the tenant it binds',
      cpa_report_gate: 'compares current_tenant_id() with the request context; no context on the gateway login gives false',
      l5_ctx: 'the context guard itself',
      l6_guard: 'the permission guard itself: every path with a request context compares the setting with it (0690)',
      log_security_access: 'needs a session bound by API key (_session_auth_contexts) to the same tenant',
      privacy_dsar_export: 'every path reaches _l6e_require -> l5_ctx before it returns data (same refusal found / unknown)',
      privacy_dsar_restrict: 'every path reaches _l6e_require -> l5_ctx before it writes (same refusal found / unknown)',
      privacy_redeem_download_grant: 'bearer token names its tenant; the setting is written, not read',
      // sec_begin_break_glass_session moved off il_erp_gateway to il_erp_worker in migration 1003
    };
    expect(rows.map((r) => r.fn).sort()).toEqual(Object.keys(REVIEWED).sort());
  });
});
