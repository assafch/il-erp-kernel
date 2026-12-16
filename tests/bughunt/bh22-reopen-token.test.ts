// BH-22 (migration 0611): an approval token cannot be forged on the gateway login without a request context, and
// reopen_period takes only a console-minted approval (ledger.reopen_period_approval_preview -> console mint), consumed with the
// approver rule of the tenant mode (DUAL: approver <> actor; solo: OWNER step-up). Synthetic data only.
import { randomBytes } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Pool } from 'pg';
import { createFreshTestDatabase, dropTestDatabase, seedRing2Tenant, type Ring2TenantFixture } from '../ring2/db-harness.js';
import {
  admin, createApiKey, createConsoleSession, createUser, gatewayPool, type L6Tenant, mintToken,
} from '../layer6/l6-harness.js';
import { ilId } from '../helpers/il-id.js';
import { inRequest, type Key, noContext, refusal } from './bhfix5-harness.js';

const DB = 'il_erp_bh22_reopen_token_test';
let A: Ring2TenantFixture;
let approverId: string;
let ownerKey: Key;
let approverKey: Key;
let pool: Pool;

const q = <T = Record<string, unknown>>(sql: string, args: unknown[] = []) => admin(DB, async (c) => (await c.query(sql, args)).rows as T[]);
const gl = async (periodId: string) => (await q<{ s: string }>(`SELECT gl_status s FROM ledger.fiscal_periods WHERE id = $1`, [periodId]))[0]!.s;
const asT3 = <T>(key: Key, fn: Parameters<typeof inRequest<T>>[3]) => inRequest(DB, key, 'il_erp_tier3_post', fn);
const closePeriod = (tenantId: string, key: Key, actor: string, periodId: string) =>
  asT3(key, (c) => c.query(`SELECT ledger.close_period($1,$2,'CLOSED',$3)`, [tenantId, periodId, actor]));
const reopen = (tenantId: string, key: Key, actor: string, periodId: string, tokenId: string) =>
  asT3(key, (c) => c.query(`SELECT ledger.reopen_period($1,$2,$3,$4)`, [tenantId, periodId, actor, tokenId]));
const previewReopen = async (key: Key, periodId: string) => (await asT3(key, (c) =>
  c.query<{ r: { preview_id: string } }>(`SELECT ledger.reopen_period_approval_preview($1) r`, [periodId]))).rows[0]!.r.preview_id;
const tokenRow = async (id: string) => (await q<{ mode: string | null; consumed: boolean; preview: boolean }>(
  `SELECT approval_mode mode, consumed_at IS NOT NULL consumed, preview_id IS NOT NULL preview FROM ledger.approval_tokens WHERE id = $1`,
  [id]))[0]!;
const forgeSql = `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at)
                  VALUES ($1,'REOPEN_PERIOD',$2,$3,$4, now() + interval '10 minutes') RETURNING id`;

describe('BH-22 — approval tokens: no forging on the gateway login; reopen_period needs a console approval', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedRing2Tenant(DB, { environment: 'LIVE', vatId: '510000052', deductionsFileNo: '910000033', legalName: 'חברת בדיקה סינתטית בע"מ' });
    approverId = await createUser(DB, { tenantId: A.tenantId }, 'BOOKKEEPER', 'apprv');
    ownerKey = await createApiKey(DB, { tenantId: A.tenantId, env: 'LIVE' }, A.ownerId, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' });
    approverKey = await createApiKey(DB, { tenantId: A.tenantId, env: 'LIVE' }, approverId, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' });
    pool = gatewayPool(DB, 4);
  }, 300_000);

  afterAll(async () => {
    await pool?.end();
    await dropTestDatabase(DB);
  });

  it('the gateway login cannot insert an approval token without a request context (raw or in a bound session)', async () => {
    const raw = await refusal(noContext(DB, 'il_erp_tier3_post', A.tenantId, (c) =>
      c.query(forgeSql, [A.tenantId, A.periods2026[3], randomBytes(32), A.ownerId])));
    expect(raw.code).toBe('42501');
    // since 0640 (BH-23) RLS shows a context-less gateway tier role no row: tg_approval_tokens_guard (it runs first) sees
    // no active approver and refuses before the 0611 gate. The bound case below still reaches the 0611 gate.
    expect(raw.message).toMatch(/approved_by must be an active OWNER or BOOKKEEPER/);

    const bound = await refusal(noContext(DB, 'il_erp_tier3_post', A.tenantId, (c) =>
      c.query(forgeSql, [A.tenantId, A.periods2026[3], randomBytes(32), A.ownerId]), ownerKey));
    expect(bound.code).toBe('42501');
    expect(bound.message).toMatch(/APPROVAL_TOKEN_FORGERY_BLOCKED/);

    expect((await q<{ n: string }>(`SELECT count(*) n FROM ledger.approval_tokens WHERE tenant_id = $1 AND action_type = 'REOPEN_PERIOD'`,
      [A.tenantId]))[0]!.n).toBe('0');
  });

  it('a token without a console approval (admin-login insert) does not reopen a CLOSED period', async () => {
    const p = A.periods2026[3]!;
    await closePeriod(A.tenantId, ownerKey, A.ownerId, p);
    expect(await gl(p)).toBe('CLOSED');
    const tok = (await q<{ id: string }>(forgeSql, [A.tenantId, p, randomBytes(32), approverId]))[0]!.id;

    const e = await refusal(reopen(A.tenantId, ownerKey, A.ownerId, p, tok));
    expect(e.code).toBe('42501');
    expect(e.message).toMatch(/REOPEN_PERIOD_CONSOLE_APPROVAL_REQUIRED/);
    expect(await gl(p)).toBe('CLOSED');
    expect((await tokenRow(tok)).consumed).toBe(false);
  });

  it('DUAL: preview -> a second approver mints in the console -> the requester reopens; the approver itself cannot use it', async () => {
    const p = A.periods2026[4]!;
    expect((await refusal(previewReopen(ownerKey, p))).message).toMatch(/PERIOD_ALREADY_OPEN/);
    await closePeriod(A.tenantId, ownerKey, A.ownerId, p);

    const previewId = await previewReopen(ownerKey, p);
    const session = await createConsoleSession(DB, { tenantId: A.tenantId, env: 'LIVE' }, approverId, { mfa: 'WEBAUTHN' });
    const tok = await mintToken(pool, session, previewId);
    expect(await tokenRow(tok)).toEqual({ mode: 'DUAL', consumed: false, preview: true });

    // the approver acting with its own key: self-approval
    const self = await refusal(reopen(A.tenantId, approverKey, approverId, p, tok));
    expect(self.message).toMatch(/R3_SELF_APPROVAL/);
    expect(await gl(p)).toBe('CLOSED');

    await reopen(A.tenantId, ownerKey, A.ownerId, p, tok);
    expect(await gl(p)).toBe('OPEN');
    expect((await tokenRow(tok)).consumed).toBe(true);
    expect((await q<{ n: string }>(`SELECT count(*) n FROM ledger.audit_events WHERE tenant_id = $1 AND event_type = 'PERIOD_REOPENED'`,
      [A.tenantId]))[0]!.n).toBe('1');

    // replay: refused
    await closePeriod(A.tenantId, ownerKey, A.ownerId, p);
    expect((await refusal(reopen(A.tenantId, ownerKey, A.ownerId, p, tok))).message).toMatch(/consumed/);
    expect(await gl(p)).toBe('CLOSED');
  });

  it('solo tenant: preview -> OWNER step-up mint in the console -> the OWNER reopens', async () => {
    const vat = ilId('51000093');
    const tenantId = (await q<{ id: string }>(
      `INSERT INTO ledger.tenants (environment, vat_id, company_reg_id, legal_name, vat_filing_frequency, street, house_no, city, zip, solo_owner_mode)
       VALUES ('SANDBOX',$1,$1,'עסק יחיד סינתטי בע"מ','MONTHLY','הרצל','12','חיפה','3100001', true) RETURNING id`, [vat]))[0]!.id;
    const ownerId = await createUser(DB, { tenantId }, 'OWNER', 'solo');
    const key = await createApiKey(DB, { tenantId, env: 'SANDBOX' }, ownerId, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' });
    await admin(DB, async (c) => {
      await c.query('BEGIN');
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [tenantId]);
      await c.query(`SELECT ledger.iam_confirm_solo_owner_bootstrap($1)`, [tenantId]);
      await c.query('COMMIT');
    });
    await asT3(key, (c) => c.query(`SELECT * FROM ledger.open_fiscal_year($1, 2026)`, [tenantId]));
    const p = (await q<{ id: string }>(
      `SELECT fp.id FROM ledger.fiscal_periods fp JOIN ledger.fiscal_years y ON y.tenant_id = fp.tenant_id AND y.id = fp.fiscal_year_id
        WHERE fp.tenant_id = $1 AND y.tax_year = 2026 AND fp.period_code = '2026-02'`, [tenantId]))[0]!.id;
    await closePeriod(tenantId, key, ownerId, p);
    expect(await gl(p)).toBe('CLOSED');

    const previewId = await previewReopen(key, p);
    const t = { tenantId, env: 'SANDBOX' } as unknown as L6Tenant;
    // without a step-up the OWNER cannot approve its own request
    const plain = await createConsoleSession(DB, t, ownerId, { mfa: 'WEBAUTHN' });
    expect((await refusal(mintToken(pool, plain, previewId))).message).toMatch(/requested or created/);

    const stepped = await createConsoleSession(DB, t, ownerId, { mfa: 'WEBAUTHN', stepup: 'WEBAUTHN' });
    const tok = await mintToken(pool, stepped, previewId);
    expect(await tokenRow(tok)).toEqual({ mode: 'SOLO_OWNER_STEPUP', consumed: false, preview: true });
    await reopen(tenantId, key, ownerId, p, tok);
    expect(await gl(p)).toBe('OPEN');
    expect((await tokenRow(tok)).consumed).toBe(true);
  });
});
