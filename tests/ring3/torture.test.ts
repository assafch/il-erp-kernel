// Ring 3 Gate A3 — adversarial torture tests (#1–#46) on real PostgreSQL 16.
// 100% synthetic data. Every test attacks the database directly (tier roles through the
// gateway login, two-session READ COMMITTED races where the spec requires them).
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import {
  adminDbUrl,
  createFreshTestDatabase,
  dropTestDatabase,
  expectPgError,
  issueApprovalToken,
  openR3Session,
  Ring3TenantFixture,
  seedRing3Tenant,
  sha256,
  waitUntilBlocked,
  withR3,
} from './db-harness.js';

const TEST_DB = 'il_erp_ring3_torture_test';
const MIGRATIONS_DIR = path.resolve(__dirname, '../../db/migrations');

let A: Ring3TenantFixture; // LIVE, DUAL
let B: Ring3TenantFixture; // SANDBOX

const fp = (...parts: Array<string | number>) => sha256(parts.join('|'));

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

/** Run fn in an admin transaction that is ALWAYS rolled back (for destructive what-ifs). */
async function adminWhatIf(tenantId: string, fn: (c: Client) => Promise<void>): Promise<void> {
  const c = new Client({ connectionString: adminDbUrl(TEST_DB) });
  await c.connect();
  try {
    await c.query('BEGIN');
    await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [tenantId]);
    await fn(c);
  } finally {
    await c.query('ROLLBACK').catch(() => {});
    await c.end();
  }
}

interface BatchOpts {
  source: string;
  bankAccountId?: string | null;
  cardId?: string | null;
  acquirerId?: string | null;
  connId?: string | null;
  from: string;
  to: string;
  opening?: number | null;
  closing?: number | null;
  prev?: string | null;
}
async function insBatch(c: Client, t: Ring3TenantFixture, o: BatchOpts): Promise<string> {
  const r = await c.query<{ id: string }>(
    `INSERT INTO ledger.bank_feed_batches (tenant_id, source_kind, bank_account_id, corporate_card_id, card_acquirer_id,
       connection_id, prev_batch_id, period_from, period_to, opening_balance_minor, closing_balance_minor)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id`,
    [t.tenantId, o.source, o.bankAccountId ?? null, o.cardId ?? null, o.acquirerId ?? null, o.connId ?? null,
     o.prev ?? null, o.from, o.to, o.opening ?? null, o.closing ?? null]
  );
  return r.rows[0]!.id;
}

interface TxOpts {
  batchId: string;
  bankAccountId: string;
  extId?: string | null;
  providerTxId?: string | null;
  status?: 'PENDING' | 'BOOKED';
  amount: number;
  dir: 'INFLOW' | 'OUTFLOW';
  date: string;
  desc: string;
  entryRef?: string | null;
  raw?: object;
  running?: number | null;
  fpSeed?: string;
  ccy?: string;
}
async function insTx(c: Client, t: Ring3TenantFixture, o: TxOpts): Promise<string> {
  const status = o.status ?? 'BOOKED';
  const ccy = o.ccy ?? 'ILS';
  const r = await c.query<{ id: string }>(
    `INSERT INTO ledger.bank_feed_transactions (tenant_id, feed_scope, bank_account_id, batch_id, external_account_id,
       provider_tx_id, dedup_fingerprint, tx_status, tx_date, booking_date, value_date, direction, currency_code,
       amount_minor, base_agorot, entry_reference, description_raw, description_norm, raw_payload, running_balance_minor)
     VALUES ($1,'BANK_CHECKING',$2,$3,$4,$5,$6,$7,$8,$9,$9,$10,$11,$12,$13,$14,$15,$15,$16,$17) RETURNING id`,
    [t.tenantId, o.bankAccountId, o.batchId, o.extId ?? null, o.providerTxId ?? null,
     fp(o.bankAccountId, o.date, o.amount, o.dir, o.fpSeed ?? o.desc), status, o.date,
     status === 'BOOKED' ? o.date : null, o.dir, ccy, o.amount, ccy === 'ILS' ? o.amount : null,
     o.entryRef ?? null, o.desc, JSON.stringify(o.raw ?? {}), o.running ?? null]
  );
  return r.rows[0]!.id;
}

/** The approver mints its own token in its own verified session (R3 mint rule), committed. */
async function mintToken(t: Ring3TenantFixture, approverKey: string, action: string, approverId: string, target: string): Promise<string> {
  return withR3(TEST_DB, 'il_erp_tier3_post', t.tenantId, approverKey, (c) => issueApprovalToken(c, t.tenantId, action, approverId, target));
}

async function newExtAccount(t: Ring3TenantFixture, providerId: string, holderVat: string | null, allowBiz: boolean,
  kind = 'CHECKING', ccy = 'ILS'): Promise<string> {
  return withR3(TEST_DB, 'il_erp_treasury_worker', t.tenantId, null, async (c) =>
    (await c.query<{ id: string }>(
      `INSERT INTO ledger.open_banking_external_accounts (tenant_id, connection_id, provider_account_id,
         provider_account_kind, masked_account_no, currency_code, account_holder_vat_id, allow_business_flag)
       VALUES ($1,$2,$3,$4,'XXX-0000',$5,$6,$7) RETURNING id`,
      [t.tenantId, t.conn1, providerId, kind, ccy, holderVat, allowBiz]
    )).rows[0]!.id
  );
}

describe('Ring 3 Gate A3 — adversarial torture tests on PostgreSQL 16', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(TEST_DB);
    A = await seedRing3Tenant(TEST_DB, {
      environment: 'LIVE', vatId: '510000011', deductionsFileNo: '910000017', legalName: 'חברה סינתטית טבעת 3 בע"מ',
    });
    B = await seedRing3Tenant(TEST_DB, {
      environment: 'SANDBOX', vatId: '510000029', deductionsFileNo: '910000025', legalName: 'חברת סנדבוקס טבעת 3 בע"מ',
    });
  }, 120_000);

  afterAll(async () => {
    await dropTestDatabase(TEST_DB);
  });

  // --------------------------------------------------------------------------
  it('#1 PSD2 firewall: missing / UNLINKED / EXCLUDED external account or contradicting account is blocked', async () => {
    const ext2 = await newExtAccount(A, 'ext-unlinked-1', '510000011', true);
    const ext3 = await newExtAccount(A, 'ext-private-1', '000000018', false);
    await withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1, (c) =>
      c.query(`SELECT ledger.exclude_external_account($1,$2)`, [A.tenantId, ext3]));

    await withR3(TEST_DB, 'il_erp_treasury_worker', A.tenantId, null, async (c) => {
      const b = await insBatch(c, A, { source: 'FINANCY_PSD2', bankAccountId: A.bank.ils, connId: A.conn1, from: '2026-01-01', to: '2026-01-31' });
      // positive control: a linked business account ingests
      await insTx(c, A, { batchId: b, bankAccountId: A.bank.ils, extId: A.ext1, providerTxId: 'p1-ok', amount: 1000, dir: 'INFLOW', date: '2026-01-05', desc: 'העברה סינתטית' });
      await c.query('SAVEPOINT s');
      await expectPgError(insTx(c, A, { batchId: b, bankAccountId: A.bank.ils, extId: null, providerTxId: 'p1-null', amount: 10, dir: 'INFLOW', date: '2026-01-05', desc: 'x' }), { code: '42501', msg: /R3_PSD2_FIREWALL/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await expectPgError(insTx(c, A, { batchId: b, bankAccountId: A.bank.ils, extId: ext2, providerTxId: 'p1-unl', amount: 10, dir: 'INFLOW', date: '2026-01-05', desc: 'x' }), { code: '42501', msg: /UNLINKED_HOLD/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await expectPgError(insTx(c, A, { batchId: b, bankAccountId: A.bank.ils, extId: ext3, providerTxId: 'p1-exc', amount: 10, dir: 'INFLOW', date: '2026-01-05', desc: 'x' }), { code: '42501', msg: /EXCLUDED_PRIVATE/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await expectPgError(insTx(c, A, { batchId: b, bankAccountId: A.bank.b, extId: A.ext1, providerTxId: 'p1-mis', amount: 10, dir: 'INFLOW', date: '2026-01-05', desc: 'x' }), { code: '23514', msg: /R3_FEED_BATCH_ACCOUNT_MISMATCH/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
    });
  });

  it('#2 EXCLUDED_PRIVATE is final; LINKED -> EXCLUDED quarantines history; non-business link needs a foreign approver token', async () => {
    const ext4 = await newExtAccount(A, 'ext-biz-4', '510000011', true);
    // the worker cannot self-link (fail-closed insert / binding gate)
    await withR3(TEST_DB, 'il_erp_treasury_worker', A.tenantId, null, async (c) => {
      await expectPgError(c.query(`UPDATE ledger.open_banking_external_accounts SET binding_status='LINKED_BANK', bank_account_id=$2, approved_by=$3, approved_at=now() WHERE id=$1`, [ext4, A.bank.b, A.ownerId]), { code: '42501', msg: /R3_OBEA_DIRECT_BINDING/ });
    });
    await withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1, (c) =>
      c.query(`SELECT ledger.link_external_account($1,$2,$3,NULL,NULL)`, [A.tenantId, ext4, A.bank.b]));
    const rows = await withR3(TEST_DB, 'il_erp_treasury_worker', A.tenantId, null, async (c) => {
      const b = await insBatch(c, A, { source: 'FINANCY_PSD2', bankAccountId: A.bank.b, connId: A.conn1, from: '2026-01-01', to: '2026-01-31' });
      return [
        await insTx(c, A, { batchId: b, bankAccountId: A.bank.b, extId: ext4, providerTxId: 'p2-a', amount: 500, dir: 'OUTFLOW', date: '2026-01-07', desc: 'חיוב סינתטי' }),
        await insTx(c, A, { batchId: b, bankAccountId: A.bank.b, extId: ext4, providerTxId: 'p2-b', amount: 700, dir: 'INFLOW', date: '2026-01-08', desc: 'זיכוי סינתטי' }),
      ];
    });
    await withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1, (c) =>
      c.query(`SELECT ledger.exclude_external_account($1,$2)`, [A.tenantId, ext4]));
    const q = await admin((c) => c.query<{ n: string }>(`SELECT count(*) n FROM ledger.bank_feed_transactions WHERE id = ANY($1) AND quarantined`, [rows]));
    expect(q.rows[0]!.n).toBe('2');
    // EXCLUDED -> LINKED is blocked, by function and by direct write
    await withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1, async (c) => {
      await c.query('SAVEPOINT s');
      await expectPgError(c.query(`SELECT ledger.link_external_account($1,$2,$3,NULL,NULL)`, [A.tenantId, ext4, A.bank.b]), { code: '42501', msg: /R3_EXCLUDED_PRIVATE_IRREVERSIBLE/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await expectPgError(c.query(`UPDATE ledger.open_banking_external_accounts SET binding_status='UNLINKED_HOLD' WHERE id=$1`, [ext4]), { code: '42501', msg: /R3_EXCLUDED_PRIVATE_IRREVERSIBLE/ });
    });
    // holder VAT <> tenant VAT: token required, self-approved token refused, foreign approver accepted
    const ext6 = await newExtAccount(A, 'ext-nonbiz-6', '000000018', false);
    await withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1, async (c) => {
      await c.query('SAVEPOINT s');
      await expectPgError(c.query(`SELECT ledger.link_external_account($1,$2,$3,NULL,NULL)`, [A.tenantId, ext6, A.bank.b]), { code: '42501', msg: /R3_TOKEN_REQUIRED/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      const selfTok = await issueApprovalToken(c, A.tenantId, 'LINK_NON_BUSINESS_BANK_ACCOUNT', A.ownerId, ext6);
      await expectPgError(c.query(`SELECT ledger.link_external_account($1,$2,$3,NULL,$4)`, [A.tenantId, ext6, A.bank.b, selfTok]), { code: '42501', msg: /R3_SELF_APPROVAL/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      // forging: U1 mints a token naming U3 as approver
      await expectPgError(issueApprovalToken(c, A.tenantId, 'LINK_NON_BUSINESS_BANK_ACCOUNT', A.u3Id, ext6), { code: '42501', msg: /APPROVAL_TOKEN_SESSION_ACTOR_MISMATCH/ });
    });
    const tok = await mintToken(A, A.keys.u3, 'LINK_NON_BUSINESS_BANK_ACCOUNT', A.u3Id, ext6);
    await withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1, (c) =>
      c.query(`SELECT ledger.link_external_account($1,$2,$3,NULL,$4)`, [A.tenantId, ext6, A.bank.b, tok]));
  });

  it('#3 credentials isolated from every tier; every Ring 3 guard function rejects a foreign tenant / LIVE<->SANDBOX with 42501', async () => {
    for (const role of ['il_erp_tier1_ro', 'il_erp_tier3_post', 'il_erp_cpa_auditor'] as const) {
      await withR3(TEST_DB, role, A.tenantId, null, async (c) => {
        await expectPgError(c.query(`SELECT * FROM ledger.open_banking_credentials`), { code: '42501' });
      });
    }
    await withR3(TEST_DB, 'il_erp_treasury_worker', A.tenantId, null, async (c) => {
      await c.query(`SELECT count(*) FROM ledger.open_banking_credentials`); // the worker may read its own secrets
    });
    // every Ring 3 function whose first parameter is p_tenant_id, parsed from the migration sources (no hand list)
    const srcNames = new Set<string>();
    for (const f of fs.readdirSync(MIGRATIONS_DIR).filter((x) => /^00(1[5-9]|[2-9]\d)_ring3.*\.sql$/.test(x))) {
      for (const m of fs.readFileSync(path.join(MIGRATIONS_DIR, f), 'utf8').matchAll(/CREATE (?:OR REPLACE )?FUNCTION ledger\.(\w+)\(\s*p_tenant_id\s+UUID/gi)) srcNames.add(m[1]!);
    }
    const fns = await admin((c) => c.query<{ sig: string; types: string[]; secdef: boolean }>(
      `SELECT p.proname AS sig, p.prosecdef AS secdef, ARRAY(SELECT format_type(t, NULL) FROM unnest(p.proargtypes) t) AS types
         FROM pg_proc p WHERE p.pronamespace = 'ledger'::regnamespace AND p.proname = ANY($1)`, [[...srcNames]]));
    expect(fns.rows.map((r) => r.sig).sort()).toEqual([...srcNames].sort());
    expect(fns.rows.length).toBeGreaterThanOrEqual(9);
    // SECURITY DEFINER bypasses RLS, so each one must reject a foreign tenant itself
    for (const [ctx, foreign] of [[A, B], [B, A]] as const) {
      for (const f of fns.rows.filter((r) => r.secdef)) {
        const args = f.types.map((t, i) => (i === 0 ? `$1::uuid` : `NULL::${t}`)).join(', ');
        const c = new Client({ connectionString: adminDbUrl(TEST_DB) });
        await c.connect();
        try {
          await c.query('BEGIN');
          await c.query(`SET LOCAL ROLE il_erp_guard`);
          await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [ctx.tenantId]);
          await expectPgError(c.query(`SELECT ledger.${f.sig}(${args})`, [foreign.tenantId]), { code: '42501', msg: /R3_TENANT_CONTEXT_MISMATCH/ })
            .catch((e: Error) => { throw new Error(`ledger.${f.sig}: ${e.message}`); });
        } finally {
          await c.query('ROLLBACK').catch(() => {});
          await c.end();
        }
      }
    }
  });

  it('#4 four currency sub-accounts on one Israeli account succeed; same-currency duplicate or non-BANK GL is blocked', async () => {
    await withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1, async (c) => {
      for (const [code, ccy, gl] of [['BA-USD', 'USD', A.r3Accounts.bankUsd], ['BA-GBP', 'GBP', A.r3Accounts.bankGbp]] as const) {
        await c.query(
          `INSERT INTO ledger.bank_accounts (tenant_id, bank_account_code, account_label, institution_kind, bank_code, branch_no, account_no_norm, currency_code, gl_account_id)
           VALUES ($1,$2,'תת-חשבון','ISRAELI_BANK',12,600,$3,$4,$5)`, [A.tenantId, code, A.validAccounts12[0], ccy, gl]);
      }
      const n = await c.query<{ n: string }>(`SELECT count(*) n FROM ledger.bank_accounts WHERE bank_code=12 AND branch_no=600 AND account_no_norm=$1`, [A.validAccounts12[0]]);
      expect(n.rows[0]!.n).toBe('4');
      await c.query('SAVEPOINT s');
      await expectPgError(c.query(
        `INSERT INTO ledger.bank_accounts (tenant_id, bank_account_code, account_label, institution_kind, bank_code, branch_no, account_no_norm, currency_code, gl_account_id)
         VALUES ($1,'BA-EUR2','כפול','ISRAELI_BANK',12,600,$2,'EUR',$3)`, [A.tenantId, '0' + A.validAccounts12[0], A.r3Accounts.bankGbp]), { code: '23505' });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await expectPgError(c.query(
        `INSERT INTO ledger.bank_accounts (tenant_id, bank_account_code, account_label, institution_kind, bank_code, branch_no, account_no_norm, currency_code, gl_account_id)
         VALUES ($1,'BA-BAD','לא בנק','ISRAELI_BANK',12,600,$2,'ILS',$3)`, [A.tenantId, A.validAccounts12[1], A.r3Accounts.cashInTransit]), { code: '23503' });
    });
  });

  it('#5 PENDING without booking_date ingests; BOOKED needs dates; BOOKED amounts immutable; PENDING->BOOKED id change becomes an alias', async () => {
    await withR3(TEST_DB, 'il_erp_treasury_worker', A.tenantId, null, async (c) => {
      const b = await insBatch(c, A, { source: 'FINANCY_PSD2', bankAccountId: A.bank.ils, connId: A.conn1, from: '2026-02-01', to: '2026-02-28' });
      const pend = await insTx(c, A, { batchId: b, bankAccountId: A.bank.ils, extId: A.ext1, providerTxId: 'pend-1', status: 'PENDING', amount: 4200, dir: 'OUTFLOW', date: '2026-02-03', desc: 'ממתין סינתטי' });
      await c.query('SAVEPOINT s');
      await expectPgError(c.query(`UPDATE ledger.bank_feed_transactions SET tx_status='BOOKED' WHERE id=$1`, [pend]), { code: '23514' });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await c.query(`UPDATE ledger.bank_feed_transactions SET tx_status='BOOKED', booking_date='2026-02-04', value_date='2026-02-04', provider_tx_id='book-1' WHERE id=$1`, [pend]);
      const al = await c.query<{ canonical_feed_tx_id: string }>(`SELECT canonical_feed_tx_id FROM ledger.bank_feed_provider_aliases WHERE alias_provider_tx_id='pend-1'`);
      expect(al.rows).toEqual([{ canonical_feed_tx_id: pend }]);
      await c.query('SAVEPOINT s2');
      await expectPgError(c.query(`UPDATE ledger.bank_feed_transactions SET amount_minor=1 WHERE id=$1`, [pend]), { code: '42501', msg: /R3_FEED_BOOKED_IMMUTABLE/ });
      await c.query('ROLLBACK TO SAVEPOINT s2');
      // the provider re-sends the old PENDING id: no second row
      await expectPgError(insTx(c, A, { batchId: b, bankAccountId: A.bank.ils, extId: A.ext1, providerTxId: 'pend-1', status: 'PENDING', amount: 4200, dir: 'OUTFLOW', date: '2026-02-03', desc: 'ממתין סינתטי' }), { code: '23505', msg: /R3_FEED_ALIAS_DUPLICATE/ });
    });
  });

  it('#6 re-consent under a new external account = 0 duplicates; overlapping CSVs flagged; same-batch twins stay UNIQUE_OK; no self-classification', async () => {
    // initial PSD2 history
    await withR3(TEST_DB, 'il_erp_treasury_worker', A.tenantId, null, async (c) => {
      const b = await insBatch(c, A, { source: 'FINANCY_PSD2', bankAccountId: A.bank.ils, connId: A.conn1, from: '2026-03-01', to: '2026-03-31' });
      for (let i = 0; i < 5; i++) await insTx(c, A, { batchId: b, bankAccountId: A.bank.ils, extId: A.ext1, providerTxId: `rc-${i}`, amount: 100 + i, dir: 'INFLOW', date: '2026-03-0' + (i + 1), desc: `תקבול ${i}` });
    });
    const ext5 = await newExtAccount(A, 'ext-reconsent', '510000011', true);
    await withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1, (c) =>
      c.query(`SELECT ledger.link_external_account($1,$2,$3,NULL,NULL)`, [A.tenantId, ext5, A.bank.ils]));
    await withR3(TEST_DB, 'il_erp_treasury_worker', A.tenantId, null, async (c) => {
      const b2 = await insBatch(c, A, { source: 'FINANCY_PSD2', bankAccountId: A.bank.ils, connId: A.conn1, from: '2026-03-01', to: '2026-03-31' });
      let inserted = 0;
      for (let i = 0; i < 5; i++) {
        const r = await c.query(
          `INSERT INTO ledger.bank_feed_transactions (tenant_id, feed_scope, bank_account_id, batch_id, external_account_id, provider_tx_id,
             dedup_fingerprint, tx_status, booking_date, value_date, direction, amount_minor, base_agorot, description_raw, description_norm)
           VALUES ($1,'BANK_CHECKING',$2,$3,$4,$5,$6,'BOOKED',$7,$7,'INFLOW',$8,$8,'תקבול','תקבול')
           ON CONFLICT (tenant_id, account_key, provider_tx_id) WHERE provider_tx_id IS NOT NULL AND tx_status <> 'DROPPED' DO NOTHING`,
          [A.tenantId, A.bank.ils, b2, ext5, `rc-${i}`, fp('x', i), '2026-03-0' + (i + 1), 100 + i]);
        inserted += r.rowCount ?? 0;
      }
      expect(inserted).toBe(0);
    });
    // two overlapping BANK_CSV files of the same account
    const [batch1, batch2, twinA, twinB, overlap] = await withR3(TEST_DB, 'il_erp_treasury_worker', A.tenantId, A.keys.u1, async (c) => {
      const b1 = await insBatch(c, A, { source: 'BANK_CSV', bankAccountId: A.bank.b, from: '2026-04-01', to: '2026-04-15' });
      const tA = await insTx(c, A, { batchId: b1, bankAccountId: A.bank.b, amount: 1290, dir: 'OUTFLOW', date: '2026-04-10', desc: 'עמלת בנק', fpSeed: 'fee' });
      const tB = await insTx(c, A, { batchId: b1, bankAccountId: A.bank.b, amount: 1290, dir: 'OUTFLOW', date: '2026-04-10', desc: 'עמלת בנק', fpSeed: 'fee' });
      const b2 = await insBatch(c, A, { source: 'BANK_CSV', bankAccountId: A.bank.b, from: '2026-04-10', to: '2026-04-30' });
      const ov = await insTx(c, A, { batchId: b2, bankAccountId: A.bank.b, amount: 1290, dir: 'OUTFLOW', date: '2026-04-10', desc: 'עמלת בנק', fpSeed: 'fee' });
      return [b1, b2, tA, tB, ov];
    });
    const st = await admin((c) => c.query<{ id: string; overlap_status: string }>(
      `SELECT id, overlap_status FROM ledger.bank_feed_transactions WHERE batch_id = ANY($1)`, [[batch1, batch2]]));
    const by = Object.fromEntries(st.rows.map((r) => [r.id, r.overlap_status]));
    expect(by[twinA]).toBe('UNIQUE_OK');
    expect(by[twinB]).toBe('UNIQUE_OK');
    expect(by[overlap]).toBe('SUSPECTED_OVERLAP');
    // no client-side classification, and the importer cannot decide its own overlap
    await withR3(TEST_DB, 'il_erp_treasury_worker', A.tenantId, A.keys.u1, async (c) => {
      await expectPgError(c.query(`UPDATE ledger.bank_feed_transactions SET overlap_status='CONFIRMED_DISTINCT', overlap_decided_by=$2, overlap_decided_at=now() WHERE id=$1`, [overlap, A.ownerId]), { code: '42501', msg: /CLASSIFICATION_IS_SERVER_SIDE/ });
    });
    await withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1, async (c) => {
      await c.query('SAVEPOINT s');
      await expectPgError(c.query(`UPDATE ledger.bank_feed_transactions SET overlap_status='CONFIRMED_DISTINCT' WHERE id=$1`, [overlap]), { code: '42501', msg: /permission denied/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await expectPgError(c.query(`SELECT ledger.decide_feed_overlap($1,$2,true,$3,NULL)`, [A.tenantId, overlap, twinA]), { code: '42501', msg: /R3_SELF_APPROVAL/ });
    });
    await withR3(TEST_DB, 'il_erp_tier2_draft', A.tenantId, A.keys.u2, async (c) => {
      await expectPgError(c.query(`UPDATE ledger.bank_feed_transactions SET overlap_status='CONFIRMED_DISTINCT' WHERE id=$1`, [overlap]), { code: '42501' });
    });
    // a TIER2 key bound into a tier-3 session is not a Ring 3 actor. Since L6 phase 2 (0311) the permission guard runs
    // first: the OPERATOR lacks bank.feed_review (TIER3_POST only), so the refusal is L5403 before R3_ACTOR_NOT_BOUND.
    await withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u2, async (c) => {
      await expectPgError(c.query(`SELECT ledger.decide_feed_overlap($1,$2,true,$3,NULL)`, [A.tenantId, overlap, twinA]), { code: 'L5403', msg: /PERMISSION_DENIED/ });
    });
    await withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u3, (c) =>
      c.query(`SELECT ledger.decide_feed_overlap($1,$2,true,$3,NULL)`, [A.tenantId, overlap, twinA]));
    const fin = await admin((c) => c.query<{ overlap_status: string; triage_status: string }>(`SELECT overlap_status, triage_status FROM ledger.bank_feed_transactions WHERE id=$1`, [overlap]));
    expect(fin.rows[0]).toEqual({ overlap_status: 'CONFIRMED_DUPLICATE', triage_status: 'IGNORED_DUPLICATE' });
  });

  it('#16 (schema half) FX_BROKER_SUPPLIER_PAY does not exist; CANCELLED with a leg-1 JE requires its reversal', async () => {
    await withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1, async (c) => {
      await c.query('SAVEPOINT s');
      await expectPgError(c.query(
        `INSERT INTO ledger.treasury_transfers (tenant_id, transfer_kind, transfer_date, source_bank_account_id, dest_bank_account_id,
           source_currency_code, source_amount_minor, source_base_agorot, dest_currency_code, dest_amount_minor, dest_base_agorot)
         VALUES ($1,'FX_BROKER_SUPPLIER_PAY','2026-01-10',$2,$3,'ILS',100,100,'ILS',100,100)`, [A.tenantId, A.bank.ils, A.bank.b]), { code: '23514' });
      await c.query('ROLLBACK TO SAVEPOINT s');
      const con = await c.query<{ def: string }>(`SELECT pg_get_constraintdef(oid) def FROM pg_constraint WHERE conname='ck_tt_cancel_reversal'`);
      expect(con.rows[0]!.def).toMatch(/leg1_reversal_je_id IS NOT NULL/);
    });
  });

  it('#20 Anti-BEC: no direct supplier bank write (even with a wrong table GRANT), no sealed insert with bank data, no duplicate active VAT; maker-checker works', async () => {
    await withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1, async (c) => {
      await expectPgError(c.query(`UPDATE ledger.suppliers SET bank_account='999999' WHERE id=$1`, [A.suppliers.local1]), { code: '42501', msg: /permission denied/ });
    });
    // a mistaken table-wide GRANT does not open the door: the trigger still blocks
    await adminWhatIf(A.tenantId, async (c) => {
      await c.query(`GRANT UPDATE ON ledger.suppliers TO il_erp_tier3_post`);
      await c.query(`SET LOCAL ROLE il_erp_tier3_post`);
      await expectPgError(c.query(`UPDATE ledger.suppliers SET bank_code='12', bank_branch='600', bank_account=$2 WHERE id=$1`, [A.suppliers.local1, A.validAccounts12[3]]), { code: '42501', msg: /ANTI_BEC_DIRECT_BANK_UPDATE/ });
    });
    // after migration seal, even a superuser-path INSERT with bank data is refused by the trigger
    await adminWhatIf(A.tenantId, async (c) => {
      await c.query(`ALTER TABLE ledger.tenants DISABLE TRIGGER USER`);
      await c.query(`UPDATE ledger.tenants SET migration_sealed_at = now() WHERE id=$1`, [A.tenantId]);
      await c.query(`ALTER TABLE ledger.tenants ENABLE TRIGGER USER`);
      await expectPgError(c.query(
        `INSERT INTO ledger.suppliers (tenant_id, supplier_no, form856_supplier_num, gl_account_id, supplier_kind, tax_classification, entity_type_856, legal_name, vat_id, bank_code, bank_branch, bank_account)
         VALUES ($1,'S-BEC','299001',$2,'LOCAL','IL_STANDARD','2','ספק BEC סינתטי','510000086','12','600',$3)`, [A.tenantId, A.r2Accounts.apSupplier2, A.validAccounts12[4]]), { code: '42501', msg: /ANTI_BEC_SEALED_INSERT/ });
    });
    await withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1, async (c) => {
      await expectPgError(c.query(
        `INSERT INTO ledger.suppliers (tenant_id, supplier_no, form856_supplier_num, gl_account_id, supplier_kind, tax_classification, entity_type_856, legal_name, vat_id)
         VALUES ($1,'S-DUP','299002',$2,'LOCAL','IL_STANDARD','2','כפיל סינתטי','510000060')`, [A.tenantId, A.r2Accounts.apSupplier2]), { code: '23505' });
    });
    // maker-checker: requester cannot approve; approver token must come from a third user
    const req = await withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1, async (c) =>
      (await c.query<{ id: string }>(`SELECT ledger.request_supplier_bank_change($1,$2,'12','600',$3,NULL,NULL,'שיחת אימות סינתטית') id`, [A.tenantId, A.suppliers.local1, A.validAccounts12[2]])).rows[0]!.id);
    const tokU3 = await mintToken(A, A.keys.u3, 'APPROVE_SUPPLIER_BANK_CHANGE', A.u3Id, req);
    const tokOwner = await mintToken(A, A.keys.u1, 'APPROVE_SUPPLIER_BANK_CHANGE', A.ownerId, req);
    // the requester executes with a valid foreign token: still self-approval
    await withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1, async (c) => {
      await expectPgError(c.query(`SELECT ledger.approve_supplier_bank_change($1,$2,$3)`, [A.tenantId, req, tokU3]), { code: '42501', msg: /R3_SELF_APPROVAL/ });
    });
    // a checker executes with a token approved by the requester: self-approval
    await withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u3, async (c) => {
      await expectPgError(c.query(`SELECT ledger.approve_supplier_bank_change($1,$2,$3)`, [A.tenantId, req, tokOwner]), { code: '42501', msg: /R3_SELF_APPROVAL/ });
    });
    // the requester cannot mint a token in the checker's name
    await withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1, async (c) => {
      await expectPgError(issueApprovalToken(c, A.tenantId, 'APPROVE_SUPPLIER_BANK_CHANGE', A.u3Id, req), { code: '42501', msg: /APPROVAL_TOKEN_SESSION_ACTOR_MISMATCH/ });
    });
    await withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u3, (c) =>
      c.query(`SELECT ledger.approve_supplier_bank_change($1,$2,$3)`, [A.tenantId, req, tokU3]));
    const s = await admin((c) => c.query<{ bank_account: string }>(`SELECT bank_account FROM ledger.suppliers WHERE id=$1`, [A.suppliers.local1]));
    expect(s.rows[0]!.bank_account).toBe(A.validAccounts12[2]);
    await withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1, async (c) => {
      await expectPgError(c.query(`UPDATE ledger.supplier_bank_change_requests SET status='CANCELLED', decided_at=now() WHERE id=$1`, [req]), { code: '42501' });
    });
  });

  it('#21 actor spoofing is refused; unbound sessions cannot act; solo_owner_mode is one-way; DUAL keeps two approvers', async () => {
    await withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1, async (c) => {
      await c.query('SAVEPOINT s');
      await expectPgError(c.query(
        `INSERT INTO ledger.payment_runs (tenant_id, rail, source_bank_account_id, payment_date, currency_code, created_by)
         VALUES ($1,'MASAV_IL',$2,'2026-05-10','ILS',$3)`, [A.tenantId, A.bank.ils, A.operatorId]), { code: '42501', msg: /R3_ACTOR_SPOOFED/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      const r = await c.query<{ created_by: string }>(
        `INSERT INTO ledger.payment_runs (tenant_id, rail, source_bank_account_id, payment_date, currency_code)
         VALUES ($1,'MASAV_IL',$2,'2026-05-10','ILS') RETURNING created_by`, [A.tenantId, A.bank.ils]);
      expect(r.rows[0]!.created_by).toBe(A.ownerId);
      await expectPgError(c.query(`UPDATE ledger.payment_runs SET created_by=$2 WHERE tenant_id=$1`, [A.tenantId, A.operatorId]), { code: '42501', msg: /R3_ACTOR_COLUMN_IMMUTABLE/ });
    });
    await withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, null, async (c) => {
      await expectPgError(c.query(
        `INSERT INTO ledger.payment_runs (tenant_id, rail, source_bank_account_id, payment_date, currency_code)
         VALUES ($1,'MASAV_IL',$2,'2026-05-10','ILS')`, [A.tenantId, A.bank.ils]), { code: '42501', msg: /R3_ACTOR_NOT_BOUND/ });
    });
    // revoked key: binding refused at the source
    await adminWhatIf(A.tenantId, async (c) => {
      await c.query(`UPDATE ledger.api_keys SET revoked_at = now() WHERE key_hash = $1`, [sha256(A.keys.u2)]);
      await c.query(`SET LOCAL ROLE il_erp_tier3_post`);
      await expectPgError(c.query(`SELECT ledger.bind_authenticated_session($1,$2)`, [A.tenantId, A.keys.u2]), { code: '42501' });
    });
    // solo_owner_mode: true -> false allowed once, never back
    await admin(async (c) => {
      await c.query(`UPDATE ledger.tenants SET solo_owner_mode = false WHERE id=$1`, [B.tenantId]);
      await expectPgError(c.query(`UPDATE ledger.tenants SET solo_owner_mode = true WHERE id=$1`, [B.tenantId]), { code: '42501', msg: /R3_SOLO_OWNER_ONE_WAY/ });
    }).catch((e) => { throw e; });
    // DUAL tenant: the approver floor is two active approvers
    const s = await openR3Session(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1);
    try {
      // OPERATOR is not an approver (Ring 1: approved_by must be OWNER/BOOKKEEPER): removing it is free
      await s.client.query(`UPDATE ledger.users SET is_active=false WHERE id=$1`, [A.operatorId]);
      await s.client.query('SAVEPOINT f');
      await expectPgError(s.client.query(`UPDATE ledger.users SET is_active=false WHERE id=$1`, [A.u3Id]), { code: '42501', msg: /R3_DUAL_APPROVER_FLOOR/ });
      await s.client.query('ROLLBACK TO SAVEPOINT f');
      await expectPgError(s.client.query(`UPDATE ledger.users SET role='OPERATOR' WHERE id=$1`, [A.u3Id]), { code: '42501', msg: /R3_DUAL_APPROVER_FLOOR/ });
    } finally {
      await s.client.query('ROLLBACK').catch(() => {});
      await s.client.end();
    }
  });

  it('#35 continuity: client cannot claim VERIFIED; gap / sum break / PSD2 running-balance break => MISMATCH', async () => {
    await withR3(TEST_DB, 'il_erp_treasury_worker', A.tenantId, null, async (c) => {
      await c.query('SAVEPOINT s');
      await expectPgError(c.query(
        `INSERT INTO ledger.bank_feed_batches (tenant_id, source_kind, bank_account_id, period_from, period_to, opening_balance_minor, closing_balance_minor, balance_continuity_status)
         VALUES ($1,'BANK_CSV',$2,'2026-06-01','2026-06-30',0,0,'VERIFIED')`, [A.tenantId, A.bank.b]), { code: '42501', msg: /R3_CONTINUITY_IS_SERVER_SIDE/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      const b1 = await insBatch(c, A, { source: 'BANK_CSV', bankAccountId: A.bank.b, from: '2026-06-01', to: '2026-06-30', opening: 100000, closing: 150000 });
      await insTx(c, A, { batchId: b1, bankAccountId: A.bank.b, amount: 70000, dir: 'INFLOW', date: '2026-06-05', desc: 'תקבול רצף' });
      await insTx(c, A, { batchId: b1, bankAccountId: A.bank.b, amount: 20000, dir: 'OUTFLOW', date: '2026-06-06', desc: 'תשלום רצף' });
      expect((await c.query(`SELECT ledger.verify_feed_batch_continuity($1,$2) s`, [A.tenantId, b1])).rows[0].s).toBe('VERIFIED');
      await c.query('ROLLBACK TO SAVEPOINT s');
    });
    await withR3(TEST_DB, 'il_erp_treasury_worker', A.tenantId, null, async (c) => {
      const b1 = await insBatch(c, A, { source: 'BANK_CSV', bankAccountId: A.bank.b, from: '2026-07-01', to: '2026-07-31', opening: 0, closing: 5000 });
      await insTx(c, A, { batchId: b1, bankAccountId: A.bank.b, amount: 5000, dir: 'INFLOW', date: '2026-07-02', desc: 'יולי' });
      expect((await c.query(`SELECT ledger.verify_feed_batch_continuity($1,$2) s`, [A.tenantId, b1])).rows[0].s).toBe('VERIFIED');
      // a 3-day gap between statements
      const gap = await insBatch(c, A, { source: 'BANK_CSV', bankAccountId: A.bank.b, from: '2026-08-04', to: '2026-08-31', opening: 5000, closing: 5000, prev: b1 });
      expect((await c.query(`SELECT ledger.verify_feed_batch_continuity($1,$2) s`, [A.tenantId, gap])).rows[0].s).toBe('MISMATCH');
      // opening + SUM <> closing
      const bad = await insBatch(c, A, { source: 'BANK_CSV', bankAccountId: A.bank.b, from: '2026-08-01', to: '2026-08-31', opening: 5000, closing: 9000, prev: b1 });
      await insTx(c, A, { batchId: bad, bankAccountId: A.bank.b, amount: 3000, dir: 'INFLOW', date: '2026-08-03', desc: 'אוגוסט' });
      expect((await c.query(`SELECT ledger.verify_feed_batch_continuity($1,$2) s`, [A.tenantId, bad])).rows[0].s).toBe('MISMATCH');
      await c.query('SAVEPOINT m');
      await expectPgError(c.query(`UPDATE ledger.bank_feed_batches SET balance_continuity_status='VERIFIED' WHERE id=$1`, [bad]), { code: '42501', msg: /R3_CONTINUITY_IS_SERVER_SIDE/ });
      await c.query('ROLLBACK TO SAVEPOINT m');
      // PSD2 running balance chain broken mid-batch (sum still matches)
      const psd = await insBatch(c, A, { source: 'FINANCY_PSD2', bankAccountId: A.bank.ils, connId: A.conn1, from: '2026-09-01', to: '2026-09-30', opening: 1000, closing: 1300 });
      await insTx(c, A, { batchId: psd, bankAccountId: A.bank.ils, extId: A.ext1, providerTxId: 'rb-1', amount: 200, dir: 'INFLOW', date: '2026-09-02', desc: 'א', running: 1200 });
      await insTx(c, A, { batchId: psd, bankAccountId: A.bank.ils, extId: A.ext1, providerTxId: 'rb-2', amount: 100, dir: 'INFLOW', date: '2026-09-03', desc: 'ב', running: 1250 });
      expect((await c.query(`SELECT ledger.verify_feed_batch_continuity($1,$2) s`, [A.tenantId, psd])).rows[0].s).toBe('MISMATCH');
    });
  });

  it('#38 3VL and exclusive-arc constraints', async () => {
    await withR3(TEST_DB, 'il_erp_treasury_worker', A.tenantId, null, async (c) => {
      const b = await insBatch(c, A, { source: 'BANK_CSV', bankAccountId: A.bank.b, from: '2026-10-01', to: '2026-10-31' });
      await c.query('SAVEPOINT s');
      await expectPgError(c.query(
        `INSERT INTO ledger.bank_feed_transactions (tenant_id, feed_scope, bank_account_id, batch_id, dedup_fingerprint, tx_status, booking_date, value_date,
           direction, amount_minor, base_agorot, description_raw, description_norm, installment_no, installment_total)
         VALUES ($1,'BANK_CHECKING',$2,$3,$4,'BOOKED','2026-10-02','2026-10-02','OUTFLOW',100,100,'x','x',NULL,-5)`, [A.tenantId, A.bank.b, b, fp('3vl')]), { code: '23514', msg: /ck_feed_installments/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await expectPgError(insBatch(c, A, { source: 'FINANCY_PSD2', connId: A.conn1, from: '2026-10-01', to: '2026-10-31' }), { code: '23514', msg: /ck_feed_batch_exclusive_arc/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await expectPgError(insBatch(c, A, { source: 'BANK_CSV', bankAccountId: A.bank.b, cardId: A.card1, from: '2026-10-01', to: '2026-10-31' }), { code: '23514', msg: /ck_feed_batch_exclusive_arc/ });
    });
    await withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1, async (c) => {
      await expectPgError(c.query(
        `INSERT INTO ledger.recon_rules (tenant_id, rule_name, feed_scope, bank_account_id, match_direction, match_field, match_operator, match_pattern,
           min_amount_agorot, max_amount_agorot, target_action, target_gl_account_id, evidence_ref)
         VALUES ($1,'3vl','BANK_CHECKING',$2,'OUTFLOW','DESCRIPTION_NORM','CONTAINS','עמלה',NULL,-10,'IDENTIFY_BANK_FEE',$3,'הסכם בנק')`, [A.tenantId, A.bank.b, A.r3Accounts.bankFee]), { code: '23514' });
    });
  });

  it('#39 a consumed approval token cannot be replayed on another action; a 16-digit PAN is refused in every feed text field', async () => {
    const req1 = await withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1, async (c) =>
      (await c.query<{ id: string }>(`SELECT ledger.request_supplier_bank_change($1,$2,'12','600',$3,NULL,NULL,'אימות א') id`, [A.tenantId, A.suppliers.local2, A.validAccounts12[5]])).rows[0]!.id);
    const tok = await withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u3, async (c) => {
      const t = await issueApprovalToken(c, A.tenantId, 'APPROVE_SUPPLIER_BANK_CHANGE', A.u3Id, req1);
      await c.query(`SELECT ledger.approve_supplier_bank_change($1,$2,$3)`, [A.tenantId, req1, t]);
      return t;
    });
    const req2 = await withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1, async (c) =>
      (await c.query<{ id: string }>(`SELECT ledger.request_supplier_bank_change($1,$2,'12','600',$3,NULL,NULL,'אימות ב') id`, [A.tenantId, A.suppliers.local2, A.validAccounts12[6]])).rows[0]!.id);
    await withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u3, async (c) => {
      await expectPgError(c.query(`SELECT ledger.approve_supplier_bank_change($1,$2,$3)`, [A.tenantId, req2, tok]), { code: '42501', msg: /R3_TOKEN_REPLAY/ });
    });
    await withR3(TEST_DB, 'il_erp_treasury_worker', A.tenantId, null, async (c) => {
      const b = await insBatch(c, A, { source: 'BANK_CSV', bankAccountId: A.bank.b, from: '2026-11-01', to: '2026-11-30' });
      const pans = ['4111111111111111', '4111 1111 1111 1111', '4111-1111-1111-1111'];
      await c.query('SAVEPOINT s');
      for (const pan of pans) {
        await expectPgError(insTx(c, A, { batchId: b, bankAccountId: A.bank.b, amount: 10, dir: 'OUTFLOW', date: '2026-11-02', desc: `רכישה ${pan}` }), { code: '23514', msg: /PCI_ZERO_PAN_VIOLATION/ });
        await c.query('ROLLBACK TO SAVEPOINT s');
        await expectPgError(insTx(c, A, { batchId: b, bankAccountId: A.bank.b, amount: 10, dir: 'OUTFLOW', date: '2026-11-02', desc: 'רכישה', raw: { card: { number: pan } } }), { code: '23514', msg: /PCI_ZERO_PAN_VIOLATION/ });
        await c.query('ROLLBACK TO SAVEPOINT s');
        await expectPgError(insTx(c, A, { batchId: b, bankAccountId: A.bank.b, amount: 10, dir: 'OUTFLOW', date: '2026-11-02', desc: 'רכישה', entryRef: pan.replace(/ /g, '') }), { code: '23514', msg: /PCI_ZERO_PAN_VIOLATION/ });
        await c.query('ROLLBACK TO SAVEPOINT s');
      }
      // a 16-digit non-Luhn reference is not a PAN and ingests
      await insTx(c, A, { batchId: b, bankAccountId: A.bank.b, amount: 10, dir: 'OUTFLOW', date: '2026-11-02', desc: 'אסמכתא 4111111111111112' });
    });
  });

  it('#42 BOI check digit + bank directory on bank_accounts, suppliers, supplier_bank_change_requests and customer_masav_mandates', async () => {
    const invalid = await admin((c) => c.query<{ b: number; br: number; a: string }>(
      `SELECT b, br, (SELECT a::text FROM generate_series(100000, 999999) a
                        WHERE NOT ledger.is_valid_il_bank_account(b::smallint, br::smallint, a::text) LIMIT 1) a
         FROM (VALUES (10,800),(11,100),(12,600),(13,50),(14,70),(17,30),(20,400),(31,10),(46,20),(52,160),(54,40)) v(b, br)`));
    expect(invalid.rows.every((r) => r.a !== null)).toBe(true);
    await withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1, async (c) => {
      await c.query('SAVEPOINT s');
      let i = 0;
      for (const r of invalid.rows) {
        await expectPgError(c.query(
          `INSERT INTO ledger.bank_accounts (tenant_id, bank_account_code, account_label, institution_kind, bank_code, branch_no, account_no_norm, currency_code, gl_account_id)
           VALUES ($1,$2,'שגוי','ISRAELI_BANK',$3,$4,$5,'ILS',$6)`, [A.tenantId, `BAD-${i++}`, r.b, r.br, r.a, A.r3Accounts.bankUsd]), { code: '23514', msg: /ck_bank_accounts_il_check_digit/ });
        await c.query('ROLLBACK TO SAVEPOINT s');
        await expectPgError(c.query(`SELECT ledger.request_supplier_bank_change($1,$2,$3,$4,$5,NULL,NULL,'x')`, [A.tenantId, A.suppliers.foreign1, String(r.b), String(r.br), r.a]), { code: '23514', msg: /ck_sbcr_il_check_digit/ });
        await c.query('ROLLBACK TO SAVEPOINT s');
        await expectPgError(c.query(
          `INSERT INTO ledger.customer_masav_mandates (tenant_id, customer_id, mandate_ref, bank_code, bank_branch, bank_account, valid_from)
           VALUES ($1,$2,'M-BAD',$3,$4,$5,'2026-01-01')`, [A.tenantId, A.customers.b2b1, String(r.b), String(r.br), r.a]), { code: '23514', msg: /ck_cmm_il_check_digit/ });
        await c.query('ROLLBACK TO SAVEPOINT s');
      }
      // check digit valid for branch 999, but the branch is not in the directory
      const okFor999 = (await c.query<{ a: string }>(`SELECT a::text a FROM generate_series(100000,999999) a WHERE ledger.is_valid_il_bank_account(12::smallint, 999::smallint, a::text) LIMIT 1`)).rows[0]!.a;
      await expectPgError(c.query(
        `INSERT INTO ledger.bank_accounts (tenant_id, bank_account_code, account_label, institution_kind, bank_code, branch_no, account_no_norm, currency_code, gl_account_id)
         VALUES ($1,'BAD-DIR','סניף לא קיים','ISRAELI_BANK',12,999,$2,'ILS',$3)`, [A.tenantId, okFor999, A.r3Accounts.bankUsd]), { code: '23503' });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await expectPgError(c.query(`SELECT ledger.request_supplier_bank_change($1,$2,'12','999',$3,NULL,NULL,'x')`, [A.tenantId, A.suppliers.foreign1, okFor999]), { code: '23503', msg: /R3_BANK_BRANCH_NOT_IN_DIRECTORY/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await expectPgError(c.query(
        `INSERT INTO ledger.customer_masav_mandates (tenant_id, customer_id, mandate_ref, bank_code, bank_branch, bank_account, valid_from)
         VALUES ($1,$2,'M-DIR','12','999',$3,'2026-01-01')`, [A.tenantId, A.customers.b2b1, okFor999]), { code: '23503', msg: /R3_BANK_BRANCH_NOT_IN_DIRECTORY/ });
    });
    // suppliers: the bank columns are not even writable by tier 3, so attack via the superuser path (pre-seal migration import)
    await adminWhatIf(A.tenantId, async (c) => {
      await c.query('SAVEPOINT s');
      // even the superuser path cannot UPDATE bank columns directly (Anti-BEC fires first)
      await expectPgError(c.query(`UPDATE ledger.suppliers SET bank_code='12', bank_branch='600', bank_account=$2 WHERE id=$1`, [A.suppliers.foreign1, invalid.rows[2]!.a]), { code: '42501', msg: /ANTI_BEC_DIRECT_BANK_UPDATE/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await expectPgError(c.query(
        `INSERT INTO ledger.suppliers (tenant_id, supplier_no, form856_supplier_num, gl_account_id, supplier_kind, tax_classification, entity_type_856, legal_name, vat_id, bank_code, bank_branch, bank_account)
         VALUES ($1,'S-CD','299004',$2,'LOCAL','IL_STANDARD','2','ספק ספרת ביקורת','510000102','12','600',$3)`, [A.tenantId, A.r2Accounts.apSupplier2, invalid.rows[2]!.a]), { code: '23514', msg: /ck_suppliers_il_check_digit/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await expectPgError(c.query(
        `INSERT INTO ledger.suppliers (tenant_id, supplier_no, form856_supplier_num, gl_account_id, supplier_kind, tax_classification, entity_type_856, legal_name, vat_id, bank_code, bank_branch, bank_account)
         VALUES ($1,'S-DIR','299003',$2,'LOCAL','IL_STANDARD','2','ספק סניף חסר','510000094','12','999','100000')`, [A.tenantId, A.r2Accounts.apSupplier2]), { code: '23503', msg: /R3_BANK_BRANCH_NOT_IN_DIRECTORY/ });
    });
  });

  it('#46 WORM 25(c1) retention on acquirer files; SHVA magstripe can never be enabled', async () => {
    await withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1, async (c) => {
      const acq = (await c.query<{ id: string }>(`INSERT INTO ledger.card_acquirers (tenant_id, acquirer_code, acquirer_name, shva_acquirer_code) VALUES ($1,'ACQ-1','סולק סינתטי','1') RETURNING id`, [A.tenantId])).rows[0]!.id;
      await c.query('SAVEPOINT s');
      await expectPgError(c.query(`INSERT INTO ledger.shva_emv_terminals (tenant_id, card_acquirer_id, terminal_no, shva_merchant_no, emv_cert_ref, magstripe_blocked) VALUES ($1,$2,'T-1','M-1','EMV-CERT-SYN',false)`, [A.tenantId, acq]), { code: '23514' });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await c.query(`INSERT INTO ledger.shva_emv_terminals (tenant_id, card_acquirer_id, terminal_no, shva_merchant_no, emv_cert_ref) VALUES ($1,$2,'T-1','M-1','EMV-CERT-SYN')`, [A.tenantId, acq]);
      await expectPgError(c.query(`UPDATE ledger.shva_emv_terminals SET magstripe_blocked=false WHERE terminal_no='T-1'`), { code: '23514' });
      await c.query('ROLLBACK TO SAVEPOINT s');
      return acq;
    }).then((acq) => withR3(TEST_DB, 'il_erp_treasury_worker', A.tenantId, null, async (c) => {
      await c.query('SAVEPOINT s');
      const ins = (uri: string | null, retain: string | null) => c.query(
        `INSERT INTO ledger.bank_feed_batches (tenant_id, source_kind, card_acquirer_id, period_from, period_to, file_sha256, worm_storage_uri, retain_until)
         VALUES ($1,'ACQUIRER_FILE',$2,'2026-03-01','2026-03-31',$3,$4,$5)`, [A.tenantId, acq, crypto.randomBytes(32), uri, retain]);
      await expectPgError(ins(null, '2033-12-31'), { code: '23514', msg: /ck_feed_batch_worm_25c1/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await expectPgError(ins('s3://worm/acq/2026-03.dat', '2033-12-30'), { code: '23514', msg: /ck_feed_batch_worm_25c1/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      await ins('s3://worm/acq/2026-03.dat', '2033-12-31');
    }));
  });

  it('race (#6): two importers of the same transaction serialize on the per-account lock; the later one lands SUSPECTED_OVERLAP', async () => {
    const s1 = await openR3Session(TEST_DB, 'il_erp_treasury_worker', A.tenantId, null);
    const s2 = await openR3Session(TEST_DB, 'il_erp_treasury_worker', A.tenantId, null);
    try {
      const tx = { bankAccountId: A.bank.b, amount: 777, dir: 'OUTFLOW' as const, date: '2026-12-12', desc: 'חיוב מרוץ', fpSeed: 'race-1' };
      const b1 = await insBatch(s1.client, A, { source: 'BANK_CSV', bankAccountId: A.bank.b, from: '2026-12-01', to: '2026-12-15' });
      const b2 = await insBatch(s2.client, A, { source: 'MT940', bankAccountId: A.bank.b, from: '2026-12-10', to: '2026-12-31' });
      const t1 = await insTx(s1.client, A, { batchId: b1, ...tx });
      const p2 = insTx(s2.client, A, { batchId: b2, ...tx });
      await waitUntilBlocked(TEST_DB, s2.pid);
      await s1.client.query('COMMIT');
      const t2 = await p2;
      await s2.client.query('COMMIT');
      const st = await admin((c) => c.query<{ id: string; overlap_status: string }>(`SELECT id, overlap_status FROM ledger.bank_feed_transactions WHERE id = ANY($1)`, [[t1, t2]]));
      const by = Object.fromEntries(st.rows.map((r) => [r.id, r.overlap_status]));
      expect(by).toEqual({ [t1]: 'UNIQUE_OK', [t2]: 'SUSPECTED_OVERLAP' });
    } finally {
      for (const s of [s1, s2]) { await s.client.query('ROLLBACK').catch(() => {}); await s.client.end(); }
    }
  });

  it('race (#21): two sessions each removing a different approver cannot jointly breach the DUAL floor', async () => {
    const u4 = await admin(async (c) => (await c.query<{ id: string }>(
      `INSERT INTO ledger.users (tenant_id, username, full_name, email, role) VALUES ($1,'treas2','Synthetic Bookkeeper 2','treas2@synthetic.example','BOOKKEEPER') RETURNING id`,
      [B.tenantId])).rows[0]!.id, B.tenantId);
    const s1 = await openR3Session(TEST_DB, 'il_erp_tier3_post', B.tenantId, B.keys.u1);
    const s2 = await openR3Session(TEST_DB, 'il_erp_tier3_post', B.tenantId, B.keys.u1);
    try {
      await s1.client.query(`UPDATE ledger.users SET is_active=false WHERE id=$1`, [B.u3Id]); // 3 -> 2 approvers: allowed
      const p2 = s2.client.query(`UPDATE ledger.users SET is_active=false WHERE id=$1`, [u4]);
      await waitUntilBlocked(TEST_DB, s2.pid);
      await s1.client.query('COMMIT');
      await expectPgError(p2, { code: '42501', msg: /R3_DUAL_APPROVER_FLOOR/ });
    } finally {
      for (const s of [s1, s2]) { await s.client.query('ROLLBACK').catch(() => {}); await s.client.end(); }
      await admin((c) => c.query(`UPDATE ledger.users SET is_active=true WHERE id=$1`, [B.u3Id]), B.tenantId);
    }
  });

  it('race (#39): one approval token consumed concurrently on two requests: the second blocks on the token row and gets R3_TOKEN_REPLAY', async () => {
    const mk = (sup: string, acc: string) => withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u1, async (c) =>
      (await c.query<{ id: string }>(`SELECT ledger.request_supplier_bank_change($1,$2,'12','600',$3,NULL,NULL,'מרוץ טוקן') id`, [A.tenantId, sup, acc])).rows[0]!.id);
    const req1 = await mk(A.suppliers.local1, A.validAccounts12[7]!);
    const req2 = await mk(A.suppliers.foreign1, A.validAccounts12[8]!);
    const tok = await mintToken(A, A.keys.u3, 'APPROVE_SUPPLIER_BANK_CHANGE', A.u3Id, req1);
    const s1 = await openR3Session(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u3);
    const s2 = await openR3Session(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u3);
    try {
      await s1.client.query(`SELECT ledger.approve_supplier_bank_change($1,$2,$3)`, [A.tenantId, req1, tok]);
      const p2 = s2.client.query(`SELECT ledger.approve_supplier_bank_change($1,$2,$3)`, [A.tenantId, req2, tok]);
      await waitUntilBlocked(TEST_DB, s2.pid);
      await s1.client.query('COMMIT');
      await expectPgError(p2, { code: '42501', msg: /R3_TOKEN_REPLAY/ });
    } finally {
      for (const s of [s1, s2]) { await s.client.query('ROLLBACK').catch(() => {}); await s.client.end(); }
    }
    const st = await admin((c) => c.query<{ id: string; status: string }>(`SELECT id, status FROM ledger.supplier_bank_change_requests WHERE id = ANY($1)`, [[req1, req2]]));
    expect(Object.fromEntries(st.rows.map((r) => [r.id, r.status]))).toEqual({ [req1]: 'APPROVED', [req2]: 'PENDING_APPROVAL' });
  });

  it('solo branch: a DUAL tenant cannot use SOLO_OWNER_STEPUP; a SOLO tenant still needs a step-up token and cannot use a plain self-approved one', async () => {
    const pending = await admin((c) => c.query<{ id: string }>(
      `SELECT id FROM ledger.supplier_bank_change_requests WHERE supplier_id=$1 AND status='PENDING_APPROVAL'`, [A.suppliers.foreign1]));
    const req = pending.rows[0]!.id;
    const step = await mintToken(A, A.keys.u1, 'SOLO_OWNER_STEPUP', A.ownerId, req);
    await withR3(TEST_DB, 'il_erp_tier3_post', A.tenantId, A.keys.u3, async (c) => {
      await expectPgError(c.query(`SELECT ledger.approve_supplier_bank_change($1,$2,$3)`, [A.tenantId, req, step]), { code: '42501', msg: /R3_SOLO_STEPUP_DENIED/ });
    });
    // SOLO tenant (created solo; flipped here inside a rolled-back admin tx because seeds start DUAL)
    await adminWhatIf(B.tenantId, async (c) => {
      await c.query(`ALTER TABLE ledger.tenants DISABLE TRIGGER USER`);
      await c.query(`UPDATE ledger.tenants SET solo_owner_mode = true WHERE id=$1`, [B.tenantId]);
      await c.query(`ALTER TABLE ledger.tenants ENABLE TRIGGER USER`);
      await c.query(`SET LOCAL ROLE il_erp_tier3_post`);
      await c.query(`SELECT ledger.bind_authenticated_session($1,$2)`, [B.tenantId, B.keys.u1]);
      const r = (await c.query<{ id: string }>(`SELECT ledger.request_supplier_bank_change($1,$2,'12','600',$3,NULL,NULL,'סולו') id`, [B.tenantId, B.suppliers.local1, B.validAccounts12[1]])).rows[0]!.id;
      await c.query('SAVEPOINT s');
      await expectPgError(c.query(`SELECT ledger.approve_supplier_bank_change($1,$2,NULL)`, [B.tenantId, r]), { code: '42501', msg: /R3_TOKEN_REQUIRED/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      const plain = await issueApprovalToken(c, B.tenantId, 'APPROVE_SUPPLIER_BANK_CHANGE', B.ownerId, r);
      await expectPgError(c.query(`SELECT ledger.approve_supplier_bank_change($1,$2,$3)`, [B.tenantId, r, plain]), { code: '42501', msg: /R3_SELF_APPROVAL/ });
      await c.query('ROLLBACK TO SAVEPOINT s');
      const stepB = await issueApprovalToken(c, B.tenantId, 'SOLO_OWNER_STEPUP', B.ownerId, r);
      await c.query(`SELECT ledger.approve_supplier_bank_change($1,$2,$3)`, [B.tenantId, r, stepB]);
      const s2 = await c.query<{ status: string }>(`SELECT status FROM ledger.supplier_bank_change_requests WHERE id=$1`, [r]);
      expect(s2.rows[0]!.status).toBe('APPROVED');
    });
  });

  it('catalog sweep: no Ring 3 BEFORE trigger reads a STORED generated column from NEW (it is NULL there)', async () => {
    const r = await admin((c) => c.query<{ proname: string; relname: string; attname: string }>(
      `SELECT p.proname, c.relname, a.attname
         FROM pg_trigger t JOIN pg_proc p ON p.oid = t.tgfoid JOIN pg_class c ON c.oid = t.tgrelid
         JOIN pg_attribute a ON a.attrelid = c.oid AND a.attgenerated = 's' AND NOT a.attisdropped
        WHERE NOT t.tgisinternal AND (t.tgtype & 2) = 2 AND p.proname LIKE 'tg\\_r3\\_%'
          AND p.prosrc ~* ('NEW\\.' || a.attname || '\\M')`));
    expect(r.rows).toEqual([]);
  });

  it('catalog sweep: FORCE RLS on every Ring 3 tenant table; no SECURITY DEFINER Ring 3 function trusts current_user; no PUBLIC EXECUTE', async () => {
    const r = await admin((c) => c.query<{ relname: string }>(
      `SELECT c.relname FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'tenant_id'
        WHERE c.relnamespace = 'ledger'::regnamespace AND c.relkind = 'r'
          AND c.relname = ANY($1) AND NOT (c.relrowsecurity AND c.relforcerowsecurity)`,
      [['bank_accounts','cashboxes','cashbox_counts','card_acquirers','corporate_cards','open_banking_connections','open_banking_credentials',
        'open_banking_external_accounts','card_billing_cycles','bank_feed_batches','recon_rules','cashflow_categories','bank_feed_transactions',
        'bank_feed_provider_aliases','acquirer_settlement_batches','external_recon_bank_lines','treasury_transfers','check_maturity_postings',
        'supplier_bank_change_requests','payment_runs','payment_run_items','payment_run_item_allocations','masav_batches','fx_revaluation_runs',
        'tenant_tax_advance_rates','statutory_tax_payments','bank_feed_tx_claims','cashflow_forecast_items','vat_filings','recon_suggestions',
        'customer_masav_mandates','masav_debit_runs','masav_debit_run_items','cashflow_scenarios','cashflow_scenario_adjustments',
        'masav_return_files','masav_return_items','open_banking_pisp_initiations','shva_emv_terminals','_r3_cancel_permits']]));
    expect(r.rows).toEqual([]);
    const defs = await admin((c) => c.query<{ proname: string }>(
      `SELECT proname FROM pg_proc WHERE pronamespace='ledger'::regnamespace AND prosecdef
          AND (proname LIKE 'tg\\_r3\\_%' OR proname LIKE '\\_r3\\_%' OR proname LIKE 'r3\\_%') AND prosrc ILIKE '%current_user%'`));
    expect(defs.rows).toEqual([]);
    const pub = await admin((c) => c.query<{ proname: string }>(
      `SELECT p.proname FROM pg_proc p WHERE p.pronamespace='ledger'::regnamespace
          AND (p.proname LIKE 'tg\\_r3\\_%' OR p.proname LIKE '\\_r3\\_%' OR p.proname LIKE 'r3\\_%')
          AND has_function_privilege('public', p.oid, 'EXECUTE')`));
    expect(pub.rows).toEqual([]);
  });
});

// keep helpers referenced for the later slices
void waitUntilBlocked;
