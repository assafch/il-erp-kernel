// BH-30: PCN874 S and T records with an all-zero counterparty id.
//   1. A 320/305 to a customer with no VAT id under the S rule IL_STATUTORY_OUT_STD was finalized; its fact was S with
//      000000000, and the file had an S record with a zero id (spec 02 §3.2 field 2: S carries the customer's VAT id;
//      §4.1: a private or unidentified customer is reported as L; errors 201/202/204).
//   2. A 700 of an UNREGISTERED supplier (rate snapshot 0, VAT 0) got a T fact with a zero id and a T record (§4.2: T is
//      an invoice of a registered dealer; 0470 comment 3: an UNREGISTERED supplier never claims input VAT).
//   3. A tenant had no statutory L rule for new documents.
// Fix (migration 0630): a statutory L rule IL_STATUTORY_OUT_L with the dates and rates of the S rule, for new and
// existing tenants; ledger._post_document_to_gl refuses an S/I/T/P fact for a party with no valid VAT id
// (VAT_FACT_COUNTERPARTY_ID_REQUIRED) and writes no input fact for a zero-VAT line of an UNREGISTERED supplier; L and K
// facts carry 000000000. The PCN874 generator leaves out such an UNREGISTERED fact written before the fix.
// Unchanged: the history import path and its facts (OQ-04).
//
// The database is first migrated to the kernel before the fix (files before 0630), the defect is shown there, then the
// rest of the migrations is applied to the same data. Synthetic data only.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import { runMigrations } from '../../scripts/migrate.js';
import { adminDbUrl, dropTestDatabase, physicalDbName, withRoleTx } from '../ring1/db-harness.js';
import { seedRing2Tenant, type Ring2TenantFixture } from '../ring2/db-harness.js';
import { admin, createApiKey } from '../layer5/l5-harness.js';
import { inRequest, refusal, type Key } from './bhfix5-harness.js';
import { generatePcn874, runPcn874PreFlight, validatePcn874 } from '../../src/ring1/pcn874.js';

const DB = 'bh_fix_1_r2_bh30_zero_id';
const FIRST_FIX_MIGRATION = '0630';
const NOW = new Date('2026-07-05T08:00:00Z');

/** Create the database and apply only the migrations before `firstExcluded` (same steps as scripts/migrate.ts). */
async function createDbBefore(db: string, firstExcluded: string): Promise<void> {
  const maint = new Client({ connectionString: adminDbUrl('postgres') });
  await maint.connect();
  try {
    await maint.query(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()`,
      [physicalDbName(db)]);
    await maint.query(`DROP DATABASE IF EXISTS ${physicalDbName(db)}`);
    await maint.query(`CREATE DATABASE ${physicalDbName(db)}`);
  } finally {
    await maint.end();
  }
  const dir = path.resolve(import.meta.dirname, '..', '..', 'db', 'migrations');
  const files = fs.readdirSync(dir).filter((f) => f.endsWith('.sql') && f < firstExcluded).sort();
  const c = new Client({ connectionString: adminDbUrl(db) });
  await c.connect();
  try {
    await c.query(`CREATE TABLE IF NOT EXISTS public.schema_migrations (
      filename TEXT PRIMARY KEY, sha256 TEXT NOT NULL, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
    for (const f of files) {
      const sql = fs.readFileSync(path.join(dir, f), 'utf8');
      await c.query('BEGIN');
      await c.query(sql);
      await c.query('INSERT INTO public.schema_migrations (filename, sha256) VALUES ($1,$2)',
        [f, crypto.createHash('sha256').update(sql).digest('hex')]);
      await c.query('COMMIT');
    }
  } finally {
    await c.end();
  }
}

interface DocSpec {
  type: '305' | '320' | '700';
  month: number;
  customerId?: string;
  supplierId?: string;
  ruleId: string;
  bps: number;
  net: bigint;
  vat: bigint;
}

describe('BH-30 no S/T record with a zero counterparty id; a statutory L rule for private customers', () => {
  let f: Ring2TenantFixture;
  let key: Key;
  let unregSupplier = '';
  let docSeq = 0;
  const rule = new Map<string, string>(); // `${rule_code}|${effective_from}` -> id
  const ruleId = (code: string, from = '2025-01-01') => rule.get(`${code}|${from}`)!;

  const t3 = <R>(fn: (c: Client) => Promise<R>) => inRequest(DB, key, 'il_erp_tier3_post', fn);

  async function loadRules(): Promise<void> {
    await admin(DB, async (c) => {
      for (const r of (await c.query<{ id: string; rule_code: string; ef: string }>(
        `SELECT id, rule_code, effective_from::text AS ef FROM ledger.vat_rules WHERE tenant_id = $1`, [f.tenantId])).rows) {
        rule.set(`${r.rule_code}|${r.ef}`, r.id);
      }
    });
  }

  /** A DRAFT document with one line; the header VAT is the line VAT (the kernel VAT of the line). */
  async function draft(c: Client, d: DocSpec): Promise<string> {
    const mm = String(d.month).padStart(2, '0');
    const date = `2026-${mm}-15`;
    const n = ++docSeq;
    const docId = (await c.query<{ id: string }>(
      `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, customer_id, supplier_id, supplier_doc_no,
         doc_date, posting_date, value_date, vat_period_id, amount_before_discount_agorot, doc_discount_agorot,
         rounding_adjustment_agorot, amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot,
         withholding_tax_agorot, created_by, recipient_signer_name)
       VALUES ($1,$2,$3,'DRAFT',$4,$5,$6,$7,$7,$7,$8,$9,0,0,$9,$10,$11,0,$12,$13) RETURNING id`,
      [f.tenantId, d.type, f.series[d.type], d.customerId ?? null, d.supplierId ?? null,
       d.type === '700' ? `SYN${n}` : null, date, f.periods2026[d.month], d.net.toString(), d.vat.toString(),
       (d.net + d.vat).toString(), f.ownerId, d.type === '320' ? 'חותם סינתטי' : null])).rows[0]!.id;
    await c.query(
      `INSERT INTO ledger.document_lines (tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
         unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot, vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot)
       VALUES ($1,$2,1,'2','פריט סינתטי',10000,$3,0,$4,$5,$6,$7)`,
      [f.tenantId, docId, (d.net * 10000n).toString(), d.net.toString(), d.ruleId, d.bps, d.vat.toString()]);
    if (d.type === '320') {
      await c.query(
        `INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, amount_agorot)
         VALUES ($1,$2,1,'4',$3)`, [f.tenantId, docId, (d.net + d.vat).toString()]);
    }
    return docId;
  }

  /** draft + finalize in one gateway request; returns the document id */
  async function finalizeDoc(d: DocSpec): Promise<string> {
    return t3(async (c) => {
      const id = await draft(c, d);
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [f.tenantId, id, f.ownerId]);
      return id;
    });
  }

  async function factsOf(docId: string) {
    return admin(DB, async (c) => (await c.query<{ tx: string; cp: string; base: string; vat: string }>(
      `SELECT f.pcn874_tx_type AS tx, f.counterparty_vat_id AS cp, f.base_agorot::text AS base, f.vat_total_agorot::text AS vat
         FROM ledger.journal_vat_facts f
         JOIN ledger.journal_entries je ON je.tenant_id = f.tenant_id AND je.id = f.journal_entry_id
        WHERE je.tenant_id = $1 AND je.source_doc_id = $2 ORDER BY f.id`, [f.tenantId, docId])).rows);
  }

  async function pcn(period: string) {
    return withRoleTx(DB, 'il_erp_tier3_post', f.tenantId, (c) =>
      generatePcn874(c, { tenantId: f.tenantId, vatReportPeriod: period, now: NOW }));
  }
  const detailLines = (buf: Buffer) => buf.toString('latin1').split('\r\n').filter((l) => l.length === 60);

  // filled in beforeAll, on the kernel before the fix
  const before: {
    l_rules: number;
    s_b2c_fact: Array<{ tx: string; cp: string }>;
    t_unreg_fact: Array<{ tx: string; cp: string; vat: string }>;
    hist_file: string;
  } = { l_rules: -1, s_b2c_fact: [], t_unreg_fact: [], hist_file: '' };
  let legacyUnregDoc = '';

  beforeAll(async () => {
    await createDbBefore(DB, FIRST_FIX_MIGRATION);
    f = await seedRing2Tenant(DB, { environment: 'LIVE', vatId: '513000018', deductionsFileNo: '913000014',
      legalName: 'חברה סינתטית מע"מ בע"מ' });
    key = await createApiKey(DB, { tenantId: f.tenantId, env: 'LIVE' }, f.ownerId, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' });

    // an UNREGISTERED supplier (0470): LOCAL, no VAT id, its own supplier account marked unregistered
    unregSupplier = await admin(DB, async (c) => {
      await c.query('BEGIN');
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [f.tenantId]);
      const gl = (await c.query<{ id: string }>(
        `INSERT INTO ledger.gl_accounts (tenant_id, account_no, account_name, account_class, normal_side, trial_balance_code,
           trial_balance_desc, subledger_kind, form_6111_code, counterparty_unregistered)
         VALUES ($1,'22009','ספק לא רשום סינתטי','LIABILITY','CREDIT','220','ספקים','SUPPLIER','8210',true) RETURNING id`,
        [f.tenantId])).rows[0]!.id;
      const s = (await c.query<{ id: string }>(
        `INSERT INTO ledger.suppliers (tenant_id, supplier_no, form856_supplier_num, gl_account_id, supplier_kind,
           tax_classification, residency_code_856, entity_type_856, legal_name, vat_registration_status, occupation_856,
           default_deduction_type_856, default_system1000_section, assessing_office_name_code, street, house_no, city, country_code)
         VALUES ($1,'S-2009','200009',$2,'LOCAL','IL_STANDARD','0','2','ספק לא רשום סינתטי','UNREGISTERED','שירותים',
                 '06',1,'תל אביב 04','הרצל','5','תל אביב','IL') RETURNING id`, [f.tenantId, gl])).rows[0]!.id;
      await c.query('COMMIT');
      return s;
    });
    await loadRules();
    before.l_rules = [...rule.keys()].filter((k) => k.startsWith('IL_STATUTORY_OUT_L|')).length;

    // history (before the seal): an imported entry with a T fact whose counterparty is zero (the source had no id)
    await t3(async (c) => {
      const batch = (await c.query<{ id: string }>(
        `INSERT INTO ledger.import_batches (tenant_id, source_system, file_name, file_sha256, source_encoding, imported_by)
         VALUES ($1,'PRIORITY','synthetic-history',$2,'UTF8',$3) RETURNING id`,
        [f.tenantId, crypto.randomBytes(32), f.ownerId])).rows[0]!.id;
      await c.query(`SELECT * FROM ledger.import_journal_entry($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7)`,
        [f.tenantId, batch, f.fy2026Id, f.periods2026[3], JSON.stringify({
          posting_date: '2026-03-12', entry_mode: 'GENERAL', entry_type_label: 'היסטוריה סינתטית',
          description: 'תשומה היסטורית סינתטית', source_system: 'PRIORITY', external_ref: 'HIST:BH30:1',
          vat_facts: [{ vat_rule_id: ruleId('IL_STATUTORY_IN_STD'), vat_line_no: 2, doc_date: '2026-03-12', doc_ref: '7001',
            base_agorot: 30000, vat_total_agorot: 5400 }] }),
        JSON.stringify([
          { line_no: 1, account_id: f.accounts.expense, side: 'DEBIT', base_amount_agorot: 30000 },
          { line_no: 2, account_id: f.accounts.vatInputOther, side: 'DEBIT', base_amount_agorot: 5400 },
          { line_no: 3, account_id: f.accounts.apSupplier, side: 'CREDIT', base_amount_agorot: 35400 }]),
        f.ownerId]);
    });
    before.hist_file = (await pcn('202603')).fileBuffer.toString('latin1');

    // the defect on the kernel before the fix
    const sDoc = await finalizeDoc({ type: '320', month: 4, customerId: f.customers.b2c, ruleId: ruleId('IL_STATUTORY_OUT_STD'),
      bps: 1800, net: 50000n, vat: 9000n });
    before.s_b2c_fact = (await factsOf(sDoc)).map(({ tx, cp }) => ({ tx, cp }));
    legacyUnregDoc = await finalizeDoc({ type: '700', month: 5, supplierId: unregSupplier, ruleId: ruleId('IL_STATUTORY_IN_STD'),
      bps: 0, net: 40000n, vat: 0n });
    before.t_unreg_fact = (await factsOf(legacyUnregDoc)).map(({ tx, cp, vat }) => ({ tx, cp, vat }));

    // the fix
    await runMigrations(adminDbUrl(DB));
    rule.clear();
    await loadRules();
  }, 600_000);

  afterAll(async () => {
    await dropTestDatabase(DB);
  });

  it('before the fix: S fact with a zero id for a private customer, T fact for an UNREGISTERED supplier, no L rule', () => {
    expect(before.l_rules).toBe(0);
    expect(before.s_b2c_fact).toEqual([{ tx: 'S', cp: '000000000' }]);
    expect(before.t_unreg_fact).toEqual([{ tx: 'T', cp: '000000000', vat: '0' }]);
  });

  it('the statutory L rule exists for an existing and a new tenant, with the dates and rates of the S rule', async () => {
    const g = await seedRing2Tenant(DB, { environment: 'SANDBOX', vatId: '513000026', deductionsFileNo: '913000022',
      legalName: 'חברה סינתטית חדשה בע"מ' });
    for (const tenantId of [f.tenantId, g.tenantId]) {
      const r = await admin(DB, async (c) => (await c.query<{ code: string; ef: string; et: string | null; bps: number; tx: string;
        dir: string; rep: boolean }>(
        `SELECT rule_code AS code, effective_from::text AS ef, effective_to::text AS et, statutory_rate_bps AS bps,
                pcn874_tx_type AS tx, direction AS dir, report_in_pcn874 AS rep
           FROM ledger.vat_rules WHERE tenant_id = $1 AND rule_code IN ('IL_STATUTORY_OUT_STD','IL_STATUTORY_OUT_L')
          ORDER BY rule_code, effective_from`, [tenantId])).rows);
      const l = r.filter((x) => x.code === 'IL_STATUTORY_OUT_L');
      const s = r.filter((x) => x.code === 'IL_STATUTORY_OUT_STD');
      expect(l.map(({ ef, et, bps, dir, rep }) => ({ ef, et, bps, dir, rep })))
        .toEqual(s.map(({ ef, et, bps, dir, rep }) => ({ ef, et, bps, dir, rep })));
      expect(l.map((x) => x.tx)).toEqual(['L', 'L']);
      expect(l.map((x) => x.bps)).toEqual([1700, 1800]);
    }
  });

  it('a sale under the S rule to a customer with no VAT id is refused with a named error; nothing is finalized', async () => {
    const e = await refusal(finalizeDoc({ type: '320', month: 6, customerId: f.customers.b2c,
      ruleId: ruleId('IL_STATUTORY_OUT_STD'), bps: 1800, net: 50000n, vat: 9000n }));
    expect(e.code).toBe('23514');
    expect(e.message).toMatch(/^VAT_FACT_COUNTERPARTY_ID_REQUIRED: /);
    expect(e.message).toContain('IL_STATUTORY_OUT_L');
    // a zero-rate S sale to that customer needs the id too (the refusal does not depend on the amount)
    const z = await refusal(finalizeDoc({ type: '320', month: 6, customerId: f.customers.b2c, ruleId: f.r2VatRules.output0S,
      bps: 0, net: 20000n, vat: 0n }));
    expect(z.message).toMatch(/^VAT_FACT_COUNTERPARTY_ID_REQUIRED: /);
    // a T line of a supplier with no Israeli VAT id
    const t = await refusal(finalizeDoc({ type: '700', month: 6, supplierId: f.suppliers.foreign1, ruleId: f.vatRules.input18Full,
      bps: 1800, net: 10000n, vat: 1800n }));
    expect(t.message).toMatch(/^VAT_FACT_COUNTERPARTY_ID_REQUIRED: /);
    const n = await admin(DB, async (c) => (await c.query<{ n: string }>(
      `SELECT count(*)::text AS n FROM ledger.documents WHERE tenant_id = $1 AND doc_date >= '2026-06-01'`, [f.tenantId])).rows[0]!.n);
    expect(n).toBe('0');
  });

  it('the L rule: a private sale is finalized as an L fact with 000000000; L carries zeros even for a customer with an id', async () => {
    const b2c = await finalizeDoc({ type: '320', month: 6, customerId: f.customers.b2c, ruleId: ruleId('IL_STATUTORY_OUT_L'),
      bps: 1800, net: 50000n, vat: 9000n });
    expect(await factsOf(b2c)).toEqual([{ tx: 'L', cp: '000000000', base: '50000', vat: '9000' }]);
    const b2b = await finalizeDoc({ type: '305', month: 6, customerId: f.customers.b2b1, ruleId: ruleId('IL_STATUTORY_OUT_L'),
      bps: 1800, net: 10000n, vat: 1800n });
    expect(await factsOf(b2b)).toEqual([{ tx: 'L', cp: '000000000', base: '10000', vat: '1800' }]);
  });

  it('a zero-rate S sale to a customer with a VAT id stays an S line with VAT 0', async () => {
    const z = await finalizeDoc({ type: '305', month: 6, customerId: f.customers.b2b1, ruleId: f.r2VatRules.output0S,
      bps: 0, net: 20000n, vat: 0n });
    expect(await factsOf(z)).toEqual([{ tx: 'S', cp: '510000037', base: '20000', vat: '0' }]);
  });

  it('a zero-VAT 700 of an UNREGISTERED supplier is finalized with no input VAT fact', async () => {
    const u = await finalizeDoc({ type: '700', month: 6, supplierId: unregSupplier, ruleId: ruleId('IL_STATUTORY_IN_STD'),
      bps: 0, net: 40000n, vat: 0n });
    expect(await factsOf(u)).toEqual([]);
    const st = await admin(DB, async (c) => (await c.query<{ status: string }>(
      `SELECT status FROM ledger.documents WHERE tenant_id = $1 AND id = $2`, [f.tenantId, u])).rows[0]!.status);
    expect(st).toBe('FINALIZED');
  });

  it('PCN874 of the month: L lines with 000000000, no S/T line with a zero id, the file and the pre-flight pass', async () => {
    const gen = await pcn('202606');
    expect(gen.glGate.status).toBe('OK');
    const lines = detailLines(gen.fileBuffer);
    expect(lines.filter((l) => l[0] === 'L').map((l) => l.slice(1, 10))).toEqual(['000000000', '000000000']);
    expect(lines.filter((l) => ['S', 'I', 'T', 'P'].includes(l[0]!) && l.slice(1, 10) === '000000000')).toEqual([]);
    expect(lines.filter((l) => l[0] === 'S').map((l) => l.slice(1, 10))).toEqual(['510000037']);
    expect(lines.filter((l) => l[0] === 'T')).toEqual([]);
    expect(gen.header.salesRecordsCount).toBe(3);
    expect(gen.header.inputsRecordsCount).toBe(0);
    const v = validatePcn874(gen.fileBuffer);
    expect(v.errors).toEqual([]);
    const pf = await withRoleTx(DB, 'il_erp_tier3_post', f.tenantId, (c) =>
      runPcn874PreFlight(c, { tenantId: f.tenantId, vatReportPeriod: '202606' }));
    expect(pf.findings.filter((x) => x.severity === 'ERROR')).toEqual([]);
  });

  it('a zero-VAT UNREGISTERED fact written before the fix stays in the ledger and is left out of the file', async () => {
    expect((await factsOf(legacyUnregDoc)).map(({ tx, cp, vat }) => ({ tx, cp, vat })))
      .toEqual([{ tx: 'T', cp: '000000000', vat: '0' }]);
    const gen = await pcn('202605');
    expect(gen.glGate.status).toBe('OK');
    expect(detailLines(gen.fileBuffer).filter((l) => l[0] === 'T')).toEqual([]);
    expect(gen.header.inputsRecordsCount).toBe(0);
  });

  it('an S fact with a zero id written before the fix is not rewritten: the validator reports it (202)', async () => {
    const gen = await pcn('202604');
    const s = detailLines(gen.fileBuffer).filter((l) => l[0] === 'S');
    expect(s.map((l) => l.slice(1, 10))).toEqual(['000000000']);
    expect(validatePcn874(gen.fileBuffer).findings.map((x) => x.code)).toContain('202');
  });

  it('history: the imported T fact with a zero id stays, and its month is generated with the same bytes', async () => {
    const gen = await pcn('202603');
    expect(gen.glGate.status).toBe('OK');
    expect(gen.fileBuffer.toString('latin1')).toBe(before.hist_file);
    expect(detailLines(gen.fileBuffer).map((l) => l.slice(0, 10))).toEqual(['T000000000']);
  });
});
