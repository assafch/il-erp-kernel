// Bug hunt 2026-12-12, round 7, task 1: the finalize core (migrations 0920, 0921).
//   BH-134  a document that writes VAT facts gets a VAT period: NULL is set by the kernel to the REGULAR period of
//           posting_date (VAT_PERIOD_UNRESOLVED when none); the posting refuses a NULL period (VAT_PERIOD_REQUIRED).
//   BH-136  before the series number: the posting period checks, and the VAT month of the VAT period is the VAT month of
//           posting_date, zero-VAT reported lines too (VAT_PERIOD_LEDGER_MISMATCH); a PENDING_SHAAM invoice can post.
//   BH-135  every number the 1.31 writer formats is within its field (AMOUNT_OUT_OF_RANGE); at the bound the month
//           exports and validates.
//   BH-140  the print legend is derived by the kernel; a draft value is ignored.
//   BH-139  the intra-union appendix: real dates, whole amounts within the document maximum, no raw 22003 / 22P02.
// Drafts are written by SQL as the tier role il_erp_tier2_draft (the client path); finalize runs as il_erp_tier3_post.
// Each test builds its own documents in its own month. No dependence on the test clock or the session time zone (all
// document dates are fixed dates in 2026; the SHAAM outage window is taken from the database clock).
// Synthetic data only: synthetic tenants, customers, suppliers and invented amounts.
import crypto from 'node:crypto';
import { Client } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { exportOpenFormat131, validateOpenFormat131 } from '../../src/ring1/open-format-131.js';
import { generatePcn874, validatePcn874 } from '../../src/ring1/pcn874.js';
import { adminDbUrl, createFreshTestDatabase, dropTestDatabase } from '../ring1/db-harness.js';
import { ilId } from '../helpers/il-id.js';
import { Ring2TenantFixture, seedRing2Tenant, withRing2RoleTx } from '../ring2/db-harness.js';

const TEST_DB = 'il_erp_bughunt_bh134_r7_test';
const CLOCK = new Date('2027-01-10T10:00:00Z');
const MAX_AMT = 99_999_999_999_999n;

interface Ln {
  net: bigint;
  vat: bigint;
  rule: string;
  bps: number;
  qty?: bigint;
  price?: bigint;
  fxTotal?: bigint;
}

interface DraftOpts {
  type: '305' | '310' | '332' | '700';
  customer?: string;
  supplier?: string;
  series?: string;
  date: string;
  posting?: string;
  period: string | null;
  lines: Ln[];
  force?: boolean;
  legend?: string;
  currency?: string;
  fxRateMicros?: number;
  fxTotal?: bigint;
  withholding?: bigint;
  appendix?: unknown;
}

async function draft(c: Client, t: Ring2TenantFixture, o: DraftOpts): Promise<string> {
  const sumNet = o.lines.reduce((s, l) => s + l.net, 0n);
  const vat = o.lines.reduce((s, l) => s + l.vat, 0n);
  const supplierSide = o.type === '700';
  const fx = o.currency !== undefined && o.currency !== 'ILS';
  const d = await c.query<{ id: string }>(
    `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, customer_id, supplier_id, supplier_doc_no,
       force_shaam_allocation, doc_date, posting_date, value_date, vat_period_id,
       currency_code, fx_rate_micros, fx_rate_unit, fx_total_minor,
       amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot, amount_after_discount_agorot,
       vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot, mandatory_print_legend_code,
       intra_union_itemized_appendix_jsonb, created_by)
     VALUES ($1,$2,$3,'DRAFT',$4,$5,$6,$7,$8,$9,$9,$10,$11,$12,1,$13,$14,0,0,$14,$15,$16,$17,$18,$19::jsonb,$20) RETURNING id`,
    [t.tenantId, o.type, o.series ?? t.series[o.type], supplierSide ? null : (o.customer ?? t.customers.b2b1),
     supplierSide ? (o.supplier ?? t.suppliers.local1) : null,
     supplierSide ? `SYN-${crypto.randomUUID().slice(0, 12)}` : null,
     o.force ?? false, o.date, o.posting ?? o.date, o.period,
     o.currency ?? 'ILS', fx ? (o.fxRateMicros ?? 3_700_000) : null, fx ? (o.fxTotal ?? 0n).toString() : null,
     sumNet.toString(), vat.toString(), (sumNet + vat).toString(), (o.withholding ?? 0n).toString(), o.legend ?? null,
     o.appendix === undefined ? null : JSON.stringify(o.appendix), t.ownerId]
  );
  const id = d.rows[0]!.id;
  let n = 0;
  for (const l of o.lines) {
    await c.query(
      `INSERT INTO ledger.document_lines (tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
         unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot, line_total_fx_minor,
         vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot)
       VALUES ($1,$2,$3,'2','שורה סינתטית',$4,$5,0,$6,$7,$8,$9,$10)`,
      [t.tenantId, id, ++n, (l.qty ?? 10_000n).toString(), (l.price ?? l.net * 10_000n).toString(), l.net.toString(),
       l.fxTotal === undefined ? null : l.fxTotal.toString(), l.rule, l.bps, l.vat.toString()]
    );
  }
  return id;
}

interface Fin {
  final_status: string;
  doc_no: string;
  shaam_allocation_id: string | null;
}

describe('BH-134 / 135 / 136 / 139 / 140: the finalize core (round 7)', () => {
  let t: Ring2TenantFixture;
  let series310 = '';
  let series332 = '';
  // Round 7 merge (BH-138, 0940): a SHAAM_DECISION token is approved by a user other than the acting OWNER
  let decisionApproverId = '';

  const as = <T>(role: 'il_erp_tier2_draft' | 'il_erp_tier3_post' | 'il_erp_tier1_ro', f: Ring2TenantFixture, fn: (c: Client) => Promise<T>) =>
    withRing2RoleTx(TEST_DB, role, f.tenantId, fn);
  const draftT2 = (o: DraftOpts, f: Ring2TenantFixture = t) => as('il_erp_tier2_draft', f, (c) => draft(c, f, o));
  const finalize = (id: string, f: Ring2TenantFixture = t) =>
    as('il_erp_tier3_post', f, async (c) =>
      (await c.query<Fin>(`SELECT final_status, doc_no, shaam_allocation_id FROM ledger.finalize_document($1,$2,$3)`,
        [f.tenantId, id, f.ownerId])).rows[0]!);
  const fin = async (o: DraftOpts, f: Ring2TenantFixture = t) => {
    const id = await draftT2(o, f);
    return { id, ...(await finalize(id, f)) };
  };
  const admin = async <T>(fn: (c: Client) => Promise<T>): Promise<T> => {
    const c = new Client({ connectionString: adminDbUrl(TEST_DB) });
    await c.connect();
    try {
      await c.query('BEGIN');
      const r = await fn(c);
      await c.query('COMMIT');
      return r;
    } catch (e) {
      await c.query('ROLLBACK').catch(() => {});
      throw e;
    } finally {
      await c.end();
    }
  };
  const docRow = (id: string) =>
    admin(async (c) =>
      (await c.query<{ status: string; doc_no: string | null; vat_period_id: string | null; legend: string | null }>(
        `SELECT status, doc_no, vat_period_id, mandatory_print_legend_code AS legend FROM ledger.documents WHERE id = $1`, [id])).rows[0]!);
  const factCount = (id: string) =>
    admin(async (c) =>
      Number((await c.query<{ n: string }>(
        `SELECT count(*) AS n FROM ledger.journal_vat_facts f
           JOIN ledger.journal_entries je ON je.tenant_id = f.tenant_id AND je.id = f.journal_entry_id
          WHERE je.source_doc_id = $1`, [id])).rows[0]!.n));
  const lastNumber = (seriesId: string) =>
    admin(async (c) =>
      (await c.query<{ n: string }>(`SELECT last_number::text AS n FROM ledger.document_series WHERE id = $1`, [seriesId])).rows[0]!.n);
  const export131 = (f: Ring2TenantFixture, from: string, to: string) =>
    as('il_erp_tier1_ro', f, async (c) => {
      const exp = await exportOpenFormat131(c, { tenantId: f.tenantId, dateFrom: from, dateTo: to, now: CLOCK, allowSelfUseZeroCert: true });
      return validateOpenFormat131(exp.iniTxt, exp.bkmvdataTxt, { now: CLOCK });
    });
  const out18 = (net: bigint): Ln => ({ net, vat: (net * 1800n + 5_000n) / 10_000n, rule: t.vatRules.output18, bps: 1800 });
  const exportY = (net: bigint, o: Partial<Ln> = {}): Ln => ({ net, vat: 0n, rule: t.vatRules.outputExportY, bps: 0, ...o });

  beforeAll(async () => {
    await createFreshTestDatabase(TEST_DB);
    const vatA = ilId('51340001');
    t = await seedRing2Tenant(TEST_DB, {
      environment: 'LIVE',
      vatId: vatA,
      deductionsFileNo: ilId('91340001'),
      legalName: 'חברה סינתטית סבב שבע בע"מ',
    });
    const unionId = ilId('55340001');
    await admin(async (c) => {
      await c.query('SET LOCAL ROLE il_erp_owner');
      await c.query(`UPDATE ledger.software_release_metadata SET developer_vat_id = $1 WHERE id = true`, [vatA]);
    });
    await admin(async (c) => {
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [t.tenantId]);
      // intra-union: the tenant and the second B2B customer share one union VAT id (BH-139)
      await c.query(`UPDATE ledger.tenants SET shaam_union_vat_id = $2 WHERE id = $1`, [t.tenantId, unionId]);
      await c.query(`UPDATE ledger.customers SET vat_union_id = $3 WHERE tenant_id = $1 AND id = $2`, [t.tenantId, t.customers.b2b2, unionId]);
      const mkSeries = async (dt: string) =>
        (await c.query<{ id: string }>(
          `INSERT INTO ledger.document_series (tenant_id, doc_type, series_code, series_purpose, prefix, padding_width, is_default)
           VALUES ($1,$2::char(3),$3,'STANDARD',$4,6,true) RETURNING id`, [t.tenantId, dt, `S${dt}R7`, dt])).rows[0]!.id;
      series310 = t.series['310'] ?? (await mkSeries('310'));
      series332 = t.series['332'] ?? (await mkSeries('332'));
      decisionApproverId = (await c.query<{ id: string }>(
        `INSERT INTO ledger.users (tenant_id, username, full_name, email, role)
         VALUES ($1, 'decide1', 'Synthetic Decision Approver', 'decide@synthetic.example', 'BOOKKEEPER') RETURNING id`,
        [t.tenantId])).rows[0]!.id;
    });
  }, 240_000);

  afterAll(async () => {
    await dropTestDatabase(TEST_DB);
  }, 60_000);

  it('catalog: the two replaced functions keep owner, definer, volatility, search path and ACL; the helper is guard-only', async () => {
    const r = await admin((c) =>
      c.query<{ f: string; owner: string; secdef: boolean; vol: string; cfg: string[]; acl: string }>(
        `SELECT p.proname AS f, pg_get_userbyid(p.proowner) AS owner, p.prosecdef AS secdef,
                p.provolatile::text AS vol, p.proconfig AS cfg, p.proacl::text AS acl
           FROM pg_proc p
          WHERE p.pronamespace = 'ledger'::regnamespace
            AND p.proname IN ('_r2_finalize_document_core', '_post_document_to_gl', '_kernel_document_writes_vat_facts')`
      )
    );
    const by = Object.fromEntries(r.rows.map((x) => [x.f, x]));
    for (const f of ['_r2_finalize_document_core', '_post_document_to_gl']) {
      expect(by[f]).toMatchObject({
        owner: 'il_erp_guard', secdef: true, vol: 'v', cfg: ['search_path=pg_catalog, public, ledger'], acl: '{il_erp_guard=X/il_erp_guard}',
      });
    }
    expect(by._kernel_document_writes_vat_facts).toMatchObject({ owner: 'il_erp_guard', secdef: true, vol: 's', cfg: ['search_path=pg_catalog, ledger'] });
    expect(by._kernel_document_writes_vat_facts!.acl).not.toMatch(/(^|[{,])=X/); // no PUBLIC execute
  });

  describe('BH-134 a NULL VAT period', () => {
    it('a tier-2 draft 305 with VAT period NULL: the kernel sets the posting month; the fact is written; PCN874 202601 reconciles', async () => {
      const f = await fin({ type: '305', date: '2026-01-15', period: null, lines: [out18(100_000n)] });
      expect(f.final_status).toBe('FINALIZED');
      const row = await docRow(f.id);
      expect(row.vat_period_id).toBe(t.periods2026[1]);
      expect(await factCount(f.id)).toBe(1);
      const gen = await as('il_erp_tier1_ro', t, (c) => generatePcn874(c, { tenantId: t.tenantId, vatReportPeriod: '202601', now: CLOCK }));
      expect(validatePcn874(gen.fileBuffer).valid).toBe(true);
    });

    it('a tier-2 draft supplier 700 with VAT period NULL: the kernel sets the posting month; PCN874 202602 reconciles', async () => {
      const f = await fin({ type: '700', date: '2026-02-12', period: null,
        lines: [{ net: 50_000n, vat: 9_000n, rule: t.vatRules.input18Full, bps: 1800 }] });
      expect(f.final_status).toBe('FINALIZED');
      expect((await docRow(f.id)).vat_period_id).toBe(t.periods2026[2]);
      expect(await factCount(f.id)).toBe(1);
      const gen = await as('il_erp_tier1_ro', t, (c) => generatePcn874(c, { tenantId: t.tenantId, vatReportPeriod: '202602', now: CLOCK }));
      expect(validatePcn874(gen.fileBuffer).valid).toBe(true);
    });

    it('a document with no PCN874-reported line keeps a NULL VAT period', async () => {
      const f = await fin({ type: '305', date: '2026-06-03', period: null,
        lines: [{ net: 40_000n, vat: 0n, rule: t.r2VatRules.outputExemptNonPcn, bps: 0 }] });
      expect(f.final_status).toBe('FINALIZED');
      expect((await docRow(f.id)).vat_period_id).toBeNull();
      expect(await factCount(f.id)).toBe(0);
    });

    it('no REGULAR period holds posting_date: VAT_PERIOD_UNRESOLVED, no number is taken', async () => {
      const before = await lastNumber(t.series['305']!);
      const id = await draftT2({ type: '305', date: '2026-01-20', posting: '2029-03-15', period: null, lines: [out18(10_000n)] });
      await expect(finalize(id)).rejects.toThrow(/VAT_PERIOD_UNRESOLVED/);
      expect(await lastNumber(t.series['305']!)).toBe(before);
      expect((await docRow(id)).status).toBe('DRAFT');
    });

    it('the posting refuses a document with reported lines and no VAT period (VAT_PERIOD_REQUIRED), never skips the fact', async () => {
      const id = await draftT2({ type: '305', date: '2026-01-22', period: null, lines: [out18(10_000n)] });
      await expect(
        admin(async (c) => {
          await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [t.tenantId]);
          await c.query(`SELECT ledger._post_document_to_gl($1,$2,$3,NULL,NULL,false,NULL)`, [t.tenantId, id, t.ownerId]);
        })
      ).rejects.toThrow(/VAT_PERIOD_REQUIRED/);
    });
  });

  describe('BH-136 the VAT month of the VAT period', () => {
    it('a zero-rate export line dated 2026-04-15 with the VAT period 2026-08: VAT_PERIOD_LEDGER_MISMATCH before a number', async () => {
      const before = await lastNumber(t.series['305']!);
      await expect(fin({ type: '305', date: '2026-04-15', period: t.periods2026[8]!, lines: [exportY(200_000n)] }))
        .rejects.toThrow(/VAT_PERIOD_LEDGER_MISMATCH/);
      expect(await lastNumber(t.series['305']!)).toBe(before);
      const ok = await fin({ type: '305', date: '2026-04-15', period: t.periods2026[4]!, lines: [exportY(200_000n)] });
      expect(ok.final_status).toBe('FINALIZED');
    });

    it('an invoice that needs an allocation, posting 2026-05-15, VAT period 2026-08: refused before PENDING_SHAAM and before a number', async () => {
      const before = await lastNumber(t.series['305']!);
      const id = await draftT2({ type: '305', date: '2026-05-15', period: t.periods2026[8]!, force: true, lines: [out18(2_000_000n)] });
      await expect(finalize(id)).rejects.toThrow(/VAT_PERIOD_LEDGER_MISMATCH/);
      expect(await lastNumber(t.series['305']!)).toBe(before);
      expect((await docRow(id)).status).toBe('DRAFT');
    });

    it('the same invoice with the VAT period of its month waits in PENDING_SHAAM and posts at APPROVED', async () => {
      const f = await fin({ type: '305', date: '2026-05-16', period: t.periods2026[5]!, force: true, lines: [out18(2_000_000n)] });
      expect(f.final_status).toBe('PENDING_SHAAM');
      await as('il_erp_tier3_post', t, (c) =>
        c.query(`SELECT * FROM ledger.record_shaam_outcome($1,$2,'APPROVED','RESPONDED',$3,'202605160000713401')`, [t.tenantId, f.id, t.ownerId]));
      expect((await docRow(f.id)).status).toBe('FINALIZED');
      expect(await factCount(f.id)).toBe(1);
    });

    it('a NULL VAT period on an invoice that needs an allocation: the kernel sets it before PENDING_SHAAM; it posts at APPROVED', async () => {
      const f = await fin({ type: '305', date: '2026-05-18', period: null, force: true, lines: [out18(2_000_000n)] });
      expect(f.final_status).toBe('PENDING_SHAAM');
      expect((await docRow(f.id)).vat_period_id).toBe(t.periods2026[5]);
      await as('il_erp_tier3_post', t, (c) =>
        c.query(`SELECT * FROM ledger.record_shaam_outcome($1,$2,'APPROVED','RESPONDED',$3,'202605180000713402')`, [t.tenantId, f.id, t.ownerId]));
      expect((await docRow(f.id)).status).toBe('FINALIZED');
      expect(await factCount(f.id)).toBe(1);
    });

    it('PENDING_SHAAM entry runs the posting period checks: a SOFT_CLOSED month and a VAT-locked month are refused before a number', async () => {
      await as('il_erp_tier3_post', t, (c) =>
        c.query(`SELECT ledger.close_period($1,$2,'SOFT_CLOSED',$3,NULL)`, [t.tenantId, t.periods2026[3]!, t.ownerId]));
      await fin({ type: '305', date: '2026-07-02', period: t.periods2026[7]!, lines: [out18(10_000n)] });
      await as('il_erp_tier3_post', t, (c) => c.query(`SELECT ledger.lock_vat_period($1,'202607',$2)`, [t.tenantId, t.ownerId]));
      const before = await lastNumber(t.series['305']!);
      const soft = await draftT2({ type: '305', date: '2026-03-10', period: t.periods2026[3]!, force: true, lines: [out18(2_000_000n)] });
      await expect(finalize(soft)).rejects.toThrow(/PERIOD_SOFT_CLOSED/);

      const locked = await draftT2({ type: '305', date: '2026-07-20', period: t.periods2026[7]!, force: true, lines: [out18(2_000_000n)] });
      await expect(finalize(locked)).rejects.toThrow(/VAT_PERIOD_LOCKED/);
      expect(await lastNumber(t.series['305']!)).toBe(before);
      expect((await docRow(soft)).status).toBe('DRAFT');
      expect((await docRow(locked)).status).toBe('DRAFT');

      // BH-05 kept: a late supplier invoice dated in the locked month, posting date and VAT period in the open month
      const late = await fin({ type: '700', date: '2026-07-25', posting: '2026-08-05', period: t.periods2026[8]!,
        lines: [{ net: 30_000n, vat: 5_400n, rule: t.vatRules.input18Full, bps: 1800 }] });
      expect(late.final_status).toBe('FINALIZED');
    });

  });

  describe('BH-135 numbers the 1.31 writer formats', () => {
    it('quantity_scaled4 at 9,999,999,999,999,999 finalizes and the month exports and validates; one above is refused', async () => {
      await expect(fin({ type: '305', date: '2026-09-15', period: t.periods2026[9]!,
        lines: [exportY(100_000_000n, { qty: 10_000_000_000_000_000n, price: 1n })] })).rejects.toThrow(/AMOUNT_OUT_OF_RANGE: line 1 quantity_scaled4/);
      const ok = await fin({ type: '305', date: '2026-09-15', period: t.periods2026[9]!,
        lines: [exportY(100_000_000n, { qty: 9_999_999_999_999_999n, price: 1n })] });
      expect(ok.final_status).toBe('FINALIZED');
      const v = await export131(t, '2026-09-01', '2026-09-30');
      expect(v.errors).toEqual([]);
      expect(v.valid).toBe(true);
    });

    it('unit_price_ex_vat_micros that rounds to 99,999,999,999,999 agorot finalizes and exports; the next micro is refused', async () => {
      await expect(fin({ type: '305', date: '2026-10-15', period: t.periods2026[10]!,
        lines: [exportY(10_000_000_000n, { qty: 1n, price: 999_999_999_999_995_000n })] })).rejects.toThrow(/AMOUNT_OUT_OF_RANGE: line 1 unit_price_ex_vat_micros/);
      // the repro shape: 1e18 micros
      await expect(fin({ type: '305', date: '2026-10-15', period: t.periods2026[10]!,
        lines: [exportY(10_000_000_000n, { qty: 1n, price: 1_000_000_000_000_000_000n })] })).rejects.toThrow(/AMOUNT_OUT_OF_RANGE/);
      const ok = await fin({ type: '305', date: '2026-10-15', period: t.periods2026[10]!,
        lines: [exportY(10_000_000_000n, { qty: 1n, price: 999_999_999_999_994_999n })] });
      expect(ok.final_status).toBe('FINALIZED');
      const v = await export131(t, '2026-10-01', '2026-10-31');
      expect(v.errors).toEqual([]);
      expect(v.valid).toBe(true);
    });

    it('fx_total_minor and line_total_fx_minor on the 1.31 scale (USD 2 decimals, BHD 3 decimals): at the bound exports; above is refused', async () => {
      const usd = (fx: bigint, lineFx: bigint, net = 10_000n, rate = 3_700_000, qty?: bigint, price?: bigint): DraftOpts => ({
        type: '305', date: '2026-11-15', period: t.periods2026[11]!,
        currency: 'USD', fxRateMicros: rate, fxTotal: fx,
        lines: [exportY(net, { fxTotal: lineFx, ...(qty !== undefined ? { qty } : {}), ...(price !== undefined ? { price } : {}) })],
      });
      const bhd = (fx: bigint, net = 10_000n, rate = 3_700_000, qty?: bigint, price?: bigint): DraftOpts => ({
        type: '305', date: '2026-11-16', period: t.periods2026[11]!,
        currency: 'BHD', fxRateMicros: rate, fxTotal: fx,
        lines: [exportY(net, { fxTotal: fx, ...(qty !== undefined ? { qty } : {}), ...(price !== undefined ? { price } : {}) })],
      });
      await expect(fin(usd(MAX_AMT + 1n, 10_000n))).rejects.toThrow(/AMOUNT_OUT_OF_RANGE: fx_total_minor/);
      await expect(fin(usd(999_999_999_999_999n, 999_999_999_999_999n))).rejects.toThrow(/AMOUNT_OUT_OF_RANGE: fx_total_minor/);
      await expect(fin(usd(10_000n, MAX_AMT + 1n))).rejects.toThrow(/AMOUNT_OUT_OF_RANGE: line 1 line_total_fx_minor/);
      await expect(fin(bhd(999_999_999_999_995n))).rejects.toThrow(/AMOUNT_OUT_OF_RANGE: fx_total_minor/);
      expect((await fin(usd(MAX_AMT, MAX_AMT, 100_000_000n, 1))).final_status).toBe('FINALIZED');
      expect((await fin(bhd(999_999_999_999_994n, 100_000_000n, 1))).final_status).toBe('FINALIZED');
      const v = await export131(t, '2026-11-01', '2026-11-30');
      expect(v.errors).toEqual([]);
      expect(v.valid).toBe(true);
    });

    it('withholding_tax_agorot is at most 99,999,999,999 (C100 1224 X9(9)v99): a receipt at the bound exports; one above is refused', async () => {
      const receipt = (wht: bigint) =>
        as('il_erp_tier2_draft', t, async (c) => {
          const id = (await c.query<{ id: string }>(
            `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, customer_id, doc_date, posting_date, value_date,
               vat_period_id, amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
               amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot,
               recipient_signer_name, created_by)
             VALUES ($1,'400',$2,'DRAFT',$3,'2026-12-03','2026-12-03','2026-12-03',NULL,100000,0,0,100000,0,100000,$4,'חותם סינתטי',$5)
             RETURNING id`,
            [t.tenantId, t.series['400'], t.customers.b2b1, wht.toString(), t.ownerId])).rows[0]!.id;
          await c.query(
            `INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, bank_code, bank_branch,
               bank_account_norm, due_date, amount_agorot)
             VALUES ($1,$2,1,'4',12,345,'123456','2026-12-03',100000)`, [t.tenantId, id]);
          return id;
        });
      await expect(finalize(await receipt(100_000_000_000n))).rejects.toThrow(/AMOUNT_OUT_OF_RANGE: withholding_tax_agorot/);
      expect((await finalize(await receipt(99_999_999_999n))).final_status).toBe('FINALIZED');
      const v = await export131(t, '2026-12-01', '2026-12-31');
      expect(v.errors).toEqual([]);
      expect(v.valid).toBe(true);
    });
  });

  describe('BH-140 the print legend is the kernel\'s', () => {
    it('a tier-2 draft 332 with OUTAGE_40B finalizes with PROFORMA_332; a 305 with OUTAGE_40B or REVERSE_CHARGE gets none', async () => {
      const p = await fin({ type: '332', series: series332, date: '2026-06-10', period: t.periods2026[6]!, legend: 'OUTAGE_40B', lines: [out18(10_000n)] });
      expect((await docRow(p.id)).legend).toBe('PROFORMA_332');
      for (const legend of ['OUTAGE_40B', 'REVERSE_CHARGE', 'CONTINUE_NO_INPUT_VAT', 'PROFORMA_332']) {
        const d = await fin({ type: '305', date: '2026-06-11', period: t.periods2026[6]!, legend, lines: [out18(10_000n)] });
        expect(d.final_status).toBe('FINALIZED');
        expect((await docRow(d.id)).legend).toBeNull();
      }
    });

    it('a 332 that needs an allocation keeps PROFORMA_332 in PENDING_SHAAM; a forged legend is ignored there too', async () => {
      const p = await fin({ type: '332', series: series332, date: '2026-06-12', period: t.periods2026[6]!, legend: 'OUTAGE_40B', force: true,
        lines: [out18(2_000_000n)] });
      expect(p.final_status).toBe('PENDING_SHAAM');
      expect((await docRow(p.id)).legend).toBe('PROFORMA_332');
    });

    it('kernel writers keep working: the outcome core writes OUTAGE_40B on a PENDING_SHAAM invoice', async () => {
      const f = await fin({ type: '305', date: '2026-06-15', period: t.periods2026[6]!, force: true, lines: [out18(2_000_000n)] });
      expect(f.final_status).toBe('PENDING_SHAAM');
      await as('il_erp_tier3_post', t, async (c) => {
        await c.query(
          `INSERT INTO ledger.shaam_outage_declarations (
             tenant_id, started_at, declared_at, outage_window_kind, duration_minutes, ita_announcement_ref, declared_by
           ) VALUES ($1, now() - INTERVAL '4 hours', now(), 'OFFICIAL_ITA_DECLARATION', 240, 'ITA-40B-SYN-R7', $2)`,
          [t.tenantId, t.ownerId]);
        await c.query(`SELECT * FROM ledger.record_shaam_outcome($1,$2,'OUTAGE_40B','NOT_SENT',$3)`, [t.tenantId, f.id, t.ownerId]);
      });
      const row = await docRow(f.id);
      expect(row.status).toBe('FINALIZED');
      expect(row.legend).toBe('OUTAGE_40B');
    });

    it('kernel writers keep working: the action=3 reissue finalizes its reverse-charge 305 with REVERSE_CHARGE', async () => {
      const f = await fin({ type: '305', date: '2026-06-18', period: t.periods2026[6]!, force: true, lines: [out18(1_200_000n)] });
      expect(f.final_status).toBe('PENDING_SHAAM');
      const newId = await as('il_erp_tier3_post', t, async (c) => {
        await c.query(
          `SELECT * FROM ledger.record_shaam_outcome($1,$2,'REFUSED_460','RESPONDED',$3,NULL,'460','סירוב סינתטי','{"status":460}'::jsonb)`,
          [t.tenantId, f.id, t.ownerId]);
        const tok = (await c.query<{ id: string }>(
          `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at)
           VALUES ($1,'SHAAM_DECISION',$2,decode(repeat('ab',32),'hex'),$3,now() + INTERVAL '1 hour') RETURNING id`,
          [t.tenantId, f.id, decisionApproverId])).rows[0]!.id;
        return (await c.query<{ new_doc_id: string }>(
          `SELECT * FROM ledger.reissue_reverse_charge_action3($1,$2,'SYN-CONSENT-R7',$3,$4,'990000123456789',$5)`,
          [t.tenantId, f.id, t.r2VatRules.output0S, t.ownerId, tok])).rows[0]!.new_doc_id;
      });
      const row = await docRow(newId);
      expect(row.status).toBe('FINALIZED');
      expect(row.legend).toBe('REVERSE_CHARGE');
    });
  });

  describe('BH-139 the intra-union appendix of a consolidated 310', () => {
    const app310 = (appendix: unknown) =>
      fin({ type: '310', series: series310, customer: t.customers.b2b2, date: '2026-08-20', period: t.periods2026[8]!, appendix,
        lines: [out18(100_000n)] });
    const item = (o: Record<string, unknown>) => ({ doc_date: '2026-08-10', doc_ref: 'SYN-I1', net_agorot: 100_000, vat_agorot: 18_000, ...o });

    it('raw-number shapes are refused by name, never with SQLSTATE 22003 / 22P02', async () => {
      const cases: Array<[unknown, RegExp]> = [
        [[item({ net_agorot: 1e25 })], /AMOUNT_OUT_OF_RANGE/],
        [[item({ net_agorot: 9_000_000_000_000_000_000, vat_agorot: 9_000 }), item({ doc_ref: 'SYN-I2', net_agorot: 9_000_000_000_000_000_000, vat_agorot: 9_000 })],
          /AMOUNT_OUT_OF_RANGE/],
        [[item({ net_agorot: 100_000.5 })], /VAT_UNION_310_APPENDIX_INVALID_SCHEMA/],
        [[item({ net_agorot: 5_000_000_000_000_000, vat_agorot: 900_000_000_000_000 }),
          item({ doc_ref: 'SYN-I2', net_agorot: -4_999_999_999_900_000, vat_agorot: -899_999_999_982_000 })], /AMOUNT_OUT_OF_RANGE/],
        [[item({ doc_date: '2026-99-99' })], /VAT_UNION_310_APPENDIX_INVALID_SCHEMA/],
        [[item({ doc_date: '2026-02-30' })], /VAT_UNION_310_APPENDIX_INVALID_SCHEMA/],
        [[item({ net_agorot: Number(MAX_AMT) + 1, vat_agorot: 18_000 })], /AMOUNT_OUT_OF_RANGE/],
      ];
      for (const [appendix, re] of cases) {
        const err = await app310(appendix).then(() => null, (e: { code?: string; message: string }) => e);
        expect(err).not.toBeNull();
        expect(err!.message).toMatch(re);
        expect(err!.code).toBe('23514');
      }
    });

    it('a valid appendix still reconciles to the 310 totals; a mismatch is still refused', async () => {
      await expect(app310([item({ net_agorot: 99_999 })])).rejects.toThrow(/VAT_UNION_310_APPENDIX_RECONCILIATION_MISMATCH/);
      const ok = await app310([item({ net_agorot: 60_000, vat_agorot: 10_800 }), item({ doc_ref: 'SYN-I2', doc_date: '2026-08-12', net_agorot: 40_000, vat_agorot: 7_200 })]);
      expect(ok.final_status).toBe('FINALIZED');
    });
  });
});

describe('BH-136 on a bimonthly tenant: one VAT report for two months', () => {
  const DB_BI = 'il_erp_bughunt_bh136bi_r7_test';
  let bi: Ring2TenantFixture;

  beforeAll(async () => {
    await createFreshTestDatabase(DB_BI);
    bi = await seedRing2Tenant(DB_BI, {
      environment: 'LIVE',
      vatId: ilId('51340002'),
      deductionsFileNo: ilId('91340002'),
      legalName: 'חברה סינתטית דו חודשית בע"מ',
      vatFilingFrequency: 'BIMONTHLY',
    });
  }, 240_000);

  afterAll(async () => {
    await dropTestDatabase(DB_BI);
  }, 60_000);

  const finBi = async (date: string, period: string) => {
    const id = await withRing2RoleTx(DB_BI, 'il_erp_tier2_draft', bi.tenantId, (c) =>
      draft(c, bi, { type: '305', customer: bi.customers.b2b1, date, period,
        lines: [{ net: 50_000n, vat: 0n, rule: bi.vatRules.outputExportY, bps: 0 }] }));
    return withRing2RoleTx(DB_BI, 'il_erp_tier3_post', bi.tenantId, async (c) =>
      (await c.query<Fin>(`SELECT final_status, doc_no, shaam_allocation_id FROM ledger.finalize_document($1,$2,$3)`,
        [bi.tenantId, id, bi.ownerId])).rows[0]!);
  };

  it('March and April share the VAT report 202604: both VAT periods are valid for a March posting; May (202606) is refused', async () => {
    expect((await finBi('2026-03-10', bi.periods2026[4]!)).final_status).toBe('FINALIZED');
    expect((await finBi('2026-03-11', bi.periods2026[3]!)).final_status).toBe('FINALIZED');
    await expect(finBi('2026-03-12', bi.periods2026[5]!)).rejects.toThrow(/VAT_PERIOD_LEDGER_MISMATCH/);
  });
});
