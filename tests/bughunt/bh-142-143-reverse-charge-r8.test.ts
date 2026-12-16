// Bug hunt 2026-12-12, round 8, task 1: the finalize path of a reverse-charge document (migrations 0970, 0971).
//   BH-142  a customer document 305 / 310 / 320 / 330 / 332 with is_reverse_charge = true and VAT on the header or on a
//           line is refused by name before the series number (REVERSE_CHARGE_SALE_VAT_NOT_ZERO, 23514). Before, the
//           client flag switched the allocation gate off: the invoice FINALIZED with output VAT and no allocation request.
//           The kernel writer ledger.reissue_reverse_charge_action3 (VAT 0) still passes.
//   BH-143  a reverse-charge 700 whose line VAT writes the M and C facts needs a supplier with a valid Israeli VAT id
//           (VAT_FACT_COUNTERPARTY_ID_REQUIRED, 23514), as BH-30 requires for T. Before, M and C carried 000000000 and
//           the PCN874 of the month failed validatePcn874 with error 202.
// Drafts are written by SQL as the tier role il_erp_tier2_draft (the client path); finalize runs as il_erp_tier3_post.
// Each test builds its own documents in its own month. No dependence on the test clock or the session time zone (all
// document dates are fixed dates in 2026, before the database clock).
// Synthetic data only: synthetic tenants, customers, suppliers and invented amounts.
import crypto from 'node:crypto';
import { Client } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { generatePcn874, validatePcn874 } from '../../src/ring1/pcn874.js';
import { adminDbUrl, createFreshTestDatabase, dropTestDatabase } from '../ring1/db-harness.js';
import { ilId } from '../helpers/il-id.js';
import { Ring2TenantFixture, seedRing2Tenant, withRing2RoleTx } from '../ring2/db-harness.js';

const TEST_DB = 'il_erp_bughunt_bh142_r8_test';
const CLOCK = new Date('2027-01-10T10:00:00Z');

interface Ln {
  net: bigint;
  vat: bigint;
  rule: string;
  bps: number;
}

interface DraftOpts {
  type: '305' | '310' | '330' | '332' | '700';
  rc: boolean;
  customer?: string;
  supplier?: string;
  series?: string;
  date: string;
  period: string;
  lines: Ln[];
  original?: string;
}

async function draft(c: Client, t: Ring2TenantFixture, o: DraftOpts): Promise<string> {
  const sumNet = o.lines.reduce((s, l) => s + l.net, 0n);
  const vat = o.lines.reduce((s, l) => s + l.vat, 0n);
  const supplierSide = o.type === '700';
  const d = await c.query<{ id: string }>(
    `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, customer_id, supplier_id, supplier_doc_no,
       is_reverse_charge, original_document_id, credit_reason, doc_date, posting_date, value_date, vat_period_id,
       amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot, amount_after_discount_agorot,
       vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot, created_by)
     VALUES ($1,$2,$3,'DRAFT',$4,$5,$6,$7,$8,$9,$10,$10,$10,$11,$12,0,0,$12,$13,$14,0,$15) RETURNING id`,
    [t.tenantId, o.type, o.series ?? t.series[o.type], supplierSide ? null : (o.customer ?? t.customers.b2b1),
     supplierSide ? (o.supplier ?? t.suppliers.foreign1) : null,
     supplierSide ? `SYN-${crypto.randomUUID().slice(0, 12)}` : null,
     o.rc, o.original ?? null, o.type === '330' ? 'זיכוי סינתטי' : null, o.date, o.period,
     sumNet.toString(), vat.toString(), (sumNet + vat).toString(), t.ownerId]
  );
  const id = d.rows[0]!.id;
  let n = 0;
  for (const l of o.lines) {
    const neg = l.net < 0n;
    await c.query(
      `INSERT INTO ledger.document_lines (tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
         unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot, vat_rule_id, vat_rate_bps_snapshot,
         line_vat_agorot)
       VALUES ($1,$2,$3,'2','שורה סינתטית',$4,$5,0,$6,$7,$8,$9)`,
      [t.tenantId, id, ++n, (neg ? -10_000n : 10_000n).toString(), ((neg ? -l.net : l.net) * 10_000n).toString(),
       l.net.toString(), l.rule, l.bps, l.vat.toString()]
    );
  }
  return id;
}

interface Fin {
  final_status: string;
  doc_no: string;
  shaam_allocation_id: string | null;
}

describe('BH-142 / BH-143: the finalize path of a reverse-charge document (round 8)', () => {
  let t: Ring2TenantFixture;
  let series310 = '';
  let series332 = '';
  let decisionApproverId = '';
  let inputZeroNonPcn = '';

  const as = <T>(role: 'il_erp_tier2_draft' | 'il_erp_tier3_post' | 'il_erp_tier1_ro', fn: (c: Client) => Promise<T>) =>
    withRing2RoleTx(TEST_DB, role, t.tenantId, fn);
  const draftT2 = (o: DraftOpts) => as('il_erp_tier2_draft', (c) => draft(c, t, o));
  const finalize = (id: string) =>
    as('il_erp_tier3_post', async (c) =>
      (await c.query<Fin>(`SELECT final_status, doc_no, shaam_allocation_id FROM ledger.finalize_document($1,$2,$3)`,
        [t.tenantId, id, t.ownerId])).rows[0]!);
  const fin = async (o: DraftOpts) => {
    const id = await draftT2(o);
    return { id, ...(await finalize(id)) };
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
      (await c.query<{ status: string; doc_no: string | null; vat: string; rc: boolean; legend: string | null }>(
        `SELECT status, doc_no, vat_amount_agorot::text AS vat, is_reverse_charge AS rc, mandatory_print_legend_code AS legend
           FROM ledger.documents WHERE id = $1`, [id])).rows[0]!);
  const lastNumber = (seriesId: string) =>
    admin(async (c) =>
      (await c.query<{ n: string }>(`SELECT last_number::text AS n FROM ledger.document_series WHERE id = $1`, [seriesId])).rows[0]!.n);
  const allocCount = (id: string) =>
    admin(async (c) =>
      Number((await c.query<{ n: string }>(`SELECT count(*) AS n FROM ledger.shaam_allocations WHERE document_id = $1`, [id])).rows[0]!.n));
  const entryCount = (id: string) =>
    admin(async (c) =>
      Number((await c.query<{ n: string }>(`SELECT count(*) AS n FROM ledger.journal_entries WHERE source_doc_id = $1`, [id])).rows[0]!.n));
  const facts = (id: string) =>
    admin(async (c) =>
      (await c.query<{ t: string; id: string; b: string; v: string }>(
        `SELECT f.pcn874_tx_type AS t, f.counterparty_vat_id AS id, f.base_agorot::text AS b, f.vat_total_agorot::text AS v
           FROM ledger.journal_vat_facts f
           JOIN ledger.journal_entries je ON je.tenant_id = f.tenant_id AND je.id = f.journal_entry_id
          WHERE je.source_doc_id = $1
          ORDER BY f.pcn874_tx_type, f.base_agorot`, [id])).rows);
  const entrySums = (id: string) =>
    admin(async (c) =>
      (await c.query<{ dr: string; cr: string }>(
        `SELECT COALESCE(sum(jl.base_amount_agorot) FILTER (WHERE jl.side = 'DEBIT'), 0)::text AS dr,
                COALESCE(sum(jl.base_amount_agorot) FILTER (WHERE jl.side = 'CREDIT'), 0)::text AS cr
           FROM ledger.journal_lines jl
           JOIN ledger.journal_entries je ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
          WHERE je.source_doc_id = $1`, [id])).rows[0]!);
  const pcn = (period: string) =>
    as('il_erp_tier1_ro', async (c) => {
      const gen = await generatePcn874(c, { tenantId: t.tenantId, vatReportPeriod: period, now: CLOCK });
      return { lines: gen.fileBuffer.toString('latin1').split(/\r?\n/).filter((l) => l.length > 0), report: validatePcn874(gen.fileBuffer) };
    });
  const out18 = (net: bigint): Ln => ({ net, vat: (net * 1800n + 5_000n) / 10_000n, rule: t.vatRules.output18, bps: 1800 });
  const in18 = (net: bigint): Ln => ({ net, vat: (net * 1800n + (net < 0n ? -5_000n : 5_000n)) / 10_000n, rule: t.vatRules.input18Full, bps: 1800 });

  beforeAll(async () => {
    await createFreshTestDatabase(TEST_DB);
    const vatA = ilId('51420001');
    t = await seedRing2Tenant(TEST_DB, {
      environment: 'LIVE',
      vatId: vatA,
      deductionsFileNo: ilId('91420001'),
      legalName: 'חברה סינתטית סבב שמונה בע"מ',
    });
    await admin(async (c) => {
      await c.query('SET LOCAL ROLE il_erp_owner');
      await c.query(`UPDATE ledger.software_release_metadata SET developer_vat_id = $1 WHERE id = true`, [vatA]);
    });
    await admin(async (c) => {
      await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [t.tenantId]);
      const mkSeries = async (dt: string) =>
        (await c.query<{ id: string }>(
          `INSERT INTO ledger.document_series (tenant_id, doc_type, series_code, series_purpose, prefix, padding_width, is_default)
           VALUES ($1,$2::char(3),$3,'STANDARD',$4,6,true) RETURNING id`, [t.tenantId, dt, `S${dt}R8`, dt])).rows[0]!.id;
      series310 = t.series['310'] ?? (await mkSeries('310'));
      series332 = t.series['332'] ?? (await mkSeries('332'));
      if (t.series['330'] === undefined) t.series['330'] = await mkSeries('330');
      // round 8 merge rule (task 2): the approver of a SHAAM_DECISION holds docs.finalize_invoice; an OWNER holds it
      decisionApproverId = (await c.query<{ id: string }>(
        `INSERT INTO ledger.users (tenant_id, username, full_name, email, role)
         VALUES ($1, 'own2r8', 'Synthetic Second Owner', 'owner2@synthetic.example', 'OWNER') RETURNING id`,
        [t.tenantId])).rows[0]!.id;
      // an input rule that is not reported in PCN874 (VAT 0): a reverse-charge line with VAT 0 writes no M / C fact
      inputZeroNonPcn = (await c.query<{ id: string }>(
        `INSERT INTO ledger.vat_rules (tenant_id, rule_code, description, direction, statutory_rate_bps, deductible_num,
           deductible_den, report_in_pcn874, pcn874_tx_type, effective_from, default_input_category)
         VALUES ($1,'IN_0_NONPCN_R8','תשומה פטורה סינתטית','INPUT',0,1,1,false,NULL,'2020-01-01','OTHER') RETURNING id`,
        [t.tenantId])).rows[0]!.id;
    });
  }, 240_000);

  afterAll(async () => {
    await dropTestDatabase(TEST_DB);
  }, 60_000);

  it('catalog: the two replaced functions keep owner, definer, volatility, search path and ACL', async () => {
    const r = await admin((c) =>
      c.query<{ f: string; owner: string; secdef: boolean; vol: string; cfg: string[]; acl: string }>(
        `SELECT p.proname AS f, pg_get_userbyid(p.proowner) AS owner, p.prosecdef AS secdef,
                p.provolatile::text AS vol, p.proconfig AS cfg, p.proacl::text AS acl
           FROM pg_proc p
          WHERE p.pronamespace = 'ledger'::regnamespace
            AND p.proname IN ('_r2_finalize_document_core', '_post_document_to_gl')`
      )
    );
    expect(r.rows).toHaveLength(2);
    for (const row of r.rows) {
      expect(row).toMatchObject({
        owner: 'il_erp_guard', secdef: true, vol: 'v', cfg: ['search_path=pg_catalog, public, ledger'], acl: '{il_erp_guard=X/il_erp_guard}',
      });
    }
  });

  describe('BH-142 a client-flagged reverse-charge sale with VAT', () => {
    it('the flag is the only difference: flag false waits for an allocation; flag true is refused by name with no number', async () => {
      const lines = [out18(1_000_000n)];   // VAT 1,800.00 ILS, above the minimum of the day (900.00 ILS from 2026-06-01)
      const plain = await fin({ type: '305', rc: false, date: '2026-07-10', period: t.periods2026[7]!, lines });
      expect(plain.final_status).toBe('PENDING_SHAAM');
      expect(await allocCount(plain.id)).toBe(1);

      const before = await lastNumber(t.series['305']!);
      const id = await draftT2({ type: '305', rc: true, date: '2026-07-10', period: t.periods2026[7]!, lines });
      const err = await finalize(id).then(() => null, (e: { code?: string; message: string }) => e);
      expect(err).not.toBeNull();
      expect(err!.message).toMatch(/^REVERSE_CHARGE_SALE_VAT_NOT_ZERO: /);
      expect(err!.code).toBe('23514');
      expect(await lastNumber(t.series['305']!)).toBe(before);
      const row = await docRow(id);
      expect(row.status).toBe('DRAFT');
      expect(row.doc_no).toBeNull();
      expect(await allocCount(id)).toBe(0);
      expect(await entryCount(id)).toBe(0);
    });

    it('a VAT below the minimum, a private customer, header VAT 0 with +VAT / -VAT lines: all refused by name', async () => {
      const before = await lastNumber(t.series['305']!);
      const cases: DraftOpts[] = [
        { type: '305', rc: true, date: '2026-07-11', period: t.periods2026[7]!, lines: [out18(10_000n)] },
        { type: '305', rc: true, customer: t.customers.b2c, date: '2026-07-11', period: t.periods2026[7]!,
          lines: [{ net: 10_000n, vat: 1_800n, rule: t.r2VatRules.outputL, bps: 1800 }] },
        { type: '305', rc: true, date: '2026-07-11', period: t.periods2026[7]!,
          lines: [out18(10_000n), { net: 0n, vat: -1_800n, rule: t.vatRules.output18, bps: 1800 }] },
      ];
      for (const o of cases) {
        const id = await draftT2(o);
        await expect(finalize(id)).rejects.toThrow(/^REVERSE_CHARGE_SALE_VAT_NOT_ZERO: /);
        expect((await docRow(id)).status).toBe('DRAFT');
      }
      expect(await lastNumber(t.series['305']!)).toBe(before);
    });

    it('a flagged 310 and a flagged 332 with VAT are refused by name with no number', async () => {
      for (const [type, series] of [['310', series310], ['332', series332]] as const) {
        const before = await lastNumber(series);
        const id = await draftT2({ type, rc: true, series, date: '2026-07-12', period: t.periods2026[7]!, lines: [out18(1_000_000n)] });
        await expect(finalize(id)).rejects.toThrow(/^REVERSE_CHARGE_SALE_VAT_NOT_ZERO: /);
        expect(await lastNumber(series)).toBe(before);
        expect(await allocCount(id)).toBe(0);
        expect((await docRow(id)).status).toBe('DRAFT');
      }
    });

    it('a flagged credit note 330 with VAT is refused by name; the same credit note without the flag finalizes', async () => {
      const orig = await fin({ type: '305', rc: false, date: '2026-07-13', period: t.periods2026[7]!, lines: [out18(20_000n)] });
      expect(orig.final_status).toBe('FINALIZED');
      const before = await lastNumber(t.series['330']!);
      const id = await draftT2({ type: '330', rc: true, original: orig.id, date: '2026-07-14', period: t.periods2026[7]!, lines: [out18(5_000n)] });
      await expect(finalize(id)).rejects.toThrow(/^REVERSE_CHARGE_SALE_VAT_NOT_ZERO: /);
      expect(await lastNumber(t.series['330']!)).toBe(before);
      const ok = await fin({ type: '330', rc: false, original: orig.id, date: '2026-07-14', period: t.periods2026[7]!, lines: [out18(5_000n)] });
      expect(ok.final_status).toBe('FINALIZED');
    });

    it('the kernel writer keeps working: the action=3 reissue finalizes a VAT 0 reverse-charge 305', async () => {
      const f = await fin({ type: '305', rc: false, date: '2026-07-20', period: t.periods2026[7]!, lines: [out18(1_200_000n)] });
      expect(f.final_status).toBe('PENDING_SHAAM');
      const newId = await as('il_erp_tier3_post', async (c) => {
        await c.query(
          `SELECT * FROM ledger.record_shaam_outcome($1,$2,'REFUSED_460','RESPONDED',$3,NULL,'460','סירוב סינתטי','{"status":460}'::jsonb)`,
          [t.tenantId, f.id, t.ownerId]);
        const tok = (await c.query<{ id: string }>(
          `INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at)
           VALUES ($1,'SHAAM_DECISION',$2,decode(repeat('ab',32),'hex'),$3,now() + INTERVAL '1 hour') RETURNING id`,
          [t.tenantId, f.id, decisionApproverId])).rows[0]!.id;
        return (await c.query<{ new_doc_id: string }>(
          `SELECT * FROM ledger.reissue_reverse_charge_action3($1,$2,'SYN-CONSENT-R8',$3,$4,'990000123456789',$5)`,
          [t.tenantId, f.id, t.r2VatRules.output0S, t.ownerId, tok])).rows[0]!.new_doc_id;
      });
      const row = await docRow(newId);
      expect(row).toMatchObject({ status: 'FINALIZED', vat: '0', rc: true, legend: 'REVERSE_CHARGE' });
    });

    it('owner question: a client-flagged VAT 0 sale (no consent, no special allocation number) finalizes; its S line is printed', async () => {
      const f = await fin({ type: '305', rc: true, date: '2026-05-12', period: t.periods2026[5]!,
        lines: [{ net: 1_000_000n, vat: 0n, rule: t.r2VatRules.output0S, bps: 0 }] });
      expect(f.final_status).toBe('FINALIZED');
      expect(await allocCount(f.id)).toBe(0);
      expect((await docRow(f.id)).legend).toBe('REVERSE_CHARGE');
      const p = await pcn('202605');
      const s = p.lines.filter((l) => l.startsWith('S'));
      expect(s).toHaveLength(1);
      // spec 02 offsets (1-based): type 1, id 2-10, VAT 32-40, sign 41, net 42-51, allocation 52-60
      const line = s[0]!;
      console.log(`BH-142 owner question: S line of a client-flagged VAT 0 reverse-charge 305: "${line}" ` +
        `VAT field "${line.slice(31, 40)}", allocation field "${line.slice(51, 60)}", validatePcn874 valid=${p.report.valid}`);
      expect(line.slice(31, 40)).toBe('000000000');
    });
  });

  describe('BH-143 a reverse-charge 700 from a supplier with no Israeli VAT id', () => {
    it('line VAT above 0: refused by name (VAT_FACT_COUNTERPARTY_ID_REQUIRED) with no number; no fact, no entry', async () => {
      const before = await lastNumber(t.series['700']!);
      const id = await draftT2({ type: '700', rc: true, date: '2026-10-15', period: t.periods2026[10]!, lines: [in18(10_000n)] });
      const err = await finalize(id).then(() => null, (e: { code?: string; message: string }) => e);
      expect(err).not.toBeNull();
      expect(err!.message).toMatch(/^VAT_FACT_COUNTERPARTY_ID_REQUIRED: PCN874 type M /);
      expect(err!.code).toBe('23514');
      expect(await lastNumber(t.series['700']!)).toBe(before);
      expect((await docRow(id)).status).toBe('DRAFT');
      expect(await facts(id)).toEqual([]);
      expect(await entryCount(id)).toBe(0);
      const p = await pcn('202610');
      expect(p.lines.filter((l) => /^[MC]/.test(l))).toEqual([]);
      expect(p.report.valid).toBe(true);
    });

    it('the correction (a reverse-charge 700 with a negative line) is refused the same way', async () => {
      const before = await lastNumber(t.series['700']!);
      for (const lines of [[in18(10_000n), in18(-4_000n)], [in18(-10_000n)]]) {
        const id = await draftT2({ type: '700', rc: true, date: '2026-10-16', period: t.periods2026[10]!, lines });
        await expect(finalize(id)).rejects.toThrow(/^VAT_FACT_COUNTERPARTY_ID_REQUIRED: PCN874 type M /);
        expect((await docRow(id)).status).toBe('DRAFT');
      }
      expect(await lastNumber(t.series['700']!)).toBe(before);
    });

    it('a reverse-charge line with VAT 0 writes no M / C fact and is not refused', async () => {
      const f = await fin({ type: '700', rc: true, date: '2026-11-05', period: t.periods2026[11]!,
        lines: [{ net: 10_000n, vat: 0n, rule: inputZeroNonPcn, bps: 0 }] });
      expect(f.final_status).toBe('FINALIZED');
      expect(await facts(f.id)).toEqual([]);
      const e = await entrySums(f.id);
      expect(e.dr).toBe(e.cr);
    });

    it('a supplier with a valid Israeli VAT id still posts M and C with its id, balanced; the PCN874 of the month is valid', async () => {
      // the seeded LOCAL supplier local2 holds a valid Israeli VAT id (a casual or self-invoiced purchase, v13 PAIN-68)
      const vid = (await admin((c) => c.query<{ v: string }>(`SELECT vat_id AS v FROM ledger.suppliers WHERE id = $1`, [t.suppliers.local2]))).rows[0]!.v;
      const f = await fin({ type: '700', rc: true, supplier: t.suppliers.local2, date: '2026-09-15', period: t.periods2026[9]!,
        lines: [in18(10_000n), in18(-2_000n)] });
      expect(f.final_status).toBe('FINALIZED');
      expect(await facts(f.id)).toEqual([
        { t: 'C', id: vid, b: '-2000', v: '-360' }, { t: 'C', id: vid, b: '10000', v: '1800' },
        { t: 'M', id: vid, b: '-2000', v: '-360' }, { t: 'M', id: vid, b: '10000', v: '1800' },
      ]);
      const e = await entrySums(f.id);
      expect(e.dr).toBe(e.cr);
      const p = await pcn('202609');
      expect(p.lines.filter((l) => /^[MC]/.test(l)).every((l) => l.slice(1, 10) === vid)).toBe(true);
      expect(p.lines.filter((l) => /^[MC]/.test(l)).length).toBeGreaterThan(0);
      expect(p.report.valid).toBe(true);
    });
  });
});
