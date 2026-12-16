// Bug hunt 2026-12-12 round 6 (statutory files and the SHAAM client). Synthetic data only.
//   BH-111 generatePcn874 / validatePcn874 accepted a report period in the future or more than 8 years back. Rule: spec 02
//          §3.1 field 3, §6.1 errors 111-114, 151, 152 (YYYYMM <= current period, at most 8 years back). Fix: the
//          validator flags both against the Israeli current month (injectable clock); the generator refuses a future
//          period (PCN874_PERIOD_IN_FUTURE) and still generates an old one (an archive re-print), which the validator flags.
//   BH-112 a resident (field 4 = 0) under code 07 got record 60 with 999999999 and a blank name; validateForm856 rejected the
//          file. Rule: spec 03 §2.2 fields 4, 6, 8; BH-85 (a file the kernel validator rejects never leaves the generator).
//          Fix: the generator refuses (FORM856_FOREIGN_CODE_RESIDENCY, FORM856_RECIPIENT_NAME_REQUIRED, naming the
//          supplier); generator and validator agree on every reachable cell of residency x code x id x name.
//   BH-113 preparerPhone / contactEmail parameters were padded, stripped or cut. Rule: spec 03 §2.3 field 9b (10 digits),
//          field 16 (SHAAM feedback address). Fix: a value that does not fit is refused, never changed.
//   BH-114 verifySupplierAllocation('confirmationNumber') sent confirmation_number and none of the spec fields; mode 'list'
//          posted to a path the spec does not list. Rule: spec 04 §4.5(b) and the endpoint table.
//   BH-115 fetchMinimumAmounts() without a date sent the UTC date. Rule: spec 04 §4.7 (the current Israeli date).
// Every test builds its own inputs; clocks are injected (no dependence on the run clock or the session time zone).
import { Client } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { fmtAlpha } from '../../src/ring1/encoding.js';
import { checkPcn874ReportPeriod, generatePcn874, validatePcn874 } from '../../src/ring1/pcn874.js';
import { generateForm856, validateForm856 } from '../../src/ring2/form-856.js';
import { ShaamClient, shaamN12_2FromAgorot, type HttpTransportRequest } from '../../src/ring2/shaam-client.js';
import { ilId } from '../helpers/il-id.js';
import { createDraftJE } from '../ring1/db-harness.js';
import {
  adminDbUrl, createFreshTestDatabase, dropTestDatabase, type Ring2TenantFixture, seedRing2Tenant, withRing2RoleTx,
} from '../ring2/db-harness.js';

const DB = 'il_erp_bh111_statutory';
const NOW = new Date('2026-12-12T08:00:00Z');
const DEALER = ilId('51011101');

/** a PCN874 file with no detail line: O header (131 bytes), X footer (10 bytes) */
function emptyPcn874(period: string): Buffer {
  const o = `O${DEALER}${period}1${'20261212'}+${'0'.repeat(11)}+${'0'.repeat(9)}+${'0'.repeat(11)}+${'0'.repeat(9)}${'0'.repeat(9)}+${'0'.repeat(11)}+${'0'.repeat(9)}+${'0'.repeat(9)}${'0'.repeat(9)}+${'0'.repeat(11)}`;
  expect(o.length).toBe(131);
  return Buffer.from(`${o}\r\nX${DEALER}\r\n`, 'ascii');
}
const periodCodes = (buf: Buffer, now: Date) =>
  validatePcn874(buf, { now }).findings.map((f) => f.code).filter((c) => c.startsWith('PERIOD_'));

describe('BH-111: the PCN874 report period is not in the future and not more than 8 years back (Israeli month)', () => {
  it('the validator flags a future period and one older than 96 months; the current month and 96 months back pass', () => {
    expect(periodCodes(emptyPcn874('202612'), NOW)).toEqual([]);
    expect(validatePcn874(emptyPcn874('202612'), { now: NOW }).valid).toBe(true);
    expect(periodCodes(emptyPcn874('201812'), NOW)).toEqual([]);
    for (const p of ['202701', '203512']) expect(periodCodes(emptyPcn874(p), NOW), p).toEqual(['PERIOD_FUTURE']);
    for (const p of ['201811', '201501']) expect(periodCodes(emptyPcn874(p), NOW), p).toEqual(['PERIOD_OLDER_THAN_8_YEARS']);
    expect(periodCodes(emptyPcn874('202613'), NOW)).toEqual(['PERIOD_FORMAT']);
    expect(validatePcn874(emptyPcn874('203512'), { now: NOW }).valid).toBe(false);
  });

  it('the current month is the Israeli month: 2026-12-31 22:30 UTC is January 2027 in Israel', () => {
    const newYearIl = new Date('2026-12-31T22:30:00Z');
    expect(checkPcn874ReportPeriod('202701', newYearIl).status).toBe('OK');
    expect(periodCodes(emptyPcn874('202701'), newYearIl)).toEqual([]);
    expect(periodCodes(emptyPcn874('202702'), newYearIl)).toEqual(['PERIOD_FUTURE']);
    // 96 months back from January 2027 is January 2019
    expect(periodCodes(emptyPcn874('201901'), newYearIl)).toEqual([]);
    expect(periodCodes(emptyPcn874('201812'), newYearIl)).toEqual(['PERIOD_OLDER_THAN_8_YEARS']);
  });

  it('the generator refuses a future period before it reads the database', async () => {
    let queried = 0;
    const stub = { query: async () => { queried += 1; throw new Error('no database in this test'); } } as unknown as Client;
    for (const p of ['202701', '203512']) {
      await expect(generatePcn874(stub, { tenantId: '00000000-0000-0000-0000-000000000000', vatReportPeriod: p, now: NOW }))
        .rejects.toThrow(/^PCN874_PERIOD_IN_FUTURE: report period \d{6} is after the current Israeli month 202612/);
    }
    expect(queried).toBe(0);
  });
});

describe('BH-111 (generator on a database), BH-112, BH-113: PCN874 and Form 856 (PG16)', () => {
  let t: Ring2TenantFixture;
  let jeId: string;

  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    t = await seedRing2Tenant(DB, { environment: 'LIVE', vatId: ilId('51011102'), deductionsFileNo: ilId('91011103'), legalName: 'חברה סינתטית לבדיקה בע"מ' });
    jeId = await withRing2RoleTx(DB, 'il_erp_tier3_post', t.tenantId, async (c) => {
      const je = await createDraftJE(c, {
        tenantId: t.tenantId, fyId: t.fy2026Id, fpId: t.periods2026[5]!, postingDate: '2026-05-12', createdBy: t.ownerId,
        lines: [
          { accountId: t.accounts.expense, side: 'DEBIT', amount: 900000n },
          { accountId: t.r2Accounts.apForeign, side: 'CREDIT', amount: 900000n },
        ],
      });
      await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [t.tenantId, je.jeId, t.ownerId]);
      return je.jeId;
    });
  }, 240_000);

  afterAll(async () => {
    await dropTestDatabase(DB);
  }, 60_000);

  /** runs fn in a tier3 transaction that is always rolled back */
  async function rolledBack<X>(fn: (c: Client) => Promise<X>): Promise<X> {
    const ROLLBACK = new Error('rollback');
    let out: X | undefined;
    await withRing2RoleTx(DB, 'il_erp_tier3_post', t.tenantId, async (c) => {
      out = await fn(c);
      throw ROLLBACK;
    }).catch((e) => { if (e !== ROLLBACK) throw e; });
    return out as X;
  }

  // Round 7 (BH-132, BH-133): this tenant has fiscal years 2025 and 2026 only, so 201501 is no VAT report period of it and
  // the generator refuses it (PCN874_NOT_A_REPORT_PERIOD) instead of the old archive re-print. The archive re-print of an
  // old period that is a report period (notForTransmission, reason PERIOD_OLDER_THAN_8_YEARS) is in
  // bh-131-132-133-statutory-r7.test.ts.
  it('BH-111: an old period that is no report period of the tenant is refused (BH-132); 2025 and 2026 months pass', async () => {
    const files = await rolledBack(async (c) => {
      const out: Record<string, Buffer> = {};
      for (const p of ['202501', '202512', '202611', '202612']) {
        out[p] = (await generatePcn874(c, { tenantId: t.tenantId, vatReportPeriod: p, now: NOW })).fileBuffer;
      }
      return out;
    });
    await expect(rolledBack((c) => generatePcn874(c, { tenantId: t.tenantId, vatReportPeriod: '201501', now: NOW })))
      .rejects.toThrow(/^PCN874_NOT_A_REPORT_PERIOD: 201501 is not a VAT report period of the tenant/);
    for (const p of ['202501', '202512', '202611', '202612']) expect(periodCodes(files[p]!, NOW), p).toEqual([]);
  });

  // ---------------------------------------------------------------------------------------------------- Form 856
  type Cell = { residency: string; id: 'itf' | 'none'; name: 'hebrew' | 'latin' | 'blankLatin'; code: '06' | '07' | '08' };
  let seq = 0;
  /** inserts a supplier on the admin login (the caller commits); null when a DB CHECK refuses it */
  async function addSupplier(c: Client, cell: Omit<Cell, 'code'>): Promise<string | null> {
    seq += 1;
    const itf = cell.id === 'itf' ? ilId(`5112${String(seq).padStart(4, '0')}`) : null;
    const latin = cell.name === 'latin' ? 'SYNTH TRADING CO' : cell.name === 'blankLatin' ? ' ' : null;
    await c.query('SAVEPOINT s');
    try {
      const gl = (await c.query<{ id: string }>(
        `INSERT INTO ledger.gl_accounts (tenant_id, account_no, account_name, account_class, normal_side, trial_balance_code,
           trial_balance_desc, subledger_kind, form_6111_code, is_foreign, counterparty_vat_id, counterparty_unregistered)
         VALUES ($1,$2,'ספק סינתטי','LIABILITY','CREDIT','220','ספקים','SUPPLIER','8210',false,NULL,true) RETURNING id`,
        [t.tenantId, `3112${String(seq).padStart(4, '0')}`])).rows[0]!.id;
      const id = (await c.query<{ id: string }>(
        `INSERT INTO ledger.suppliers (tenant_id, supplier_no, form856_supplier_num, gl_account_id, supplier_kind, tax_classification,
           residency_code_856, entity_type_856, legal_name, latin_name_856, vat_id, income_tax_file_no, occupation_856, default_deduction_type_856,
           default_system1000_section, assessing_office_name_code, street, house_no, city, country_code, vat_registration_status)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'ספק סינתטי',$9,NULL,$10,NULL,'06',1,NULL,'רחוב','3','עיר','IL','REGISTERED') RETURNING id`,
        [t.tenantId, `S-112${seq}`, `112${String(seq).padStart(3, '0')}`, gl,
          cell.residency === '2' ? 'PA' : 'AUTHORITY', cell.residency === '2' ? 'PA_P' : 'AUTHORITY_EXEMPT',
          cell.residency, cell.residency === '3' || cell.residency === '5' ? '0' : '2', latin, itf])).rows[0]!.id;
      await c.query('RELEASE SAVEPOINT s');
      return id;
    } catch (e) {
      // only a CHECK violation (23514) counts as unreachable; any other error fails the test
      if ((e as { code?: string }).code !== '23514') throw e;
      await c.query('ROLLBACK TO SAVEPOINT s');
      return null;
    }
  }
  const whtArgs = (code: Cell['code']) => code === '06' ? { rate: 30, tax: 30000, bank: 0 } : code === '07' ? { rate: 25, tax: 25000, bank: 0 } : { rate: 0, tax: 0, bank: 25000 };

  it('BH-112: generator and validator agree on every reachable cell of residency x code x id x name', async () => {
    const suppliers = new Map<string, string | null>();
    const admin = new Client({ connectionString: adminDbUrl(DB) });
    await admin.connect();
    try {
      await admin.query('BEGIN');
      await admin.query(`SELECT set_config('app.tenant_id', $1, true)`, [t.tenantId]);
      for (const residency of ['0', '2', '3', '5']) for (const id of ['itf', 'none'] as const) for (const name of ['hebrew', 'latin', 'blankLatin'] as const) {
        suppliers.set(`${residency}/${id}/${name}`, await addSupplier(admin, { residency, id, name }));
      }
      await admin.query('COMMIT');
    } finally {
      await admin.end();
    }
    const results: Record<string, string> = {};
    for (const [key, sid] of suppliers) {
      for (const code of ['06', '07', '08'] as const) {
        const cellKey = `${key}/${code}`;
        if (sid === null) { results[cellKey] = 'UNREACHABLE (supplier CHECK)'; continue; }
        results[cellKey] = await rolledBack(async (c) => {
          const w = whtArgs(code);
          // every supplier the CHECKs accept takes the entry (an error here fails the test)
          await c.query(
            `SELECT ledger.record_withholding_tax_entry($1,$2,'2026-05-12'::date,$3,1::smallint,100000::bigint,0::bigint,100000::bigint,$4::bigint,$5::smallint,$6,$7,0::bigint,0::bigint,$8::bigint,NULL,NULL)`,
            [t.tenantId, sid, code, w.tax, w.rate, jeId, t.ownerId, w.bank]);
          try {
            const out = await generateForm856(c, { tenantId: t.tenantId, taxYear: 2026, strictForm102Check: false });
            const v = validateForm856(out.content);
            return v.valid ? 'VALID' : `DISAGREE: ${v.errors.join(' | ')}`;
          } catch (e) {
            const m = /^(FORM856_[A-Z0-9_]+): /.exec((e as Error).message);
            if (m && (e as Error).message.includes(`supplier ${sid}`)) return m[1]!;
            return `ERROR: ${(e as Error).message.slice(0, 200)}`;
          }
        });
      }
    }
    // every reachable cell either refuses with a named FORM856_ code that names the supplier, or validates
    for (const [k, v] of Object.entries(results)) expect(v, k).toMatch(/^(VALID|FORM856_[A-Z0-9_]+|UNREACHABLE \(supplier CHECK\))$/);
    // the round 6 case: a resident with a valid file number and no Latin name under code 07 (and the PA resident)
    expect(results['0/itf/hebrew/07']).toBe('FORM856_FOREIGN_CODE_RESIDENCY');
    expect(results['0/itf/hebrew/08']).toBe('FORM856_FOREIGN_CODE_RESIDENCY');
    expect(results['2/itf/hebrew/07']).toBe('FORM856_FOREIGN_CODE_RESIDENCY');
    // passing cases keep passing
    expect(results['0/itf/hebrew/06']).toBe('VALID');
    expect(results['3/none/latin/07']).toBe('VALID');
    expect(results['5/none/latin/08']).toBe('VALID');
    // a Latin name of only spaces is no name
    expect(results['3/none/blankLatin/07']).toBe('FORM856_RECIPIENT_NAME_REQUIRED');
    // a foreign resident needs its Latin name (DB CHECK)
    expect(results['3/none/hebrew/07']).toBe('UNREACHABLE (supplier CHECK)');
    // 72 cells: a foreign resident (3, 5) with a Hebrew name only is refused by the supplier CHECK (12 cells); 60 reachable
    expect(Object.values(results).filter((v) => v.startsWith('UNREACHABLE')).length).toBe(12);
  }, 240_000);

  it('BH-112: the validator rejects a blank field 8, a PA resident under 07 / 08 and a field 4 outside 0, 2, 3, 5', async () => {
    // tier3 cannot insert suppliers: the supplier is made on the admin login
    const admin = new Client({ connectionString: adminDbUrl(DB) });
    await admin.connect();
    let sid: string | null;
    try {
      await admin.query('BEGIN');
      await admin.query(`SELECT set_config('app.tenant_id', $1, true)`, [t.tenantId]);
      sid = await addSupplier(admin, { residency: '3', id: 'none', name: 'latin' });
      await admin.query('COMMIT');
    } finally {
      await admin.end();
    }
    expect(sid).not.toBeNull();
    const good = await rolledBack(async (c) => {
      await c.query(
        `SELECT ledger.record_withholding_tax_entry($1,$2,'2026-05-12'::date,'07',1::smallint,100000::bigint,0::bigint,100000::bigint,25000::bigint,25::smallint,$3,$4,0::bigint,0::bigint,0::bigint,NULL,NULL)`,
        [t.tenantId, sid, jeId, t.ownerId]);
      return (await generateForm856(c, { tenantId: t.tenantId, taxYear: 2026, strictForm102Check: false })).content;
    });
    expect(validateForm856(good).errors).toEqual([]);
    const i60 = good.toString('latin1').split('\r\n').findIndex((l) => l.slice(214, 216) === '60');
    const patched = (at: number, bytes: Buffer) => {
      const b = Buffer.from(good);
      bytes.copy(b, i60 * 218 + at);
      return b;
    };
    expect(validateForm856(patched(40, fmtAlpha('', 22))).errors.join('\n')).toMatch(/field 8 \(recipient name, cols 41-62\) is blank/);
    expect(validateForm856(patched(15, Buffer.from('2'))).errors.join('\n')).toMatch(/residency code '2' \(PA resident\) with foreign code 07/);
    expect(validateForm856(patched(15, Buffer.from('4'))).errors.join('\n')).toMatch(/field 4 residency code '4' is not 0, 2, 3 or 5/);
  }, 120_000);

  it('BH-113: a preparer phone or contact e-mail that does not fit record 70 is refused, never changed', async () => {
    const run = (params: { preparerPhone?: string; contactEmail?: string }) => rolledBack(async (c) => {
      await c.query(
        `SELECT ledger.record_withholding_tax_entry($1,$2,'2026-05-12'::date,'06',1::smallint,100000::bigint,0::bigint,100000::bigint,30000::bigint,30::smallint,$3,$4,0::bigint,0::bigint,0::bigint,NULL,NULL)`,
        [t.tenantId, residentSupplier, jeId, t.ownerId]);
      try {
        return { out: await generateForm856(c, { tenantId: t.tenantId, taxYear: 2026, strictForm102Check: false, ...params }) };
      } catch (e) {
        return { err: e as Error };
      }
    });
    const admin = new Client({ connectionString: adminDbUrl(DB) });
    await admin.connect();
    let residentSupplier: string | null;
    try {
      await admin.query('BEGIN');
      await admin.query(`SELECT set_config('app.tenant_id', $1, true)`, [t.tenantId]);
      residentSupplier = await addSupplier(admin, { residency: '0', id: 'itf', name: 'hebrew' });
      await admin.query('COMMIT');
    } finally {
      await admin.end();
    }
    expect(residentSupplier).not.toBeNull();
    const rec70 = (b: Buffer) => b.toString('latin1').split('\r\n').find((l) => l.slice(214, 216) === '70')!;

    for (const phone of ['031234567', '+972-50-1234567', '03-1234567', '03123456789', ' 031234567']) {
      const r = await run({ preparerPhone: phone });
      expect(r.out, phone).toBeUndefined();
      expect(r.err?.message, phone).toMatch(/^FORM856_PREPARER_PHONE_INVALID: /);
    }
    const longEmail = `${'a'.repeat(45)}@synthetic.example`;
    for (const email of [longEmail, 'no-at-sign.synthetic.example', 'two@@synthetic.example', 'a b@synthetic.example', 'דואר@synthetic.example']) {
      const r = await run({ contactEmail: email });
      expect(r.out, email).toBeUndefined();
      expect(r.err?.message, email).toMatch(/^FORM856_CONTACT_EMAIL_INVALID: /);
    }
    // a value that fits is written as given (the e-mail in upper case, spec 03 §2.3 field 16)
    const email50 = `${'b'.repeat(32)}@synthetic.example`;
    expect(email50.length).toBe(50);
    const ok = await run({ preparerPhone: '0312345678', contactEmail: email50 });
    expect(ok.err).toBeUndefined();
    const r70 = rec70(ok.out!.content);
    expect(r70.slice(63, 73)).toBe('0312345678');
    expect(r70.slice(153, 203)).toBe(email50.toUpperCase());
    expect(validateForm856(ok.out!.content).errors).toEqual([]);
  }, 120_000);
});

describe('BH-114 / BH-115: SHAAM invoice-information bodies and the MinimumAmount default date', () => {
  const capture = (nowMs?: number) => {
    const sent: HttpTransportRequest[] = [];
    const client = new ShaamClient('SANDBOX', async () => 'synthetic-token', async (r) => {
      sent.push(r);
      return { status: 200, headers: {}, body: '{"status":200,"minimum_amount":900,"confirmation_number":"000000000000000000000000000001"}' };
    }, nowMs === undefined ? { maxRetries: 0 } : { maxRetries: 0, nowFn: () => nowMs });
    return { client, sent };
  };

  it('BH-114: confirmationNumber sends the spec 04 §4.5(b) fields, amounts N12.2 from integer agorot, and no confirmation_number', async () => {
    const { client, sent } = capture();
    await client.verifySupplierAllocation('confirmationNumber', {
      vat_number: Number(ilId('51011104')), customer_vat_number: Number(ilId('51011105')),
      payment_amount_agorot: 123456789n, vat_amount_agorot: 22222222n, invoice_date: '2026-06-15', invoice_reference_number: 'A1001',
    });
    expect(sent).toHaveLength(1);
    expect(sent[0]!.url).toMatch(/\/invoice-information\/v2\/confirmationNumber$/);
    const body = JSON.parse(String(sent[0]!.body)) as Record<string, unknown>;
    expect(Object.keys(body)).toEqual(['customer_vat_number', 'vat_number', 'payment_amount', 'vat_amount', 'invoice_date', 'invoice_reference_number']);
    expect(sent[0]!.body).toContain('"payment_amount":1234567.89');
    expect(sent[0]!.body).toContain('"vat_amount":222222.22');
    expect(body.invoice_date).toBe('2026-06-15');
    expect(body).not.toHaveProperty('confirmation_number');

    await expect(client.verifySupplierAllocation('confirmationNumber', {
      vat_number: 1, customer_vat_number: 2, payment_amount_agorot: 100n, vat_amount_agorot: 18n, invoice_date: '2026-06-15T00:00:00Z',
    })).rejects.toThrow(/^SHAAM_INVALID_DATE: /);
    await expect(client.verifySupplierAllocation('confirmationNumber', {
      vat_number: 1, customer_vat_number: 2, payment_amount_agorot: 100n, vat_amount_agorot: 18n, invoice_date: '2026-06-15',
      confirmation_number: '1',
    } as unknown as Parameters<ShaamClient['verifySupplierAllocation']>[1] & { payment_amount_agorot: bigint })).rejects.toThrow(/takes no confirmation_number/);
    // no 'list' service in spec 04 §4.5 (the period pull is MultiInvoiceInformationApi/v1/Details)
    await expect((client.verifySupplierAllocation as unknown as (m: string, b: unknown) => Promise<unknown>)('list', {
      vat_number: 1, customer_vat_number: 2, confirmation_number: '1',
    })).rejects.toThrow(/^SHAAM_INVALID_MODE: /);
    expect(sent).toHaveLength(1);
  });

  it('BH-114: details keeps its body; N12.2 is exact and refuses an amount that does not fit', async () => {
    const { client, sent } = capture();
    await client.verifySupplierAllocation('details', { vat_number: 510000018, customer_vat_number: 510000026, confirmation_number: '178091822' });
    expect(sent[0]!.url).toMatch(/\/invoice-information\/v2\/details$/);
    expect(sent[0]!.body).toBe('{"vat_number":510000018,"customer_vat_number":510000026,"confirmation_number":"178091822"}');
    expect(JSON.stringify(shaamN12_2FromAgorot(10n, 'x'))).toBe('0.1');
    expect(JSON.stringify(shaamN12_2FromAgorot(0n, 'x'))).toBe('0');
    expect(JSON.stringify(shaamN12_2FromAgorot(-150n, 'x'))).toBe('-1.5');
    expect(JSON.stringify(shaamN12_2FromAgorot(99999999999999n, 'x'))).toBe('999999999999.99');
    expect(JSON.stringify(shaamN12_2FromAgorot(1n, 'x'))).toBe('0.01');
    expect(() => shaamN12_2FromAgorot(100000000000000n, 'payment_amount')).toThrow(/^SHAAM_INVALID_AMOUNT: payment_amount does not fit N12.2/);
  });

  it('BH-115: fetchMinimumAmounts() without a date asks for the Israeli date (winter and summer time)', async () => {
    for (const [instant, date] of [
      ['2026-12-31T22:30:00Z', '2027-01-01'], // 00:30 on 1 January in Israel (UTC+2)
      ['2026-12-31T21:59:00Z', '2026-12-31'],
      ['2026-07-15T21:30:00Z', '2026-07-16'], // 00:30 in Israel (summer time, UTC+3)
      ['2026-07-15T20:30:00Z', '2026-07-15'],
    ] as const) {
      const { client, sent } = capture(Date.parse(instant));
      await client.fetchMinimumAmounts();
      expect(JSON.parse(String(sent[0]!.body)), instant).toEqual({ date });
    }
  });
});
