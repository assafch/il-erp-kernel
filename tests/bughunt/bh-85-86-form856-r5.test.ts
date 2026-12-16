// Bug hunt 2026-12-12 round 5 (src/ring2/form-856.ts). Synthetic data only.
//   BH-85  record 60 field 6 of a recipient under a code other than 07 / 08 came from the view as
//          COALESCE(income_tax_file_no, vat_id, '000000000'): a resident with no id got 000000000, an id with a bad check
//          digit was written as stored, and a zero or invalid file number hid a valid vat_id. validateForm856 refused
//          the file. Rule (spec 03 §2.2 field 6): the valid income_tax_file_no, else the valid vat_id, else the
//          generator refuses (FORM856_RECIPIENT_TAX_ID_REQUIRED, naming the supplier). One id test for both sides.
//   BH-86  a resident record kept lower-case Latin letters in its name and text fields; the validator accepted them.
//          Rule (spec 03 §2.1, Latin letters row): English text in upper case. Hebrew bytes stay; the validator rejects
//          a lower-case Latin letter in every alphanumeric field (record 70 field 16, the e-mail, keeps its own rule).
import { Client } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { decodeIso88598, fmtAlpha } from '../../src/ring1/encoding.js';
import {
  generateForm856,
  isValid856RecipientTaxId,
  pick856RecipientTaxId,
  validateForm856,
} from '../../src/ring2/form-856.js';
import { badIlId, ilId } from '../helpers/il-id.js';
import { createDraftJE } from '../ring1/db-harness.js';
import {
  adminDbUrl, createFreshTestDatabase, dropTestDatabase, type Ring2TenantFixture, seedRing2Tenant, withRing2RoleTx,
} from '../ring2/db-harness.js';

const DB = 'bh_fix5_r5_f856';

const ITF_OK = ilId('51085001');     // a valid income-tax file number
const VAT_OK = ilId('51085002');     // a valid VAT id
const VAT_OK2 = ilId('51085003');
const VAT_OK3 = ilId('51085007');
const ITF_OK2 = ilId('51085004');
const ITF_BAD = badIlId('51085005'); // 9 digits, wrong check digit
const VAT_BAD = badIlId('51085006');

const rec60s = (buf: Buffer) =>
  buf.toString('latin1').split('\r\n').map((l, i) => ({ l, i })).filter((x) => x.l.length === 216 && x.l.slice(214, 216) === '60');
const f6 = (r: string) => r.slice(17, 26);
const f7 = (r: string) => r.slice(26, 40);
const bytes = (r: string, from: number, to: number) => Buffer.from(r.slice(from, to), 'latin1');
/** the bytes with a-z (0x61-0x7A) in upper case, every other byte as it is */
const upper = (b: Buffer) => Buffer.from(b.map((x) => (x >= 0x61 && x <= 0x7a ? x - 0x20 : x)));

describe('BH-85 / BH-86: Form 856 record 60 field 6 and upper-case Latin text of a resident (PG16)', () => {
  let t: Ring2TenantFixture;
  let jeId: string;
  const S: Record<string, string> = {};

  const gen = (c: Client, taxYear = 2026) => generateForm856(c, { tenantId: t.tenantId, taxYear, strictForm102Check: false });
  const wht = (c: Client, supplierId: string, code = '06') =>
    c.query(
      `SELECT ledger.record_withholding_tax_entry($1,$2,'2026-05-12'::date,$3,1::smallint,100000::bigint,0,100000::bigint,30000::bigint,30::smallint,$4,$5,0,0,0,NULL,NULL)`,
      [t.tenantId, supplierId, code, jeId, t.ownerId]);
  /** generate in a transaction that is rolled back: the withholding of `extra` suppliers is seen by this call only */
  const genWith = async (extra: string[]): Promise<{ out?: Awaited<ReturnType<typeof generateForm856>>; err?: Error }> => {
    const ROLLBACK = new Error('rollback');
    let got: { out?: Awaited<ReturnType<typeof generateForm856>>; err?: Error } = {};
    await withRing2RoleTx(DB, 'il_erp_tier3_post', t.tenantId, async (c) => {
      for (const s of extra) await wht(c, s);
      try {
        got = { out: await gen(c) };
      } catch (e) {
        got = { err: e as Error };
      }
      throw ROLLBACK;
    }).catch((e) => { if (e !== ROLLBACK) throw e; });
    return got;
  };

  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    t = await seedRing2Tenant(DB, { environment: 'LIVE', vatId: '510000011', deductionsFileNo: '910000017', legalName: 'חברה סינתטית לבדיקה בע"מ' });
    const admin = new Client({ connectionString: adminDbUrl(DB) });
    await admin.connect();
    try {
      await admin.query('BEGIN');
      await admin.query(`SELECT set_config('app.tenant_id', $1, true)`, [t.tenantId]);
      let n = 0;
      const sup = async (key: string, num: string, residency: string, itf: string | null, vat: string | null,
        name: string, street: string, city: string, office: string | null, occupation: string | null) => {
        n++;
        const gl = (await admin.query<{ id: string }>(
          `INSERT INTO ledger.gl_accounts (tenant_id, account_no, account_name, account_class, normal_side, trial_balance_code,
             trial_balance_desc, subledger_kind, form_6111_code, is_foreign, counterparty_vat_id, counterparty_unregistered)
           VALUES ($1,$2,'ספק סינתטי','LIABILITY','CREDIT','220','ספקים','SUPPLIER','8210',false,$3,$4) RETURNING id`,
          [t.tenantId, `2285${n}`, vat, vat === null])).rows[0]!.id;
        S[key] = (await admin.query<{ id: string }>(
          `INSERT INTO ledger.suppliers (tenant_id, supplier_no, form856_supplier_num, gl_account_id, supplier_kind, tax_classification,
             residency_code_856, entity_type_856, legal_name, vat_id, income_tax_file_no, occupation_856, default_deduction_type_856,
             default_system1000_section, assessing_office_name_code, street, house_no, city, country_code, vat_registration_status)
           VALUES ($1,$2,$3,$4,$13,$14,$5,'2',$6,$7,$8,$9,'06',1,$10,$11,'3',$12,'IL','REGISTERED') RETURNING id`,
          [t.tenantId, `S-85${n}`, num, gl, residency, name, vat, itf, occupation, office, street, city,
            // a registered supplier with no vat_id is not LOCAL (suppliers_check): an authority, or a PA supplier
            vat !== null ? 'LOCAL' : residency === '2' ? 'PA' : 'AUTHORITY',
            vat !== null ? 'IL_STANDARD' : residency === '2' ? 'PA_P' : 'AUTHORITY_EXEMPT'])).rows[0]!.id;
      };
      // ids
      await sup('both', '850001', '0', ITF_OK, VAT_OK, 'ספק שני מזהים', 'הרצל', 'תל אביב', null, null);
      await sup('zeroItf', '850002', '0', '000000000', VAT_OK2, 'ספק תיק אפס', 'הרצל', 'תל אביב', null, null);
      await sup('badItf', '850003', '0', ITF_BAD, VAT_OK3, 'ספק תיק שגוי', 'הרצל', 'תל אביב', null, null);
      await sup('itfOnly', '850004', '0', ITF_OK2, null, 'ספק תיק בלבד', 'הרצל', 'תל אביב', null, null);
      // Latin text of a resident: Hebrew bytes stay, a-z becomes A-Z
      await sup('latin', '850005', '0', ITF_OK, null, 'ספק tech בע"מ', 'הרצל Tower', 'Tel aviv', 'office 4', 'consulting');
      // no valid id: refused (kept out of the shared withholding, see genWith)
      await sup('none', '850006', '0', null, null, 'ספק ללא מזהה', 'הרצל', 'חיפה', null, null);
      await sup('zeroNoVat', '850007', '0', '000000000', null, 'ספק אפס בלבד', 'הרצל', 'חיפה', null, null);
      // (the vat_id check of ledger.suppliers refuses an invalid vat_id, so the file number is the only bad id here)
      await sup('badBoth', '850008', '0', ITF_BAD, null, 'ספק תיק שגוי בלבד', 'הרצל', 'חיפה', null, null);
      await sup('pa', '850009', '2', null, null, 'ספק רשות סינתטי', 'רחוב', 'עיר', null, null);
      await admin.query('COMMIT');
    } finally {
      await admin.end();
    }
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
    await withRing2RoleTx(DB, 'il_erp_tier3_post', t.tenantId, async (c) => {
      for (const k of ['both', 'zeroItf', 'badItf', 'itfOnly', 'latin']) await wht(c, S[k]!);
    });
  }, 180_000);

  afterAll(async () => {
    await dropTestDatabase(DB);
  }, 60_000);

  const generated = () => withRing2RoleTx(DB, 'il_erp_tier3_post', t.tenantId, (c) => gen(c));
  const row = (buf: Buffer, num: string) => rec60s(buf).find((x) => f7(x.l) === num.padStart(14, '0'))!;

  it('the shared id test and the pick rule', () => {
    expect([ITF_OK, VAT_OK].every(isValid856RecipientTaxId)).toBe(true);
    for (const bad of ['000000000', '999999999', ITF_BAD, '12345678', '', ' 51085001']) expect(isValid856RecipientTaxId(bad), bad).toBe(false);
    expect(pick856RecipientTaxId(ITF_OK, VAT_OK)).toBe(ITF_OK);
    expect(pick856RecipientTaxId('000000000', VAT_OK)).toBe(VAT_OK);
    expect(pick856RecipientTaxId(ITF_BAD, VAT_OK)).toBe(VAT_OK);
    expect(pick856RecipientTaxId(null, VAT_OK)).toBe(VAT_OK);
    expect(pick856RecipientTaxId(ITF_OK, null)).toBe(ITF_OK);
    expect(pick856RecipientTaxId(null, null)).toBeNull();
    expect(pick856RecipientTaxId('000000000', VAT_BAD)).toBeNull();
  });

  it('BH-85: field 6 is the valid income-tax file number, else the valid VAT id; the file validates', async () => {
    const out = await generated();
    expect(rec60s(out.content)).toHaveLength(5);
    expect(f6(row(out.content, '850001').l)).toBe(ITF_OK);
    expect(f6(row(out.content, '850002').l)).toBe(VAT_OK2);
    expect(f6(row(out.content, '850003').l)).toBe(VAT_OK3);
    expect(f6(row(out.content, '850004').l)).toBe(ITF_OK2);
    expect(validateForm856(out.content).errors).toEqual([]);
    // Form 857 reads the same id
    expect(out.record60Rows.find((r) => r.supplierId === S.zeroItf)!.recipientTaxId).toBe(VAT_OK2);
  });

  it('BH-85: a resident (or PA resident) with no valid id refuses the file: FORM856_RECIPIENT_TAX_ID_REQUIRED names the supplier', async () => {
    for (const [k, num] of [['none', '850006'], ['zeroNoVat', '850007'], ['badBoth', '850008'], ['pa', '850009']] as const) {
      const { out, err } = await genWith([S[k]!]);
      expect(out, k).toBeUndefined();
      expect(err?.message, k).toMatch(/^FORM856_RECIPIENT_TAX_ID_REQUIRED: /);
      expect(err!.message, k).toContain(`supplier ${S[k]}`);
      expect(err!.message, k).toContain(`supplier number ${num}`);
      expect(err!.message, k).toContain('deduction code 06');
      expect(err!.message, k).not.toContain('ספק');
    }
  });

  it('BH-86: a resident record writes its Latin letters in upper case and keeps its Hebrew bytes', async () => {
    const out = await generated();
    const r = row(out.content, '850005').l;
    expect(bytes(r, 40, 62)).toEqual(upper(fmtAlpha('ספק tech בע"מ', 22)));
    expect(decodeIso88598(bytes(r, 40, 62)).trimEnd()).toBe('ספק TECH בע"מ');
    expect(decodeIso88598(bytes(r, 62, 83)).trimEnd()).toBe('הרצל TOWER 3');
    expect(decodeIso88598(bytes(r, 83, 96)).trimEnd()).toBe('TEL AVIV');
    expect(decodeIso88598(bytes(r, 134, 146)).trimEnd()).toBe('OFFICE 4');
    expect(decodeIso88598(bytes(r, 146, 160)).trimEnd()).toBe('CONSULTING');
    // the Hebrew bytes are the bytes of the stored text
    expect(bytes(r, 62, 66)).toEqual(fmtAlpha('הרצל', 4));
    expect(bytes(r, 62, 83)).toEqual(upper(fmtAlpha('הרצל Tower 3', 21)));
    // no lower-case Latin letter anywhere in the file
    expect(/[a-z]/.test(out.content.toString('latin1'))).toBe(false);
    expect(validateForm856(out.content).errors).toEqual([]);
  });

  it('BH-86: the validator flags a lower-case Latin letter in every alphanumeric field; Hebrew is not flagged', async () => {
    const file = (await generated()).content;
    const lines = file.toString('latin1').split('\r\n');
    const iRes = row(file, '850005').i;
    const i70 = lines.findIndex((l) => l.slice(214, 216) === '70');
    const i80 = lines.findIndex((l) => l.slice(214, 216) === '80');
    const patched = (line: number, at: number, text: string) => {
      const b = Buffer.from(file);
      b.write(text, line * 218 + at, 'latin1');
      return b;
    };
    const cases: Array<[number, number, string, string, string]> = [
      [iRes, 40, 'Synth name            ', '60', '8 (name) cols 41-62'],
      [iRes, 62, 'some street 3        ', '60', '9 (street) cols 63-83'],
      [iRes, 83, 'Tel aviv     ', '60', '10 (city) cols 84-96'],
      [iRes, 134, 'office 4    ', '60', '16 (assessing office) cols 135-146'],
      [iRes, 146, 'consulting    ', '60', '17 (occupation) cols 147-160'],
      [iRes, 180, 'x', '60', '18 (filler) cols 181-212'],
      [i70, 15, 'ab', '70', '4 (filler) cols 16-18'],
      [i70, 80, 'z', '70', '9ב1 (filler) cols 74-101'],
      [i70, 210, 'q', '70', '18 (filler) cols 209-214'],
      [i80, 100, 'w', '80', '12 (filler) cols 84-214'],
    ];
    for (const [line, at, text, rec, field] of cases) {
      const e = validateForm856(patched(line, at, text)).errors;
      expect(e, field).toHaveLength(1);
      expect(e[0], field).toMatch(new RegExp(`^Line ${line + 1} \\(${rec}\\): field ${field.replace(/[()]/g, '\\$&')} must write Latin letters in upper case A-Z \\(spec 03 §2\\.1\\), got '`));
    }
    // upper case and Hebrew bytes are accepted
    const heb = Buffer.from(file);
    fmtAlpha('ספק תושב TECH', 22).copy(heb, iRes * 218 + 40);
    expect(validateForm856(heb).errors).toEqual([]);
    // a zero field 6 on a resident record: the shared id test
    expect(validateForm856(patched(iRes, 17, '000000000')).errors).toHaveLength(1);
  });

  it('the zero-row file still renders and validates', async () => {
    const out = await withRing2RoleTx(DB, 'il_erp_tier3_post', t.tenantId, (c) => gen(c, 2025));
    expect(out.stats.detailRecordCount).toBe(0);
    expect(out.content.length).toBe(13 * 218);
    expect(validateForm856(out.content).errors).toEqual([]);
  });
});
