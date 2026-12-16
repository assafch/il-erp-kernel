// BH-50: Form 856 record 60 of a foreign resident (field 4 = 3 or 5) paid under a deduction code other than 07/08.
// Spec 03 §2.1 / §2.2: a foreign resident's name is upper-case Latin A-Z only (field 8); field 6 is a 9-digit id with
// a check digit, and the constant 999999999 belongs to codes 07 and 08 only. The generator writes the Latin name and
// the supplier's own valid Israeli tax id, or refuses (naming the supplier id) when it has none. validateForm856()
// reports a non-Latin name under residency 3/5 and a field 6 of zeros or with a bad check digit. Synthetic data only.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import {
  adminDbUrl,
  createFreshTestDatabase,
  dropTestDatabase,
  Ring2TenantFixture,
  seedRing2Tenant,
  withRing2RoleTx,
} from '../ring2/db-harness.js';
import { createDraftJE } from '../ring1/db-harness.js';
import { generateForm856, validateForm856 } from '../../src/ring2/form-856.js';

const TEST_DB = 'bh_fix_4_r3_bh50_form856';
const FOREIGN_IL_ID = '510000086'; // synthetic, valid check digit

const rec60s = (buf: Buffer) =>
  buf
    .toString('latin1')
    .split('\r\n')
    .map((l, i) => ({ l, i }))
    .filter((x) => x.l.slice(214, 216) === '60');
const f4 = (r: string) => r.slice(15, 16);
const f6 = (r: string) => r.slice(17, 26);
const f7 = (r: string) => r.slice(26, 40);
const f8 = (r: string) => r.slice(40, 62);
const f19 = (r: string) => r.slice(212, 214);

describe('BH-50 Form 856 record 60 of a foreign resident under a non-foreign deduction code (PG16)', () => {
  let t: Ring2TenantFixture;
  let foreignWithId: string;
  let jeId: string;

  const gen = () =>
    withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, (c) =>
      generateForm856(c, { tenantId: t.tenantId, taxYear: 2026, strictForm102Check: false })
    );
  const wht = (supplierId: string, date: string, code: string, gross: number, tax: number, rate: number) =>
    withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, (c) =>
      c.query(
        `SELECT ledger.record_withholding_tax_entry($1,$2,$3::date,$4,1::smallint,$5::bigint,0,$5::bigint,$6::bigint,$7::smallint,$8,$9,0,0,0,NULL,NULL)`,
        [t.tenantId, supplierId, date, code, gross, tax, rate, jeId, t.ownerId]
      )
    );

  beforeAll(async () => {
    await createFreshTestDatabase(TEST_DB);
    t = await seedRing2Tenant(TEST_DB, {
      environment: 'LIVE',
      vatId: '510000011',
      deductionsFileNo: '910000017',
      legalName: 'חברה סינתטית לבדיקה בע"מ',
    });
    // a second foreign resident (residency 3) that holds an Israeli income-tax file; mixed-case legal name
    const admin = new Client({ connectionString: adminDbUrl(TEST_DB) });
    await admin.connect();
    try {
      await admin.query('BEGIN');
      await admin.query(`SELECT set_config('app.tenant_id', $1, true)`, [t.tenantId]);
      const acct = await admin.query<{ id: string }>(
        `INSERT INTO ledger.gl_accounts (
           tenant_id, account_no, account_name, account_class, normal_side, trial_balance_code, trial_balance_desc,
           subledger_kind, form_6111_code, is_foreign
         ) VALUES ($1,'22004','ספק חו"ל סינתטי ב','LIABILITY','CREDIT','220','ספקים','SUPPLIER','8210',true) RETURNING id`,
        [t.tenantId]
      );
      const sup = await admin.query<{ id: string }>(
        `INSERT INTO ledger.suppliers (
           tenant_id, supplier_no, form856_supplier_num, gl_account_id, supplier_kind, tax_classification,
           residency_code_856, entity_type_856, legal_name, latin_name_856, income_tax_file_no,
           occupation_856, default_deduction_type_856, default_system1000_section,
           street, house_no, city, country_code
         ) VALUES ($1,'S-2004','200004',$2,'FOREIGN','FOREIGN_IMPORT','3','0','Overseas Synthetic Consulting Ltd.',
                   'OVERSEAS SYNTHETIC',$3,'שירותים','06',1,'Main Street','1','Synthetic City','GB')
         RETURNING id`,
        [t.tenantId, acct.rows[0]!.id, FOREIGN_IL_ID]
      );
      foreignWithId = sup.rows[0]!.id;
      await admin.query('COMMIT');
    } finally {
      await admin.end();
    }
    jeId = await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, async (c) => {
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
  }, 120_000);
  afterAll(async () => {
    await dropTestDatabase(TEST_DB);
  });

  it('a foreign resident with an Israeli tax id under code 06: residency 3, its own id, the upper-case Latin name', async () => {
    await wht(foreignWithId, '2026-05-12', '06', 200000, 60000, 30);
    // a code 08 row of the harness foreign supplier keeps 999999999 and its Latin name
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, (c) =>
      c.query(
        `INSERT INTO ledger.supplier_withholding_certs (
           tenant_id, supplier_id, system1000_section_no, cert_status, withholding_rate_pct,
           wht_valid_from, wht_valid_to, has_valid_bookkeeping_cert, verified_at
         ) VALUES ($1,$2,1,'REDUCED_RATE',25,'2026-01-01','2026-12-31',false,now())`,
        [t.tenantId, t.suppliers.foreign1]
      )
    );
    await wht(t.suppliers.foreign1, '2026-05-12', '08', 50000, 12500, 25);

    const out = await gen();
    const rows = rec60s(out.content);
    expect(rows).toHaveLength(2);
    const r06 = rows.find((x) => f19(x.l) === '06')!.l;
    expect([f4(r06), f6(r06), f7(r06)]).toEqual(['3', FOREIGN_IL_ID, '00000000200004']);
    expect(f8(r06)).toBe('OVERSEAS SYNTHETIC'.padEnd(22, ' '));
    const r08 = rows.find((x) => f19(x.l) === '08')!.l;
    expect([f4(r08), f6(r08), f8(r08)]).toEqual(['3', '999999999', 'GLOBAL SYNTHETIC LTD'.padEnd(22, ' ')]);
    expect(r06.length).toBe(216);
    expect(validateForm856(out.content).errors).toEqual([]);
    // Form 857 reads the same values
    const row857 = out.record60Rows.find((r) => r.deductionCode856 === '06')!;
    expect([row857.recipientTaxId, row857.recipientName]).toEqual([FOREIGN_IL_ID, 'OVERSEAS SYNTHETIC']);
  });

  it('validator: residency 3/5 with a non-Latin name, and a field 6 of zeros or with a bad check digit, are errors', async () => {
    const file = (await gen()).content;
    expect(validateForm856(file).errors).toEqual([]);
    const i06 = rec60s(file).find((x) => f19(x.l) === '06')!.i;
    const i08 = rec60s(file).find((x) => f19(x.l) === '08')!.i;
    const patched = (line: number, at: number, text: string) => {
      const b = Buffer.from(file);
      b.write(text, line * 218 + at, 'latin1');
      return b;
    };
    const only = (buf: Buffer) => validateForm856(buf).errors;

    // mixed-case name, residency 3
    const e1 = only(patched(i06, 40, 'Overseas Synthetic    '));
    expect(e1).toHaveLength(1);
    expect(e1[0]).toMatch(new RegExp(`^Line ${i06 + 1} \\(60\\): residency '3' \\(foreign resident\\) name must be upper-case Latin`));
    // a digit or punctuation in the name, residency 5
    const b2 = patched(i06, 15, '5');
    b2.write('OVERSEAS SYNTHETIC 2. ', i06 * 218 + 40, 'latin1');
    expect(validateForm856(b2).errors.filter((e) => /name must be upper-case Latin/.test(e))).toHaveLength(1);
    // a Hebrew name (ISO-8859-8 bytes) on the 08 row
    const b3 = patched(i08, 40, ''.padEnd(22, ' '));
    b3[i08 * 218 + 40] = 0xe0;
    expect(validateForm856(b3).errors.filter((e) => /residency '3'.*name must be upper-case Latin/.test(e))).toHaveLength(1);
    // field 6 of zeros (the bug: residency 3 under code 06 with 000000000)
    const e4 = only(patched(i06, 17, '000000000'));
    expect(e4).toHaveLength(1);
    expect(e4[0]).toMatch(new RegExp(`^Line ${i06 + 1} \\(60\\): field 6 recipient tax id '000000000'`));
    // field 6 with a bad check digit
    expect(only(patched(i06, 17, '510000087'))).toHaveLength(1);
    // 999999999 under code 06
    expect(only(patched(i06, 17, '999999999'))).toHaveLength(1);
    // the 08 row keeps 999999999 and stays clean; residency 5 with code 08 is accepted
    expect(only(patched(i08, 15, '5'))).toEqual([]);
  });

  it('a foreign resident with no Israeli tax id under code 06 refuses the file and names the supplier id', async () => {
    await wht(t.suppliers.foreign1, '2026-06-15', '06', 100000, 30000, 30);
    const err = await gen().then(
      () => null,
      (e: Error) => e
    );
    expect(err).not.toBeNull();
    expect(err!.message).toMatch(/^FORM856_FOREIGN_RECIPIENT_TAX_ID_REQUIRED: /);
    expect(err!.message).toContain(`supplier ${t.suppliers.foreign1}`);
    expect(err!.message).toContain('deduction code 06');
    expect(err!.message).not.toContain('GLOBAL SYNTHETIC');
  });
});
