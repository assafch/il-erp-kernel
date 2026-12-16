// BH-20: Form 856 record 70 fields 7 (payer legal status, byte 21), 9b (preparer phone, bytes 64-73) and 16 (contact
// e-mail for SHAAM feedback, bytes 154-203) come from the tenant settings (migration 0006) when no parameter is given.
// An explicit parameter still wins. No value at all refuses: no placeholder e-mail or phone. Synthetic data only.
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

const TEST_DB = 'bh_fix_2_r1_bh20_form856';

/** Record 70 of a Form 856 file (latin1 keeps one char per byte). */
function rec70(buf: Buffer): string {
  const lines = buf.toString('latin1').split('\r\n').filter((l) => l.length > 0);
  const r = lines.filter((l) => l.slice(214, 216) === '70');
  expect(r).toHaveLength(1);
  expect(r[0]!.length).toBe(216);
  return r[0]!;
}
// 1-based spec columns -> slices
const status = (r: string) => r.slice(20, 21); // field 7, byte 21
const phone = (r: string) => r.slice(63, 73); // field 9b, bytes 64-73
const email = (r: string) => r.slice(153, 203); // field 16, bytes 154-203

describe('BH-20 Form 856 record 70 reads the tenant settings (PG16)', () => {
  let t: Ring2TenantFixture;

  async function setTenant(cols: { email: string | null; phone: string | null; status: string }) {
    const admin = new Client({ connectionString: adminDbUrl(TEST_DB) });
    await admin.connect();
    try {
      await admin.query('BEGIN');
      await admin.query(`SELECT set_config('app.tenant_id', $1, true)`, [t.tenantId]);
      await admin.query(
        `UPDATE ledger.tenants
            SET form856_contact_email = $2, form856_preparer_phone = $3, payer_legal_status_856 = $4
          WHERE id = $1`,
        [t.tenantId, cols.email, cols.phone, cols.status]
      );
      await admin.query('COMMIT');
    } finally {
      await admin.end();
    }
  }

  const gen = (extra: Record<string, unknown> = {}) =>
    withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, (c) =>
      generateForm856(c, { tenantId: t.tenantId, taxYear: 2026, strictForm102Check: false, ...extra })
    );

  beforeAll(async () => {
    await createFreshTestDatabase(TEST_DB);
    t = await seedRing2Tenant(TEST_DB, {
      environment: 'LIVE',
      vatId: '510000011',
      deductionsFileNo: '910000017',
      legalName: 'חברה סינתטית לבדיקה בע"מ',
    });
  }, 60_000);
  afterAll(async () => {
    await dropTestDatabase(TEST_DB);
  });

  it('without parameters, record 70 carries the tenant payer status, phone and e-mail (not placeholders)', async () => {
    await setTenant({ email: 'wht-feedback@synthetic.example', phone: '0399999999', status: '3' });
    const out = await gen();
    const r = rec70(out.content);
    expect(status(r)).toBe('3');
    expect(phone(r)).toBe('0399999999');
    expect(email(r)).toBe('WHT-FEEDBACK@SYNTHETIC.EXAMPLE'.padEnd(50, ' '));
    expect(out.content.toString('latin1')).not.toContain('FINANCE@EXAMPLE.CO.IL');
    expect(phone(r)).not.toBe('0300000000');
    expect(validateForm856(out.content).errors).toEqual([]);
  });

  it('explicit parameters still win over the tenant settings', async () => {
    await setTenant({ email: 'wht-feedback@synthetic.example', phone: '0399999999', status: '3' });
    const r = rec70(
      (await gen({ contactEmail: 'override@synthetic.example', preparerPhone: '0505550000', payerLegalStatus: '4' })).content
    );
    expect(status(r)).toBe('4');
    expect(phone(r)).toBe('0505550000');
    expect(email(r)).toBe('OVERRIDE@SYNTHETIC.EXAMPLE'.padEnd(50, ' '));
    // BH-113 (round 6): a parameter that is not 10 digits is refused, never stripped to digits
    await expect(gen({ contactEmail: 'override@synthetic.example', preparerPhone: '050-5550000', payerLegalStatus: '4' }))
      .rejects.toThrow(/^FORM856_PREPARER_PHONE_INVALID: /);
  });

  it('tenant-sourced output equals parameter-sourced output; only bytes 21, 64-73 and 154-203 of record 70 move', async () => {
    await setTenant({ email: 'wht-feedback@synthetic.example', phone: '0399999999', status: '3' });
    const fromTenant = (await gen()).content;
    const fromParams = (
      await gen({ contactEmail: 'wht-feedback@synthetic.example', preparerPhone: '0399999999', payerLegalStatus: '3' })
    ).content;
    expect(fromTenant.equals(fromParams)).toBe(true);

    const other = (
      await gen({ contactEmail: 'someone-else@synthetic.example', preparerPhone: '0311111111', payerLegalStatus: '2' })
    ).content;
    expect(other.length).toBe(fromTenant.length);
    expect(fromTenant.length % 218).toBe(0);
    const recStart = fromTenant.toString('latin1').indexOf(rec70(fromTenant));
    const moved: number[] = [];
    for (let i = 0; i < fromTenant.length; i++) if (fromTenant[i] !== other[i]) moved.push(i - recStart + 1);
    const allowed = new Set<number>([21, ...Array.from({ length: 10 }, (_, k) => 64 + k), ...Array.from({ length: 50 }, (_, k) => 154 + k)]);
    expect(moved.length).toBeGreaterThan(0);
    expect(moved.every((p) => allowed.has(p))).toBe(true);
  });

  it('no tenant e-mail and no parameter refuses (blank counts as missing); a missing phone refuses too', async () => {
    await setTenant({ email: null, phone: '0399999999', status: '1' });
    await expect(gen()).rejects.toThrow(/^FORM856_CONTACT_EMAIL_REQUIRED: /);
    await setTenant({ email: '   ', phone: '0399999999', status: '1' });
    await expect(gen()).rejects.toThrow(/^FORM856_CONTACT_EMAIL_REQUIRED: /);
    await expect(gen({ contactEmail: '' })).rejects.toThrow(/^FORM856_CONTACT_EMAIL_REQUIRED: /);
    // a parameter alone is enough
    expect(email(rec70((await gen({ contactEmail: 'param-only@synthetic.example' })).content))).toBe(
      'PARAM-ONLY@SYNTHETIC.EXAMPLE'.padEnd(50, ' ')
    );

    await setTenant({ email: 'wht-feedback@synthetic.example', phone: null, status: '1' });
    await expect(gen()).rejects.toThrow(/^FORM856_PREPARER_PHONE_REQUIRED: /);
    expect(phone(rec70((await gen({ preparerPhone: '0322222222' })).content))).toBe('0322222222');
  });

  // Spec 03 §2.2 record 60 field 4 (col 16): '0' = Israeli resident. A record with the foreign tax id constant 999999999
  // (field 6) or a foreign deduction code 07/08 (field 19) is a foreign resident: '3' or '5', never '0'.
  it('validator: a record 60 with code 07/08 or tax id 999999999 and residency 0 is an error', async () => {
    await setTenant({ email: 'wht-feedback@synthetic.example', phone: '0399999999', status: '1' });
    await withRing2RoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, async (c) => {
      const je = await createDraftJE(c, {
        tenantId: t.tenantId, fyId: t.fy2026Id, fpId: t.periods2026[5]!, postingDate: '2026-05-12', createdBy: t.ownerId,
        lines: [
          { accountId: t.accounts.expense, side: 'DEBIT', amount: 50000n },
          { accountId: t.r2Accounts.apForeign, side: 'CREDIT', amount: 50000n },
        ],
      });
      await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [t.tenantId, je.jeId, t.ownerId]);
      await c.query(
        `INSERT INTO ledger.supplier_withholding_certs (
           tenant_id, supplier_id, system1000_section_no, cert_status, withholding_rate_pct,
           wht_valid_from, wht_valid_to, has_valid_bookkeeping_cert, verified_at
         ) VALUES ($1,$2,1,'REDUCED_RATE',25,'2026-01-01','2026-12-31',false,now())`,
        [t.tenantId, t.suppliers.foreign1]
      );
      await c.query(
        `SELECT ledger.record_withholding_tax_entry($1,$2,'2026-05-12','08',1::smallint,50000,0,50000,12500,25::smallint,$3,$4,0,0,0,NULL,NULL)`,
        [t.tenantId, t.suppliers.foreign1, je.jeId, t.ownerId]
      );
    });
    const file = (await gen()).content;
    const lines = file.toString('latin1').split('\r\n').filter((l) => l.length > 0);
    const i60 = lines.findIndex((l) => l.slice(214, 216) === '60');
    const r60 = lines[i60]!;
    // the generator writes the foreign supplier as a foreign resident: valid
    expect([r60.slice(15, 16), r60.slice(17, 26), r60.slice(212, 214)]).toEqual(['3', '999999999', '08']);
    expect(validateForm856(file).errors).toEqual([]);

    const patched = (at: number, text: string) => {
      const b = Buffer.from(file);
      b.write(text, i60 * 218 + at, 'latin1');
      return b;
    };
    // code 08 + tax id 999999999 + residency 0
    const e1 = validateForm856(patched(15, '0')).errors;
    expect(e1).toHaveLength(1);
    expect(e1[0]).toMatch(new RegExp(`^Line ${i60 + 1} \\(60\\): residency code '0'`));
    // code 06 (domestic) but the foreign tax id constant, residency 0
    const b2 = patched(15, '0');
    b2.write('06', i60 * 218 + 212, 'latin1');
    expect(validateForm856(b2).errors.filter((e) => /residency code '0'/.test(e))).toHaveLength(1);
    // residency 5 (international company) with code 08 is accepted by this rule
    expect(validateForm856(patched(15, '5')).errors).toEqual([]);
  });
});
