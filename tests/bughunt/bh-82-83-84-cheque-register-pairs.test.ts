// Bug hunt 2026-12-12, round 5: BH-82, BH-83 and BH-84 (migration 0800).
//
// A cheque payment line (ledger.document_payments, payment_method '2') links its cheque register row (ledger.checks)
// through check_id. 0760 (BH-62) compared only the non-negotiable flag of the two records.
// BH-82. A receipt whose cheque line differed from its register row in amount, due date, bank, branch, account, cheque
//   number or payee FINALIZED. Rule: 0760 header ("the two records of one cheque must agree"); spec 1.31 section 4.6
//   (D120 fields 1307..1310 are mandatory for a cheque line). Fix: every field that both records hold must be equal, at
//   the line write and at finalize: CHEQUE_REGISTER_MISMATCH with the field name (23514).
// BH-83. One register cheque backed two payment lines of one receipt, or the lines of two receipts; all FINALIZED.
//   Fix: one register cheque backs at most one payment line among the documents that are not cancelled (a 420 deposit
//   still names the cheque that a receipt received). CHEQUE_REGISTER_DOUBLE_USE (23514); safe under two sessions.
// BH-84. After the receipt was FINALIZED, a client role changed the linked register row (non-negotiable flag, amount, due
//   date), and a DIGITAL_SECURE original was then claimed for a receipt whose register cheque was negotiable (C-10).
//   Fix: once an issued document (PENDING_SHAAM / FINALIZED) links a register row, its paired fields and the
//   non-negotiable flag are frozen for every role: CHEQUE_REGISTER_FROZEN (23514). Status, endorsement, deposit and
//   bounce stay writable through their paths.
//
// Synthetic data only: synthetic tenant, customers, cheques, banks and invented amounts.
import { Client } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { adminDbUrl } from '../ring1/db-harness.js';
import { openR3Session, waitUntilBlocked } from '../ring3/db-harness.js';
import { createFreshTestDatabase, dropTestDatabase, withGuard, withR3 } from '../ring4/db-harness.js';
import { draftDoc, finalize, PackAFixture, q, seedPackA, shaamRefuse } from '../ring4/pack-a-harness.js';

const DB = 'il_erp_bughunt_bh82_84_test';

interface Cheque {
  id: string;
  bank: number;
  branch: number;
  acct: string;
  no: string;
  amount: number;
  due: string;
  payee: string;
  nonNeg: boolean;
}

interface LineOver {
  lineNo?: number;
  amount?: number;
  due?: string;
  bank?: number;
  branch?: number;
  acct?: string;
  no?: string;
  payee?: string;
  nonNeg?: boolean;
}

async function pgError(p: Promise<unknown>): Promise<{ code?: string; message: string }> {
  try {
    await p;
  } catch (e) {
    const err = e as { code?: string; message: string };
    return { code: err.code, message: err.message };
  }
  throw new Error('expected a refusal, the call was accepted');
}

describe('BH-82 / BH-83 / BH-84 — a cheque payment line and its cheque register row are one cheque', () => {
  let f: PackAFixture;
  let seq = 0;
  let profileId: string;
  let consentId: string;

  const asU1 = <T>(fn: (c: Client) => Promise<T>) => withR3(DB, 'il_erp_tier3_post', f.tenantId, f.keys.u1, fn);

  /** A register cheque with unique bank account and number (synthetic). */
  async function newCheque(c: Client, o: { nonNeg?: boolean; amount?: number; due?: string } = {}): Promise<Cheque> {
    seq++;
    const ck = {
      bank: 12, branch: 600, acct: String(6_310_000 + seq), no: String(52_000 + seq), amount: o.amount ?? 20_000,
      due: o.due ?? '2026-12-31', payee: 'חברה סינתטית', nonNeg: o.nonNeg ?? true,
    };
    const id = (await c.query<{ id: string }>(
      `INSERT INTO ledger.checks (tenant_id, direction, bank_code, bank_branch, bank_account_norm, check_no_norm, issuer_name,
         payee_name_specified, payee_name, is_non_negotiable, amount_minor, base_agorot, due_date, status, customer_id)
       VALUES ($1,'INCOMING',$2,$3,$4,$5,'מושך שיקים סינתטי',true,$6,$7,$8,$8,$9,'IN_DRAWER',$10) RETURNING id`,
      [f.tenantId, ck.bank, ck.branch, ck.acct, ck.no, ck.payee, ck.nonNeg, ck.amount, ck.due, f.customers.b2b1])).rows[0]!.id;
    return { id, ...ck };
  }

  async function draftHeader(c: Client, type: '400' | '420', total: number): Promise<string> {
    return (await c.query<{ id: string }>(
      `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, customer_id, doc_date, posting_date, value_date, vat_period_id,
         amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot, amount_after_discount_agorot, vat_amount_agorot,
         total_inc_vat_agorot, withholding_tax_agorot, recipient_signer_name, deposited_bank_account_id, created_by)
       VALUES ($1,$2,$3,'DRAFT',$4,'2026-07-15','2026-07-15','2026-07-15',$5,$6,0,0,$6,0,$6,0,$7,$8,$9) RETURNING id`,
      [f.tenantId, type, f.series[type], type === '400' ? f.customers.b2b1 : null, f.periods2026[7]!, total,
       type === '400' ? 'חותם סינתטי' : null, type === '420' ? f.bank.ils : null, f.ownerId])).rows[0]!.id;
  }

  async function chequeLine(c: Client, docId: string, ck: Cheque, o: LineOver = {}): Promise<string> {
    return (await c.query<{ id: string }>(
      `INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, bank_code, bank_branch,
         bank_account_norm, check_no_norm, is_non_negotiable_check, payee_name_specified, payee_name, due_date, amount_agorot, check_id)
       VALUES ($1,$2,$3,'2',$4,$5,$6,$7,$8,true,$9,$10,$11,$12) RETURNING id`,
      [f.tenantId, docId, o.lineNo ?? 1, o.bank ?? ck.bank, o.branch ?? ck.branch, o.acct ?? ck.acct, o.no ?? ck.no,
       o.nonNeg ?? ck.nonNeg, o.payee ?? ck.payee, o.due ?? ck.due, o.amount ?? ck.amount, ck.id])).rows[0]!.id;
  }

  /** A DRAFT receipt (400) with one line per cheque; the header total is the sum of the lines. */
  async function draftReceipt(c: Client, cks: Cheque[], over: LineOver = {}): Promise<string> {
    const total = cks.reduce((s, ck) => s + (over.amount ?? ck.amount), 0);
    const docId = await draftHeader(c, '400', total);
    for (let i = 0; i < cks.length; i++) await chequeLine(c, docId, cks[i]!, { ...over, lineNo: i + 1 });
    return docId;
  }

  async function finalReceipt(o: { nonNeg?: boolean; amount?: number } = {}): Promise<{ docId: string; ck: Cheque }> {
    return asU1(async (c) => {
      const ck = await newCheque(c, o);
      const docId = await draftReceipt(c, [ck]);
      expect(await finalize(c, f, docId)).toBe('FINALIZED');
      return { docId, ck };
    });
  }

  const claim = (docId: string) =>
    withR3(DB, 'il_erp_tier2_issue', f.tenantId, f.keys.u1, (c) =>
      c.query(`SELECT ledger.claim_document_original($1,$2,'DIGITAL_SECURE',$3,$4,'b2b1@synthetic.example',$5)`,
        [f.tenantId, docId, profileId, consentId, f.ownerId]));

  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    f = await seedPackA(DB, { environment: 'LIVE', vatId: '510000052', deductionsFileNo: '910000058', legalName: 'חברה סינתטית שיקים בע"מ' });
    const admin = new Client({ connectionString: adminDbUrl(DB) });
    await admin.connect();
    try {
      // TEST SETUP: the s.18b(b) notice and SECURE_ONLY mode (no client path; the BH-62 test does the same)
      await admin.query(`UPDATE ledger.tenants SET esign_ita_notice_sent_at = '2026-01-10', esign_ita_notice_ref = 'ITA-18B-SYN',
                           esign_mode = 'SECURE_ONLY' WHERE id = $1`, [f.tenantId]);
      if (!f.series['410']) {   // TEST SETUP: a 410 series, as seedPackA adds the series it needs
        await admin.query('BEGIN');
        await admin.query(`SELECT set_config('app.tenant_id', $1, true)`, [f.tenantId]);
        f.series['410'] = (await admin.query<{ id: string }>(
          `INSERT INTO ledger.document_series (tenant_id, doc_type, series_code, series_purpose, prefix, padding_width, is_default)
           VALUES ($1,'410','S410','STANDARD','410',6,true) RETURNING id`, [f.tenantId])).rows[0]!.id;
        // and the withholding payable account that a 410 posts to
        await admin.query(
          `INSERT INTO ledger.gl_accounts (tenant_id, account_no, account_name, account_class, normal_side, subledger_kind, system_role,
             trial_balance_code, trial_balance_desc, default_currency, is_single_fx_currency, allow_manual_posting)
           SELECT $1,'2391','ניכוי במקור לשלם סינתטי','LIABILITY','CREDIT','GENERAL','WHT_PAYABLE','200','התחייבויות סינתטיות','ILS',false,false
            WHERE NOT EXISTS (SELECT 1 FROM ledger.gl_accounts WHERE tenant_id = $1 AND system_role = 'WHT_PAYABLE' AND is_active)`,
          [f.tenantId]);
        await admin.query('COMMIT');
      }
    } finally {
      await admin.end();
    }
    const ids = await asU1(async (c) => {
      const p = (await c.query<{ id: string }>(
        `INSERT INTO ledger.tenant_signing_profiles (tenant_id, signature_level, provider_name, kms_key_arn_or_ref, cert_serial_number,
           cert_subject_vat_id, cert_issuer_dn, valid_from, valid_to)
         SELECT $1,'SECURE_PADES','TENANT_AWS_KMS','arn:aws:kms:il-central-1:000:key/syn-bh84','SER-BH84-1', vat_id, 'CN=SynCA',
                now() - interval '1 day', now() + interval '365 days' FROM ledger.tenants WHERE id = $1 RETURNING id`,
        [f.tenantId])).rows[0]!.id;
      const k = (await c.query<{ id: string }>(
        `INSERT INTO ledger.customer_esign_consents (tenant_id, customer_id, event_kind, consent_method, consented_email, evidence_ref, recorded_by)
         VALUES ($1,$2,'GRANTED','EMAIL_OPT_IN','b2b1@synthetic.example','ev-bh84',$3) RETURNING id`,
        [f.tenantId, f.customers.b2b1, f.ownerId])).rows[0]!.id;
      return { p, k };
    });
    profileId = ids.p;
    consentId = ids.k;
  }, 240_000);

  afterAll(async () => {
    await dropTestDatabase(DB);
  });

  // ------------------------------------------------------------------------------------------------ BH-82
  const lineCases: Array<[string, LineOver]> = [
    ['amount_agorot', { amount: 19_999 }],
    ['due_date', { due: '2027-03-31' }],
    ['bank_code', { bank: 10 }],
    ['bank_branch', { branch: 601 }],
    ['bank_account_norm', { acct: '9999999' }],
    ['check_no_norm', { no: '123' }],
    ['payee_name', { payee: 'מוטב אחר סינתטי' }],
  ];

  describe('BH-82 every field that both records hold must be equal', () => {
    it('refuses a cheque line that differs from its register row in one field (the tester cases a.*), at the line write', async () => {
      for (const [field, over] of lineCases) {
        const e = await pgError(asU1(async (c) => draftReceipt(c, [await newCheque(c)], over)));
        expect(e.message, field).toMatch(new RegExp(`^CHEQUE_REGISTER_MISMATCH: payment line 1 field ${field} `));
        expect(e.code, field).toBe('23514');
      }
    });

    it('refuses an update of a line field that makes the line differ from its register row', async () => {
      for (const [col, val, field] of [
        ['amount_agorot', 19_998, 'amount_agorot'], ['due_date', '2027-02-28', 'due_date'], ['bank_account_norm', '7777777', 'bank_account_norm'],
        ['payee_name', 'מוטב שלישי סינתטי', 'payee_name'],
      ] as const) {
        const e = await pgError(asU1(async (c) => {
          const docId = await draftReceipt(c, [await newCheque(c)]);
          await c.query(`UPDATE ledger.document_payments SET ${col} = $2 WHERE document_id = $1`, [docId, val]);
        }));
        expect(e.message, col).toMatch(new RegExp(`^CHEQUE_REGISTER_MISMATCH: payment line 1 field ${field} `));
      }
    });

    it('refuses the finalize when the register row changed after the line was written (each field)', async () => {
      for (const [set, field] of [
        [`amount_minor = 20001, base_agorot = 20001`, 'amount_agorot'],
        [`due_date = '2027-04-30'`, 'due_date'],
        [`bank_code = 11`, 'bank_code'],
        [`bank_branch = 602`, 'bank_branch'],
        [`bank_account_norm = bank_account_norm || '9'`, 'bank_account_norm'],
        [`check_no_norm = check_no_norm || '9'`, 'check_no_norm'],
        [`payee_name = 'מוטב רביעי סינתטי'`, 'payee_name'],
      ] as const) {
        const e = await pgError(asU1(async (c) => {
          const ck = await newCheque(c);
          const docId = await draftReceipt(c, [ck]);
          await c.query(`UPDATE ledger.checks SET ${set} WHERE id = $1`, [ck.id]);   // a draft does not freeze the row
          return finalize(c, f, docId);
        }));
        expect(e.message, field).toMatch(new RegExp(`^CHEQUE_REGISTER_MISMATCH: payment line 1 field ${field} `));
        expect(e.code, field).toBe('23514');
      }
    });

    it('a line equal to its register row finalizes; leading zeros of account and cheque number are the same cheque, as in the register', async () => {
      expect((await finalReceipt()).docId).toBeTruthy();
      await asU1(async (c) => {
        const ck = await newCheque(c);
        const docId = await draftReceipt(c, [ck], { acct: `00${ck.acct}`, no: `0${ck.no}` });
        expect(await finalize(c, f, docId)).toBe('FINALIZED');
      });
    });

    it('keeps the BH-62 flag check: the flag mismatch still answers CHEQUE_REGISTER_MISMATCH', async () => {
      const e = await pgError(asU1(async (c) => draftReceipt(c, [await newCheque(c, { nonNeg: false })], { nonNeg: true })));
      expect(e.message).toMatch(/^CHEQUE_REGISTER_MISMATCH/);
    });

    it('keeps receipts by cash, bank transfer and credit card', async () => {
      for (const [method, extra] of [['1', {}], ['4', {}], ['3', { acquirer_code: '1', card_brand_name: 'Visa', credit_tx_type: '1' }]] as const) {
        const status = await asU1(async (c) => {
          const docId = await draftHeader(c, '400', 3_000);
          const cols = Object.keys(extra);
          await c.query(
            `INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, due_date, amount_agorot
               ${cols.map((k) => `, ${k}`).join('')})
             VALUES ($1,$2,1,$3,'2026-07-15',3000 ${cols.map((_, i) => `, $${i + 4}`).join('')})`,
            [f.tenantId, docId, method, ...Object.values(extra)]);
          return finalize(c, f, docId);
        });
        expect(status, method).toBe('FINALIZED');
      }
    });
  });

  // ------------------------------------------------------------------------------------------------ BH-83
  describe('BH-83 one register cheque backs one payment line', () => {
    it('refuses two lines of one receipt on one register cheque (tester case b1)', async () => {
      const e = await pgError(asU1(async (c) => {
        const ck = await newCheque(c);
        return draftReceipt(c, [ck, ck]);
      }));
      expect(e.message).toMatch(/^CHEQUE_REGISTER_DOUBLE_USE/);
      expect(e.code).toBe('23514');
    });

    it('refuses a line on a cheque that a FINALIZED receipt already holds (tester case b2)', async () => {
      const { ck } = await finalReceipt();
      const e = await pgError(asU1(async (c) => draftReceipt(c, [ck])));
      expect(e.message).toMatch(/^CHEQUE_REGISTER_DOUBLE_USE/);
      expect(e.code).toBe('23514');
    });

    it('refuses the second finalize when two drafts name one cheque', async () => {
      const ck = await asU1((c) => newCheque(c));
      const d1 = await asU1((c) => draftReceipt(c, [ck]));
      const d2 = await asU1((c) => draftReceipt(c, [ck]));   // a draft does not hold the cheque
      expect(await asU1((c) => finalize(c, f, d1))).toBe('FINALIZED');
      const e = await pgError(asU1((c) => finalize(c, f, d2)));
      expect(e.message).toMatch(/^CHEQUE_REGISTER_DOUBLE_USE/);
      expect((await q<{ status: string }>(DB, f, `SELECT status FROM ledger.documents WHERE id = $1`, [d2]))[0]!.status).toBe('DRAFT');
    });

    it('two parallel sessions: the second finalize waits for the first and is refused', async () => {
      const ck = await asU1((c) => newCheque(c));
      const d1 = await asU1((c) => draftReceipt(c, [ck]));
      const d2 = await asU1((c) => draftReceipt(c, [ck]));   // two drafts on one cheque: a draft does not hold it
      const s1 = await openR3Session(DB, 'il_erp_tier3_post', f.tenantId, f.keys.u1);
      const s2 = await openR3Session(DB, 'il_erp_tier3_post', f.tenantId, f.keys.u1);
      try {
        expect(await finalize(s1.client, f, d1)).toBe('FINALIZED');
        const second = finalize(s2.client, f, d2).then(
          (s) => ({ ok: true as const, s }),
          (e: { code?: string; message: string }) => ({ ok: false as const, code: e.code, message: e.message }));
        await waitUntilBlocked(DB, s2.pid, 20_000);
        await s1.client.query('COMMIT');
        const r = await second;
        expect(r.ok).toBe(false);
        if (!r.ok) {
          expect(r.message).toMatch(/^CHEQUE_REGISTER_DOUBLE_USE/);
          expect(r.code).toBe('23514');
        }
        await s2.client.query('ROLLBACK');
      } finally {
        await s1.client.end().catch(() => undefined);
        await s2.client.end().catch(() => undefined);
      }
      const n = await q<{ n: string }>(DB, f,
        `SELECT count(*)::text AS n FROM ledger.document_payments dp JOIN ledger.documents d ON d.id = dp.document_id
          WHERE dp.check_id = $1 AND d.status = 'FINALIZED'`, [ck.id]);
      expect(n[0]!.n).toBe('1');
    }, 60_000);

    it('a 420 deposit still names the cheque that a receipt received; a second deposit stays CHECK_ALREADY_DEPOSITED', async () => {
      const { ck } = await finalReceipt();
      await asU1(async (c) => {
        const dep = await draftHeader(c, '420', ck.amount);
        await chequeLine(c, dep, ck);
        expect(await finalize(c, f, dep)).toBe('FINALIZED');
      });
      expect((await q<{ status: string }>(DB, f, `SELECT status FROM ledger.checks WHERE id = $1`, [ck.id]))[0]!.status).toBe('DEPOSITED_CUSTODY');
      await expect(asU1(async (c) => {
        const dep = await draftHeader(c, '420', ck.amount);
        await chequeLine(c, dep, ck);
        return finalize(c, f, dep);
      })).rejects.toThrow(/CHECK_ALREADY_DEPOSITED/);
    });

    it('a 410 may pay out an endorsed cheque that a receipt received; a second 410 on that cheque is refused', async () => {
      // 140.00 paid with 60.00 withheld: 30% of the 200.00 gross (the supplier has no WHT certificate)
      const { ck } = await finalReceipt({ nonNeg: false, amount: 14_000 });
      // 0861 (BH-106): after the receipt is issued the endorsement goes through the kernel path ledger.endorse_check
      await asU1((c) => c.query(
        `SELECT ledger.endorse_check($1,$2,'מסב סינתטי','000000018','ספק נסב סינתטי','000000026',$3)`, [f.tenantId, ck.id, f.ownerId]));
      const pay = (c: Client) => (async () => {
        const docId = (await c.query<{ id: string }>(
          `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, supplier_id, doc_date, posting_date, value_date, vat_period_id,
             amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot, amount_after_discount_agorot, vat_amount_agorot,
             total_inc_vat_agorot, withholding_tax_agorot, created_by)
           VALUES ($1,'410',$2,'DRAFT',$3,'2026-07-16','2026-07-16','2026-07-16',$4,$5,0,0,$5,0,$5,6000,$6) RETURNING id`,
          [f.tenantId, f.series['410'], f.suppliers.local1, f.periods2026[7]!, ck.amount, f.ownerId])).rows[0]!.id;
        await chequeLine(c, docId, ck);
        return finalize(c, f, docId);
      })();
      expect(await asU1(pay)).toBe('FINALIZED');
      const e = await pgError(asU1(pay));
      expect(e.message).toMatch(/^CHEQUE_REGISTER_DOUBLE_USE/);
    });

    it('a document cancelled before issue releases its cheque; while PENDING_SHAAM it holds and freezes it', async () => {
      const ck = await asU1((c) => newCheque(c, { amount: 1_888_000, due: '2026-08-31' }));
      const inv = await asU1(async (c) => {
        const r = await draftDoc(c, f, { type: '320', date: '2026-06-15', lines: [{ item: f.pa.items.svc, qty: 1, price: 1_600_000 }], finalize: false });
        await c.query(`UPDATE ledger.documents SET recipient_signer_name = 'חותם סינתטי' WHERE id = $1`, [r.docId]);
        await chequeLine(c, r.docId, ck);
        return { docId: r.docId, status: await finalize(c, f, r.docId) };
      });
      expect(inv.status).toBe('PENDING_SHAAM');
      expect((await pgError(asU1(async (c) => draftReceipt(c, [ck])))).message).toMatch(/^CHEQUE_REGISTER_DOUBLE_USE/);
      expect((await pgError(asU1((c) => c.query(`UPDATE ledger.checks SET due_date = '2026-09-30' WHERE id = $1`, [ck.id])))).message)
        .toMatch(/^CHEQUE_REGISTER_FROZEN/);
      await shaamRefuse(DB, f, inv.docId);
      expect((await q<{ status: string }>(DB, f, `SELECT status FROM ledger.documents WHERE id = $1`, [inv.docId]))[0]!.status)
        .toBe('CANCELLED_BEFORE_ISSUE');
      await asU1(async (c) => {
        const docId = await draftReceipt(c, [ck]);
        expect(await finalize(c, f, docId)).toBe('FINALIZED');
      });
    });
  });

  // ------------------------------------------------------------------------------------------------ BH-84
  describe('BH-84 the register row of an issued document is frozen', () => {
    const frozen: Array<[string, string]> = [
      ['is_non_negotiable', `is_non_negotiable = NOT is_non_negotiable`],
      ['amount_minor', `amount_minor = amount_minor + 1`],
      ['base_agorot', `base_agorot = base_agorot + 1`],
      ['currency_code', `currency_code = 'USD'`],
      ['due_date', `due_date = due_date + 31`],
      ['bank_code', `bank_code = 11`],
      ['bank_branch', `bank_branch = 603`],
      ['bank_account_norm', `bank_account_norm = bank_account_norm || '8'`],
      ['check_no_norm', `check_no_norm = check_no_norm || '8'`],
      ['payee_name', `payee_name = 'מוטב חמישי סינתטי'`],
    ];

    it('refuses each register update after the receipt is FINALIZED (tester case c), for the posting role', async () => {
      const { ck } = await finalReceipt();
      for (const [field, set] of frozen) {
        const e = await pgError(asU1((c) => c.query(`UPDATE ledger.checks SET ${set} WHERE id = $1`, [ck.id])));
        expect(e.message, field).toMatch(new RegExp(`^CHEQUE_REGISTER_FROZEN: .*field ${field} `));
        expect(e.code, field).toBe('23514');
      }
    });

    it('refuses it for every role that may write the register: tier 2 draft, tier 2 issue and the guard', async () => {
      const { ck } = await finalReceipt();
      for (const role of ['il_erp_tier2_draft', 'il_erp_tier2_issue'] as const) {
        const e = await pgError(withR3(DB, role, f.tenantId, f.keys.u1, (c) =>
          c.query(`UPDATE ledger.checks SET is_non_negotiable = false, amount_minor = 99999, base_agorot = 99999 WHERE id = $1`, [ck.id])));
        expect(e.message, role).toMatch(/^CHEQUE_REGISTER_FROZEN/);
      }
      const g = await pgError(withGuard(DB, f.tenantId, (c) => c.query(`UPDATE ledger.checks SET due_date = '2028-01-01' WHERE id = $1`, [ck.id])));
      expect(g.message).toMatch(/^CHEQUE_REGISTER_FROZEN/);
    });

    it('the s.18b(d) result holds: the negotiability of the cheque of a DIGITAL_SECURE receipt cannot be changed after issue', async () => {
      const { docId, ck } = await finalReceipt({ nonNeg: true });
      await expect(asU1((c) => c.query(`UPDATE ledger.checks SET is_non_negotiable = false WHERE id = $1`, [ck.id])))
        .rejects.toThrow(/CHEQUE_REGISTER_FROZEN/);
      await expect(claim(docId)).resolves.toBeDefined();
      const neg = await finalReceipt({ nonNeg: false });
      await expect(asU1((c) => c.query(`UPDATE ledger.checks SET is_non_negotiable = true WHERE id = $1`, [neg.ck.id])))
        .rejects.toThrow(/CHEQUE_REGISTER_FROZEN/);
      await expect(claim(neg.docId)).rejects.toThrow(/ESIGN_18B_D_ALLOWLIST_VIOLATION/);
    });

    it('keeps the life of the cheque after issue: endorsement, deposit and bounce', async () => {
      const { ck } = await finalReceipt({ nonNeg: false });
      // 0861 (BH-106): after the receipt is issued the endorsement goes through the kernel path ledger.endorse_check
      await asU1((c) => c.query(
        `SELECT ledger.endorse_check($1,$2,'מסב סינתטי','000000018','נסב סינתטי','000000026',$3)`, [f.tenantId, ck.id, f.ownerId]));
      await asU1(async (c) => {
        const dep = await draftHeader(c, '420', ck.amount);
        await chequeLine(c, dep, ck);
        expect(await finalize(c, f, dep)).toBe('FINALIZED');
        await c.query(`SELECT * FROM ledger.bounce_check($1,$2,'2026-07-20',$3,'אין כיסוי סינתטי',$4)`,
          [f.tenantId, ck.id, f.periods2026[7]!, f.ownerId]);
      });
      const r = await q<{ status: string; endorsement_count: number }>(DB, f,
        `SELECT status, endorsement_count FROM ledger.checks WHERE id = $1`, [ck.id]);
      expect(r[0]).toEqual({ status: 'BOUNCED', endorsement_count: 1 });
    });

    it('a register row linked only by a draft stays writable', async () => {
      await asU1(async (c) => {
        const ck = await newCheque(c);
        await draftReceipt(c, [ck]);
        const r = await c.query(`UPDATE ledger.checks SET due_date = '2027-01-31', is_non_negotiable = false WHERE id = $1`, [ck.id]);
        expect(r.rowCount).toBe(1);
      });
    });
  });

  // ------------------------------------------------------------------------------------------------ objects
  it('the new trigger functions are SECURITY DEFINER under il_erp_guard, pinned search_path, no PUBLIC EXECUTE, ENABLE ALWAYS', async () => {
    const r = await q<{ tg: string; owner: string; secdef: boolean; cfg: string[]; pub: boolean; enabled: string }>(DB, f,
      `SELECT t.tgname AS tg, pg_get_userbyid(p.proowner) AS owner, p.prosecdef AS secdef, p.proconfig AS cfg,
              has_function_privilege('public', p.oid, 'EXECUTE') AS pub, t.tgenabled::text AS enabled
         FROM pg_trigger t JOIN pg_proc p ON p.oid = t.tgfoid
        WHERE t.tgname IN ('trg_dp_cheque_register_pairs', 'trg_checks_register_frozen') ORDER BY t.tgname`);
    expect(r).toEqual([
      { tg: 'trg_checks_register_frozen', owner: 'il_erp_guard', secdef: true, cfg: ['search_path=pg_catalog, ledger'], pub: false, enabled: 'A' },
      { tg: 'trg_dp_cheque_register_pairs', owner: 'il_erp_guard', secdef: true, cfg: ['search_path=pg_catalog, ledger'], pub: false, enabled: 'A' },
    ]);
    const k = await q<{ owner: string; secdef: boolean; vol: string; cfg: string[]; acl: string }>(DB, f,
      `SELECT pg_get_userbyid(p.proowner) AS owner, p.prosecdef AS secdef, p.provolatile::text AS vol, p.proconfig AS cfg,
              p.proacl::text AS acl
         FROM pg_proc p WHERE p.oid = 'ledger._kernel_check_document_line_math(uuid,uuid)'::regprocedure`);
    expect(k[0]).toEqual({
      owner: 'il_erp_guard', secdef: true, vol: 's', cfg: ['search_path=pg_catalog, public, ledger'], acl: '{il_erp_guard=X/il_erp_guard}',
    });
  });
});
