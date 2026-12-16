// Bug hunt 2026-12-12, round 6: BH-106 and BH-107 (migration 0861).
//
// BH-106. A client role (tier 2 draft, tier 2 issue, tier 3 post) changed by a direct UPDATE the status, direction,
//   party, drawer, foreign flag and endorsement of a register cheque that backs a payment line of an issued document.
//   It put a deposited cheque back to IN_DRAWER and a second deposit 420 of the same cheque FINALIZED: two bank debits
//   for one cheque. Fix: those fields change only through a kernel path (CHEQUE_REGISTER_FROZEN); a client registers a
//   cheque IN_DRAWER and moves it only between IN_DRAWER and CANCELLED (CHEQUE_REGISTER_KERNEL_PATH); a non-negotiable
//   cheque is never endorsed (CHEQUE_NON_NEGOTIABLE_ENDORSEMENT); ledger.endorse_check is the endorsement path.
// BH-107. A customer receipt FINALIZED with an OUTGOING register cheque, a cheque of another customer, or a cheque that
//   was not in the drawer; a cash, card or transfer line named a register cheque. Fix: CHEQUE_REGISTER_DIRECTION,
//   CHEQUE_REGISTER_PARTY, CHEQUE_REGISTER_STATE, CHEQUE_REGISTER_METHOD at the line write and when the document is
//   issued; a supplier payment 410 takes an OUTGOING cheque of its supplier or an endorsed customer cheque (OQ-37).
//
// Synthetic data only: synthetic tenant, customers, suppliers, cheques, banks and invented amounts.
import { Client } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { adminDbUrl } from '../ring1/db-harness.js';
import { createFreshTestDatabase, dropTestDatabase, withGuard, withR3 } from '../ring4/db-harness.js';
import { adminTx, finalize, PackAFixture, q, seedPackA } from '../ring4/pack-a-harness.js';

const DB = 'il_erp_bughunt_bh106_107_test';

interface Cheque { id: string; acct: string; no: string; amount: number; nonNeg: boolean }

async function pgError(p: Promise<unknown>): Promise<{ code?: string; message: string }> {
  try {
    await p;
  } catch (e) {
    const err = e as { code?: string; message: string };
    return { code: err.code, message: err.message };
  }
  throw new Error('expected a refusal, the call was accepted');
}

describe('BH-106 / BH-107 — the cheque register changes through kernel paths; a payment line names a cheque that fits', () => {
  let f: PackAFixture;
  let seq = 0;
  const CLIENTS = ['il_erp_tier2_draft', 'il_erp_tier2_issue', 'il_erp_tier3_post'] as const;
  const as = <T>(role: string, fn: (c: Client) => Promise<T>) => withR3(DB, role as 'il_erp_tier3_post', f.tenantId, f.keys.u1, fn);
  const asU1 = <T>(fn: (c: Client) => Promise<T>) => as('il_erp_tier3_post', fn);

  /** A register cheque (client INSERT, status IN_DRAWER). */
  async function newCheque(c: Client, o: { nonNeg?: boolean; amount?: number; out?: string; customer?: string } = {}): Promise<Cheque> {
    seq++;
    const ck = { acct: String(7_410_000 + seq), no: String(64_000 + seq), amount: o.amount ?? 30_000, nonNeg: o.nonNeg ?? true };
    const id = (await c.query<{ id: string }>(
      `INSERT INTO ledger.checks (tenant_id, direction, bank_code, bank_branch, bank_account_norm, check_no_norm, issuer_name,
         payee_name_specified, payee_name, is_non_negotiable, amount_minor, base_agorot, due_date, status, customer_id, supplier_id)
       VALUES ($1,$2,12,600,$3,$4,'מושך סינתטי',true,'מוטב סינתטי',$5,$6,$6,'2026-12-31','IN_DRAWER',$7,$8) RETURNING id`,
      [f.tenantId, o.out ? 'OUTGOING' : 'INCOMING', ck.acct, ck.no, ck.nonNeg, ck.amount,
       o.out ? null : (o.customer ?? f.customers.b2b1), o.out ?? null])).rows[0]!.id;
    return { id, ...ck };
  }

  async function header(c: Client, type: '400' | '320' | '410' | '420', total: number, party?: string): Promise<string> {
    const cust = type === '400' || type === '320' ? (party ?? f.customers.b2b1) : null;
    const sup = type === '410' ? (party ?? f.suppliers.local1) : null;
    return (await c.query<{ id: string }>(
      `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, customer_id, supplier_id, doc_date, posting_date, value_date,
         vat_period_id, amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot, amount_after_discount_agorot,
         vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot, recipient_signer_name, deposited_bank_account_id, created_by)
       VALUES ($1,$2,$3,'DRAFT',$4,$5,'2026-07-15','2026-07-15','2026-07-15',$6,$7,0,0,$7,0,$7,$11,$8,$9,$10) RETURNING id`,
      [f.tenantId, type, f.series[type], cust, sup, f.periods2026[7]!, total,
       cust ? 'חותם סינתטי' : null, type === '420' ? f.bank.ils : null, f.ownerId, type === '410' ? (total * 3) / 7 : 0])).rows[0]!.id;
  }

  function line(c: Client, docId: string, ck: Cheque, method = '2', lineNo = 1): Promise<unknown> {
    return method === '2'
      ? c.query(
        `INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, bank_code, bank_branch,
           bank_account_norm, check_no_norm, is_non_negotiable_check, payee_name_specified, payee_name, due_date, amount_agorot, check_id)
         VALUES ($1,$2,$3,'2',12,600,$4,$5,$6,true,'מוטב סינתטי','2026-12-31',$7,$8)`,
        [f.tenantId, docId, lineNo, ck.acct, ck.no, ck.nonNeg, ck.amount, ck.id])
      : c.query(
        `INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, due_date, amount_agorot, check_id)
         VALUES ($1,$2,$3,$4,'2026-07-15',$5,$6)`, [f.tenantId, docId, lineNo, method, ck.amount, ck.id]);
  }

  const doc = (type: '400' | '320' | '410' | '420', ck: Cheque, party?: string) => asU1(async (c) => {
    const d = await header(c, type, ck.amount, party);
    await line(c, d, ck);
    return { docId: d, status: await finalize(c, f, d) };
  });
  const receipt = (ck: Cheque, party?: string) => doc('400', ck, party);
  const status = async (id: string) => (await q<{ s: string }>(DB, f, `SELECT status s FROM ledger.checks WHERE id = $1`, [id]))[0]!.s;
  const endorse = (ck: Cheque, role = 'il_erp_tier3_post') => as(role, (c) => c.query(
    `SELECT ledger.endorse_check($1,$2,'מסב סינתטי','000000018','ספק נסב סינתטי','000000026',$3)`, [f.tenantId, ck.id, f.ownerId]));

  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    f = await seedPackA(DB, { environment: 'LIVE', vatId: '510000110', deductionsFileNo: '910000116', legalName: 'חברה סינתטית פנקס שיקים בע"מ' });
    if (!f.series['410']) {   // TEST SETUP: a 410 series and the withholding payable account that a 410 posts to (as bh-82)
      const admin = new Client({ connectionString: adminDbUrl(DB) });
      await admin.connect();
      try {
        await admin.query('BEGIN');
        await admin.query(`SELECT set_config('app.tenant_id', $1, true)`, [f.tenantId]);
        f.series['410'] = (await admin.query<{ id: string }>(
          `INSERT INTO ledger.document_series (tenant_id, doc_type, series_code, series_purpose, prefix, padding_width, is_default)
           VALUES ($1,'410','S410','STANDARD','410',6,true) RETURNING id`, [f.tenantId])).rows[0]!.id;
        await admin.query(
          `INSERT INTO ledger.gl_accounts (tenant_id, account_no, account_name, account_class, normal_side, subledger_kind, system_role,
             trial_balance_code, trial_balance_desc, default_currency, is_single_fx_currency, allow_manual_posting)
           SELECT $1,'2391','ניכוי במקור לשלם סינתטי','LIABILITY','CREDIT','GENERAL','WHT_PAYABLE','200','התחייבויות סינתטיות','ILS',false,false
            WHERE NOT EXISTS (SELECT 1 FROM ledger.gl_accounts WHERE tenant_id = $1 AND system_role = 'WHT_PAYABLE' AND is_active)`,
          [f.tenantId]);
        await admin.query('COMMIT');
      } finally {
        await admin.end();
      }
    }
  }, 240_000);

  afterAll(async () => {
    await dropTestDatabase(DB);
  });

  // ------------------------------------------------------------------------------------------------ BH-106
  describe('BH-106 a client role does not move the register cheque of an issued document', () => {
    it('the tester case: a deposited cheque cannot go back to IN_DRAWER; the second deposit stays refused; one bank debit', async () => {
      const ck = await asU1((c) => newCheque(c));
      expect((await receipt(ck)).status).toBe('FINALIZED');
      expect((await doc('420', ck)).status).toBe('FINALIZED');
      expect(await status(ck.id)).toBe('DEPOSITED_CUSTODY');
      for (const role of CLIENTS) {
        const e = await pgError(as(role, (c) => c.query(`UPDATE ledger.checks SET status = 'IN_DRAWER' WHERE id = $1`, [ck.id])));
        expect([role, e.code, e.message.split(':')[0]]).toEqual([role, '23514', 'CHEQUE_REGISTER_FROZEN']);
        expect(e.message).toMatch(/field status changes only through a kernel path$/);
      }
      expect((await pgError(doc('420', ck))).message).toMatch(/^CHECK_ALREADY_DEPOSITED/);
      const n = await q<{ n: string }>(DB, f,
        `SELECT count(*)::text n FROM ledger.document_payments dp JOIN ledger.documents d ON d.id = dp.document_id
          WHERE dp.check_id = $1 AND d.doc_type = '420' AND d.status = 'FINALIZED'`, [ck.id]);
      expect(n[0]!.n).toBe('1');
    });

    it('refuses each field the tester changed after issue (status, direction, party, drawer, foreign flag, endorsement), for every client role', async () => {
      const ck = await asU1((c) => newCheque(c, { nonNeg: false }));
      expect((await receipt(ck)).status).toBe('FINALIZED');
      const cases: Array<[string, string]> = [
        ['status', `status = 'CANCELLED'`],
        ['status', `status = 'BOUNCED'`],
        ['direction', `direction = 'OUTGOING', customer_id = NULL, supplier_id = '${f.suppliers.local1}'`],
        ['customer_id', `customer_id = '${f.customers.b2b2}'`],
        ['issuer_name', `issuer_name = 'מושך אחר סינתטי'`],
        ['is_foreign', `is_foreign = NOT is_foreign`],
        ['drawer_is_counterparty', `drawer_is_counterparty = NOT COALESCE(drawer_is_counterparty, false)`],
        ['endorsement_count', `endorsement_count = 1, endorser_name = 'מסב סינתטי', endorser_id = '000000018',
                               endorsee_name = 'נסב סינתטי', endorsee_id = '000000026'`],
      ];
      for (const role of CLIENTS) {
        for (const [field, set] of cases) {
          const e = await pgError(as(role, (c) => c.query(`UPDATE ledger.checks SET ${set} WHERE id = $1`, [ck.id])));
          expect([role, field, e.code, e.message.split(':')[0]]).toEqual([role, field, '23514', 'CHEQUE_REGISTER_FROZEN']);
          expect(e.message, `${role} ${field}`).toContain(`field ${field} `);
        }
        const cl = await pgError(as(role, (c) => c.query(`UPDATE ledger.checks SET cleared_at = now() WHERE id = $1`, [ck.id])));
        expect([role, cl.code, cl.message.split(':')[0]]).toEqual([role, '42501', 'CHEQUE_REGISTER_KERNEL_PATH']);
      }
      const r = await q<{ status: string; direction: string; endorsement_count: number }>(DB, f,
        `SELECT status, direction, endorsement_count FROM ledger.checks WHERE id = $1`, [ck.id]);
      expect(r[0]).toEqual({ status: 'IN_DRAWER', direction: 'INCOMING', endorsement_count: 0 });
    });

    it('a cheque that backs no issued document: a client registers it IN_DRAWER and moves it only between IN_DRAWER and CANCELLED', async () => {
      for (const st of ['ISSUED', 'DEPOSITED_CUSTODY', 'CLEARED', 'BOUNCED', 'REPLACED']) {
        const e = await pgError(asU1(async (c) => {
          const ck = await newCheque(c);
          await c.query(`UPDATE ledger.checks SET status = $2 WHERE id = $1`, [ck.id, st]);
        }));
        expect([st, e.code, e.message.split(':')[0]]).toEqual([st, '42501', 'CHEQUE_REGISTER_KERNEL_PATH']);
      }
      for (const st of ['ISSUED', 'DEPOSITED_CUSTODY', 'CLEARED', 'BOUNCED', 'REPLACED', 'CANCELLED']) {
        const i = await pgError(asU1((c) => c.query(
          `INSERT INTO ledger.checks (tenant_id, direction, bank_code, bank_branch, bank_account_norm, check_no_norm, issuer_name,
             payee_name_specified, payee_name, is_non_negotiable, amount_minor, base_agorot, due_date, status, customer_id)
           VALUES ($1,'INCOMING',12,600,$2,'99001','מושך סינתטי',true,'מוטב סינתטי',true,500,500,'2026-12-31',$3,$4)`,
          [f.tenantId, String(7_499_000 + ++seq), st, f.customers.b2b1])));
        expect([st, i.code, i.message.split(':')[0]]).toEqual([st, '42501', 'CHEQUE_REGISTER_KERNEL_PATH']);
      }
      await asU1(async (c) => {
        const ck = await newCheque(c);
        await c.query(`UPDATE ledger.checks SET status = 'CANCELLED' WHERE id = $1`, [ck.id]);
        await c.query(`UPDATE ledger.checks SET status = 'IN_DRAWER', issuer_name = 'מושך מתוקן סינתטי' WHERE id = $1`, [ck.id]);
      });
    });

    it('a non-negotiable cheque is never endorsed: by a client, by the guard, or by ledger.endorse_check', async () => {
      const ck = await asU1((c) => newCheque(c, { nonNeg: true }));
      const set = `endorsement_count = 1, endorser_name = 'מסב סינתטי', endorser_id = '000000018', endorsee_name = 'נסב סינתטי', endorsee_id = '000000026'`;
      const e1 = await pgError(asU1((c) => c.query(`UPDATE ledger.checks SET ${set} WHERE id = $1`, [ck.id])));
      expect([e1.code, e1.message.split(':')[0]]).toEqual(['23514', 'CHEQUE_NON_NEGOTIABLE_ENDORSEMENT']);
      const e2 = await pgError(withGuard(DB, f.tenantId, (c) => c.query(`UPDATE ledger.checks SET ${set} WHERE id = $1`, [ck.id])));
      expect(e2.message).toMatch(/^CHEQUE_NON_NEGOTIABLE_ENDORSEMENT/);
      expect((await pgError(endorse(ck))).message).toMatch(/^CHEQUE_ENDORSE_REFUSED/);
      // an endorsed negotiable cheque cannot be made non-negotiable
      const neg = await asU1((c) => newCheque(c, { nonNeg: false }));
      await endorse(neg);
      const e3 = await pgError(asU1((c) => c.query(`UPDATE ledger.checks SET is_non_negotiable = true WHERE id = $1`, [neg.id])));
      expect(e3.message).toMatch(/^CHEQUE_NON_NEGOTIABLE_ENDORSEMENT/);
    });

    it('the kernel paths keep working after issue: endorse_check (once), deposit, bounce, re-deposit', async () => {
      const ck = await asU1((c) => newCheque(c, { nonNeg: false }));
      expect((await receipt(ck)).status).toBe('FINALIZED');
      await endorse(ck);
      expect((await pgError(endorse(ck))).message).toMatch(/^CHEQUE_ENDORSE_REFUSED/);
      const ev = await q<{ n: string }>(DB, f,
        `SELECT count(*)::text n FROM ledger.audit_events WHERE tenant_id = $1 AND entity_id = $2 AND event_type = 'CHECK_ENDORSED'`,
        [f.tenantId, ck.id]);
      expect(ev[0]!.n).toBe('1');
      expect((await doc('420', ck)).status).toBe('FINALIZED');
      await asU1((c) => c.query(`SELECT * FROM ledger.bounce_check($1,$2,'2026-07-20',$3,'אין כיסוי סינתטי',$4)`,
        [f.tenantId, ck.id, f.periods2026[7]!, f.ownerId]));
      expect(await status(ck.id)).toBe('BOUNCED');
      expect((await doc('420', ck)).status).toBe('FINALIZED');
      expect(await status(ck.id)).toBe('DEPOSITED_CUSTODY');
      const r = await q<{ endorsement_count: number }>(DB, f, `SELECT endorsement_count FROM ledger.checks WHERE id = $1`, [ck.id]);
      expect(r[0]!.endorsement_count).toBe(1);
    });

    it('endorse_check refuses another tenant context', async () => {
      const ck = await asU1((c) => newCheque(c, { nonNeg: false }));
      const e = await pgError(asU1((c) => c.query(
        `SELECT ledger.endorse_check($1,$2,'מסב סינתטי','000000018','נסב סינתטי','000000026',$3)`,
        ['00000000-0000-7000-8000-000000000001', ck.id, f.ownerId])));
      expect([e.code, e.message.split(':')[0]]).toEqual(['42501', 'TENANT_CONTEXT_MISMATCH']);
    });
  });

  // ------------------------------------------------------------------------------------------------ BH-107
  describe('BH-107 a payment line names a register cheque that fits its document', () => {
    it('a customer receipt (400, 320) refuses an OUTGOING cheque, a cheque of another customer, a cheque not in the drawer', async () => {
      for (const type of ['400', '320'] as const) {
        const out = await pgError(asU1(async (c) => line(c, await header(c, type, 30_000), await newCheque(c, { out: f.suppliers.local1 }))));
        expect([type, out.code, out.message.split(':')[0]]).toEqual([type, '23514', 'CHEQUE_REGISTER_DIRECTION']);
        const other = await pgError(asU1(async (c) => line(c, await header(c, type, 30_000), await newCheque(c, { customer: f.customers.b2b2 }))));
        expect([type, other.code, other.message.split(':')[0]]).toEqual([type, '23514', 'CHEQUE_REGISTER_PARTY']);
      }
      for (const st of ['CANCELLED', 'BOUNCED', 'CLEARED', 'REPLACED', 'DEPOSITED_CUSTODY', 'ISSUED']) {
        const ck = await asU1((c) => newCheque(c));
        await adminTx(DB, f.tenantId, (c) => c.query(`UPDATE ledger.checks SET status = $2 WHERE id = $1`, [ck.id, st]));   // TEST SETUP
        const e = await pgError(receipt(ck));
        expect([st, e.code, e.message.split(':')[0]]).toEqual([st, '23514', 'CHEQUE_REGISTER_STATE']);
      }
    });

    it('only a cheque line (method 2) names a register cheque: cash, card and transfer lines are refused', async () => {
      for (const m of ['1', '3', '4']) {
        const e = await pgError(asU1(async (c) => line(c, await header(c, '400', 30_000), await newCheque(c), m)));
        expect([m, e.code, e.message.split(':')[0]]).toEqual([m, '23514', 'CHEQUE_REGISTER_METHOD']);
      }
    });

    it('the issue arm: a register cheque that changed after the line was written is refused at finalize, with no number', async () => {
      const r = await pgError(asU1(async (c) => {
        const ck = await newCheque(c);
        const d = await header(c, '400', ck.amount);
        await line(c, d, ck);
        await c.query(`UPDATE ledger.checks SET status = 'CANCELLED' WHERE id = $1`, [ck.id]);   // allowed: a draft holds no cheque
        return finalize(c, f, d);
      }));
      expect([r.code, r.message.split(':')[0]]).toEqual(['23514', 'CHEQUE_REGISTER_STATE']);
      const p = await pgError(asU1(async (c) => {
        const ck = await newCheque(c);
        const d = await header(c, '400', ck.amount);
        await line(c, d, ck);
        await c.query(`UPDATE ledger.documents SET customer_id = $2 WHERE id = $1`, [d, f.customers.b2b2]);
        return finalize(c, f, d);
      }));
      expect([p.code, p.message.split(':')[0]]).toEqual(['23514', 'CHEQUE_REGISTER_PARTY']);
    });

    it('a supplier payment 410 (OQ-37): an endorsed customer cheque passes once; not endorsed, another supplier, or a later deposit are refused', async () => {
      const notEndorsed = await asU1((c) => newCheque(c, { nonNeg: false, amount: 14_000 }));
      expect((await receipt(notEndorsed)).status).toBe('FINALIZED');
      expect((await pgError(doc('410', notEndorsed))).message).toMatch(/^CHEQUE_REGISTER_NOT_ENDORSED/);

      const ck = await asU1((c) => newCheque(c, { nonNeg: false, amount: 14_000 }));
      expect((await receipt(ck)).status).toBe('FINALIZED');
      await endorse(ck);
      expect((await doc('410', ck)).status).toBe('FINALIZED');
      expect((await pgError(doc('410', ck))).message).toMatch(/^CHEQUE_REGISTER_DOUBLE_USE/);
      const dep = await pgError(doc('420', ck));
      expect([dep.code, dep.message.split(':')[0]]).toEqual(['23514', 'CHEQUE_REGISTER_DOUBLE_USE']);
      expect(dep.message).toContain('paid out');

      const out = await asU1((c) => newCheque(c, { out: f.suppliers.local2, amount: 14_000 }));
      const e = await pgError(doc('410', out, f.suppliers.local1));
      expect([e.code, e.message.split(':')[0]]).toEqual(['23514', 'CHEQUE_REGISTER_PARTY']);
      const dIn = await pgError(doc('420', out));
      expect(dIn.message).toMatch(/^CHEQUE_REGISTER_DIRECTION/);
    });
  });
});
