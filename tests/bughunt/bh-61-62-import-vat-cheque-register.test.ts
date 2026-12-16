// Bug hunt 2026-12-12, round 4: BH-61 and BH-62 (migration 0760).
//
// BH-61. 0680 (BH-48) bounds the input VAT of a 700 / 710 line to the rate of its VAT rule, but skips a line whose rule
//   has PCN874 type R (import VAT). The only limit left was the fact shape ck_jvf_r_shape (0030): |VAT| <= half-up(base x
//   rate) + 1.00 ILS PER FACT. The room added up over the lines of one document (20 R lines of base 1.00 and VAT 1.18
//   each finalized: 23.60 of input VAT on 20.00 of purchases), and one line of base 5.00 with VAT 1.90 finalized while
//   its PCN874 R record (net 5, VAT 2 whole shekels) broke rule 212 of the kernel's own validator.
//   Rule: research/03-gov-specs/02-pcn874-vat-spec.md section 3.2 field 6 and error 212; CLAUDE.md zero-trust boundary;
//   precedent BH-29 (a per-line tolerance must not add up over the lines).
//   Fix: at finalize, per document: SUM(R VAT) <= half-up(SUM(R base) x rate) + 1.00 ILS once, the VAT of an R line has
//   the sign of its base, and the R record that generatePcn874 would write for the document (one per input category, the
//   deductible VAT, net and VAT rounded half-up to whole shekels) passes rule 212. Code IMPORT_VAT_AMOUNT_MISMATCH (23514).
// BH-62. A cheque payment line (method 2) carries is_non_negotiable_check, and its linked cheque register row
//   (ledger.checks) carries is_non_negotiable. Nothing compared them: a receipt whose line said "non-negotiable" while
//   its register row said "negotiable" finalized, and the s.18b(d) e-sign guard (it reads the line) allowed a
//   DIGITAL_SECURE original. Rule: compliance rule C-10. Fix: the line flag must equal the register row flag, at insert and
//   update of the line and again at finalize (CHEQUE_REGISTER_MISMATCH, 23514).
//
// Synthetic data only: synthetic tenant, suppliers, customers, cheques and invented amounts.
import { Client } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { generatePcn874, validatePcn874 } from '../../src/ring1/pcn874.js';
import { adminDbUrl } from '../ring1/db-harness.js';
import { createFreshTestDatabase, dropTestDatabase, withR3 } from '../ring4/db-harness.js';
import { adminTx, finalize, PackAFixture, q, seedPackA } from '../ring4/pack-a-harness.js';

const DB = 'il_erp_bughunt_bh61_62_test';

interface Ln {
  base: number;
  vat: number;
  rule?: string;
}

interface DocIn {
  type: '700' | '710';
  lines: Ln[];
  date?: string;
  customsDeclNo?: string | null;
  discount?: number;
  original?: string;
}

let seq = 0;

/** A DRAFT 700 / 710 of the local supplier with header totals that agree with the lines (qty 1, unit price = base). */
async function draftPurchase(c: Client, f: PackAFixture, d: DocIn): Promise<string> {
  const date = d.date ?? '2026-06-15';
  const before = d.lines.reduce((s, l) => s + l.base, 0);
  const disc = d.discount ?? 0;
  const vat = d.lines.reduce((s, l) => s + l.vat, 0);
  const docId = (await c.query<{ id: string }>(
    `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, supplier_id, supplier_doc_no,
       doc_date, posting_date, value_date, vat_period_id, currency_code, amount_before_discount_agorot, doc_discount_agorot,
       rounding_adjustment_agorot, amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot,
       customs_declaration_no, created_by)
     VALUES ($1,$2,$3,'DRAFT',$4,$5,$6,$6,$6,$7,'ILS',$8,$9,0,$10,$11,$12,0,$13,$14) RETURNING id`,
    [f.tenantId, d.type, f.series[d.type], f.suppliers.local1, `SYN-BH61-${++seq}`, date,
     f.periods2026[Number(date.slice(5, 7))], before, disc, before - disc, vat, before - disc + vat,
     d.customsDeclNo === undefined ? '612345674' : d.customsDeclNo, f.ownerId],
  )).rows[0]!.id;
  if (d.type === '710' && d.original) {
    await c.query(`UPDATE ledger.documents SET original_document_id = $2, credit_reason = 'זיכוי ספק סינתטי' WHERE id = $1`,
      [docId, d.original]);
  }
  let n = 0;
  for (const l of d.lines) {
    await c.query(
      `INSERT INTO ledger.document_lines (tenant_id, document_id, line_no, transaction_type, description,
         quantity_scaled4, unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot, vat_rule_id,
         vat_rate_bps_snapshot, line_vat_agorot)
       VALUES ($1,$2,$3,'2','שורה סינתטית',10000,$4,0,$5,$6,1800,$7)`,
      [f.tenantId, docId, ++n, l.base * 10_000, l.base, l.rule ?? f.vatRules.input18ImportR, l.vat],
    );
  }
  return docId;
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

describe('BH-61 / BH-62 — import VAT bound per document; a cheque line agrees with its cheque register row', () => {
  let f: PackAFixture;
  let rEquip: string;   // R, EQUIPMENT, fully deductible
  let rTwoThirds: string; // R, OTHER, 2/3 deductible
  let rZero: string;    // R, OTHER, not deductible (0/1)

  const asU1 = <T>(fn: (c: Client) => Promise<T>) => withR3(DB, 'il_erp_tier3_post', f.tenantId, f.keys.u1, fn);
  const finalizeNew = (d: DocIn) =>
    asU1(async (c) => {
      const docId = await draftPurchase(c, f, d);
      return { docId, status: await finalize(c, f, docId) };
    });

  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    f = await seedPackA(DB, { environment: 'LIVE', vatId: '510000045', deductionsFileNo: '910000041', legalName: 'חברה סינתטית יבוא בע"מ' });
    const mkRule = (code: string, num: number, den: number, cat: 'OTHER' | 'EQUIPMENT') =>
      adminTx(DB, f.tenantId, async (c) => (await c.query<{ id: string }>(
        `INSERT INTO ledger.vat_rules (tenant_id, rule_code, description, direction, effective_from, statutory_rate_bps,
           deductible_num, deductible_den, report_in_pcn874, pcn874_tx_type, default_input_category)
         VALUES ($1,$2,'רשימון יבוא סינתטי','INPUT','2024-01-01',1800,$3,$4,true,'R',$5) RETURNING id`,
        [f.tenantId, code, num, den, cat])).rows[0]!.id);
    rEquip = await mkRule('SYN_R_EQP', 1, 1, 'EQUIPMENT');
    rTwoThirds = await mkRule('SYN_R_2_3', 2, 3, 'OTHER');
    rZero = await mkRule('SYN_R_ZERO', 0, 1, 'OTHER');
  }, 240_000);

  afterAll(async () => {
    await dropTestDatabase(DB);
  });

  // ------------------------------------------------------------------------------------------------ BH-61
  describe('BH-61 import VAT (PCN874 type R) on 700 / 710', () => {
    it('refuses the tester case R5: 20 R lines of base 1.00 with VAT 1.18 each (the 1.00 ILS room does not add up)', async () => {
      const lines = Array.from({ length: 20 }, () => ({ base: 100, vat: 118 }));
      const e = await pgError(finalizeNew({ type: '700', lines }));
      expect(e.message).toMatch(/^IMPORT_VAT_AMOUNT_MISMATCH/);
      expect(e.code).toBe('23514');
    });

    it('refuses the tester case R6: a T line at the rate and an R line of base 5.00 with VAT 1.90 (PCN874 error 212)', async () => {
      const e = await pgError(finalizeNew({ type: '700', lines: [{ base: 50_000, vat: 9_000, rule: f.vatRules.input18Full }, { base: 500, vat: 190 }] }));
      expect(e.message).toMatch(/^IMPORT_VAT_AMOUNT_MISMATCH/);
      expect(e.message).toMatch(/212/);
      expect(e.code).toBe('23514');
    });

    it('refuses 3 R lines that each carry half-up + 1.00 ILS', async () => {
      const lines = [10_000, 20_000, 30_000].map((base) => ({ base, vat: Math.round((base * 1800) / 10_000) + 100 }));
      await expect(finalizeNew({ type: '700', lines })).rejects.toThrow(/IMPORT_VAT_AMOUNT_MISMATCH/);
    });

    it('checks the R record of each input category, as the generator writes it (an EQUIPMENT record of net 5 and VAT 2)', async () => {
      // the document sums pass both bounds; the EQUIPMENT record alone (net 5, VAT 2 whole shekels) breaks rule 212
      await expect(finalizeNew({ type: '700', lines: [{ base: 100_050, vat: 18_009 }, { base: 500, vat: 190, rule: rEquip }] }))
        .rejects.toThrow(/IMPORT_VAT_AMOUNT_MISMATCH.*212/);
    });

    it('leaves a not-deductible R line out of the record, as the generator does', async () => {
      // with the 0/1 line in the record it would pass (net 1005); the generator drops that fact, so the record is 5 / 2
      await expect(finalizeNew({ type: '700', lines: [{ base: 100_000, vat: 18_000, rule: rZero }, { base: 500, vat: 190 }] }))
        .rejects.toThrow(/IMPORT_VAT_AMOUNT_MISMATCH.*212/);
    });

    it('refuses an R line VAT whose sign is not the sign of its base', async () => {
      await expect(finalizeNew({ type: '700', lines: [{ base: 10_000, vat: 1_800 }, { base: 5_000, vat: -900 }] }))
        .rejects.toThrow(/IMPORT_VAT_AMOUNT_MISMATCH/);
    });

    it('a 710 with import VAT above the document bound is refused', async () => {
      const inv = await finalizeNew({ type: '700', lines: [{ base: 100_000, vat: 18_000 }] });
      expect(inv.status).toBe('FINALIZED');
      const lines = Array.from({ length: 5 }, () => ({ base: 1_000, vat: 280 }));
      await expect(finalizeNew({ type: '710', original: inv.docId, lines })).rejects.toThrow(/IMPORT_VAT_AMOUNT_MISMATCH/);
    });

    it('still refuses what was refused: no customs number, and one fact above the per-fact bound', async () => {
      const noDecl = await pgError(finalizeNew({ type: '700', customsDeclNo: null, lines: [{ base: 10_000, vat: 1_900 }] }));
      expect(noDecl.code).toBe('23514');
      expect(noDecl.message).toMatch(/journal_vat_facts_check4/);
      const over = await pgError(finalizeNew({ type: '700', lines: [{ base: 10_000, vat: 1_901 }] }));
      expect(over.code).toBe('23514');
      expect(over.message).toMatch(/IMPORT_VAT_AMOUNT_MISMATCH|ck_jvf_r_shape/);
    });

    it('keeps a correct import entry: the rate, the rate + 1 agora, customs whole-shekel rounding, 1.00 ILS once per document', async () => {
      for (const d of [
        { lines: [{ base: 10_000, vat: 1_800 }] },                 // exact
        { lines: [{ base: 10_003, vat: 1_801 }] },                 // + 1 agora
        { lines: [{ base: 2_500, vat: 500 }] },                    // customs pays 4.50 as 5.00 (BH-48 test)
        { lines: [{ base: 500, vat: 100 }] },                      // customs pays 0.90 as 1.00
        { lines: [{ base: 10_000, vat: 1_900 }] },                 // tester R2: + 1.00 ILS once
        { lines: [{ base: 1, vat: 100 }] },                        // tester R4: 1.00 ILS on 1 agora (record net 0, VAT 1)
        { lines: [{ base: 33_333, vat: 6_000 }, { base: 33_333, vat: 6_000 }, { base: 33_334, vat: 6_000 }] }, // spread
      ] as Array<{ lines: Ln[] }>) {
        const r = await finalizeNew({ type: '700', ...d });
        expect(r.status, JSON.stringify(d)).toBe('FINALIZED');
      }
    });

    it('the BH-48 bound for non-R lines and the BH-03 rate check stay', async () => {
      await expect(finalizeNew({ type: '700', lines: [{ base: 2_500, vat: 500, rule: f.vatRules.input18Full }] }))
        .rejects.toThrow(/^VAT_AMOUNT_MISMATCH/);
      await expect(asU1(async (c) => {
        const docId = await draftPurchase(c, f, { type: '700', lines: [{ base: 2_500, vat: 450 }] });
        await c.query(`UPDATE ledger.document_lines SET vat_rate_bps_snapshot = 1700 WHERE document_id = $1`, [docId]);
        return finalize(c, f, docId);
      })).rejects.toThrow(/VAT_RATE_MISMATCH/);
    });

    it('every document the kernel finalizes with R lines gives a PCN874 file with no error 212', async () => {
      const d = (day: number) => `2026-09-${String(day).padStart(2, '0')}`;
      const accepted: Array<DocIn & { label: string }> = [
        { label: 'R exact', type: '700', date: d(1), lines: [{ base: 12_345, vat: 2_222 }] },
        { label: 'R + 1.00 ILS once', type: '700', date: d(2), lines: [{ base: 10_100, vat: 1_918 }] },
        { label: 'R customs whole shekels', type: '700', date: d(3), lines: [{ base: 700, vat: 100 }] },
        { label: 'R two categories', type: '700', date: d(4), lines: [{ base: 40_000, vat: 7_200 }, { base: 15_000, vat: 2_700, rule: rEquip }] },
        { label: 'R 2/3 deductible', type: '700', date: d(5), lines: [{ base: 30_000, vat: 5_400, rule: rTwoThirds }] },
        { label: 'R with a not-deductible line', type: '700', date: d(6), lines: [{ base: 20_000, vat: 3_600, rule: rZero }, { base: 8_000, vat: 1_440 }] },
        { label: 'R with a document discount', type: '700', date: d(7), discount: 500, lines: [{ base: 10_000, vat: 1_710 }] },
        { label: 'T + R', type: '700', date: d(8), lines: [{ base: 50_000, vat: 9_000, rule: f.vatRules.input18Full }, { base: 6_000, vat: 1_080 }] },
        { label: 'R tiny base', type: '700', date: d(9), lines: [{ base: 3, vat: 100 }] },
      ];
      const tester: Array<DocIn & { label: string }> = [
        { label: 'tester R5', type: '700', date: d(10), lines: Array.from({ length: 20 }, () => ({ base: 100, vat: 118 })) },
        { label: 'tester R6', type: '700', date: d(11), lines: [{ base: 50_000, vat: 9_000, rule: f.vatRules.input18Full }, { base: 500, vat: 190 }] },
        { label: 'EQUIPMENT 5 / 2', type: '700', date: d(12), lines: [{ base: 100_050, vat: 18_009 }, { base: 500, vat: 190, rule: rEquip }] },
      ];
      const finalized: string[] = [];
      for (const doc of accepted) {
        const r = await finalizeNew(doc);
        expect(r.status, doc.label).toBe('FINALIZED');
        finalized.push(r.docId);
      }
      const credited = await finalizeNew({ type: '700', date: d(13), lines: [{ base: 60_000, vat: 10_800 }] });
      expect((await finalizeNew({ type: '710', date: d(14), original: credited.docId, lines: [{ base: 20_000, vat: 3_600 }] })).status).toBe('FINALIZED');
      for (const doc of tester) {
        await expect(finalizeNew(doc), doc.label).rejects.toThrow(/IMPORT_VAT_AMOUNT_MISMATCH/);
      }

      const rFacts = await q<{ n: string }>(DB, f,
        `SELECT count(*)::text AS n FROM ledger.journal_vat_facts jvf JOIN ledger.fiscal_periods fp ON fp.id = jvf.vat_period_id
          WHERE jvf.tenant_id = $1 AND fp.vat_report_period = '202609' AND jvf.pcn874_tx_type = 'R'`, [f.tenantId]);
      expect(Number(rFacts[0]!.n)).toBeGreaterThanOrEqual(12);

      const c = new Client({ connectionString: adminDbUrl(DB) });
      await c.connect();
      try {
        await c.query('BEGIN');
        await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [f.tenantId]);
        const gen = await generatePcn874(c, { tenantId: f.tenantId, vatReportPeriod: '202609', allowGlMismatchForViewing: true });
        const rLines = gen.fileBuffer.toString('latin1').split('\r\n').filter((l) => l.startsWith('R'));
        expect(rLines.length).toBeGreaterThanOrEqual(10);
        const v = validatePcn874(gen.fileBuffer);
        expect(v.findings.filter((x) => x.code === '212'), v.errors.join('\n')).toEqual([]);
        await c.query('ROLLBACK');
      } finally {
        await c.end();
      }
    });

    it('keeps owner, SECURITY DEFINER, STABLE, search_path and grants of ledger._kernel_check_document_line_math', async () => {
      const r = await q<{ owner: string; secdef: boolean; vol: string; cfg: string[]; acl: string }>(DB, f,
        `SELECT pg_get_userbyid(p.proowner) AS owner, p.prosecdef AS secdef, p.provolatile::text AS vol, p.proconfig AS cfg,
                p.proacl::text AS acl
           FROM pg_proc p WHERE p.oid = 'ledger._kernel_check_document_line_math(uuid,uuid)'::regprocedure`);
      expect(r[0]).toEqual({
        owner: 'il_erp_guard', secdef: true, vol: 's', cfg: ['search_path=pg_catalog, public, ledger'],
        acl: '{il_erp_guard=X/il_erp_guard}',
      });
    });
  });

  // ------------------------------------------------------------------------------------------------ BH-62
  describe('BH-62 a cheque payment line agrees with its cheque register row', () => {
    let profileId: string;
    let consentId: string;
    let chk = 0;

    beforeAll(async () => {
      const admin = new Client({ connectionString: adminDbUrl(DB) });
      await admin.connect();
      try {
        // TEST SETUP: the s.18b(b) notice and SECURE_ONLY mode (no client path; tests/ring2/torture.test.ts does the same)
        await admin.query(`UPDATE ledger.tenants SET esign_ita_notice_sent_at = '2026-01-10', esign_ita_notice_ref = 'ITA-18B-SYN',
                             esign_mode = 'SECURE_ONLY' WHERE id = $1`, [f.tenantId]);
      } finally {
        await admin.end();
      }
      const ids = await asU1(async (c) => {
        const p = (await c.query<{ id: string }>(
          `INSERT INTO ledger.tenant_signing_profiles (tenant_id, signature_level, provider_name, kms_key_arn_or_ref, cert_serial_number,
             cert_subject_vat_id, cert_issuer_dn, valid_from, valid_to)
           SELECT $1,'SECURE_PADES','TENANT_AWS_KMS','arn:aws:kms:il-central-1:000:key/syn-bh62','SER-BH62-1', vat_id, 'CN=SynCA',
                  now() - interval '1 day', now() + interval '365 days' FROM ledger.tenants WHERE id = $1 RETURNING id`,
          [f.tenantId])).rows[0]!.id;
        const k = (await c.query<{ id: string }>(
          `INSERT INTO ledger.customer_esign_consents (tenant_id, customer_id, event_kind, consent_method, consented_email, evidence_ref, recorded_by)
           VALUES ($1,$2,'GRANTED','EMAIL_OPT_IN','b2b1@synthetic.example','ev-bh62',$3) RETURNING id`,
          [f.tenantId, f.customers.b2b1, f.ownerId])).rows[0]!.id;
        return { p, k };
      });
      profileId = ids.p;
      consentId = ids.k;
    });

    async function newCheque(c: Client, nonNeg: boolean): Promise<{ id: string; acct: string; no: string }> {
      const acct = String(4_560_000 + ++chk);
      const no = String(91_000 + chk);
      const id = (await c.query<{ id: string }>(
        `INSERT INTO ledger.checks (tenant_id, direction, bank_code, bank_branch, bank_account_norm, check_no_norm, issuer_name,
           payee_name_specified, payee_name, is_non_negotiable, amount_minor, base_agorot, due_date, status, customer_id)
         VALUES ($1,'INCOMING',12,600,$2,$3,'לקוח שיקים סינתטי',true,'חברה סינתטית',$4,2000,2000,'2026-12-31','IN_DRAWER',$5) RETURNING id`,
        [f.tenantId, acct, no, nonNeg, f.customers.b2b1])).rows[0]!.id;
      return { id, acct, no };
    }

    async function draftReceipt(c: Client): Promise<string> {
      return (await c.query<{ id: string }>(
        `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, customer_id, doc_date, posting_date, value_date, vat_period_id,
           amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot, amount_after_discount_agorot, vat_amount_agorot,
           total_inc_vat_agorot, withholding_tax_agorot, recipient_signer_name, created_by)
         VALUES ($1,'400',$2,'DRAFT',$3,'2026-07-15','2026-07-15','2026-07-15',$4,2000,0,0,2000,0,2000,0,'חותם סינתטי',$5) RETURNING id`,
        [f.tenantId, f.series['400'], f.customers.b2b1, f.periods2026[7]!, f.ownerId])).rows[0]!.id;
    }

    async function chequeLine(c: Client, docId: string, ck: { id: string; acct: string; no: string } | null, nonNeg: boolean | null): Promise<string> {
      return (await c.query<{ id: string }>(
        `INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, bank_code, bank_branch,
           bank_account_norm, check_no_norm, is_non_negotiable_check, payee_name_specified, payee_name, due_date, amount_agorot, check_id)
         VALUES ($1,$2,1,'2',12,600,$3,$4,$5,true,'חברה סינתטית','2026-12-31',2000,$6) RETURNING id`,
        [f.tenantId, docId, ck?.acct ?? '4559999', ck?.no ?? '90999', nonNeg, ck?.id ?? null])).rows[0]!.id;
    }

    async function otherLine(c: Client, docId: string, method: '1' | '4'): Promise<void> {
      await c.query(
        `INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, due_date, amount_agorot)
         VALUES ($1,$2,1,$3,'2026-07-15',2000)`, [f.tenantId, docId, method]);
    }

    const claim = (docId: string) =>
      withR3(DB, 'il_erp_tier2_issue', f.tenantId, f.keys.u1, (c) =>
        c.query(`SELECT ledger.claim_document_original($1,$2,'DIGITAL_SECURE',$3,$4,'b2b1@synthetic.example',$5)`,
          [f.tenantId, docId, profileId, consentId, f.ownerId]));

    it('refuses a line that says non-negotiable while its register row says negotiable, and the reverse (insert)', async () => {
      for (const [line, row] of [[true, false], [false, true]] as const) {
        const e = await pgError(asU1(async (c) => chequeLine(c, await draftReceipt(c), await newCheque(c, row), line)));
        expect(e.message).toMatch(/^CHEQUE_REGISTER_MISMATCH/);
        expect(e.code).toBe('23514');
      }
    });

    it('refuses an update of the line flag, or of the linked register row, that makes them differ', async () => {
      const e1 = await pgError(asU1(async (c) => {
        const id = await chequeLine(c, await draftReceipt(c), await newCheque(c, true), true);
        await c.query(`UPDATE ledger.document_payments SET is_non_negotiable_check = false WHERE id = $1`, [id]);
      }));
      expect(e1.message).toMatch(/^CHEQUE_REGISTER_MISMATCH/);
      const e2 = await pgError(asU1(async (c) => {
        const id = await chequeLine(c, await draftReceipt(c), await newCheque(c, true), true);
        const other = await newCheque(c, false);
        await c.query(`UPDATE ledger.document_payments SET check_id = $2, bank_account_norm = $3, check_no_norm = $4 WHERE id = $1`,
          [id, other.id, other.acct, other.no]);
      }));
      expect(e2.message).toMatch(/^CHEQUE_REGISTER_MISMATCH/);
    });

    it('refuses the finalize when the register row changed after the line was written (both directions)', async () => {
      for (const flag of [true, false]) {
        const e = await pgError(asU1(async (c) => {
          const ck = await newCheque(c, flag);
          const docId = await draftReceipt(c);
          await chequeLine(c, docId, ck, flag);
          await c.query(`UPDATE ledger.checks SET is_non_negotiable = $2 WHERE id = $1`, [ck.id, !flag]);
          return finalize(c, f, docId);
        }));
        expect(e.message).toMatch(/^CHEQUE_REGISTER_MISMATCH/);
        expect(e.code).toBe('23514');
      }
    });

    it('keeps the cash-law presence check: a cheque line with no flag gets CASH_LAW_OPEN_CHECK_FORBIDDEN', async () => {
      await expect(asU1(async (c) => chequeLine(c, await draftReceipt(c), await newCheque(c, true), null)))
        .rejects.toThrow(/CASH_LAW_OPEN_CHECK_FORBIDDEN/);
    });

    it('keeps the four s.18b(d) controls: cash and a negotiable cheque refused, a transfer and a non-negotiable cheque allowed', async () => {
      const mk = (fill: (c: Client, docId: string) => Promise<unknown>) => asU1(async (c) => {
        const docId = await draftReceipt(c);
        await fill(c, docId);
        expect(await finalize(c, f, docId)).toBe('FINALIZED');
        return docId;
      });
      const cash = await mk((c, d) => otherLine(c, d, '1'));
      const negotiable = await mk(async (c, d) => chequeLine(c, d, await newCheque(c, false), false));
      const transfer = await mk((c, d) => otherLine(c, d, '4'));
      const nonNegotiable = await mk(async (c, d) => chequeLine(c, d, await newCheque(c, true), true));
      await expect(claim(cash)).rejects.toThrow(/ESIGN_18B_D_ALLOWLIST_VIOLATION/);
      await expect(claim(negotiable)).rejects.toThrow(/ESIGN_18B_D_ALLOWLIST_VIOLATION/);
      await expect(claim(transfer)).resolves.toBeDefined();
      await expect(claim(nonNegotiable)).resolves.toBeDefined();
    });

    it('the trigger function is SECURITY DEFINER under il_erp_guard with a pinned search_path, no PUBLIC EXECUTE, ENABLE ALWAYS', async () => {
      const r = await q<{ owner: string; secdef: boolean; cfg: string[]; pub: boolean; enabled: string; after_guard: boolean }>(DB, f,
        `SELECT pg_get_userbyid(p.proowner) AS owner, p.prosecdef AS secdef, p.proconfig AS cfg,
                has_function_privilege('public', p.oid, 'EXECUTE') AS pub, t.tgenabled::text AS enabled,
                t.tgname > 'trg_document_payments_guard' AS after_guard
           FROM pg_trigger t JOIN pg_proc p ON p.oid = t.tgfoid
          WHERE t.tgrelid = 'ledger.document_payments'::regclass AND p.proname = 'tg_dp_cheque_register_flag'`);
      expect(r).toEqual([{ owner: 'il_erp_guard', secdef: true, cfg: ['search_path=pg_catalog, ledger'], pub: false, enabled: 'A', after_guard: true }]);
    });
  });
});
