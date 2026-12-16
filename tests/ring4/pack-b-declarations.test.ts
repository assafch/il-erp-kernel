// Ring 4 Pack B — customs declarations, import VAT (R), importer authorisations, REG-15.
// Torture tests #17, #46, #43 (Pack B slice), #1 (Pack B slice) — every case hostile, exact codes / agorot.
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import { createFreshTestDatabase, dropTestDatabase, expectPgError, seedRing4Tenant, t3, withGuard, withRole } from './db-harness.js';
import {
  adminTx, asTier2, asU1, declNo, finalize700Line, jeNet, mkCase, mkDecl, PackBFixture, scalar, seedPackB, tok,
} from './pack-b-harness.js';

const DB = 'r4pb_decl';
let A: PackBFixture;
let B: PackBFixture;

const postVat = (x: PackBFixture, declId: string, token: string, date: string | null = null) =>
  asU1(DB, x, (c) => scalar<string>(c, `SELECT ledger.post_import_vat_declaration($1,$2,$3,$4)`, [x.f.tenantId, declId, token, date]));

async function postDecl(x: PackBFixture, declId: string, date: string | null = null): Promise<string> {
  return postVat(x, declId, await tok(DB, x, 'POST_IMPORT_VAT', declId), date);
}

describe('Ring 4 Pack B — declarations & import VAT', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedPackB(DB, { environment: 'LIVE', vatId: '510000102', deductionsFileNo: '910000017',
      legalName: 'יבואן סינתטי א בע"מ', brokerVatId: '510000086' });
    B = await seedPackB(DB, { environment: 'SANDBOX', vatId: '510000110', deductionsFileNo: '910000025',
      legalName: 'יבואן סינתטי ב בע"מ', brokerVatId: '510000094' });
  }, 240_000);

  afterAll(async () => {
    await dropTestDatabase(DB);
  });

  it('#17 a 700 carrying an R line is refused while Pack B is enabled (PACK_B_IMPORT_VAT_MUST_POST_VIA_DECLARATION)', async () => {
    await expectPgError(finalize700Line(DB, A, { net: 100_000, vat: 18_000, vatRuleId: A.vat.rFull, family: null, supplierId: A.brokerId }),
      { code: '42501', msg: /PACK_B_IMPORT_VAT_MUST_POST_VIA_DECLARATION/ });
  });

  it('#17 full R: deductible to VAT_INPUT_IMPORT_OTHER, broker AP credited, one R fact 000000000, replay is idempotent', async () => {
    const cs = await mkCase(DB, A);
    const no = declNo();
    // customs_taxable_base = CIF 1,000,000.00 + duty 120,000.00 (spec #33: line customs_value is the VAT base, CIF+duty+PT)
    const d = await mkDecl(DB, A, { caseId: cs, no, lines: [{ item: A.items.a, value: 1_120_000, duty: 120_000, vat: 201_600 }] });
    const token = await tok(DB, A, 'POST_IMPORT_VAT', d);
    const je = await postVat(A, d, token);
    const net = await jeNet(DB, A, je);
    expect(net).toEqual({ [A.acc.vatImport]: 201_600, [A.acc.accrual]: 120_000, [A.acc.brokerAp]: -321_600 });
    // replay with the same (consumed) token returns the same JE, never a second fact
    expect(await postVat(A, d, token)).toBe(je);
    await adminTx(DB, A.f.tenantId, async (c) => {
      const f = (await c.query(`SELECT * FROM ledger.journal_vat_facts WHERE tenant_id = $1 AND journal_entry_id = $2`, [A.f.tenantId, je])).rows;
      expect(f).toHaveLength(1);
      expect(f[0]).toMatchObject({ pcn874_tx_type: 'R', counterparty_vat_id: '000000000', customs_declaration_no: no,
        base_agorot: '1120000', vat_total_agorot: '201600', vat_deductible_agorot: '201600', vat_non_deductible_agorot: '0' });
      const dl = (await c.query(`SELECT status, import_vat_je_id, revision, posted_by FROM ledger.customs_declarations WHERE id = $1`, [d])).rows[0];
      expect(dl).toMatchObject({ status: 'POSTED', import_vat_je_id: je, posted_by: A.f.ownerId });
      const cl = (await c.query(`SELECT cost_category, cost_stage, allocation_method, amount_ex_vat_agorot FROM ledger.import_case_cost_lines
                                  WHERE tenant_id = $1 AND customs_declaration_id = $2`, [A.f.tenantId, d])).rows;
      expect(cl).toEqual([{ cost_category: 'CUSTOMS_DUTY', cost_stage: 'ACTUAL_INVOICED', allocation_method: 'BY_TARIFF_DUTY', amount_ex_vat_agorot: '120000' }]);
    });
  });

  it('#17 reg. 14/18: a 2/3 rule splits 12,000.00 deductible / 6,000.00 capitalised; a blocked rule books no VAT line', async () => {
    const cs = await mkCase(DB, A);
    const d23 = await mkDecl(DB, A, { caseId: cs, vatRuleId: A.vat.r23, settlement: 'DIRECT_CUSTOMS_PAYABLE',
      lines: [{ item: A.items.a, value: 10_000_000, vat: 1_800_000 }] });
    const je23 = await postDecl(A, d23);
    expect(await jeNet(DB, A, je23)).toEqual({ [A.acc.vatImport]: 1_200_000, [A.acc.accrual]: 600_000, [A.acc.customsPayable]: -1_800_000 });
    const dBlk = await mkDecl(DB, A, { caseId: cs, vatRuleId: A.vat.rBlocked, settlement: 'DIRECT_CUSTOMS_PAYABLE',
      lines: [{ item: A.items.b, value: 500_000, vat: 90_000 }] });
    const jeBlk = await postDecl(A, dBlk);
    expect(await jeNet(DB, A, jeBlk)).toEqual({ [A.acc.accrual]: 90_000, [A.acc.customsPayable]: -90_000 });
    await adminTx(DB, A.f.tenantId, async (c) => {
      const f = (await c.query(`SELECT journal_entry_id, vat_deductible_agorot, vat_non_deductible_agorot, vat_line_id
                                  FROM ledger.journal_vat_facts WHERE tenant_id = $1 AND journal_entry_id = ANY($2) ORDER BY vat_total_agorot DESC`,
        [A.f.tenantId, [je23, jeBlk]])).rows;
      expect(f.map((r) => [r.vat_deductible_agorot, r.vat_non_deductible_agorot])).toEqual([['1200000', '600000'], ['0', '90000']]);
      expect(f[1]!.vat_line_id).toBeNull();
      const nd = (await c.query(`SELECT amount_ex_vat_agorot, allocation_method FROM ledger.import_case_cost_lines
                                   WHERE tenant_id = $1 AND customs_declaration_id = $2 AND cost_category = 'OTHER_CAPITALIZABLE'`, [A.f.tenantId, d23])).rows;
      expect(nd).toEqual([{ amount_ex_vat_agorot: '600000', allocation_method: 'BY_FOB_VALUE' }]);
    });
  });

  it('#17 R VAT above base x rate + 1.00 is refused (PCN874 212): 18,101.00 on 100,000.00 at 18%', async () => {
    const cs = await mkCase(DB, A);
    const d = await mkDecl(DB, A, { caseId: cs, lines: [{ item: A.items.a, value: 10_000_000, vat: 1_810_101 }] });
    await expectPgError(postDecl(A, d), { code: '23514', msg: /ck_jvf_r_shape/ });
    // exactly +1.00 is still accepted
    const ok = await mkDecl(DB, A, { caseId: cs, lines: [{ item: A.items.a, value: 10_000_000, vat: 1_800_100 }] });
    expect(await postDecl(A, ok)).toMatch(/[0-9a-f-]{36}/);
  });

  it('#17 BOND_ENTRY with import VAT > 0 is refused at insert; a clean BOND_ENTRY posts with no JE', async () => {
    const cs = await mkCase(DB, A, { bonded: true });
    await expectPgError(mkDecl(DB, A, { caseId: cs, kind: 'BOND_ENTRY', lines: [{ item: A.items.a, value: 100_000, vat: 18_000 }] }),
      { code: '23514', msg: /customs_declarations/ });
    const d = await mkDecl(DB, A, { caseId: cs, kind: 'BOND_ENTRY', lines: [{ item: A.items.a, value: 100_000 }] });
    expect(await postDecl(A, d)).toBeNull();
    const st = await adminTx(DB, A.f.tenantId, (c) => scalar(c, `SELECT status FROM ledger.customs_declarations WHERE id = $1`, [d]));
    expect(st).toBe('POSTED');
  });

  it('#17 the same declaration (last 9 digits) twice: uq_cdecl_no9 at entry and uq_jvf_import_decl_9 on a forged second R fact', async () => {
    const cs = await mkCase(DB, A);
    const no = '26' + declNo().slice(2);
    await mkDecl(DB, A, { caseId: cs, no, lines: [{ item: A.items.a, value: 100_000, vat: 18_000 }] });
    await expectPgError(mkDecl(DB, A, { caseId: cs, no: '99' + no.slice(2), lines: [{ item: A.items.a, value: 100_000, vat: 18_000 }] }),
      { code: '23505', msg: /uq_cdecl_no9/ });
    // forged: one guard JE carrying two R facts for one DRAFT declaration that the forger then marks POSTED
    const d = await mkDecl(DB, A, { caseId: cs, lines: [{ item: A.items.b, value: 100_000, vat: 18_000 }] });
    const dno = await adminTx(DB, A.f.tenantId, (c) => scalar<string>(c, `SELECT declaration_no FROM ledger.customs_declarations WHERE id = $1`, [d]));
    const fact = { pcn874_tx_type: 'R', vat_line_no: 1, vat_rule_id: A.vat.rFull, input_category: 'OTHER', counterparty_vat_id: '000000000',
      doc_date: '2026-06-10', tax_point_date: '2026-06-10', doc_ref: dno, base_agorot: 100_000, vat_total_agorot: 18_000,
      vat_deductible_agorot: 18_000, vat_non_deductible_agorot: 0, rate_bps_snapshot: 1800, deductible_num_snapshot: 1,
      deductible_den_snapshot: 1, customs_declaration_no: dno };
    await expectPgError(withGuard(DB, A.f.tenantId, async (c) => {
      const je = await scalar<string>(c, `SELECT ledger.post_entry_from_pack($1,$2::jsonb,'PACK_IMPORT_LANDED_COST','customs_declarations',$3)`,
        [A.f.tenantId, JSON.stringify({ entry_mode: 'IMPORT_VAT_DECLARATION', posting_date: '2026-06-10', description: 'זיוף', actor_user_id: A.f.ownerId,
          lines: [{ account_id: A.acc.vatImport, side: 'DEBIT', amount: 36_000 }, { account_id: A.acc.brokerAp, side: 'CREDIT', amount: 36_000 }],
          vat_facts: [fact, { ...fact, vat_line_no: null }] }), `FORGE:${d}`]);
      await c.query(`UPDATE ledger.customs_declarations SET status = 'POSTED', import_vat_je_id = $2, posted_by = $3, posted_at = now(), revision = revision + 1
                      WHERE tenant_id = $1 AND id = $4`, [A.f.tenantId, je, A.f.ownerId, d]);
    }), { code: '23505', msg: /uq_jvf_import_decl_9/ });
  });

  it('#17 broker settlement: the broker 700 settles a DRAFT declaration (VAT -> broker AP, BROKER_BILL link); replay; mode / doc / mismatch refused', async () => {
    const settle = (declId: string, docId: string, token: string) => asU1(DB, A, (c) => scalar<string>(c,
      `SELECT ledger.post_broker_import_settlement($1,$2,$3,$4)`, [A.f.tenantId, declId, docId, token]));
    const cs = await mkCase(DB, A);
    const bill = await finalize700Line(DB, A, { net: 50_000, supplierId: A.brokerId });     // the broker's fee invoice
    const d = await mkDecl(DB, A, { caseId: cs, lines: [{ item: A.items.a, value: 1_000_000, vat: 180_000 }] });
    const t = await tok(DB, A, 'POST_BROKER_IMPORT_SETTLEMENT', d);
    const je = await settle(d, bill.id, t);
    expect(await jeNet(DB, A, je)).toEqual({ [A.acc.vatImport]: 180_000, [A.acc.brokerAp]: -180_000 });
    expect(await settle(d, bill.id, t)).toBe(je);                 // replay: same JE, token not consumed twice
    await adminTx(DB, A.f.tenantId, async (c) => {
      expect((await c.query(`SELECT status, linked_broker_document_id FROM ledger.customs_declarations WHERE id = $1`, [d])).rows[0])
        .toEqual({ status: 'POSTED', linked_broker_document_id: bill.id });
      expect((await c.query(`SELECT link_role FROM ledger.import_case_documents WHERE tenant_id = $1 AND import_case_id = $2 AND document_id = $3`,
        [A.f.tenantId, cs, bill.id])).rows).toEqual([{ link_role: 'BROKER_BILL' }]);
      expect(Number(await scalar(c, `SELECT count(*) FROM ledger.journal_vat_facts WHERE journal_entry_id = $1`, [je]))).toBe(1);
    });
    // a second broker bill on the same declaration
    const bill2 = await finalize700Line(DB, A, { net: 10_000, supplierId: A.brokerId });
    await expectPgError(settle(d, bill2.id, await tok(DB, A, 'POST_BROKER_IMPORT_SETTLEMENT', d)),
      { code: '23514', msg: /IMPORT_BROKER_DOC_MISMATCH/ });
    // not the broker's 700 / a DRAFT 700 / a DIRECT declaration
    const d2 = await mkDecl(DB, A, { caseId: cs, lines: [{ item: A.items.b, value: 10_000, vat: 1_800 }] });
    const other = await finalize700Line(DB, A, { net: 10_000 });
    await expectPgError(settle(d2, other.id, await tok(DB, A, 'POST_BROKER_IMPORT_SETTLEMENT', d2)), { code: '23514', msg: /IMPORT_BROKER_DOC_INVALID/ });
    const draft = await finalize700Line(DB, A, { net: 10_000, supplierId: A.brokerId, draft: true });
    await expectPgError(settle(d2, draft.id, await tok(DB, A, 'POST_BROKER_IMPORT_SETTLEMENT', d2)), { code: '23514', msg: /IMPORT_BROKER_DOC_INVALID/ });
    const d3 = await mkDecl(DB, A, { caseId: cs, settlement: 'DIRECT_CUSTOMS_PAYABLE', lines: [{ item: A.items.b, value: 10_000, vat: 1_800 }] });
    await expectPgError(settle(d3, bill2.id, await tok(DB, A, 'POST_BROKER_IMPORT_SETTLEMENT', d3)), { code: '23514', msg: /IMPORT_BROKER_SETTLEMENT_MODE/ });
  });

  it('#46 (Pack B slice) fiscal-year close is refused while a declaration of the year is DRAFT (PACK_B_YEAR_HAS_DRAFT_DECLARATIONS)', async () => {
    const C = await seedPackB(DB, { environment: 'SANDBOX', vatId: '510000151', deductionsFileNo: '910000066',
      legalName: 'יבואן שנה סינתטי בע"מ', brokerVatId: '510000094' });
    const fy = await adminTx(DB, C.f.tenantId, (c) => scalar<string>(c,
      `SELECT id FROM ledger.fiscal_years WHERE tenant_id = $1 AND tax_year = 2026`, [C.f.tenantId]));
    const hook = () => adminTx(DB, C.f.tenantId, (c) => c.query(`SELECT ledger.r4_before_close_fiscal_year($1,$2)`, [C.f.tenantId, fy]));
    await hook();                                                  // nothing open: passes
    const cs = await mkCase(DB, C);
    await mkDecl(DB, C, { caseId: cs, lines: [{ item: C.items.a, value: 10_000, vat: 1_800 }] });
    await expectPgError(hook(), { code: '55000', msg: /PACK_B_YEAR_HAS_DRAFT_DECLARATIONS/ });
  });

  it('#46 il_customs_decl_ok() / normalize: 14 and 9 digits pass; ABC, zeros, trailing-9-zeros, 8 digits and NULL fail', async () => {
    await asTier2(DB, A, async (c) => {
      const r = await c.query(`SELECT v, ledger.il_customs_decl_ok(v) AS ok FROM unnest($1::text[]) v`,
        [['26000123456789', '260012345', 'ABC', '000000000', '10000000000000', '12345678', null]]);
      expect(r.rows.map((x) => x.ok)).toEqual([true, true, false, false, false, false, false]);
    });
    const cs = await mkCase(DB, A);
    await expectPgError(mkDecl(DB, A, { caseId: cs, no: '10000000000000', lines: [{ item: A.items.a, value: 1 }] }), { code: '23514' });
  });

  it('#46 POSTED declarations and their lines are frozen; deferred line reconciliation rejects a mismatch at COMMIT', async () => {
    const cs = await mkCase(DB, A);
    const d = await mkDecl(DB, A, { caseId: cs, lines: [{ item: A.items.a, value: 200_000, vat: 36_000 }] });
    await postDecl(A, d);
    await expectPgError(asTier2(DB, A, (c) => c.query(`UPDATE ledger.customs_declarations SET transport_doc_no = 'X' WHERE id = $1`, [d])),
      { code: '23514', msg: /CUSTOMS_DECL_POSTED_IMMUTABLE/ });
    await expectPgError(asTier2(DB, A, (c) => c.query(`UPDATE ledger.customs_declaration_lines SET duty_agorot = 1 WHERE customs_declaration_id = $1`, [d])),
      { code: '23514', msg: /CUSTOMS_DECL_LINES_POSTED_IMMUTABLE/ });
    await expectPgError(asTier2(DB, A, (c) => c.query(`DELETE FROM ledger.customs_declarations WHERE id = $1`, [d])),
      { code: '42501', msg: /permission denied/ });                // tier 2 holds no DELETE on declarations
    // header 300,000.00 vs lines 200,000.00: the RPC refuses before posting
    const bad = await mkDecl(DB, A, { caseId: cs, base: 300_000, lines: [{ item: A.items.a, value: 200_000, vat: 36_000 }] });
    await expectPgError(postDecl(A, bad), { code: '23514', msg: /CUSTOMS_LINES_TOTAL_MISMATCH/ });
    // and a guard that skips the RPC is caught by the deferred trigger at COMMIT
    await expectPgError(withGuard(DB, A.f.tenantId, (c) =>
      c.query(`UPDATE ledger.customs_declarations SET status = 'POSTED', posted_by = $2, posted_at = now() WHERE id = $1`, [bad, A.f.ownerId])),
      { code: '23514', msg: /CUSTOMS_LINES_TOTAL_MISMATCH/ });
  });

  it('#46 a tier-2 writer cannot post a declaration; importer must be the tenant; FTA needs origin proof; HS needs 8-10 digits; WORM floor', async () => {
    const cs = await mkCase(DB, A);
    const d = await mkDecl(DB, A, { caseId: cs, lines: [{ item: A.items.a, value: 10_000, vat: 1_800 }] });
    await expectPgError(asTier2(DB, A, (c) => c.query(`UPDATE ledger.customs_declarations SET status = 'POSTED' WHERE id = $1`, [d])),
      { code: '42501', msg: /CUSTOMS_DECL_POST_VIA_RPC/ });
    const other = await mkDecl(DB, A, { caseId: cs, importerVatId: '510000060', lines: [{ item: A.items.a, value: 10_000, vat: 1_800 }] });
    await expectPgError(postDecl(A, other), { code: '23514', msg: /CUSTOMS_IMPORTER_VAT_MISMATCH/ });
    await expectPgError(asTier2(DB, A, (c) => c.query(
      `UPDATE ledger.customs_declarations SET trade_agreement = 'EU_EUR1' WHERE id = $1`, [d])), { code: '23514' });
    await expectPgError(asTier2(DB, A, (c) => c.query(
      `INSERT INTO ledger.customs_declaration_lines (tenant_id, customs_declaration_id, line_no, item_id, hs_code, customs_value_agorot)
       VALUES ($1,$2,9,$3,'3402',1)`, [A.f.tenantId, d, A.items.a])), { code: '23514' });
    await expectPgError(asTier2(DB, A, (c) => c.query(
      `INSERT INTO ledger.customs_tariffs (tenant_id, hs_code, description_he) VALUES ($1,'3402','קוד קצר')`, [A.f.tenantId])), { code: '23514' });
    await expectPgError(asTier2(DB, A, (c) => c.query(
      `UPDATE ledger.customs_declarations SET retain_until = '2032-12-31' WHERE id = $1`, [d])), { code: '23514' });
    await expectPgError(asTier2(DB, A, (c) => c.query(
      `UPDATE ledger.customs_declarations SET transport_doc_kind = NULL WHERE id = $1`, [d])), { code: '23502' });
  });

  it('#46 expired or missing authorisation refuses posting (CUSTOMS_POA_OR_ANNUAL_DECL_EXPIRED); blank smart card refused at entry', async () => {
    const cs = await mkCase(DB, A);
    const d = await mkDecl(DB, A, { caseId: cs, date: '2025-11-30', lines: [{ item: A.items.a, value: 10_000, vat: 1_800 }] });
    await expectPgError(postDecl(A, d), { code: '23514', msg: /CUSTOMS_POA_OR_ANNUAL_DECL_EXPIRED/ });
    await expectPgError(adminTx(DB, A.f.tenantId, (c) => c.query(
      `INSERT INTO ledger.importer_authorizations (tenant_id, auth_kind, auth_ref_no, smart_card_cert_ref, valid_from, valid_to, retain_until)
       VALUES ($1,'ANNUAL_IMPORTER_DECLARATION','AUTH-BLANK','   ','2026-01-01','2026-12-31','2033-12-31')`, [A.f.tenantId])), { code: '23514' });
  });

  it('#46 the 6-month PCN874 window (208): a June declaration claimed in January is refused', async () => {
    const cs = await mkCase(DB, A);
    const d = await mkDecl(DB, A, { caseId: cs, date: '2026-06-10', lines: [{ item: A.items.a, value: 10_000, vat: 1_800 }] });
    await expectPgError(postVat(A, d, await tok(DB, A, 'POST_IMPORT_VAT', d), '2027-01-11'), { code: '23514', msg: /CUSTOMS_DECL_VAT_WINDOW_EXPIRED/ });
    await expectPgError(postVat(A, d, await tok(DB, A, 'POST_IMPORT_VAT', d), '2026-06-09'), { code: '23514', msg: /CUSTOMS_DECL_VAT_WINDOW_EXPIRED/ });
    expect(await postVat(A, d, await tok(DB, A, 'POST_IMPORT_VAT', d), '2026-12-10')).toMatch(/[0-9a-f-]{36}/);
  });

  it('#46 an R fact with no POSTED declaration is refused at COMMIT (218/219); a non-000000000 R counterparty is refused', async () => {
    const mk = (cp: string, no: string) => withGuard(DB, A.f.tenantId, (c) =>
      c.query(`SELECT ledger.post_entry_from_pack($1,$2::jsonb,'PACK_IMPORT_LANDED_COST','customs_declarations',$3)`,
        [A.f.tenantId, JSON.stringify({ entry_mode: 'IMPORT_VAT_DECLARATION', posting_date: '2026-06-10', description: 'זיוף', actor_user_id: A.f.ownerId,
          lines: [{ account_id: A.acc.vatImport, side: 'DEBIT', amount: 1_800 }, { account_id: A.acc.brokerAp, side: 'CREDIT', amount: 1_800 }],
          vat_facts: [{ pcn874_tx_type: 'R', vat_line_no: 1, vat_rule_id: A.vat.rFull, input_category: 'OTHER', counterparty_vat_id: cp,
            doc_date: '2026-06-10', tax_point_date: '2026-06-10', doc_ref: no, base_agorot: 10_000, vat_total_agorot: 1_800,
            vat_deductible_agorot: 1_800, vat_non_deductible_agorot: 0, rate_bps_snapshot: 1800, deductible_num_snapshot: 1,
            deductible_den_snapshot: 1, customs_declaration_no: no }] }), `FORGE-${cp}-${no}`]));
    await expectPgError(mk('000000000', '261999999991'), { code: '23514', msg: /PACK_B_R_DECLARATION_MISSING/ });
    await expectPgError(mk('510000086', '261999999992'), { code: '23514', msg: /PACK_B_R_COUNTERPARTY/ });
  });

  it('#46 (Pack B slice) post_entry_from_pack: vat_facts only for Pack B + customs_declarations + type R (PACK_VAT_FACTS_FORBIDDEN)', async () => {
    const payload = (type: string, mode = 'INVENTORY_COGS') => JSON.stringify({ entry_mode: mode, posting_date: '2026-06-10', description: 'x', actor_user_id: A.f.ownerId,
      lines: [{ account_id: A.acc.cogs, side: 'DEBIT', amount: 100 }, { account_id: A.acc.invNonBonded, side: 'CREDIT', amount: 100 }],
      vat_facts: [{ pcn874_tx_type: type }] });
    await expectPgError(withGuard(DB, A.f.tenantId, (c) => c.query(
      `SELECT ledger.post_entry_from_pack($1,$2::jsonb,'PACK_INVENTORY_COMMERCE','inventory_movements','VF-1')`, [A.f.tenantId, payload('R')])),
      { code: '42501', msg: /PACK_VAT_FACTS_FORBIDDEN/ });
    await expectPgError(withGuard(DB, A.f.tenantId, (c) => c.query(
      `SELECT ledger.post_entry_from_pack($1,$2::jsonb,'PACK_IMPORT_LANDED_COST','customs_declarations','VF-2')`, [A.f.tenantId, payload('T', 'IMPORT_VAT_DECLARATION')])),
      { code: '42501', msg: /PACK_VAT_FACTS_FORBIDDEN/ });
  });

  it('#1 (Pack B slice) control roles: the broker AP account is postable only because its supplier is an active CUSTOMS_BROKER (SUPPLIER_KIND row)', async () => {
    const lines = (acct: string) => JSON.stringify({ entry_mode: 'ACCRUAL', posting_date: '2026-06-10', description: 'x', actor_user_id: A.f.ownerId,
      lines: [{ account_id: A.acc.accrual, side: 'DEBIT', amount: 100 }, { account_id: acct, side: 'CREDIT', amount: 100 }] });
    expect(await withGuard(DB, A.f.tenantId, (c) => scalar(c,
      `SELECT ledger.post_entry_from_pack($1,$2::jsonb,'PACK_IMPORT_LANDED_COST','import_case_cost_lines','CR-1')`, [A.f.tenantId, lines(A.acc.brokerAp)])))
      .toMatch(/[0-9a-f-]{36}/);
    // the same pack may not post to Pack D's locked payroll account, nor to a locked supplier AP of a non-broker
    await expectPgError(withGuard(DB, A.f.tenantId, (c) => c.query(
      `SELECT ledger.post_entry_from_pack($1,$2::jsonb,'PACK_IMPORT_LANDED_COST','import_case_cost_lines','CR-2')`,
      [A.f.tenantId, lines(A.f.r4Accounts.payrollWagesPayable)])), { code: '42501', msg: /PACK_CONTROL_ACCOUNT_FORBIDDEN/ });
    await adminTx(DB, A.f.tenantId, (c) => c.query(`UPDATE ledger.suppliers SET is_active = false WHERE id = $1`, [A.brokerId]));
    try {
      await expectPgError(withGuard(DB, A.f.tenantId, (c) => c.query(
        `SELECT ledger.post_entry_from_pack($1,$2::jsonb,'PACK_IMPORT_LANDED_COST','import_case_cost_lines','CR-3')`, [A.f.tenantId, lines(A.acc.brokerAp)])),
        { code: '42501', msg: /PACK_CONTROL_ACCOUNT_FORBIDDEN/ });
    } finally {
      await adminTx(DB, A.f.tenantId, (c) => c.query(`UPDATE ledger.suppliers SET is_active = true WHERE id = $1`, [A.brokerId]));
    }
  });

  it('#43 (Pack B slice) cross-tenant: a guard RPC for another tenant is 42501; B cannot reference A rows (composite FK); not-found in B', async () => {
    const cs = await mkCase(DB, A);
    const d = await mkDecl(DB, A, { caseId: cs, lines: [{ item: A.items.a, value: 10_000, vat: 1_800 }] });
    // A's bound session calling the RPC with B's tenant id
    await expectPgError(asU1(DB, A, (c) => c.query(`SELECT ledger.post_import_vat_declaration($1,$2,$3)`, [B.f.tenantId, d, d])), { code: '42501' });
    // B's session with A's declaration id: not visible in B
    await expectPgError(asU1(DB, B, (c) => c.query(`SELECT ledger.post_import_vat_declaration($1,$2,$3)`, [B.f.tenantId, d, d])),
      { code: 'P0002', msg: /CUSTOMS_DECL_NOT_FOUND/ });
    // composite FKs: B's declaration line pointing at A's item / B's cost line pointing at A's case
    const csB = await mkCase(DB, B);
    await expectPgError(mkDecl(DB, B, { caseId: csB, lines: [{ item: A.items.a, value: 1 }] }), { code: '23503' });
    await expectPgError(asTier2(DB, B, (c) => c.query(
      `INSERT INTO ledger.import_case_cost_lines (tenant_id, import_case_id, cost_category, cost_stage, allocation_method, amount_ex_vat_agorot, created_by)
       VALUES ($1,$2,'FREIGHT_SEA_AIR','ESTIMATED_ACCRUAL','BY_QUANTITY',100,$3)`, [B.f.tenantId, cs, B.f.ownerId])), { code: '23503' });
    // SANDBOX -> LIVE: B's (SANDBOX) key bound, A's (LIVE) tenant id
    await expectPgError(t3(DB, B.f, (c: Client) => c.query(`SELECT ledger.post_import_vat_declaration($1,$2,$3)`, [A.f.tenantId, d, d])),
      { code: '42501' });
  });

  it('#1 (Pack B slice) a tenant without Pack B: its tier-2 rows in Pack B tables fail RLS WITH CHECK; guard-only tables refuse tier 2 by grant', async () => {
    const C = await seedRing4Tenant(DB, { environment: 'SANDBOX', vatId: '510000144', deductionsFileNo: '910000058',
      legalName: 'חברה ללא יבוא סינתטית בע"מ' });
    expect(await adminTx(DB, C.tenantId, (c) => scalar(c, `SELECT ledger.pack_enabled($1,'PACK_IMPORT_LANDED_COST')`, [C.tenantId]))).toBe(false);
    await expectPgError(withRole(DB, 'il_erp_tier2_draft', C.tenantId, (c) => c.query(
      `INSERT INTO ledger.customs_tariffs (tenant_id, hs_code, description_he) VALUES ($1,'3402200000','תכשיר סינתטי')`, [C.tenantId])),
      { code: '42501', msg: /row-level security/ });
    // the same insert is accepted for a tenant that has Pack B
    await withRole(DB, 'il_erp_tier2_draft', B.f.tenantId, (c) => c.query(
      `INSERT INTO ledger.customs_tariffs (tenant_id, hs_code, description_he) VALUES ($1,'3402300000','תכשיר סינתטי')`, [B.f.tenantId]));
    // guard-only tables: no tier-2 INSERT grant at all, even with Pack B on
    await expectPgError(asTier2(DB, A, (c) => c.query(
      `INSERT INTO ledger.r4b_stock_cost_adjustment_staging (tenant_id, batch_ref, seq, import_case_id, kind, delta_value_agorot, payload, effective_date, created_by)
       VALUES ($1,'X',1,gen_random_uuid(),'BONDED_RELEASE',0,'{}','2026-06-01',$2)`, [A.f.tenantId, A.f.ownerId])), { code: '42501', msg: /permission denied/ });
    await expectPgError(asTier2(DB, A, (c) => c.query(
      `INSERT INTO ledger.import_cost_allocations (tenant_id, import_case_id, cost_line_id, allocation_stage, avg_item_id, avg_valuation_pool,
         allocation_weight_num, allocated_agorot) VALUES ($1,gen_random_uuid(),gen_random_uuid(),'ESTIMATED',$2,'NON_BONDED',1,0)`,
      [A.f.tenantId, A.items.a])), { code: '42501', msg: /permission denied/ });
  });

  it('#1 (Pack B slice) disable Pack B is refused while an import case is open (PACK_B_OPEN_WORK)', async () => {
    const tokD = await t3(DB, A.f, async (c) => {
      const target = await scalar<string>(c, `SELECT ledger.pack_token_target($1, 'PACK_IMPORT_LANDED_COST')`, [A.f.tenantId]);
      return (await c.query<{ id: string }>(`INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at)
        VALUES ($1,'DISABLE_PACK',$2,gen_random_bytes(32),$3, now() + INTERVAL '1 hour') RETURNING id`, [A.f.tenantId, target, A.f.u3Id])).rows[0]!.id;
    }, A.f.keys.u3);
    await expectPgError(t3(DB, A.f, (c) => c.query(`SELECT ledger.disable_pack($1,'PACK_IMPORT_LANDED_COST',$2)`, [A.f.tenantId, tokD])),
      { code: '55000', msg: /PACK_B_OPEN_WORK/ });
  });
});
