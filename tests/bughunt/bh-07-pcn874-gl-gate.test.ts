// BH-07: PCN874 must not be exported for a period whose VAT facts do not reconcile to the GL VAT accounts
// (compliance matrix C-20, DECISIONS §3.2: block at a gap of 0.01 ILS or more). The gate is v_pcn874_workpaper
// (0131 + 0460).
//
// The gap: a history import (ledger.import_journal_entry, before the migration seal) of an entry that books input VAT
// with no tax document. The kernel accepts it: it writes the VAT ledger line and no VAT fact, so the facts and the VAT
// accounts of that VAT month differ. (A live entry cannot make the gap: post_entry checks facts = GL per entry, and
// 0571 refuses a fact in another VAT month than its entry.) Synthetic data only.
import crypto from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import {
  createDraftJE,
  createFreshTestDatabase,
  dropTestDatabase,
  seedSyntheticTenant,
  TenantFixture,
  withRoleTx,
} from '../ring1/db-harness.js';
import { createApiKey } from '../layer5/l5-harness.js';
import { inRequest, type Key } from './bhfix5-harness.js';
import {
  checkPcn874GlGate,
  generatePcn874,
  Pcn874RefusedError,
  runPcn874PreFlight,
  validatePcn874,
} from '../../src/ring1/pcn874.js';

const TEST_DB = 'bh_fix_1_r2_bh07_pcn874_gate';
const DEALER = '510000011'; // synthetic, valid check digit
const CP_A = '510000029'; // synthetic, valid check digit
const NOW = new Date('2026-09-05T08:00:00Z');

describe('BH-07 PCN874 <-> GL gate blocks the export of a mismatched period (PG16)', () => {
  let t: TenantFixture;
  let key: Key;

  /** One posted sale whose entry and VAT fact sit in the same month (post_entry checks facts = GL per entry). */
  async function postSale(c: Client, month: number, ref: string, base: bigint, vat: bigint) {
    const fp = t.periods2026[month]!;
    const date = `2026-${String(month).padStart(2, '0')}-10`;
    const je = await createDraftJE(c, {
      tenantId: t.tenantId, fyId: t.fy2026Id, fpId: fp, postingDate: date, createdBy: t.ownerId,
      entryMode: 'SALES_INVOICE',
      lines: [
        { accountId: t.accounts.arCustomer, side: 'DEBIT', amount: base + vat },
        { accountId: t.accounts.revenue, side: 'CREDIT', amount: base },
        { accountId: t.accounts.vatOutput, side: 'CREDIT', amount: vat },
      ],
    });
    await c.query(
      `INSERT INTO ledger.journal_vat_facts (
         tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
         pcn874_tx_type, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
         base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
         rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot
       ) VALUES ($1,$2,$3,$4,$5,'S',$6,$7,$7,$8,$9,$10,$10,0,1800,1,1)`,
      [t.tenantId, je.jeId, je.lineIds[2], fp, t.vatRules.output18, CP_A, date, ref, base, vat]
    );
    await c.query(`SELECT ledger.post_entry($1,$2,$3)`, [t.tenantId, je.jeId, t.ownerId]);
  }

  /**
   * A history entry (import_journal_entry) that books input VAT with no tax document: DEBIT expense + DEBIT
   * VAT_INPUT_OTHER, CREDIT supplier, no vat_facts. Returns the entry number the kernel gave it.
   */
  async function importUnlinkedInputVat(batchId: string, month: number, net: bigint, vat: bigint): Promise<string> {
    const date = `2026-${String(month).padStart(2, '0')}-12`;
    return inRequest(TEST_DB, key, 'il_erp_tier3_post', async (c) =>
      (await c.query<{ entry_no: string }>(
        `SELECT entry_no::text AS entry_no FROM ledger.import_journal_entry($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7)`,
        [t.tenantId, batchId, t.fy2026Id, t.periods2026[month], JSON.stringify({
          posting_date: date, entry_mode: 'GENERAL', entry_type_label: 'היסטוריה סינתטית',
          description: 'תשומה ללא מסמך סינתטית', source_system: 'PRIORITY', external_ref: `HIST:BH07:${month}` }),
        JSON.stringify([
          { line_no: 1, account_id: t.accounts.expense, side: 'DEBIT', base_amount_agorot: Number(net) },
          { line_no: 2, account_id: t.accounts.vatInputOther, side: 'DEBIT', base_amount_agorot: Number(vat) },
          { line_no: 3, account_id: t.accounts.apSupplier, side: 'CREDIT', base_amount_agorot: Number(net + vat) }]),
        t.ownerId])).rows[0]!.entry_no);
  }

  beforeAll(async () => {
    await createFreshTestDatabase(TEST_DB);
    t = await seedSyntheticTenant(TEST_DB, { environment: 'LIVE', vatId: DEALER, legalName: 'חברה סינתטית לבדיקה בע"מ' });
    key = await createApiKey(TEST_DB, { tenantId: t.tenantId, env: 'LIVE' }, t.ownerId, { keyClass: 'INTEGRATION', tier: 'TIER3_POST' });

    // History first: the migration window of a LIVE tenant closes at its first live posting.
    const batchId = await inRequest(TEST_DB, key, 'il_erp_tier3_post', async (c) => (await c.query<{ id: string }>(
      `INSERT INTO ledger.import_batches (tenant_id, source_system, file_name, file_sha256, source_encoding, imported_by)
       VALUES ($1,'PRIORITY','synthetic-history',$2,'UTF8',$3) RETURNING id`,
      [t.tenantId, crypto.randomBytes(32), t.ownerId])).rows[0]!.id);
    // the kernel accepts it: 0.01 ILS of input VAT in the ledger of 202608 and no VAT fact
    expect(await importUnlinkedInputVat(batchId, 8, 6n, 1n)).toMatch(/^[0-9]+$/);

    await withRoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, async (c) => {
      await postSale(c, 7, 'GATE-OK-1', 100000n, 18000n); // 202607 reconciles
      await postSale(c, 8, 'GATE-BAD-1', 100000n, 18000n); // 202608: facts = GL on the output side only
    });
  }, 300_000);
  afterAll(async () => {
    await dropTestDatabase(TEST_DB);
  });

  it('setup: the history entry holds ledger input VAT and no VAT fact', async () => {
    await withRoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, async (c) => {
      const r = await c.query<{ n_facts: string; vat_dr: string }>(
        `SELECT (SELECT count(*) FROM ledger.journal_vat_facts f
                  WHERE f.tenant_id = je.tenant_id AND f.journal_entry_id = je.id)::text AS n_facts,
                (SELECT sum(jl.base_amount_agorot) FROM ledger.journal_lines jl
                  WHERE jl.tenant_id = je.tenant_id AND jl.journal_entry_id = je.id AND jl.account_id = $2)::text AS vat_dr
           FROM ledger.journal_entries je
          WHERE je.tenant_id = $1 AND je.import_batch_id IS NOT NULL AND je.status = 'POSTED'`,
        [t.tenantId, t.accounts.vatInputOther]
      );
      expect(r.rows).toEqual([{ n_facts: '0', vat_dr: '1' }]);
    });
  });

  it('a reconciled period exports normally, with the same bytes as before the gate, and is marked transmittable', async () => {
    await withRoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, async (c) => {
      const gen = await generatePcn874(c, { tenantId: t.tenantId, vatReportPeriod: '202607', now: NOW });
      expect(gen.glGate.status).toBe('OK');
      expect(gen.notForTransmission).toBe(false);
      expect(validatePcn874(gen.fileBuffer).valid).toBe(true);
      // the gate reads; it does not change a byte of a reconciled period's file
      expect(gen.fileBuffer.toString('latin1').split('\r\n')).toEqual([
        `O${DEALER}202607120260905+00000001000+000000180+00000000000+000000000000000001+00000000000+000000000+000000000000000000+00000000180`,
        `S${CP_A}202607100000000000001000000180+0000001000000000000`,
        `X${DEALER}`,
        '',
      ]);
      const pf = await runPcn874PreFlight(c, { tenantId: t.tenantId, vatReportPeriod: '202607' });
      expect(pf.findings.map((f) => f.errorCode)).not.toContain('PCN874_GL_MISMATCH');
      expect(pf.passed).toBe(true);
    });
  });

  it('a 0.01 ILS gap: the view shows PCN874_GL_MISMATCH, the pre-flight blocks and generatePcn874 refuses with the code', async () => {
    await withRoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, async (c) => {
      // the workpaper (the gate) is still viewable
      const view = await c.query<{ gl_gate_status: string; output_gl_diff_agorot: string; input_gl_diff_agorot: string }>(
        `SELECT DISTINCT gl_gate_status, output_gl_diff_agorot::text AS output_gl_diff_agorot,
                input_gl_diff_agorot::text AS input_gl_diff_agorot
           FROM ledger.v_pcn874_workpaper WHERE tenant_id = $1 AND vat_report_period = '202608'`,
        [t.tenantId]
      );
      expect(view.rows).toEqual([{ gl_gate_status: 'PCN874_GL_MISMATCH', output_gl_diff_agorot: '0', input_gl_diff_agorot: '-1' }]);

      const gate = await checkPcn874GlGate(c, { tenantId: t.tenantId, vatReportPeriod: '202608' });
      expect(gate.status).toBe('PCN874_GL_MISMATCH');
      expect(gate.periods[0]!.outputGlDiffAgorot).toBe(0n);
      expect(gate.periods[0]!.inputGlDiffAgorot).toBe(-1n);
      expect(gate.periods[0]!.glInputVatAgorot).toBe(1n);
      expect(gate.periods[0]!.factsInputDeductibleAgorot).toBe(0n);

      const pf = await runPcn874PreFlight(c, { tenantId: t.tenantId, vatReportPeriod: '202608' });
      expect(pf.passed).toBe(false);
      const gf = pf.findings.find((f) => f.errorCode === 'PCN874_GL_MISMATCH');
      expect(gf?.severity).toBe('ERROR');
      expect(gf?.message).toMatch(/^PCN874_GL_MISMATCH: /);
      expect(gf?.message).toContain('input facts-GL=-1 agorot');
    });

    let refused: unknown;
    await withRoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, async (c) => {
      refused = await generatePcn874(c, { tenantId: t.tenantId, vatReportPeriod: '202608' }).then(
        () => null,
        (e: unknown) => e
      );
    });
    expect(refused).toBeInstanceOf(Pcn874RefusedError);
    expect((refused as Pcn874RefusedError).code).toBe('PCN874_GL_MISMATCH');
    expect((refused as Error).message).toMatch(/^PCN874_GL_MISMATCH: /);
    expect((refused as Error).message).toContain('output facts-GL=0 agorot, input facts-GL=-1 agorot');
  });

  it('the explicit view-only option builds the file of a mismatched period, marked not for transmission', async () => {
    await withRoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, async (c) => {
      const gen = await generatePcn874(c, {
        tenantId: t.tenantId,
        vatReportPeriod: '202608',
        allowGlMismatchForViewing: true,
      });
      expect(gen.notForTransmission).toBe(true);
      expect(gen.glGate.status).toBe('PCN874_GL_MISMATCH');
      // the bytes stay a well-formed PCN874 file, so viewers and parsers still work
      expect(validatePcn874(gen.fileBuffer).valid).toBe(true);
      expect(gen.header.taxableSalesVatNis).toBe(180n);
      expect(gen.header.salesRecordsCount).toBe(1);
      // the history entry has no fact, so the file has no input line for it
      expect(gen.header.inputsRecordsCount).toBe(0);
      expect(gen.header.otherInputsVatNis).toBe(0n);

      // the option does not hide a reconciled period's status
      const ok = await generatePcn874(c, { tenantId: t.tenantId, vatReportPeriod: '202607', allowGlMismatchForViewing: true });
      expect(ok.notForTransmission).toBe(false);
    });
  });

  it('fails closed when the gate view returns no row although the period has VAT activity', async () => {
    // The CPA tier outside an authenticated request gets zero rows from the CPA report views (cpa_report_gate).
    let refused: unknown;
    await withRoleTx(TEST_DB, 'il_erp_cpa_auditor', t.tenantId, async (c) => {
      const rows = await c.query(`SELECT 1 FROM ledger.v_pcn874_workpaper WHERE vat_report_period = '202607'`);
      expect(rows.rows).toHaveLength(0);
      refused = await generatePcn874(c, { tenantId: t.tenantId, vatReportPeriod: '202607' }).then(
        () => null,
        (e: unknown) => e
      );
    });
    expect((refused as Pcn874RefusedError).code).toBe('PCN874_GL_GATE_UNAVAILABLE');
  });

  it('a period with no VAT activity passes the gate (empty file)', async () => {
    await withRoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, async (c) => {
      const gen = await generatePcn874(c, { tenantId: t.tenantId, vatReportPeriod: '202610' });
      expect(gen.glGate.status).toBe('OK');
      expect(gen.notForTransmission).toBe(false);
      expect(gen.header.salesRecordsCount).toBe(0);
    });
  });
});
