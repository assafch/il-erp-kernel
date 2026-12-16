// Ring 4 Pack B — two-session READ COMMITTED races. Each race proves the second session really blocked
// (waitUntilBlocked) before the first commits, then asserts the exact outcome of the loser.
//   #18  supplier-line cap across cases          (advisory lock 'ICCL:' in the cost-line guard)
//   #44  close vs tier-2 cost line / release / declaration entry (case FOR SHARE in the guards)
//   #44  release vs close                         (rank 18/20 locks; close sees RELEASED)
//   #22  double estimate                          (case FOR UPDATE; second gets IMPORT_NO_ESTIMATES_TO_POST)
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import { openR3Session, waitUntilBlocked } from '../ring3/db-harness.js';
import { createFreshTestDatabase, dropTestDatabase } from './db-harness.js';
import {
  adminTx, finalize700Line, jeNet, mkCase, mkCostLine, mkCustomsScanJob, mkDecl, mkLayer, PackBFixture, scalar, seedPackB, staged, tok,
} from './pack-b-harness.js';

const DB = 'r4pb_race';
let A: PackBFixture;

type Sess = { client: Client; pid: number };
const u1 = () => openR3Session(DB, 'il_erp_tier3_post', A.f.tenantId, A.f.keys.u1);
const tier2 = () => openR3Session(DB, 'il_erp_tier2_draft', A.f.tenantId, null);
const settle = <T>(p: Promise<T>) => p.then((v) => ({ ok: true as const, v }), (e) => ({ ok: false as const, e }));
async function done(...s: Sess[]) {
  for (const x of s) {
    await x.client.query('ROLLBACK').catch(() => {});
    await x.client.end().catch(() => {});
  }
}
const COST_SQL = `INSERT INTO ledger.import_case_cost_lines (tenant_id, import_case_id, cost_category, cost_stage, allocation_method,
  supplier_document_id, supplier_document_line_id, amount_ex_vat_agorot, created_by) VALUES ($1,$2,'FREIGHT_SEA_AIR',$3,'BY_QUANTITY',$4,$5,$6,$7)`;

describe('Ring 4 Pack B — races', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedPackB(DB, { environment: 'LIVE', vatId: '510000136', deductionsFileNo: '910000041',
      legalName: 'יבואן מירוץ סינתטי בע"מ', brokerVatId: '510000086' });
  }, 240_000);

  afterAll(async () => {
    await dropTestDatabase(DB);
  });

  it('#18 race: two cases claim 3,000.00 each of one 5,000.00 freight line -> the blocked one gets IMPORT_COST_LINE_CAP_EXCEEDED', async () => {
    const inv = await finalize700Line(DB, A, { net: 500_000 });
    const c1 = await mkCase(DB, A);
    const c2 = await mkCase(DB, A);
    const s1 = await tier2();
    const s2 = await tier2();
    try {
      await s1.client.query(COST_SQL, [A.f.tenantId, c1, 'ACTUAL_INVOICED', inv.id, inv.lineId, 300_000, A.f.ownerId]);
      const p2 = settle(s2.client.query(COST_SQL, [A.f.tenantId, c2, 'ACTUAL_INVOICED', inv.id, inv.lineId, 300_000, A.f.ownerId]));
      await waitUntilBlocked(DB, s2.pid);
      await s1.client.query('COMMIT');
      const r2 = await p2;
      expect(r2.ok).toBe(false);
      expect((r2 as { e: { code: string } }).e.code).toBe('23514');
      expect(String((r2 as { e: Error }).e.message)).toMatch(/IMPORT_COST_LINE_CAP_EXCEEDED/);
    } finally {
      await done(s1, s2);
    }
    const used = await adminTx(DB, A.f.tenantId, (c) => scalar(c,
      `SELECT sum(amount_ex_vat_agorot)::bigint FROM ledger.import_case_cost_lines WHERE supplier_document_line_id = $1`, [inv.lineId]));
    expect(used).toBe('300000');
  });

  it('#44 race: close in flight -> a tier-2 estimate, a bonded release and a declaration entered meanwhile are refused (IMPORT_CASE_CLOSED)', async () => {
    const cs = await mkCase(DB, A, { bonded: true });
    const l = (await mkLayer(DB, A, { caseId: cs, item: A.items.a, units: 10, value: 10_000, bonded: true })).layerId;
    const tClose = await tok(DB, A, 'CLOSE_IMPORT_CASE', cs);
    const s1 = await u1();
    const sCost = await tier2();
    const sRel = await tier2();
    const scanJobId = await mkCustomsScanJob(DB, A);
    const sDecl = await tier2();
    try {
      await s1.client.query(`SELECT ledger.close_import_case_landed_cost($1,$2,$3,'2026-06-30')`, [A.f.tenantId, cs, tClose]);
      const pCost = settle(sCost.client.query(COST_SQL, [A.f.tenantId, cs, 'ESTIMATED_ACCRUAL', null, null, 1_000, A.f.ownerId]));
      const pRel = settle(sRel.client.query(
        `INSERT INTO ledger.bonded_warehouse_releases (tenant_id, import_case_id, release_no, release_date, from_warehouse_id, to_warehouse_id,
           duty_settlement_mode, broker_supplier_id) VALUES ($1,$2,'REL-RACE-1','2026-06-25',$3,$4,'CUSTOMS_BROKER_AP',$5)`,
        [A.f.tenantId, cs, A.whBond, A.whReg, A.brokerId]));
      const pDecl = settle(sDecl.client.query(
        `INSERT INTO ledger.customs_declarations (tenant_id, declaration_no, declaration_kind, importer_vat_id, declaration_date, import_case_id,
           transport_doc_kind, transport_doc_no, bl_awb_attachment_id, customs_exchange_rate_micros, customs_taxable_base_agorot,
           settlement_mode, broker_supplier_id, attachment_scan_job_id, retain_until)
         VALUES ($1,'26100099991','BOND_ENTRY',$2,'2026-06-10',$3,'BL','BL-SYN',gen_random_uuid(),3900000,1000,'CUSTOMS_BROKER_AP',$4,
                 $5,'2033-12-31')`, [A.f.tenantId, A.f.vatId, cs, A.brokerId, scanJobId]));
      await waitUntilBlocked(DB, sCost.pid);
      await waitUntilBlocked(DB, sRel.pid);
      await waitUntilBlocked(DB, sDecl.pid);
      await s1.client.query('COMMIT');
      for (const r of [await pCost, await pRel, await pDecl]) {
        expect(r.ok).toBe(false);
        expect(String((r as { e: Error }).e.message)).toMatch(/IMPORT_CASE_CLOSED/);
        expect((r as { e: { code: string } }).e.code).toBe('23514');
      }
    } finally {
      await done(s1, sCost, sRel, sDecl);
    }
    void l;
    expect(await adminTx(DB, A.f.tenantId, (c) => scalar(c, `SELECT status FROM ledger.import_cases WHERE id = $1`, [cs]))).toBe('CLOSED_FINAL');
  });

  it('#44 race: release in flight -> close blocks, then sees RELEASED and closes; duty capitalised exactly once', async () => {
    const cs = await mkCase(DB, A, { bonded: true });
    const l = (await mkLayer(DB, A, { caseId: cs, item: A.items.b, units: 100, value: 100_000, bonded: true })).layerId;
    const rel = await adminTx(DB, A.f.tenantId, async (c) => {
      const id = await scalar<string>(c,
        `INSERT INTO ledger.bonded_warehouse_releases (tenant_id, import_case_id, release_no, release_date, from_warehouse_id, to_warehouse_id,
           duty_settlement_mode, broker_supplier_id, duty_paid_agorot) VALUES ($1,$2,'REL-RACE-2','2026-06-25',$3,$4,'CUSTOMS_BROKER_AP',$5,5000)
         RETURNING id`, [A.f.tenantId, cs, A.whBond, A.whReg, A.brokerId]);
      await c.query(`INSERT INTO ledger.bonded_warehouse_release_lines (tenant_id, bonded_release_id, import_case_id, line_no, item_id,
          source_cost_layer_id, released_qty_scaled4) VALUES ($1,$2,$3,1,$4,$5,500000)`, [A.f.tenantId, id, cs, A.items.b, l]);
      return id;
    });
    await mkDecl(DB, A, { caseId: cs, kind: 'EX_BOND_RELEASE', releaseId: rel, date: '2026-06-25',
      lines: [{ item: A.items.b, value: 55_000, duty: 5_000, vat: 9_900 }] });
    const tRel = await tok(DB, A, 'RELEASE_BONDED_WAREHOUSE', rel);
    const tClose = await tok(DB, A, 'CLOSE_IMPORT_CASE', cs);
    const s1 = await u1();
    const s2 = await u1();
    let relJe = '';
    try {
      relJe = (await s1.client.query(`SELECT ledger.release_from_bonded_warehouse($1,$2,$3) AS j`, [A.f.tenantId, rel, tRel])).rows[0].j;
      const p2 = settle(s2.client.query(`SELECT ledger.close_import_case_landed_cost($1,$2,$3,'2026-06-30')`, [A.f.tenantId, cs, tClose]));
      await waitUntilBlocked(DB, s2.pid);
      await s1.client.query('COMMIT');
      const r2 = await p2;
      expect(r2.ok).toBe(true);
      await s2.client.query('COMMIT');
    } finally {
      await done(s1, s2);
    }
    expect(await jeNet(DB, A, relJe)).toEqual({ [A.acc.invNonBonded]: 55_000, [A.acc.invBonded]: -50_000, [A.acc.brokerAp]: -5_000 });
    expect((await staged(DB, A, `BREL:${rel}`)).map((r) => Number(r.delta_value_agorot))).toEqual([5_000]);
    const st = await adminTx(DB, A.f.tenantId, async (c) => (await c.query(
      `SELECT (SELECT status FROM ledger.import_cases WHERE id = $1) AS cs, (SELECT status FROM ledger.bonded_warehouse_releases WHERE id = $2) AS rs`,
      [cs, rel])).rows[0]);
    expect(st).toEqual({ cs: 'CLOSED_FINAL', rs: 'RELEASED' });
  });

  it('#22 race: two estimate posts of one case -> one JE; the blocked one gets IMPORT_NO_ESTIMATES_TO_POST', async () => {
    const cs = await mkCase(DB, A);
    await mkLayer(DB, A, { caseId: cs, item: A.items.c, units: 3, value: 300 });
    await mkCostLine(DB, A, { caseId: cs, amount: 1_000 });
    const t1 = await tok(DB, A, 'POST_ESTIMATED_LANDED_COST', cs);
    const t2 = await tok(DB, A, 'POST_ESTIMATED_LANDED_COST', cs);
    const s1 = await u1();
    const s2 = await u1();
    try {
      await s1.client.query(`SELECT ledger.post_estimated_landed_cost($1,$2,$3,'2026-06-20')`, [A.f.tenantId, cs, t1]);
      const p2 = settle(s2.client.query(`SELECT ledger.post_estimated_landed_cost($1,$2,$3,'2026-06-20')`, [A.f.tenantId, cs, t2]));
      await waitUntilBlocked(DB, s2.pid);
      await s1.client.query('COMMIT');
      const r2 = await p2;
      expect(r2.ok).toBe(false);
      expect(String((r2 as { e: Error }).e.message)).toMatch(/IMPORT_NO_ESTIMATES_TO_POST/);
    } finally {
      await done(s1, s2);
    }
    const n = await adminTx(DB, A.f.tenantId, (c) => scalar(c,
      `SELECT count(*)::int FROM ledger.import_cost_allocations WHERE import_case_id = $1`, [cs]));
    expect(n).toBe(1);
  });
});
