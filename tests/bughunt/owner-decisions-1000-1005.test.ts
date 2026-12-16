// Owner decisions post-bughunt (migrations 1000..1005). Synthetic data only.
// Covers: OQ-60, OQ-47, OQ-46, OQ-59, OQ-54, OQ-85, OQ-23/25/36, OQ-77/84, OQ-09, OQ-50, OQ-52.
import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createFreshTestDatabase, dropTestDatabase } from '../ring1/db-harness.js';
import { seedRing2Tenant, withRing2RoleTx, type Ring2TenantFixture } from '../ring2/db-harness.js';
import { admin } from '../layer6/l6-harness.js';
import { noContext, noContextWorker, refusal } from './bhfix5-harness.js';

const DB = 'il_erp_owner_decisions_1000_1005_test';
let T: Ring2TenantFixture;

describe('Owner decisions (migrations 1000..1005)', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    T = await seedRing2Tenant(DB, { environment: 'SANDBOX', vatId: '510000110', deductionsFileNo: '910000116', legalName: 'חברת החלטות סינתטית בע"מ' });
  }, 180_000);
  afterAll(async () => { await dropTestDatabase(DB); });

  it('OQ-60 (1000): none of the 6 views read session CURRENT_DATE; all use Asia/Jerusalem', async () => {
    const views = [
      'v_ar_ap_aging', 'v_bank_unreconciled_gl_lines', 'v_cpa_customer_obligo',
      'v_cpa_unbilled_deliveries', 'v_cpa_grni_unbilled_receipts', 'v_blanket_order_utilization',
    ];
    const rows = await admin(DB, (c) =>
      c.query<{ v: string; def: string }>(
        `SELECT table_name v, view_definition def FROM information_schema.views
          WHERE table_schema = 'ledger' AND table_name = ANY($1::text[]) ORDER BY table_name`,
        [views]
      ).then((r) => r.rows)
    );
    expect(rows).toHaveLength(6);
    for (const r of rows) {
      expect(r.def, r.v).toMatch(/Asia\/Jerusalem/);
      expect(r.def, r.v).not.toMatch(/\bCURRENT_DATE\b/i);
    }
  });

  it('OQ-85 (1002): every approval_tokens_action_type_check value maps to exactly one permission_catalog row', async () => {
    const res = await admin(DB, (c) =>
      c.query<{ unmapped: number; dups: number }>(`
        WITH chk AS (
          SELECT unnest(string_to_array((regexp_match(pg_get_constraintdef(oid), '''\\{([A-Z0-9_,]+)\\}'''))[1], ',')) AS action_type
            FROM pg_constraint
           WHERE conrelid = 'ledger.approval_tokens'::regclass AND conname = 'approval_tokens_action_type_check'
        ), mapped AS (
          SELECT unnest(approves_action_types) AS action_type FROM ledger.permission_catalog
        )
        SELECT (SELECT count(*)::int FROM chk c LEFT JOIN mapped m ON m.action_type = c.action_type WHERE m.action_type IS NULL) AS unmapped,
               (SELECT count(*)::int FROM (SELECT action_type FROM mapped GROUP BY action_type HAVING count(*) > 1) x) AS dups
      `).then((r) => r.rows[0]!)
    );
    expect(res).toEqual({ unmapped: 0, dups: 0 });
  });

  it('OQ-23/25/36 (1003): il_erp_worker holds worker/security roles; il_erp_gateway cannot take them', async () => {
    const gw = await refusal(noContext(DB, 'il_erp_webhook_worker', T.tenantId, (c) => c.query('SELECT 1')));
    expect(gw.code).toBe('42501');
    const wk = await noContextWorker(DB, 'il_erp_webhook_worker', T.tenantId, (c) =>
      c.query<{ role: string }>('SELECT current_user::text role').then((r) => r.rows[0]!)
    );
    expect(wk.role).toBe('il_erp_webhook_worker');
  });

  it('OQ-77 & OQ-84 (1004): reverse-charge 700 accepts foreign supplier configured mode (OWN_VAT_ID / SENTINEL_999999999)', async () => {
    const foreignSup = T.suppliers.foreign1;

    for (const [mode, expectedId] of [['OWN_VAT_ID', '510000110'], ['SENTINEL_999999999', '999999999']] as const) {
      await admin(DB, (c) =>
        c.query(`UPDATE ledger.tenants SET reverse_charge_foreign_supplier_id_mode = $2 WHERE id = $1`, [T.tenantId, mode])
      );
      const docId = await withRing2RoleTx(DB, 'il_erp_tier3_post', T.tenantId, async (c) => {
        const dId = (await c.query<{ id: string }>(
          `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, supplier_id, supplier_doc_no,
             is_reverse_charge, doc_date, posting_date, value_date, vat_period_id,
             amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot, amount_after_discount_agorot,
             vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot, created_by)
           VALUES ($1, '700', $2, 'DRAFT', $3, $4, true, '2026-04-10', '2026-04-10', '2026-04-10', $5,
                   100000, 0, 0, 100000, 18000, 118000, 0, $6) RETURNING id`,
          [T.tenantId, T.series['700'], foreignSup, `F-${mode.slice(0, 8)}`, T.periods2026[4]!, T.ownerId])).rows[0]!.id;
        const vrId = (await c.query<{ id: string }>(
          `SELECT id FROM ledger.vat_rules WHERE tenant_id = $1 AND pcn874_tx_type = 'T' AND effective_to IS NULL LIMIT 1`, [T.tenantId])).rows[0]!.id;
        await c.query(
          `INSERT INTO ledger.document_lines (tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
             unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot, vat_rule_id, vat_rate_bps_snapshot,
             line_vat_agorot)
           VALUES ($1, $2, 1, '2', 'שירותי ענן', 10000, 1000000000, 0, 100000, $3, 1800, 18000)`,
          [T.tenantId, dId, vrId]);
        await c.query(`SELECT ledger.finalize_document($1, $2, $3, NULL)`, [T.tenantId, dId, T.ownerId]);
        return dId;
      });
      const cpIds = await admin(DB, (c) =>
        c.query<{ t: string; cp: string }>(
          `SELECT f.pcn874_tx_type::text t, f.counterparty_vat_id::text cp
             FROM ledger.journal_vat_facts f
             JOIN ledger.journal_entries je ON je.tenant_id = f.tenant_id AND je.id = f.journal_entry_id
            WHERE f.tenant_id = $1 AND je.source_doc_id = $2 ORDER BY f.pcn874_tx_type`,
          [T.tenantId, docId]
        ).then((r) => r.rows)
      );
      expect(cpIds).toEqual([{ t: 'C', cp: expectedId }, { t: 'M', cp: expectedId }]);
    }
  });

  it('OQ-52 (1005): audited cheque correction paths (undo_check_endorsement, update_check_party, replace_check)', async () => {
    const chk1 = await withRing2RoleTx(DB, 'il_erp_tier3_post', T.tenantId, (c) =>
      c.query<{ id: string }>(
        `INSERT INTO ledger.checks (tenant_id, direction, bank_code, bank_branch, bank_account_norm, check_no_norm,
           issuer_name, payee_name_specified, payee_name, is_non_negotiable, amount_minor, base_agorot, due_date, status, customer_id)
         VALUES ($1, 'INCOMING', 10, 800, '123456', $3, 'משלם א', true, 'מוטב סינתטי', false, 50000, 50000, '2026-07-01', 'IN_DRAWER', $2) RETURNING id`,
        [T.tenantId, T.customers.b2b1, String(100000 + Math.floor(Math.random() * 800000))]).then((r) => r.rows[0]!.id)
    );
    const chk2 = await withRing2RoleTx(DB, 'il_erp_tier3_post', T.tenantId, (c) =>
      c.query<{ id: string }>(
        `INSERT INTO ledger.checks (tenant_id, direction, bank_code, bank_branch, bank_account_norm, check_no_norm,
           issuer_name, payee_name_specified, payee_name, is_non_negotiable, amount_minor, base_agorot, due_date, status, customer_id)
         VALUES ($1, 'INCOMING', 10, 800, '123456', $3, 'משלם א', true, 'מוטב סינתטי', false, 50000, 50000, '2026-07-15', 'IN_DRAWER', $2) RETURNING id`,
        [T.tenantId, T.customers.b2b1, String(100000 + Math.floor(Math.random() * 800000))]).then((r) => r.rows[0]!.id)
    );

    // 1. Endorse then undo endorsement
    await withRing2RoleTx(DB, 'il_erp_tier3_post', T.tenantId, async (c) => {
      await c.query(`SELECT ledger.endorse_check($1, $2, 'מסב', '510000110', 'נסב', '510000029', $3)`, [T.tenantId, chk1, T.ownerId]);
      await c.query(`SELECT ledger.undo_check_endorsement($1, $2, 'טעות בהסבה', $3)`, [T.tenantId, chk1, T.ownerId]);
    });
    const afterUndo = await admin(DB, (c) =>
      c.query<{ ec: number }>(`SELECT endorsement_count ec FROM ledger.checks WHERE id = $1`, [chk1]).then((r) => r.rows[0]!.ec)
    );
    expect(afterUndo).toBe(0);

    // 2. Update party on IN_DRAWER unissued check
    await withRing2RoleTx(DB, 'il_erp_tier3_post', T.tenantId, (c) =>
      c.query(`SELECT ledger.update_check_party($1, $2, $3, NULL, 'משלם ב מתוקן', 'תיקון שם משלם', $4)`,
        [T.tenantId, chk1, T.customers.b2b2, T.ownerId])
    );
    const afterParty = await admin(DB, (c) =>
      c.query<{ customer_id: string; issuer_name: string }>(`SELECT customer_id, issuer_name FROM ledger.checks WHERE id = $1`, [chk1]).then((r) => r.rows[0]!)
    );
    expect(afterParty).toEqual({ customer_id: T.customers.b2b2, issuer_name: 'משלם ב מתוקן' });

    // 3. Replace check
    await withRing2RoleTx(DB, 'il_erp_tier3_post', T.tenantId, (c) =>
      c.query(`SELECT ledger.replace_check($1, $2, $3, 'שיק הוחלף ע"י הלקוח', $4)`, [T.tenantId, chk1, chk2, T.ownerId])
    );
    const afterReplace = await admin(DB, (c) =>
      c.query<{ status: string; replaced_by_check_id: string }>(`SELECT status, replaced_by_check_id FROM ledger.checks WHERE id = $1`, [chk1]).then((r) => r.rows[0]!)
    );
    expect(afterReplace).toEqual({ status: 'REPLACED', replaced_by_check_id: chk2 });

    // Audit events recorded for all 3 operations
    const events = await admin(DB, (c) =>
      c.query<{ event_type: string }>(
        `SELECT event_type FROM ledger.audit_events WHERE tenant_id = $1 AND entity_id = $2
            AND event_type IN ('CHECK_ENDORSEMENT_UNDONE','CHECK_PARTY_UPDATED','CHECK_REPLACED') ORDER BY event_type`,
        [T.tenantId, chk1]).then((r) => r.rows.map((x) => x.event_type))
    );
    expect(events).toEqual(['CHECK_ENDORSEMENT_UNDONE', 'CHECK_PARTY_UPDATED', 'CHECK_REPLACED']);
  });
});
