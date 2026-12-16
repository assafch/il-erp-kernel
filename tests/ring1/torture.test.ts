import crypto from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client } from 'pg';
import {
  adminDbUrl,
  createDraftJE,
  createFreshTestDatabase,
  dropTestDatabase,
  directSqlDbUrl, gatewayDbUrl,
  seedSyntheticTenant,
  TenantFixture,
  withRoleTx,
} from './db-harness.js';

const TEST_DB = 'il_erp_ring1_torture_test';

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

describe('Ring 1 Gate A — 22 Adversarial Torture Tests on Real PostgreSQL 16+', () => {
  let liveTenant: TenantFixture;
  let sandboxTenant: TenantFixture;

  beforeAll(async () => {
    await createFreshTestDatabase(TEST_DB);
    // Tenant A = LIVE (single V1 live tenant); Tenant B = SANDBOX (used for cross-tenant & sandbox isolation tests)
    liveTenant = await seedSyntheticTenant(TEST_DB, {
      environment: 'LIVE',
      vatId: '510000011',
      legalName: 'חברה סינתטית חיה בע"מ',
    });
    sandboxTenant = await seedSyntheticTenant(TEST_DB, {
      environment: 'SANDBOX',
      vatId: '510000029',
      legalName: 'חברת סנדבוקס סינתטית בע"מ',
    });
  });

  afterAll(async () => {
    await dropTestDatabase(TEST_DB);
  });

  // ==========================================================================
  // #22 (Executed BEFORE first LIVE post so we test open migration window -> auto-seal!)
  // ==========================================================================
  it('#22 Migration Seal (migration_sealed_at): allows import pre-seal, auto-seals on first LIVE POST, blocks import & unseal forever', async () => {
    // 1. Pre-seal: create import_batch & import historical opening JE
    const batchId = await withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, async (c) => {
      const bRes = await c.query<{ id: string }>(
        `INSERT INTO ledger.import_batches (tenant_id, source_system, file_name, file_sha256, source_encoding, imported_by)
         VALUES ($1, 'LEGACY_TEST', 'opening.txt', $2, 'CP862_VISUAL', $3) RETURNING id`,
        [liveTenant.tenantId, crypto.randomBytes(32), liveTenant.ownerId]
      );
      const bId = bRes.rows[0]!.id;

      const impRes = await c.query<{ je_id: string; entry_no: string }>(
        `SELECT * FROM ledger.import_journal_entry($1, $2, $3, $4, $5::jsonb, $6::jsonb, $7)`,
        [
          liveTenant.tenantId,
          bId,
          liveTenant.fy2025Id,
          liveTenant.periods2025[0],
          JSON.stringify({
            posting_date: '2025-01-01',
            entry_mode: 'OPENING_BALANCE',
            entry_type_label: 'פתיחה',
            legacy_entry_no: 1,
            legacy_created_on: '2025-01-01',
          }),
          JSON.stringify([
            { line_no: 1, account_id: liveTenant.accounts.cash, side: 'DEBIT', base_amount_agorot: 50000 },
            { line_no: 2, account_id: liveTenant.accounts.accruedLiab, side: 'CREDIT', base_amount_agorot: 50000 },
          ]),
          liveTenant.ownerId,
        ]
      );
      expect(Number(impRes.rows[0]!.entry_no)).toBe(1);
      return bId;
    });

    // 2. First regular LIVE POST -> automatically seals migration_sealed_at!
    await withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, async (c) => {
      const { jeId } = await createDraftJE(c, {
        tenantId: liveTenant.tenantId,
        fyId: liveTenant.fy2025Id,
        fpId: liveTenant.periods2025[1]!,
        postingDate: '2025-01-15',
        createdBy: liveTenant.ownerId,
        lines: [
          { accountId: liveTenant.accounts.cash, side: 'DEBIT', amount: 10000n },
          { accountId: liveTenant.accounts.revenue, side: 'CREDIT', amount: 10000n },
        ],
      });
      const r = await c.query<{ entry_no: string }>(
        `SELECT ledger.post_entry($1, $2, $3) AS entry_no`,
        [liveTenant.tenantId, jeId, liveTenant.ownerId]
      );
      expect(Number(r.rows[0]!.entry_no)).toBe(2);

      const tCheck = await c.query<{ migration_sealed_at: Date | null }>(
        `SELECT migration_sealed_at FROM ledger.tenants WHERE id = $1`,
        [liveTenant.tenantId]
      );
      expect(tCheck.rows[0]!.migration_sealed_at).not.toBeNull();
    });

    // 3. New import_batch AFTER seal -> BLOCKED!
    await expect(
      withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, async (c) => {
        await c.query(
          `INSERT INTO ledger.import_batches (tenant_id, source_system, file_name, file_sha256, source_encoding, imported_by)
           VALUES ($1, 'LEGACY_TEST', 'late.txt', $2, 'UTF8', $3)`,
          [liveTenant.tenantId, crypto.randomBytes(32), liveTenant.ownerId]
        );
      })
    ).rejects.toThrow(/MIGRATION_WINDOW_SEALED/);

    // 4. import_journal_entry on old batch AFTER seal -> BLOCKED!
    await expect(
      withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, async (c) => {
        await c.query(
          `SELECT * FROM ledger.import_journal_entry($1, $2, $3, $4, $5::jsonb, $6::jsonb, $7)`,
          [
            liveTenant.tenantId,
            batchId,
            liveTenant.fy2025Id,
            liveTenant.periods2025[1],
            JSON.stringify({ posting_date: '2025-01-20' }),
            JSON.stringify([
              { line_no: 1, account_id: liveTenant.accounts.cash, side: 'DEBIT', base_amount_agorot: 100 },
              { line_no: 2, account_id: liveTenant.accounts.revenue, side: 'CREDIT', base_amount_agorot: 100 },
            ]),
            liveTenant.ownerId,
          ]
        );
      })
    ).rejects.toThrow(/MIGRATION_WINDOW_SEALED/);

    // 5. Even superuser trying to reset migration_sealed_at = NULL -> BLOCKED by ENABLE ALWAYS trigger!
    const admin = new Client({ connectionString: adminDbUrl(TEST_DB) });
    await admin.connect();
    try {
      await expect(
        admin.query(`UPDATE ledger.tenants SET migration_sealed_at = NULL WHERE id = $1`, [liveTenant.tenantId])
      ).rejects.toThrow(/one-way immutable/);
    } finally {
      await admin.end();
    }
  });

  // ==========================================================================
  // #1 Unbalanced JE (1 agora difference) -> BLOCKED
  // ==========================================================================
  it('#1 Unbalanced JE (1 agora imbalance) is rejected by post_entry()', async () => {
    await expect(
      withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, async (c) => {
        const { jeId } = await createDraftJE(c, {
          tenantId: liveTenant.tenantId,
          fyId: liveTenant.fy2025Id,
          fpId: liveTenant.periods2025[1]!,
          postingDate: '2025-01-20',
          createdBy: liveTenant.ownerId,
          lines: [
            { accountId: liveTenant.accounts.cash, side: 'DEBIT', amount: 10001n },
            { accountId: liveTenant.accounts.revenue, side: 'CREDIT', amount: 10000n },
          ],
        });
        await c.query(`SELECT ledger.post_entry($1, $2, $3)`, [
          liveTenant.tenantId,
          jeId,
          liveTenant.ownerId,
        ]);
      })
    ).rejects.toThrow(/UNBALANCED_JE/);
  });

  // ==========================================================================
  // #2 UPDATE on POSTED journal_entries / journal_lines -> BLOCKED
  // ==========================================================================
  it('#2 UPDATE on POSTED journal_entries and journal_lines is blocked', async () => {
    const { jeId, lineIds } = await withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, async (c) => {
      const created = await createDraftJE(c, {
        tenantId: liveTenant.tenantId,
        fyId: liveTenant.fy2025Id,
        fpId: liveTenant.periods2025[2]!,
        postingDate: '2025-02-05',
        createdBy: liveTenant.ownerId,
        lines: [
          { accountId: liveTenant.accounts.cash, side: 'DEBIT', amount: 25000n },
          { accountId: liveTenant.accounts.revenue, side: 'CREDIT', amount: 25000n },
        ],
      });
      await c.query(`SELECT ledger.post_entry($1, $2, $3)`, [
        liveTenant.tenantId,
        created.jeId,
        liveTenant.ownerId,
      ]);
      return created;
    });

    await expect(
      withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, async (c) => {
        await c.query(`UPDATE ledger.journal_entries SET description = 'TAMPERED' WHERE id = $1`, [jeId]);
      })
    ).rejects.toThrow(/permanently forbidden/);

    await expect(
      withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, async (c) => {
        await c.query(`UPDATE ledger.journal_lines SET base_amount_agorot = 99999 WHERE id = $1`, [lineIds[0]]);
      })
    ).rejects.toThrow(/POSTED journal_entry/);
  });

  // ==========================================================================
  // #3 INSERT 2 balanced lines into an already-POSTED JE (ADJ-05) -> BLOCKED
  // ==========================================================================
  it('#3 INSERT of 2 balanced lines into an already-POSTED JE is blocked', async () => {
    const { jeId } = await withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, async (c) => {
      const created = await createDraftJE(c, {
        tenantId: liveTenant.tenantId,
        fyId: liveTenant.fy2025Id,
        fpId: liveTenant.periods2025[2]!,
        postingDate: '2025-02-06',
        createdBy: liveTenant.ownerId,
        lines: [
          { accountId: liveTenant.accounts.cash, side: 'DEBIT', amount: 12000n },
          { accountId: liveTenant.accounts.revenue, side: 'CREDIT', amount: 12000n },
        ],
      });
      await c.query(`SELECT ledger.post_entry($1, $2, $3)`, [
        liveTenant.tenantId,
        created.jeId,
        liveTenant.ownerId,
      ]);
      return created;
    });

    await expect(
      withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, async (c) => {
        await c.query(
          `INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
           VALUES ($1, $2, 3, $3, 'DEBIT', 5000), ($1, $2, 4, $4, 'CREDIT', 5000)`,
          [liveTenant.tenantId, jeId, liveTenant.accounts.cash, liveTenant.accounts.revenue]
        );
      })
    ).rejects.toThrow(/POSTED journal_entry/);
  });

  // ==========================================================================
  // #4 DELETE & TRUNCATE on journal_entries, journal_lines, journal_vat_facts, audit_events -> BLOCKED
  // ==========================================================================
  it('#4 DELETE and TRUNCATE on permanent statutory tables are unconditionally blocked', async () => {
    const { jeId, lineIds, vatFactId } = await withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, async (c) => {
      const created = await createDraftJE(c, {
        tenantId: liveTenant.tenantId,
        fyId: liveTenant.fy2025Id,
        fpId: liveTenant.periods2025[2]!,
        postingDate: '2025-02-10',
        createdBy: liveTenant.ownerId,
        lines: [
          { accountId: liveTenant.accounts.arCustomer, side: 'DEBIT', amount: 11800n },
          { accountId: liveTenant.accounts.revenue, side: 'CREDIT', amount: 10000n },
          { accountId: liveTenant.accounts.vatOutput, side: 'CREDIT', amount: 1800n },
        ],
      });
      const vfRes = await c.query<{ id: string }>(
        `INSERT INTO ledger.journal_vat_facts (
           tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
           pcn874_tx_type, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
           base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
           rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot
         ) VALUES ($1,$2,$3,$4,$5,'S','510000029','2025-02-10','2025-02-10','INV-101',10000,1800,1800,0,1800,1,1)
         RETURNING id`,
        [liveTenant.tenantId, created.jeId, created.lineIds[2], liveTenant.periods2025[2], liveTenant.vatRules.output18]
      );
      await c.query(`SELECT ledger.post_entry($1, $2, $3)`, [liveTenant.tenantId, created.jeId, liveTenant.ownerId]);
      return { ...created, vatFactId: vfRes.rows[0]!.id };
    });

    // DELETE blocked on all 4 tables
    await expect(
      withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, (c) =>
        c.query(`DELETE FROM ledger.journal_entries WHERE id = $1`, [jeId])
      )
    ).rejects.toThrow(/permanently forbidden/);

    await expect(
      withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, (c) =>
        c.query(`DELETE FROM ledger.journal_lines WHERE id = $1`, [lineIds[0]])
      )
    ).rejects.toThrow(/POSTED journal_entry/);

    await expect(
      withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, (c) =>
        c.query(`DELETE FROM ledger.journal_vat_facts WHERE id = $1`, [vatFactId])
      )
    ).rejects.toThrow(/POSTED journal_entry/);

    await expect(
      withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, (c) =>
        c.query(`DELETE FROM ledger.audit_events`)
      )
    ).rejects.toThrow(/permission denied|append-only/);

    // TRUNCATE blocked even for superuser (ENABLE ALWAYS trigger!)
    const admin = new Client({ connectionString: adminDbUrl(TEST_DB) });
    await admin.connect();
    try {
      for (const tbl of ['journal_entries', 'journal_lines', 'journal_vat_facts', 'audit_events']) {
        await expect(admin.query(`TRUNCATE ledger.${tbl} CASCADE`)).rejects.toThrow(/TRUNCATE is permanently forbidden/);
      }
    } finally {
      await admin.end();
    }
  });

  // ==========================================================================
  // #5 POST into CLOSED month + 2-Session READ COMMITTED Race vs close_period()
  // ==========================================================================
  it('#5 POST to CLOSED month & 2-session concurrency race against close_period() are blocked', async () => {
    const fp3 = liveTenant.periods2025[3]!;

    // Prepare draft in March 2025 while OPEN
    const draftRaceId = await withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, async (c) => {
      const { jeId } = await createDraftJE(c, {
        tenantId: liveTenant.tenantId,
        fyId: liveTenant.fy2025Id,
        fpId: fp3,
        postingDate: '2025-03-10',
        createdBy: liveTenant.ownerId,
        lines: [
          { accountId: liveTenant.accounts.cash, side: 'DEBIT', amount: 5000n },
          { accountId: liveTenant.accounts.revenue, side: 'CREDIT', amount: 5000n },
        ],
      });
      return jeId;
    });

    // 2-session READ COMMITTED race:
    // Session A calls close_period('CLOSED') and holds lock before COMMIT;
    // Session B concurrently calls post_entry(), blocks on fiscal_periods FOR SHARE;
    // Session A commits -> Session B wakes up, sees CLOSED, and MUST FAIL!
    const connA = new Client({ connectionString: directSqlDbUrl(TEST_DB) });
    const connB = new Client({ connectionString: directSqlDbUrl(TEST_DB) });
    await Promise.all([connA.connect(), connB.connect()]);

    try {
      await connA.query('BEGIN ISOLATION LEVEL READ COMMITTED');
      await connA.query('SET LOCAL ROLE il_erp_tier3_post');
      await connA.query(`SELECT set_config('app.tenant_id', $1, true)`, [liveTenant.tenantId]);
      await connA.query(`SELECT ledger.close_period($1, $2, 'CLOSED', $3)`, [
        liveTenant.tenantId,
        fp3,
        liveTenant.ownerId,
      ]);

      // Start Session B concurrently — it will block on fiscal_periods FOR SHARE until A commits!
      const bPromise = (async () => {
        await connB.query('BEGIN ISOLATION LEVEL READ COMMITTED');
        await connB.query('SET LOCAL ROLE il_erp_tier3_post');
        await connB.query(`SELECT set_config('app.tenant_id', $1, true)`, [liveTenant.tenantId]);
        try {
          await connB.query(`SELECT ledger.post_entry($1, $2, $3)`, [
            liveTenant.tenantId,
            draftRaceId,
            liveTenant.ownerId,
          ]);
          await connB.query('COMMIT');
        } catch (e) {
          await connB.query('ROLLBACK').catch(() => {});
          throw e;
        }
      })();

      // Give Session B 120ms to hit the lock wait, then commit Session A
      await sleep(120);
      await connA.query('COMMIT');

      await expect(bPromise).rejects.toThrow(/PERIOD_CLOSED/);
    } finally {
      await Promise.all([connA.end(), connB.end()]);
    }

    // Sequential attempt into already-CLOSED March -> also BLOCKED
    await expect(
      withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, (c) =>
        c.query(`SELECT ledger.post_entry($1, $2, $3)`, [liveTenant.tenantId, draftRaceId, liveTenant.ownerId])
      )
    ).rejects.toThrow(/PERIOD_CLOSED/);
  });

  // ==========================================================================
  // #6 POST journal_vat_facts into LOCKED VAT period + UPDATE vat_status='OPEN' -> BLOCKED
  // ==========================================================================
  it('#6 POST VAT facts to LOCKED period & unlocking vat_status back to OPEN are blocked', async () => {
    const fp4 = liveTenant.periods2025[4]!;

    // Lock VAT period 202504
    await withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, async (c) => {
      const r = await c.query<{ lock_vat_period: number }>(
        `SELECT ledger.lock_vat_period($1, '202504', $2)`,
        [liveTenant.tenantId, liveTenant.ownerId]
      );
      expect(r.rows[0]!.lock_vat_period).toBe(1);
    });

    // Attempt to post JE with journal_vat_facts pointing to LOCKED period 202504 -> BLOCKED!
    await expect(
      withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, async (c) => {
        const created = await createDraftJE(c, {
          tenantId: liveTenant.tenantId,
          fyId: liveTenant.fy2025Id,
          fpId: liveTenant.periods2025[5]!, // Even if GL period 5 is OPEN, VAT period 4 is LOCKED!
          postingDate: '2025-05-02',
          createdBy: liveTenant.ownerId,
          lines: [
            { accountId: liveTenant.accounts.arCustomer, side: 'DEBIT', amount: 11800n },
            { accountId: liveTenant.accounts.revenue, side: 'CREDIT', amount: 10000n },
            { accountId: liveTenant.accounts.vatOutput, side: 'CREDIT', amount: 1800n },
          ],
        });
        await c.query(
          `INSERT INTO ledger.journal_vat_facts (
             tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
             pcn874_tx_type, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
             base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
             rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot
           ) VALUES ($1,$2,$3,$4,$5,'S','510000029','2025-04-28','2025-04-28','INV-LATE',10000,1800,1800,0,1800,1,1)`,
          [liveTenant.tenantId, created.jeId, created.lineIds[2], fp4, liveTenant.vatRules.output18]
        );
        await c.query(`SELECT ledger.post_entry($1, $2, $3)`, [liveTenant.tenantId, created.jeId, liveTenant.ownerId]);
      })
    ).rejects.toThrow(/VAT_PERIOD_LOCKED/);

    // Attempt to UPDATE vat_status back to 'OPEN' -> BLOCKED (even as superuser)!
    const admin = new Client({ connectionString: adminDbUrl(TEST_DB) });
    await admin.connect();
    try {
      await expect(
        admin.query(
          `UPDATE ledger.fiscal_periods SET vat_status = 'OPEN', vat_locked_at = NULL, vat_locked_by = NULL WHERE id = $1`,
          [fp4]
        )
      ).rejects.toThrow(/one-way immutable/);
    } finally {
      await admin.end();
    }
  });

  // ==========================================================================
  // #7 Duplicate STORNO blocked; deleted DRAFT STORNO does NOT block real STORNO!
  // ==========================================================================
  it('#7 Duplicate STORNO is blocked, while a deleted DRAFT STORNO never blocks a real STORNO', async () => {
    const fp5 = liveTenant.periods2025[5]!;

    // 1. Post original JE
    const origJeId = await withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, async (c) => {
      const { jeId } = await createDraftJE(c, {
        tenantId: liveTenant.tenantId,
        fyId: liveTenant.fy2025Id,
        fpId: fp5,
        postingDate: '2025-05-05',
        createdBy: liveTenant.ownerId,
        lines: [
          { accountId: liveTenant.accounts.cash, side: 'DEBIT', amount: 8000n },
          { accountId: liveTenant.accounts.revenue, side: 'CREDIT', amount: 8000n },
        ],
      });
      await c.query(`SELECT ledger.post_entry($1, $2, $3)`, [liveTenant.tenantId, jeId, liveTenant.ownerId]);
      return jeId;
    });

    // 2. Create a DRAFT STORNO and DELETE it (Draft DoS protection check!)
    await withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, async (c) => {
      const { jeId: draftStornoId } = await createDraftJE(c, {
        tenantId: liveTenant.tenantId,
        fyId: liveTenant.fy2025Id,
        fpId: fp5,
        postingDate: '2025-05-06',
        createdBy: liveTenant.ownerId,
        signMode: 'NEGATIVE',
        entryMode: 'STORNO',
        reversesEntryId: origJeId,
        lines: [
          { accountId: liveTenant.accounts.cash, side: 'DEBIT', amount: -8000n },
          { accountId: liveTenant.accounts.revenue, side: 'CREDIT', amount: -8000n },
        ],
      });
      await c.query(`DELETE FROM ledger.journal_lines WHERE journal_entry_id = $1`, [draftStornoId]);
      await c.query(`DELETE FROM ledger.journal_entries WHERE id = $1`, [draftStornoId]);
    });

    // 3. Real STORNO succeeds cleanly!
    await withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, async (c) => {
      const r = await c.query<{ storno_je_id: string; storno_entry_no: string }>(
        `SELECT * FROM ledger.reverse_journal_entry($1, $2, $3, '2025-05-07', $4)`,
        [liveTenant.tenantId, origJeId, fp5, liveTenant.ownerId]
      );
      expect(r.rows[0]!.storno_je_id).toBeTruthy();
    });

    // 4. Second STORNO on same origJeId -> BLOCKED!
    await expect(
      withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, (c) =>
        c.query(`SELECT * FROM ledger.reverse_journal_entry($1, $2, $3, '2025-05-08', $4)`, [
          liveTenant.tenantId,
          origJeId,
          fp5,
          liveTenant.ownerId,
        ])
      )
    ).rejects.toThrow(/DUPLICATE_STORNO|uq_je_reverses_entry_posted/);
  });

  // ==========================================================================
  // #8 Mixed signs / zero base_amount_agorot / opposite FX sign -> BLOCKED
  // ==========================================================================
  it('#8 Mixed sign lines, zero base amount, and opposite FX sign are all blocked', async () => {
    const fp5 = liveTenant.periods2025[5]!;

    // 8a. base_amount_agorot = 0 -> CHECK constraint blocks
    await expect(
      withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, (c) =>
        createDraftJE(c, {
          tenantId: liveTenant.tenantId,
          fyId: liveTenant.fy2025Id,
          fpId: fp5,
          postingDate: '2025-05-10',
          createdBy: liveTenant.ownerId,
          lines: [
            { accountId: liveTenant.accounts.cash, side: 'DEBIT', amount: 0n },
            { accountId: liveTenant.accounts.revenue, side: 'CREDIT', amount: 0n },
          ],
        })
      )
    ).rejects.toThrow(/check constraint/i);

    // 8b. Mixed positive & negative lines in same JE -> post_entry blocks
    await expect(
      withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, async (c) => {
        const { jeId } = await createDraftJE(c, {
          tenantId: liveTenant.tenantId,
          fyId: liveTenant.fy2025Id,
          fpId: fp5,
          postingDate: '2025-05-10',
          createdBy: liveTenant.ownerId,
          signMode: 'POSITIVE',
          lines: [
            { accountId: liveTenant.accounts.cash, side: 'DEBIT', amount: 5000n },
            { accountId: liveTenant.accounts.cash, side: 'DEBIT', amount: -5000n },
          ],
        });
        await c.query(`SELECT ledger.post_entry($1, $2, $3)`, [liveTenant.tenantId, jeId, liveTenant.ownerId]);
      })
    ).rejects.toThrow(/SIGN_MODE_VIOLATION/);

    // 8c. Opposite FX sign (base +37000, fx -10000 USD) -> CHECK constraint blocks
    await expect(
      withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, (c) =>
        createDraftJE(c, {
          tenantId: liveTenant.tenantId,
          fyId: liveTenant.fy2025Id,
          fpId: fp5,
          postingDate: '2025-05-10',
          createdBy: liveTenant.ownerId,
          lines: [
            {
              accountId: liveTenant.accounts.cash,
              side: 'DEBIT',
              amount: 37000n,
              fxCurrency: 'USD',
              fxAmount: -10000n,
              fxRateMicros: 3700000n,
            },
            { accountId: liveTenant.accounts.revenue, side: 'CREDIT', amount: 37000n },
          ],
        })
      )
    ).rejects.toThrow(/check constraint/i);
  });

  // ==========================================================================
  // #9 Cross-Tenant FK Injection (Tenant A inserts line referencing Tenant B's account_id) -> BLOCKED
  // ==========================================================================
  it('#9 Cross-tenant FK injection is blocked by composite FK (tenant_id, account_id)', async () => {
    await expect(
      withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, (c) =>
        createDraftJE(c, {
          tenantId: liveTenant.tenantId,
          fyId: liveTenant.fy2025Id,
          fpId: liveTenant.periods2025[5]!,
          postingDate: '2025-05-12',
          createdBy: liveTenant.ownerId,
          lines: [
            { accountId: sandboxTenant.accounts.cash, side: 'DEBIT', amount: 1000n }, // <-- Tenant B's account_id!
            { accountId: liveTenant.accounts.revenue, side: 'CREDIT', amount: 1000n },
          ],
        })
      )
    ).rejects.toThrow(/foreign key constraint/i);
  });

  // ==========================================================================
  // #10 Cross-Tenant View Isolation & Empty app.tenant_id -> 0 rows, zero crashes
  // ==========================================================================
  it('#10 v_trial_balance & v_open_items isolate tenants strictly and return 0 rows on empty app.tenant_id', async () => {
    // Tenant B sees 0 of Tenant A's data (and none of Tenant A's account_ids)
    await withRoleTx(TEST_DB, 'il_erp_tier1_ro', sandboxTenant.tenantId, async (c) => {
      const tb = await c.query(`SELECT * FROM ledger.v_trial_balance('2025-01-01', '2025-12-31', false)`);
      expect(tb.rows.every((r) => r.tenant_id === sandboxTenant.tenantId)).toBe(true);
      expect(tb.rows.some((r) => r.tenant_id === liveTenant.tenantId)).toBe(false);

      const oi = await c.query(`SELECT * FROM ledger.v_open_items`);
      expect(oi.rows.length).toBe(0);
    });

    // Empty string app.tenant_id = '' -> 0 rows, ZERO UUID cast crash!
    await withRoleTx(TEST_DB, 'il_erp_tier1_ro', '', async (c) => {
      const tb = await c.query(`SELECT * FROM ledger.v_trial_balance('2025-01-01', '2025-12-31', false)`);
      expect(tb.rows.length).toBe(0);

      const oi = await c.query(`SELECT * FROM ledger.v_open_items`);
      expect(oi.rows.length).toBe(0);

      const je = await c.query(`SELECT * FROM ledger.journal_entries`);
      expect(je.rows.length).toBe(0);
    });
  });

  // ==========================================================================
  // #11 SANDBOX key -> LIVE POST blocked & statutory_exports on SANDBOX blocked
  // ==========================================================================
  it('#11 SANDBOX API key cannot POST to LIVE tenant and SANDBOX cannot emit statutory_exports', async () => {
    // 11a. Passing sandboxTenant's API key to post_entry on liveTenant -> BLOCKED!
    await expect(
      withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, async (c) => {
        const { jeId } = await createDraftJE(c, {
          tenantId: liveTenant.tenantId,
          fyId: liveTenant.fy2025Id,
          fpId: liveTenant.periods2025[5]!,
          postingDate: '2025-05-14',
          createdBy: liveTenant.ownerId,
          lines: [
            { accountId: liveTenant.accounts.cash, side: 'DEBIT', amount: 1000n },
            { accountId: liveTenant.accounts.revenue, side: 'CREDIT', amount: 1000n },
          ],
        });
        await c.query(`SELECT ledger.post_entry($1, $2, $3, $4)`, [
          liveTenant.tenantId,
          jeId,
          liveTenant.ownerId,
          sandboxTenant.apiKeyTier3Id, // <-- SANDBOX key!
        ]);
      })
    ).rejects.toThrow(/SANDBOX_OR_TENANT_KEY_MISMATCH/);

    // 11b. Creating a SANDBOX-tagged api_key directly on LIVE tenant -> blocked by composite FK (tenant_id, environment)!
    await expect(
      withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, (c) =>
        c.query(
          `INSERT INTO ledger.api_keys (tenant_id, environment, actor_user_id, tier, key_prefix, key_hash)
           VALUES ($1, 'SANDBOX', $2, 'TIER3_POST', 'sk_test_bad', $3)`,
          [liveTenant.tenantId, liveTenant.ownerId, crypto.randomBytes(32)]
        )
      )
    ).rejects.toThrow(/foreign key constraint/i);

    // 11c. Recording statutory_export on SANDBOX tenant -> BLOCKED!
    await expect(
      withRoleTx(TEST_DB, 'il_erp_tier3_post', sandboxTenant.tenantId, (c) =>
        c.query(
          `SELECT ledger.record_statutory_export($1, 'OPEN_FORMAT_131', '123456789012345', '05151030', 'C:\\OPENFRMT\\51000002.25\\05151030', '2025-01-01', '2025-05-15', '{}'::jsonb, '{}'::jsonb, '{}'::jsonb, $2)`,
          [sandboxTenant.tenantId, sandboxTenant.ownerId]
        )
      )
    ).rejects.toThrow(/STATUTORY_EXPORT_FORBIDDEN_IN_SANDBOX/);
  });

  // ==========================================================================
  // #12 Second LIVE tenant in V1 -> BLOCKED by uq_v1_single_live_tenant
  // ==========================================================================
  it('#12 Creating a second LIVE tenant in V1 is physically blocked by unique index', async () => {
    const admin = new Client({ connectionString: adminDbUrl(TEST_DB) });
    await admin.connect();
    try {
      await expect(
        admin.query(
          `INSERT INTO ledger.tenants (environment, vat_id, company_reg_id, legal_name)
           VALUES ('LIVE', '510000037', '510000037', 'חברה חיה שנייה אסורה')`
        )
      ).rejects.toThrow(/uq_v1_single_live_tenant/);
    } finally {
      await admin.end();
    }
  });

  // ==========================================================================
  // #13 PG Role Enforcement: TIER2_DRAFT & CPA_AUDITOR blocked from post_entry()
  // ==========================================================================
  it('#13 TIER2_DRAFT and CPA_AUDITOR are blocked from post_entry() & status mutation at PG Role level', async () => {
    // 13a. TIER2_DRAFT can author a DRAFT, CANNOT UPDATE status='POSTED', and CANNOT call post_entry()!
    const draftId = await withRoleTx(TEST_DB, 'il_erp_tier2_draft', liveTenant.tenantId, async (c) => {
      const { jeId } = await createDraftJE(c, {
        tenantId: liveTenant.tenantId,
        fyId: liveTenant.fy2025Id,
        fpId: liveTenant.periods2025[5]!,
        postingDate: '2025-05-15',
        createdBy: liveTenant.operatorId,
        lines: [
          { accountId: liveTenant.accounts.cash, side: 'DEBIT', amount: 3000n },
          { accountId: liveTenant.accounts.revenue, side: 'CREDIT', amount: 3000n },
        ],
      });
      return jeId;
    });

    await expect(
      withRoleTx(TEST_DB, 'il_erp_tier2_draft', liveTenant.tenantId, (c) =>
        c.query(`UPDATE ledger.journal_entries SET status = 'POSTED' WHERE id = $1`, [draftId])
      )
    ).rejects.toThrow(/permission denied/i);

    await expect(
      withRoleTx(TEST_DB, 'il_erp_tier2_draft', liveTenant.tenantId, (c) =>
        c.query(`SELECT ledger.post_entry($1, $2, $3)`, [liveTenant.tenantId, draftId, liveTenant.operatorId])
      )
    ).rejects.toThrow(/permission denied/i);

    // 13b. CPA_AUDITOR CANNOT call post_entry(), CANNOT insert into regular month 5, CAN insert Period 13 ADJUSTING draft!
    await expect(
      withRoleTx(TEST_DB, 'il_erp_cpa_auditor', liveTenant.tenantId, (c) =>
        c.query(`SELECT ledger.post_entry($1, $2, $3)`, [liveTenant.tenantId, draftId, liveTenant.cpaId])
      )
    ).rejects.toThrow(/permission denied/i);

    await expect(
      withRoleTx(TEST_DB, 'il_erp_cpa_auditor', liveTenant.tenantId, (c) =>
        createDraftJE(c, {
          tenantId: liveTenant.tenantId,
          fyId: liveTenant.fy2025Id,
          fpId: liveTenant.periods2025[5]!, // regular month -> forbidden for CPA!
          postingDate: '2025-05-15',
          createdBy: liveTenant.cpaId,
          entryMode: 'ADJUSTING',
          lines: [
            { accountId: liveTenant.accounts.expense, side: 'DEBIT', amount: 1000n },
            { accountId: liveTenant.accounts.accruedLiab, side: 'CREDIT', amount: 1000n },
          ],
        })
      )
    ).rejects.toThrow(/row-level security policy/i);

    // 13c. Verify PUBLIC has ZERO EXECUTE privileges on ANY mutating il_erp_guard function!
    await withRoleTx(TEST_DB, 'il_erp_tier1_ro', liveTenant.tenantId, async (c) => {
      const pubCheck = await c.query<{ proname: string }>(
        `SELECT p.proname
           FROM pg_proc p
           JOIN pg_namespace n ON n.oid = p.pronamespace
           JOIN pg_roles r ON r.oid = p.proowner
          WHERE n.nspname = 'ledger'
            AND r.rolname = 'il_erp_guard'
            AND has_function_privilege('public', p.oid, 'EXECUTE')`
      );
      expect(pubCheck.rows).toEqual([]);
    });

    // Period 13 ADJUSTING draft by CPA_AUDITOR succeeds!
    await withRoleTx(TEST_DB, 'il_erp_cpa_auditor', liveTenant.tenantId, async (c) => {
      const { jeId } = await createDraftJE(c, {
        tenantId: liveTenant.tenantId,
        fyId: liveTenant.fy2025Id,
        fpId: liveTenant.periods2025[13]!,
        postingDate: '2025-12-31',
        createdBy: liveTenant.cpaId,
        entryMode: 'ADJUSTING',
        lines: [
          { accountId: liveTenant.accounts.expense, side: 'DEBIT', amount: 1000n },
          { accountId: liveTenant.accounts.accruedLiab, side: 'CREDIT', amount: 1000n },
        ],
      });
      // Clean up draft so test #21 starts with clean P&L numbers
      await c.query(`DELETE FROM ledger.journal_lines WHERE journal_entry_id = $1`, [jeId]);
      await c.query(`DELETE FROM ledger.journal_entries WHERE id = $1`, [jeId]);
    });
  });

  // ==========================================================================
  // #14 2-Session READ COMMITTED Parallel Race on reconciliation_lines (600 + 600 on 1000)
  // ==========================================================================
  it('#14 Two concurrent READ COMMITTED sessions allocating 600+600 on a 1,000 line: second is blocked', async () => {
    const fp6 = liveTenant.periods2025[6]!;
    // Create 1 invoice line (DEBIT +100,000) and 2 receipt lines (CREDIT 60,000 each) on arCustomer
    const { invLineId, recLine1, recLine2 } = await withRoleTx(
      TEST_DB,
      'il_erp_tier3_post',
      liveTenant.tenantId,
      async (c) => {
        const inv = await createDraftJE(c, {
          tenantId: liveTenant.tenantId,
          fyId: liveTenant.fy2025Id,
          fpId: fp6,
          postingDate: '2025-06-01',
          createdBy: liveTenant.ownerId,
          lines: [
            { accountId: liveTenant.accounts.arCustomer, side: 'DEBIT', amount: 100000n },
            { accountId: liveTenant.accounts.revenue, side: 'CREDIT', amount: 100000n },
          ],
        });
        await c.query(`SELECT ledger.post_entry($1, $2, $3)`, [liveTenant.tenantId, inv.jeId, liveTenant.ownerId]);

        const r1 = await createDraftJE(c, {
          tenantId: liveTenant.tenantId,
          fyId: liveTenant.fy2025Id,
          fpId: fp6,
          postingDate: '2025-06-02',
          createdBy: liveTenant.ownerId,
          lines: [
            { accountId: liveTenant.accounts.bank, side: 'DEBIT', amount: 60000n },
            { accountId: liveTenant.accounts.arCustomer, side: 'CREDIT', amount: 60000n },
          ],
        });
        await c.query(`SELECT ledger.post_entry($1, $2, $3)`, [liveTenant.tenantId, r1.jeId, liveTenant.ownerId]);

        const r2 = await createDraftJE(c, {
          tenantId: liveTenant.tenantId,
          fyId: liveTenant.fy2025Id,
          fpId: fp6,
          postingDate: '2025-06-03',
          createdBy: liveTenant.ownerId,
          lines: [
            { accountId: liveTenant.accounts.bank, side: 'DEBIT', amount: 60000n },
            { accountId: liveTenant.accounts.arCustomer, side: 'CREDIT', amount: 60000n },
          ],
        });
        await c.query(`SELECT ledger.post_entry($1, $2, $3)`, [liveTenant.tenantId, r2.jeId, liveTenant.ownerId]);

        return { invLineId: inv.lineIds[0]!, recLine1: r1.lineIds[1]!, recLine2: r2.lineIds[1]! };
      }
    );

    const connA = new Client({ connectionString: directSqlDbUrl(TEST_DB) });
    const connB = new Client({ connectionString: directSqlDbUrl(TEST_DB) });
    await Promise.all([connA.connect(), connB.connect()]);

    try {
      await connA.query('BEGIN ISOLATION LEVEL READ COMMITTED');
      await connA.query('SET LOCAL ROLE il_erp_tier3_post');
      await connA.query(`SELECT set_config('app.tenant_id', $1, true)`, [liveTenant.tenantId]);
      await connA.query(`SELECT * FROM ledger.create_reconciliation($1, $2, '2025-06-05', $3::jsonb, $4)`, [
        liveTenant.tenantId,
        liveTenant.accounts.arCustomer,
        JSON.stringify([
          { journal_line_id: invLineId, allocated_signed_agorot: 60000 },
          { journal_line_id: recLine1, allocated_signed_agorot: -60000 },
        ]),
        liveTenant.ownerId,
      ]);

      // Launch Session B concurrently while Session A holds FOR UPDATE on invLineId!
      const bPromise = (async () => {
        await connB.query('BEGIN ISOLATION LEVEL READ COMMITTED');
        await connB.query('SET LOCAL ROLE il_erp_tier3_post');
        await connB.query(`SELECT set_config('app.tenant_id', $1, true)`, [liveTenant.tenantId]);
        try {
          await connB.query(`SELECT * FROM ledger.create_reconciliation($1, $2, '2025-06-05', $3::jsonb, $4)`, [
            liveTenant.tenantId,
            liveTenant.accounts.arCustomer,
            JSON.stringify([
              { journal_line_id: invLineId, allocated_signed_agorot: 60000 },
              { journal_line_id: recLine2, allocated_signed_agorot: -60000 },
            ]),
            liveTenant.ownerId,
          ]);
          await connB.query('COMMIT');
        } catch (e) {
          await connB.query('ROLLBACK').catch(() => {});
          throw e;
        }
      })();

      await sleep(120);
      await connA.query('COMMIT');

      await expect(bPromise).rejects.toThrow(/OVER_ALLOCATION/);
    } finally {
      await Promise.all([connA.end(), connB.end()]);
    }
  });

  // ==========================================================================
  // #15 Red Storno Reconciliation (DEBIT +11800 vs DEBIT -11800) zeroes v_open_items
  // ==========================================================================
  it('#15 Red Storno reconciliation (DEBIT +11800 vs DEBIT -11800) succeeds and zeroes v_open_items', async () => {
    const fp6 = liveTenant.periods2025[6]!;
    await withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, async (c) => {
      const orig = await createDraftJE(c, {
        tenantId: liveTenant.tenantId,
        fyId: liveTenant.fy2025Id,
        fpId: fp6,
        postingDate: '2025-06-10',
        createdBy: liveTenant.ownerId,
        lines: [
          { accountId: liveTenant.accounts.arCustomer, side: 'DEBIT', amount: 11800n },
          { accountId: liveTenant.accounts.revenue, side: 'CREDIT', amount: 11800n },
        ],
      });
      await c.query(`SELECT ledger.post_entry($1, $2, $3)`, [liveTenant.tenantId, orig.jeId, liveTenant.ownerId]);

      const stornoRes = await c.query<{ storno_je_id: string }>(
        `SELECT * FROM ledger.reverse_journal_entry($1, $2, $3, '2025-06-11', $4)`,
        [liveTenant.tenantId, orig.jeId, fp6, liveTenant.ownerId]
      );
      const stornoLineRes = await c.query<{ id: string }>(
        `SELECT id FROM ledger.journal_lines WHERE journal_entry_id = $1 AND account_id = $2`,
        [stornoRes.rows[0]!.storno_je_id, liveTenant.accounts.arCustomer]
      );
      const stornoArLineId = stornoLineRes.rows[0]!.id;

      // Reconcile DEBIT +11800 against DEBIT -11800!
      const reconRes = await c.query<{ reconciliation_id: string; recon_no: string }>(
        `SELECT * FROM ledger.create_reconciliation($1, $2, '2025-06-12', $3::jsonb, $4)`,
        [
          liveTenant.tenantId,
          liveTenant.accounts.arCustomer,
          JSON.stringify([
            { journal_line_id: orig.lineIds[0]!, allocated_signed_agorot: 11800 },
            { journal_line_id: stornoArLineId, allocated_signed_agorot: -11800 },
          ]),
          liveTenant.ownerId,
        ]
      );
      expect(Number(reconRes.rows[0]!.recon_no)).toBeGreaterThan(0);

      // Verify BOTH lines have 0 open balance in v_open_items!
      const openCheck = await c.query(
        `SELECT * FROM ledger.v_open_items WHERE journal_line_id = ANY($1::uuid[])`,
        [[orig.lineIds[0]!, stornoArLineId]]
      );
      expect(openCheck.rows.length).toBe(0);
    });
  });

  // ==========================================================================
  // #16 Cancel Reconciliation with contra_entry_id: blocked without STORNO, atomic with STORNO
  // ==========================================================================
  it('#16 Cancelling reconciliation with contra_entry_id requires atomic STORNO and leaves zero residual in RECON_ADJ', async () => {
    const fp6 = liveTenant.periods2025[6]!;

    const { reconId, contraJeId } = await withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, async (c) => {
      // Invoice 100.05, Receipt 100.00, Reconciliation Adj (6220) 0.05
      const inv = await createDraftJE(c, {
        tenantId: liveTenant.tenantId,
        fyId: liveTenant.fy2025Id,
        fpId: fp6,
        postingDate: '2025-06-15',
        createdBy: liveTenant.ownerId,
        lines: [
          { accountId: liveTenant.accounts.arCustomer, side: 'DEBIT', amount: 10005n },
          { accountId: liveTenant.accounts.revenue, side: 'CREDIT', amount: 10005n },
        ],
      });
      await c.query(`SELECT ledger.post_entry($1, $2, $3)`, [liveTenant.tenantId, inv.jeId, liveTenant.ownerId]);

      const rec = await createDraftJE(c, {
        tenantId: liveTenant.tenantId,
        fyId: liveTenant.fy2025Id,
        fpId: fp6,
        postingDate: '2025-06-15',
        createdBy: liveTenant.ownerId,
        lines: [
          { accountId: liveTenant.accounts.bank, side: 'DEBIT', amount: 10000n },
          { accountId: liveTenant.accounts.arCustomer, side: 'CREDIT', amount: 10000n },
        ],
      });
      await c.query(`SELECT ledger.post_entry($1, $2, $3)`, [liveTenant.tenantId, rec.jeId, liveTenant.ownerId]);

      const adj = await createDraftJE(c, {
        tenantId: liveTenant.tenantId,
        fyId: liveTenant.fy2025Id,
        fpId: fp6,
        postingDate: '2025-06-15',
        createdBy: liveTenant.ownerId,
        entryMode: 'RECON_ADJ',
        lines: [
          { accountId: liveTenant.accounts.reconAdj, side: 'DEBIT', amount: 5n },
          { accountId: liveTenant.accounts.arCustomer, side: 'CREDIT', amount: 5n },
        ],
      });
      await c.query(`SELECT ledger.post_entry($1, $2, $3)`, [liveTenant.tenantId, adj.jeId, liveTenant.ownerId]);

      const r = await c.query<{ reconciliation_id: string }>(
        `SELECT * FROM ledger.create_reconciliation($1, $2, '2025-06-15', $3::jsonb, $4, $5)`,
        [
          liveTenant.tenantId,
          liveTenant.accounts.arCustomer,
          JSON.stringify([
            { journal_line_id: inv.lineIds[0]!, allocated_signed_agorot: 10005 },
            { journal_line_id: rec.lineIds[1]!, allocated_signed_agorot: -10000 },
            { journal_line_id: adj.lineIds[1]!, allocated_signed_agorot: -5 },
          ]),
          liveTenant.ownerId,
          adj.jeId,
        ]
      );
      return { reconId: r.rows[0]!.reconciliation_id, contraJeId: adj.jeId };
    });

    // 16a. Attempt to cancel WITHOUT reversal period/date -> BLOCKED!
    await expect(
      withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, (c) =>
        c.query(`SELECT ledger.cancel_reconciliation($1, $2, $3)`, [
          liveTenant.tenantId,
          reconId,
          liveTenant.ownerId,
        ])
      )
    ).rejects.toThrow(/CONTRA_REVERSAL_REQUIRED/);

    // 16b. Atomic cancel WITH reversal period/date -> SUCCEEDS & zeroes RECON_ADJ (6220)!
    await withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, async (c) => {
      const res = await c.query<{ rev_je_id: string }>(
        `SELECT ledger.cancel_reconciliation($1, $2, $3, $4, '2025-06-16') AS rev_je_id`,
        [liveTenant.tenantId, reconId, liveTenant.ownerId, fp6]
      );
      expect(res.rows[0]!.rev_je_id).toBeTruthy();

      const reconRow = await c.query<{ status: string; contra_reversal_entry_id: string }>(
        `SELECT status, contra_reversal_entry_id FROM ledger.reconciliations WHERE id = $1`,
        [reconId]
      );
      expect(reconRow.rows[0]!.status).toBe('CANCELLED');
      expect(reconRow.rows[0]!.contra_reversal_entry_id).toBe(res.rows[0]!.rev_je_id);

      // Verify STORNO links back to contraJeId and RECON_ADJ net balance is 0!
      const stornoRow = await c.query<{ reverses_entry_id: string; status: string }>(
        `SELECT reverses_entry_id, status FROM ledger.journal_entries WHERE id = $1`,
        [res.rows[0]!.rev_je_id]
      );
      expect(stornoRow.rows[0]!.reverses_entry_id).toBe(contraJeId);
      expect(stornoRow.rows[0]!.status).toBe('POSTED');

      const tbAdj = await c.query<{ closing_balance_agorot: string }>(
        `SELECT closing_balance_agorot FROM ledger.v_trial_balance('2025-01-01', '2025-12-31', false) WHERE account_id = $1`,
        [liveTenant.accounts.reconAdj]
      );
      expect(BigInt(tbAdj.rows[0]!.closing_balance_agorot)).toBe(0n);
    });
  });

  // ==========================================================================
  // #17 10-Connection Parallel Race on audit_events -> Linear Unbroken Hash Chain
  // ==========================================================================
  it('#17 10 concurrent transactions appending to audit_events produce a strictly linear unbroken hash chain', async () => {
    const fp7 = liveTenant.periods2025[7]!;

    const tasks = Array.from({ length: 10 }, (_, idx) =>
      withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, async (c) => {
        const { jeId } = await createDraftJE(c, {
          tenantId: liveTenant.tenantId,
          fyId: liveTenant.fy2025Id,
          fpId: fp7,
          postingDate: '2025-07-10',
          createdBy: liveTenant.ownerId,
          description: `Parallel audit race #${idx + 1}`,
          lines: [
            { accountId: liveTenant.accounts.cash, side: 'DEBIT', amount: BigInt(1000 + idx) },
            { accountId: liveTenant.accounts.revenue, side: 'CREDIT', amount: BigInt(1000 + idx) },
          ],
        });
        const r = await c.query<{ entry_no: string }>(`SELECT ledger.post_entry($1, $2, $3) AS entry_no`, [
          liveTenant.tenantId,
          jeId,
          liveTenant.ownerId,
        ]);
        return Number(r.rows[0]!.entry_no);
      })
    );

    const entryNos = await Promise.all(tasks);
    expect(new Set(entryNos).size).toBe(10);

    // Verify full tenant audit_events chain is strictly contiguous 1..N with prev_hash[i] === event_hash[i-1]!
    await withRoleTx(TEST_DB, 'il_erp_tier1_ro', liveTenant.tenantId, async (c) => {
      const evs = await c.query<{
        event_seq: string;
        prev_hash: Buffer;
        event_hash: Buffer;
      }>(`SELECT event_seq, prev_hash, event_hash FROM ledger.audit_events ORDER BY event_seq ASC`);

      const head = await c.query<{ last_seq: string; last_hash: Buffer }>(
        `SELECT last_seq, last_hash FROM ledger.audit_chain_heads WHERE tenant_id = $1`,
        [liveTenant.tenantId]
      );

      expect(evs.rows.length).toBeGreaterThanOrEqual(10);
      expect(Number(head.rows[0]!.last_seq)).toBe(evs.rows.length);

      let expectedPrev: Buffer = Buffer.alloc(32, 0);
      for (let i = 0; i < evs.rows.length; i++) {
        const row = evs.rows[i]!;
        expect(Number(row.event_seq)).toBe(i + 1);
        expect(row.prev_hash.equals(expectedPrev)).toBe(true);
        expectedPrev = row.event_hash;
      }
      expect(head.rows[0]!.last_hash.equals(expectedPrev)).toBe(true);
    });
  });

  // ==========================================================================
  // #18 2-Connection Parallel Race on idempotency_keys -> Single JE Created!
  // ==========================================================================
  it('#18 Two simultaneous retries with identical idempotency key create exactly 1 JE', async () => {
    const fp7 = liveTenant.periods2025[7]!;
    const idemKey = `idem-race-${crypto.randomUUID()}`;
    const reqHash = crypto.createHash('sha256').update('{"amount":7777}').digest();

    const executeIdempotentPost = async (delayBeforeCompleteMs: number) => {
      return withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, async (c) => {
        const claim = await c.query<{
          acquired: boolean;
          existing_status: string;
          existing_result_id: string | null;
        }>(`SELECT * FROM ledger.claim_idempotency_key($1, $2, $3, $4)`, [
          liveTenant.tenantId,
          liveTenant.apiKeyTier3Id,
          idemKey,
          reqHash,
        ]);

        const row = claim.rows[0]!;
        if (!row.acquired) {
          return { acquired: false, jeId: row.existing_result_id! };
        }

        if (delayBeforeCompleteMs > 0) {
          await sleep(delayBeforeCompleteMs);
        }

        const { jeId } = await createDraftJE(c, {
          tenantId: liveTenant.tenantId,
          fyId: liveTenant.fy2025Id,
          fpId: fp7,
          postingDate: '2025-07-15',
          createdBy: liveTenant.ownerId,
          description: 'Idempotent race test',
          lines: [
            { accountId: liveTenant.accounts.cash, side: 'DEBIT', amount: 7777n },
            { accountId: liveTenant.accounts.revenue, side: 'CREDIT', amount: 7777n },
          ],
        });
        await c.query(`SELECT ledger.post_entry($1, $2, $3, $4)`, [
          liveTenant.tenantId,
          jeId,
          liveTenant.ownerId,
          liveTenant.apiKeyTier3Id,
        ]);
        await c.query(`SELECT ledger.complete_idempotency_key($1, $2, $3, $4, $5::jsonb)`, [
          liveTenant.tenantId,
          liveTenant.apiKeyTier3Id,
          idemKey,
          jeId,
          JSON.stringify({ je_id: jeId }),
        ]);
        return { acquired: true, jeId };
      });
    };

    const [resA, resB] = await Promise.all([executeIdempotentPost(150), executeIdempotentPost(0)]);
    expect([resA.acquired, resB.acquired].filter(Boolean).length).toBe(1);
    expect(resA.jeId).toBe(resB.jeId);

    // Reusing same idemKey with DIFFERENT request_hash -> conflict error!
    await expect(
      withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, (c) =>
        c.query(`SELECT * FROM ledger.claim_idempotency_key($1, $2, $3, $4)`, [
          liveTenant.tenantId,
          liveTenant.apiKeyTier3Id,
          idemKey,
          crypto.createHash('sha256').update('{"amount":9999}').digest(),
        ])
      )
    ).rejects.toThrow(/IDEMPOTENCY_HASH_CONFLICT/);
  });

  // ==========================================================================
  // #19 Regulation 18 Rational 2/3 Exact Integer Math + 100% Net Base in PCN874
  // ==========================================================================
  it('#19 Regulation 18 rational 2/3 arithmetic is exact (zero 6667 bps drift) and enforces 0-agorot GL reconciliation', async () => {
    await withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, async (c) => {
      const vectors: Array<[bigint, bigint]> = [
        [18000n, 12000n],     // 180.00 -> 120.00 exact (not 120.01!)
        [1800000n, 1200000n], // 18,000.00 -> 12,000.00 exact!
        [10001n, 6667n],      // 100.01 -> 66.67
        [33333n, 22222n],     // 333.33 -> 222.22
        [-18000n, -12000n],   // symmetric credit note
      ];
      for (const [vatTotal, expectedDeduct] of vectors) {
        const r = await c.query<{ d: string }>(
          `SELECT ledger.calc_reg18_deductible_vat($1::bigint, 2::smallint, 3::smallint) AS d`,
          [vatTotal.toString()]
        );
        expect(BigInt(r.rows[0]!.d)).toBe(expectedDeduct);
      }

      // Full vehicle expense JE: 1,000.00 net + 180.00 VAT @ 2/3 -> 1,060.00 expense, 120.00 VAT input, 1,180.00 supplier
      // journal_vat_facts stores base_agorot = 100000 (100% net!), vat_deductible = 12000, vat_non_deductible = 6000!
      const fp8 = liveTenant.periods2025[8]!;
      const created = await createDraftJE(c, {
        tenantId: liveTenant.tenantId,
        fyId: liveTenant.fy2025Id,
        fpId: fp8,
        postingDate: '2025-08-10',
        createdBy: liveTenant.ownerId,
        entryMode: 'SUPPLIER_INVOICE',
        lines: [
          { accountId: liveTenant.accounts.vehicleExpense, side: 'DEBIT', amount: 106000n },
          { accountId: liveTenant.accounts.vatInputOther, side: 'DEBIT', amount: 12000n },
          { accountId: liveTenant.accounts.apSupplier, side: 'CREDIT', amount: 118000n },
        ],
      });

      await c.query(
        `INSERT INTO ledger.journal_vat_facts (
           tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
           pcn874_tx_type, input_category, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
           base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
           rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot
         ) VALUES ($1,$2,$3,$4,$5,'T','OTHER','510000037','2025-08-10','2025-08-10','CAR-9001',100000,18000,12000,6000,1800,2,3)`,
        [
          liveTenant.tenantId,
          created.jeId,
          created.lineIds[1],
          fp8,
          liveTenant.vatRules.input18Reg18TwoThirds,
        ]
      );

      const postRes = await c.query<{ entry_no: string }>(`SELECT ledger.post_entry($1, $2, $3) AS entry_no`, [
        liveTenant.tenantId,
        created.jeId,
        liveTenant.ownerId,
      ]);
      expect(Number(postRes.rows[0]!.entry_no)).toBeGreaterThan(0);

      // Verify 100% net base stored intact
      const vf = await c.query<{ base_agorot: string; vat_deductible_agorot: string }>(
        `SELECT base_agorot, vat_deductible_agorot FROM ledger.journal_vat_facts WHERE journal_entry_id = $1`,
        [created.jeId]
      );
      expect(BigInt(vf.rows[0]!.base_agorot)).toBe(100000n);
      expect(BigInt(vf.rows[0]!.vat_deductible_agorot)).toBe(12000n);
    });

    // Tampered 12001 (6667 bps bug) -> REJECTED by post_entry!
    await expect(
      withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, async (c) => {
        const fp8 = liveTenant.periods2025[8]!;
        const bad = await createDraftJE(c, {
          tenantId: liveTenant.tenantId,
          fyId: liveTenant.fy2025Id,
          fpId: fp8,
          postingDate: '2025-08-11',
          createdBy: liveTenant.ownerId,
          lines: [
            { accountId: liveTenant.accounts.vehicleExpense, side: 'DEBIT', amount: 105999n },
            { accountId: liveTenant.accounts.vatInputOther, side: 'DEBIT', amount: 12001n },
            { accountId: liveTenant.accounts.apSupplier, side: 'CREDIT', amount: 118000n },
          ],
        });
        await c.query(
          `INSERT INTO ledger.journal_vat_facts (
             tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
             pcn874_tx_type, input_category, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
             base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
             rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot
           ) VALUES ($1,$2,$3,$4,$5,'T','OTHER','510000037','2025-08-11','2025-08-11','CAR-BAD',100000,18000,12001,5999,1800,2,3)`,
          [liveTenant.tenantId, bad.jeId, bad.lineIds[1], fp8, liveTenant.vatRules.input18Reg18TwoThirds]
        );
        await c.query(`SELECT ledger.post_entry($1, $2, $3)`, [liveTenant.tenantId, bad.jeId, liveTenant.ownerId]);
      })
    ).rejects.toThrow(/REG18_MISMATCH/);
  });

  // ==========================================================================
  // #20 JPY (minor_units=0, rate_unit=100): 10,000 JPY @ 2.45/100 = 245.00 ILS exact!
  // ==========================================================================
  it('#20 JPY conversion (10,000 JPY @ 2.45/100 = 245.00 ILS) & B100 export metadata are exact', async () => {
    const fp8 = liveTenant.periods2025[8]!;
    await withRoleTx(TEST_DB, 'il_erp_tier3_post', liveTenant.tenantId, async (c) => {
      const conv = await c.query<{ ils_agorot: string }>(
        `SELECT ledger.convert_fx_to_base(10000::bigint, 2450000::bigint, 100, 0::smallint, 2::smallint) AS ils_agorot`
      );
      expect(BigInt(conv.rows[0]!.ils_agorot)).toBe(24500n); // 245.00 ILS exact!

      const created = await createDraftJE(c, {
        tenantId: liveTenant.tenantId,
        fyId: liveTenant.fy2025Id,
        fpId: fp8,
        postingDate: '2025-08-20',
        createdBy: liveTenant.ownerId,
        lines: [
          {
            accountId: liveTenant.accounts.jpyBank,
            side: 'DEBIT',
            amount: 24500n,
            fxCurrency: 'JPY',
            fxAmount: 10000n,
            fxRateMicros: 2450000n,
          },
          { accountId: liveTenant.accounts.revenue, side: 'CREDIT', amount: 24500n },
        ],
      });
      const postRes = await c.query<{ entry_no: string }>(`SELECT ledger.post_entry($1, $2, $3) AS entry_no`, [
        liveTenant.tenantId,
        created.jeId,
        liveTenant.ownerId,
      ]);
      const entryNo = Number(postRes.rows[0]!.entry_no);

      const b100 = await c.query<{
        fx_currency_code: string;
        fx_minor_units: number;
        fx_amount_minor: string;
        base_amount_agorot: string;
      }>(
        `SELECT fx_currency_code, fx_minor_units, fx_amount_minor, base_amount_agorot
           FROM ledger.v_gl_export_b100('2025-08-01', '2025-08-31')
          WHERE entry_no = $1 AND fx_currency_code = 'JPY'`,
        [entryNo]
      );
      expect(b100.rows.length).toBe(1);
      expect(b100.rows[0]!.fx_minor_units).toBe(0);
      expect(BigInt(b100.rows[0]!.fx_amount_minor)).toBe(10000n);
      expect(BigInt(b100.rows[0]!.base_amount_agorot)).toBe(24500n);
    });
  });

  // ==========================================================================
  // #21 Year-End Close (seq 14) + CPA Period 13 Adjustment + Re-Close + Year 2
  //     Uses isolated sandboxTenant so balances are 100% crystal-clear!
  // ==========================================================================
  it('#21 Year-end close (seq 14) + CPA Period 13 adjustment + re-close + Year 2 never zeroes Y1 6111 P&L or doubles Y2 BS', async () => {
    const t = sandboxTenant;

    await withRoleTx(TEST_DB, 'il_erp_tier3_post', t.tenantId, async (c) => {
      // Y1 activity: Revenue 1,000.00 (100,000 agorot) -> Bank +100,000; Expense 300.00 (30,000) -> Bank -30,000
      // Net Bank = +70,000, Net Profit = 70,000
      const j1 = await createDraftJE(c, {
        tenantId: t.tenantId,
        fyId: t.fy2025Id,
        fpId: t.periods2025[1]!,
        postingDate: '2025-01-15',
        createdBy: t.ownerId,
        lines: [
          { accountId: t.accounts.bank, side: 'DEBIT', amount: 100000n },
          { accountId: t.accounts.revenue, side: 'CREDIT', amount: 100000n },
        ],
      });
      await c.query(`SELECT ledger.post_entry($1, $2, $3)`, [t.tenantId, j1.jeId, t.ownerId]);

      const j2 = await createDraftJE(c, {
        tenantId: t.tenantId,
        fyId: t.fy2025Id,
        fpId: t.periods2025[6]!,
        postingDate: '2025-06-15',
        createdBy: t.ownerId,
        lines: [
          { accountId: t.accounts.expense, side: 'DEBIT', amount: 30000n },
          { accountId: t.accounts.bank, side: 'CREDIT', amount: 30000n },
        ],
      });
      await c.query(`SELECT ledger.post_entry($1, $2, $3)`, [t.tenantId, j2.jeId, t.ownerId]);

      // First year-end close of 2025 -> RE = -70,000 (credit 700.00 ILS)
      const cl1 = await c.query<{ closing_je_id: string }>(`SELECT * FROM ledger.close_fiscal_year($1, $2, $3)`, [
        t.tenantId,
        t.fy2025Id,
        t.ownerId,
      ]);
      expect(cl1.rows[0]!.closing_je_id).toBeTruthy();

      // CPA Period 13 adjustment AFTER initial close (+10,000 accrued expense -> profit drops to 60,000!)
      const cpaAdj = await createDraftJE(c, {
        tenantId: t.tenantId,
        fyId: t.fy2025Id,
        fpId: t.periods2025[13]!,
        postingDate: '2025-12-31',
        createdBy: t.cpaId,
        entryMode: 'ADJUSTING',
        label: 'תיקון רו"ח',
        lines: [
          { accountId: t.accounts.expense, side: 'DEBIT', amount: 10000n },
          { accountId: t.accounts.accruedLiab, side: 'CREDIT', amount: 10000n },
        ],
      });
      await c.query(`SELECT ledger.post_entry($1, $2, $3)`, [t.tenantId, cpaAdj.jeId, t.ownerId]);

      // Re-close 2025 -> old YEAR_END_CLOSE auto-reversed, new YEAR_END_CLOSE posts 60,000 to RETAINED_EARNINGS!
      const cl2 = await c.query<{ closing_je_id: string }>(`SELECT * FROM ledger.close_fiscal_year($1, $2, $3)`, [
        t.tenantId,
        t.fy2025Id,
        t.ownerId,
      ]);
      expect(cl2.rows[0]!.closing_je_id).not.toBe(cl1.rows[0]!.closing_je_id);

      // Verify Year 1 Trial Balance (p_include_closing = false) & Form 6111: P&L is NOT zeroed!
      const f6111 = await c.query<{ form_6111_code: string; amount_agorot: string }>(
        `SELECT form_6111_code, amount_agorot FROM ledger.v_form_6111_report('2025-01-01', '2025-12-31')`
      );
      const map6111 = new Map(f6111.rows.map((r) => [r.form_6111_code, BigInt(r.amount_agorot)]));
      expect(map6111.get('1010')).toBe(100000n); // Revenue = 1,000.00 (NOT zeroed!)
      expect(map6111.get('3510')).toBe(40000n);  // Expense = 400.00 (300 + 100 CPA adj, NOT zeroed!)
      expect(map6111.get('7110')).toBe(70000n);  // Bank = 700.00

      // Verify Year 2 Trial Balance (2026-01-01..2026-12-31):
      // - P&L opening balances = 0!
      // - Retained Earnings opening balance = -60,000 (credit 600.00)!
      // - Bank opening balance = +70,000 (1x, NEVER doubled to 140,000!)
      // - Accrued Liability opening balance = -10,000 (credit 100.00)!
      const tb2026 = await c.query<{ account_id: string; opening_balance_agorot: string }>(
        `SELECT account_id, opening_balance_agorot FROM ledger.v_trial_balance('2026-01-01', '2026-12-31', false)`
      );
      const map26 = new Map(tb2026.rows.map((r) => [r.account_id, BigInt(r.opening_balance_agorot)]));
      expect(map26.get(t.accounts.revenue)).toBe(0n);
      expect(map26.get(t.accounts.expense)).toBe(0n);
      expect(map26.get(t.accounts.retainedEarnings)).toBe(-60000n);
      expect(map26.get(t.accounts.bank)).toBe(70000n);
      expect(map26.get(t.accounts.accruedLiab)).toBe(-10000n);

      // Sum of ALL Year 2 opening balances MUST equal 0!
      const sumOpen26 = tb2026.rows.reduce((acc, r) => acc + BigInt(r.opening_balance_agorot), 0n);
      expect(sumOpen26).toBe(0n);
    });
  });
});
