// WP-20 (statutory-close-and-files) PostgreSQL 16 Integration Tests.
// 100% synthetic data. Verifies:
//   - Contract: every STATUTORY_FILES_MODULE operation matches pg_proc (jsonb, il_erp_guard,
//     SECURITY DEFINER, pinned search_path, not PUBLIC, zero MCP blocklist violations).
//   - Loading Israeli business/holiday calendar via POST /v1/setup/business-calendar.
//   - Loading income-tax advance rate via POST /v1/setup/tax-advance-rates.
//   - Running POST /v1/vat/close-settlement (C-20, due day 23 adjusted by business_calendar)
//     and POST /v1/tax-advances/accrue (s.175, due day 15 adjusted by business_calendar)
//     cleanly without R3_CALENDAR_MISSING.
//   - Closing a regular fiscal period via POST /v1/fiscal-periods/:id/close (audited, and
//     refusing closure when a PENDING_SHAAM document exists in the period per migration 0930).
//   - Exporting validated PCN874 file (valid: true, 131/60/10 byte records, gl_gate: 'OK'),
//     Open Format 1.31 files (INI.TXT + BKMVDATA.TXT, valid: true, ISO-8859-8-i),
//     and structured Form 6111 annual return data + flat lines.
import { createHash, randomUUID } from 'node:crypto';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Pool } from 'pg';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { mcpToolViolations } from '../../src/layer5/mcp-blocklist.js';
import type { Operation } from '../../src/layer5/operations.js';
import { createRestServer } from '../../src/layer5/rest.js';
import { ROUTE_MODULES } from '../../src/layer5/route-modules.js';
import {
  STATUTORY_FILES_MODULE,
  STATUTORY_FILES_OPERATIONS,
} from '../../src/layer5/statutory-files-routes.js';
import { createFreshTestDatabase, dropTestDatabase } from '../ring4/db-harness.js';
import {
  admin,
  gatewayPool,
  type L5Fixture,
  seedL5Tenant,
  UA,
} from './l5-harness.js';

const DB = `il_erp_wp20_${randomUUID().slice(0, 8)}`;
const ALL_MODULES = ROUTE_MODULES.some((m) => m.name === STATUTORY_FILES_MODULE.name)
  ? ROUTE_MODULES
  : [...ROUTE_MODULES, STATUTORY_FILES_MODULE];

let A: L5Fixture;
let pool: Pool;
let server: Server;
let baseUrl = '';
let ownerKey = '';
let periodJanId = '';
let periodFebId = '';
let salesVatRuleId = '';

async function http(
  method: 'GET' | 'POST' | 'PUT',
  path: string,
  opts: { bearer?: string; idemKey?: string; body?: unknown } = {},
): Promise<{ status: number; body: Record<string, unknown>; headers: Headers }> {
  const headers: Record<string, string> = {};
  if (opts.bearer) headers['authorization'] = `Bearer ${opts.bearer}`;
  if (opts.idemKey) headers['idempotency-key'] = opts.idemKey;
  if (opts.body !== undefined) headers['content-type'] = 'application/json';
  headers['user-agent'] = UA;
  const res = await fetch(`${baseUrl}${path}`, {
    method,
    headers,
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
  const body = (await res.json()) as Record<string, unknown>;
  return { status: res.status, body, headers: res.headers };
}

describe('WP-20 — Statutory Close & File Exports', () => {
  beforeAll(async () => {
    await createFreshTestDatabase(DB);
    A = await seedL5Tenant(DB, {
      env: 'LIVE',
      vatId: '510000201',
      deductionsFileNo: '910000207',
      legalName: 'חברת סגירה סטטוטורית סינתטית בע"מ',
    });
    ownerKey = A.ownerIntegrationKey;

    await admin(DB, async (c) => {
      await c.query(`SELECT set_config('app.tenant_id', $1, false)`, [A.tenantId]);

      // Configure software_release_metadata developer_vat_id for single-entity SELF_USE_EXEMPT LIVE 1.31 export
      await c.query(`SET ROLE il_erp_owner`);
      await c.query(
        `UPDATE ledger.software_release_metadata
            SET developer_vat_id = $1
          WHERE id = true`,
        [A.tenantVatId],
      );
      await c.query(`RESET ROLE`);

      // Clear any pre-seeded Feb 2026 business_calendar rows so we genuinely prove
      // POST /v1/setup/business-calendar eliminates R3_CALENDAR_MISSING
      await c.query(
        `DELETE FROM ledger.business_calendar
          WHERE day BETWEEN DATE '2026-02-01' AND DATE '2026-02-28'`,
      );

      // Ensure required GL system roles exist for VAT settlement & tax advance accrual
      const ensureRoleAccount = async (
        systemRole: string,
        accountNo: string,
        accountName: string,
        accountClass: string,
        normalBalance: string,
        tbCode: string,
        form6111Code: string,
      ) => {
        const ex = await c.query<{ id: string }>(
          `SELECT id FROM ledger.gl_accounts WHERE tenant_id = $1 AND system_role = $2 LIMIT 1`,
          [A.tenantId, systemRole],
        );
        if (ex.rows.length > 0) return ex.rows[0]!.id;
        const ins = await c.query<{ id: string }>(
          `INSERT INTO ledger.gl_accounts (
             tenant_id, account_no, account_name, account_class, normal_side,
             trial_balance_code, trial_balance_desc, form_6111_code, system_role, is_active, allow_manual_posting
           ) VALUES ($1, $2, $3, $4, $5, $6, $3, $7, $8, true, true)
           RETURNING id`,
          [A.tenantId, accountNo, accountName, accountClass, normalBalance, tbCode, form6111Code, systemRole],
        );
        return ins.rows[0]!.id;
      };

      await ensureRoleAccount('VAT_CLEARING', '22100', 'חו"ז מע"מ לסגירה', 'LIABILITY', 'CREDIT', '2200', '8420');
      await ensureRoleAccount('VAT_ROUNDING', '79900', 'הפרשי עיגול מע"מ', 'EXPENSE', 'DEBIT', '5900', '3640');
      await ensureRoleAccount('INCOME_TAX_ADVANCES', '14100', 'מקדמות מס הכנסה', 'ASSET', 'DEBIT', '1400', '7420');
      await ensureRoleAccount('INCOME_TAX_ADVANCES_PAYABLE', '22200', 'מקדמות מס הכנסה לשלם', 'LIABILITY', 'CREDIT', '2200', '8420');

      // Ensure all existing active accounts have a Form 6111 code so Form 6111 exports cleanly with 0 unmapped
      await c.query(
        `UPDATE ledger.gl_accounts
            SET form_6111_code = CASE account_class
              WHEN 'ASSET' THEN '7310'
              WHEN 'LIABILITY' THEN '8420'
              WHEN 'EQUITY' THEN '9110'
              WHEN 'REVENUE' THEN '1010'
              WHEN 'COGS' THEN '1310'
              ELSE '3510'
            END
          WHERE tenant_id = $1 AND form_6111_code IS NULL`,
        [A.tenantId],
      );

      // Fetch 2026-01 and 2026-02 REGULAR fiscal period IDs
      const fpRes = await c.query<{ id: string; period_code: string }>(
        `SELECT id, period_code
           FROM ledger.fiscal_periods
          WHERE tenant_id = $1
            AND period_kind = 'REGULAR'
            AND period_code IN ('2026-01', '2026-02')
          ORDER BY period_code`,
        [A.tenantId],
      );
      periodJanId = fpRes.rows.find((r) => r.period_code === '2026-01')!.id;
      periodFebId = fpRes.rows.find((r) => r.period_code === '2026-02')!.id;

      const vrRes = await c.query<{ id: string }>(
        `SELECT id FROM ledger.vat_rules
          WHERE tenant_id = $1
            AND pcn874_tx_type = 'S'
            AND effective_from <= DATE '2026-01-15'
            AND (effective_to IS NULL OR effective_to >= DATE '2026-01-15')
          LIMIT 1`,
        [A.tenantId],
      );
      salesVatRuleId = vrRes.rows[0]!.id;
    });

    pool = gatewayPool(DB);
    server = createRestServer({ pool, modules: ALL_MODULES, securityDrainIntervalMs: 0 });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${addr.port}`;

    // Issue and finalize one real tax invoice (305) in 2026-01 via REST so we have
    // authentic GL entries, journal_vat_facts (pcn874_tx_type = 'S'), and C100/D110 records!
    const draftRes = await http('POST', '/v1/documents', {
      bearer: ownerKey,
      idemKey: randomUUID(),
      body: {
        doc_type: '305',
        customer_id: A.customers.b2b1,
        doc_date: '2026-01-15',
        posting_date: '2026-01-15',
        currency_code: 'ILS',
        lines: [
          {
            line_no: 1,
            description: 'ייעוץ סינתטי ינואר 2026',
            quantity_scaled4: 10_000,
            unit_price_ex_vat_micros: 1_000_000_000, // 1,000.00 ILS -> 100,000 agorot net, 18,000 agorot VAT (18%)
            vat_rule_id: salesVatRuleId,
          },
        ],
      },
    });
    expect(draftRes.status, JSON.stringify(draftRes.body)).toBe(201);
    const docId = (draftRes.body.document_id ?? draftRes.body.id) as string;

    const finRes = await http('POST', `/v1/documents/${docId}/finalize`, {
      bearer: ownerKey,
      idemKey: randomUUID(),
      body: {},
    });
    expect(finRes.status, JSON.stringify(finRes.body)).toBe(200);
  }, 240_000);

  afterAll(async () => {
    if (server) await new Promise<void>((resolve) => server.close(() => resolve()));
    if (pool) await pool.end();
    if (!process.env.L5_KEEP_DB) await dropTestDatabase(DB);
  });

  it('contract: every STATUTORY_FILES_MODULE operation matches pg_proc (jsonb, il_erp_guard, SECURITY DEFINER, pinned search_path, not PUBLIC, zero MCP blocklist violations)', async () => {
    const ops = Object.values(STATUTORY_FILES_OPERATIONS) as Operation[];
    expect(ops).toHaveLength(8);
    expect(ops.flatMap((o) => mcpToolViolations(o))).toEqual([]);

    await admin(DB, async (c) => {
      for (const op of ops) {
        const sig = `${op.proc}(${op.argTypes.join(',')})`;
        const r = await c.query<{
          ret: string;
          owner: string;
          secdef: boolean;
          pub: boolean;
          cfg: string[] | null;
        }>(
          `SELECT p.prorettype::regtype::text AS ret,
                  pg_get_userbyid(p.proowner) AS owner,
                  p.prosecdef AS secdef,
                  (p.proacl IS NULL OR EXISTS (SELECT 1 FROM aclexplode(p.proacl) x WHERE x.grantee = 0)) AS pub,
                  p.proconfig AS cfg
             FROM pg_proc p
            WHERE p.oid = to_regprocedure($1)`,
          [sig],
        );
        expect(r.rows, `${op.name}: ${sig} missing in pg_proc`).toHaveLength(1);
        expect(r.rows[0], sig).toMatchObject({
          ret: 'jsonb',
          owner: 'il_erp_guard',
          secdef: true,
          pub: false,
        });
        expect((r.rows[0]!.cfg ?? []).some((x) => x.startsWith('search_path=')), `${sig} search_path`).toBe(true);
      }

      // Also verify every gw_* function from migration 1048 is covered by STATUTORY_FILES_MODULE
      const expectedGw = [
        'ledger.gw_business_calendar_upsert',
        'ledger.gw_tax_advance_rate_upsert',
        'ledger.gw_vat_close_settlement',
        'ledger.gw_tax_advance_accrue',
        'ledger.gw_fiscal_period_close',
        'ledger.gw_export_form6111',
      ];
      const moduleProcs = new Set(ops.map((o) => o.proc));
      for (const fn of expectedGw) {
        expect(moduleProcs.has(fn), `${fn} must be in STATUTORY_FILES_MODULE`).toBe(true);
      }
    });
  });

  it('loads Israeli business_calendar via POST /v1/setup/business-calendar and tenant_tax_advance_rates via POST /v1/setup/tax-advance-rates', async () => {
    // Feb 2026 calendar: mark 2026-02-15 (Sun) as holiday/non-tax-business-day so advance due day 15 rolls to 2026-02-16,
    // and mark 2026-02-23 (Mon) as a tax business day so VAT due day 23 lands on 2026-02-23!
    const febDays = [];
    for (let d = 1; d <= 28; d++) {
      const day = `2026-02-${String(d).padStart(2, '0')}`;
      const dow = new Date(`${day}T00:00:00Z`).getUTCDay(); // 5 = Fri, 6 = Sat
      const isWeekend = dow === 5 || dow === 6;
      const isCustomHoliday = day === '2026-02-15';
      febDays.push({
        day,
        is_bank_business_day: !isWeekend && !isCustomHoliday,
        is_tax_business_day: !isWeekend && !isCustomHoliday,
        holiday_name_he: isCustomHoliday ? 'יום חג סינתטי לבדיקה' : null,
      });
    }

    const calRes = await http('POST', '/v1/setup/business-calendar', {
      bearer: ownerKey,
      idemKey: randomUUID(),
      body: { days: febDays },
    });
    expect(calRes.status, JSON.stringify(calRes.body)).toBe(200);
    expect(calRes.body).toMatchObject({
      upserted_count: 28,
      min_day: '2026-02-01',
      max_day: '2026-02-28',
    });

    // Set 3.50% (350 bps) income-tax advance rate effective 2026-01-01
    const rateRes = await http('POST', '/v1/setup/tax-advance-rates', {
      bearer: ownerKey,
      idemKey: randomUUID(),
      body: {
        effective_from: '2026-01-01',
        advance_mode: 'PERCENT_OF_TURNOVER',
        rate_bps: 350,
        ita_notice_ref: 'ITA-2026-ADV-001',
      },
    });
    expect(rateRes.status, JSON.stringify(rateRes.body)).toBe(200);
    expect(rateRes.body).toMatchObject({
      action: 'created',
      effective_from: '2026-01-01',
      advance_mode: 'PERCENT_OF_TURNOVER',
      rate_bps: 350,
      ita_notice_ref: 'ITA-2026-ADV-001',
    });

    // Re-submitting identical rate is idempotent ('unchanged')
    const rateAgain = await http('POST', '/v1/setup/tax-advance-rates', {
      bearer: ownerKey,
      idemKey: randomUUID(),
      body: {
        effective_from: '2026-01-01',
        advance_mode: 'PERCENT_OF_TURNOVER',
        rate_bps: 350,
        ita_notice_ref: 'ITA-2026-ADV-001',
      },
    });
    expect(rateAgain.status, JSON.stringify(rateAgain.body)).toBe(200);
    expect(rateAgain.body.action).toBe('unchanged');
  });

  it('exports validated PCN874 file (131/60/10 byte records, gl_gate OK) before VAT clearing', async () => {
    // PCN874 compares journal_vat_facts against GL VAT accounts, so it runs before the VAT_SETTLEMENT clearing JE zeros VAT_OUTPUT
    const pcnRes = await http('POST', '/v1/exports/pcn874-file', {
      bearer: ownerKey,
      body: { vat_report_period: '202601' },
    });
    expect(pcnRes.status, JSON.stringify(pcnRes.body)).toBe(200);
    expect(pcnRes.body.valid).toBe(true);
    expect(pcnRes.body.gl_gate).toBe('OK');
    expect(pcnRes.body.not_for_transmission).toBe(false);
    expect(Number(pcnRes.body.record_count)).toBeGreaterThanOrEqual(3);

    const pcnBuf = Buffer.from(pcnRes.body.content_base64 as string, 'base64');
    expect(createHash('sha256').update(pcnBuf).digest('hex')).toBe(pcnRes.body.sha256);
    const pcnText = pcnBuf.toString('ascii');
    expect(pcnText.endsWith('\r\n')).toBe(true);
    const pcnLines = pcnText.slice(0, -2).split('\r\n');
    expect(pcnLines[0]!.length).toBe(131);
    expect(pcnLines[0]![0]).toBe('O');
    for (let i = 1; i < pcnLines.length - 1; i++) {
      expect(pcnLines[i]!.length).toBe(60);
    }
    expect(pcnLines[pcnLines.length - 1]!.length).toBe(10);
    expect(pcnLines[pcnLines.length - 1]![0]).toBe('X');
  });

  it('closes VAT period 202601 with settlement (due day 23) and accrues s.175 tax advance (due day 15 -> 16) without R3_CALENDAR_MISSING', async () => {
    const vatRes = await http('POST', '/v1/vat/close-settlement', {
      bearer: ownerKey,
      idemKey: randomUUID(),
      body: { report_period_code: '202601' },
    });
    expect(vatRes.status, JSON.stringify(vatRes.body)).toBe(200);
    expect(vatRes.body).toMatchObject({
      tax_kind: 'VAT_PERIODIC',
      report_period_code: '202601',
      due_day_rule: 23,
      due_date: '2026-02-23',
      status: 'ACCRUED',
    });
    expect(Number(vatRes.body.amount_due_agorot)).toBe(18_000);
    expect(typeof vatRes.body.accrual_je_id).toBe('string');

    const advRes = await http('POST', '/v1/tax-advances/accrue', {
      bearer: ownerKey,
      idemKey: randomUUID(),
      body: { report_period_code: '202601' },
    });
    expect(advRes.status, JSON.stringify(advRes.body)).toBe(200);
    expect(advRes.body).toMatchObject({
      tax_kind: 'INCOME_TAX_ADVANCE',
      report_period_code: '202601',
      due_day_rule: 15,
      due_date: '2026-02-16', // 2026-02-15 was marked non-tax-business-day -> rolled to 2026-02-16
      rate_bps_applied: 350,
      status: 'ACCRUED',
    });
    // Turnover 100,000 agorot * 350 / 10,000 = 3,500 agorot
    expect(Number(advRes.body.calculated_turnover_base_agorot)).toBe(100_000);
    expect(Number(advRes.body.amount_due_agorot)).toBe(3_500);
    expect(typeof advRes.body.accrual_je_id).toBe('string');
  });

  it('closes regular fiscal period 2026-01 via POST /v1/fiscal-periods/:id/close and refuses closing 2026-02 when a PENDING_SHAAM doc exists (0930)', async () => {
    const closeJan = await http('POST', `/v1/fiscal-periods/${periodJanId}/close`, {
      bearer: ownerKey,
      idemKey: randomUUID(),
      body: { target_status: 'CLOSED' },
    });
    expect(closeJan.status, JSON.stringify(closeJan.body)).toBe(200);
    expect(closeJan.body).toMatchObject({
      fiscal_period_id: periodJanId,
      period_code: '2026-01',
      period_kind: 'REGULAR',
      previous_gl_status: 'OPEN',
      gl_status: 'CLOSED',
    });

    // Create a real PENDING_SHAAM invoice (above 2026 SHAAM threshold) in 2026-02 via REST to verify migration 0930 gate
    const febDraft = await http('POST', '/v1/documents', {
      bearer: ownerKey,
      idemKey: randomUUID(),
      body: {
        doc_type: '305',
        customer_id: A.customers.b2b1,
        doc_date: '2026-02-10',
        posting_date: '2026-02-10',
        currency_code: 'ILS',
        lines: [
          {
            line_no: 1,
            description: 'עסקה מעל סף שעמ פברואר 2026',
            quantity_scaled4: 10_000,
            unit_price_ex_vat_micros: 50_000_000_000, // 50,000.00 ILS -> triggers PENDING_SHAAM
            vat_rule_id: salesVatRuleId,
          },
        ],
      },
    });
    expect(febDraft.status, JSON.stringify(febDraft.body)).toBe(201);
    const febDocId = (febDraft.body.document_id ?? febDraft.body.id) as string;
    const febFin = await http('POST', `/v1/documents/${febDocId}/finalize`, {
      bearer: ownerKey,
      idemKey: randomUUID(),
      body: {},
    });
    expect(febFin.status, JSON.stringify(febFin.body)).toBe(200);
    const febGet = await http('GET', `/v1/documents/${febDocId}`, { bearer: ownerKey });
    expect(febGet.status, JSON.stringify(febGet.body)).toBe(200);
    expect((febGet.body.document as Record<string, unknown> | undefined)?.status ?? febGet.body.status).toBe('PENDING_SHAAM');

    const closeFeb = await http('POST', `/v1/fiscal-periods/${periodFebId}/close`, {
      bearer: ownerKey,
      idemKey: randomUUID(),
      body: { target_status: 'CLOSED' },
    });
    expect(closeFeb.status, JSON.stringify(closeFeb.body)).toBe(422);
    expect(String(closeFeb.body.detail ?? '')).toMatch(/PENDING_SHAAM|waits for its allocation number/i);
  });

  it('exports validated Open Format 1.31 (INI.TXT + BKMVDATA.TXT, ISO-8859-8-i) and Form 6111', async () => {
    // 1. Open Format 1.31 file export
    const ofRes = await http('POST', '/v1/exports/open-format-131-file', {
      bearer: ownerKey,
      body: {
        date_from: '2026-01-01',
        date_to: '2026-01-31',
        include_documents: true,
        allow_self_use_zero_cert: true,
      },
    });
    expect(ofRes.status, JSON.stringify(ofRes.body)).toBe(200);
    expect(ofRes.body.valid).toBe(true);
    expect(ofRes.body.ini_filename).toBe('INI.TXT');
    expect(ofRes.body.bkmv_filename).toBe('BKMVDATA.TXT');
    expect(ofRes.body.encoding).toBe('ISO-8859-8-i');
    expect(ofRes.body.charset_code).toBe('1');

    const iniBuf = Buffer.from(ofRes.body.ini_base64 as string, 'base64');
    const bkmvBuf = Buffer.from(ofRes.body.bkmv_base64 as string, 'base64');
    const iniFirstLine = iniBuf.subarray(0, iniBuf.indexOf('\r\n'));
    expect(iniFirstLine.length).toBe(466);
    expect(iniFirstLine.subarray(0, 4).toString('ascii')).toBe('A000');
    expect(bkmvBuf.length).toBeGreaterThan(0);

    const counts = ofRes.body.record_counts as Record<string, number>;
    expect(counts.A100).toBe(1);
    expect(counts.Z900).toBe(1);
    expect(counts.B100).toBeGreaterThan(0);
    expect(counts.C100).toBeGreaterThan(0);

    // 3. Form 6111 structured JSON + flat lines
    const f6111Res = await http('POST', '/v1/exports/form-6111', {
      bearer: ownerKey,
      body: { tax_year: 2026 },
    });
    expect(f6111Res.status, JSON.stringify(f6111Res.body)).toBe(200);
    expect(f6111Res.body.export_type).toBe('FORM_6111');
    expect(f6111Res.body.tax_year).toBe(2026);
    expect(f6111Res.body.report_end_marker).toBe('*** סוף הפלט ***');

    const summary = f6111Res.body.summary as Record<string, unknown>;
    expect(summary.is_balanced).toBe(true);
    expect(Number(summary.line_count)).toBeGreaterThan(0);
    expect(Array.isArray(f6111Res.body.lines)).toBe(true);
    expect(Array.isArray(f6111Res.body.flat_lines)).toBe(true);
    expect((f6111Res.body.flat_lines as string[]).length).toBe(Number(summary.line_count));
  });
});
