// Ring 3 business-flow harness — 100% synthetic.
// Real FINALIZED supplier 700s through finalize_document() (no trigger bypass), payee bank
// details through request/approve_supplier_bank_change(), FY 2027 for cross-year cases,
// the Ring 3 system-role GL accounts the business functions post to, and bank-feed lines
// whose batch period is the line date.
import crypto from 'node:crypto';
import { Client } from 'pg';
import { adminDbUrl, issueApprovalToken, Ring3TenantFixture, withR3 } from './db-harness.js';

export interface BizFixture {
  fy2027Id: string;
  periods2027: Record<number, string>;
  acc: {
    whtPayable: string; whtGrossUp: string; vatClearing: string; vatRounding: string;
    taxAdv: string; taxAdvPayable: string; masavDebitClearing: string; fxReval: string;
  };
  vatInput0: string;
}

async function adminTx<T>(dbName: string, tenantId: string, fn: (c: Client) => Promise<T>): Promise<T> {
  const c = new Client({ connectionString: adminDbUrl(dbName) });
  await c.connect();
  try {
    await c.query('BEGIN');
    await c.query(`SELECT set_config('app.tenant_id', $1, true)`, [tenantId]);
    const r = await fn(c);
    await c.query('COMMIT');
    return r;
  } catch (e) {
    await c.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    await c.end();
  }
}

export async function extendForBusiness(dbName: string, A: Ring3TenantFixture): Promise<BizFixture> {
  return adminTx(dbName, A.tenantId, async (c) => {
    const fy = (await c.query<{ id: string }>(
      `INSERT INTO ledger.fiscal_years (tenant_id, tax_year, start_date, end_date, status)
       VALUES ($1, 2027, '2027-01-01', '2027-12-31', 'OPEN') RETURNING id`, [A.tenantId])).rows[0]!.id;
    const periods2027: Record<number, string> = {};
    periods2027[0] = (await c.query<{ id: string }>(
      `INSERT INTO ledger.fiscal_periods (tenant_id, fiscal_year_id, period_kind, period_seq, period_code, start_date, end_date, gl_status)
       VALUES ($1,$2,'OPENING',0,'2027-00','2027-01-01','2027-01-01','OPEN') RETURNING id`, [A.tenantId, fy])).rows[0]!.id;
    for (let m = 1; m <= 12; m++) {
      const mm = String(m).padStart(2, '0');
      const last = new Date(Date.UTC(2027, m, 0)).getUTCDate();
      periods2027[m] = (await c.query<{ id: string }>(
        `INSERT INTO ledger.fiscal_periods (tenant_id, fiscal_year_id, period_kind, period_seq, period_code, vat_report_period,
           start_date, end_date, gl_status)
         VALUES ($1,$2,'REGULAR',$3,$4,$5,$6,$7,'OPEN') RETURNING id`,
        [A.tenantId, fy, m, `2027-${mm}`, `2027${mm}`, `2027-${mm}-01`, `2027-${mm}-${String(last).padStart(2, '0')}`])).rows[0]!.id;
    }
    const acct = async (no: string, name: string, cls: string, role: string | null) => {
      const side = cls === 'ASSET' || cls === 'EXPENSE' ? 'DEBIT' : 'CREDIT';
      return (await c.query<{ id: string }>(
        `INSERT INTO ledger.gl_accounts (tenant_id, account_no, account_name, account_class, normal_side, subledger_kind, system_role,
           trial_balance_code, trial_balance_desc)
         VALUES ($1,$2,$3,$4,$5,'GENERAL',$6,'250','מוסדות') RETURNING id`, [A.tenantId, no, name, cls, side, role])).rows[0]!.id;
    };
    const acc = {
      whtPayable: await acct('2215', 'ניכוי במקור לשלם', 'LIABILITY', 'WHT_PAYABLE'),
      whtGrossUp: await acct('6250', 'הוצאת גילום ניכוי', 'EXPENSE', 'WHT_GROSS_UP_EXPENSE'),
      vatClearing: await acct('2420', 'מע"מ חשבון עובר', 'LIABILITY', 'VAT_CLEARING'),
      vatRounding: await acct('6260', 'עיגול מע"מ', 'EXPENSE', 'VAT_ROUNDING'),
      taxAdv: await acct('1460', 'מקדמות מס הכנסה', 'ASSET', 'INCOME_TAX_ADVANCES'),
      taxAdvPayable: await acct('2460', 'מקדמות מס לשלם', 'LIABILITY', 'INCOME_TAX_ADVANCES_PAYABLE'),
      masavDebitClearing: await acct('1160', 'מסלקת חיובי מס"ב', 'ASSET', 'MASAV_DEBIT_CLEARING'),
      fxReval: A.accounts.fxDiff,
    };
    const vatInput0 = (await c.query<{ id: string }>(
      `INSERT INTO ledger.vat_rules (tenant_id, rule_code, description, direction, effective_from, statutory_rate_bps,
         deductible_num, deductible_den, report_in_pcn874, pcn874_tx_type, default_input_category)
       VALUES ($1,'IN_0_FOREIGN','שירות מחו"ל ללא מע"מ','INPUT','2024-01-01',0,1,1,false,NULL,'OTHER') RETURNING id`,
      [A.tenantId])).rows[0]!.id;
    return { fy2027Id: fy, periods2027, acc, vatInput0 };
  });
}

let docSeq = 0;
/** A real supplier 700, FINALIZED through finalize_document() by U1 (posts its JE and AP line). */
export async function finalize700(
  dbName: string, A: Ring3TenantFixture, B: BizFixture,
  o: { supplierId: string; net: number; vat: number; date: string; ccy?: string; fxRateMicros?: number; fxTotalMinor?: number;
       vatRuleId?: string; draft?: boolean }
): Promise<string> {
  const seq = ++docSeq;
  const year = Number(o.date.slice(0, 4));
  const month = Number(o.date.slice(5, 7));
  const period = year === 2027 ? B.periods2027[month]! : A.periods2026[month]!;
  return withR3(dbName, 'il_erp_tier3_post', A.tenantId, A.keys.u1, async (c) => {
    const d = (await c.query<{ id: string }>(
      `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, supplier_id, supplier_doc_no, doc_date, posting_date,
         value_date, vat_period_id, currency_code, fx_rate_micros, fx_rate_unit, fx_total_minor,
         amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot, amount_after_discount_agorot,
         vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot, created_by)
       VALUES ($1,'700',$2,'DRAFT',$3,$4,$5,$5,$5,$6,$7,$8,$9,$10,$11,0,0,$11,$12,$13,0,$14) RETURNING id`,
      [A.tenantId, A.series['700'] ?? null, o.supplierId, `SYN-BIZ-${seq}`, o.date, period, o.ccy ?? 'ILS',
       o.fxRateMicros ?? null, 1, o.fxTotalMinor ?? null, o.net, o.vat, o.net + o.vat, A.ownerId])).rows[0]!.id;
    await c.query(
      `INSERT INTO ledger.document_lines (tenant_id, document_id, line_no, transaction_type, description, quantity_scaled4,
         unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot, vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot, line_total_fx_minor)
       VALUES ($1,$2,1,'2','שירות סינתטי',10000,$3,0,$4,$5,$6,$7,$8)`,
      [A.tenantId, d, o.net * 10_000, o.net, o.vatRuleId ?? A.vatRules.input18Full, o.vat === 0 ? 0 : 1800, o.vat, o.fxTotalMinor ?? null]);
    if (!o.draft) await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [A.tenantId, d, A.ownerId]);
    return d;
  });
}

/** Payee bank details through the real anti-BEC path: U1 requests, U3 approves with its own token. */
export async function giveSupplierBank(
  dbName: string, A: Ring3TenantFixture, supplierId: string,
  bank: { code?: string; branch?: string; account?: string; iban?: string; bic?: string }
): Promise<void> {
  const req = await withR3(dbName, 'il_erp_tier3_post', A.tenantId, A.keys.u1, async (c) =>
    (await c.query<{ id: string }>(`SELECT ledger.request_supplier_bank_change($1,$2,$3,$4,$5,$6,$7,'אימות טלפוני סינתטי') AS id`,
      [A.tenantId, supplierId, bank.code ?? null, bank.branch ?? null, bank.account ?? null, bank.iban ?? null, bank.bic ?? null])).rows[0]!.id);
  await withR3(dbName, 'il_erp_tier3_post', A.tenantId, A.keys.u3, async (c) => {
    const tok = await issueApprovalToken(c, A.tenantId, 'APPROVE_SUPPLIER_BANK_CHANGE', A.u3Id, req);
    await c.query(`SELECT ledger.approve_supplier_bank_change($1,$2,$3)`, [A.tenantId, req, tok]);
  });
}

let feedSeq = 0;
/** One booked feed line in its own batch whose period is the line's own date (weakness g). */
export async function feedLine(
  dbName: string, A: Ring3TenantFixture,
  o: { bank?: string; card?: string; amount: number; dir: 'INFLOW' | 'OUTFLOW'; date: string; ccy?: string; base?: number;
       ref?: string | null; billingDate?: string; inst?: [number, number]; markup?: number; reg6d?: boolean; desc?: string }
): Promise<string> {
  const ccy = o.ccy ?? 'ILS';
  const n = ++feedSeq;
  return withR3(dbName, 'il_erp_treasury_worker', A.tenantId, null, async (c) => {
    const b = (await c.query<{ id: string }>(
      `INSERT INTO ledger.bank_feed_batches (tenant_id, source_kind, bank_account_id, corporate_card_id, period_from, period_to)
       VALUES ($1,$2,$3,$4,$5::date,$5::date) RETURNING id`,
      [A.tenantId, o.card ? 'CARD_CSV' : 'BANK_CSV', o.bank ?? null, o.card ?? null, o.date])).rows[0]!.id;
    return (await c.query<{ id: string }>(
      `INSERT INTO ledger.bank_feed_transactions (tenant_id, feed_scope, bank_account_id, corporate_card_id, batch_id, dedup_fingerprint,
         tx_status, tx_date, booking_date, value_date, direction, currency_code, amount_minor, base_agorot, entry_reference,
         description_raw, description_norm, billing_cycle_date, installment_no, installment_total, provider_markup_fee_agorot,
         needs_reg6d_self_invoice)
       VALUES ($1,$2,$3,$4,$5,$6,'BOOKED',$7,$7,$7,$8,$9,$10,$11,$12,$18,$18,$13,$14,$15,$16,$17) RETURNING id`,
      [A.tenantId, o.card ? 'CORPORATE_CARD' : 'BANK_CHECKING', o.bank ?? null, o.card ?? null, b,
       crypto.createHash('sha256').update(`biz|${n}|${o.date}|${o.amount}`).digest(), o.date, o.dir, ccy, o.amount,
       o.base ?? (ccy === 'ILS' ? o.amount : null), o.ref ?? null, o.card ? (o.billingDate ?? o.date) : null,
       o.inst?.[0] ?? null, o.inst?.[1] ?? null, o.markup ?? null, o.reg6d ?? false, o.desc ?? 'תנועה סינתטית'])).rows[0]!.id;
  });
}

let checkSeq = 0;
/**
 * n incoming ILS checks of one customer, received on a real 400 and deposited on a real 420 to `bank`
 * (documents.deposited_bank_account_id). Both documents are FINALIZED through finalize_document as U1.
 */
export async function depositChecks(
  dbName: string, A: Ring3TenantFixture,
  o: { n: number; amount: number; date: string; dueDates: string[]; bank: string; customerId?: string }
): Promise<{ checkIds: string[]; receiptId: string; depositId: string }> {
  const month = Number(o.date.slice(5, 7));
  const cust = o.customerId ?? A.customers.b2b1;
  return withR3(dbName, 'il_erp_tier3_post', A.tenantId, A.keys.u1, async (c) => {
    const checkIds: string[] = [];
    for (let i = 0; i < o.n; i++) {
      const no = String(80000 + ++checkSeq);
      checkIds.push((await c.query<{ id: string }>(
        `INSERT INTO ledger.checks (tenant_id, direction, bank_code, bank_branch, bank_account_norm, check_no_norm, issuer_name,
           payee_name_specified, payee_name, is_non_negotiable, amount_minor, base_agorot, due_date, status, customer_id)
         VALUES ($1,'INCOMING',12,600,$2,$3,'לקוח שיקים סינתטי',true,'חברה סינתטית',true,$4,$4,$5,'IN_DRAWER',$6) RETURNING id`,
        [A.tenantId, A.validAccounts12[11], no, o.amount, o.dueDates[i % o.dueDates.length], cust])).rows[0]!.id);
    }
    const total = o.n * o.amount;
    const mkDoc = async (type: '400' | '420') => {
      const d = (await c.query<{ id: string }>(
        `INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, customer_id, doc_date, posting_date, value_date,
           vat_period_id, amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot, amount_after_discount_agorot,
           vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot, recipient_signer_name, deposited_bank_account_id, created_by)
         VALUES ($1,$2,$3,'DRAFT',$4,$5,$5,$5,$6,$7,0,0,$7,0,$7,0,$8,$9,$10) RETURNING id`,
        [A.tenantId, type, A.series[type] ?? null, type === '400' ? cust : null, o.date, A.periods2026[month]!, total,
         type === '400' ? 'חותם סינתטי' : null, type === '420' ? o.bank : null, A.ownerId])).rows[0]!.id;
      for (let i = 0; i < o.n; i++) {
        const ck = (await c.query<{ check_no_norm: string; due: string }>(
          `SELECT check_no_norm, to_char(due_date,'YYYY-MM-DD') due FROM ledger.checks WHERE id=$1`, [checkIds[i]])).rows[0]!;
        await c.query(
          `INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, bank_code, bank_branch,
             bank_account_norm, check_no_norm, is_non_negotiable_check, payee_name_specified, payee_name, due_date, amount_agorot, check_id)
           VALUES ($1,$2,$3,'2',12,600,$4,$5,true,true,'חברה סינתטית',$6,$7,$8)`,
          [A.tenantId, d, i + 1, A.validAccounts12[11], ck.check_no_norm, ck.due, o.amount, checkIds[i]]);
      }
      await c.query(`SELECT * FROM ledger.finalize_document($1,$2,$3)`, [A.tenantId, d, A.ownerId]);
      return d;
    };
    const receiptId = await mkDoc('400');
    const depositId = await mkDoc('420');
    return { checkIds, receiptId, depositId };
  });
}
