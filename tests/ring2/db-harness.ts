import crypto from 'node:crypto';
import { Client } from 'pg';
import {
  adminDbUrl,
  createFreshTestDatabase,
  dropTestDatabase,
  directSqlDbUrl,
  gatewayDbUrl,
  workerDbUrl,
  seedSyntheticTenant,
  TenantFixture,
} from '../ring1/db-harness.js';

export { adminDbUrl, createFreshTestDatabase, dropTestDatabase, directSqlDbUrl, gatewayDbUrl, workerDbUrl };

export type Ring2Role =
  | 'il_erp_tier1_ro'
  | 'il_erp_tier2_draft'
  | 'il_erp_tier2_issue'
  | 'il_erp_tier3_post'
  | 'il_erp_cpa_auditor'
  | 'il_erp_shaam_worker'
  | 'il_erp_backup_verifier'
  | 'il_erp_vendor_admin'
  | 'il_erp_sig_verifier'
  | 'il_erp_security_officer';

export async function withRing2RoleTx<T>(
  dbName: string,
  role: Ring2Role,
  tenantId: string | null,
  fn: (client: Client) => Promise<T>
): Promise<T> {
  const client = new Client({ connectionString: directSqlDbUrl(dbName) });
  await client.connect();
  try {
    await client.query('BEGIN');
    await client.query(`SET LOCAL ROLE ${role}`);
    if (tenantId !== null) {
      await client.query(`SELECT set_config('app.tenant_id', $1, true)`, [tenantId]);
    }
    const res = await fn(client);
    await client.query('COMMIT');
    return res;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    await client.end();
  }
}

export interface Ring2TenantFixture extends TenantFixture {
  vatId: string;
  deductionsFileNo: string;
  r2Accounts: {
    checkBox: string;
    bankCustody: string;
    cardClearing: string;
    salesDiscount: string;
    purchaseDiscount: string;
    rounding: string;
    whtReceivable: string;
    whtPayable: string;
    arCustomer2: string;
    arBillingParent: string;
    arBranch1: string;
    arBranch2: string;
    arB2C: string;
    arTourist: string;
    apSupplier2: string;
    apForeign: string;
  };
  r2VatRules: {
    output0S: string;
    outputExemptNonPcn: string;
    /** statutory L rule (BH-30, seeded by the tenant trigger), 2025-01-01 onward: a sale to a customer with no VAT id ('' before 0630) */
    outputL: string;
  };
  customers: {
    b2b1: string;
    b2b2: string;
    billingParent: string;
    branch1: string;
    branch2: string;
    b2c: string;
    tourist: string;
  };
  suppliers: {
    local1: string;
    local2: string;
    foreign1: string;
  };
  series: Record<string, string>;
  nonSaleDeliverySeriesId: string;
  paymentTermNet30Id: string;
}

export async function seedRing2Tenant(
  dbName: string,
  opts: {
    environment: 'LIVE' | 'SANDBOX';
    vatId: string;
    deductionsFileNo: string;
    legalName: string;
    vatFilingFrequency?: 'MONTHLY' | 'BIMONTHLY';
  }
): Promise<Ring2TenantFixture> {
  const base = await seedSyntheticTenant(dbName, {
    environment: opts.environment,
    vatId: opts.vatId,
    legalName: opts.legalName,
    vatFilingFrequency: opts.vatFilingFrequency,
  });

  const admin = new Client({ connectionString: adminDbUrl(dbName) });
  await admin.connect();
  try {
    await admin.query('BEGIN');
    await admin.query(`SELECT set_config('app.tenant_id', $1, true)`, [base.tenantId]);

    // Update tenant statutory Ring 2 metadata
    await admin.query(
      `UPDATE ledger.tenants
          SET deductions_file_no     = $2,
              payer_legal_status_856 = '1',
              form856_contact_email  = 'FINANCE@SYNTHETIC.EXAMPLE',
              form856_preparer_phone = '0355501234'
        WHERE id = $1`,
      [base.tenantId, opts.deductionsFileNo]
    );

    const insAcct = async (
      no: string,
      name: string,
      cls: 'ASSET' | 'LIABILITY' | 'EQUITY' | 'REVENUE' | 'EXPENSE',
      tbCode: string,
      tbDesc: string,
      extra: { subledger?: string; sysRole?: string; f6111?: string; vatId?: string; isForeign?: boolean } = {}
    ): Promise<string> => {
      const normalSide = cls === 'ASSET' || cls === 'EXPENSE' ? 'DEBIT' : 'CREDIT';
      const r = await admin.query<{ id: string }>(
        `INSERT INTO ledger.gl_accounts (
           tenant_id, account_no, account_name, account_class, normal_side,
           trial_balance_code, trial_balance_desc,
           subledger_kind, system_role, form_6111_code, counterparty_vat_id, is_foreign
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING id`,
        [
          base.tenantId,
          no,
          name,
          cls,
          normalSide,
          tbCode,
          tbDesc,
          extra.subledger ?? 'GENERAL',
          extra.sysRole ?? null,
          extra.f6111 ?? null,
          extra.vatId ?? null,
          extra.isForeign ?? false,
        ]
      );
      return r.rows[0]!.id;
    };

    const r2Accounts = {
      checkBox: await insAcct('1021', 'קופת שיקים', 'ASSET', '100', 'מזומנים', { f6111: '7120' }),
      bankCustody: await insAcct('1025', 'שיקים במשמרת בנק', 'ASSET', '100', 'מזומנים', { f6111: '7110' }),
      cardClearing: await insAcct('1030', 'חברות אשראי', 'ASSET', '110', 'חייבים', { f6111: '7210' }),
      salesDiscount: await insAcct('4100', 'הנחות ללקוחות', 'REVENUE', '400', 'הכנסות', {
        sysRole: 'CUSTOMER_DISCOUNT_EXPENSE',
        f6111: '1010',
      }),
      purchaseDiscount: await insAcct('5100', 'הנחות מספקים', 'EXPENSE', '500', 'הוצאות', { f6111: '1310' }),
      rounding: await insAcct('4105', 'עיגול אגורות', 'REVENUE', '400', 'הכנסות', { f6111: '1010' }),
      whtReceivable: await insAcct('1210', 'ניכוי מס במקור מלקוחות', 'ASSET', '120', 'חייבים', { f6111: '7210' }),
      whtPayable: await insAcct('2210', 'ניכוי מס במקור מספקים', 'LIABILITY', '220', 'זכאים', { f6111: '8210' }),
      arCustomer2: await insAcct('12002', 'לקוח סינתטי ב', 'ASSET', '120', 'לקוחות', {
        subledger: 'CUSTOMER',
        f6111: '7210',
      }),
      arBillingParent: await insAcct('12010', 'רשת אם משלמת', 'ASSET', '120', 'לקוחות', {
        subledger: 'CUSTOMER',
        f6111: '7210',
      }),
      arBranch1: await insAcct('12011', 'סניף רשת 1', 'ASSET', '120', 'לקוחות', {
        subledger: 'CUSTOMER',
        f6111: '7210',
      }),
      arBranch2: await insAcct('12012', 'סניף רשת 2', 'ASSET', '120', 'לקוחות', {
        subledger: 'CUSTOMER',
        f6111: '7210',
      }),
      arB2C: await insAcct('12020', 'לקוחות אתר B2C', 'ASSET', '120', 'לקוחות', {
        subledger: 'CUSTOMER',
        f6111: '7210',
      }),
      arTourist: await insAcct('12021', 'לקוח תייר', 'ASSET', '120', 'לקוחות', {
        subledger: 'CUSTOMER',
        f6111: '7210',
      }),
      apSupplier2: await insAcct('22002', 'ספק סינתטי ב', 'LIABILITY', '220', 'ספקים', {
        subledger: 'SUPPLIER',
        f6111: '8210',
        vatId: '510000078',
      }),
      apForeign: await insAcct('22003', 'ספק חו"ל סינתטי', 'LIABILITY', '220', 'ספקים', {
        subledger: 'SUPPLIER',
        f6111: '8210',
        isForeign: true,
      }),
    };

    // Extra 0% VAT rule (for reverse-charge seller 305 & mixed 18%/0% docs)
    const v0 = await admin.query<{ id: string }>(
      `INSERT INTO ledger.vat_rules (
         tenant_id, rule_code, description, direction, statutory_rate_bps,
         deductible_num, deductible_den, report_in_pcn874, pcn874_tx_type, effective_from
       ) VALUES ($1,'OUT_0_S','עסקאות 0% (היפוך חיוב/פטור)','OUTPUT',0,1,1,true,'S','2020-01-01')
       RETURNING id`,
      [base.tenantId]
    );
    const vNonPcn = await admin.query<{ id: string }>(
      `INSERT INTO ledger.vat_rules (
         tenant_id, rule_code, description, direction, statutory_rate_bps,
         deductible_num, deductible_den, report_in_pcn874, pcn874_tx_type, effective_from
       ) VALUES ($1,'OUT_NON_PCN','לא מדווח ב-PCN874','OUTPUT',0,1,1,false,NULL,'2020-01-01')
       RETURNING id`,
      [base.tenantId]
    );
    const vL = await admin.query<{ id: string }>(
      `SELECT id FROM ledger.vat_rules WHERE tenant_id = $1 AND rule_code = 'IL_STATUTORY_OUT_L' AND effective_from = '2025-01-01'`,
      [base.tenantId]
    );
    const r2VatRules = {
      output0S: v0.rows[0]!.id,
      outputExemptNonPcn: vNonPcn.rows[0]!.id,
      outputL: vL.rows[0]?.id ?? '', // '' on a database migrated only below 0630 (the BH-30 red phase)
    };

    // Payment term
    const ptRes = await admin.query<{ id: string }>(
      `INSERT INTO ledger.payment_terms (tenant_id, term_code, term_name, basis, days_offset)
       VALUES ($1, 'NET30', 'שוטף + 30', 'EOM_PLUS_DAYS', 30) RETURNING id`,
      [base.tenantId]
    );
    const paymentTermNet30Id = ptRes.rows[0]!.id;

    // Customers (all 100% synthetic)
    const insCust = async (
      no: string,
      glId: string,
      kind: string,
      taxClass: string,
      name: string,
      extra: {
        vatId?: string;
        billingId?: string;
        creditLimit?: bigint;
        walkin?: boolean;
        passport?: string;
      } = {}
    ): Promise<string> => {
      const r = await admin.query<{ id: string }>(
        `INSERT INTO ledger.customers (
           tenant_id, customer_no, gl_account_id, billing_customer_id,
           customer_kind, is_walkin_b2c_pool, tax_classification,
           legal_name, vat_id, passport_no_for_tourist, payment_term_id,
           credit_limit_agorot
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING id`,
        [
          base.tenantId,
          no,
          glId,
          extra.billingId ?? null,
          kind,
          extra.walkin ?? false,
          taxClass,
          name,
          extra.vatId ?? null,
          extra.passport ?? null,
          paymentTermNet30Id,
          extra.creditLimit !== undefined ? extra.creditLimit.toString() : null,
        ]
      );
      return r.rows[0]!.id;
    };

    const billingParent = await insCust('C-NET0', r2Accounts.arBillingParent, 'B2B_DEALER', 'IL_STANDARD', 'רשת אם סינתטית בע"מ', {
      vatId: '510000052',
      creditLimit: 5_000_000n, // 50,000.00 ILS
    });
    const customers = {
      b2b1: await insCust('C-1001', base.accounts.arCustomer, 'B2B_DEALER', 'IL_STANDARD', 'לקוח עסקי סינתטי א בע"מ', {
        vatId: '510000037',
      }),
      b2b2: await insCust('C-1002', r2Accounts.arCustomer2, 'B2B_DEALER', 'IL_STANDARD', 'לקוח עסקי סינתטי ב בע"מ', {
        vatId: '510000045',
      }),
      billingParent,
      branch1: await insCust('C-NET1', r2Accounts.arBranch1, 'B2B_DEALER', 'IL_STANDARD', 'סניף צפון סינתטי בע"מ', {
        vatId: '510000052',
        billingId: billingParent,
      }),
      branch2: await insCust('C-NET2', r2Accounts.arBranch2, 'B2B_DEALER', 'IL_STANDARD', 'סניף דרום סינתטי בע"מ', {
        vatId: '510000052',
        billingId: billingParent,
      }),
      b2c: await insCust('C-B2C', r2Accounts.arB2C, 'B2C_PRIVATE', 'IL_STANDARD', 'לקוחות אתר כללי', {
        walkin: true,
      }),
      tourist: await insCust('C-TOUR', r2Accounts.arTourist, 'TOURIST', 'EXPORT_0', 'SYNTHETIC TOURIST GUEST', {
        passport: 'P9876543',
      }),
    };

    // Suppliers (100% synthetic)
    const insSup = async (
      no: string,
      num856: string,
      glId: string,
      kind: string,
      taxClass: string,
      res856: string,
      ent856: string,
      name: string,
      extra: { vatId?: string; latin?: string; dedCode?: string; sec?: number } = {}
    ): Promise<string> => {
      const r = await admin.query<{ id: string }>(
        `INSERT INTO ledger.suppliers (
           tenant_id, supplier_no, form856_supplier_num, gl_account_id,
           supplier_kind, tax_classification, residency_code_856, entity_type_856,
           legal_name, latin_name_856, vat_id, income_tax_file_no,
           occupation_856, default_deduction_type_856, default_system1000_section,
           assessing_office_name_code, street, house_no, city, country_code
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'שירותים',$13,$14,'תל אביב 04','הרצל','5','תל אביב','IL')
         RETURNING id`,
        [
          base.tenantId,
          no,
          num856,
          glId,
          kind,
          taxClass,
          res856,
          ent856,
          name,
          extra.latin ?? null,
          extra.vatId ?? null,
          extra.vatId ?? null,
          extra.dedCode ?? '06',
          extra.sec ?? 1,
        ]
      );
      return r.rows[0]!.id;
    };

    const suppliers = {
      local1: await insSup('S-2001', '200001', base.accounts.apSupplier, 'LOCAL', 'IL_STANDARD', '0', '2', 'ספק מקומי סינתטי א בע"מ', {
        vatId: '510000060',
      }),
      local2: await insSup('S-2002', '200002', r2Accounts.apSupplier2, 'LOCAL', 'IL_STANDARD', '0', '2', 'ספק מקומי סינתטי ב בע"מ', {
        vatId: '510000078',
      }),
      foreign1: await insSup('S-2003', '200003', r2Accounts.apForeign, 'FOREIGN', 'FOREIGN_IMPORT', '3', '0', 'GLOBAL SYNTHETIC VENDOR', {
        latin: 'GLOBAL SYNTHETIC LTD',
        dedCode: '08',
        sec: 1,
      }),
    };

    // GL Posting Rules Matrix
    const insRule = async (docType: string, taxClass: string, role: string, acctId: string) => {
      await admin.query(
        `INSERT INTO ledger.gl_posting_rules (
           tenant_id, doc_type, counterparty_tax_class, line_role, target_gl_account_id, effective_from
         ) VALUES ($1,$2,$3,$4,$5,'2020-01-01')`,
        [base.tenantId, docType, taxClass, role, acctId]
      );
    };

    for (const dt of ['305', '310', '320', '330', '340']) {
      for (const tc of ['IL_STANDARD', 'EXPORT_0']) {
        await insRule(dt, tc, 'REVENUE', base.accounts.revenue);
        await insRule(dt, tc, 'SALES_DISCOUNT', r2Accounts.salesDiscount);
        await insRule(dt, tc, 'ROUNDING', r2Accounts.rounding);
      }
    }
    for (const dt of ['320', '400', '405']) {
      for (const tc of ['IL_STANDARD', 'EXPORT_0']) {
        await insRule(dt, tc, 'CASH', base.accounts.cash);
        await insRule(dt, tc, 'CHECK_BOX', r2Accounts.checkBox);
        await insRule(dt, tc, 'CARD_CLEARING', r2Accounts.cardClearing);
        await insRule(dt, tc, 'BANK', base.accounts.bank);
        await insRule(dt, tc, 'WITHHOLDING_RECEIVABLE', r2Accounts.whtReceivable);
      }
    }
    await insRule('420', 'INTERNAL', 'BANK_CUSTODY', r2Accounts.bankCustody);
    await insRule('420', 'INTERNAL', 'CHECK_BOX', r2Accounts.checkBox);
    await insRule('420', 'INTERNAL', 'BANK', base.accounts.bank);
    await insRule('420', 'INTERNAL', 'CASH', base.accounts.cash);

    for (const dt of ['700', '710']) {
      for (const tc of ['IL_STANDARD', 'FOREIGN_IMPORT']) {
        await insRule(dt, tc, 'EXPENSE', base.accounts.expense);
        await insRule(dt, tc, 'PURCHASE_DISCOUNT', r2Accounts.purchaseDiscount);
        await insRule(dt, tc, 'ROUNDING', r2Accounts.rounding);
      }
    }

    // Default Document Series for all Ring 2 doc types
    const series: Record<string, string> = {};
    const docTypes = ['100', '200', '205', '210', '300', '305', '310', '320', '330', '332', '340', '400', '420', '500', '600', '700', '710'];
    for (const dt of docTypes) {
      const sRes = await admin.query<{ id: string }>(
        `INSERT INTO ledger.document_series (
           tenant_id, doc_type, series_code, series_purpose, prefix, padding_width, is_default
         ) VALUES ($1,$2,$3,'STANDARD',$4,6,true) RETURNING id`,
        [base.tenantId, dt, `S${dt}`, `${dt}`]
      );
      series[dt] = sRes.rows[0]!.id;
    }

    const nsRes = await admin.query<{ id: string }>(
      `INSERT INTO ledger.document_series (
         tenant_id, doc_type, series_code, series_purpose, prefix, padding_width, is_default
       ) VALUES ($1,'200','S200NS','NON_SALE_DELIVERY','NS',6,true) RETURNING id`,
      [base.tenantId]
    );
    const nonSaleDeliverySeriesId = nsRes.rows[0]!.id;

    await admin.query('COMMIT');

    return {
      ...base,
      vatId: opts.vatId,
      deductionsFileNo: opts.deductionsFileNo,
      r2Accounts,
      r2VatRules,
      customers,
      suppliers,
      series,
      nonSaleDeliverySeriesId,
      paymentTermNet30Id,
    };
  } catch (err) {
    await admin.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    await admin.end();
  }
}

export async function issueApprovalToken(
  client: Client,
  tenantId: string,
  actionType: string,
  approverId: string,
  targetId: string
): Promise<string> {
  const r = await client.query<{ id: string }>(
    `INSERT INTO ledger.approval_tokens (
       tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at
     ) VALUES ($1,$2,$3,$4,$5, now() + INTERVAL '1 hour') RETURNING id`,
    [tenantId, actionType, targetId, crypto.randomBytes(32), approverId]
  );
  return r.rows[0]!.id;
}
