// Master Data & Setup RouteModule (WP-12: master-and-setup-writers).
// Exposes tenant-isolated master-data list reads, audited upsert/deactivate writers
// (customers, suppliers, items, warehouses, GL accounts with Form 6111 codes,
// VAT rules including 'R' import VAT, bank accounts, cashboxes), and console-only
// company metadata updates over REST and MCP.
import { z } from 'zod';
import { isoDate } from './iso-date.js';
import type { Operation } from './operations.js';
import { fromQuery, int32, nonBlank, refuseDryRun, type Route, type RouteModule } from './route-kit.js';

const uuid = () => z.uuid();
const safeInt = () => z.int().refine((n) => Number.isSafeInteger(n), 'must be a safe integer');
const digits9 = () => z.string().regex(/^[0-9]{9}$/, 'must be 9 digits');
const code4 = () => z.string().regex(/^[0-9]{4}$/, 'must be a 4-digit Form 6111 code');
const currency3 = () => z.string().regex(/^[A-Z]{3}$/, '3-letter ISO currency');
const country2 = () => z.string().regex(/^[A-Z]{2}$/, '2-letter ISO country code');

function parseBoolQuery(v: unknown): boolean | unknown {
  if (v === 'true') return true;
  if (v === 'false') return false;
  return v;
}

const CUSTOMER_KINDS = [
  'B2B_DEALER',
  'B2C_PRIVATE',
  'TOURIST',
  'EILAT_EXEMPT',
  'FOREIGN_EXPORT',
  'PA_CUSTOMER',
  'GOVERNMENT',
] as const;

const CUSTOMER_TAX_CLASSES = ['IL_STANDARD', 'IL_EILAT_0', 'EXPORT_0', 'PA_I'] as const;

const SUPPLIER_KINDS = ['LOCAL', 'FOREIGN', 'CUSTOMS_BROKER', 'AUTHORITY', 'PA'] as const;

const SUPPLIER_TAX_CLASSES = [
  'IL_STANDARD',
  'IL_EILAT_0',
  'FOREIGN_IMPORT',
  'PA_P',
  'AUTHORITY_EXEMPT',
] as const;

const ITEM_KINDS = [
  'STOCK',
  'VIRTUAL_KIT',
  'PRE_ASSEMBLED_KIT',
  'SERVICE',
  'IMPORT_COST_TYPE',
  'FIXED_ASSET_TEMPLATE',
] as const;

const WAREHOUSE_KINDS = [
  'REGULAR',
  'BONDED',
  'QUARANTINE_DAMAGED',
  'CONSIGNMENT_IN',
  'CONSIGNMENT_OUT',
  'TECHNICIAN_VAN',
  'CUSTOMER_REWORK',
] as const;

const STORAGE_ZONES = ['ACID', 'ALKALI_BLEACH', 'FLAMMABLE', 'FOOD', 'GENERAL'] as const;

const ACCOUNT_CLASSES = ['ASSET', 'LIABILITY', 'EQUITY', 'REVENUE', 'COGS', 'EXPENSE'] as const;

const SUBLEDGER_KINDS = [
  'GENERAL',
  'CUSTOMER',
  'SUPPLIER',
  'BANK',
  'CREDIT_CARD',
  'CASH_BOX',
  'FIXED_ASSET',
  'EMPLOYEE',
] as const;

const PCN874_TX_TYPES = ['S', 'L', 'M', 'Y', 'I', 'T', 'K', 'R', 'P', 'H', 'C'] as const;

const INSTITUTION_KINDS = ['ISRAELI_BANK', 'FOREIGN_BANK', 'FX_BROKER_FINTECH'] as const;

export const MASTER_SETUP_OPERATIONS = {
  // -------------------------------------------------------------------------- Reads
  master_customers_list: {
    name: 'master_customers_list',
    description: 'List tenant customers with UUIDs, GL account IDs, tax classification, and active state.',
    proc: 'ledger.gw_master_customers_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    touches: ['ledger.customers'],
    input: z
      .object({
        id: uuid().optional(),
        customer_no: nonBlank(20).optional(),
        vat_id: digits9().optional(),
        customer_kind: z.enum(CUSTOMER_KINDS).optional(),
        search: nonBlank(60).optional(),
        is_active: z.boolean().optional(),
        limit: int32().min(1).max(500).optional(),
        offset: int32().min(0).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  master_suppliers_list: {
    name: 'master_suppliers_list',
    description: 'List tenant suppliers with UUIDs, GL account IDs, Form 856 metadata, and active state.',
    proc: 'ledger.gw_master_suppliers_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    touches: ['ledger.suppliers'],
    input: z
      .object({
        id: uuid().optional(),
        supplier_no: nonBlank(20).optional(),
        vat_id: digits9().optional(),
        supplier_kind: z.enum(SUPPLIER_KINDS).optional(),
        search: nonBlank(60).optional(),
        is_active: z.boolean().optional(),
        limit: int32().min(1).max(500).optional(),
        offset: int32().min(0).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  master_items_list: {
    name: 'master_items_list',
    description: 'List tenant catalog items with UUIDs, SKU, item_kind, UOM, and default VAT rule ID.',
    proc: 'ledger.gw_master_items_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    touches: ['ledger.items'],
    input: z
      .object({
        id: uuid().optional(),
        internal_sku: nonBlank(20).optional(),
        item_kind: z.enum(ITEM_KINDS).optional(),
        family_id: uuid().optional(),
        search: nonBlank(60).optional(),
        is_active: z.boolean().optional(),
        limit: int32().min(1).max(500).optional(),
        offset: int32().min(0).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  master_warehouses_list: {
    name: 'master_warehouses_list',
    description: 'List tenant warehouses with UUIDs, warehouse_kind, valuation_pool, and active state.',
    proc: 'ledger.gw_master_warehouses_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    touches: ['ledger.warehouses'],
    input: z
      .object({
        id: uuid().optional(),
        warehouse_code: nonBlank(15).optional(),
        warehouse_kind: z.enum(WAREHOUSE_KINDS).optional(),
        is_active: z.boolean().optional(),
        limit: int32().min(1).max(500).optional(),
        offset: int32().min(0).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  master_accounts_list: {
    name: 'master_accounts_list',
    description: 'List tenant chart-of-accounts entries with UUIDs, trial_balance_code, and Form 6111 codes.',
    proc: 'ledger.gw_master_accounts_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    touches: ['ledger.gl_accounts'],
    input: z
      .object({
        id: uuid().optional(),
        account_no: nonBlank(15).optional(),
        account_class: z.enum(ACCOUNT_CLASSES).optional(),
        subledger_kind: z.enum(SUBLEDGER_KINDS).optional(),
        system_role: nonBlank(60).optional(),
        form_6111_code: code4().optional(),
        search: nonBlank(60).optional(),
        is_active: z.boolean().optional(),
        limit: int32().min(1).max(500).optional(),
        offset: int32().min(0).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  master_vat_rules_list: {
    name: 'master_vat_rules_list',
    description: 'List tenant VAT rules with UUIDs, effective dates, statutory_rate_bps, and PCN874 tx types.',
    proc: 'ledger.gw_master_vat_rules_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    touches: ['ledger.vat_rules'],
    input: z
      .object({
        id: uuid().optional(),
        rule_code: nonBlank(32).optional(),
        direction: z.enum(['OUTPUT', 'INPUT']).optional(),
        pcn874_tx_type: z.enum(PCN874_TX_TYPES).optional(),
        as_of_date: isoDate().optional(),
        limit: int32().min(1).max(500).optional(),
        offset: int32().min(0).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  master_payment_terms_list: {
    name: 'master_payment_terms_list',
    description: 'List tenant payment terms (e.g. Immediate, Net 30, EOM+90) with UUIDs and offsets.',
    proc: 'ledger.gw_master_payment_terms_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    touches: ['ledger.payment_terms'],
    input: z
      .object({
        id: uuid().optional(),
        term_code: nonBlank(20).optional(),
        is_active: z.boolean().optional(),
        limit: int32().min(1).max(500).optional(),
        offset: int32().min(0).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  // -------------------------------------------------------------------------- Writers
  master_customer_upsert: {
    name: 'master_customer_upsert',
    description:
      'Create, update, or deactivate a customer with audit_events. Auto-creates a dedicated CUSTOMER GL account if gl_account_id is omitted.',
    proc: 'ledger.gw_master_customer_upsert',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    touches: ['ledger.customers', 'ledger.gl_accounts', 'ledger.audit_events'],
    input: z
      .object({
        id: uuid().optional(),
        customer_no: nonBlank(20).optional(),
        gl_account_id: uuid().optional(),
        billing_customer_id: uuid().nullable().optional(),
        customer_kind: z.enum(CUSTOMER_KINDS).optional(),
        is_walkin_b2c_pool: z.boolean().optional(),
        tax_classification: z.enum(CUSTOMER_TAX_CLASSES).optional(),
        legal_name: nonBlank(50).optional(),
        extended_name: nonBlank(100).nullable().optional(),
        english_name: nonBlank(80).nullable().optional(),
        vat_id: digits9().nullable().optional(),
        vat_union_id: digits9().nullable().optional(),
        passport_no_for_tourist: nonBlank(30).nullable().optional(),
        poison_permit_number: nonBlank(30).nullable().optional(),
        poison_permit_valid_until: isoDate().nullable().optional(),
        payment_term_id: uuid().nullable().optional(),
        credit_days: int32().min(0).max(3650).nullable().optional(),
        payment_days: int32().min(0).max(3650).nullable().optional(),
        credit_limit_agorot: safeInt().min(0).nullable().optional(),
        credit_hold: z.boolean().optional(),
        phone: nonBlank(15).nullable().optional(),
        fax: nonBlank(25).nullable().optional(),
        email: nonBlank(120).nullable().optional(),
        website: nonBlank(120).nullable().optional(),
        address_line1: nonBlank(80).nullable().optional(),
        address_line2: nonBlank(80).nullable().optional(),
        city: nonBlank(40).nullable().optional(),
        zip_code: nonBlank(16).nullable().optional(),
        country_name: nonBlank(40).nullable().optional(),
        customer_type_code: nonBlank(12).nullable().optional(),
        customer_type_desc: nonBlank(50).nullable().optional(),
        territory_code: nonBlank(12).nullable().optional(),
        territory_desc: nonBlank(50).nullable().optional(),
        agent_code: nonBlank(12).nullable().optional(),
        agent_name: nonBlank(60).nullable().optional(),
        status_desc: nonBlank(30).nullable().optional(),
        opened_date: isoDate().nullable().optional(),
        notes: z.string().max(4000).nullable().optional(),
        default_price_list_code: nonBlank(20).nullable().optional(),
        default_discount_bps: int32().min(0).max(10000).optional(),
        is_active: z.boolean().optional(),
      })
      .strict()
      .refine(
        (v) => v.id !== undefined || (v.customer_no !== undefined && v.legal_name !== undefined),
        'id or (customer_no and legal_name) is required',
      ),
    toArgs: (i) => [JSON.stringify(i)],
  },
  master_supplier_upsert: {
    name: 'master_supplier_upsert',
    description:
      'Create, update, or deactivate a supplier with audit_events (never mutates bank details directly — anti-BEC). Auto-creates a SUPPLIER GL account if omitted.',
    proc: 'ledger.gw_master_supplier_upsert',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    touches: ['ledger.suppliers', 'ledger.gl_accounts', 'ledger.audit_events'],
    input: z
      .object({
        id: uuid().optional(),
        supplier_no: nonBlank(20).optional(),
        form856_supplier_num: z.string().regex(/^[0-9]{1,14}$/, '1-14 digits').optional(),
        gl_account_id: uuid().optional(),
        supplier_kind: z.enum(SUPPLIER_KINDS).optional(),
        tax_classification: z.enum(SUPPLIER_TAX_CLASSES).optional(),
        residency_code_856: z.enum(['0', '2', '3', '5']).optional(),
        entity_type_856: z.enum(['0', '1', '2', '3']).optional(),
        legal_name: nonBlank(50).optional(),
        latin_name_856: z.string().regex(/^[A-Z ]{1,22}$/, 'uppercase Latin A-Z and spaces, max 22').nullable().optional(),
        vat_id: digits9().nullable().optional(),
        vat_union_id: digits9().nullable().optional(),
        income_tax_file_no: digits9().nullable().optional(),
        foreign_tax_id: nonBlank(30).nullable().optional(),
        occupation_856: nonBlank(14).nullable().optional(),
        default_deduction_type_856: z.string().regex(/^[0-9]{2}$/, '2 digits').optional(),
        default_system1000_section: int32().min(1).max(6).optional(),
        address: nonBlank(80).nullable().optional(),
        street: nonBlank(50).nullable().optional(),
        house_no: nonBlank(10).nullable().optional(),
        city: nonBlank(30).nullable().optional(),
        zip: nonBlank(8).nullable().optional(),
        country: nonBlank(30).nullable().optional(),
        country_code: country2().optional(),
        language: nonBlank(20).nullable().optional(),
        website: nonBlank(120).nullable().optional(),
        fax: nonBlank(25).nullable().optional(),
        payment_term_id: uuid().nullable().optional(),
        vat_registration_status: z.enum(['REGISTERED', 'UNREGISTERED']).optional(),
        avl_status: z.enum(['APPROVED', 'PROBATION', 'SUSPENDED', 'UNAPPROVED']).optional(),
        is_active: z.boolean().optional(),
      })
      .strict()
      .refine(
        (v) => v.id !== undefined || (v.supplier_no !== undefined && v.legal_name !== undefined),
        'id or (supplier_no and legal_name) is required',
      ),
    toArgs: (i) => [JSON.stringify(i)],
  },
  master_item_upsert: {
    name: 'master_item_upsert',
    description:
      'Create, update, or deactivate a Pack A item with audit_events. Respects frozen item_kind/base_uom/tracking after first use.',
    proc: 'ledger.gw_master_item_upsert',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    touches: ['ledger.items', 'ledger.audit_events'],
    input: z
      .object({
        id: uuid().optional(),
        internal_sku: nonBlank(20).optional(),
        universal_barcode: nonBlank(20).nullable().optional(),
        supplier_sku: nonBlank(20).nullable().optional(),
        item_name: nonBlank(50).optional(),
        name_en: nonBlank(80).nullable().optional(),
        item_kind: z.enum(ITEM_KINDS).optional(),
        family_id: uuid().nullable().optional(),
        base_uom: nonBlank(20).optional(),
        track_lots: z.boolean().optional(),
        track_serials: z.boolean().optional(),
        unit_weight_grams: safeInt().min(0).nullable().optional(),
        unit_volume_cm3: safeInt().min(0).nullable().optional(),
        default_vat_rule_id: uuid().nullable().optional(),
        preferred_supplier_id: uuid().nullable().optional(),
        hs_code: nonBlank(20).nullable().optional(),
        country_of_origin: country2().nullable().optional(),
        duty_rate_bps: int32().min(0).max(100000).nullable().optional(),
        min_stock_scaled4: safeInt().min(0).optional(),
        requires_incoming_qc: z.boolean().optional(),
        is_active: z.boolean().optional(),
      })
      .strict()
      .refine(
        (v) => v.id !== undefined || (v.internal_sku !== undefined && v.item_name !== undefined),
        'id or (internal_sku and item_name) is required',
      ),
    toArgs: (i) => [JSON.stringify(i)],
  },
  master_warehouse_upsert: {
    name: 'master_warehouse_upsert',
    description:
      'Create, update, or deactivate a Pack A warehouse with audit_events. Respects frozen warehouse_kind after first movement.',
    proc: 'ledger.gw_master_warehouse_upsert',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    touches: ['ledger.warehouses', 'ledger.audit_events'],
    input: z
      .object({
        id: uuid().optional(),
        warehouse_code: nonBlank(15).optional(),
        warehouse_name: nonBlank(50).optional(),
        branch_id: uuid().nullable().optional(),
        warehouse_kind: z.enum(WAREHOUSE_KINDS).optional(),
        is_atp_available: z.boolean().optional(),
        is_default_po_ship_to: z.boolean().optional(),
        holder_name: nonBlank(60).nullable().optional(),
        holder_address: nonBlank(100).nullable().optional(),
        is_default: z.boolean().optional(),
        storage_zone_group: z.enum(STORAGE_ZONES).optional(),
        is_active: z.boolean().optional(),
      })
      .strict()
      .refine(
        (v) => v.id !== undefined || (v.warehouse_code !== undefined && v.warehouse_name !== undefined),
        'id or (warehouse_code and warehouse_name) is required',
      ),
    toArgs: (i) => [JSON.stringify(i)],
  },
  master_account_upsert: {
    name: 'master_account_upsert',
    description:
      'Create, update, or deactivate a GL account (including trial_balance_code and Form 6111 codes) with audit_events.',
    proc: 'ledger.gw_master_account_upsert',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    touches: ['ledger.gl_accounts', 'ledger.audit_events'],
    input: z
      .object({
        id: uuid().optional(),
        account_no: nonBlank(15).optional(),
        account_name: nonBlank(50).optional(),
        account_class: z.enum(ACCOUNT_CLASSES).optional(),
        normal_side: z.enum(['DEBIT', 'CREDIT']).optional(),
        subledger_kind: z.enum(SUBLEDGER_KINDS).optional(),
        system_role: nonBlank(60).nullable().optional(),
        trial_balance_code: nonBlank(15).optional(),
        trial_balance_desc: nonBlank(30).optional(),
        form_6111_code: code4().nullable().optional(),
        form_6111_code_debit: code4().nullable().optional(),
        form_6111_code_credit: code4().nullable().optional(),
        parent_account_id: uuid().nullable().optional(),
        branch_id: uuid().nullable().optional(),
        default_currency: currency3().optional(),
        is_single_fx_currency: z.boolean().optional(),
        is_foreign: z.boolean().optional(),
        counterparty_vat_id: digits9().nullable().optional(),
        allow_manual_posting: z.boolean().optional(),
        require_reconciliation: z.boolean().optional(),
        is_active: z.boolean().optional(),
      })
      .strict()
      .refine(
        (v) => v.id !== undefined || (v.account_no !== undefined && v.account_name !== undefined && v.account_class !== undefined),
        'id or (account_no, account_name, and account_class) is required',
      ),
    toArgs: (i) => [JSON.stringify(i)],
  },
  master_vat_rule_upsert: {
    name: 'master_vat_rule_upsert',
    description:
      "Create or update a VAT rule (including 'R' import VAT rules) with integer statutory_rate_bps and audit_events.",
    proc: 'ledger.gw_master_vat_rule_upsert',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    touches: ['ledger.vat_rules', 'ledger.audit_events'],
    input: z
      .object({
        id: uuid().optional(),
        rule_code: nonBlank(32).optional(),
        description: nonBlank(200).optional(),
        direction: z.enum(['OUTPUT', 'INPUT']).optional(),
        effective_from: isoDate().optional(),
        effective_to: isoDate().nullable().optional(),
        statutory_rate_bps: int32().min(0).max(10000).optional(),
        deductible_num: int32().min(0).max(100).optional(),
        deductible_den: int32().min(1).max(100).optional(),
        report_in_pcn874: z.boolean().optional(),
        pcn874_tx_type: z.enum(PCN874_TX_TYPES).nullable().optional(),
        default_input_category: z.enum(['OTHER', 'EQUIPMENT']).nullable().optional(),
      })
      .strict()
      .refine(
        (v) =>
          v.id !== undefined ||
          (v.rule_code !== undefined &&
            v.description !== undefined &&
            v.direction !== undefined &&
            v.statutory_rate_bps !== undefined),
        'id or (rule_code, description, direction, and statutory_rate_bps) is required',
      ),
    toArgs: (i) => [JSON.stringify(i)],
  },
  master_bank_account_upsert: {
    name: 'master_bank_account_upsert',
    description:
      'Create, update, or deactivate a tenant bank account with audit_events. Auto-creates a BANK GL account if gl_account_id is omitted.',
    proc: 'ledger.gw_master_bank_account_upsert',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    touches: ['ledger.bank_accounts', 'ledger.gl_accounts', 'ledger.audit_events'],
    input: z
      .object({
        id: uuid().optional(),
        bank_account_code: nonBlank(20).optional(),
        account_label: nonBlank(60).optional(),
        institution_kind: z.enum(INSTITUTION_KINDS).optional(),
        bank_code: int32().min(1).max(999).nullable().optional(),
        branch_no: int32().min(1).max(9999).nullable().optional(),
        account_no_norm: nonBlank(20).optional(),
        iban: nonBlank(34).nullable().optional(),
        bic_swift: nonBlank(11).nullable().optional(),
        currency_code: currency3().optional(),
        gl_account_id: uuid().optional(),
        credit_facility_limit_agorot: safeInt().min(0).optional(),
        is_active: z.boolean().optional(),
      })
      .strict()
      .refine(
        (v) =>
          v.id !== undefined ||
          (v.bank_account_code !== undefined &&
            v.account_label !== undefined &&
            v.institution_kind !== undefined &&
            v.account_no_norm !== undefined),
        'id or (bank_account_code, account_label, institution_kind, and account_no_norm) is required',
      ),
    toArgs: (i) => [JSON.stringify(i)],
  },
  master_cashbox_upsert: {
    name: 'master_cashbox_upsert',
    description:
      'Create, update, or deactivate a tenant cashbox with audit_events. Auto-creates a CASH_BOX GL account if cash_gl_account_id is omitted.',
    proc: 'ledger.gw_master_cashbox_upsert',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    touches: ['ledger.cashboxes', 'ledger.gl_accounts', 'ledger.audit_events'],
    input: z
      .object({
        id: uuid().optional(),
        cashbox_code: nonBlank(20).optional(),
        cashbox_name: nonBlank(50).optional(),
        branch_id: uuid().nullable().optional(),
        currency_code: currency3().optional(),
        cash_gl_account_id: uuid().optional(),
        is_default: z.boolean().optional(),
        is_active: z.boolean().optional(),
      })
      .strict()
      .refine(
        (v) => v.id !== undefined || (v.cashbox_code !== undefined && v.cashbox_name !== undefined),
        'id or (cashbox_code and cashbox_name) is required',
      ),
    toArgs: (i) => [JSON.stringify(i)],
  },
  setup_company_update: {
    name: 'setup_company_update',
    description:
      'Console-only update of company statutory metadata with audit_events. Refuses vat_id/company_reg_id mutation once sealed.',
    proc: 'ledger.gw_setup_company_update',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: false,
    consoleOnly: true,
    touches: ['ledger.tenants', 'ledger.audit_events'],
    input: z
      .object({
        vat_id: digits9().optional(),
        company_reg_id: digits9().optional(),
        legal_name: nonBlank(50).optional(),
        deductions_file_no: z.string().regex(/^9[0-9]{8}$/, 'must match ^9[0-9]{8}$').nullable().optional(),
        street: nonBlank(50).nullable().optional(),
        house_no: nonBlank(10).nullable().optional(),
        city: nonBlank(30).nullable().optional(),
        zip: nonBlank(8).nullable().optional(),
        vat_basis: z.enum(['ACCRUAL', 'CASH']).optional(),
        vat_filing_frequency: z.enum(['MONTHLY', 'BIMONTHLY']).optional(),
        pcn874_report_type: z.enum(['1', '6']).optional(),
        requires_6111: z.boolean().optional(),
        esign_mode: z.enum(['PRINT_ONLY', 'SECURE_ONLY', 'CERTIFIED']).optional(),
        esign_ita_notice_sent_at: isoDate().nullable().optional(),
        esign_ita_notice_ref: nonBlank(80).nullable().optional(),
        delivery_note_exemption_ref: nonBlank(80).nullable().optional(),
        delivery_note_exemption_valid_until: isoDate().nullable().optional(),
        shaam_union_vat_id: digits9().nullable().optional(),
        shaam_authorized_company_id: digits9().nullable().optional(),
        payer_legal_status_856: z.enum(['1', '2', '3', '4', '5']).optional(),
        form856_contact_email: nonBlank(50).nullable().optional(),
        form856_preparer_phone: z.string().regex(/^[0-9]{10}$/, '10 digits').nullable().optional(),
        dealer_vat_status: z.enum(['AUTHORIZED', 'EXEMPT']).optional(),
        require_receipt_400_signer: z.boolean().optional(),
        masav_institution_code: z.string().regex(/^[0-9]{8}$/, '8 digits').nullable().optional(),
        masav_sender_code: z.string().regex(/^[0-9]{5}$/, '5 digits').nullable().optional(),
        restricted_check_policy: z.enum(['WARN', 'BLOCK_WITH_OVERRIDE']).optional(),
        proper_importer_reg_no: nonBlank(40).nullable().optional(),
        reverse_charge_foreign_supplier_id_mode: z
          .enum(['BLOCK', 'OWN_VAT_ID', 'SENTINEL_999999999'])
          .optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  master_customer_addresses_list: {
    name: 'master_customer_addresses_list',
    description: 'List billing and shipping addresses for a customer.',
    proc: 'ledger.gw_master_customer_addresses_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    touches: ['ledger.customer_addresses'],
    input: z.object({ customer_id: uuid().optional() }).strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  master_customer_address_upsert: {
    name: 'master_customer_address_upsert',
    description: 'Create or update a customer billing/shipping address.',
    proc: 'ledger.gw_master_customer_address_upsert',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    touches: ['ledger.customer_addresses'],
    input: z
      .object({
        id: uuid().optional(),
        customer_id: uuid(),
        address_kind: z.enum(['BILLING', 'SHIPPING']).optional(),
        dest_code: nonBlank(20).nullable().optional(),
        gln_code: nonBlank(20).nullable().optional(),
        street: nonBlank(50).nullable().optional(),
        house_no: nonBlank(10).nullable().optional(),
        city: nonBlank(30).nullable().optional(),
        zip: nonBlank(8).nullable().optional(),
        country: nonBlank(30).nullable().optional(),
        country_code: country2().optional(),
        is_default: z.boolean().optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
} satisfies Record<string, Operation>;

export const MASTER_SETUP_ROUTES: Route[] = [
  // Reads
  {
    method: 'GET',
    pattern: /^\/v1\/master\/customers\/([0-9a-fA-F-]{36})\/addresses$/,
    op: MASTER_SETUP_OPERATIONS.master_customer_addresses_list,
    input: (p) => ({ customer_id: p[1] }),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/master\/customers\/([0-9a-fA-F-]{36})\/addresses$/,
    op: MASTER_SETUP_OPERATIONS.master_customer_address_upsert,
    input: (p, _q, body) => ({ ...(typeof body === 'object' && body !== null ? (body as Record<string, unknown>) : {}), customer_id: p[1] }),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/master\/customers$/,
    op: MASTER_SETUP_OPERATIONS.master_customers_list,
    input: (_p, q) => {
      const raw = fromQuery(
        q,
        ['id', 'customer_no', 'vat_id', 'customer_kind', 'search', 'is_active', 'limit', 'offset'],
        ['limit', 'offset'],
      );
      if ('is_active' in raw) raw.is_active = parseBoolQuery(raw.is_active);
      return raw;
    },
  },
  {
    method: 'GET',
    pattern: /^\/v1\/master\/suppliers$/,
    op: MASTER_SETUP_OPERATIONS.master_suppliers_list,
    input: (_p, q) => {
      const raw = fromQuery(
        q,
        ['id', 'supplier_no', 'vat_id', 'supplier_kind', 'search', 'is_active', 'limit', 'offset'],
        ['limit', 'offset'],
      );
      if ('is_active' in raw) raw.is_active = parseBoolQuery(raw.is_active);
      return raw;
    },
  },
  {
    method: 'GET',
    pattern: /^\/v1\/master\/items$/,
    op: MASTER_SETUP_OPERATIONS.master_items_list,
    input: (_p, q) => {
      const raw = fromQuery(
        q,
        ['id', 'internal_sku', 'item_kind', 'family_id', 'search', 'is_active', 'limit', 'offset'],
        ['limit', 'offset'],
      );
      if ('is_active' in raw) raw.is_active = parseBoolQuery(raw.is_active);
      return raw;
    },
  },
  {
    method: 'GET',
    pattern: /^\/v1\/master\/warehouses$/,
    op: MASTER_SETUP_OPERATIONS.master_warehouses_list,
    input: (_p, q) => {
      const raw = fromQuery(
        q,
        ['id', 'warehouse_code', 'warehouse_kind', 'is_active', 'limit', 'offset'],
        ['limit', 'offset'],
      );
      if ('is_active' in raw) raw.is_active = parseBoolQuery(raw.is_active);
      return raw;
    },
  },
  {
    method: 'GET',
    pattern: /^\/v1\/master\/accounts$/,
    op: MASTER_SETUP_OPERATIONS.master_accounts_list,
    input: (_p, q) => {
      const raw = fromQuery(
        q,
        ['id', 'account_no', 'account_class', 'subledger_kind', 'system_role', 'form_6111_code', 'search', 'is_active', 'limit', 'offset'],
        ['limit', 'offset'],
      );
      if ('is_active' in raw) raw.is_active = parseBoolQuery(raw.is_active);
      return raw;
    },
  },
  {
    method: 'GET',
    pattern: /^\/v1\/master\/vat-rules$/,
    op: MASTER_SETUP_OPERATIONS.master_vat_rules_list,
    input: (_p, q) =>
      fromQuery(
        q,
        ['id', 'rule_code', 'direction', 'pcn874_tx_type', 'as_of_date', 'limit', 'offset'],
        ['limit', 'offset'],
      ),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/master\/payment-terms$/,
    op: MASTER_SETUP_OPERATIONS.master_payment_terms_list,
    input: (_p, q) => {
      const raw = fromQuery(
        q,
        ['id', 'term_code', 'is_active', 'limit', 'offset'],
        ['limit', 'offset'],
      );
      if ('is_active' in raw) raw.is_active = parseBoolQuery(raw.is_active);
      return raw;
    },
  },

  // Writers
  {
    method: 'POST',
    pattern: /^\/v1\/master\/customers$/,
    op: MASTER_SETUP_OPERATIONS.master_customer_upsert,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/master\/suppliers$/,
    op: MASTER_SETUP_OPERATIONS.master_supplier_upsert,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/master\/items$/,
    op: MASTER_SETUP_OPERATIONS.master_item_upsert,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/master\/warehouses$/,
    op: MASTER_SETUP_OPERATIONS.master_warehouse_upsert,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/master\/accounts$/,
    op: MASTER_SETUP_OPERATIONS.master_account_upsert,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/master\/vat-rules$/,
    op: MASTER_SETUP_OPERATIONS.master_vat_rule_upsert,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/master\/bank-accounts$/,
    op: MASTER_SETUP_OPERATIONS.master_bank_account_upsert,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/master\/cashboxes$/,
    op: MASTER_SETUP_OPERATIONS.master_cashbox_upsert,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/setup\/company$/,
    op: MASTER_SETUP_OPERATIONS.setup_company_update,
    status: 200,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
];

export const MASTER_SETUP_MODULE: RouteModule = {
  name: 'l5-master-setup',
  operations: MASTER_SETUP_OPERATIONS,
  routes: MASTER_SETUP_ROUTES,
};
