// WP-07 (payments-and-cheques): Payment lines on draft documents (D120), cheques register,
// supplier payment runs (Ring 3), System 1000 WHT certificate import (C-21), and console-only
// monthly Form 102 lock.
import { z } from 'zod';
import { isoDate } from './iso-date.js';
import type { Operation } from './operations.js';
import { fromQuery, int32, nonBlank, refuseDryRun, type Route, type RouteModule, UUID } from './route-kit.js';

const uuid = () => z.uuid();
const safeInt = () => z.int().refine((n) => Number.isSafeInteger(n), 'must be a safe integer');

const PAYMENT_METHODS = ['1', '2', '3', '4', '5', '6', '7', '8', '9'] as const;
const CHEQUE_STATUSES = [
  'IN_DRAWER',
  'ISSUED',
  'DEPOSITED_CUSTODY',
  'CLEARED',
  'BOUNCED',
  'REPLACED',
  'CANCELLED',
] as const;
const RAILS = [
  'MASAV_IL',
  'SWIFT_FX',
  'DOMESTIC_WIRE',
  'OUTGOING_CHECK',
  'FX_BROKER',
  'OPEN_BANKING_PISP',
] as const;

const paymentRunAllocationInput = z
  .object({
    allocation_target_kind: z.enum(['SUPPLIER_DOC_700', 'IMPORT_VAT_DECL', 'PO_PREPAYMENT']).optional(),
    supplier_document_id: uuid().optional(),
    customs_declaration_id: uuid().optional(),
    import_case_id: uuid().optional(),
    allocated_gross_agorot: safeInt().min(1),
    allocated_fx_minor: safeInt().min(1).optional(),
  })
  .strict();

const whtCertRecordInput = z
  .object({
    supplier_id: uuid().optional(),
    supplier_vat_id: z.string().regex(/^[0-9]{9}$/, '9-digit Israeli VAT ID').optional(),
    system1000_section_no: int32().min(1).max(6).optional(),
    system1000_code: nonBlank(20).optional(),
    cert_status: z.enum(['EXEMPT_99', 'REDUCED_RATE', 'NO_CERT_00', 'EXPIRED']).optional(),
    withholding_rate_pct: int32().min(0).max(100).optional(),
    wht_valid_from: isoDate(),
    wht_valid_to: isoDate(),
    wht_issued_at: isoDate().optional(),
    has_valid_bookkeeping_cert: z.boolean().optional(),
    bookkeeping_valid_from: isoDate().optional(),
    bookkeeping_valid_to: isoDate().optional(),
    bookkeeping_issued_at: isoDate().optional(),
    assessing_office_name_code: nonBlank(12).optional(),
  })
  .strict();

export const PAYMENTS_CHEQUES_OPERATIONS = {
  // ------------------------------------------------------------------ 1-2. Draft payment lines (D120)
  doc_upsert_payment_line: {
    name: 'doc_upsert_payment_line',
    description:
      'Add or update a D120 payment line on a DRAFT document (320, 400, 405, 410, 420). Enforces C-22 cash law limits and REG-14 non-open checks; recalculates totals on payment-only drafts.',
    proc: 'ledger.gw_doc_upsert_payment_line',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        document_id: uuid(),
        line_id: uuid().optional(),
        payment_line_no: int32().min(1).max(9999).optional(),
        payment_method: z.enum(PAYMENT_METHODS),
        amount_agorot: safeInt().refine((n) => n !== 0, 'amount_agorot must be non-zero'),
        check_id: uuid().optional(),
        bank_code: int32().min(0).optional(),
        bank_branch: int32().min(0).optional(),
        bank_account_norm: z.string().regex(/^[0-9]{1,15}$/, '1-15 digits').optional(),
        check_no_norm: z.string().regex(/^[0-9]{1,10}$/, '1-10 digits').optional(),
        is_non_negotiable_check: z.boolean().optional(),
        payee_name_specified: z.boolean().optional(),
        payee_name: nonBlank(100, 2).optional(),
        due_date: isoDate().optional(),
        acquirer_code: z.enum(['1', '2', '3', '4', '6']).optional(),
        card_brand_name: nonBlank(20).optional(),
        card_last4: z.string().regex(/^[0-9]{4}$/, '4 digits').optional(),
        credit_tx_type: z.enum(['1', '2', '3', '4', '5']).optional(),
        installments_count: int32().min(1).max(120).optional(),
        shva_auth_code: nonBlank(20).optional(),
        psp_tx_ref: nonBlank(80).optional(),
        card_acquirer_id: uuid().optional(),
        emv_tx_ref: nonBlank(64).optional(),
        entry_mode: z.enum(['EMV_CHIP', 'CONTACTLESS', 'ECOM_HOSTED']).optional(),
        psp_card_token_id: uuid().optional(),
        recipient_signer_name: nonBlank(100, 2).optional(),
        recipient_ack_ref: nonBlank(100).optional(),
        receipt_signer_exemption_kind: z
          .enum(['BANK_STANDING_ORDER', 'REMOTE_CARD_CLEARING', 'ELECTRONIC_AUTO_ACK'])
          .optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  doc_delete_payment_line: {
    name: 'doc_delete_payment_line',
    description:
      'Delete a D120 payment line on a DRAFT document (refuses finalized or non-DRAFT documents).',
    proc: 'ledger.gw_doc_delete_payment_line',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    destructive: true,
    input: z
      .object({
        document_id: uuid(),
        line_id: uuid(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  // ------------------------------------------------------------------ 3-4. Cheques
  cheque_create: {
    name: 'cheque_create',
    description:
      'Register an INCOMING or OUTGOING cheque (IN_DRAWER) with bank/branch/account/check_no/due_date/amount_agorot, optionally linking it to a DRAFT document.',
    proc: 'ledger.gw_cheque_create',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        direction: z.enum(['INCOMING', 'OUTGOING']).optional(),
        is_foreign: z.boolean().optional(),
        bank_code: int32().min(1).optional(),
        bank_branch: int32().min(0).optional(),
        bank_account_norm: z.string().regex(/^[0-9]{1,15}$/, '1-15 digits').optional(),
        check_no_norm: z.string().regex(/^[0-9]{1,10}$/, '1-10 digits'),
        issuer_name: nonBlank(50).optional(),
        payee_name: nonBlank(100, 2).optional(),
        drawer_is_counterparty: z.boolean().optional(),
        is_non_negotiable: z.boolean().optional(),
        currency_code: z.string().regex(/^[A-Z]{3}$/, '3-letter ISO currency').optional(),
        amount_agorot: safeInt().min(1),
        amount_minor: safeInt().min(1).optional(),
        due_date: isoDate(),
        customer_id: uuid().optional(),
        supplier_id: uuid().optional(),
        document_id: uuid().optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  cheque_list: {
    name: 'cheque_list',
    description:
      'List tenant cheques filtered by optional status, direction, customer_id, supplier_id, due_from, due_to, and limit.',
    proc: 'ledger.gw_cheque_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        status: z.enum(CHEQUE_STATUSES).optional(),
        direction: z.enum(['INCOMING', 'OUTGOING']).optional(),
        customer_id: uuid().optional(),
        supplier_id: uuid().optional(),
        due_from: isoDate().optional(),
        due_to: isoDate().optional(),
        limit: int32().min(1).max(200).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  // ------------------------------------------------------------------ 5-7. Supplier Payment Runs (Ring 3)
  payment_run_create: {
    name: 'payment_run_create',
    description: 'Create a DRAFT supplier payment run (Ring 3) on a tenant bank account.',
    proc: 'ledger.gw_payment_run_create',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        rail: z.enum(RAILS),
        source_bank_account_id: uuid(),
        payment_date: isoDate(),
        currency_code: z.string().regex(/^[A-Z]{3}$/, '3-letter ISO currency').optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  payment_run_add_item: {
    name: 'payment_run_add_item',
    description:
      'Add a supplier invoice/payment item to a DRAFT payment run. Automatically resolves effective_wht_rate() from System 1000 certificates and computes integer agorot WHT and net payable.',
    proc: 'ledger.gw_payment_run_add_item',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        payment_run_id: uuid(),
        supplier_id: uuid(),
        wht_system1000_section_no: int32().min(1).max(6).optional(),
        wht_deduction_type_code: z.string().regex(/^[0-9]{2}$/, '2-digit Form 856 deduction code').optional(),
        wht_withheld_by: z
          .enum(['PAYER', 'BANK_SEC170', 'EXEMPT_IMPORT_GOODS', 'NONE_EXEMPT_APPROVED'])
          .optional(),
        wht_base_mode: z.enum(['INC_VAT', 'EX_VAT']).optional(),
        wht_basis: z.enum(['GROSS', 'GROSS_UP']).optional(),
        wht_rate_pct_applied: int32().min(0).max(100).optional(),
        wht_override_token_id: uuid().optional(),
        foreign_exemption_ref: nonBlank(60).optional(),
        net_ex_vat_agorot: safeInt().min(0),
        vat_agorot: safeInt().min(0).optional(),
        expense_reimbursement_agorot: safeInt().min(0).optional(),
        fx_currency_code: z.string().regex(/^[A-Z]{3}$/, '3-letter ISO currency').optional(),
        fx_gross_minor: safeInt().min(1).optional(),
        fx_wht_minor: safeInt().min(0).optional(),
        fx_net_minor: safeInt().min(1).optional(),
        fx_rate_micros: safeInt().min(1).optional(),
        payee_reference_20: nonBlank(20).optional(),
        outgoing_check_id: uuid().optional(),
        supplier_document_id: uuid().optional(),
        allocations: z.array(paymentRunAllocationInput).min(1).max(200).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  payment_run_submit: {
    name: 'payment_run_submit',
    description:
      'Submit a DRAFT supplier payment run via ledger.submit_payment_run() (enforces allocations and WHT certificate gate; transitions to PENDING_APPROVAL).',
    proc: 'ledger.gw_payment_run_submit',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        payment_run_id: uuid(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  // ------------------------------------------------------------------ 8-9. WHT System 1000 & Form 102 Lock
  wht_cert_import_1000: {
    name: 'wht_cert_import_1000',
    description:
      'Import or upsert supplier System 1000 WHT certificate records (99 = 0% full exemption, 00 = no certificate / max withholding, 01..98 = reduced rate) so effective_wht_rate resolves them.',
    proc: 'ledger.gw_wht_cert_import_1000',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        system1000_file_sha256: z.string().regex(/^[0-9a-fA-F]{64}$/, '64 hex chars').optional(),
        records: z.array(whtCertRecordInput).min(1).max(500).optional(),
        supplier_id: uuid().optional(),
        supplier_vat_id: z.string().regex(/^[0-9]{9}$/, '9-digit Israeli VAT ID').optional(),
        system1000_section_no: int32().min(1).max(6).optional(),
        system1000_code: nonBlank(20).optional(),
        cert_status: z.enum(['EXEMPT_99', 'REDUCED_RATE', 'NO_CERT_00', 'EXPIRED']).optional(),
        withholding_rate_pct: int32().min(0).max(100).optional(),
        wht_valid_from: isoDate().optional(),
        wht_valid_to: isoDate().optional(),
        wht_issued_at: isoDate().optional(),
        has_valid_bookkeeping_cert: z.boolean().optional(),
        bookkeeping_valid_from: isoDate().optional(),
        bookkeeping_valid_to: isoDate().optional(),
        bookkeeping_issued_at: isoDate().optional(),
        assessing_office_name_code: nonBlank(12).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  wht_form102_lock: {
    name: 'wht_form102_lock',
    description:
      'Permanently lock a monthly Form 102 withholding period (SUPPLIER_WHT or PAYROLL). Console-only, irreversible, audited.',
    proc: 'ledger.gw_wht_form102_lock',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    // Console-only irreversible commit (matches route-modules.ts convention: console sessions do not use Idempotency-Key)
    write: false,
    mcp: false,
    consoleOnly: true,
    destructive: true,
    touches: ['ledger.form102_filings', 'ledger.lock_form102_filing'],
    input: z
      .object({
        filing_kind: z.enum(['SUPPLIER_WHT', 'PAYROLL']).optional(),
        tax_year: int32().min(2000).max(2100),
        tax_month: int32().min(1).max(12),
        approval_token_id: uuid().optional(),
        shaam_receipt_id: nonBlank(80).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
} satisfies Record<string, Operation>;

export const PAYMENTS_CHEQUES_ROUTES: Route[] = [
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/documents/(${UUID})/payment-lines$`),
    op: PAYMENTS_CHEQUES_OPERATIONS.doc_upsert_payment_line,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, document_id: p[0] }),
  },
  {
    // route-kit.ts Route.method allows 'GET' | 'POST' | 'PUT' (no 'DELETE'), matching repo /revoke and /cancel routes
    method: 'POST',
    pattern: new RegExp(`^/v1/documents/(${UUID})/payment-lines/(${UUID})/delete$`),
    op: PAYMENTS_CHEQUES_OPERATIONS.doc_delete_payment_line,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, document_id: p[0], line_id: p[1] }),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/cheques$/,
    op: PAYMENTS_CHEQUES_OPERATIONS.cheque_create,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/cheques$/,
    op: PAYMENTS_CHEQUES_OPERATIONS.cheque_list,
    input: (_p, q) =>
      fromQuery(q, ['status', 'direction', 'customer_id', 'supplier_id', 'due_from', 'due_to', 'limit'], ['limit']),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/payment-runs$/,
    op: PAYMENTS_CHEQUES_OPERATIONS.payment_run_create,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/payment-runs/(${UUID})/items$`),
    op: PAYMENTS_CHEQUES_OPERATIONS.payment_run_add_item,
    status: 201,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, payment_run_id: p[0] }),
  },
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/payment-runs/(${UUID})/submit$`),
    op: PAYMENTS_CHEQUES_OPERATIONS.payment_run_submit,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, payment_run_id: p[0] }),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/suppliers\/wht-certs\/import-1000$/,
    op: PAYMENTS_CHEQUES_OPERATIONS.wht_cert_import_1000,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/wht\/form-102\/lock$/,
    op: PAYMENTS_CHEQUES_OPERATIONS.wht_form102_lock,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
];

export const PAYMENTS_CHEQUES_MODULE: RouteModule = {
  name: 'wp07-payments-and-cheques',
  operations: PAYMENTS_CHEQUES_OPERATIONS,
  routes: PAYMENTS_CHEQUES_ROUTES,
};
