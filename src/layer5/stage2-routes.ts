// Gateway Stage 2 RouteModule (Item 11: OQ-01, OQ-11, OQ-45).
// Exposes core accounting routes (documents, journals, reports, statutory exports), period reopen preview + commit,
// and daily operational approval previews + commits over REST and MCP with Zod validation, Layer 6 RBAC, and
// Idempotency-Key enforcement on all write mutations.
import { z } from 'zod';
import { isoDate, isoDateTime } from './iso-date.js';
import type { Operation } from './operations.js';
import { fromQuery, int32, nonBlank, refuseDryRun, type Route, type RouteModule, UUID } from './route-kit.js';

const uuid = () => z.uuid();
const safeInt = () => z.int().refine((n) => Number.isSafeInteger(n), 'must be a safe integer');

const DOC_TYPES = [
  '100', '200', '205', '210', '300', '305', '310', '320', '330', '332', '340', '345',
  '400', '405', '410', '420', '500', '600', '610', '700', '710',
  '800', '810', '820', '830', '840', '900', '910',
] as const;

const LINK_KINDS = [
  'FULFILLMENT',
  'CONSOLIDATION',
  'CREDIT_AGAINST',
  'RETURN_AGAINST',
  'PROFORMA_CONVERT',
  'REVERSE_CHARGE_REISSUE',
  'RESERVATION_FULFILLMENT',
  'PAYMENT_AGAINST',
  'CORRECTION',
] as const;

const docLineBase = z.object({
  line_id: uuid().optional(),
  line_no: int32().min(1).max(9999).optional(),
  transaction_type: z.enum(['1', '2', '3']).optional(),
  item_id: uuid().optional(),
  item_family_code: nonBlank(32).optional(),
  description: nonBlank(30),
  trans_uom_desc: nonBlank(20).optional(),
  quantity_scaled4: safeInt().refine((n) => n !== 0, 'quantity_scaled4 must be non-zero'),
  unit_price_ex_vat_micros: safeInt().optional(),
  fx_unit_price_micros: safeInt().optional(),
  unit_price_fx_micros: safeInt().optional(),
  line_discount_agorot: safeInt().min(0).optional(),
  line_discount_fx_minor: safeInt().min(0).optional(),
  vat_rule_id: uuid().nullable().optional(),
  gl_account_override_id: uuid().optional(),
  line_account_id: uuid().optional(),
  gl_account_override_token_id: uuid().optional(),
  import_case_id: uuid().optional(),
  warehouse_id: uuid().optional(),
  to_warehouse_id: uuid().optional(),
  lot_id: uuid().optional(),
  is_financial_credit_only: z.boolean().optional(),
  is_financial_credit: z.boolean().optional(),
  original_unit_cost_micros: safeInt().min(0).optional(),
  source_document_line_id: uuid().optional(),
  source_line_id: uuid().optional(),
  link_kind: z.enum(LINK_KINDS).optional(),
  linked_qty_scaled4: safeInt().min(1).optional(),
  linked_amount_agorot: safeInt().min(1).optional(),
  is_primary_base_doc: z.boolean().optional(),
}).strict();

const docLineInput = docLineBase.refine(
  (v) =>
    v.unit_price_ex_vat_micros !== undefined ||
    v.fx_unit_price_micros !== undefined ||
    v.unit_price_fx_micros !== undefined ||
    v.item_id !== undefined,
  'unit_price_ex_vat_micros, fx_unit_price_micros, or item_id is required',
);

const journalLineInput = z.object({
  account_id: uuid(),
  side: z.enum(['DEBIT', 'CREDIT']),
  base_amount_agorot: safeInt().refine((n) => n !== 0, 'base_amount_agorot must be non-zero'),
  line_value_date: isoDate().optional(),
  line_ref_1: z.string().max(20).optional(),
  line_ref_2: z.string().max(20).optional(),
  line_memo: z.string().max(50).optional(),
}).strict();

const reconGlLine = z.object({
  journal_line_id: uuid(),
  allocated_signed_agorot: safeInt().refine((n) => n !== 0, 'allocated_signed_agorot must be non-zero'),
  allocated_fx_signed_minor: safeInt().optional(),
}).strict();

const reconBankLine = z.object({
  bank_feed_tx_id: uuid(),
  allocated_signed_agorot: safeInt().refine((n) => n !== 0, 'allocated_signed_agorot must be non-zero'),
  allocated_fx_signed_minor: safeInt().optional(),
}).strict();

export const STAGE2_OPERATIONS = {
  // ------------------------------------------------------------------ OQ-01: Documents
  doc_create_draft: {
    name: 'doc_create_draft',
    description: 'Create a DRAFT statutory document (optional initial lines). Kernel calculates VAT and totals in integer agorot.',
    proc: 'ledger.gw_doc_create_draft',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z.object({
      doc_type: z.enum(DOC_TYPES),
      doc_date: isoDate(),
      posting_date: isoDate().optional(),
      value_date: isoDate().optional(),
      due_date: isoDate().optional(),
      payment_term_id: uuid().optional(),
      payment_terms_days: int32().min(0).max(3650).optional(),
      series_id: uuid().optional(),
      branch_id: uuid().optional(),
      customer_id: uuid().optional(),
      supplier_id: uuid().optional(),
      supplier_doc_no: z.string().min(1).max(20).optional(),
      shipping_address_id: uuid().optional(),
      incoterms: z.string().min(1).max(10).optional(),
      original_document_id: uuid().optional(),
      credit_reason: nonBlank(120).optional(),
      credit_return_evidence_ref: nonBlank(120).optional(),
      is_financial_credit: z.boolean().optional(),
      is_financial_credit_only: z.boolean().optional(),
      tax_point_date: isoDate().optional(),
      tax_point_override_reason: nonBlank(120).optional(),
      customs_declaration_no: nonBlank(14).optional(),
      declaration_number: nonBlank(14).optional(),
      supplier_allocation_number_full: nonBlank(30).optional(),
      allocation_number: nonBlank(30).optional(),
      vat_period_id: uuid().optional(),
      dispatch_timestamp: isoDateTime().optional(),
      currency_code: z.string().regex(/^[A-Z]{3}$/, '3-letter ISO currency').optional(),
      fx_rate_micros: safeInt().min(1).optional(),
      fx_rate_unit: z.union([z.literal(1), z.literal(100), z.literal(1000)]).optional(),
      doc_discount_agorot: safeInt().min(0).optional(),
      notes: z.string().max(100).optional(),
      external_ref: z.string().max(64).optional(),
      lines: z.array(docLineInput).max(500).optional(),
    }).strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  doc_upsert_line: {
    name: 'doc_upsert_line',
    description: 'Add or update a line on a DRAFT document; Kernel recalculates line and header VAT/totals.',
    proc: 'ledger.gw_doc_upsert_line',
    argTypes: ['uuid', 'jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: docLineBase.extend({ document_id: uuid() }).strict().refine(
      (v) =>
        v.unit_price_ex_vat_micros !== undefined ||
        v.fx_unit_price_micros !== undefined ||
        v.unit_price_fx_micros !== undefined ||
        v.item_id !== undefined ||
        v.line_id !== undefined,
      'unit_price_ex_vat_micros, fx_unit_price_micros, item_id, or line_id is required',
    ),
    toArgs: (i) => {
      const { document_id, ...line } = i;
      return [document_id, JSON.stringify(line)];
    },
  },
  doc_finalize: {
    name: 'doc_finalize',
    description: 'Finalize/issue a DRAFT document (assigns gap-free doc_no, posts GL, triggers SHAAM if required). Mandatory Idempotency-Key.',
    proc: 'ledger.gw_doc_finalize',
    argTypes: ['uuid', 'uuid', 'uuid'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    destructive: true,
    input: z.object({
      document_id: uuid(),
      approval_token_id: uuid().optional(),
      override_token_id: uuid().optional(),
    }).strict(),
    toArgs: (i) => [i.document_id, i.approval_token_id ?? null, i.override_token_id ?? null],
  },
  doc_get: {
    name: 'doc_get',
    description: 'Read one document with its lines and statutory totals.',
    proc: 'ledger.gw_doc_get',
    argTypes: ['uuid'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z.object({ document_id: uuid() }).strict(),
    toArgs: (i) => [i.document_id],
  },
  doc_list: {
    name: 'doc_list',
    description: 'List documents filtered by doc_type, status, date range, and limit.',
    proc: 'ledger.gw_doc_list',
    argTypes: ['text', 'text', 'date', 'date', 'integer'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z.object({
      doc_type: z.enum(DOC_TYPES).optional(),
      status: z.enum(['DRAFT', 'PENDING_SHAAM', 'FINALIZED', 'CANCELLED_BEFORE_ISSUE', 'VOIDED_ORDER']).optional(),
      from: isoDate().optional(),
      to: isoDate().optional(),
      limit: int32().min(1).max(200).optional(),
    }).strict(),
    toArgs: (i) => [i.doc_type ?? null, i.status ?? null, i.from ?? null, i.to ?? null, i.limit ?? null],
  },

  // ------------------------------------------------------------------ OQ-01: Journals
  journal_post: {
    name: 'journal_post',
    description: 'Post a balanced manual journal entry. Mandatory Idempotency-Key.',
    proc: 'ledger.gw_journal_post',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    destructive: true,
    input: z.object({
      posting_date: isoDate(),
      doc_date: isoDate().optional(),
      value_date: isoDate().optional(),
      fiscal_period_id: uuid().optional(),
      branch_id: uuid().optional(),
      entry_mode: z.enum(['GENERAL', 'ADJUSTING', 'ACCRUAL', 'BANK_FEE_INTEREST', 'FX_DIFF', 'RECON_ADJ']).optional(),
      entry_type_label: nonBlank(15).optional(),
      ref_1: z.string().max(20).optional(),
      ref_2: z.string().max(20).optional(),
      description: z.string().max(50).optional(),
      external_ref: z.string().max(64).optional(),
      approval_token_id: uuid().optional(),
      lines: z.array(journalLineInput).min(2).max(500),
    }).strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  journal_reverse: {
    name: 'journal_reverse',
    description: 'Reverse (storno) a posted journal entry. Mandatory Idempotency-Key.',
    proc: 'ledger.gw_journal_reverse',
    argTypes: ['uuid', 'date'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    destructive: true,
    input: z.object({
      journal_entry_id: uuid(),
      posting_date: isoDate().optional(),
    }).strict(),
    toArgs: (i) => [i.journal_entry_id, i.posting_date ?? null],
  },
  journal_get: {
    name: 'journal_get',
    description: 'Read one journal entry with its lines.',
    proc: 'ledger.gw_journal_get',
    argTypes: ['uuid'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z.object({ journal_entry_id: uuid() }).strict(),
    toArgs: (i) => [i.journal_entry_id],
  },
  journal_list: {
    name: 'journal_list',
    description: 'List journal entries filtered by status, date range, and limit.',
    proc: 'ledger.gw_journal_list',
    argTypes: ['text', 'date', 'date', 'integer'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z.object({
      status: z.enum(['DRAFT', 'POSTED']).optional(),
      from: isoDate().optional(),
      to: isoDate().optional(),
      limit: int32().min(1).max(200).optional(),
    }).strict(),
    toArgs: (i) => [i.status ?? null, i.from ?? null, i.to ?? null, i.limit ?? null],
  },

  // ------------------------------------------------------------------ OQ-01: Reports
  report_trial_balance: {
    name: 'report_trial_balance',
    description: 'Read Trial Balance report (v_trial_balance) with Annex E(a) statutory headers and end-of-output marker.',
    proc: 'ledger.gw_report_trial_balance',
    argTypes: ['date', 'date', 'text'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z.object({
      from: isoDate().optional(),
      to: isoDate().optional(),
      period_code: z.string().min(1).max(20).optional(),
    }).strict(),
    toArgs: (i) => [i.from ?? null, i.to ?? null, i.period_code ?? null],
  },
  report_general_ledger: {
    name: 'report_general_ledger',
    description: 'Read General Ledger / account statement (v_account_ledger_report).',
    proc: 'ledger.gw_report_general_ledger',
    argTypes: ['uuid', 'date', 'date', 'integer'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z.object({
      account_id: uuid().optional(),
      from: isoDate().optional(),
      to: isoDate().optional(),
      limit: int32().min(1).max(1000).optional(),
    }).strict(),
    toArgs: (i) => [i.account_id ?? null, i.from ?? null, i.to ?? null, i.limit ?? null],
  },
  report_ar_ap_aging: {
    name: 'report_ar_ap_aging',
    description: 'Read AR/AP Aging report (v_ar_ap_aging) bucketed in Israeli time.',
    proc: 'ledger.gw_report_ar_ap_aging',
    argTypes: ['text'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z.object({
      side: z.enum(['AR', 'AP']).optional(),
    }).strict(),
    toArgs: (i) => [i.side ?? null],
  },
  report_vat_summary: {
    name: 'report_vat_summary',
    description: 'Read VAT summary workpaper (v_pcn874_workpaper) by period.',
    proc: 'ledger.gw_report_vat_summary',
    argTypes: ['text', 'date', 'date'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z.object({
      period_code: z.string().min(1).max(20).optional(),
      from: isoDate().optional(),
      to: isoDate().optional(),
    }).strict(),
    toArgs: (i) => [i.period_code ?? null, i.from ?? null, i.to ?? null],
  },

  // ------------------------------------------------------------------ OQ-01: Statutory Exports
  export_open_format_131: {
    name: 'export_open_format_131',
    description: 'Read Open Format 1.31 document summary and recorded statutory export runs.',
    proc: 'ledger.gw_export_open_format_131',
    argTypes: ['date', 'date'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z.object({
      from: isoDate().optional(),
      to: isoDate().optional(),
    }).strict(),
    toArgs: (i) => [i.from ?? null, i.to ?? null],
  },
  export_pcn874: {
    name: 'export_pcn874',
    description: 'Read PCN874 VAT filing workpaper and recorded PCN874 statutory exports.',
    proc: 'ledger.gw_export_pcn874',
    argTypes: ['text', 'date', 'date'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z.object({
      period_code: z.string().min(1).max(20).optional(),
      from: isoDate().optional(),
      to: isoDate().optional(),
    }).strict(),
    toArgs: (i) => [i.period_code ?? null, i.from ?? null, i.to ?? null],
  },
  export_form_856: {
    name: 'export_form_856',
    description: 'Read Form 856 annual withholding tax summary.',
    proc: 'ledger.gw_export_form_856',
    argTypes: ['smallint'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z.object({
      tax_year: int32().min(2000).max(2100).optional(),
    }).strict(),
    toArgs: (i) => [i.tax_year ?? null],
  },
  export_form_6111: {
    name: 'export_form_6111',
    description: 'Read Form 6111 financial statement summary.',
    proc: 'ledger.gw_export_form_6111',
    argTypes: ['date', 'date'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z.object({
      from: isoDate().optional(),
      to: isoDate().optional(),
    }).strict(),
    toArgs: (i) => [i.from ?? null, i.to ?? null],
  },

  // ------------------------------------------------------------------ OQ-11: Period Reopen
  reopen_period_preview: {
    name: 'reopen_period_preview',
    description: 'Preview reopening a closed fiscal period (REOPEN_PERIOD). Returns preview_id for console approval.',
    proc: 'ledger.reopen_period_approval_preview',
    argTypes: ['uuid'],
    roleKind: 'PREVIEW',
    write: false,
    mcp: true,
    input: z.object({ fiscal_period_id: uuid() }).strict(),
    toArgs: (i) => [i.fiscal_period_id],
  },
  reopen_period_commit: {
    name: 'reopen_period_commit',
    description: 'Commit reopening a closed fiscal period with a console-approved REOPEN_PERIOD approval_token_id.',
    proc: 'ledger.gw_reopen_period_commit',
    argTypes: ['uuid', 'uuid'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    destructive: true,
    input: z.object({
      fiscal_period_id: uuid(),
      approval_token_id: uuid(),
    }).strict(),
    toArgs: (i) => [i.fiscal_period_id, i.approval_token_id],
  },

  // ------------------------------------------------------------------ OQ-45: Daily Operational Previews & Commits
  override_negative_stock_preview: {
    name: 'override_negative_stock_preview',
    description: 'Preview a negative-stock override (OVERRIDE_NEGATIVE_STOCK) for a DRAFT document. Returns preview_id for console approval.',
    proc: 'ledger.override_negative_stock_approval_preview',
    argTypes: ['uuid'],
    roleKind: 'PREVIEW',
    write: false,
    mcp: true,
    input: z.object({ document_id: uuid() }).strict(),
    toArgs: (i) => [i.document_id],
  },
  override_below_cost_preview: {
    name: 'override_below_cost_preview',
    description: 'Preview a below-cost sale override (OVERRIDE_BELOW_COST) for a DRAFT sales document. Returns preview_id for console approval.',
    proc: 'ledger.override_below_cost_approval_preview',
    argTypes: ['uuid'],
    roleKind: 'PREVIEW',
    write: false,
    mcp: true,
    input: z.object({ document_id: uuid() }).strict(),
    toArgs: (i) => [i.document_id],
  },
  manual_bank_match_override_preview: {
    name: 'manual_bank_match_override_preview',
    description: 'Preview a one-sided bank/card manual match override (MANUAL_BANK_MATCH_OVERRIDE). Returns preview_id for console approval.',
    proc: 'ledger.manual_bank_match_override_approval_preview',
    argTypes: ['text', 'uuid', 'date', 'jsonb', 'jsonb'],
    roleKind: 'PREVIEW',
    write: false,
    mcp: true,
    input: z.object({
      scope: z.enum(['EXTERNAL_BANK_ONESIDED', 'EXTERNAL_CARD_ONESIDED']),
      account_id: uuid(),
      recon_date: isoDate(),
      gl_lines: z.array(reconGlLine).max(200).optional(),
      bank_lines: z.array(reconBankLine).min(1).max(200),
    }).strict(),
    toArgs: (i) => [i.scope, i.account_id, i.recon_date, JSON.stringify(i.gl_lines ?? []), JSON.stringify(i.bank_lines)],
  },
  external_recon_commit: {
    name: 'external_recon_commit',
    description: 'Commit an external bank/card reconciliation (with optional MANUAL_BANK_MATCH_OVERRIDE approval token).',
    proc: 'ledger.gw_external_recon_commit',
    argTypes: ['text', 'uuid', 'date', 'jsonb', 'jsonb', 'uuid'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    destructive: true,
    input: z.object({
      scope: z.enum(['EXTERNAL_BANK', 'EXTERNAL_CARD', 'EXTERNAL_BANK_ONESIDED', 'EXTERNAL_CARD_ONESIDED']),
      account_id: uuid(),
      recon_date: isoDate(),
      gl_lines: z.array(reconGlLine).max(200).optional(),
      bank_lines: z.array(reconBankLine).min(1).max(200),
      override_token_id: uuid().optional(),
    }).strict(),
    toArgs: (i) => [
      i.scope, i.account_id, i.recon_date,
      JSON.stringify(i.gl_lines ?? []), JSON.stringify(i.bank_lines),
      i.override_token_id ?? null,
    ],
  },
  fx_reval_preview: {
    name: 'fx_reval_preview',
    description: 'Preview an FX revaluation posting (APPROVE_FX_REVAL) for a regular fiscal period.',
    proc: 'ledger.approve_fx_reval_approval_preview',
    argTypes: ['uuid', 'text'],
    roleKind: 'PREVIEW',
    write: false,
    mcp: true,
    input: z.object({
      fiscal_period_id: uuid(),
      source: z.enum(['BOI_OFFICIAL', 'MANUAL_OVERRIDE']).optional(),
    }).strict(),
    toArgs: (i) => [i.fiscal_period_id, i.source ?? 'MANUAL_OVERRIDE'],
  },
  fx_reval_post: {
    name: 'fx_reval_post',
    description: 'Post a period FX revaluation (with APPROVE_FX_REVAL token for MANUAL_OVERRIDE).',
    proc: 'ledger.gw_fx_reval_post',
    argTypes: ['uuid', 'text', 'uuid'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    destructive: true,
    input: z.object({
      fiscal_period_id: uuid(),
      source: z.enum(['BOI_OFFICIAL', 'MANUAL_OVERRIDE']).optional(),
      approval_token_id: uuid().optional(),
    }).strict(),
    toArgs: (i) => [i.fiscal_period_id, i.source ?? 'BOI_OFFICIAL', i.approval_token_id ?? null],
  },
  void_fx_reval_preview: {
    name: 'void_fx_reval_preview',
    description: 'Preview voiding a POSTED FX revaluation run (VOID_FX_REVAL).',
    proc: 'ledger.void_fx_reval_approval_preview',
    argTypes: ['uuid'],
    roleKind: 'PREVIEW',
    write: false,
    mcp: true,
    input: z.object({ run_id: uuid() }).strict(),
    toArgs: (i) => [i.run_id],
  },
  fx_reval_void: {
    name: 'fx_reval_void',
    description: 'Void a POSTED FX revaluation run in the same period with a VOID_FX_REVAL approval token.',
    proc: 'ledger.gw_fx_reval_void',
    argTypes: ['uuid', 'uuid'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    destructive: true,
    input: z.object({
      run_id: uuid(),
      approval_token_id: uuid(),
    }).strict(),
    toArgs: (i) => [i.run_id, i.approval_token_id],
  },
  payment_run_preview: {
    name: 'payment_run_preview',
    description: 'Preview approving a PENDING_APPROVAL supplier payment run (APPROVE_PAYMENT_RUN).',
    proc: 'ledger.approve_payment_run_approval_preview',
    argTypes: ['uuid'],
    roleKind: 'PREVIEW',
    write: false,
    mcp: true,
    input: z.object({ run_id: uuid() }).strict(),
    toArgs: (i) => [i.run_id],
  },
  payment_run_commit: {
    name: 'payment_run_commit',
    description: 'Approve a PENDING_APPROVAL supplier payment run with an APPROVE_PAYMENT_RUN approval token.',
    proc: 'ledger.gw_payment_run_approve',
    argTypes: ['uuid', 'uuid'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    destructive: true,
    input: z.object({
      run_id: uuid(),
      approval_token_id: uuid(),
    }).strict(),
    toArgs: (i) => [i.run_id, i.approval_token_id],
  },
  masav_debit_run_preview: {
    name: 'masav_debit_run_preview',
    description: 'Preview approving a SUBMITTED MASAV direct-debit run (APPROVE_MASAV_DEBIT_RUN).',
    proc: 'ledger.approve_masav_debit_run_approval_preview',
    argTypes: ['uuid'],
    roleKind: 'PREVIEW',
    write: false,
    mcp: true,
    input: z.object({ run_id: uuid() }).strict(),
    toArgs: (i) => [i.run_id],
  },
  masav_debit_run_commit: {
    name: 'masav_debit_run_commit',
    description: 'Approve a SUBMITTED MASAV direct-debit run with an APPROVE_MASAV_DEBIT_RUN approval token.',
    proc: 'ledger.gw_masav_debit_run_approve',
    argTypes: ['uuid', 'uuid'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    destructive: true,
    input: z.object({
      run_id: uuid(),
      approval_token_id: uuid(),
    }).strict(),
    toArgs: (i) => [i.run_id, i.approval_token_id],
  },
} satisfies Record<string, Operation>;

const STAGE2_ROUTES: Route[] = [
  // Documents
  {
    method: 'POST', pattern: /^\/v1\/documents$/, op: STAGE2_OPERATIONS.doc_create_draft, status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST', pattern: new RegExp(`^/v1/documents/(${UUID})/lines$`), op: STAGE2_OPERATIONS.doc_upsert_line,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, document_id: p[0] }),
  },
  {
    method: 'POST', pattern: new RegExp(`^/v1/documents/(${UUID})/finalize$`), op: STAGE2_OPERATIONS.doc_finalize,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, document_id: p[0] }),
  },
  {
    method: 'GET', pattern: new RegExp(`^/v1/documents/(${UUID})$`), op: STAGE2_OPERATIONS.doc_get,
    input: (p, q) => ({ ...fromQuery(q, []), document_id: p[0] }),
  },
  {
    method: 'GET', pattern: /^\/v1\/documents$/, op: STAGE2_OPERATIONS.doc_list,
    input: (_p, q) => fromQuery(q, ['doc_type', 'status', 'from', 'to', 'limit'], ['limit']),
  },

  // Journals
  {
    method: 'POST', pattern: /^\/v1\/journals$/, op: STAGE2_OPERATIONS.journal_post, status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST', pattern: new RegExp(`^/v1/journals/(${UUID})/reverse$`), op: STAGE2_OPERATIONS.journal_reverse,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, journal_entry_id: p[0] }),
  },
  {
    method: 'GET', pattern: new RegExp(`^/v1/journals/(${UUID})$`), op: STAGE2_OPERATIONS.journal_get,
    input: (p, q) => ({ ...fromQuery(q, []), journal_entry_id: p[0] }),
  },
  {
    method: 'GET', pattern: /^\/v1\/journals$/, op: STAGE2_OPERATIONS.journal_list,
    input: (_p, q) => fromQuery(q, ['status', 'from', 'to', 'limit'], ['limit']),
  },

  // Reports
  {
    method: 'GET', pattern: /^\/v1\/reports\/trial-balance$/, op: STAGE2_OPERATIONS.report_trial_balance,
    input: (_p, q) => fromQuery(q, ['from', 'to', 'period_code']),
  },
  {
    method: 'GET', pattern: /^\/v1\/reports\/general-ledger$/, op: STAGE2_OPERATIONS.report_general_ledger,
    input: (_p, q) => fromQuery(q, ['account_id', 'from', 'to', 'limit'], ['limit']),
  },
  {
    method: 'GET', pattern: /^\/v1\/reports\/ar-ap-aging$/, op: STAGE2_OPERATIONS.report_ar_ap_aging,
    input: (_p, q) => fromQuery(q, ['side']),
  },
  {
    method: 'GET', pattern: /^\/v1\/reports\/vat-summary$/, op: STAGE2_OPERATIONS.report_vat_summary,
    input: (_p, q) => fromQuery(q, ['period_code', 'from', 'to']),
  },

  // Statutory Exports
  {
    method: 'GET', pattern: /^\/v1\/exports\/open-format-131$/, op: STAGE2_OPERATIONS.export_open_format_131,
    input: (_p, q) => fromQuery(q, ['from', 'to']),
  },
  {
    method: 'GET', pattern: /^\/v1\/exports\/pcn874$/, op: STAGE2_OPERATIONS.export_pcn874,
    input: (_p, q) => fromQuery(q, ['period_code', 'from', 'to']),
  },
  {
    method: 'GET', pattern: /^\/v1\/exports\/form-856$/, op: STAGE2_OPERATIONS.export_form_856,
    input: (_p, q) => fromQuery(q, ['tax_year'], ['tax_year']),
  },
  {
    method: 'GET', pattern: /^\/v1\/exports\/form-6111$/, op: STAGE2_OPERATIONS.export_form_6111,
    input: (_p, q) => fromQuery(q, ['from', 'to']),
  },

  // OQ-11: Period Reopen
  {
    method: 'POST', pattern: /^\/v1\/previews\/reopen-period$/, op: STAGE2_OPERATIONS.reopen_period_preview, status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST', pattern: new RegExp(`^/v1/fiscal-periods/(${UUID})/reopen$`), op: STAGE2_OPERATIONS.reopen_period_commit,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, fiscal_period_id: p[0] }),
  },

  // OQ-45: Daily Operational Previews & Commits
  {
    method: 'POST', pattern: /^\/v1\/previews\/override-negative-stock$/, op: STAGE2_OPERATIONS.override_negative_stock_preview, status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST', pattern: /^\/v1\/previews\/override-below-cost$/, op: STAGE2_OPERATIONS.override_below_cost_preview, status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST', pattern: /^\/v1\/previews\/manual-bank-match-override$/, op: STAGE2_OPERATIONS.manual_bank_match_override_preview, status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST', pattern: /^\/v1\/reconciliations\/external$/, op: STAGE2_OPERATIONS.external_recon_commit, status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST', pattern: /^\/v1\/previews\/approve-fx-reval$/, op: STAGE2_OPERATIONS.fx_reval_preview, status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST', pattern: /^\/v1\/fx-revaluations$/, op: STAGE2_OPERATIONS.fx_reval_post, status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST', pattern: /^\/v1\/previews\/void-fx-reval$/, op: STAGE2_OPERATIONS.void_fx_reval_preview, status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST', pattern: new RegExp(`^/v1/fx-revaluations/(${UUID})/void$`), op: STAGE2_OPERATIONS.fx_reval_void,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, run_id: p[0] }),
  },
  {
    method: 'POST', pattern: /^\/v1\/previews\/approve-payment-run$/, op: STAGE2_OPERATIONS.payment_run_preview, status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST', pattern: new RegExp(`^/v1/payment-runs/(${UUID})/approve$`), op: STAGE2_OPERATIONS.payment_run_commit,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, run_id: p[0] }),
  },
  {
    method: 'POST', pattern: /^\/v1\/previews\/approve-masav-debit-run$/, op: STAGE2_OPERATIONS.masav_debit_run_preview, status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST', pattern: new RegExp(`^/v1/masav-debit-runs/(${UUID})/approve$`), op: STAGE2_OPERATIONS.masav_debit_run_commit,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, run_id: p[0] }),
  },
];

export const STAGE2_MODULE: RouteModule = {
  name: 'l5-stage2',
  operations: STAGE2_OPERATIONS,
  routes: STAGE2_ROUTES,
};
