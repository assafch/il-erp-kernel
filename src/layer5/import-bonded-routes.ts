// Import & Bonded Release RouteModule (WP-19: import-and-bonded-release).
// Exposes Pack B import cases, landed-cost lines (ILS + FX, all 5 allocation
// methods), read-only dry-run allocation preview, customs declarations (14->9
// digit PCN874 R reference), bonded warehouse releases, 5 Pack B approval
// previews & posting actions, controlled case reopen, and landed-cost case
// report over REST and MCP with strict Zod validation and integer-only BIGINT
// money/quantities.
import { z } from 'zod';
import { isoDate } from './iso-date.js';
import type { Operation } from './operations.js';
import { int32, nonBlank, refuseDryRun, type Route, type RouteModule, UUID } from './route-kit.js';

const uuid = () => z.uuid();
const safeInt = () => z.int().refine((n) => Number.isSafeInteger(n), 'must be a safe integer');

const ALLOCATION_METHOD = z.enum([
  'VALUE',
  'WEIGHT',
  'VOLUME',
  'QUANTITY',
  'CUSTOMS_DUTY',
  'BY_FOB_VALUE',
  'BY_WEIGHT',
  'BY_VOLUME',
  'BY_QUANTITY',
  'BY_TARIFF_DUTY',
]);

const PACK_B_ACTION = z.enum([
  'POST_IMPORT_ESTIMATE',
  'POST_ESTIMATED_LANDED_COST',
  'POST_IMPORT_VAT',
  'POST_BONDED_RELEASE',
  'RELEASE_BONDED_WAREHOUSE',
  'CLOSE_IMPORT_CASE',
  'POST_IMPORT_SUPPLEMENTARY',
  'POST_SUPPLEMENTARY_IMPORT_COST',
]);

const costCategory = z.enum([
  'FREIGHT_SEA_AIR',
  'INSURANCE',
  'CUSTOMS_DUTY',
  'PURCHASE_TAX',
  'PORT_FEES',
  'CUSTOMS_BROKER_FEE',
  'LOCAL_TRUCKING',
  'STORAGE_DEMURRAGE',
  'LAB_STANDARDS_FEE',
  'OTHER_CAPITALIZABLE',
]);

const declarationLineInput = z
  .object({
    line_no: int32().min(1).optional(),
    item_id: uuid(),
    hs_code: z.string().regex(/^[0-9]{8,10}$/, 'must be an 8-10 digit HS code'),
    customs_value_agorot: safeInt().min(0),
    duty_agorot: safeInt().min(0).optional(),
    purchase_tax_agorot: safeInt().min(0).optional(),
    vat_agorot: safeInt().min(0).optional(),
  })
  .strict();

const bondedReleaseLineInput = z
  .object({
    line_no: int32().min(1).optional(),
    item_id: uuid(),
    lot_id: uuid().nullable().optional(),
    source_cost_layer_id: uuid().nullable().optional(),
    released_qty_scaled4: safeInt().min(1),
    allocated_duty_agorot: safeInt().min(0).optional(),
    allocated_purchase_tax_agorot: safeInt().min(0).optional(),
    allocated_other_release_costs_agorot: safeInt().min(0).optional(),
  })
  .strict();

export const IMPORT_BONDED_OPERATIONS = {
  import_case_upsert: {
    name: 'import_case_upsert',
    description:
      'Create or update a Pack B import case header, advance its open lifecycle status, and optionally link 600 GRN or trade documents.',
    proc: 'ledger.gw_import_case_upsert',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    touches: ['ledger.import_cases', 'ledger.import_case_documents', 'ledger.document_lines'],
    input: z
      .object({
        id: uuid().optional(),
        import_no: nonBlank(20).optional(),
        supplier_id: uuid().optional(),
        customs_broker_supplier_id: uuid().nullable().optional(),
        incoterms: z.enum(['EXW', 'FCA', 'FOB', 'CFR', 'CIF', 'DAP', 'DDP']).optional(),
        origin_country_code: z.string().regex(/^[A-Z]{2}$/, 'must be ISO-3166 alpha-2').optional(),
        trade_agreement: z.enum(['NONE', 'EU_EUR1', 'US_FTA', 'UK_FTA', 'OTHER_FTA']).optional(),
        transport_doc_kind: z.enum(['BL', 'AWB']).nullable().optional(),
        transport_doc_no: nonBlank(40).nullable().optional(),
        bl_awb_attachment_id: uuid().nullable().optional(),
        origin_proof_attachment_id: uuid().nullable().optional(),
        currency_code: z.string().regex(/^[A-Z]{3}$/, 'must be ISO-4217 code').optional(),
        destination_warehouse_id: uuid().optional(),
        status: z.enum(['DRAFT', 'IN_TRANSIT', 'BONDED_STORED', 'CLEARED_PROVISIONAL', 'CANCELLED']).optional(),
        fob_total_fx_minor: safeInt().min(0).optional(),
        fob_total_base_agorot: safeInt().min(0).optional(),
        bl_number: nonBlank(50).nullable().optional(),
        vessel_name: nonBlank(80).nullable().optional(),
        container_number: nonBlank(30).nullable().optional(),
        etd: isoDate().nullable().optional(),
        eta: isoDate().nullable().optional(),
        port_of_loading: nonBlank(60).nullable().optional(),
        port_of_discharge: nonBlank(60).nullable().optional(),
        grn_document_ids: z.array(uuid()).max(200).optional(),
        link_documents: z
          .array(
            z
              .object({
                document_id: uuid(),
                link_role: z.enum(['PURCHASE_ORDER', 'GOODS_RECEIPT', 'SUPPLIER_INVOICE', 'BROKER_BILL', 'FREIGHT_BILL']),
              })
              .strict(),
          )
          .max(200)
          .optional(),
      })
      .strict()
      .refine(
        (v) =>
          v.id !== undefined ||
          (v.import_no !== undefined &&
            v.supplier_id !== undefined &&
            v.incoterms !== undefined &&
            v.origin_country_code !== undefined &&
            v.currency_code !== undefined &&
            v.destination_warehouse_id !== undefined),
        'id or (import_no, supplier_id, incoterms, origin_country_code, currency_code, destination_warehouse_id) is required',
      ),
    toArgs: (i) => [JSON.stringify(i)],
  },
  import_cost_line_upsert: {
    name: 'import_cost_line_upsert',
    description:
      'Create or update a Pack B import case landed-cost line (ILS or FX converted via exact BIGINT math) with VALUE/WEIGHT/VOLUME/QUANTITY/CUSTOMS_DUTY allocation method.',
    proc: 'ledger.gw_import_cost_line_upsert',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    touches: ['ledger.import_case_cost_lines', 'ledger.import_cases'],
    input: z
      .object({
        id: uuid().optional(),
        import_case_id: uuid(),
        cost_category: costCategory,
        cost_stage: z.enum(['ESTIMATED_ACCRUAL', 'ACTUAL_INVOICED', 'SUPPLEMENTARY_ACTUAL']).optional(),
        allocation_method: ALLOCATION_METHOD.optional(),
        supplier_document_id: uuid().nullable().optional(),
        supplier_document_line_id: uuid().nullable().optional(),
        customs_declaration_id: uuid().nullable().optional(),
        amount_ex_vat_agorot: safeInt().optional(),
        fx_currency_code: z.string().regex(/^[A-Z]{3}$/, 'must be ISO-4217 code').nullable().optional(),
        fx_amount_minor: safeInt().nullable().optional(),
        fx_rate_micros: safeInt().min(1).nullable().optional(),
        notes: z.string().max(100).nullable().optional(),
      })
      .strict()
      .refine(
        (v) =>
          (v.fx_currency_code && v.fx_currency_code !== 'ILS'
            ? v.fx_amount_minor !== undefined && v.fx_amount_minor !== null && v.fx_rate_micros !== undefined && v.fx_rate_micros !== null
            : v.amount_ex_vat_agorot !== undefined && v.amount_ex_vat_agorot !== 0),
        'provide either non-zero amount_ex_vat_agorot (ILS) or (fx_currency_code, fx_amount_minor, fx_rate_micros)',
      ),
    toArgs: (i) => [JSON.stringify(i)],
  },
  import_allocation_preview: {
    name: 'import_allocation_preview',
    description:
      'Read-only dry-run landed-cost allocation preview showing exact agorot per GRN/layer target across VALUE, WEIGHT, VOLUME, QUANTITY, and CUSTOMS_DUTY methods with zero rounding loss.',
    proc: 'ledger.gw_import_allocation_preview',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    touches: ['ledger.import_cases', 'ledger.import_case_cost_lines', 'ledger.inventory_cost_layers', 'ledger.items'],
    input: z
      .object({
        import_case_id: uuid(),
        cost_stage: z.enum(['ESTIMATED_ACCRUAL', 'ACTUAL_INVOICED', 'SUPPLEMENTARY_ACTUAL', 'ALL']).optional(),
        override_allocation_method: ALLOCATION_METHOD.optional(),
        cost_line_ids: z.array(uuid()).max(500).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  import_declaration_upsert: {
    name: 'import_declaration_upsert',
    description:
      'Create or update a DRAFT customs declaration (REGULAR/HOME_USE, BOND_ENTRY, or EX_BOND_RELEASE) with 14-digit declaration number -> 9-digit PCN874 R reference and HS lines.',
    proc: 'ledger.gw_import_declaration_upsert',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    touches: ['ledger.customs_declarations', 'ledger.customs_declaration_lines', 'ledger.import_cases'],
    input: z
      .object({
        id: uuid().optional(),
        import_case_id: uuid(),
        declaration_no: z.string().regex(/^[0-9]{14}$/, 'must be a 14-digit declaration number').optional(),
        declaration_kind: z.enum(['REGULAR', 'HOME_USE', 'BOND_ENTRY', 'EX_BOND_RELEASE']).optional(),
        importer_vat_id: z.string().regex(/^[0-9]{9}$/, 'must be 9 digits').optional(),
        declaration_date: isoDate().optional(),
        trade_agreement: z.enum(['NONE', 'EU_EUR1', 'US_FTA', 'UK_FTA', 'OTHER_FTA']).optional(),
        transport_doc_kind: z.enum(['BL', 'AWB']).optional(),
        transport_doc_no: nonBlank(40).optional(),
        bl_awb_attachment_id: uuid().optional(),
        origin_proof_attachment_id: uuid().nullable().optional(),
        bonded_release_id: uuid().nullable().optional(),
        customs_exchange_rate_micros: safeInt().min(1).optional(),
        customs_taxable_base_agorot: safeInt().min(0).optional(),
        duty_agorot: safeInt().min(0).optional(),
        purchase_tax_agorot: safeInt().min(0).optional(),
        import_vat_agorot: safeInt().min(0).optional(),
        import_vat_rule_id: uuid().nullable().optional(),
        input_category: z.enum(['OTHER', 'EQUIPMENT']).optional(),
        settlement_mode: z.enum(['CUSTOMS_BROKER_AP', 'DIRECT_CUSTOMS_PAYABLE']).optional(),
        broker_supplier_id: uuid().nullable().optional(),
        attachment_scan_job_id: uuid().optional(),
        retain_until: isoDate().optional(),
        lines: z.array(declarationLineInput).max(500).optional(),
      })
      .strict()
      .refine(
        (v) =>
          v.id !== undefined ||
          (v.declaration_no !== undefined &&
            v.declaration_kind !== undefined &&
            v.declaration_date !== undefined &&
            v.customs_exchange_rate_micros !== undefined),
        'id or (declaration_no, declaration_kind, declaration_date, customs_exchange_rate_micros) is required',
      ),
    toArgs: (i) => [JSON.stringify(i)],
  },
  bonded_release_upsert: {
    name: 'bonded_release_upsert',
    description:
      'Create or update a DRAFT bonded warehouse release header and lines moving bonded import stock from a BONDED warehouse to a REGULAR warehouse.',
    proc: 'ledger.gw_bonded_release_upsert',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    touches: ['ledger.bonded_warehouse_releases', 'ledger.bonded_warehouse_release_lines', 'ledger.import_cases'],
    input: z
      .object({
        id: uuid().optional(),
        import_case_id: uuid(),
        release_no: nonBlank(20).optional(),
        release_date: isoDate().optional(),
        from_warehouse_id: uuid().optional(),
        to_warehouse_id: uuid().optional(),
        duty_settlement_mode: z.enum(['CUSTOMS_BROKER_AP', 'DIRECT_CUSTOMS_PAYABLE']).optional(),
        broker_supplier_id: uuid().nullable().optional(),
        duty_paid_agorot: safeInt().min(0).optional(),
        purchase_tax_paid_agorot: safeInt().min(0).optional(),
        other_release_costs_agorot: safeInt().min(0).optional(),
        lines: z.array(bondedReleaseLineInput).max(500).optional(),
      })
      .strict()
      .refine(
        (v) =>
          v.id !== undefined ||
          (v.release_no !== undefined && v.release_date !== undefined && v.to_warehouse_id !== undefined),
        'id or (release_no, release_date, to_warehouse_id) is required',
      ),
    toArgs: (i) => [JSON.stringify(i)],
  },
  import_action_preview: {
    name: 'import_action_preview',
    description:
      'Open a human-approval preview for any of the 5 Pack B posting actions: POST_IMPORT_ESTIMATE, POST_IMPORT_VAT, POST_BONDED_RELEASE, CLOSE_IMPORT_CASE, or POST_IMPORT_SUPPLEMENTARY.',
    proc: 'ledger.gw_import_action_preview',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    touches: [
      'ledger.import_cases',
      'ledger.customs_declarations',
      'ledger.bonded_warehouse_releases',
      'ledger.import_case_cost_lines',
      'ledger.approval_previews',
    ],
    input: z
      .object({
        import_case_id: uuid(),
        action_type: PACK_B_ACTION,
        target_id: uuid().optional(),
        declaration_id: uuid().optional(),
        bonded_release_id: uuid().optional(),
        cost_line_id: uuid().optional(),
        posting_date: isoDate().optional(),
        acknowledge_remaining_bonded: z.boolean().optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  import_action_post: {
    name: 'import_action_post',
    description:
      'Execute an approved Pack B posting action (POST_IMPORT_ESTIMATE, POST_IMPORT_VAT, POST_BONDED_RELEASE, CLOSE_IMPORT_CASE, or POST_IMPORT_SUPPLEMENTARY) with approval token verification.',
    proc: 'ledger.gw_import_action_post',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    touches: [
      'ledger.import_cases',
      'ledger.customs_declarations',
      'ledger.bonded_warehouse_releases',
      'ledger.import_case_cost_lines',
      'ledger.journal_entries',
      'ledger.approval_tokens',
    ],
    input: z
      .object({
        import_case_id: uuid(),
        action_type: PACK_B_ACTION,
        approval_token_id: uuid(),
        target_id: uuid().optional(),
        declaration_id: uuid().optional(),
        bonded_release_id: uuid().optional(),
        cost_line_id: uuid().optional(),
        posting_date: isoDate().optional(),
        acknowledge_remaining_bonded: z.boolean().optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  import_case_reopen: {
    name: 'import_case_reopen',
    description:
      'Reopen a CLOSED_FINAL or CLOSED_SUPPLEMENTED import case (audited in audit_events) so remaining bonded goods can be released.',
    proc: 'ledger.gw_import_case_reopen',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    touches: ['ledger.import_cases', 'ledger.audit_events'],
    input: z
      .object({
        import_case_id: uuid(),
        reason: nonBlank(200, 3),
        target_status: z.enum(['BONDED_STORED', 'CLEARED_PROVISIONAL']).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  import_case_report: {
    name: 'import_case_report',
    description:
      'Read-only import case landed-cost summary report including linked GRNs, cost lines, allocations, customs declarations, bonded releases, and remaining bonded stock balance.',
    proc: 'ledger.gw_import_case_report',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    touches: [
      'ledger.import_cases',
      'ledger.import_case_documents',
      'ledger.import_case_cost_lines',
      'ledger.import_cost_allocations',
      'ledger.customs_declarations',
      'ledger.bonded_warehouse_releases',
      'ledger.inventory_cost_layers',
    ],
    input: z
      .object({
        import_case_id: uuid(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  import_cases_list: {
    name: 'import_cases_list',
    description: 'List import cases for the authenticated tenant with supplier and warehouse metadata.',
    proc: 'ledger.gw_import_cases_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    touches: ['ledger.import_cases'],
    input: z
      .object({
        status: z.string().max(40).optional(),
        search: z.string().max(80).optional(),
        limit: z.int().min(1).max(500).optional(),
        offset: z.int().min(0).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
} satisfies Record<string, Operation>;

export const IMPORT_BONDED_ROUTES: Route[] = [
  {
    method: 'GET',
    pattern: /^\/v1\/import\/cases$/,
    op: IMPORT_BONDED_OPERATIONS.import_cases_list,
    input: (_p, q) => {
      const out: Record<string, unknown> = {};
      if (q.get('status')) out.status = q.get('status');
      if (q.get('search')) out.search = q.get('search');
      if (q.get('limit')) out.limit = Number(q.get('limit'));
      if (q.get('offset')) out.offset = Number(q.get('offset'));
      return out;
    },
  },
  {
    method: 'POST',
    pattern: /^\/v1\/import\/cases$/,
    op: IMPORT_BONDED_OPERATIONS.import_case_upsert,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/import/cases/(${UUID})/cost-lines$`),
    op: IMPORT_BONDED_OPERATIONS.import_cost_line_upsert,
    status: 201,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, import_case_id: p[0] }),
  },
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/import/cases/(${UUID})/allocation-preview$`),
    op: IMPORT_BONDED_OPERATIONS.import_allocation_preview,
    status: 200,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, import_case_id: p[0] }),
  },
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/import/cases/(${UUID})/declarations$`),
    op: IMPORT_BONDED_OPERATIONS.import_declaration_upsert,
    status: 201,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, import_case_id: p[0] }),
  },
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/import/cases/(${UUID})/bonded-releases$`),
    op: IMPORT_BONDED_OPERATIONS.bonded_release_upsert,
    status: 201,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, import_case_id: p[0] }),
  },
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/import/cases/(${UUID})/action-preview$`),
    op: IMPORT_BONDED_OPERATIONS.import_action_preview,
    status: 201,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, import_case_id: p[0] }),
  },
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/import/cases/(${UUID})/action-post$`),
    op: IMPORT_BONDED_OPERATIONS.import_action_post,
    status: 200,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, import_case_id: p[0] }),
  },
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/import/cases/(${UUID})/reopen$`),
    op: IMPORT_BONDED_OPERATIONS.import_case_reopen,
    status: 200,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, import_case_id: p[0] }),
  },
  {
    method: 'GET',
    pattern: new RegExp(`^/v1/import/cases/(${UUID})/report$`),
    op: IMPORT_BONDED_OPERATIONS.import_case_report,
    input: (p) => ({ import_case_id: p[0] }),
  },
];

export const IMPORT_BONDED_MODULE: RouteModule = {
  name: 'l5-import-bonded',
  operations: IMPORT_BONDED_OPERATIONS,
  routes: IMPORT_BONDED_ROUTES,
};
