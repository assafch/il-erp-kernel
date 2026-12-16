// Priority 1 REST Gateway endpoints for erp-ux (ERP UX Tier 1 parity)
// Exposes existing kernel tables over standardized `{ items, count, next_cursor }` JSON responses.
import { z } from 'zod';
import { isoDate } from './iso-date.js';
import type { Operation } from './operations.js';
import { fromQuery, int32, nonBlank, refuseDryRun, type Route, type RouteModule, UUID } from './route-kit.js';

const uuid = () => z.uuid();
const safeInt = () => z.int().refine((n) => Number.isSafeInteger(n), 'must be a safe integer');
const country2 = () => z.string().regex(/^[A-Z]{2}$/, 'must be 2-letter ISO country code');
const currency3 = () => z.string().regex(/^[A-Z]{3}$/, 'must be 3-letter ISO currency code');

const parseBoolQuery = (q: URLSearchParams, keys: string[], ints: string[] = [], bools: string[] = []) => {
  const o = fromQuery(q, keys, ints);
  for (const k of bools) {
    if (k in o) {
      if (o[k] === 'true') o[k] = true;
      else if (o[k] === 'false') o[k] = false;
    }
  }
  return o;
};

export const ERP_UX_PARITY_OPERATIONS = {
  // 1a. GET /v1/master/suppliers/:id/bank-accounts
  supplier_bank_accounts_list: {
    name: 'supplier_bank_accounts_list',
    description: 'List active bank details and pending/historical bank-change requests for a supplier.',
    proc: 'ledger.gw_supplier_bank_accounts_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z.object({ supplier_id: uuid() }).strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  // 1b. POST /v1/master/suppliers/:id/bank-accounts (governed maker-checker request)
  supplier_bank_account_request: {
    name: 'supplier_bank_account_request',
    description: 'Submit a maker-checker bank change request for a supplier (requires console approval to take effect).',
    proc: 'ledger.gw_supplier_bank_account_request',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: false,
    input: z
      .object({
        supplier_id: uuid(),
        bank_code: nonBlank(10).nullable().optional(),
        bank_branch: nonBlank(10).nullable().optional(),
        bank_account: nonBlank(15).nullable().optional(),
        iban: nonBlank(34).nullable().optional(),
        bic_swift: nonBlank(11).nullable().optional(),
        verification_evidence_ref: nonBlank(200).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  // 2. GET /v1/pricing/customer/:id
  pricing_customer_get: {
    name: 'pricing_customer_get',
    description: 'Fetch customer-specific special prices and item-family discounts.',
    proc: 'ledger.gw_pricing_customer_get',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z.object({ customer_id: uuid() }).strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  // 3. GET /v1/inventory/movements
  inventory_movements_list: {
    name: 'inventory_movements_list',
    description: 'List inventory stock movements with item/warehouse/date filters and cursor pagination.',
    proc: 'ledger.gw_inventory_movements_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        item_id: uuid().optional(),
        warehouse_id: uuid().optional(),
        from_date: isoDate().optional(),
        to_date: isoDate().optional(),
        cursor: z.string().regex(/^[0-9]+$/).optional(),
        limit: int32().min(1).max(500).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  // 4. GET /v1/inventory/stock-counts
  stock_counts_list: {
    name: 'stock_counts_list',
    description: 'List inventory stock counts with status and warehouse filters.',
    proc: 'ledger.gw_stock_counts_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        status: nonBlank(30).optional(),
        warehouse_id: uuid().optional(),
        limit: int32().min(1).max(500).optional(),
        offset: int32().min(0).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  // 5a. GET /v1/pricing/price-lists
  price_lists_list: {
    name: 'price_lists_list',
    description: 'List price lists with optional search and active filters.',
    proc: 'ledger.gw_price_lists_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        search: nonBlank(100).optional(),
        is_active: z.boolean().optional(),
        limit: int32().min(1).max(500).optional(),
        offset: int32().min(0).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  // 5b. GET /v1/pricing/price-lists/:id/items
  price_list_items_list: {
    name: 'price_list_items_list',
    description: 'List item lines belonging to a price list.',
    proc: 'ledger.gw_price_list_items_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        price_list_id: uuid(),
        search: nonBlank(100).optional(),
        limit: int32().min(1).max(500).optional(),
        offset: int32().min(0).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  // 6. GET /v1/master/item-families
  item_families_list: {
    name: 'item_families_list',
    description: 'List item families (FAMILY_LOG) with parent hierarchy.',
    proc: 'ledger.gw_item_families_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        search: nonBlank(100).optional(),
        is_active: z.boolean().optional(),
        limit: int32().min(1).max(500).optional(),
        offset: int32().min(0).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  // 7. GET /v1/accounting/fiscal-years
  fiscal_years_list: {
    name: 'fiscal_years_list',
    description: 'List fiscal years with their nested fiscal periods and GL/VAT lock statuses.',
    proc: 'ledger.gw_fiscal_years_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        tax_year: int32().min(1990).max(2100).optional(),
        status: nonBlank(20).optional(),
        limit: int32().min(1).max(200).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  // 8. GET /v1/master/banks
  master_banks_list: {
    name: 'master_banks_list',
    description: 'List tenant business bank accounts and Israeli bank directory entries.',
    proc: 'ledger.gw_erp_banks_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        search: nonBlank(100).optional(),
        bank_code: int32().min(1).max(999).optional(),
        limit: int32().min(1).max(500).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  // 9. GET /v1/accounting/budgets
  budgets_list: {
    name: 'budgets_list',
    description: 'List accounting budgets and their nested budget lines.',
    proc: 'ledger.gw_budgets_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        fiscal_year: int32().min(1990).max(2100).optional(),
        status: nonBlank(30).optional(),
        limit: int32().min(1).max(500).optional(),
        offset: int32().min(0).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  // 10. GET /v1/accounting/dimensions
  dimensions_list: {
    name: 'dimensions_list',
    description: 'List accounting dimensions (cost centers / profit centers) and their values.',
    proc: 'ledger.gw_dimensions_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        search: nonBlank(100).optional(),
        is_active: z.boolean().optional(),
        limit: int32().min(1).max(500).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  // 11. GET /v1/master/branches
  branches_list: {
    name: 'branches_list',
    description: 'List tenant branches.',
    proc: 'ledger.gw_branches_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        search: nonBlank(100).optional(),
        is_active: z.boolean().optional(),
        limit: int32().min(1).max(500).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  // 12. GET /v1/crm/territories
  crm_territories_list: {
    name: 'crm_territories_list',
    description: 'List non-statutory CRM sales territories (ZONES).',
    proc: 'crm.gw_crm_territories_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        search: nonBlank(100).optional(),
        is_active: z.boolean().optional(),
        limit: int32().min(1).max(500).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  // 13. GET /v1/inventory/serials
  inventory_serials_list: {
    name: 'inventory_serials_list',
    description: 'List inventory serial numbers and inventory lots (SERNUMBERS).',
    proc: 'ledger.gw_inventory_serials_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        item_id: uuid().optional(),
        warehouse_id: uuid().optional(),
        status: nonBlank(30).optional(),
        search: nonBlank(100).optional(),
        limit: int32().min(1).max(500).optional(),
        offset: int32().min(0).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },

  // -------------------------------------------------------------------------- Priority 3: Agents, Ports, Containers, Pre-Purchasing, CRM Sales
  sales_agents_list: {
    name: 'sales_agents_list',
    description: 'List sales agents (AGENTS).',
    proc: 'ledger.gw_sales_agents_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        search: nonBlank(100).optional(),
        is_active: z.boolean().optional(),
        limit: int32().min(1).max(500).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  sales_agent_upsert: {
    name: 'sales_agent_upsert',
    description: 'Create or update a sales agent (AGENTS).',
    proc: 'ledger.gw_sales_agent_upsert',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        id: uuid().optional(),
        agent_code: nonBlank(20).optional(),
        name: nonBlank(80).optional(),
        phone: nonBlank(25).nullable().optional(),
        email: nonBlank(120).nullable().optional(),
        commission_bps: int32().min(0).max(10000).optional(),
        is_active: z.boolean().optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  import_ports_list: {
    name: 'import_ports_list',
    description: 'List shipping ports (PORTS).',
    proc: 'ledger.gw_import_ports_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        search: nonBlank(100).optional(),
        port_kind: z.enum(['SEA', 'AIR', 'LAND']).optional(),
        limit: int32().min(1).max(500).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  import_port_upsert: {
    name: 'import_port_upsert',
    description: 'Create or update a shipping port (PORTS).',
    proc: 'ledger.gw_import_port_upsert',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        id: uuid().optional(),
        port_code: nonBlank(20).optional(),
        port_name: nonBlank(80).optional(),
        country_code: country2().optional(),
        port_kind: z.enum(['SEA', 'AIR', 'LAND']).optional(),
        is_active: z.boolean().optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  import_containers_list: {
    name: 'import_containers_list',
    description: 'List import containers linked to import cases (CONTAINERS).',
    proc: 'ledger.gw_import_containers_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        import_case_id: uuid().optional(),
        status: z.enum(['BOOKED', 'IN_TRANSIT', 'AT_PORT', 'RELEASED', 'RETURNED']).optional(),
        search: nonBlank(100).optional(),
        limit: int32().min(1).max(500).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  import_container_upsert: {
    name: 'import_container_upsert',
    description: 'Create or update an import container linked to an import case (CONTAINERS).',
    proc: 'ledger.gw_import_container_upsert',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        id: uuid().optional(),
        import_case_id: uuid().optional(),
        container_no: nonBlank(30).optional(),
        container_size: nonBlank(20).nullable().optional(),
        seal_no: nonBlank(30).nullable().optional(),
        gross_weight_kg_scaled3: safeInt().min(0).nullable().optional(),
        status: z.enum(['BOOKED', 'IN_TRANSIT', 'AT_PORT', 'RELEASED', 'RETURNED']).optional(),
        notes: nonBlank(200).nullable().optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  purchase_requisitions_list: {
    name: 'purchase_requisitions_list',
    description: 'List purchase requisitions and their lines (PURDEMANDS).',
    proc: 'ledger.gw_purchase_requisitions_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        status: z.enum(['DRAFT', 'SUBMITTED', 'APPROVED', 'ORDERED', 'CANCELLED']).optional(),
        search: nonBlank(100).optional(),
        limit: int32().min(1).max(500).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  purchase_requisition_upsert: {
    name: 'purchase_requisition_upsert',
    description: 'Create or update a purchase requisition with lines (PURDEMANDS).',
    proc: 'ledger.gw_purchase_requisition_upsert',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        id: uuid().optional(),
        req_no: nonBlank(30).optional(),
        req_date: isoDate().optional(),
        needed_by_date: isoDate().nullable().optional(),
        department_code: nonBlank(20).nullable().optional(),
        status: z.enum(['DRAFT', 'SUBMITTED', 'APPROVED', 'ORDERED', 'CANCELLED']).optional(),
        notes: nonBlank(500).nullable().optional(),
        lines: z
          .array(
            z
              .object({
                line_no: int32().min(1).optional(),
                item_id: uuid().nullable().optional(),
                description: nonBlank(120),
                qty_scaled4: safeInt().min(1),
                estimated_unit_price_micros: safeInt().min(0).nullable().optional(),
                currency_code: currency3().optional(),
                preferred_supplier_id: uuid().nullable().optional(),
              })
              .strict(),
          )
          .max(200)
          .optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  supplier_quotes_list: {
    name: 'supplier_quotes_list',
    description: 'List supplier price quotes and their lines (PPROF).',
    proc: 'ledger.gw_supplier_quotes_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        supplier_id: uuid().optional(),
        status: z.enum(['DRAFT', 'RECEIVED', 'SELECTED', 'REJECTED', 'EXPIRED']).optional(),
        search: nonBlank(100).optional(),
        limit: int32().min(1).max(500).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  supplier_quote_upsert: {
    name: 'supplier_quote_upsert',
    description: 'Create or update a supplier price quote with lines (PPROF).',
    proc: 'ledger.gw_supplier_quote_upsert',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        id: uuid().optional(),
        quote_no: nonBlank(30).optional(),
        supplier_id: uuid().optional(),
        requisition_id: uuid().nullable().optional(),
        quote_date: isoDate().optional(),
        valid_until: isoDate().nullable().optional(),
        currency_code: currency3().optional(),
        status: z.enum(['DRAFT', 'RECEIVED', 'SELECTED', 'REJECTED', 'EXPIRED']).optional(),
        notes: nonBlank(500).nullable().optional(),
        lines: z
          .array(
            z
              .object({
                line_no: int32().min(1).optional(),
                item_id: uuid().nullable().optional(),
                description: nonBlank(120),
                qty_scaled4: safeInt().min(1),
                unit_price_micros: safeInt().min(0),
                discount_bps: int32().min(0).max(10000).optional(),
                lead_time_days: int32().min(0).nullable().optional(),
              })
              .strict(),
          )
          .max(200)
          .optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  crm_leads_list: {
    name: 'crm_leads_list',
    description: 'List CRM sales leads (LEADS).',
    proc: 'crm.gw_crm_leads_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        status: z.enum(['NEW', 'CONTACTED', 'QUALIFIED', 'CONVERTED', 'DISQUALIFIED']).optional(),
        search: nonBlank(100).optional(),
        limit: int32().min(1).max(500).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  crm_lead_upsert: {
    name: 'crm_lead_upsert',
    description: 'Create or update a CRM sales lead (LEADS).',
    proc: 'crm.gw_crm_lead_upsert',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        id: uuid().optional(),
        lead_no: nonBlank(30).optional(),
        company_name: nonBlank(100).optional(),
        contact_name: nonBlank(80).nullable().optional(),
        phone: nonBlank(25).nullable().optional(),
        email: nonBlank(120).nullable().optional(),
        source: nonBlank(40).nullable().optional(),
        status: z.enum(['NEW', 'CONTACTED', 'QUALIFIED', 'CONVERTED', 'DISQUALIFIED']).optional(),
        owner_user_id: uuid().nullable().optional(),
        territory_id: uuid().nullable().optional(),
        estimated_value_agorot: safeInt().min(0).nullable().optional(),
        notes: nonBlank(500).nullable().optional(),
        converted_customer_id: uuid().nullable().optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  crm_opportunities_list: {
    name: 'crm_opportunities_list',
    description: 'List CRM sales opportunities (CUSTCAMPAIGNSA).',
    proc: 'crm.gw_crm_opportunities_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        customer_id: uuid().optional(),
        stage: z.enum(['DISCOVERY', 'QUALIFICATION', 'PROPOSAL', 'NEGOTIATION', 'WON', 'LOST']).optional(),
        search: nonBlank(100).optional(),
        limit: int32().min(1).max(500).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  crm_opportunity_upsert: {
    name: 'crm_opportunity_upsert',
    description: 'Create or update a CRM sales opportunity (CUSTCAMPAIGNSA).',
    proc: 'crm.gw_crm_opportunity_upsert',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        id: uuid().optional(),
        opp_no: nonBlank(30).optional(),
        title: nonBlank(120).optional(),
        customer_id: uuid().nullable().optional(),
        lead_id: uuid().nullable().optional(),
        quote_document_id: uuid().nullable().optional(),
        stage: z.enum(['DISCOVERY', 'QUALIFICATION', 'PROPOSAL', 'NEGOTIATION', 'WON', 'LOST']).optional(),
        probability_pct: int32().min(0).max(100).optional(),
        expected_value_agorot: safeInt().min(0).optional(),
        currency_code: currency3().optional(),
        expected_close_date: isoDate().nullable().optional(),
        owner_user_id: uuid().nullable().optional(),
        notes: nonBlank(500).nullable().optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
} as const satisfies Record<string, Operation>;

const ERP_UX_PARITY_ROUTES: Route[] = [
  {
    method: 'GET',
    pattern: new RegExp(`^/v1/master/suppliers/(${UUID})/bank-accounts$`),
    op: ERP_UX_PARITY_OPERATIONS.supplier_bank_accounts_list,
    input: (p) => ({ supplier_id: p[0] }),
  },
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/master/suppliers/(${UUID})/bank-accounts$`),
    op: ERP_UX_PARITY_OPERATIONS.supplier_bank_account_request,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, supplier_id: p[0] }),
  },
  {
    method: 'GET',
    pattern: new RegExp(`^/v1/pricing/customer/(${UUID})$`),
    op: ERP_UX_PARITY_OPERATIONS.pricing_customer_get,
    input: (p) => ({ customer_id: p[0] }),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/inventory\/movements$/,
    op: ERP_UX_PARITY_OPERATIONS.inventory_movements_list,
    input: (_p, q) => fromQuery(q, ['item_id', 'warehouse_id', 'from_date', 'to_date', 'cursor', 'limit'], ['limit']),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/inventory\/stock-counts$/,
    op: ERP_UX_PARITY_OPERATIONS.stock_counts_list,
    input: (_p, q) => fromQuery(q, ['status', 'warehouse_id', 'limit', 'offset'], ['limit', 'offset']),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/pricing\/price-lists$/,
    op: ERP_UX_PARITY_OPERATIONS.price_lists_list,
    input: (_p, q) => parseBoolQuery(q, ['search', 'is_active', 'limit', 'offset'], ['limit', 'offset'], ['is_active']),
  },
  {
    method: 'GET',
    pattern: new RegExp(`^/v1/pricing/price-lists/(${UUID})/items$`),
    op: ERP_UX_PARITY_OPERATIONS.price_list_items_list,
    input: (p, q) => ({ ...fromQuery(q, ['search', 'limit', 'offset'], ['limit', 'offset']), price_list_id: p[0] }),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/master\/item-families$/,
    op: ERP_UX_PARITY_OPERATIONS.item_families_list,
    input: (_p, q) => parseBoolQuery(q, ['search', 'is_active', 'limit', 'offset'], ['limit', 'offset'], ['is_active']),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/accounting\/fiscal-years$/,
    op: ERP_UX_PARITY_OPERATIONS.fiscal_years_list,
    input: (_p, q) => fromQuery(q, ['tax_year', 'status', 'limit'], ['tax_year', 'limit']),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/master\/banks$/,
    op: ERP_UX_PARITY_OPERATIONS.master_banks_list,
    input: (_p, q) => fromQuery(q, ['search', 'bank_code', 'limit'], ['bank_code', 'limit']),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/accounting\/budgets$/,
    op: ERP_UX_PARITY_OPERATIONS.budgets_list,
    input: (_p, q) => fromQuery(q, ['fiscal_year', 'status', 'limit', 'offset'], ['fiscal_year', 'limit', 'offset']),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/accounting\/dimensions$/,
    op: ERP_UX_PARITY_OPERATIONS.dimensions_list,
    input: (_p, q) => parseBoolQuery(q, ['search', 'is_active', 'limit'], ['limit'], ['is_active']),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/master\/branches$/,
    op: ERP_UX_PARITY_OPERATIONS.branches_list,
    input: (_p, q) => parseBoolQuery(q, ['search', 'is_active', 'limit'], ['limit'], ['is_active']),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/crm\/territories$/,
    op: ERP_UX_PARITY_OPERATIONS.crm_territories_list,
    input: (_p, q) => parseBoolQuery(q, ['search', 'is_active', 'limit'], ['limit'], ['is_active']),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/inventory\/serials$/,
    op: ERP_UX_PARITY_OPERATIONS.inventory_serials_list,
    input: (_p, q) => fromQuery(q, ['item_id', 'warehouse_id', 'status', 'search', 'limit', 'offset'], ['limit', 'offset']),
  },
  // Priority 3 routes
  {
    method: 'GET',
    pattern: /^\/v1\/master\/agents$/,
    op: ERP_UX_PARITY_OPERATIONS.sales_agents_list,
    input: (_p, q) => parseBoolQuery(q, ['search', 'is_active', 'limit'], ['limit'], ['is_active']),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/master\/agents$/,
    op: ERP_UX_PARITY_OPERATIONS.sales_agent_upsert,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/import\/ports$/,
    op: ERP_UX_PARITY_OPERATIONS.import_ports_list,
    input: (_p, q) => fromQuery(q, ['search', 'port_kind', 'limit'], ['limit']),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/import\/ports$/,
    op: ERP_UX_PARITY_OPERATIONS.import_port_upsert,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/import\/containers$/,
    op: ERP_UX_PARITY_OPERATIONS.import_containers_list,
    input: (_p, q) => fromQuery(q, ['import_case_id', 'status', 'search', 'limit'], ['limit']),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/import\/containers$/,
    op: ERP_UX_PARITY_OPERATIONS.import_container_upsert,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/purchasing\/requisitions$/,
    op: ERP_UX_PARITY_OPERATIONS.purchase_requisitions_list,
    input: (_p, q) => fromQuery(q, ['status', 'search', 'limit'], ['limit']),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/purchasing\/requisitions$/,
    op: ERP_UX_PARITY_OPERATIONS.purchase_requisition_upsert,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/purchasing\/supplier-quotes$/,
    op: ERP_UX_PARITY_OPERATIONS.supplier_quotes_list,
    input: (_p, q) => fromQuery(q, ['supplier_id', 'status', 'search', 'limit'], ['limit']),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/purchasing\/supplier-quotes$/,
    op: ERP_UX_PARITY_OPERATIONS.supplier_quote_upsert,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/crm\/leads$/,
    op: ERP_UX_PARITY_OPERATIONS.crm_leads_list,
    input: (_p, q) => fromQuery(q, ['status', 'search', 'limit'], ['limit']),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/crm\/leads$/,
    op: ERP_UX_PARITY_OPERATIONS.crm_lead_upsert,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/crm\/opportunities$/,
    op: ERP_UX_PARITY_OPERATIONS.crm_opportunities_list,
    input: (_p, q) => fromQuery(q, ['customer_id', 'stage', 'search', 'limit'], ['limit']),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/crm\/opportunities$/,
    op: ERP_UX_PARITY_OPERATIONS.crm_opportunity_upsert,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
];

export const ERP_UX_PARITY_MODULE: RouteModule = {
  name: 'erp-ux-parity',
  operations: ERP_UX_PARITY_OPERATIONS,
  routes: ERP_UX_PARITY_ROUTES,
};
