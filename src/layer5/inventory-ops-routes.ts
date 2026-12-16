// Inventory Operations RouteModule (WP-13: pack-a-inventory-operations).
// Exposes Pack A inventory valuation as-of, shortfall queue & costing exceptions,
// live M100 feed, stock counts (upsert, preview, post), kit assemblies
// (COMPLETE_ASSEMBLY preview & complete), and periodic inventory closing
// (preview & post) over REST and MCP with strict Zod validation, integer-only
// BIGINT money/quantities, Layer 6 RBAC, and Idempotency-Key enforcement on mutations.
import { z } from 'zod';
import { isoDate } from './iso-date.js';
import type { Operation } from './operations.js';
import { fromQuery, int32, nonBlank, refuseDryRun, type Route, type RouteModule, UUID } from './route-kit.js';

const uuid = () => z.uuid();
const safeInt = () => z.int().refine((n) => Number.isSafeInteger(n), 'must be a safe integer');

const stockCountLineInput = z
  .object({
    line_no: int32().min(1).optional(),
    item_id: uuid(),
    lot_id: uuid().nullable().optional(),
    condition_code: z
      .enum(['GOOD', 'OBSOLETE', 'DAMAGED', 'SLOW_MOVING', 'SCRAP', 'CONSIGNMENT_THIRD_PARTY'])
      .optional(),
    consignment_owner_name: nonBlank(60).nullable().optional(),
    consignment_owner_address: nonBlank(100).nullable().optional(),
    counted_qty_scaled4: safeInt().min(0),
    notes: z.string().max(100).nullable().optional(),
  })
  .strict();

const stockCountSheetInput = z
  .object({
    sheet_no: int32().min(1),
    location_desc: nonBlank(80).optional(),
    counter_names: nonBlank(100).optional(),
    signed_at: z.string().max(40).nullable().optional(),
    lines: z.array(stockCountLineInput).max(2000).optional(),
  })
  .strict();

export const INVENTORY_OPS_OPERATIONS = {
  inventory_valuation_asof: {
    name: 'inventory_valuation_asof',
    description:
      'Return Pack A inventory valuation as of a date: per-item, per-pool quantity (scaled4), unit cost (micros), and total value (agorot).',
    proc: 'ledger.gw_inventory_valuation_asof',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    touches: ['ledger.inventory_movements', 'ledger.items'],
    input: z
      .object({
        as_of: isoDate().optional(),
        item_id: uuid().optional(),
        valuation_pool: z.enum(['NON_BONDED', 'BONDED']).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  inventory_shortfalls_list: {
    name: 'inventory_shortfalls_list',
    description:
      'List open (or all) Pack A inventory shortfall queue rows and zero/provisional-cost movement exceptions for costing alerts.',
    proc: 'ledger.gw_inventory_shortfalls_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    touches: ['ledger.inventory_shortfall_queue', 'ledger.inventory_movements', 'ledger.items'],
    input: z
      .object({
        include_settled: z.boolean().optional(),
        item_id: uuid().optional(),
        limit: int32().min(1).max(1000).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  inventory_m100_feed: {
    name: 'inventory_m100_feed',
    description:
      'Aggregate live inventory movements into Open Format 1.31 M100 rows (opening qty, inflows, outflows, closing qty, unit cost agorot, closing value agorot) ready for buildM100Record (C-19).',
    proc: 'ledger.gw_inventory_m100_feed',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    touches: ['ledger.inventory_movements', 'ledger.items', 'ledger.fiscal_years'],
    input: z
      .object({
        fiscal_year_id: uuid().optional(),
        tax_year: int32().min(2000).max(2100).optional(),
        date_from: isoDate().optional(),
        date_to: isoDate().optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  stock_count_upsert: {
    name: 'stock_count_upsert',
    description:
      'Create or update a Pack A stock count header, count sheets, and counted lines (C-23 s.26), and optionally lock for review.',
    proc: 'ledger.gw_stock_count_upsert',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    touches: ['ledger.stock_counts', 'ledger.stock_count_sheets', 'ledger.stock_count_lines', 'ledger.stock_count_reconciliations'],
    input: z
      .object({
        id: uuid().optional(),
        count_no: nonBlank(20).optional(),
        count_kind: z.enum(['ANNUAL_YEAR_END', 'CYCLE_COUNT', 'AD_HOC']).optional(),
        fiscal_year_id: uuid().optional(),
        count_date: isoDate().optional(),
        warehouse_id: uuid().optional(),
        assessor_notice_ref: nonBlank(40).nullable().optional(),
        assessor_notice_date: isoDate().nullable().optional(),
        holder_confirmation_ref: nonBlank(60).nullable().optional(),
        status: z.enum(['DRAFT', 'COUNTING', 'CANCELLED']).optional(),
        counted_by: uuid().optional(),
        verified_by: uuid().nullable().optional(),
        location_desc: nonBlank(80).optional(),
        counter_names: nonBlank(100).optional(),
        sheets: z.array(stockCountSheetInput).max(200).optional(),
        lines: z.array(stockCountLineInput).max(2000).optional(),
        lock_for_review: z.boolean().optional(),
      })
      .strict()
      .refine(
        (v) =>
          v.id !== undefined ||
          (v.count_no !== undefined &&
            v.count_kind !== undefined &&
            v.fiscal_year_id !== undefined &&
            v.count_date !== undefined &&
            v.warehouse_id !== undefined),
        'id or (count_no, count_kind, fiscal_year_id, count_date, warehouse_id) is required',
      ),
    toArgs: (i) => [JSON.stringify(i)],
  },
  stock_count_preview: {
    name: 'stock_count_preview',
    description:
      'Open a POST_STOCK_COUNT approval preview for a LOCKED_FOR_REVIEW and verified stock count.',
    proc: 'ledger.gw_stock_count_preview',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    touches: ['ledger.stock_counts', 'ledger.stock_count_reconciliations', 'ledger.approval_previews'],
    input: z
      .object({
        stock_count_id: uuid(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  stock_count_post: {
    name: 'stock_count_post',
    description:
      'Post a LOCKED_FOR_REVIEW stock count using a human-approved POST_STOCK_COUNT token, creating 840 variance movements and adjustment JE.',
    proc: 'ledger.gw_stock_count_post',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    touches: ['ledger.stock_counts', 'ledger.inventory_movements', 'ledger.journal_entries', 'ledger.approval_tokens'],
    input: z
      .object({
        stock_count_id: uuid(),
        approval_token_id: uuid(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  assembly_complete_preview: {
    name: 'assembly_complete_preview',
    description:
      'Open a COMPLETE_ASSEMBLY approval preview for a DRAFT warehouse kit assembly.',
    proc: 'ledger.gw_assembly_complete_preview',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    touches: ['ledger.warehouse_assemblies', 'ledger.warehouse_assembly_lines', 'ledger.approval_previews'],
    input: z
      .object({
        assembly_id: uuid(),
        actual_qty_scaled4: safeInt().min(1).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  assembly_complete: {
    name: 'assembly_complete',
    description:
      'Complete a DRAFT warehouse kit assembly using a human-approved COMPLETE_ASSEMBLY token (910 component consumption + 900 kit receipt).',
    proc: 'ledger.gw_assembly_complete',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    touches: ['ledger.warehouse_assemblies', 'ledger.warehouse_assembly_lines', 'ledger.inventory_movements', 'ledger.approval_tokens'],
    input: z
      .object({
        assembly_id: uuid(),
        actual_qty_scaled4: safeInt().min(1).optional(),
        approval_token_id: uuid(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  periodic_close_preview: {
    name: 'periodic_close_preview',
    description:
      'Open a POST_PERIODIC_CLOSE approval preview for annual periodic inventory closing.',
    proc: 'ledger.gw_periodic_close_preview',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    touches: ['ledger.periodic_inventory_closings', 'ledger.fiscal_years', 'ledger.approval_previews'],
    input: z
      .object({
        fiscal_year_id: uuid(),
        closing_inventory_agorot: safeInt().min(0).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  periodic_close_post: {
    name: 'periodic_close_post',
    description:
      'Post annual periodic inventory closing using a human-approved POST_PERIODIC_CLOSE token.',
    proc: 'ledger.gw_periodic_close_post',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    touches: ['ledger.periodic_inventory_closings', 'ledger.journal_entries', 'ledger.approval_tokens'],
    input: z
      .object({
        fiscal_year_id: uuid(),
        closing_inventory_agorot: safeInt().min(0).optional(),
        approval_token_id: uuid(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
} satisfies Record<string, Operation>;

const parseBoolQuery = (q: URLSearchParams, key: string): Record<string, unknown> => {
  const raw = q.get(key);
  if (raw === null) return {};
  if (raw === 'true' || raw === '1') return { [key]: true };
  if (raw === 'false' || raw === '0') return { [key]: false };
  return { [key]: raw };
};

export const INVENTORY_OPS_ROUTES: Route[] = [
  {
    method: 'GET',
    pattern: /^\/v1\/inventory\/valuation$/,
    op: INVENTORY_OPS_OPERATIONS.inventory_valuation_asof,
    input: (_p, q) => fromQuery(q, ['as_of', 'item_id', 'valuation_pool']),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/inventory\/shortfalls$/,
    op: INVENTORY_OPS_OPERATIONS.inventory_shortfalls_list,
    input: (_p, q) => {
      const base = fromQuery(q, ['include_settled', 'item_id', 'limit'], ['limit']);
      return { ...base, ...parseBoolQuery(q, 'include_settled') };
    },
  },
  {
    method: 'GET',
    pattern: /^\/v1\/inventory\/m100-feed$/,
    op: INVENTORY_OPS_OPERATIONS.inventory_m100_feed,
    input: (_p, q) => fromQuery(q, ['fiscal_year_id', 'tax_year', 'date_from', 'date_to'], ['tax_year']),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/inventory\/stock-counts$/,
    op: INVENTORY_OPS_OPERATIONS.stock_count_upsert,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/inventory/stock-counts/(${UUID})/preview$`),
    op: INVENTORY_OPS_OPERATIONS.stock_count_preview,
    status: 201,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, stock_count_id: p[0] }),
  },
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/inventory/stock-counts/(${UUID})/post$`),
    op: INVENTORY_OPS_OPERATIONS.stock_count_post,
    status: 200,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, stock_count_id: p[0] }),
  },
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/inventory/assemblies/(${UUID})/preview$`),
    op: INVENTORY_OPS_OPERATIONS.assembly_complete_preview,
    status: 201,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, assembly_id: p[0] }),
  },
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/inventory/assemblies/(${UUID})/complete$`),
    op: INVENTORY_OPS_OPERATIONS.assembly_complete,
    status: 200,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, assembly_id: p[0] }),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/inventory\/periodic-closings\/preview$/,
    op: INVENTORY_OPS_OPERATIONS.periodic_close_preview,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/inventory\/periodic-closings\/post$/,
    op: INVENTORY_OPS_OPERATIONS.periodic_close_post,
    status: 200,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
];

export const INVENTORY_OPS_MODULE: RouteModule = {
  name: 'l5-inventory-ops',
  operations: INVENTORY_OPS_OPERATIONS,
  routes: INVENTORY_OPS_ROUTES,
};
