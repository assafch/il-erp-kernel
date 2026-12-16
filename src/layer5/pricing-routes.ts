// Pricing RouteModule (WP-11: pricing-in-documents).
// Exposes Pack A price lists, price list lines, item families, customer family discounts,
// customer price-list assignment, and item price resolution over REST and MCP with Zod validation,
// Layer 6 RBAC, and Idempotency-Key enforcement on all write mutations.
import { z } from 'zod';
import { isoDate } from './iso-date.js';
import type { Operation } from './operations.js';
import { int32, nonBlank, refuseDryRun, type Route, type RouteModule, UUID } from './route-kit.js';

const uuid = () => z.uuid();
const safeInt = () => z.int().refine((n) => Number.isSafeInteger(n), 'must be a safe integer');

export const PRICING_OPERATIONS = {
  price_list_upsert: {
    name: 'price_list_upsert',
    description: 'Create or update a Pack A price list (SALES, COST_REFERENCE, or PURCHASE) with effective dates.',
    proc: 'ledger.gw_price_list_upsert',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    touches: ['ledger.price_lists'],
    input: z
      .object({
        id: uuid().optional(),
        price_list_code: nonBlank(20).optional(),
        price_list_name: nonBlank(50).optional(),
        list_kind: z.enum(['SALES', 'COST_REFERENCE', 'PURCHASE']).optional(),
        currency_code: z.string().regex(/^[A-Z]{3}$/, '3-letter ISO currency').optional(),
        prices_include_vat: z.boolean().optional(),
        effective_from: isoDate().optional(),
        effective_to: isoDate().nullable().optional(),
        is_active: z.boolean().optional(),
        is_b2c_consumer: z.boolean().optional(),
      })
      .strict()
      .refine(
        (v) => v.id !== undefined || (v.price_list_code !== undefined && v.price_list_name !== undefined),
        'id or (price_list_code and price_list_name) is required',
      ),
    toArgs: (i) => [JSON.stringify(i)],
  },
  price_list_line_upsert: {
    name: 'price_list_line_upsert',
    description:
      'Create or update an item line on a price list (unit_price_ex_vat_micros in integer micros, optional min_qty_scaled4 and discount_bps).',
    proc: 'ledger.gw_price_list_line_upsert',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    touches: ['ledger.price_list_items'],
    input: z
      .object({
        price_list_id: uuid(),
        item_id: uuid(),
        uom_name: nonBlank(20).optional(),
        min_qty_scaled4: safeInt().min(1).optional(),
        unit_price_ex_vat_micros: safeInt().min(0).optional(),
        unit_price_micros: safeInt().min(0).optional(),
        discount_bps: int32().min(0).max(10000).optional(),
      })
      .strict()
      .refine(
        (v) => v.unit_price_ex_vat_micros !== undefined || v.unit_price_micros !== undefined,
        'unit_price_ex_vat_micros or unit_price_micros is required',
      ),
    toArgs: (i) => [JSON.stringify(i)],
  },
  item_family_upsert: {
    name: 'item_family_upsert',
    description: 'Create or update an item family and optionally assign one or more items (items.family_id).',
    proc: 'ledger.gw_item_family_upsert',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    touches: ['ledger.item_families', 'ledger.items'],
    input: z
      .object({
        id: uuid().optional(),
        family_code: nonBlank(10).optional(),
        family_name: nonBlank(30).optional(),
        parent_family_id: uuid().nullable().optional(),
        sku_pattern: nonBlank(30).nullable().optional(),
        is_active: z.boolean().optional(),
        item_id: uuid().optional(),
        item_ids: z.array(uuid()).max(500).optional(),
      })
      .strict()
      .refine(
        (v) => v.id !== undefined || (v.family_code !== undefined && v.family_name !== undefined),
        'id or (family_code and family_name) is required',
      ),
    toArgs: (i) => [JSON.stringify(i)],
  },
  customer_family_discount_upsert: {
    name: 'customer_family_discount_upsert',
    description: 'Create or update a customer-specific item-family discount (discount_bps in integer basis points 0..10000).',
    proc: 'ledger.gw_customer_family_discount_upsert',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    touches: ['ledger.customer_family_discounts'],
    input: z
      .object({
        id: uuid().optional(),
        customer_id: uuid().optional(),
        family_id: uuid().optional(),
        discount_bps: int32().min(0).max(10000).optional(),
        effective_from: isoDate().optional(),
        effective_to: isoDate().nullable().optional(),
        is_active: z.boolean().optional(),
      })
      .strict()
      .refine(
        (v) =>
          v.id !== undefined ||
          (v.customer_id !== undefined && v.family_id !== undefined && v.discount_bps !== undefined),
        'id or (customer_id, family_id, and discount_bps) is required',
      ),
    toArgs: (i) => [JSON.stringify(i)],
  },
  customer_set_price_list: {
    name: 'customer_set_price_list',
    description: 'Assign default_price_list_code (by price_list_id or price_list_code) and/or default_discount_bps on a customer.',
    proc: 'ledger.gw_customer_set_price_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    touches: ['ledger.customers'],
    input: z
      .object({
        customer_id: uuid(),
        price_list_id: uuid().optional(),
        price_list_code: nonBlank(20).nullable().optional(),
        default_price_list_code: nonBlank(20).nullable().optional(),
        default_discount_bps: int32().min(0).max(10000).optional(),
      })
      .strict()
      .refine(
        (v) =>
          v.price_list_id !== undefined ||
          v.price_list_code !== undefined ||
          v.default_price_list_code !== undefined ||
          v.default_discount_bps !== undefined,
        'price_list_id, price_list_code, default_price_list_code, or default_discount_bps is required',
      ),
    toArgs: (i) => [JSON.stringify(i)],
  },
  resolve_item_price: {
    name: 'resolve_item_price',
    description:
      'Resolve the effective list price, discount_bps, net unit price (integer micros), and pricing source for a customer and item on a date.',
    proc: 'ledger.gw_resolve_item_price',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    touches: ['ledger.price_lists', 'ledger.price_list_items', 'ledger.customer_family_discounts'],
    input: z
      .object({
        item_id: uuid(),
        customer_id: uuid().optional(),
        date: isoDate().optional(),
        quantity_scaled4: safeInt().min(1).optional(),
        uom_name: nonBlank(20).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
} satisfies Record<string, Operation>;

export const PRICING_ROUTES: Route[] = [
  {
    method: 'POST',
    pattern: /^\/v1\/pricing\/price-lists$/,
    op: PRICING_OPERATIONS.price_list_upsert,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/pricing/price-lists/(${UUID})/lines$`),
    op: PRICING_OPERATIONS.price_list_line_upsert,
    status: 201,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, price_list_id: p[0] }),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/pricing\/item-families$/,
    op: PRICING_OPERATIONS.item_family_upsert,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/pricing\/customer-family-discounts$/,
    op: PRICING_OPERATIONS.customer_family_discount_upsert,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: new RegExp(`^/v1/customers/(${UUID})/price-list$`),
    op: PRICING_OPERATIONS.customer_set_price_list,
    status: 200,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, customer_id: p[0] }),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/pricing\/resolve$/,
    op: PRICING_OPERATIONS.resolve_item_price,
    status: 200,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
];

export const PRICING_MODULE: RouteModule = {
  name: 'l5-pricing',
  operations: PRICING_OPERATIONS,
  routes: PRICING_ROUTES,
};
