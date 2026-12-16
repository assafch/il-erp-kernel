// WP-18 (`crm-pack`): Non-statutory Pack 5 CRM tables & gateway operations
// (territories, customer profiles, contacts, activities, tasks, collection cases & payment promises).
import { z } from 'zod';
import { isoDate, isoDateTime } from './iso-date.js';
import type { Operation } from './operations.js';
import { fromQuery, int32, nonBlank, refuseDryRun, type Route, type RouteModule } from './route-kit.js';

const uuid = () => z.uuid();
const safeInt = () => z.int().refine((n) => Number.isSafeInteger(n), 'must be a safe integer');
const e164 = () => z.string().regex(/^\+[1-9][0-9]{6,14}$/, 'must be E.164 phone number');
const isoTimestamp = () => isoDateTime();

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

export const CRM_PACK_OPERATIONS = {
  crm_territory_upsert: {
    name: 'crm_territory_upsert',
    description:
      'Create or update a non-statutory CRM sales territory, optionally linked to an AGENT dimension value and default owner.',
    proc: 'crm.gw_crm_territory_upsert',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        id: uuid().optional(),
        territory_code: nonBlank(20),
        territory_name: nonBlank(60),
        agent_dimension_id: uuid().nullable().optional(),
        agent_dimension_value_id: uuid().nullable().optional(),
        default_owner_user_id: uuid().nullable().optional(),
        is_active: z.boolean().optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  crm_customer_profile_upsert: {
    name: 'crm_customer_profile_upsert',
    description:
      'Create or update the 1:1 non-statutory CRM profile for a customer (territory, account/collection owner, tier, channel, tags).',
    proc: 'crm.gw_crm_customer_profile_upsert',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        customer_id: uuid(),
        primary_territory_id: uuid().optional(),
        account_owner_user_id: uuid().nullable().optional(),
        collection_owner_user_id: uuid().nullable().optional(),
        customer_tier: z.enum(['VIP', 'A', 'B', 'C']).optional(),
        preferred_channel: z.enum(['WHATSAPP', 'EMAIL', 'PHONE', 'SMS']).optional(),
        visit_cadence_days: int32().min(1).max(365).nullable().optional(),
        tags: z.array(nonBlank(40)).max(20).optional(),
        last_contacted_at: isoTimestamp().optional(),
        last_visited_at: isoTimestamp().optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  crm_contact_upsert: {
    name: 'crm_contact_upsert',
    description:
      'Create or update a customer contact with role, E.164 phone/WhatsApp, normalized email, and primary/billing flags.',
    proc: 'crm.gw_crm_contact_upsert',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        id: uuid().optional(),
        customer_id: uuid(),
        territory_id: uuid().optional(),
        contact_role: z.enum(['OWNER', 'ACCOUNTING', 'PURCHASING', 'WAREHOUSE', 'OPERATIONS', 'OTHER']).optional(),
        full_name: nonBlank(80),
        phone_e164: e164().nullable().optional(),
        whatsapp_e164: e164().nullable().optional(),
        email_norm: z.string().email().max(254).nullable().optional(),
        is_primary: z.boolean().optional(),
        is_billing_recipient: z.boolean().optional(),
        is_active: z.boolean().optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  crm_contacts_list: {
    name: 'crm_contacts_list',
    description: 'List CRM contacts for the authenticated tenant, optionally filtered by customer, territory, or active status.',
    proc: 'crm.gw_crm_contacts_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        customer_id: uuid().optional(),
        territory_id: uuid().optional(),
        is_active: z.boolean().optional(),
        limit: int32().min(1).max(200).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  crm_activity_create: {
    name: 'crm_activity_create',
    description:
      'Record a CRM customer activity (CALL, EMAIL, WHATSAPP, MEETING, VISIT, COLLECTION_CALL, NOTE) with human actor attribution.',
    proc: 'crm.gw_crm_activity_create',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        customer_id: uuid(),
        contact_id: uuid().nullable().optional(),
        territory_id: uuid().optional(),
        activity_kind: z.enum(['CALL', 'EMAIL', 'WHATSAPP', 'MEETING', 'VISIT', 'COLLECTION_CALL', 'NOTE']),
        subject: nonBlank(160),
        body: z.string().max(4000).nullable().optional(),
        occurred_at: isoTimestamp().optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  crm_activities_list: {
    name: 'crm_activities_list',
    description: 'List CRM activities for the authenticated tenant, optionally filtered by customer, contact, territory, or kind.',
    proc: 'crm.gw_crm_activities_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        customer_id: uuid().optional(),
        contact_id: uuid().optional(),
        territory_id: uuid().optional(),
        activity_kind: z.enum(['CALL', 'EMAIL', 'WHATSAPP', 'MEETING', 'VISIT', 'COLLECTION_CALL', 'NOTE']).optional(),
        limit: int32().min(1).max(200).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  crm_task_upsert: {
    name: 'crm_task_upsert',
    description: 'Create or update a CRM follow-up or collection task with status, priority, due date, and assignee.',
    proc: 'crm.gw_crm_task_upsert',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        id: uuid().optional(),
        customer_id: uuid().nullable().optional(),
        collection_case_id: uuid().nullable().optional(),
        territory_id: uuid().optional(),
        title: nonBlank(160),
        status: z.enum(['OPEN', 'IN_PROGRESS', 'DONE', 'CANCELLED']).optional(),
        priority: z.enum(['LOW', 'NORMAL', 'HIGH', 'URGENT']).optional(),
        due_date: isoDate().nullable().optional(),
        assigned_user_id: uuid().optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  crm_tasks_list: {
    name: 'crm_tasks_list',
    description: 'List CRM tasks for the authenticated tenant, optionally filtered by customer, collection case, status, priority, or assignee.',
    proc: 'crm.gw_crm_tasks_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        customer_id: uuid().optional(),
        collection_case_id: uuid().optional(),
        territory_id: uuid().optional(),
        status: z.enum(['OPEN', 'IN_PROGRESS', 'DONE', 'CANCELLED']).optional(),
        assigned_user_id: uuid().optional(),
        priority: z.enum(['LOW', 'NORMAL', 'HIGH', 'URGENT']).optional(),
        limit: int32().min(1).max(200).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  crm_collection_case_upsert: {
    name: 'crm_collection_case_upsert',
    description:
      'Create or update a CRM collection case (allocates CS-000001 on insert) with exact integer BIGINT agorot overdue amounts.',
    proc: 'crm.gw_crm_collection_case_upsert',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        id: uuid().optional(),
        customer_id: uuid().optional(),
        territory_id: uuid().optional(),
        trigger_reason: z.enum(['OVERDUE_INVOICE', 'BOUNCED_CHECK', 'CREDIT_LIMIT_BREACH', 'MANUAL']).optional(),
        status: z
          .enum(['OPEN', 'PROMISE_TO_PAY', 'IN_DISPUTE', 'LEGAL_ESCALATION', 'RESOLVED_PAID', 'WRITTEN_OFF_CLOSED'])
          .optional(),
        priority: z.enum(['LOW', 'NORMAL', 'HIGH', 'CRITICAL']).optional(),
        assigned_user_id: uuid().optional(),
        opened_overdue_agorot: safeInt().min(0).optional(),
        current_overdue_agorot: safeInt().min(0).optional(),
        dunning_stage: int32().min(0).max(4).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  crm_collection_promise_create: {
    name: 'crm_collection_promise_create',
    description:
      'Record a Promise-to-Pay under a collection case with exact integer BIGINT agorot amount, promised date, and human recorder.',
    proc: 'crm.gw_crm_collection_promise_create',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: true,
    mcp: true,
    input: z
      .object({
        collection_case_id: uuid(),
        territory_id: uuid().optional(),
        promised_amount_agorot: safeInt().min(1),
        promised_date: isoDate(),
        expected_payment_method: z
          .enum(['BANK_TRANSFER', 'CHECK', 'CREDIT_CARD', 'BIT_PAYBOX', 'CASH'])
          .nullable()
          .optional(),
        status: z
          .enum(['PENDING', 'PROVISIONALLY_KEPT', 'KEPT', 'PARTIALLY_KEPT', 'BROKEN', 'SUPERSEDED'])
          .optional(),
        actual_paid_agorot: safeInt().min(0).optional(),
        notes: z.string().max(1000).nullable().optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
  crm_collections_list: {
    name: 'crm_collections_list',
    description:
      'List collection cases with their nested payment promises for the authenticated tenant, optionally filtered by customer, territory, status, or priority.',
    proc: 'crm.gw_crm_collections_list',
    argTypes: ['jsonb'],
    roleKind: 'TIER',
    write: false,
    mcp: true,
    input: z
      .object({
        customer_id: uuid().optional(),
        territory_id: uuid().optional(),
        status: z
          .enum(['OPEN', 'PROMISE_TO_PAY', 'IN_DISPUTE', 'LEGAL_ESCALATION', 'RESOLVED_PAID', 'WRITTEN_OFF_CLOSED'])
          .optional(),
        priority: z.enum(['LOW', 'NORMAL', 'HIGH', 'CRITICAL']).optional(),
        limit: int32().min(1).max(200).optional(),
      })
      .strict(),
    toArgs: (i) => [JSON.stringify(i)],
  },
} satisfies Record<string, Operation>;

export const CRM_PACK_ROUTES: Route[] = [
  {
    method: 'POST',
    pattern: /^\/v1\/crm\/territories$/,
    op: CRM_PACK_OPERATIONS.crm_territory_upsert,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/crm\/customer-profiles$/,
    op: CRM_PACK_OPERATIONS.crm_customer_profile_upsert,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/crm\/contacts$/,
    op: CRM_PACK_OPERATIONS.crm_contact_upsert,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/crm\/contacts$/,
    op: CRM_PACK_OPERATIONS.crm_contacts_list,
    input: (_p, q) => parseBoolQuery(q, ['customer_id', 'territory_id', 'is_active', 'limit'], ['limit'], ['is_active']),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/crm\/activities$/,
    op: CRM_PACK_OPERATIONS.crm_activity_create,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/crm\/activities$/,
    op: CRM_PACK_OPERATIONS.crm_activities_list,
    input: (_p, q) => fromQuery(q, ['customer_id', 'contact_id', 'territory_id', 'activity_kind', 'limit'], ['limit']),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/crm\/tasks$/,
    op: CRM_PACK_OPERATIONS.crm_task_upsert,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/crm\/tasks$/,
    op: CRM_PACK_OPERATIONS.crm_tasks_list,
    input: (_p, q) =>
      fromQuery(q, ['customer_id', 'collection_case_id', 'territory_id', 'status', 'assigned_user_id', 'priority', 'limit'], ['limit']),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/crm\/collections\/cases$/,
    op: CRM_PACK_OPERATIONS.crm_collection_case_upsert,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'POST',
    pattern: /^\/v1\/crm\/collections\/promises$/,
    op: CRM_PACK_OPERATIONS.crm_collection_promise_create,
    status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b),
  },
  {
    method: 'GET',
    pattern: /^\/v1\/crm\/collections$/,
    op: CRM_PACK_OPERATIONS.crm_collections_list,
    input: (_p, q) => fromQuery(q, ['customer_id', 'territory_id', 'status', 'priority', 'limit'], ['limit']),
  },
];

export const CRM_PACK_MODULE: RouteModule = {
  name: 'wp18-crm-pack',
  operations: CRM_PACK_OPERATIONS,
  routes: CRM_PACK_ROUTES,
};
