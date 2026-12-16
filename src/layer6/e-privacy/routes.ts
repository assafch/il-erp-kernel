// Layer 6 lane E — privacy (Amendment 13 + the 2017 information-security regulations). Console-only routes.
// Every operation: roleKind TIER, consoleOnly, never an MCP tool, write: false (console sessions have no
// Idempotency-Key; the functions are single-statement and refuse replays by state). The user's role is checked again
// inside each database function (ledger._l6e_require), and every PII read writes pii_access_logs (#33/#34).
import { z } from 'zod';
import type { Operation } from '../../layer5/operations.js';
import { isoDate, isoDateTime } from '../../layer5/iso-date.js';
import { fromQuery, int32, nonBlank, refuseDryRun, type Route, type RouteModule, UUID } from '../../layer5/route-kit.js';

const uuid = () => z.uuid();
// BH-69: the shared calendar-date validators (a shape-only pattern let 2026-02-30 reach the database as a 500)
const isoTs = isoDateTime;
// BH-119: a blank value is refused here (the CHECKs use length(btrim(x)) >= min); a value is never trimmed
const shortText = (max: number, min = 1) => nonBlank(max, min);
const SUBJECT_KIND = z.enum(['CUSTOMER', 'SUPPLIER', 'USER', 'EMPLOYEE']);

function op(
  name: string,
  description: string,
  proc: string,
  argTypes: string[],
  input: z.ZodObject,
  toArgs: (i: Record<string, unknown>) => unknown[],
  touches: readonly string[] = [],
): Operation {
  return {
    name, description, proc, argTypes, roleKind: 'TIER', write: false, mcp: false, consoleOnly: true,
    touches: ['pii_access_logs', ...touches], input, toArgs,
  };
}
const n = (v: unknown) => (v === undefined ? null : v);
const json = (v: unknown) => (v === undefined || v === null ? null : JSON.stringify(v));
const int = (v: unknown) => (v === undefined || v === null ? null : Number(v));

const OPS = {
  // ------------------------------------------------------------------ logged PII reads (§1.1.4, §5.2)
  privacy_read_supplier_bank: op('privacy_read_supplier_bank', 'Read one supplier\'s bank details (logged).',
    'ledger.read_supplier_bank', ['uuid', 'text'],
    z.object({ supplier_id: uuid(), purpose: shortText(80).optional() }).strict(), (i) => [i.supplier_id, n(i.purpose)]),
  privacy_read_customer_identity: op('privacy_read_customer_identity', 'Read one customer\'s national id / passport (logged).',
    'ledger.read_customer_identity', ['uuid', 'text'],
    z.object({ customer_id: uuid(), purpose: shortText(80).optional() }).strict(), (i) => [i.customer_id, n(i.purpose)]),
  privacy_read_payroll_batches: op('privacy_read_payroll_batches', 'List payroll batches (logged).',
    'ledger.read_payroll_batches', ['smallint', 'integer'],
    z.object({ payroll_year: z.int().min(2000).max(2100).optional(), limit: z.int().min(1).max(500).optional() }).strict(),
    (i) => [n(i.payroll_year), i.limit ?? 100]),
  privacy_read_payroll_batch_lines: op('privacy_read_payroll_batch_lines', 'Read the lines of one payroll batch (logged).',
    'ledger.read_payroll_batch_lines', ['uuid'], z.object({ payroll_batch_id: uuid() }).strict(), (i) => [i.payroll_batch_id]),
  privacy_read_cashflow_actuals: op('privacy_read_cashflow_actuals', 'Bank cash-flow actuals by day (logged).',
    'ledger.read_bank_cashflow_actuals', ['date', 'date'],
    z.object({ from: isoDate(), to: isoDate() }).strict(), (i) => [i.from, i.to]),
  privacy_read_cashflow_forecast: op('privacy_read_cashflow_forecast', 'Cash-flow forecast lines (logged).',
    'ledger.read_bank_cashflow_forecast', ['date', 'date', 'uuid'],
    z.object({ from: isoDate(), to: isoDate(), scenario_id: uuid().optional() }).strict(), (i) => [i.from, i.to, n(i.scenario_id)]),
  privacy_attachment_download: op('privacy_attachment_download',
    'Issue a single-use download grant (TTL 120 s) for an AP inbox file. No public URL exists (§5.2.3).',
    'ledger.privacy_issue_attachment_download', ['uuid'], z.object({ file_id: uuid() }).strict(), (i) => [i.file_id],
    ['privacy_download_grants']),
  privacy_pii_access_log: op('privacy_pii_access_log', 'Read the PII access log (the read is logged too).',
    'ledger.privacy_read_pii_access_log', ['text', 'uuid', 'integer'],
    z.object({ subject_kind: SUBJECT_KIND.optional(), subject_id: uuid().optional(), limit: z.int().min(1).max(500).optional() }).strict(),
    (i) => [n(i.subject_kind), n(i.subject_id), i.limit ?? 100]),

  // ------------------------------------------------------------------ overview + officers (#11)
  privacy_overview: op('privacy_overview', 'Privacy compliance overview (DPO, registries, DSAR, PPA, audit cycles).',
    'ledger.privacy_compliance_overview', [], z.object({}).strict(), () => []),
  privacy_officer_list: op('privacy_officer_list', 'List tenant and platform privacy officers.',
    'ledger.privacy_officer_list', [], z.object({}).strict(), () => []),
  privacy_officer_appoint: op('privacy_officer_appoint', 'Appoint a tenant privacy officer (DPO).',
    'ledger.privacy_officer_appoint', ['text', 'text', 'text', 'boolean', 'uuid', 'date'],
    z.object({
      full_name: shortText(80, 2), email: z.email(), phone: shortText(30).optional(), is_external: z.boolean(),
      linked_user_id: uuid().optional(), appointed_at: isoDate().optional(),
    }).strict(),
    (i) => [i.full_name, i.email, n(i.phone), i.is_external, n(i.linked_user_id), n(i.appointed_at)]),
  privacy_officer_end: op('privacy_officer_end', 'End a tenant privacy officer appointment.',
    'ledger.privacy_officer_end', ['uuid', 'date'],
    z.object({ officer_id: uuid(), ended_at: isoDate().optional() }).strict(), (i) => [i.officer_id, n(i.ended_at)]),
  // P3 (0361), owner decision 1: the tenant's own privacy officer opens named PII datasets to ONE break-glass session
  // for ONE open security incident. Tier 3 only (step-up console session).
  privacy_break_glass_pii_grant: op('privacy_break_glass_pii_grant',
    'Privacy officer: let one break-glass session read named PII datasets for one open security incident.',
    'ledger.privacy_break_glass_pii_grant_approve', ['uuid', 'uuid', 'text[]', 'text', 'integer'],
    z.object({
      break_glass_id: uuid(), incident_id: uuid(),
      dataset_kinds: z.array(z.enum(['PAYROLL', 'SUPPLIER_BANK', 'CUSTOMER_ID_VAT'])).min(1).max(3),
      reason: shortText(500, 15), valid_seconds: z.int().min(1).max(3600).optional(),
    }).strict(),
    (i) => [i.break_glass_id, i.incident_id, i.dataset_kinds, i.reason, int(i.valid_seconds)],
    ['privacy_break_glass_pii_grants']),

  // ------------------------------------------------------------------ DSAR (#35)
  privacy_dsar_list: op('privacy_dsar_list', 'List data-subject requests (overdue flag included).',
    'ledger.privacy_dsar_list', ['text'],
    z.object({ status: z.enum(['OPEN', 'IN_REVIEW', 'FULFILLED', 'RESTRICTED_BY_TAX_RETENTION', 'REJECTED']).optional() }).strict(),
    (i) => [n(i.status)], ['privacy_dsar_requests']),
  privacy_dsar_open: op('privacy_dsar_open', 'Open a data-subject request (sections 13-14); the statutory due date is set.',
    'ledger.privacy_dsar_open', ['text', 'text', 'uuid', 'timestamptz'],
    z.object({
      request_kind: z.enum(['INSPECTION_13', 'RECTIFICATION_14', 'ERASURE_OR_RESTRICTION']), subject_kind: SUBJECT_KIND,
      subject_id: uuid(), received_at: isoTs().optional(),
    }).strict(),
    (i) => [i.request_kind, i.subject_kind, i.subject_id, n(i.received_at)], ['privacy_dsar_requests']),
  privacy_dsar_transition: op('privacy_dsar_transition', 'Move a DSAR to IN_REVIEW, FULFILLED or REJECTED (a DPO closes it).',
    'ledger.privacy_dsar_transition', ['uuid', 'text', 'uuid'],
    z.object({ request_id: uuid(), to_status: z.enum(['IN_REVIEW', 'FULFILLED', 'REJECTED']), dpo_id: uuid().optional() }).strict(),
    (i) => [i.request_id, i.to_status, n(i.dpo_id)], ['privacy_dsar_requests']),
  privacy_dsar_export: op('privacy_dsar_export', 'Export the subject\'s data bundle for a DSAR (logged EXPORT).',
    'ledger.privacy_dsar_export', ['uuid'], z.object({ request_id: uuid() }).strict(), (i) => [i.request_id],
    ['privacy_dsar_requests', 'ledger.export_dsar_bundle']),
  privacy_dsar_restrict: op('privacy_dsar_restrict',
    'Erasure / restriction: clear non-statutory contact data, restrict processing, keep 7/6-year books.',
    'ledger.privacy_dsar_restrict', ['uuid'], z.object({ request_id: uuid() }).strict(), (i) => [i.request_id],
    ['privacy_dsar_requests', 'ledger.anonymize_non_statutory_pii']),

  // ------------------------------------------------------------------ registries (#38-#43)
  privacy_ppa_subject_count: op('privacy_ppa_subject_count', 'Count distinct natural data subjects (verified keys only).',
    'ledger.privacy_ppa_count_subjects', [], z.object({}).strict(), () => []),
  privacy_ppa_record_notice: op('privacy_ppa_record_notice', 'Record a PPA database notice (section 8A); due date = crossing + 30 days.',
    'ledger.privacy_ppa_record_notice', ['text', 'bigint', 'timestamptz', 'jsonb', 'jsonb', 'uuid', 'uuid'],
    z.object({
      notice_kind: z.enum(['AMENDMENT_13_SENSITIVE_OVER_100K', 'DIRECT_MARKETING_OVER_10K', 'DATA_BROKER_REGISTRATION', 'PUBLIC_BODY_REGISTRATION']),
      subject_count: z.int().min(0), threshold_crossed_at: isoTs(), counting_snapshot: z.record(z.string(), z.unknown()),
      controller_details: z.record(z.string(), z.unknown()).optional(), dpo_id: uuid().optional(), db_definition_doc_id: uuid().optional(),
    }).strict(),
    (i) => [i.notice_kind, i.subject_count, i.threshold_crossed_at, json(i.counting_snapshot), json(i.controller_details),
      n(i.dpo_id), n(i.db_definition_doc_id)]),
  privacy_ppa_mark: op('privacy_ppa_mark', 'Mark a PPA notice SUBMITTED or ACKNOWLEDGED.',
    'ledger.privacy_ppa_mark', ['uuid', 'text', 'text'],
    z.object({ notice_id: uuid(), to_status: z.enum(['SUBMITTED', 'ACKNOWLEDGED']), ppa_receipt_ref: shortText(60).optional() }).strict(),
    (i) => [i.notice_id, i.to_status, n(i.ppa_receipt_ref)]),
  privacy_dbdef_publish: op('privacy_dbdef_publish', 'Publish a new database-definition version (regulation 2).',
    'ledger.privacy_dbdef_publish', ['text', 'text', 'text[]', 'text[]', 'text', 'jsonb', 'text', 'uuid', 'date', 'text'],
    z.object({
      security_level: z.enum(['BASIC', 'MEDIUM', 'HIGH']), purposes_he: shortText(4000, 2), data_categories: z.array(shortText(80)).min(1).max(50),
      sensitive_categories: z.array(shortText(80)).max(50).optional(), legal_bases_he: shortText(4000, 2),
      retention_policy: z.record(z.string(), z.unknown()), risk_summary_he: shortText(4000, 2), dpo_id: uuid().optional(),
      effective_from: isoDate(), pdf_storage_uri: shortText(400),
    }).strict(),
    (i) => [i.security_level, i.purposes_he, i.data_categories, i.sensitive_categories ?? [], i.legal_bases_he, json(i.retention_policy),
      i.risk_summary_he, n(i.dpo_id), i.effective_from, i.pdf_storage_uri]),
  privacy_minimization_run: op('privacy_minimization_run', 'Run the annual data-minimization scan (regulation 2(c)).',
    'ledger.privacy_minimization_review_run', ['smallint'],
    z.object({ review_year: z.int().min(2020).max(2100) }).strict(), (i) => [i.review_year]),
  privacy_minimization_advance: op('privacy_minimization_advance', 'Mark a minimization review REMEDIATED or SIGNED_OFF.',
    'ledger.privacy_minimization_review_advance', ['uuid', 'text', 'uuid'],
    z.object({ review_id: uuid(), to_status: z.enum(['REMEDIATED', 'SIGNED_OFF']), dpo_id: uuid().optional() }).strict(),
    (i) => [i.review_id, i.to_status, n(i.dpo_id)]),
  privacy_subprocessor_register: op('privacy_subprocessor_register', 'Register a sub-processor and its DPA (regulation 15).',
    'ledger.privacy_subprocessor_register', ['text', 'text', 'text', 'date', 'date', 'uuid'],
    z.object({
      vendor_name: shortText(80, 2), service_purpose_he: shortText(120, 2), hosting_country_code: z.string().regex(/^[A-Za-z]{2}$/),
      dpa_signed_at: isoDate(), dpa_valid_until: isoDate().optional(), dpa_file_attachment_id: uuid(),
    }).strict()
      // BH-119: the table CHECK (dpa_valid_until > dpa_signed_at), refused here with a field path instead of a raw pg text
      .refine((i) => i.dpa_valid_until === undefined || i.dpa_valid_until > i.dpa_signed_at,
        { path: ['dpa_valid_until'], message: 'must be after dpa_signed_at' }),
    (i) => [i.vendor_name, i.service_purpose_he, i.hosting_country_code, i.dpa_signed_at, n(i.dpa_valid_until), i.dpa_file_attachment_id]),
  privacy_subprocessor_report: op('privacy_subprocessor_report', 'Record a sub-processor\'s annual compliance report.',
    'ledger.privacy_subprocessor_record_report', ['uuid', 'date'],
    z.object({ subprocessor_id: uuid(), received_at: isoDate() }).strict(), (i) => [i.subprocessor_id, i.received_at]),
  privacy_subprocessor_deactivate: op('privacy_subprocessor_deactivate', 'Deactivate a sub-processor.',
    'ledger.privacy_subprocessor_deactivate', ['uuid'], z.object({ subprocessor_id: uuid() }).strict(), (i) => [i.subprocessor_id]),
  privacy_audit_cycle_record: op('privacy_audit_cycle_record', 'Record a completed audit / risk assessment / penetration test (regulation 16).',
    'ledger.privacy_audit_cycle_record', ['text', 'text', 'date', 'uuid', 'integer', 'date'],
    z.object({
      cycle_kind: z.enum(['PERIODIC_AUDIT_24M', 'RISK_ASSESSMENT_18M', 'PENETRATION_TEST_18M']), auditor_firm_name: shortText(80, 2),
      completed_at: isoDate(), report_attachment_id: uuid(), open_critical_findings: int32().min(0).optional(), next_due_at: isoDate().optional(),
    }).strict(),
    (i) => [i.cycle_kind, i.auditor_firm_name, i.completed_at, i.report_attachment_id, int(i.open_critical_findings), n(i.next_due_at)]),
  privacy_audit_cycle_findings: op('privacy_audit_cycle_findings', 'Update the open critical findings of an audit cycle.',
    'ledger.privacy_audit_cycle_set_findings', ['uuid', 'integer'],
    z.object({ cycle_id: uuid(), open_critical_findings: int32().min(0) }).strict(), (i) => [i.cycle_id, i.open_critical_findings]),
  privacy_audit_cycle_signoff: op('privacy_audit_cycle_signoff', 'Sign off remediation (only with zero open critical findings).',
    'ledger.privacy_audit_cycle_signoff', ['uuid'], z.object({ cycle_id: uuid() }).strict(), (i) => [i.cycle_id]),
  privacy_audit_cycle_alerts: op('privacy_audit_cycle_alerts', 'Audit-cycle due alerts (60/30/7 days, overdue, missing).',
    'ledger.privacy_audit_cycle_due_alerts', ['date'], z.object({ as_of: isoDate().optional() }).strict(), (i) => [n(i.as_of)]),
  privacy_collection_notice_publish: op('privacy_collection_notice_publish', 'Publish a new collection-notice version for a channel (section 11).',
    'ledger.privacy_collection_notice_publish', ['text', 'text', 'text', 'text', 'timestamptz'],
    z.object({
      channel_code: z.string().regex(/^[A-Z][A-Z0-9_]{1,39}$/), is_mandatory_or_voluntary_he: shortText(4000, 2),
      purpose_and_recipients_he: shortText(4000, 2), rights_notice_he: shortText(4000, 2), effective_from: isoTs().optional(),
    }).strict(),
    (i) => [i.channel_code, i.is_mandatory_or_voluntary_he, i.purpose_and_recipients_he, i.rights_notice_he, n(i.effective_from)]),
} satisfies Record<string, Operation>;

const get = (pattern: RegExp, o: Operation, input: Route['input']): Route => ({ method: 'GET', pattern, op: o, input });
const post = (pattern: RegExp, o: Operation, input: Route['input'], status?: number): Route =>
  ({ method: 'POST', pattern, op: o, input: (p, q, b) => (refuseDryRun(q, b), input(p, q, b)), ...(status ? { status } : {}) });
const re = (s: string) => new RegExp(`^${s.replaceAll('{id}', `(${UUID})`)}$`);

const ROUTES: Route[] = [
  get(re('/v1/suppliers/{id}/bank'), OPS.privacy_read_supplier_bank, (p, q) => ({ ...fromQuery(q, ['purpose']), supplier_id: p[0] })),
  get(re('/v1/customers/{id}/identity'), OPS.privacy_read_customer_identity, (p, q) => ({ ...fromQuery(q, ['purpose']), customer_id: p[0] })),
  get(re('/v1/payroll-batches'), OPS.privacy_read_payroll_batches, (_p, q) => fromQuery(q, ['payroll_year', 'limit'], ['payroll_year', 'limit'])),
  get(re('/v1/payroll-batches/{id}/lines'), OPS.privacy_read_payroll_batch_lines, (p, q) => ({ ...fromQuery(q, []), payroll_batch_id: p[0] })),
  get(re('/v1/treasury/cashflow/actuals'), OPS.privacy_read_cashflow_actuals, (_p, q) => fromQuery(q, ['from', 'to'])),
  get(re('/v1/treasury/cashflow/forecast'), OPS.privacy_read_cashflow_forecast, (_p, q) => fromQuery(q, ['from', 'to', 'scenario_id'])),
  get(re('/v1/attachments/{id}/presigned-download'), OPS.privacy_attachment_download, (p, q) => ({ ...fromQuery(q, []), file_id: p[0] })),
  get(re('/v1/security/pii-access-logs'), OPS.privacy_pii_access_log,
    (_p, q) => fromQuery(q, ['subject_kind', 'subject_id', 'limit'], ['limit'])),
  get(re('/v1/privacy/overview'), OPS.privacy_overview, (_p, q) => fromQuery(q, [])),
  get(re('/v1/privacy/officers'), OPS.privacy_officer_list, (_p, q) => fromQuery(q, [])),
  post(re('/v1/privacy/officers'), OPS.privacy_officer_appoint, (_p, _q, b) => b, 201),
  post(re('/v1/privacy/officers/{id}/end'), OPS.privacy_officer_end, (p, _q, b) => ({ ...b, officer_id: p[0] })),
  post(re('/v1/privacy/break-glass-grants'), OPS.privacy_break_glass_pii_grant, (_p, _q, b) => b, 201),
  get(re('/v1/privacy/dsar'), OPS.privacy_dsar_list, (_p, q) => fromQuery(q, ['status'])),
  post(re('/v1/privacy/dsar'), OPS.privacy_dsar_open, (_p, _q, b) => b, 201),
  post(re('/v1/privacy/dsar/{id}/transition'), OPS.privacy_dsar_transition, (p, _q, b) => ({ ...b, request_id: p[0] })),
  post(re('/v1/privacy/dsar/{id}/export'), OPS.privacy_dsar_export, (p, _q, b) => ({ ...b, request_id: p[0] })),
  post(re('/v1/privacy/dsar/{id}/restrict'), OPS.privacy_dsar_restrict, (p, _q, b) => ({ ...b, request_id: p[0] })),
  get(re('/v1/privacy/ppa/subject-count'), OPS.privacy_ppa_subject_count, (_p, q) => fromQuery(q, [])),
  post(re('/v1/privacy/ppa-notices'), OPS.privacy_ppa_record_notice, (_p, _q, b) => b, 201),
  post(re('/v1/privacy/ppa-notices/{id}/mark'), OPS.privacy_ppa_mark, (p, _q, b) => ({ ...b, notice_id: p[0] })),
  post(re('/v1/privacy/database-definitions'), OPS.privacy_dbdef_publish, (_p, _q, b) => b, 201),
  post(re('/v1/privacy/minimization-reviews'), OPS.privacy_minimization_run, (_p, _q, b) => b),
  post(re('/v1/privacy/minimization-reviews/{id}/advance'), OPS.privacy_minimization_advance, (p, _q, b) => ({ ...b, review_id: p[0] })),
  post(re('/v1/privacy/subprocessors'), OPS.privacy_subprocessor_register, (_p, _q, b) => b, 201),
  post(re('/v1/privacy/subprocessors/{id}/report'), OPS.privacy_subprocessor_report, (p, _q, b) => ({ ...b, subprocessor_id: p[0] })),
  post(re('/v1/privacy/subprocessors/{id}/deactivate'), OPS.privacy_subprocessor_deactivate, (p, _q, b) => ({ ...b, subprocessor_id: p[0] })),
  post(re('/v1/privacy/audit-cycles'), OPS.privacy_audit_cycle_record, (_p, _q, b) => b, 201),
  post(re('/v1/privacy/audit-cycles/{id}/findings'), OPS.privacy_audit_cycle_findings, (p, _q, b) => ({ ...b, cycle_id: p[0] })),
  post(re('/v1/privacy/audit-cycles/{id}/signoff'), OPS.privacy_audit_cycle_signoff, (p, _q, b) => ({ ...b, cycle_id: p[0] })),
  get(re('/v1/privacy/audit-cycles/alerts'), OPS.privacy_audit_cycle_alerts, (_p, q) => fromQuery(q, ['as_of'])),
  post(re('/v1/privacy/collection-notices'), OPS.privacy_collection_notice_publish, (_p, _q, b) => b, 201),
];

export const PRIVACY_OPERATIONS = OPS;
export const PRIVACY_MODULE: RouteModule = { name: 'l6-privacy', operations: OPS, routes: ROUTES };
