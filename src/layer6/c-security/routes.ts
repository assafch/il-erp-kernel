// Layer 6 lane C — security console routes (06-iam spec §1.5): break-glass grants, security events, security
// incidents (#14/#15, DECLARE_SECURITY_INCIDENT recipe) and the compliance catalog (#4).
// Every operation is console-only (no MCP tool, no AGENT key) and every DB function re-checks the caller:
//   reads / evidence / break-glass revoke  -> the active tenant OWNER (seam: lane B 'security.read' / 'security.manage')
//   incident open                          -> any tenant user (no token, spec §1.5)
//   transition preview                     -> il_erp_preview -> approval_preview_open('DECLARE_SECURITY_INCIDENT', ...)
//   transition commit                      -> il_erp_tier3_post (step-up) -> require_human_approval(...)
// A console-only commit is `write: false` (route-modules.ts header): the single-use approval token is the replay guard.
import { z } from 'zod';
import type { Operation } from '../../layer5/operations.js';
import { isoDateTime } from '../../layer5/iso-date.js';
import { fromQuery, int32, nonBlank, refuseDryRun, type Route, type RouteModule, UUID } from '../../layer5/route-kit.js';

const uuid = () => z.uuid();
const safeInt = () => z.int().refine((n) => Number.isSafeInteger(n), 'must be a safe integer');
const isoTs = isoDateTime;   // BH-69: the shared calendar-date validator
const nullable = <T>(v: T | undefined) => (v === undefined ? null : v);

const CATEGORY = z.enum([
  'UNAUTHORIZED_VIEW_WITHOUT_COPY', 'DATA_EXFILTRATION', 'UNAUTHORIZED_MODIFICATION', 'MALWARE_RANSOMWARE',
  'MISDIRECTED_DISCLOSURE', 'OTHER',
]);
const SEVERITY = z.enum(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL', 'SEVERE_PPA_REPORTABLE']);
const DB_LEVEL = z.enum(['BASIC', 'MEDIUM', 'HIGH']);
const INCIDENT_STATUS = z.enum(['OPEN', 'INVESTIGATING', 'CONTAINED', 'RESOLVED', 'REPORTED_TO_PPA', 'CLOSED']);
const LABEL = z.string().regex(/^[a-z][a-z0-9_.]{1,59}$/);

/** One transition = one #15 event = one DECLARE_SECURITY_INCIDENT token. The DB normalises and re-validates it. */
export const INCIDENT_TRANSITION = z.discriminatedUnion('kind', [
  z.object({
    kind: z.literal('STATUS'),
    to: z.enum(['INVESTIGATING', 'CONTAINED', 'REPORTED_TO_PPA', 'CLOSED']),
    contained_at: isoTs().optional(),
    remediation_summary: nonBlank(4000, 10).optional(),
  }).strict(),
  z.object({ kind: z.literal('SEVERITY'), to: SEVERITY }).strict(),
  z.object({
    kind: z.literal('PPA_REPORTED'),
    ppa_reference_no: nonBlank(60, 3),
    ppa_notified_at: isoTs(),
    ppa_ordered_subject_notice: z.boolean().optional(),
  }).strict(),
  z.object({ kind: z.literal('SUBJECTS_NOTIFIED'), at: isoTs() }).strict(),
  z.object({ kind: z.literal('CONTROLLER_NOTIFIED'), at: isoTs() }).strict(),
  // P3 (0362): dpo_id omitted = the tenant's own officer; the platform DPO is refused
  z.object({ kind: z.literal('DPO_REVIEWED'), dpo_id: uuid().optional() }).strict(),
]);

const SEC_TOUCHES = ['security_events'] as const;
const INC_TOUCHES = ['security_incidents', 'security_incident_events', 'security_events'] as const;

const op = (o: Omit<Operation, 'mcp' | 'consoleOnly'>): Operation => ({ ...o, mcp: false, consoleOnly: true });

export const SECURITY_OPERATIONS = {
  sec_break_glass_list: op({
    name: 'sec_break_glass_list',
    description: 'OWNER: break-glass grants on this tenant with their notifications and revocations.',
    proc: 'ledger.sec_console_break_glass_list', argTypes: [], roleKind: 'TIER', write: false,
    touches: ['break_glass_access_logs', 'break_glass_revocations', 'break_glass_notifications'],
    input: z.object({}).strict(),
    toArgs: () => [],
  }),
  sec_break_glass_revoke: op({
    name: 'sec_break_glass_revoke',
    description: 'OWNER: revoke an active break-glass grant on this tenant at once.',
    proc: 'ledger.sec_console_break_glass_revoke', argTypes: ['uuid', 'text'], roleKind: 'TIER', write: false,
    touches: ['break_glass_access_logs', 'break_glass_revocations', ...SEC_TOUCHES],
    input: z.object({ break_glass_id: uuid(), reason: nonBlank(500, 10) }).strict(),
    toArgs: (i) => [i.break_glass_id, i.reason],
  }),
  sec_events_list: op({
    name: 'sec_events_list',
    description: 'OWNER: this tenant\'s security events, newest first (keyset by event_seq).',
    proc: 'ledger.sec_console_security_events', argTypes: ['bigint', 'integer', 'text'], roleKind: 'TIER', write: false,
    touches: SEC_TOUCHES,
    input: z.object({
      before_seq: safeInt().min(1).optional(),
      limit: safeInt().min(1).max(200).optional(),
      event_type: z.string().regex(/^[A-Z][A-Z0-9_]{2,59}$/).optional(),
    }).strict(),
    toArgs: (i) => [nullable(i.before_seq), nullable(i.limit), nullable(i.event_type)],
  }),
  sec_incident_open: op({
    name: 'sec_incident_open',
    description: 'Open a security incident (no approval token). A severe unauthorized view is classified by the DB.',
    proc: 'ledger.sec_incident_open',
    argTypes: ['text', 'text', 'text', 'text', 'timestamptz', 'timestamptz', 'text[]', 'text[]', 'integer', 'uuid', 'uuid'],
    roleKind: 'TIER', write: false, touches: INC_TOUCHES,
    input: z.object({
      category: CATEGORY,
      severity: SEVERITY.optional(),
      database_security_level: DB_LEVEL.optional(),
      title: nonBlank(100, 5), // BH-119: CHECK length(btrim(title)) >= 5
      occurred_at: isoTs().optional(),
      detected_at: isoTs().optional(),
      affected_datasets: z.array(LABEL).max(50).optional(),
      subject_categories: z.array(LABEL).max(50).optional(),
      estimated_affected_subjects: int32().min(0).optional(), // BH-119: an int4 argument
      subject_user_id: uuid().optional(),
      source_security_event_id: uuid().optional(),
    }).strict(),
    toArgs: (i) => [
      i.category, nullable(i.severity), nullable(i.database_security_level), i.title, nullable(i.occurred_at),
      nullable(i.detected_at), nullable(i.affected_datasets), nullable(i.subject_categories),
      nullable(i.estimated_affected_subjects), nullable(i.subject_user_id), nullable(i.source_security_event_id),
    ],
  }),
  sec_incident_list: op({
    name: 'sec_incident_list',
    description: 'OWNER: security incidents of this tenant (optionally by status).',
    proc: 'ledger.sec_console_incident_list', argTypes: ['text'], roleKind: 'TIER', write: false, touches: INC_TOUCHES,
    input: z.object({ status: INCIDENT_STATUS.optional() }).strict(),
    toArgs: (i) => [nullable(i.status)],
  }),
  sec_incident_get: op({
    name: 'sec_incident_get',
    description: 'OWNER: one security incident with its append-only event history.',
    proc: 'ledger.sec_console_incident_get', argTypes: ['uuid'], roleKind: 'TIER', write: false, touches: INC_TOUCHES,
    input: z.object({ incident_id: uuid() }).strict(),
    toArgs: (i) => [i.incident_id],
  }),
  sec_incident_add_evidence: op({
    name: 'sec_incident_add_evidence',
    description: 'OWNER: link a security event of this tenant to an incident as evidence (no token).',
    proc: 'ledger.sec_console_incident_add_evidence', argTypes: ['uuid', 'uuid'], roleKind: 'TIER', write: false,
    touches: INC_TOUCHES,
    input: z.object({ incident_id: uuid(), security_event_id: uuid() }).strict(),
    toArgs: (i) => [i.incident_id, i.security_event_id],
  }),
  sec_incident_transition_preview: op({
    name: 'sec_incident_transition_preview',
    description: 'Preview one incident transition. Returns a preview_id (DECLARE_SECURITY_INCIDENT) an OWNER approves.',
    proc: 'ledger.sec_incident_transition_preview', argTypes: ['uuid', 'jsonb'], roleKind: 'PREVIEW', write: false,
    touches: INC_TOUCHES,
    input: z.object({ incident_id: uuid(), transition: INCIDENT_TRANSITION }).strict(),
    toArgs: (i) => [i.incident_id, JSON.stringify(i.transition)],
  }),
  sec_incident_transition_commit: op({
    name: 'sec_incident_transition_commit',
    description: 'Commit one incident transition with its OWNER-approved approval_token_id (same transition as the preview).',
    proc: 'ledger.sec_incident_transition_commit', argTypes: ['uuid', 'jsonb', 'uuid'], roleKind: 'TIER', write: false,
    touches: INC_TOUCHES,
    input: z.object({ incident_id: uuid(), transition: INCIDENT_TRANSITION, approval_token_id: uuid() }).strict(),
    toArgs: (i) => [i.incident_id, JSON.stringify(i.transition), i.approval_token_id],
  }),
  sec_compliance_controls: op({
    name: 'sec_compliance_controls',
    description: 'OWNER: the compliance controls catalog (#4), optionally by legal framework.',
    proc: 'ledger.sec_console_compliance_controls', argTypes: ['text'], roleKind: 'TIER', write: false,
    touches: ['compliance_controls'],
    input: z.object({
      legal_framework: z.enum(['PRIVACY_LAW_AMENDMENT_13', 'DATA_SECURITY_REGS_2017', 'ITA_BOOKKEEPING_1973', 'ISO_9001',
        'ISO_27001', 'PCI_DSS_SAQ_A', 'SI_5568_ACCESSIBILITY']).optional(),
    }).strict(),
    toArgs: (i) => [nullable(i.legal_framework)],
  }),
} satisfies Record<string, Operation>;

const O = SECURITY_OPERATIONS;

const ROUTES: Route[] = [
  { method: 'GET', pattern: /^\/v1\/security\/break-glass$/, op: O.sec_break_glass_list,
    input: (_p, q) => fromQuery(q, []) },
  { method: 'POST', pattern: new RegExp(`^/v1/security/break-glass/(${UUID})/revoke$`), op: O.sec_break_glass_revoke,
    input: (p, q, b) => (refuseDryRun(q, b), { ...b, break_glass_id: p[0] }) },
  { method: 'GET', pattern: /^\/v1\/security\/events$/, op: O.sec_events_list,
    input: (_p, q) => fromQuery(q, ['before_seq', 'limit', 'event_type'], ['before_seq', 'limit']) },
  { method: 'POST', pattern: /^\/v1\/security\/incidents$/, op: O.sec_incident_open, status: 201,
    input: (_p, q, b) => (refuseDryRun(q, b), b) },
  { method: 'GET', pattern: /^\/v1\/security\/incidents$/, op: O.sec_incident_list,
    input: (_p, q) => fromQuery(q, ['status']) },
  { method: 'GET', pattern: new RegExp(`^/v1/security/incidents/(${UUID})$`), op: O.sec_incident_get,
    input: (p, q) => ({ ...fromQuery(q, []), incident_id: p[0] }) },
  { method: 'POST', pattern: new RegExp(`^/v1/security/incidents/(${UUID})/evidence$`), op: O.sec_incident_add_evidence,
    status: 201, input: (p, q, b) => (refuseDryRun(q, b), { ...b, incident_id: p[0] }) },
  { method: 'POST', pattern: /^\/v1\/previews\/(declare-security-incident)$/, op: O.sec_incident_transition_preview,
    status: 201, input: (_p, q, b) => (refuseDryRun(q, b), b) },
  { method: 'POST', pattern: new RegExp(`^/v1/security/incidents/(${UUID})/transition$`),
    op: O.sec_incident_transition_commit, input: (p, q, b) => (refuseDryRun(q, b), { ...b, incident_id: p[0] }) },
  { method: 'GET', pattern: /^\/v1\/security\/compliance-controls$/, op: O.sec_compliance_controls,
    input: (_p, q) => fromQuery(q, ['legal_framework']) },
];

export const SECURITY_MODULE: RouteModule = { name: 'l6-security', operations: SECURITY_OPERATIONS, routes: ROUTES };
