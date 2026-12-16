-- ============================================================================
-- 0190 — Layer 6 lane B (RBAC / ABAC / IAM change sets / access review / tenant modes): the tables.
--   06-iam spec §1.1 (L6-ADJ-01, L6-ADJ-02, L6-ADJ-08), §1.3 tables #3, #16, #17, #18, #19, #26, #27.
--
--   permission_catalog (#3)          global, SELECT-only for runtime roles; closed catalog with the non-linear tier lattice
--   tenant_roles (#16)               the single RBAC authority per tenant; fail-closed ABAC defaults (0 / RESTRICTED_LIST)
--   iam_change_sets (#17)            the token-locked header of every role / permission / scope change
--                                    (+ applied_in_xid, change_request_id: lane B additions, see below)
--   tenant_role_permissions (#18)    role -> permission rows, written only inside a change set
--   user_scope_limits (#19)          ABAC rows: hard discriminator CHECK + GiST no-overlap for MAX_* / ALLOWED_DOC_TYPES
--   tenant_mode_transitions (#26)    DUAL <-> SOLO_OWNER log. trigger_offboarding_id has NO FK here: user_offboardings
--                                    is lane A's table (INTEGRATION NEEDED: FK (tenant_id, trigger_offboarding_id)).
--   access_review_attestations (#27) signed periodic access-review proof
--
-- Lane B helper tables (not in the spec's 35; needed by the approval registry recipe and the velocity caps):
--   iam_change_requests              the approval TARGET of MANAGE_IAM (a preview needs a row with a revision; an
--                                    iam_change_sets row only exists once a token is consumed)
--   user_scope_usage                 rolling-window usage for MAX_PAYMENTS_DAILY_AGOROT / ..._PER_COUNTERPARTY_30D_AGOROT
--
-- Lock order (00-skeleton-design §4): tenant_roles / tenant_role_permissions / iam_change_requests / iam_change_sets = 39;
-- user_scope_limits / user_scope_usage = 41; tenant_mode_transitions = 42; access_review_attestations = 42 (no rank in
-- the spec: placed after tenant_mode_transitions, before console_sessions 44).
-- Guards and functions: 0191-0195. No runtime role gets DML on any table here (only il_erp_guard).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- #3 permission_catalog (global)
CREATE TABLE ledger.permission_catalog (
  permission_code         varchar(50) PRIMARY KEY CHECK (permission_code ~ '^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$'),
  domain_ring             smallint    NOT NULL CHECK (domain_ring BETWEEN 1 AND 6),
  allowed_pg_tiers        text[]      NOT NULL CHECK (cardinality(allowed_pg_tiers) >= 1
                                        AND allowed_pg_tiers <@ ARRAY['TIER1_READ','TIER2_DRAFT','TIER2_ISSUE','TIER3_POST','CPA_AUDITOR']::text[]),
  approves_action_types   text[]      NOT NULL DEFAULT '{}',
  is_sensitive_pii        boolean     NOT NULL DEFAULT false,
  requires_approval_token boolean     NOT NULL DEFAULT false,
  description_he          varchar(120) NOT NULL CHECK (btrim(description_he) <> '')
);
COMMENT ON TABLE ledger.permission_catalog IS
  '06-iam #3 (0190): closed permission catalog with the non-linear PG tier lattice. Global, SELECT-only for runtime roles. '
  'Lane B seeds the codes its system roles and tests need; the full CI-verified Ring 1-6 seed is INTEGRATION work.';
ALTER TABLE ledger.permission_catalog OWNER TO il_erp_owner;
REVOKE ALL ON ledger.permission_catalog FROM PUBLIC;
GRANT SELECT ON ledger.permission_catalog TO il_erp_guard, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue,
  il_erp_tier3_post, il_erp_cpa_auditor, il_erp_preview;

INSERT INTO ledger.permission_catalog (permission_code, domain_ring, allowed_pg_tiers, approves_action_types, is_sensitive_pii,
                                       requires_approval_token, description_he) VALUES
  ('ledger.read',               1, ARRAY['TIER1_READ','TIER2_DRAFT','TIER2_ISSUE','TIER3_POST','CPA_AUDITOR'], '{}', false, false, 'צפייה בספר החשבונות'),
  ('ledger.draft_je',           1, ARRAY['TIER2_DRAFT','TIER2_ISSUE','TIER3_POST'], '{}', false, false, 'טיוטת פקודת יומן'),
  ('ledger.post_je',            1, ARRAY['TIER3_POST'], '{}', false, false, 'רישום פקודת יומן'),
  ('ledger.close_period',       1, ARRAY['TIER3_POST'], '{}', false, true, 'סגירת תקופה'),
  ('period13.draft',            1, ARRAY['CPA_AUDITOR','TIER3_POST'], '{}', false, false, 'טיוטת תקופה 13'),
  ('docs.read',                 2, ARRAY['TIER1_READ','TIER2_DRAFT','TIER2_ISSUE','TIER3_POST','CPA_AUDITOR'], '{}', false, false, 'צפייה במסמכים'),
  ('docs.draft_invoice',        2, ARRAY['TIER2_DRAFT','TIER3_POST'], '{}', false, false, 'טיוטת חשבונית'),
  ('docs.finalize_invoice',     2, ARRAY['TIER2_ISSUE','TIER3_POST'], ARRAY['FINALIZE_DOCUMENT'], false, false, 'הפקת חשבונית סופית'),
  ('treasury.read',             3, ARRAY['TIER1_READ','TIER2_DRAFT','TIER2_ISSUE','TIER3_POST','CPA_AUDITOR'], '{}', false, false, 'צפייה בתזרים ובבנקים'),
  ('payments.prepare_run',      3, ARRAY['TIER2_DRAFT','TIER2_ISSUE','TIER3_POST'], '{}', false, false, 'הכנת ריצת תשלומים'),
  ('payments.approve_masav',    3, ARRAY['TIER3_POST'], ARRAY['APPROVE_PAYMENT_RUN','DISPATCH_PAYMENT_RUN','APPROVE_AND_DISPATCH_PAYMENT_RUN'], false, true, 'אישור ושידור מס"ב'),
  ('treasury.supplier_bank_change', 3, ARRAY['TIER3_POST'], ARRAY['APPROVE_SUPPLIER_BANK_CHANGE','REVERIFY_SUPPLIER_BANK_CHANGE'], true, true, 'שינוי פרטי בנק ספק'),
  ('inventory.read',            4, ARRAY['TIER1_READ','TIER2_DRAFT','TIER2_ISSUE','TIER3_POST','CPA_AUDITOR'], '{}', false, false, 'צפייה במלאי'),
  ('inventory.move',            4, ARRAY['TIER2_DRAFT','TIER2_ISSUE','TIER3_POST'], '{}', false, false, 'תנועות מלאי'),
  ('import.manage',             4, ARRAY['TIER2_DRAFT','TIER2_ISSUE','TIER3_POST'], '{}', false, false, 'ניהול תיקי יבוא'),
  ('assets.manage',             4, ARRAY['TIER3_POST'], '{}', false, false, 'ניהול רכוש קבוע'),
  ('finance.loans',             4, ARRAY['TIER3_POST'], ARRAY['POST_LOAN_DRAWDOWN'], false, true, 'הלוואות ומשיכות'),
  ('payroll.read',              4, ARRAY['TIER3_POST','CPA_AUDITOR'], '{}', true, false, 'קריאת נתוני שכר'),
  ('exports.open_format_131',   5, ARRAY['TIER3_POST','CPA_AUDITOR'], '{}', false, false, 'ייצוא מבנה אחיד 1.31'),
  ('exports.read_reports',      5, ARRAY['TIER1_READ','TIER2_DRAFT','TIER2_ISSUE','TIER3_POST','CPA_AUDITOR'], '{}', false, false, 'דוחות'),
  ('approvals.review',          5, ARRAY['TIER2_DRAFT','TIER2_ISSUE','TIER3_POST'], '{}', false, false, 'סקירת תצוגות מקדימות מוקצות'),
  ('portal.customer_read',      5, ARRAY['TIER1_READ'], '{}', false, false, 'פורטל לקוח'),
  ('portal.supplier_read',      5, ARRAY['TIER1_READ'], '{}', false, false, 'פורטל ספק'),
  ('iam.read',                  6, ARRAY['TIER3_POST','CPA_AUDITOR'], '{}', false, false, 'צפייה בתפקידים והרשאות'),
  ('iam.request_change',        6, ARRAY['TIER3_POST'], '{}', false, false, 'בקשת שינוי הרשאות'),
  ('iam.manage',                6, ARRAY['TIER3_POST'], ARRAY['MANAGE_IAM'], false, true, 'אישור שינויי הרשאות'),
  ('iam.access_review',         6, ARRAY['TIER3_POST'], '{}', false, false, 'בקרת הרשאות תקופתית'),
  ('security.offboard_user',    6, ARRAY['TIER3_POST'], ARRAY['OFFBOARD_USER'], false, true, 'השבתת משתמש'),
  ('security.read_events',      6, ARRAY['TIER3_POST'], '{}', true, false, 'צפייה באירועי אבטחה'),
  ('system.worker_jobs',        6, ARRAY['TIER3_POST'], '{}', false, false, 'תהליכי רקע');

-- ---------------------------------------------------------------- #16 tenant_roles
CREATE TABLE ledger.tenant_roles (
  id                                 uuid        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                          uuid        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  role_code                          varchar(30) NOT NULL CHECK (role_code ~ '^[A-Z][A-Z0-9_]{1,29}$'),
  role_name                          varchar(60) NOT NULL CHECK (btrim(role_name) <> ''),
  base_pg_tier                       text        NOT NULL CHECK (base_pg_tier IN ('TIER1_READ','TIER2_DRAFT','TIER2_ISSUE','TIER3_POST','CPA_AUDITOR')),
  legacy_role_class                  text        NOT NULL CHECK (legacy_role_class IN ('OWNER','BOOKKEEPER','CPA_AUDITOR','OPERATOR','READONLY','SYSTEM_WORKER')),
  scope_branch_mode                  text        NOT NULL DEFAULT 'RESTRICTED_LIST' CHECK (scope_branch_mode IN ('ALL','RESTRICTED_LIST')),
  scope_warehouse_mode               text        NOT NULL DEFAULT 'RESTRICTED_LIST' CHECK (scope_warehouse_mode IN ('ALL','RESTRICTED_LIST')),
  default_max_doc_agorot             bigint      NOT NULL DEFAULT 0 CHECK (default_max_doc_agorot >= 0),
  default_max_payment_run_agorot     bigint      NOT NULL DEFAULT 0 CHECK (default_max_payment_run_agorot >= 0),
  default_max_je_agorot              bigint      NOT NULL DEFAULT 0 CHECK (default_max_je_agorot >= 0),
  default_max_payments_daily_agorot  bigint      NOT NULL DEFAULT 0 CHECK (default_max_payments_daily_agorot >= 0),
  is_system_role                     boolean     NOT NULL DEFAULT false,
  is_active                          boolean     NOT NULL DEFAULT true,
  created_at                         timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, role_code),
  -- an OWNER-class role is never scope-restricted (the last-OWNER and Kill-Switch rules assume an unrestricted OWNER)
  CHECK (legacy_role_class <> 'OWNER' OR (scope_branch_mode = 'ALL' AND scope_warehouse_mode = 'ALL'))
);
COMMENT ON TABLE ledger.tenant_roles IS
  '06-iam #16 (0190): the single RBAC authority per tenant. users.role is a trigger-kept mirror of legacy_role_class. '
  'Every INSERT / UPDATE runs inside an iam_change_sets row of the same transaction (0192); system roles are immutable.';

-- ---------------------------------------------------------------- lane B: iam_change_requests (approval target of MANAGE_IAM)
CREATE TABLE ledger.iam_change_requests (
  id                   uuid        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id            uuid        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  request_kind         text        NOT NULL CHECK (request_kind IN ('ROLE_CREATE','ROLE_UPDATE','ROLE_PERMISSIONS_REPLACE',
                                     'USER_ROLE_CHANGE','USER_SCOPE_CHANGE','ACCESS_REVIEW')),
  target_role_id       uuid,
  beneficiary_user_id  uuid,
  spec                 jsonb       NOT NULL CHECK (jsonb_typeof(spec) = 'object'),
  base_iam_revision    bigint      NOT NULL CHECK (base_iam_revision >= 0),
  status               text        NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING','COMMITTED','CANCELLED')),
  revision             bigint      NOT NULL DEFAULT 0 CHECK (revision >= 0),
  created_by           uuid        NOT NULL,
  created_at           timestamptz NOT NULL DEFAULT now(),
  committed_at         timestamptz,
  UNIQUE (tenant_id, id),
  CHECK ((status = 'COMMITTED') = (committed_at IS NOT NULL)),
  CHECK (request_kind NOT IN ('ROLE_UPDATE','ROLE_PERMISSIONS_REPLACE') OR target_role_id IS NOT NULL),
  CHECK (request_kind NOT IN ('USER_ROLE_CHANGE','USER_SCOPE_CHANGE') OR beneficiary_user_id IS NOT NULL),
  CHECK (request_kind NOT IN ('USER_ROLE_CHANGE') OR target_role_id IS NOT NULL),
  FOREIGN KEY (tenant_id, target_role_id) REFERENCES ledger.tenant_roles (tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, beneficiary_user_id) REFERENCES ledger.users (tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, created_by) REFERENCES ledger.users (tenant_id, id) ON DELETE RESTRICT
);
COMMENT ON TABLE ledger.iam_change_requests IS
  'Lane B (0190): the approval target of MANAGE_IAM (registry resolver ledger.iam_resolve_change_request). Opened by '
  'ledger.iam_preview_change_set / iam_preview_access_review; consumed by the matching commit. revision + '
  'tenants.iam_revision is the approved revision, so ANY IAM change committed in between invalidates the approval.';

-- ---------------------------------------------------------------- #17 iam_change_sets
CREATE TABLE ledger.iam_change_sets (
  id                        uuid        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                 uuid        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  change_kind               text        NOT NULL CHECK (change_kind IN ('ROLE_CREATE','ROLE_UPDATE','ROLE_PERMISSIONS_REPLACE',
                                          'USER_ROLE_CHANGE','USER_SCOPE_CHANGE','APPROVAL_POLICY_UPDATE','BOOTSTRAP_SEED')),
  target_role_id            uuid,
  beneficiary_user_id       uuid,
  approval_token_id         uuid,
  expected_action_type_gen  text        GENERATED ALWAYS AS ('MANAGE_IAM') STORED,
  payload_sha256            bytea       NOT NULL CHECK (octet_length(payload_sha256) = 32),
  applied_by                uuid,
  applied_at                timestamptz NOT NULL DEFAULT now(),
  -- lane B additions: the transaction that applied it (the IAM guards accept a change set only inside that transaction)
  -- and the request it implements (NULL for BOOTSTRAP_SEED)
  applied_in_xid            xid8        NOT NULL DEFAULT pg_current_xact_id(),
  change_request_id         uuid,
  UNIQUE (tenant_id, id),
  CHECK (change_kind = 'BOOTSTRAP_SEED' OR (approval_token_id IS NOT NULL AND applied_by IS NOT NULL)),
  CHECK (change_kind <> 'BOOTSTRAP_SEED' OR approval_token_id IS NULL),
  -- ROLE_CREATE inserts the header first, then the role (same transaction): this FK is deferred
  FOREIGN KEY (tenant_id, target_role_id) REFERENCES ledger.tenant_roles (tenant_id, id) ON DELETE RESTRICT
    DEFERRABLE INITIALLY DEFERRED,
  FOREIGN KEY (tenant_id, beneficiary_user_id) REFERENCES ledger.users (tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, applied_by) REFERENCES ledger.users (tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approval_token_id, expected_action_type_gen)
    REFERENCES ledger.approval_tokens (tenant_id, id, action_type) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, change_request_id) REFERENCES ledger.iam_change_requests (tenant_id, id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_ics_token ON ledger.iam_change_sets (tenant_id, approval_token_id) WHERE approval_token_id IS NOT NULL;
CREATE UNIQUE INDEX uq_ics_change_request ON ledger.iam_change_sets (tenant_id, change_request_id) WHERE change_request_id IS NOT NULL;
COMMENT ON TABLE ledger.iam_change_sets IS
  '06-iam #17 (0190): append-only header of every IAM change. MANAGE_IAM token (OWNER, not the beneficiary in DUAL) '
  'or BOOTSTRAP_SEED (system roles + their permissions, guard-only).';

-- ---------------------------------------------------------------- #18 tenant_role_permissions
CREATE TABLE ledger.tenant_role_permissions (
  tenant_id        uuid        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  tenant_role_id   uuid        NOT NULL,
  permission_code  varchar(50) NOT NULL REFERENCES ledger.permission_catalog (permission_code) ON DELETE RESTRICT,
  change_set_id    uuid        NOT NULL,
  granted_by       uuid        NOT NULL,
  granted_at       timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, tenant_role_id, permission_code),
  FOREIGN KEY (tenant_id, tenant_role_id) REFERENCES ledger.tenant_roles (tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, change_set_id) REFERENCES ledger.iam_change_sets (tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, granted_by) REFERENCES ledger.users (tenant_id, id) ON DELETE RESTRICT
);
COMMENT ON TABLE ledger.tenant_role_permissions IS
  '06-iam #18 (0190): role -> permission rows under change-set control; base_pg_tier must be in allowed_pg_tiers.';

-- ---------------------------------------------------------------- #19 user_scope_limits
CREATE TABLE ledger.user_scope_limits (
  id                 uuid        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id          uuid        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  user_id            uuid        NOT NULL,
  scope_kind         text        NOT NULL CHECK (scope_kind IN ('BRANCH','WAREHOUSE','COUNTERPARTY_CUSTOMER','COUNTERPARTY_SUPPLIER',
                                   'MAX_DOC_AGOROT','MAX_PAYMENT_RUN_AGOROT','MAX_JE_AGOROT','MAX_PAYMENTS_DAILY_AGOROT',
                                   'MAX_PAYMENTS_PER_COUNTERPARTY_30D_AGOROT','ALLOWED_DOC_TYPES')),
  branch_id          uuid,
  warehouse_id       uuid,
  customer_id        uuid,
  supplier_id        uuid,
  max_amount_agorot  bigint      CHECK (max_amount_agorot IS NULL OR max_amount_agorot >= 0),
  allowed_values     text[],
  effective_from     date        NOT NULL DEFAULT CURRENT_DATE,
  effective_to       date,
  change_set_id      uuid        NOT NULL,
  granted_by         uuid        NOT NULL,
  created_at         timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  CHECK (effective_to IS NULL OR effective_to >= effective_from),
  -- hard discriminator: the value column of the kind is NOT NULL, every other value column is NULL
  CONSTRAINT chk_user_scope_limits_discriminator CHECK (
    CASE scope_kind
      WHEN 'BRANCH' THEN branch_id IS NOT NULL AND warehouse_id IS NULL AND customer_id IS NULL AND supplier_id IS NULL
                         AND max_amount_agorot IS NULL AND allowed_values IS NULL
      WHEN 'WAREHOUSE' THEN warehouse_id IS NOT NULL AND branch_id IS NULL AND customer_id IS NULL AND supplier_id IS NULL
                         AND max_amount_agorot IS NULL AND allowed_values IS NULL
      WHEN 'COUNTERPARTY_CUSTOMER' THEN customer_id IS NOT NULL AND branch_id IS NULL AND warehouse_id IS NULL
                         AND supplier_id IS NULL AND max_amount_agorot IS NULL AND allowed_values IS NULL
      WHEN 'COUNTERPARTY_SUPPLIER' THEN supplier_id IS NOT NULL AND branch_id IS NULL AND warehouse_id IS NULL
                         AND customer_id IS NULL AND max_amount_agorot IS NULL AND allowed_values IS NULL
      WHEN 'ALLOWED_DOC_TYPES' THEN allowed_values IS NOT NULL AND cardinality(allowed_values) >= 1 AND branch_id IS NULL
                         AND warehouse_id IS NULL AND customer_id IS NULL AND supplier_id IS NULL AND max_amount_agorot IS NULL
      ELSE max_amount_agorot IS NOT NULL AND branch_id IS NULL AND warehouse_id IS NULL AND customer_id IS NULL
                         AND supplier_id IS NULL AND allowed_values IS NULL
    END),
  CONSTRAINT ex_user_scope_limits_no_overlap EXCLUDE USING gist (
    tenant_id WITH =, user_id WITH =, scope_kind WITH =,
    daterange(effective_from, COALESCE(effective_to + 1, 'infinity'::date), '[)') WITH &&)
    WHERE (scope_kind LIKE 'MAX_%' OR scope_kind = 'ALLOWED_DOC_TYPES'),
  FOREIGN KEY (tenant_id, user_id) REFERENCES ledger.users (tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, branch_id) REFERENCES ledger.branches (tenant_id, id) ON DELETE RESTRICT,
  -- warehouse_id: NO FK (warehouses is a PACK_INVENTORY_COMMERCE table; REG-15 "0 Core->Pack FKs", test #46).
  -- The guard trigger (0191) checks it with ledger._r4_ref_check (tenant match + pack enabled + FOR KEY SHARE).
  FOREIGN KEY (tenant_id, customer_id) REFERENCES ledger.customers (tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, supplier_id) REFERENCES ledger.suppliers (tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, change_set_id) REFERENCES ledger.iam_change_sets (tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, granted_by) REFERENCES ledger.users (tenant_id, id) ON DELETE RESTRICT
);
CREATE INDEX idx_user_scope_limits_user ON ledger.user_scope_limits (tenant_id, user_id, scope_kind);
COMMENT ON TABLE ledger.user_scope_limits IS
  '06-iam #19 (0190): fail-closed ABAC. No row / expired row = the role default (0 / DENY), never fail-open. '
  'Rows are written only inside a change set; a limit is ended by a new change set setting effective_to.';

-- ---------------------------------------------------------------- lane B: user_scope_usage (velocity caps)
CREATE TABLE ledger.user_scope_usage (
  id                 uuid        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id          uuid        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  user_id            uuid        NOT NULL,
  usage_kind         text        NOT NULL CHECK (usage_kind IN ('PAYMENT')),
  counterparty_id    uuid,
  amount_agorot      bigint      NOT NULL CHECK (amount_agorot >= 0),
  request_id         uuid,
  created_at         timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, user_id) REFERENCES ledger.users (tenant_id, id) ON DELETE RESTRICT
);
CREATE INDEX idx_user_scope_usage_window ON ledger.user_scope_usage (tenant_id, user_id, usage_kind, created_at);
COMMENT ON TABLE ledger.user_scope_usage IS
  'Lane B (0190): append-only usage rows written by ledger.assert_permission_and_scope() for payment amounts that PASSED '
  'the caps. Rolled back with the guarded operation. Feeds the rolling 24h / 30-day anti-smurfing windows.';

-- ---------------------------------------------------------------- #26 tenant_mode_transitions
CREATE TABLE ledger.tenant_mode_transitions (
  id                        uuid        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                 uuid        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  from_mode                 text        NOT NULL CHECK (from_mode IN ('PROVISIONING','DUAL','SOLO_OWNER')),
  to_mode                   text        NOT NULL CHECK (to_mode IN ('DUAL','SOLO_OWNER')),
  transition_reason         text        NOT NULL CHECK (transition_reason IN ('INITIAL_PROVISIONING','SECOND_APPROVER_ACTIVATED',
                                          'LAST_SECOND_APPROVER_OFFBOARDED','OWNER_REQUESTED_DOWNGRADE')),
  trigger_offboarding_id    uuid,   -- INTEGRATION NEEDED: FK (tenant_id, trigger_offboarding_id) -> user_offboardings (lane A)
  approval_token_id         uuid,
  expected_action_type_gen  text        GENERATED ALWAYS AS ('MANAGE_IAM') STORED,
  money_freeze_until        timestamptz,
  actor_user_id             uuid,
  created_at                timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  CHECK (transition_reason <> 'LAST_SECOND_APPROVER_OFFBOARDED' OR (trigger_offboarding_id IS NOT NULL AND money_freeze_until IS NOT NULL)),
  CHECK ((transition_reason = 'INITIAL_PROVISIONING') = (from_mode = 'PROVISIONING')),
  CHECK (from_mode <> to_mode),
  CHECK (transition_reason <> 'SECOND_APPROVER_ACTIVATED' OR (from_mode = 'SOLO_OWNER' AND to_mode = 'DUAL')),
  CHECK (transition_reason NOT IN ('LAST_SECOND_APPROVER_OFFBOARDED','OWNER_REQUESTED_DOWNGRADE')
         OR (from_mode = 'DUAL' AND to_mode = 'SOLO_OWNER')),
  FOREIGN KEY (tenant_id, actor_user_id) REFERENCES ledger.users (tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approval_token_id, expected_action_type_gen)
    REFERENCES ledger.approval_tokens (tenant_id, id, action_type) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_tmt_token ON ledger.tenant_mode_transitions (tenant_id, approval_token_id) WHERE approval_token_id IS NOT NULL;
CREATE UNIQUE INDEX uq_tmt_initial ON ledger.tenant_mode_transitions (tenant_id) WHERE transition_reason = 'INITIAL_PROVISIONING';
COMMENT ON TABLE ledger.tenant_mode_transitions IS
  '06-iam #26 (0190): append-only DUAL <-> SOLO_OWNER log; from_mode must equal the mode of the previous row (0192).';

-- ---------------------------------------------------------------- #27 access_review_attestations
CREATE TABLE ledger.access_review_attestations (
  id                        uuid        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                 uuid        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  review_period_label       varchar(20) NOT NULL CHECK (review_period_label ~ '^[0-9A-Za-z][0-9A-Za-z_.-]{0,19}$'),
  reviewed_user_count       integer     NOT NULL CHECK (reviewed_user_count >= 0),
  revoked_user_count        integer     NOT NULL CHECK (revoked_user_count >= 0),
  snapshot_sha256           bytea       NOT NULL CHECK (octet_length(snapshot_sha256) = 32),
  attested_by               uuid        NOT NULL,
  approval_token_id         uuid        NOT NULL,
  expected_action_type_gen  text        GENERATED ALWAYS AS ('MANAGE_IAM') STORED,
  attested_at               timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, review_period_label),
  UNIQUE (tenant_id, approval_token_id),
  FOREIGN KEY (tenant_id, attested_by) REFERENCES ledger.users (tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approval_token_id, expected_action_type_gen)
    REFERENCES ledger.approval_tokens (tenant_id, id, action_type) ON DELETE RESTRICT
);
COMMENT ON TABLE ledger.access_review_attestations IS
  '06-iam #27 (0190): immutable MANAGE_IAM-signed proof of a periodic access review; sets users.last_access_review_at.';

-- ---------------------------------------------------------------- ownership, RLS, TRUNCATE blocks, grants
DO $$
DECLARE
  t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['tenant_roles','iam_change_requests','iam_change_sets','tenant_role_permissions',
                           'user_scope_limits','user_scope_usage','tenant_mode_transitions','access_review_attestations'] LOOP
    EXECUTE format('ALTER TABLE ledger.%I OWNER TO il_erp_owner', t);
    EXECUTE format('REVOKE ALL ON ledger.%I FROM PUBLIC', t);
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE ledger.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY p_tenant_iso ON ledger.%I FOR ALL USING (tenant_id = ledger.current_tenant_id()) '
                   'WITH CHECK (tenant_id = ledger.current_tenant_id())', t);
    EXECUTE format('CREATE TRIGGER trg_%s_no_truncate BEFORE TRUNCATE ON ledger.%I FOR EACH STATEMENT '
                   'EXECUTE FUNCTION ledger.tg_block_truncate()', t, t);
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ALWAYS TRIGGER trg_%s_no_truncate', t, t);
    -- only the guard writes; runtime roles read through SECURITY DEFINER functions (MCP hard-blocklist §1.5)
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON ledger.%I TO il_erp_guard', t);
  END LOOP;
END $$;
GRANT DELETE ON ledger.tenant_role_permissions TO il_erp_guard;   -- ROLE_PERMISSIONS_REPLACE (inside a change set only)

CREATE TRIGGER trg_permission_catalog_no_truncate BEFORE TRUNCATE ON ledger.permission_catalog
  FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate();
ALTER TABLE ledger.permission_catalog ENABLE ALWAYS TRIGGER trg_permission_catalog_no_truncate;
