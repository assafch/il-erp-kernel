-- ============================================================================
-- 0192 — Layer 6 lane B: the existing objects lane B owns (06-iam §1.4) and the system-role seed (§1.1 item 1).
--
--   users                users.tenant_role_id (NOT NULL, FK -> tenant_roles), revision, last_access_review_at
--                        (users.is_system already exists since Ring 1 with CHECK (role = 'SYSTEM_WORKER') = is_system).
--                        trg_users_tenant_role_authority (new): users.role becomes a trigger-kept mirror of
--                        tenant_roles.legacy_role_class. INSERT without tenant_role_id -> the tenant's system role of the
--                        same class (the 471 Ring 1-5 tests keep inserting users with only `role`). Changing
--                        tenant_role_id needs a USER_ROLE_CHANGE change set; changing role directly is refused.
--                        Name sorts AFTER trg_r3_users_dual_floor, so the Ring 3 approver floor still answers first.
--                        trg_users_tenant_role_seed_perms (new, AFTER INSERT): the first active OWNER of a tenant seeds
--                        the system-role permissions (tenant_role_permissions.granted_by is NOT NULL -> that OWNER).
--   tenants              iam_revision (bumped by every committed change set; guard-only, monotonic);
--                        trg_tenants_l6b_iam_seed (new, AFTER INSERT): system roles (BOOTSTRAP_SEED) + INITIAL_PROVISIONING
--   approval_tokens      revoked_at, revoked_reason, CHECK (revoked_at IS NULL OR consumed_at IS NULL);
--                        UNIQUE (tenant_id, id, action_type) already exists (uq_approval_tokens_tenant_id_action);
--                        trg_approval_tokens_revocation_guard: revocation is guard-only and one-way, a revoked token
--                        never changes again (so it can never be consumed: require_human_approval & co. are not touched);
--                        trg_approval_tokens_required_approver: a preview marked required_approver_role is minted only
--                        by a user of that role; trg_approval_tokens_server_created_at (BEFORE INSERT).
--   approval_previews    status superset + 'REVOKED'; required_approver_role (+ CHECK); trg_approval_previews_l6b_guard;
--                        trg_approval_previews_server_created_at (BEFORE INSERT).
--
-- Server timestamps (L6-ADJ-18, torture #38): created_at := LEAST(supplied, now()). A future-dated created_at (the
-- TTL-extension attack) is overwritten with now(), so the existing TTL CHECKs refuse it; a back-dated value is kept
-- because it can only SHORTEN the life of the row (two Ring/Layer 5 tests insert already-expired tokens that way).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- columns
ALTER TABLE ledger.users
  ADD COLUMN tenant_role_id        uuid,
  ADD COLUMN revision              bigint NOT NULL DEFAULT 0 CONSTRAINT users_revision_check CHECK (revision >= 0),
  ADD COLUMN last_access_review_at timestamptz;
ALTER TABLE ledger.tenants
  ADD COLUMN iam_revision bigint NOT NULL DEFAULT 0 CONSTRAINT tenants_iam_revision_check CHECK (iam_revision >= 0);

-- ---------------------------------------------------------------- the system roles (6 + 3 templates)
CREATE FUNCTION ledger._iam_system_roles()
RETURNS TABLE (role_code text, role_name text, base_pg_tier text, legacy_role_class text, scope_mode text, unlimited boolean)
LANGUAGE sql
IMMUTABLE
SET search_path = pg_catalog
AS $$
  VALUES ('OWNER',           'בעלים',            'TIER3_POST',  'OWNER',         'ALL',             true),
         ('BOOKKEEPER',      'מנהל/ת חשבונות',   'TIER3_POST',  'BOOKKEEPER',    'ALL',             true),
         ('CPA_AUDITOR',     'רואה חשבון',        'CPA_AUDITOR', 'CPA_AUDITOR',   'ALL',             false),
         ('OPERATOR',        'מפעיל/ה',           'TIER2_DRAFT', 'OPERATOR',      'ALL',             false),
         ('READONLY',        'צפייה בלבד',        'TIER1_READ',  'READONLY',      'ALL',             false),
         ('SYSTEM_WORKER',   'תהליך רקע',         'TIER3_POST',  'SYSTEM_WORKER', 'ALL',             true),
         ('LIGHT_APPROVER',  'מאשר/ת קל/ה',       'TIER2_DRAFT', 'OPERATOR',      'ALL',             false),
         ('PORTAL_CUSTOMER', 'פורטל לקוח',        'TIER1_READ',  'READONLY',      'RESTRICTED_LIST', false),
         ('PORTAL_SUPPLIER', 'פורטל ספק',         'TIER1_READ',  'READONLY',      'RESTRICTED_LIST', false)
$$;

-- system role -> permission codes, derived from the catalog lattice (every pair satisfies allowed_pg_tiers)
CREATE FUNCTION ledger._iam_system_role_grants()
RETURNS TABLE (role_code text, permission_code text)
LANGUAGE sql
STABLE
SET search_path = pg_catalog, ledger
AS $$
  SELECT 'OWNER', c.permission_code FROM ledger.permission_catalog c WHERE 'TIER3_POST' = ANY (c.allowed_pg_tiers)
  UNION ALL
  SELECT 'BOOKKEEPER', c.permission_code FROM ledger.permission_catalog c
   WHERE 'TIER3_POST' = ANY (c.allowed_pg_tiers) AND c.permission_code NOT IN ('iam.manage','security.offboard_user')
  UNION ALL
  SELECT 'CPA_AUDITOR', c.permission_code FROM ledger.permission_catalog c WHERE 'CPA_AUDITOR' = ANY (c.allowed_pg_tiers)
  UNION ALL
  SELECT 'OPERATOR', c.permission_code FROM ledger.permission_catalog c WHERE 'TIER2_DRAFT' = ANY (c.allowed_pg_tiers)
  UNION ALL
  SELECT 'READONLY', c.permission_code FROM ledger.permission_catalog c
   WHERE 'TIER1_READ' = ANY (c.allowed_pg_tiers) AND c.permission_code NOT LIKE 'portal.%'
  UNION ALL
  SELECT 'SYSTEM_WORKER', x FROM unnest(ARRAY['ledger.read','ledger.post_je','docs.read','treasury.read','system.worker_jobs']) x
  UNION ALL
  SELECT 'LIGHT_APPROVER', x FROM unnest(ARRAY['approvals.review','docs.read']) x
  UNION ALL
  SELECT 'PORTAL_CUSTOMER', 'portal.customer_read'
  UNION ALL
  SELECT 'PORTAL_SUPPLIER', 'portal.supplier_read'
$$;

-- idempotent: the 9 system roles of a tenant under one BOOTSTRAP_SEED change set (lane A's bootstrap may call it too)
CREATE FUNCTION ledger.iam_seed_tenant_roles(p_tenant_id uuid)
RETURNS integer
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_n integer;
BEGIN
  IF EXISTS (SELECT 1 FROM ledger.tenant_roles r WHERE r.tenant_id = p_tenant_id AND r.is_system_role) THEN
    RETURN 0;
  END IF;
  PERFORM ledger._iam_open_change_set(p_tenant_id, 'BOOTSTRAP_SEED', NULL, NULL, NULL,
    public.digest(convert_to('L6B_SYSTEM_ROLES_V1:' || p_tenant_id::text, 'UTF8'), 'sha256'), NULL, NULL);
  INSERT INTO ledger.tenant_roles (tenant_id, role_code, role_name, base_pg_tier, legacy_role_class, scope_branch_mode,
         scope_warehouse_mode, default_max_doc_agorot, default_max_payment_run_agorot, default_max_je_agorot,
         default_max_payments_daily_agorot, is_system_role, is_active)
  SELECT p_tenant_id, s.role_code, s.role_name, s.base_pg_tier, s.legacy_role_class, s.scope_mode, s.scope_mode,
         CASE WHEN s.unlimited THEN 9007199254740991 ELSE 0 END, CASE WHEN s.unlimited THEN 9007199254740991 ELSE 0 END,
         CASE WHEN s.unlimited THEN 9007199254740991 ELSE 0 END, CASE WHEN s.unlimited THEN 9007199254740991 ELSE 0 END,
         true, true
    FROM ledger._iam_system_roles() s;
  GET DIAGNOSTICS v_n = ROW_COUNT;
  RETURN v_n;
END;
$$;

-- idempotent: the system-role permissions, granted by the tenant's first active OWNER (BOOTSTRAP_SEED #2)
CREATE FUNCTION ledger.iam_seed_system_role_permissions(p_tenant_id uuid, p_granted_by uuid)
RETURNS integer
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_cs uuid;
  v_n  integer;
BEGIN
  IF EXISTS (SELECT 1 FROM ledger.tenant_role_permissions p JOIN ledger.tenant_roles r
                 ON r.tenant_id = p.tenant_id AND r.id = p.tenant_role_id
              WHERE p.tenant_id = p_tenant_id AND r.is_system_role) THEN
    RETURN 0;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger.users u WHERE u.tenant_id = p_tenant_id AND u.id = p_granted_by AND u.role = 'OWNER' AND u.is_active) THEN
    RAISE EXCEPTION 'IAM_BOOTSTRAP_GRANTOR: system permissions are granted by an active OWNER of the tenant' USING ERRCODE = '42501';
  END IF;
  v_cs := ledger._iam_open_change_set(p_tenant_id, 'BOOTSTRAP_SEED', NULL, NULL, NULL,
    public.digest(convert_to('L6B_SYSTEM_ROLE_PERMISSIONS_V1:' || p_tenant_id::text, 'UTF8'), 'sha256'), NULL, NULL);
  INSERT INTO ledger.tenant_role_permissions (tenant_id, tenant_role_id, permission_code, change_set_id, granted_by)
  SELECT p_tenant_id, r.id, g.permission_code, v_cs, p_granted_by
    FROM ledger._iam_system_role_grants() g
    JOIN ledger.tenant_roles r ON r.tenant_id = p_tenant_id AND r.role_code = g.role_code AND r.is_system_role;
  GET DIAGNOSTICS v_n = ROW_COUNT;
  RETURN v_n;
END;
$$;

-- idempotent: INITIAL_PROVISIONING row from the tenant's current solo_owner_mode
CREATE FUNCTION ledger.iam_record_initial_mode(p_tenant_id uuid)
RETURNS void
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_solo boolean;
BEGIN
  IF EXISTS (SELECT 1 FROM ledger.tenant_mode_transitions m WHERE m.tenant_id = p_tenant_id) THEN
    RETURN;
  END IF;
  SELECT t.solo_owner_mode INTO v_solo FROM ledger.tenants t WHERE t.id = p_tenant_id;
  INSERT INTO ledger.tenant_mode_transitions (tenant_id, from_mode, to_mode, transition_reason)
  VALUES (p_tenant_id, 'PROVISIONING', CASE WHEN v_solo THEN 'SOLO_OWNER' ELSE 'DUAL' END, 'INITIAL_PROVISIONING');
END;
$$;

-- users.role mirror lookups (callable from the users trigger under every role that may write users)
CREATE FUNCTION ledger._iam_role_class(p_tenant_id uuid, p_role_id uuid, p_legacy text, OUT role_id uuid, OUT role_class text,
                                       OUT role_active boolean)
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF p_role_id IS NULL THEN
    SELECT r.id, r.legacy_role_class, r.is_active INTO role_id, role_class, role_active FROM ledger.tenant_roles r
     WHERE r.tenant_id = p_tenant_id AND r.is_system_role AND r.role_code = p_legacy;
  ELSE
    SELECT r.id, r.legacy_role_class, r.is_active INTO role_id, role_class, role_active FROM ledger.tenant_roles r
     WHERE r.tenant_id = p_tenant_id AND r.id = p_role_id;
  END IF;
END;
$$;

-- guard-side check for users.tenant_role_id / last_access_review_at changes (the users trigger runs as the invoker)
CREATE FUNCTION ledger._iam_users_change_allowed(p_tenant_id uuid, p_user_id uuid, p_what text)
RETURNS void
LANGUAGE plpgsql
VOLATILE
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  s ledger.iam_change_sets;
BEGIN
  IF p_what = 'tenant_role_id' THEN
    s := ledger._iam_require_change_set(p_tenant_id, 'users.tenant_role_id');
    IF s.change_kind <> 'USER_ROLE_CHANGE' OR s.beneficiary_user_id IS DISTINCT FROM p_user_id THEN
      RAISE EXCEPTION 'IAM_CHANGE_KIND_MISMATCH: a user''s role changes only in a USER_ROLE_CHANGE change set for that user'
        USING ERRCODE = '42501';
    END IF;
  ELSIF current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'IAM_GUARD_ONLY: users.% changes only through the IAM guard functions (caller %)', p_what, current_user
      USING ERRCODE = '42501';
  END IF;
END;
$$;

-- ---------------------------------------------------------------- backfill (existing tenants / users)
DO $$
DECLARE
  t record;
  v_owner uuid;
BEGIN
  FOR t IN SELECT id FROM ledger.tenants ORDER BY id LOOP
    PERFORM ledger.iam_seed_tenant_roles(t.id);
    PERFORM ledger.iam_record_initial_mode(t.id);
  END LOOP;
  UPDATE ledger.users u SET tenant_role_id = r.id
    FROM ledger.tenant_roles r
   WHERE r.tenant_id = u.tenant_id AND r.is_system_role AND r.role_code = u.role AND u.tenant_role_id IS NULL;
  FOR t IN SELECT id FROM ledger.tenants ORDER BY id LOOP
    SELECT u.id INTO v_owner FROM ledger.users u
     WHERE u.tenant_id = t.id AND u.role = 'OWNER' AND u.is_active ORDER BY u.created_at, u.id LIMIT 1;
    IF v_owner IS NOT NULL THEN
      PERFORM ledger.iam_seed_system_role_permissions(t.id, v_owner);
    END IF;
  END LOOP;
  IF EXISTS (SELECT 1 FROM ledger.users WHERE tenant_role_id IS NULL) THEN
    RAISE EXCEPTION '0192: a user has no matching system role';
  END IF;
END $$;

ALTER TABLE ledger.users ALTER COLUMN tenant_role_id SET NOT NULL;
ALTER TABLE ledger.users ADD CONSTRAINT fk_users_tenant_role
  FOREIGN KEY (tenant_id, tenant_role_id) REFERENCES ledger.tenant_roles (tenant_id, id) ON DELETE RESTRICT;
CREATE INDEX idx_users_tenant_role ON ledger.users (tenant_id, tenant_role_id);

-- ---------------------------------------------------------------- users triggers
CREATE FUNCTION ledger.tg_l6b_users_tenant_role_authority()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  r record;
BEGIN
  IF TG_OP = 'INSERT' THEN
    -- outside the IAM guard a new user gets ONLY the system role of its legacy class; any other role needs a change set
    IF NEW.tenant_role_id IS NOT NULL AND current_user <> 'il_erp_guard' THEN
      SELECT * INTO r FROM ledger._iam_role_class(NEW.tenant_id, NULL, NEW.role);
      IF r.role_id IS DISTINCT FROM NEW.tenant_role_id THEN
        RAISE EXCEPTION 'IAM_CHANGE_SET_REQUIRED: a new user gets the system role of users.role; assign another role in a USER_ROLE_CHANGE change set'
          USING ERRCODE = '42501';
      END IF;
    END IF;
    SELECT * INTO r FROM ledger._iam_role_class(NEW.tenant_id, NEW.tenant_role_id, NEW.role);
    IF r.role_id IS NULL THEN
      RAISE EXCEPTION 'IAM_ROLE_UNKNOWN: tenant has no role % for this user (fail closed)', COALESCE(NEW.tenant_role_id::text, NEW.role)
        USING ERRCODE = '23503';
    END IF;
    IF NOT r.role_active THEN
      RAISE EXCEPTION 'IAM_ROLE_INACTIVE: role % is not active', r.role_id USING ERRCODE = '23514';
    END IF;
    NEW.tenant_role_id := r.role_id;
    NEW.role := r.role_class;            -- users.role is a mirror of tenant_roles.legacy_role_class
    NEW.revision := 0;
    IF NEW.last_access_review_at IS NOT NULL THEN
      PERFORM ledger._iam_users_change_allowed(NEW.tenant_id, NEW.id, 'last_access_review_at');
    END IF;
    RETURN NEW;
  END IF;
  -- UPDATE
  IF NEW.tenant_role_id IS DISTINCT FROM OLD.tenant_role_id THEN
    PERFORM ledger._iam_users_change_allowed(NEW.tenant_id, NEW.id, 'tenant_role_id');
    SELECT * INTO r FROM ledger._iam_role_class(NEW.tenant_id, NEW.tenant_role_id, NULL);
    IF r.role_id IS NULL OR NOT r.role_active THEN
      RAISE EXCEPTION 'IAM_ROLE_INACTIVE: role % is unknown or inactive', NEW.tenant_role_id USING ERRCODE = '23514';
    END IF;
    IF NEW.role IS DISTINCT FROM r.role_class THEN
      -- the commit writes role explicitly so that trg_r3_users_dual_floor (UPDATE OF role) has already judged it
      RAISE EXCEPTION 'IAM_ROLE_MIRROR_MISMATCH: users.role must equal the legacy class % of the new role', r.role_class
        USING ERRCODE = '42501';
    END IF;
  ELSIF NEW.role IS DISTINCT FROM OLD.role THEN
    RAISE EXCEPTION 'IAM_CHANGE_SET_REQUIRED: users.role is a read-only mirror of tenant_roles; change the role in a USER_ROLE_CHANGE change set'
      USING ERRCODE = '42501';
  END IF;
  IF NEW.last_access_review_at IS DISTINCT FROM OLD.last_access_review_at THEN
    PERFORM ledger._iam_users_change_allowed(NEW.tenant_id, NEW.id, 'last_access_review_at');
  END IF;
  IF NEW.revision IS DISTINCT FROM OLD.revision AND current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'IAM_GUARD_ONLY: users.revision is server-maintained' USING ERRCODE = '42501';
  END IF;
  NEW.revision := OLD.revision + 1;
  RETURN NEW;
END;
$$;
-- name sorts after trg_r3_users_dual_floor and trg_users_national_id_guard (BEFORE triggers fire in name order)
CREATE TRIGGER trg_users_tenant_role_authority BEFORE INSERT OR UPDATE ON ledger.users
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6b_users_tenant_role_authority();
ALTER TABLE ledger.users ENABLE ALWAYS TRIGGER trg_users_tenant_role_authority;

CREATE FUNCTION ledger.tg_l6b_users_seed_permissions()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF NEW.role = 'OWNER' AND NEW.is_active THEN
    PERFORM ledger.iam_seed_system_role_permissions(NEW.tenant_id, NEW.id);   -- no-op after the first OWNER
  END IF;
  RETURN NULL;
END;
$$;
CREATE TRIGGER trg_users_tenant_role_seed_perms AFTER INSERT ON ledger.users
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6b_users_seed_permissions();
ALTER TABLE ledger.users ENABLE ALWAYS TRIGGER trg_users_tenant_role_seed_perms;

-- ---------------------------------------------------------------- tenants triggers
CREATE FUNCTION ledger.tg_l6b_tenants_iam_seed()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  PERFORM ledger.iam_seed_tenant_roles(NEW.id);
  PERFORM ledger.iam_record_initial_mode(NEW.id);
  RETURN NULL;
END;
$$;
CREATE TRIGGER trg_tenants_l6b_iam_seed AFTER INSERT ON ledger.tenants
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6b_tenants_iam_seed();
ALTER TABLE ledger.tenants ENABLE ALWAYS TRIGGER trg_tenants_l6b_iam_seed;

CREATE FUNCTION ledger.tg_l6b_tenants_iam_revision()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF NEW.iam_revision IS NOT DISTINCT FROM OLD.iam_revision THEN
    RETURN NEW;
  END IF;
  IF current_user <> 'il_erp_guard' OR NEW.iam_revision < OLD.iam_revision THEN
    RAISE EXCEPTION 'IAM_GUARD_ONLY: tenants.iam_revision only grows, inside a committed change set' USING ERRCODE = '42501';
  END IF;
  IF (ledger._iam_active_change_set(NEW.id)).id IS NULL THEN
    RAISE EXCEPTION 'IAM_GUARD_ONLY: tenants.iam_revision only grows, inside a committed change set' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_tenants_l6b_iam_revision BEFORE UPDATE OF iam_revision ON ledger.tenants
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6b_tenants_iam_revision();
ALTER TABLE ledger.tenants ENABLE ALWAYS TRIGGER trg_tenants_l6b_iam_revision;

-- ---------------------------------------------------------------- approval_tokens: revocation
ALTER TABLE ledger.approval_tokens
  ADD COLUMN revoked_at     timestamptz,
  ADD COLUMN revoked_reason text,
  ADD CONSTRAINT chk_approval_tokens_revoked_unconsumed CHECK (revoked_at IS NULL OR consumed_at IS NULL),
  ADD CONSTRAINT chk_approval_tokens_revoked_reason CHECK ((revoked_at IS NULL) = (revoked_reason IS NULL)
                                                           AND (revoked_reason IS NULL OR btrim(revoked_reason) <> ''));

CREATE FUNCTION ledger.tg_l6b_approval_tokens_revocation_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF OLD.revoked_at IS NOT NULL THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_REVOKED: token was revoked at % (%)', OLD.revoked_at, OLD.revoked_reason USING ERRCODE = 'L5403';
  END IF;
  IF NEW.revoked_at IS NOT NULL OR NEW.revoked_reason IS NOT NULL THEN
    IF current_user <> 'il_erp_guard' THEN
      RAISE EXCEPTION 'IAM_GUARD_ONLY: approval tokens are revoked only by the IAM guard functions (caller %)', current_user
        USING ERRCODE = '42501';
    END IF;
    NEW.revoked_at := now();
  END IF;
  RETURN NEW;
END;
$$;
-- sorts after trg_approval_tokens_guard (Ring 1 field immutability answers first)
CREATE TRIGGER trg_approval_tokens_revocation_guard BEFORE UPDATE ON ledger.approval_tokens
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6b_approval_tokens_revocation_guard();
ALTER TABLE ledger.approval_tokens ENABLE ALWAYS TRIGGER trg_approval_tokens_revocation_guard;

-- ---------------------------------------------------------------- approval_previews: REVOKED + required_approver_role
DO $$
DECLARE
  v_def  text;
  v_vals text[];
  v_old  text[];
BEGIN
  SELECT pg_get_constraintdef(oid) INTO v_def FROM pg_constraint
   WHERE conrelid = 'ledger.approval_previews'::regclass AND conname = 'approval_previews_status_check';
  SELECT array_agg(m[1] ORDER BY ord) INTO v_vals
    FROM regexp_matches(v_def, '''([A-Z_]+)''', 'g') WITH ORDINALITY AS x(m, ord);
  IF v_vals IS NULL OR NOT (ARRAY['PENDING','APPROVED','SUPERSEDED']::text[] <@ v_vals) THEN
    RAISE EXCEPTION '0192: could not read approval_previews_status_check (%)', v_def;
  END IF;
  v_old := v_vals;
  IF NOT 'REVOKED' = ANY (v_vals) THEN
    v_vals := v_vals || 'REVOKED'::text;
  END IF;
  IF NOT (v_old <@ v_vals) THEN
    RAISE EXCEPTION '0192: the rebuilt status list would drop values';
  END IF;
  ALTER TABLE ledger.approval_previews DROP CONSTRAINT approval_previews_status_check;
  EXECUTE format('ALTER TABLE ledger.approval_previews ADD CONSTRAINT approval_previews_status_check CHECK (status = ANY (%L::text[]))',
                 v_vals);
END $$;

ALTER TABLE ledger.approval_previews
  ADD COLUMN required_approver_role text
    CONSTRAINT approval_previews_required_approver_role_check
    CHECK (required_approver_role IS NULL OR required_approver_role IN ('OWNER','BOOKKEEPER'));

CREATE FUNCTION ledger.tg_l6b_approval_previews_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.required_approver_role IS NOT NULL AND current_user <> 'il_erp_guard' THEN
      RAISE EXCEPTION 'IAM_GUARD_ONLY: required_approver_role is set only by the guard' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  IF OLD.status = 'REVOKED' AND NEW.status <> 'REVOKED' THEN
    RAISE EXCEPTION 'APPROVAL_PREVIEW_REVOKED: a revoked preview never comes back' USING ERRCODE = 'L5409';
  END IF;
  IF NEW.status = 'REVOKED' AND OLD.status <> 'REVOKED' AND current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'IAM_GUARD_ONLY: previews are revoked only by the IAM guard functions' USING ERRCODE = '42501';
  END IF;
  IF NEW.required_approver_role IS DISTINCT FROM OLD.required_approver_role
     AND (OLD.required_approver_role IS NOT NULL OR current_user <> 'il_erp_guard') THEN
    RAISE EXCEPTION 'IAM_GUARD_ONLY: required_approver_role is set once, by the guard, and never cleared' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_approval_previews_l6b_guard BEFORE INSERT OR UPDATE ON ledger.approval_previews
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6b_approval_previews_guard();
ALTER TABLE ledger.approval_previews ENABLE ALWAYS TRIGGER trg_approval_previews_l6b_guard;

-- a token for a preview that names required_approver_role is minted only by a user of that role
CREATE FUNCTION ledger.tg_l6b_approval_tokens_required_approver()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_req  text;
  v_role text;
BEGIN
  IF NEW.preview_id IS NULL THEN
    RETURN NEW;
  END IF;
  SELECT p.required_approver_role INTO v_req FROM ledger.approval_previews p WHERE p.tenant_id = NEW.tenant_id AND p.id = NEW.preview_id;
  IF v_req IS NOT NULL THEN
    SELECT u.role INTO v_role FROM ledger.users u WHERE u.tenant_id = NEW.tenant_id AND u.id = NEW.approved_by;
    IF v_role IS DISTINCT FROM v_req THEN
      RAISE EXCEPTION 'APPROVAL_APPROVER_INVALID: this preview needs an approver with role % (limit escalation)', v_req
        USING ERRCODE = 'L5403';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_approval_tokens_required_approver BEFORE INSERT ON ledger.approval_tokens
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6b_approval_tokens_required_approver();
ALTER TABLE ledger.approval_tokens ENABLE ALWAYS TRIGGER trg_approval_tokens_required_approver;

-- ---------------------------------------------------------------- server timestamps (BEFORE INSERT)
CREATE FUNCTION ledger.tg_l6b_server_created_at()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  -- a future created_at would stretch a TTL CHECK (expires_at <= created_at + n): it becomes now(); a past one can only
  -- shorten the row's life and is kept (see the migration header)
  IF NEW.created_at IS NULL OR NEW.created_at > now() THEN
    NEW.created_at := now();
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_approval_tokens_server_created_at BEFORE INSERT ON ledger.approval_tokens
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6b_server_created_at();
ALTER TABLE ledger.approval_tokens ENABLE ALWAYS TRIGGER trg_approval_tokens_server_created_at;
CREATE TRIGGER trg_approval_previews_server_created_at BEFORE INSERT ON ledger.approval_previews
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6b_server_created_at();
ALTER TABLE ledger.approval_previews ENABLE ALWAYS TRIGGER trg_approval_previews_server_created_at;

-- ---------------------------------------------------------------- ownership and grants
DO $$
DECLARE
  f regprocedure;
BEGIN
  FOREACH f IN ARRAY ARRAY[
      'ledger._iam_system_roles()'::regprocedure,
      'ledger._iam_system_role_grants()'::regprocedure,
      'ledger.iam_seed_tenant_roles(uuid)'::regprocedure,
      'ledger.iam_seed_system_role_permissions(uuid,uuid)'::regprocedure,
      'ledger.iam_record_initial_mode(uuid)'::regprocedure,
      'ledger._iam_role_class(uuid,uuid,text)'::regprocedure,
      'ledger._iam_users_change_allowed(uuid,uuid,text)'::regprocedure,
      'ledger.tg_l6b_users_tenant_role_authority()'::regprocedure,
      'ledger.tg_l6b_users_seed_permissions()'::regprocedure,
      'ledger.tg_l6b_tenants_iam_seed()'::regprocedure,
      'ledger.tg_l6b_tenants_iam_revision()'::regprocedure,
      'ledger.tg_l6b_approval_tokens_revocation_guard()'::regprocedure,
      'ledger.tg_l6b_approval_previews_guard()'::regprocedure,
      'ledger.tg_l6b_approval_tokens_required_approver()'::regprocedure,
      'ledger.tg_l6b_server_created_at()'::regprocedure] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END $$;
-- reached from the users trigger under every role that may INSERT / UPDATE users (each refuses non-guard writers itself)
GRANT EXECUTE ON FUNCTION ledger._iam_role_class(uuid,uuid,text) TO il_erp_owner, il_erp_tier3_post;
GRANT EXECUTE ON FUNCTION ledger._iam_users_change_allowed(uuid,uuid,text) TO il_erp_owner, il_erp_tier3_post;
