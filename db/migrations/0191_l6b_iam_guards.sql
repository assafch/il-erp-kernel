-- ============================================================================
-- 0191 — Layer 6 lane B: the guards on the IAM tables (06-iam §1.1 items 1-3, §1.3 #16-#19, #26, #27).
--
-- The change-set rule (L6-ADJ-01 "IAM changes are blocked without iam_change_sets"):
--   every INSERT / UPDATE on tenant_roles, tenant_role_permissions, user_scope_limits and users.tenant_role_id must run
--     (a) as il_erp_guard (i.e. inside a guard-owned SECURITY DEFINER function — runtime roles hold no DML here), AND
--     (b) while app.iam_change_set_id names an iam_change_sets row of the SAME tenant written in the SAME transaction
--         (iam_change_sets.applied_in_xid = pg_current_xact_id()).
--   A GUC alone is not a credential: (b) checks a real row, and (a) is checked before any lookup.
--   iam_change_sets itself: append-only; a non-bootstrap row needs a MANAGE_IAM token consumed in this transaction whose
--   approver is an active OWNER, not the beneficiary in DUAL mode (and not the same global identity — read through a
--   to_jsonb() seam so it works before lane A adds users.global_identity_id), and in SOLO_OWNER_STEPUP mode an OWNER may
--   change only their OWN scope limits.
--
--   _iam_active_change_set (new)   guard-only lookup of the change set bound to this transaction
--   _iam_open_change_set (new)     guard-only: writes the header and binds it (set_config(..., true))
--   _iam_global_identity (new)     guard-only: users.global_identity_id when lane A's column exists, else NULL
--   tg_l6b_* (new)                 one guard trigger per IAM table (+ the lattice trigger on permission_catalog)
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- helpers (guard-only)
CREATE FUNCTION ledger._iam_active_change_set(p_tenant_id uuid)
RETURNS ledger.iam_change_sets
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v   text := current_setting('app.iam_change_set_id', true);
  s   ledger.iam_change_sets;
BEGIN
  IF v IS NULL OR v !~ '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$' THEN
    RETURN NULL;
  END IF;
  SELECT * INTO s FROM ledger.iam_change_sets x
   WHERE x.tenant_id = p_tenant_id AND x.id = v::uuid AND x.applied_in_xid = pg_current_xact_id();
  RETURN s;   -- all-NULL record when not found
END;
$$;

CREATE FUNCTION ledger._iam_global_identity(p_tenant_id uuid, p_user_id uuid)
RETURNS uuid
LANGUAGE sql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
  -- lane A adds users.global_identity_id; until then the key is absent and this returns NULL (INTEGRATION seam)
  SELECT NULLIF(to_jsonb(u) ->> 'global_identity_id', '')::uuid FROM ledger.users u WHERE u.tenant_id = p_tenant_id AND u.id = p_user_id
$$;

CREATE FUNCTION ledger._iam_open_change_set(p_tenant_id uuid, p_change_kind text, p_target_role_id uuid,
                                            p_beneficiary_user_id uuid, p_approval_token_id uuid, p_payload_sha256 bytea,
                                            p_applied_by uuid, p_change_request_id uuid)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_id uuid;
BEGIN
  INSERT INTO ledger.iam_change_sets (tenant_id, change_kind, target_role_id, beneficiary_user_id, approval_token_id,
                                      payload_sha256, applied_by, change_request_id)
  VALUES (p_tenant_id, p_change_kind, p_target_role_id, p_beneficiary_user_id, p_approval_token_id, p_payload_sha256,
          p_applied_by, p_change_request_id)
  RETURNING id INTO v_id;
  PERFORM set_config('app.iam_change_set_id', v_id::text, true);
  RETURN v_id;
END;
$$;

-- shared refusal for the change-set rule (invoker triggers call it after the cheap current_user test)
CREATE FUNCTION ledger._iam_require_change_set(p_tenant_id uuid, p_what text)
RETURNS ledger.iam_change_sets
LANGUAGE plpgsql
VOLATILE
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  s ledger.iam_change_sets;
BEGIN
  IF current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'IAM_CHANGE_SET_REQUIRED: % changes only through ledger.iam_commit_change_set() (caller %)', p_what, current_user
      USING ERRCODE = '42501';
  END IF;
  s := ledger._iam_active_change_set(p_tenant_id);
  IF s.id IS NULL THEN
    RAISE EXCEPTION 'IAM_CHANGE_SET_REQUIRED: % needs an iam_change_sets row of this tenant applied in this transaction', p_what
      USING ERRCODE = '42501';
  END IF;
  RETURN s;
END;
$$;

-- ---------------------------------------------------------------- iam_change_sets: append-only + approver rules
CREATE FUNCTION ledger.tg_l6b_iam_change_sets_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  t        ledger.approval_tokens;
  v_role   text;
  v_active boolean;
  v_boot   integer;
BEGIN
  IF TG_OP <> 'INSERT' THEN
    RAISE EXCEPTION 'IAM_CHANGE_SET_APPEND_ONLY: iam_change_sets rows are never changed or deleted' USING ERRCODE = '42501';
  END IF;
  IF current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'IAM_CHANGE_SET_REQUIRED: iam_change_sets rows are written only by the IAM guard functions (caller %)', current_user
      USING ERRCODE = '42501';
  END IF;
  NEW.applied_at := now();
  NEW.applied_in_xid := pg_current_xact_id();
  IF NEW.change_kind = 'BOOTSTRAP_SEED' THEN
    -- at most two per tenant: the system roles, then their permissions (granted_by needs the first OWNER row)
    SELECT count(*) INTO v_boot FROM ledger.iam_change_sets s WHERE s.tenant_id = NEW.tenant_id AND s.change_kind = 'BOOTSTRAP_SEED';
    IF v_boot >= 2 OR NEW.target_role_id IS NOT NULL OR NEW.beneficiary_user_id IS NOT NULL OR NEW.change_request_id IS NOT NULL THEN
      RAISE EXCEPTION 'IAM_BOOTSTRAP_CLOSED: BOOTSTRAP_SEED is only the one-time system-role seed of a tenant' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  IF NEW.change_kind = 'APPROVAL_POLICY_UPDATE' THEN
    RAISE EXCEPTION 'IAM_CHANGE_KIND_NOT_SUPPORTED: APPROVAL_POLICY_UPDATE has no apply path yet' USING ERRCODE = 'L5422';
  END IF;
  SELECT * INTO t FROM ledger.approval_tokens x WHERE x.tenant_id = NEW.tenant_id AND x.id = NEW.approval_token_id;
  IF t.id IS NULL OR t.action_type <> 'MANAGE_IAM' OR t.consumed_in_xid IS DISTINCT FROM pg_current_xact_id()
     OR t.revoked_at IS NOT NULL THEN
    RAISE EXCEPTION 'IAM_TOKEN_NOT_CONSUMED: a change set needs a MANAGE_IAM token consumed in this transaction' USING ERRCODE = '42501';
  END IF;
  SELECT u.role, u.is_active INTO v_role, v_active FROM ledger.users u WHERE u.tenant_id = t.tenant_id AND u.id = t.approved_by;
  IF v_role IS DISTINCT FROM 'OWNER' OR NOT v_active THEN
    RAISE EXCEPTION 'IAM_APPROVER_NOT_OWNER: MANAGE_IAM is approved only by an active OWNER' USING ERRCODE = 'L5403';
  END IF;
  IF NEW.beneficiary_user_id IS NOT NULL THEN
    IF t.approval_mode = 'DUAL' AND (t.approved_by = NEW.beneficiary_user_id
         OR ledger._iam_global_identity(NEW.tenant_id, t.approved_by) = ledger._iam_global_identity(NEW.tenant_id, NEW.beneficiary_user_id)) THEN
      RAISE EXCEPTION 'IAM_SELF_ELEVATION_BLOCKED: the approver of a DUAL MANAGE_IAM change may not be its beneficiary'
        USING ERRCODE = 'L5403';
    END IF;
    IF t.approval_mode = 'SOLO_OWNER_STEPUP' AND t.approved_by = NEW.beneficiary_user_id
       AND NEW.change_kind <> 'USER_SCOPE_CHANGE' THEN
      RAISE EXCEPTION 'IAM_SELF_ELEVATION_BLOCKED: a solo OWNER may change only their own scope limits, not their own role'
        USING ERRCODE = 'L5403';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_l6b_iam_change_sets_guard BEFORE INSERT OR UPDATE OR DELETE ON ledger.iam_change_sets
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6b_iam_change_sets_guard();
ALTER TABLE ledger.iam_change_sets ENABLE ALWAYS TRIGGER trg_l6b_iam_change_sets_guard;

-- ---------------------------------------------------------------- tenant_roles
CREATE FUNCTION ledger.tg_l6b_tenant_roles_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  s     ledger.iam_change_sets;
  v_bad text;
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'IAM_ROLE_NOT_DELETABLE: deactivate a role (is_active = false) in a change set instead' USING ERRCODE = '42501';
  END IF;
  s := ledger._iam_require_change_set(NEW.tenant_id, 'tenant_roles');
  IF TG_OP = 'INSERT' THEN
    NEW.created_at := now();
    IF NEW.is_system_role AND s.change_kind <> 'BOOTSTRAP_SEED' THEN
      RAISE EXCEPTION 'IAM_SYSTEM_ROLE_IMMUTABLE: system roles are seeded only by the tenant bootstrap' USING ERRCODE = '42501';
    END IF;
    IF NOT NEW.is_system_role AND s.change_kind <> 'ROLE_CREATE' THEN
      RAISE EXCEPTION 'IAM_CHANGE_KIND_MISMATCH: a role is created only by a ROLE_CREATE change set' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  -- UPDATE
  IF OLD.is_system_role THEN
    RAISE EXCEPTION 'IAM_SYSTEM_ROLE_IMMUTABLE: system role % cannot be changed by a tenant', OLD.role_code USING ERRCODE = '42501';
  END IF;
  IF s.change_kind <> 'ROLE_UPDATE' OR s.target_role_id IS DISTINCT FROM OLD.id THEN
    RAISE EXCEPTION 'IAM_CHANGE_KIND_MISMATCH: role % changes only in a ROLE_UPDATE change set for it', OLD.role_code USING ERRCODE = '42501';
  END IF;
  IF NEW.tenant_id <> OLD.tenant_id OR NEW.id <> OLD.id OR NEW.role_code <> OLD.role_code
     OR NEW.legacy_role_class <> OLD.legacy_role_class OR NEW.is_system_role <> OLD.is_system_role
     OR NEW.created_at <> OLD.created_at THEN
    RAISE EXCEPTION 'IAM_ROLE_FIELD_IMMUTABLE: tenant, code, legacy class, system flag and created_at never change' USING ERRCODE = '42501';
  END IF;
  IF NEW.base_pg_tier <> OLD.base_pg_tier THEN
    SELECT string_agg(p.permission_code, ', ' ORDER BY p.permission_code) INTO v_bad
      FROM ledger.tenant_role_permissions p JOIN ledger.permission_catalog c ON c.permission_code = p.permission_code
     WHERE p.tenant_id = NEW.tenant_id AND p.tenant_role_id = NEW.id AND NOT (NEW.base_pg_tier = ANY (c.allowed_pg_tiers));
    IF v_bad IS NOT NULL THEN
      RAISE EXCEPTION 'IAM_TIER_LATTICE_VIOLATION: tier % does not allow permission(s) % held by role %', NEW.base_pg_tier, v_bad,
        OLD.role_code USING ERRCODE = '23514';
    END IF;
  END IF;
  IF OLD.is_active AND NOT NEW.is_active
     AND EXISTS (SELECT 1 FROM ledger.users u WHERE u.tenant_id = NEW.tenant_id AND u.tenant_role_id = NEW.id AND u.is_active) THEN
    RAISE EXCEPTION 'IAM_ROLE_IN_USE: move the active users off role % before deactivating it', OLD.role_code USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_l6b_tenant_roles_guard BEFORE INSERT OR UPDATE OR DELETE ON ledger.tenant_roles
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6b_tenant_roles_guard();
ALTER TABLE ledger.tenant_roles ENABLE ALWAYS TRIGGER trg_l6b_tenant_roles_guard;

-- ---------------------------------------------------------------- tenant_role_permissions (+ the tier lattice)
CREATE FUNCTION ledger.tg_l6b_tenant_role_permissions_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  s       ledger.iam_change_sets;
  r       ledger.tenant_roles;
  v_tiers text[];
BEGIN
  IF TG_OP = 'UPDATE' THEN
    RAISE EXCEPTION 'IAM_ROLE_PERMISSION_IMMUTABLE: replace a grant (delete + insert) in a change set' USING ERRCODE = '42501';
  END IF;
  s := ledger._iam_require_change_set(CASE WHEN TG_OP = 'DELETE' THEN OLD.tenant_id ELSE NEW.tenant_id END, 'tenant_role_permissions');
  SELECT * INTO r FROM ledger.tenant_roles x
   WHERE x.tenant_id = CASE WHEN TG_OP = 'DELETE' THEN OLD.tenant_id ELSE NEW.tenant_id END
     AND x.id = CASE WHEN TG_OP = 'DELETE' THEN OLD.tenant_role_id ELSE NEW.tenant_role_id END;
  IF r.is_system_role AND s.change_kind <> 'BOOTSTRAP_SEED' THEN
    RAISE EXCEPTION 'IAM_SYSTEM_ROLE_IMMUTABLE: the permissions of system role % are fixed', r.role_code USING ERRCODE = '42501';
  END IF;
  IF NOT r.is_system_role AND (s.change_kind NOT IN ('ROLE_CREATE','ROLE_PERMISSIONS_REPLACE') OR s.target_role_id IS DISTINCT FROM r.id) THEN
    RAISE EXCEPTION 'IAM_CHANGE_KIND_MISMATCH: grants of role % change only in a ROLE_CREATE / ROLE_PERMISSIONS_REPLACE change set for it',
      r.role_code USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'DELETE' THEN
    RETURN OLD;
  END IF;
  IF NEW.change_set_id IS DISTINCT FROM s.id THEN
    RAISE EXCEPTION 'IAM_CHANGE_SET_REQUIRED: change_set_id must be the change set of this transaction' USING ERRCODE = '42501';
  END IF;
  NEW.granted_at := now();
  SELECT c.allowed_pg_tiers INTO v_tiers FROM ledger.permission_catalog c WHERE c.permission_code = NEW.permission_code;
  IF NOT (r.base_pg_tier = ANY (v_tiers)) THEN
    RAISE EXCEPTION 'IAM_TIER_LATTICE_VIOLATION: permission % allows tiers %, not % (role %)', NEW.permission_code, v_tiers,
      r.base_pg_tier, r.role_code USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_l6b_tenant_role_permissions_guard BEFORE INSERT OR UPDATE OR DELETE ON ledger.tenant_role_permissions
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6b_tenant_role_permissions_guard();
ALTER TABLE ledger.tenant_role_permissions ENABLE ALWAYS TRIGGER trg_l6b_tenant_role_permissions_guard;

-- permission_catalog: never deleted; narrowing allowed_pg_tiers must not strand an existing grant (third lattice leg)
CREATE FUNCTION ledger.tg_l6b_permission_catalog_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_bad text;
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'PERMISSION_CATALOG_APPEND_ONLY: permission % is never deleted', OLD.permission_code USING ERRCODE = '42501';
  END IF;
  IF NEW.permission_code <> OLD.permission_code THEN
    RAISE EXCEPTION 'PERMISSION_CATALOG_APPEND_ONLY: permission_code is immutable' USING ERRCODE = '42501';
  END IF;
  SELECT string_agg(DISTINCT r.role_code || '@' || r.tenant_id::text, ', ') INTO v_bad
    FROM ledger.tenant_role_permissions p JOIN ledger.tenant_roles r ON r.tenant_id = p.tenant_id AND r.id = p.tenant_role_id
   WHERE p.permission_code = NEW.permission_code AND NOT (r.base_pg_tier = ANY (NEW.allowed_pg_tiers));
  IF v_bad IS NOT NULL THEN
    RAISE EXCEPTION 'IAM_TIER_LATTICE_VIOLATION: narrowing % would strand role(s) %', NEW.permission_code, v_bad USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_l6b_permission_catalog_guard BEFORE UPDATE OR DELETE ON ledger.permission_catalog
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6b_permission_catalog_guard();
ALTER TABLE ledger.permission_catalog ENABLE ALWAYS TRIGGER trg_l6b_permission_catalog_guard;

-- ---------------------------------------------------------------- user_scope_limits
CREATE FUNCTION ledger.tg_l6b_user_scope_limits_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  s ledger.iam_change_sets;
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'IAM_SCOPE_LIMIT_NOT_DELETABLE: end a limit with effective_to in a change set' USING ERRCODE = '42501';
  END IF;
  s := ledger._iam_require_change_set(NEW.tenant_id, 'user_scope_limits');
  IF s.change_kind <> 'USER_SCOPE_CHANGE' OR s.beneficiary_user_id IS DISTINCT FROM NEW.user_id THEN
    RAISE EXCEPTION 'IAM_CHANGE_KIND_MISMATCH: scope limits of a user change only in a USER_SCOPE_CHANGE change set for that user'
      USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'INSERT' THEN
    IF NEW.change_set_id IS DISTINCT FROM s.id THEN
      RAISE EXCEPTION 'IAM_CHANGE_SET_REQUIRED: change_set_id must be the change set of this transaction' USING ERRCODE = '42501';
    END IF;
    -- Core->Pack reference without an FK (the Ring 4 0036 pattern)
    PERFORM ledger._r4_ref_check(NEW.tenant_id, 'warehouses', NEW.warehouse_id, 'PACK_INVENTORY_COMMERCE', 'warehouse_id');
    NEW.created_at := now();
    RETURN NEW;
  END IF;
  -- UPDATE: only ending a limit (effective_to) is allowed
  IF (to_jsonb(NEW) - 'effective_to') IS DISTINCT FROM (to_jsonb(OLD) - 'effective_to') THEN
    RAISE EXCEPTION 'IAM_SCOPE_LIMIT_IMMUTABLE: only effective_to may change (end the row, add a new one)' USING ERRCODE = '42501';
  END IF;
  IF OLD.effective_to IS NOT NULL AND (NEW.effective_to IS NULL OR NEW.effective_to > OLD.effective_to) THEN
    RAISE EXCEPTION 'IAM_SCOPE_LIMIT_IMMUTABLE: an ended limit is never re-opened or extended' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_l6b_user_scope_limits_guard BEFORE INSERT OR UPDATE OR DELETE ON ledger.user_scope_limits
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6b_user_scope_limits_guard();
ALTER TABLE ledger.user_scope_limits ENABLE ALWAYS TRIGGER trg_l6b_user_scope_limits_guard;

-- ---------------------------------------------------------------- append-only guard-written tables
CREATE FUNCTION ledger.tg_l6b_append_only_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP <> 'INSERT' THEN
    RAISE EXCEPTION 'IAM_APPEND_ONLY: % rows are never changed or deleted', TG_TABLE_NAME USING ERRCODE = '42501';
  END IF;
  IF current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'IAM_GUARD_ONLY: % rows are written only by the IAM guard functions (caller %)', TG_TABLE_NAME, current_user
      USING ERRCODE = '42501';
  END IF;
  -- server timestamps (L6-ADJ-18): the column of each table
  IF TG_TABLE_NAME = 'access_review_attestations' THEN
    NEW := jsonb_populate_record(NEW, jsonb_build_object('attested_at', now()));
  ELSE
    NEW := jsonb_populate_record(NEW, jsonb_build_object('created_at', now()));
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_l6b_user_scope_usage_guard BEFORE INSERT OR UPDATE OR DELETE ON ledger.user_scope_usage
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6b_append_only_guard();
ALTER TABLE ledger.user_scope_usage ENABLE ALWAYS TRIGGER trg_l6b_user_scope_usage_guard;

-- tenant_mode_transitions: append-only, from_mode = the mode the previous row ended in
CREATE FUNCTION ledger.tg_l6b_tenant_mode_transitions_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_last text;
  t      ledger.approval_tokens;
BEGIN
  IF TG_OP <> 'INSERT' THEN
    RAISE EXCEPTION 'IAM_APPEND_ONLY: tenant_mode_transitions rows are never changed or deleted' USING ERRCODE = '42501';
  END IF;
  IF current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'IAM_GUARD_ONLY: tenant_mode_transitions rows are written only by the IAM guard functions (caller %)', current_user
      USING ERRCODE = '42501';
  END IF;
  NEW.created_at := now();
  PERFORM pg_advisory_xact_lock(hashtextextended('l6b_tenant_mode:' || NEW.tenant_id::text, 0));
  SELECT m.to_mode INTO v_last FROM ledger.tenant_mode_transitions m
   WHERE m.tenant_id = NEW.tenant_id ORDER BY m.created_at DESC, m.id DESC LIMIT 1;
  IF COALESCE(v_last, 'PROVISIONING') <> NEW.from_mode THEN
    RAISE EXCEPTION 'TENANT_MODE_CONFLICT: the tenant is in mode %, not %', COALESCE(v_last, 'PROVISIONING'), NEW.from_mode
      USING ERRCODE = 'L5409';
  END IF;
  IF NEW.approval_token_id IS NOT NULL THEN
    SELECT * INTO t FROM ledger.approval_tokens x WHERE x.tenant_id = NEW.tenant_id AND x.id = NEW.approval_token_id;
    IF t.consumed_in_xid IS DISTINCT FROM pg_current_xact_id() THEN
      RAISE EXCEPTION 'IAM_TOKEN_NOT_CONSUMED: a mode transition token must be consumed in this transaction' USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_l6b_tenant_mode_transitions_guard BEFORE INSERT OR UPDATE OR DELETE ON ledger.tenant_mode_transitions
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6b_tenant_mode_transitions_guard();
ALTER TABLE ledger.tenant_mode_transitions ENABLE ALWAYS TRIGGER trg_l6b_tenant_mode_transitions_guard;

-- access_review_attestations: append-only, token consumed here, approver an active OWNER
CREATE FUNCTION ledger.tg_l6b_access_review_attestations_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  t      ledger.approval_tokens;
  v_role text;
BEGIN
  IF TG_OP <> 'INSERT' THEN
    RAISE EXCEPTION 'IAM_APPEND_ONLY: access_review_attestations rows are never changed or deleted' USING ERRCODE = '42501';
  END IF;
  IF current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'IAM_GUARD_ONLY: attestations are written only by ledger.iam_commit_access_review() (caller %)', current_user
      USING ERRCODE = '42501';
  END IF;
  NEW.attested_at := now();
  SELECT * INTO t FROM ledger.approval_tokens x WHERE x.tenant_id = NEW.tenant_id AND x.id = NEW.approval_token_id;
  IF t.consumed_in_xid IS DISTINCT FROM pg_current_xact_id() THEN
    RAISE EXCEPTION 'IAM_TOKEN_NOT_CONSUMED: an attestation needs a MANAGE_IAM token consumed in this transaction' USING ERRCODE = '42501';
  END IF;
  SELECT u.role INTO v_role FROM ledger.users u WHERE u.tenant_id = t.tenant_id AND u.id = t.approved_by AND u.is_active;
  IF v_role IS DISTINCT FROM 'OWNER' THEN
    RAISE EXCEPTION 'IAM_APPROVER_NOT_OWNER: an access review is signed only by an active OWNER' USING ERRCODE = 'L5403';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_l6b_access_review_attestations_guard BEFORE INSERT OR UPDATE OR DELETE ON ledger.access_review_attestations
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6b_access_review_attestations_guard();
ALTER TABLE ledger.access_review_attestations ENABLE ALWAYS TRIGGER trg_l6b_access_review_attestations_guard;

-- iam_change_requests: guard-only; the spec of a PENDING request may change (revision + 1); status is one-way
CREATE FUNCTION ledger.tg_l6b_iam_change_requests_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'IAM_APPEND_ONLY: change requests are cancelled, never deleted' USING ERRCODE = '42501';
  END IF;
  IF current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'IAM_GUARD_ONLY: change requests are written only by the IAM preview / commit functions (caller %)', current_user
      USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'INSERT' THEN
    NEW.created_at := now();
    NEW.revision := 0;
    NEW.status := 'PENDING';
    NEW.committed_at := NULL;
    RETURN NEW;
  END IF;
  IF OLD.status <> 'PENDING' THEN
    RAISE EXCEPTION 'IAM_REQUEST_CLOSED: change request is %', OLD.status USING ERRCODE = 'L5409';
  END IF;
  IF NEW.tenant_id <> OLD.tenant_id OR NEW.id <> OLD.id OR NEW.request_kind <> OLD.request_kind
     OR NEW.created_by <> OLD.created_by OR NEW.created_at <> OLD.created_at
     OR NEW.target_role_id IS DISTINCT FROM OLD.target_role_id OR NEW.beneficiary_user_id IS DISTINCT FROM OLD.beneficiary_user_id THEN
    RAISE EXCEPTION 'IAM_REQUEST_FIELD_IMMUTABLE: kind, target, beneficiary and creator never change' USING ERRCODE = '42501';
  END IF;
  NEW.revision := OLD.revision + 1;
  NEW.committed_at := CASE WHEN NEW.status = 'COMMITTED' THEN now() END;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_l6b_iam_change_requests_guard BEFORE INSERT OR UPDATE OR DELETE ON ledger.iam_change_requests
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6b_iam_change_requests_guard();
ALTER TABLE ledger.iam_change_requests ENABLE ALWAYS TRIGGER trg_l6b_iam_change_requests_guard;

-- ---------------------------------------------------------------- ownership and grants
DO $$
DECLARE
  f regprocedure;
BEGIN
  FOREACH f IN ARRAY ARRAY[
      'ledger._iam_active_change_set(uuid)'::regprocedure,
      'ledger._iam_global_identity(uuid,uuid)'::regprocedure,
      'ledger._iam_open_change_set(uuid,text,uuid,uuid,uuid,bytea,uuid,uuid)'::regprocedure,
      'ledger._iam_require_change_set(uuid,text)'::regprocedure,
      'ledger.tg_l6b_iam_change_sets_guard()'::regprocedure,
      'ledger.tg_l6b_tenant_roles_guard()'::regprocedure,
      'ledger.tg_l6b_tenant_role_permissions_guard()'::regprocedure,
      'ledger.tg_l6b_permission_catalog_guard()'::regprocedure,
      'ledger.tg_l6b_user_scope_limits_guard()'::regprocedure,
      'ledger.tg_l6b_append_only_guard()'::regprocedure,
      'ledger.tg_l6b_tenant_mode_transitions_guard()'::regprocedure,
      'ledger.tg_l6b_access_review_attestations_guard()'::regprocedure,
      'ledger.tg_l6b_iam_change_requests_guard()'::regprocedure] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END $$;
-- _iam_require_change_set is reached by any role whose DML fires the triggers; it refuses non-guard callers first
GRANT EXECUTE ON FUNCTION ledger._iam_require_change_set(uuid,text) TO il_erp_owner, il_erp_tier1_ro, il_erp_tier2_draft,
  il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_preview;
