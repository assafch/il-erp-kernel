-- ============================================================================
-- 0194 — Layer 6 lane B: IAM change sets (06-iam §1.1 item 3, L6-ADJ-02) — the ONLY way to change roles, permissions,
--        user roles and scope limits. Flow: preview -> MANAGE_IAM approval (registry recipe, console-only, OWNER) -> commit.
--
--   iam_resolve_change_request (new)  registry resolver of MANAGE_IAM. target_revision = request.revision
--                                     + tenants.iam_revision (both only grow), so ANY IAM commit in between invalidates
--                                     an approval minted earlier (REVISION_CONFLICT).
--   registry row MANAGE_IAM           console_only, allowed_approver_roles '{OWNER}' (a plain INSERT, recipe step 3)
--   _iam_request_payload (new)        the canonical payload the human approves: the request + the CURRENT state of the
--                                     target role and the beneficiary user (so a stale view never gets committed)
--   iam_preview_change_set (new)      requester needs iam.request_change; validates the spec; opens the preview
--   iam_commit_change_set (new)       locks (tenants 1 -> users 2 -> roles / requests 39 -> scope limits 41 -> api_keys 44
--                                     -> previews 49 -> tokens 50),
--                                     require_human_approval BEFORE any change, opens the change set, applies it
--                                     (users.role is written explicitly so the Ring 3 dual-approver floor fires),
--                                     bumps tenants.iam_revision, revokes the affected users' pending previews and
--                                     unconsumed tokens, revokes their API keys above the new role, and records
--                                     SOLO_OWNER -> DUAL (SECOND_APPROVER_ACTIVATED) when a second approver appears.
--   iam_list_roles / iam_list_change_requests / iam_list_permission_catalog / iam_user_scope (new)  console reads (iam.read)
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- resolver (registry recipe step 2, exact shape)
CREATE FUNCTION ledger.iam_resolve_change_request(p_tenant_id uuid, p_target_id uuid,
                                                  OUT target_revision bigint, OUT created_by uuid)
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  SELECT x.revision + t.iam_revision, x.created_by INTO target_revision, created_by
    FROM ledger.iam_change_requests x JOIN ledger.tenants t ON t.id = x.tenant_id
   WHERE x.tenant_id = p_tenant_id AND x.id = p_target_id;
  IF NOT FOUND THEN   -- missing OR another tenant's row: the same answer (404 at the gateway)
    RAISE EXCEPTION 'NOT_FOUND: IAM change request %', p_target_id USING ERRCODE = 'P0002';
  END IF;
END $$;
ALTER FUNCTION ledger.iam_resolve_change_request(uuid,uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.iam_resolve_change_request(uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.iam_resolve_change_request(uuid,uuid) TO il_erp_guard;

-- ---------------------------------------------------------------- registry row (recipe step 3)
INSERT INTO ledger.approval_action_registry (action_type, resolver, console_only, allowed_approver_roles, registered_in_migration)
VALUES ('MANAGE_IAM', 'ledger.iam_resolve_change_request(uuid,uuid)', true, '{OWNER}', '0194_l6b_iam_change_sets.sql');

-- ---------------------------------------------------------------- helpers
-- a key tier the role may still hold (Ring 3 tg_api_keys_validate rule + the non-linear tier lattice)
CREATE FUNCTION ledger._iam_key_tier_allowed(p_role_tier text, p_role_class text, p_key_tier text)
RETURNS boolean
LANGUAGE sql
IMMUTABLE
SET search_path = pg_catalog, ledger
AS $$
  SELECT (p_key_tier = p_role_tier OR p_key_tier = 'TIER1_READ'
          OR (p_role_tier = 'TIER3_POST' AND p_key_tier IN ('TIER2_DRAFT','TIER2_ISSUE')))
     AND CASE p_role_class
           WHEN 'READONLY'    THEN p_key_tier = 'TIER1_READ'
           WHEN 'CPA_AUDITOR' THEN p_key_tier IN ('TIER1_READ','CPA_AUDITOR')
           WHEN 'OPERATOR'    THEN p_key_tier IN ('TIER1_READ','TIER2_DRAFT')
           ELSE true END
$$;

CREATE FUNCTION ledger._iam_role_json(p_tenant_id uuid, p_role_id uuid)
RETURNS jsonb
LANGUAGE sql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
  SELECT (to_jsonb(r) - 'tenant_id' - 'created_at')
         || jsonb_build_object('permissions', COALESCE((SELECT jsonb_agg(p.permission_code ORDER BY p.permission_code)
                                                          FROM ledger.tenant_role_permissions p
                                                         WHERE p.tenant_id = r.tenant_id AND p.tenant_role_id = r.id), '[]'::jsonb))
    FROM ledger.tenant_roles r WHERE r.tenant_id = p_tenant_id AND r.id = p_role_id
$$;

CREATE FUNCTION ledger._iam_user_json(p_tenant_id uuid, p_user_id uuid)
RETURNS jsonb
LANGUAGE sql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
  SELECT jsonb_build_object('id', u.id, 'username', u.username, 'role', u.role, 'tenant_role_id', u.tenant_role_id,
           'role_code', r.role_code, 'is_active', u.is_active, 'is_system', u.is_system, 'access_valid_until', u.access_valid_until,
           'revision', u.revision,
           'scope_limits', COALESCE((SELECT jsonb_agg(to_jsonb(l) - 'tenant_id' - 'created_at' ORDER BY l.id)
                                       FROM ledger.user_scope_limits l
                                      WHERE l.tenant_id = u.tenant_id AND l.user_id = u.id
                                        AND (l.effective_to IS NULL OR l.effective_to >= CURRENT_DATE)), '[]'::jsonb))
    FROM ledger.users u LEFT JOIN ledger.tenant_roles r ON r.tenant_id = u.tenant_id AND r.id = u.tenant_role_id
   WHERE u.tenant_id = p_tenant_id AND u.id = p_user_id
$$;

-- the canonical MANAGE_IAM payload (preview and commit build it the same way)
CREATE FUNCTION ledger._iam_request_payload(p_tenant_id uuid, p_request_id uuid)
RETURNS jsonb
LANGUAGE sql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
  SELECT jsonb_build_object('kind', 'MANAGE_IAM', 'request_id', q.id, 'request_kind', q.request_kind, 'spec', q.spec,
           'base_iam_revision', q.base_iam_revision, 'iam_revision', t.iam_revision, 'solo_owner_mode', t.solo_owner_mode,
           'target_role', CASE WHEN q.target_role_id IS NULL THEN NULL ELSE ledger._iam_role_json(q.tenant_id, q.target_role_id) END,
           'beneficiary', CASE WHEN q.beneficiary_user_id IS NULL THEN NULL
                               ELSE ledger._iam_user_json(q.tenant_id, q.beneficiary_user_id) END,
           'role_holders', CASE WHEN q.request_kind IN ('ROLE_UPDATE','ROLE_PERMISSIONS_REPLACE')
                                THEN COALESCE((SELECT jsonb_agg(u.id ORDER BY u.id) FROM ledger.users u
                                                WHERE u.tenant_id = q.tenant_id AND u.tenant_role_id = q.target_role_id
                                                  AND u.is_active), '[]'::jsonb) END)
    FROM ledger.iam_change_requests q JOIN ledger.tenants t ON t.id = q.tenant_id
   WHERE q.tenant_id = p_tenant_id AND q.id = p_request_id
$$;

-- permissions list from a spec: closed catalog, no duplicates, sorted
CREATE FUNCTION ledger._iam_spec_permissions(p_spec jsonb)
RETURNS text[]
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v text[];
  v_bad text;
BEGIN
  IF jsonb_typeof(p_spec -> 'permissions') IS DISTINCT FROM 'array' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: spec.permissions must be an array of permission codes' USING ERRCODE = 'L5422';
  END IF;
  SELECT array_agg(DISTINCT x ORDER BY x) INTO v FROM jsonb_array_elements_text(p_spec -> 'permissions') x;
  SELECT string_agg(x, ', ') INTO v_bad FROM unnest(COALESCE(v, '{}')) x
   WHERE NOT EXISTS (SELECT 1 FROM ledger.permission_catalog c WHERE c.permission_code = x);
  IF v_bad IS NOT NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: unknown permission codes: %', v_bad USING ERRCODE = 'L5422';
  END IF;
  RETURN COALESCE(v, '{}');
END;
$$;

-- spec validation per kind (shape only; the table CHECKs and guard triggers stay the final word at commit)
CREATE FUNCTION ledger._iam_validate_spec(p_tenant_id uuid, p_kind text, p_target_role_id uuid, p_beneficiary uuid, p_spec jsonb)
RETURNS void
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  r       ledger.tenant_roles;
  u       ledger.users;
  v_keys  text[];
  v_allow text[];
  v_bad   text;
  e       jsonb;
BEGIN
  IF p_spec IS NULL OR jsonb_typeof(p_spec) <> 'object' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: spec must be a JSON object' USING ERRCODE = 'L5422';
  END IF;
  SELECT array_agg(k) INTO v_keys FROM jsonb_object_keys(p_spec) k;
  v_allow := CASE p_kind
    WHEN 'ROLE_CREATE' THEN ARRAY['role_code','role_name','base_pg_tier','legacy_role_class','scope_branch_mode',
         'scope_warehouse_mode','default_max_doc_agorot','default_max_payment_run_agorot','default_max_je_agorot',
         'default_max_payments_daily_agorot','permissions','reason']
    WHEN 'ROLE_UPDATE' THEN ARRAY['role_name','base_pg_tier','scope_branch_mode','scope_warehouse_mode','default_max_doc_agorot',
         'default_max_payment_run_agorot','default_max_je_agorot','default_max_payments_daily_agorot','is_active','reason']
    WHEN 'ROLE_PERMISSIONS_REPLACE' THEN ARRAY['permissions','reason']
    WHEN 'USER_ROLE_CHANGE' THEN ARRAY['reason']
    WHEN 'USER_SCOPE_CHANGE' THEN ARRAY['add','end','reason']
    ELSE NULL END;
  IF v_allow IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: unknown IAM request kind %', p_kind USING ERRCODE = 'L5422';
  END IF;
  SELECT string_agg(k, ', ') INTO v_bad FROM unnest(COALESCE(v_keys, '{}')) k WHERE NOT (k = ANY (v_allow));
  IF v_bad IS NOT NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: % does not take spec keys: %', p_kind, v_bad USING ERRCODE = 'L5422';
  END IF;
  IF p_kind = 'ROLE_CREATE' THEN
    IF p_target_role_id IS NOT NULL OR p_beneficiary IS NOT NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: ROLE_CREATE takes no target role and no user' USING ERRCODE = 'L5422';
    END IF;
    IF p_spec ->> 'role_code' IS NULL OR p_spec ->> 'role_name' IS NULL OR p_spec ->> 'base_pg_tier' IS NULL
       OR p_spec ->> 'legacy_role_class' IS NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: ROLE_CREATE needs role_code, role_name, base_pg_tier, legacy_role_class' USING ERRCODE = 'L5422';
    END IF;
    IF p_spec ->> 'legacy_role_class' NOT IN ('BOOKKEEPER','CPA_AUDITOR','OPERATOR','READONLY') THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: a custom role class is BOOKKEEPER, CPA_AUDITOR, OPERATOR or READONLY (OWNER and SYSTEM_WORKER are system roles)'
        USING ERRCODE = 'L5422';
    END IF;
    IF EXISTS (SELECT 1 FROM ledger.tenant_roles x WHERE x.tenant_id = p_tenant_id AND x.role_code = p_spec ->> 'role_code') THEN
      RAISE EXCEPTION 'IAM_ROLE_CODE_TAKEN: role code % already exists', p_spec ->> 'role_code' USING ERRCODE = 'L5409';
    END IF;
    IF p_spec ? 'permissions' THEN PERFORM ledger._iam_spec_permissions(p_spec); END IF;
    RETURN;
  END IF;
  IF p_kind IN ('ROLE_UPDATE','ROLE_PERMISSIONS_REPLACE') THEN
    IF p_beneficiary IS NOT NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: % takes no user', p_kind USING ERRCODE = 'L5422';
    END IF;
    SELECT * INTO r FROM ledger.tenant_roles x WHERE x.tenant_id = p_tenant_id AND x.id = p_target_role_id;
    IF r.id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: role %', p_target_role_id USING ERRCODE = 'P0002';
    END IF;
    IF r.is_system_role THEN
      RAISE EXCEPTION 'IAM_SYSTEM_ROLE_IMMUTABLE: system role % is changed only by a migration', r.role_code USING ERRCODE = 'L5403';
    END IF;
    IF p_kind = 'ROLE_PERMISSIONS_REPLACE' THEN PERFORM ledger._iam_spec_permissions(p_spec); END IF;
    IF p_kind = 'ROLE_UPDATE' AND v_keys IS NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: ROLE_UPDATE changes nothing' USING ERRCODE = 'L5422';
    END IF;
    RETURN;
  END IF;
  -- USER_*
  SELECT * INTO u FROM ledger.users x WHERE x.tenant_id = p_tenant_id AND x.id = p_beneficiary;
  IF u.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: user %', p_beneficiary USING ERRCODE = 'P0002';
  END IF;
  IF u.is_system THEN
    RAISE EXCEPTION 'IAM_SYSTEM_USER: a system worker''s access is fixed' USING ERRCODE = 'L5403';
  END IF;
  IF p_kind = 'USER_ROLE_CHANGE' THEN
    SELECT * INTO r FROM ledger.tenant_roles x WHERE x.tenant_id = p_tenant_id AND x.id = p_target_role_id;
    IF r.id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: role %', p_target_role_id USING ERRCODE = 'P0002';
    END IF;
    IF NOT r.is_active OR r.legacy_role_class = 'SYSTEM_WORKER' THEN
      RAISE EXCEPTION 'IAM_ROLE_NOT_ASSIGNABLE: role % is inactive or a system-worker role', r.role_code USING ERRCODE = 'L5422';
    END IF;
    IF u.tenant_role_id = r.id THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: the user already holds role %', r.role_code USING ERRCODE = 'L5422';
    END IF;
    RETURN;
  END IF;
  -- USER_SCOPE_CHANGE
  IF p_target_role_id IS NOT NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: USER_SCOPE_CHANGE takes no target role' USING ERRCODE = 'L5422';
  END IF;
  IF COALESCE(jsonb_array_length(CASE WHEN jsonb_typeof(p_spec -> 'add') = 'array' THEN p_spec -> 'add' END), 0)
     + COALESCE(jsonb_array_length(CASE WHEN jsonb_typeof(p_spec -> 'end') = 'array' THEN p_spec -> 'end' END), 0) = 0 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: USER_SCOPE_CHANGE needs a non-empty add[] or end[] array' USING ERRCODE = 'L5422';
  END IF;
  FOR e IN SELECT x FROM jsonb_array_elements(COALESCE(p_spec -> 'add', '[]')) x LOOP
    IF jsonb_typeof(e) <> 'object' OR EXISTS (SELECT 1 FROM jsonb_object_keys(e) k WHERE k NOT IN ('scope_kind','branch_id',
         'warehouse_id','customer_id','supplier_id','max_amount_agorot','allowed_values','effective_from','effective_to')) THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: add[] items take scope_kind, branch_id, warehouse_id, customer_id, supplier_id, max_amount_agorot, allowed_values, effective_from, effective_to'
        USING ERRCODE = 'L5422';
    END IF;
  END LOOP;
  FOR e IN SELECT x FROM jsonb_array_elements(COALESCE(p_spec -> 'end', '[]')) x LOOP
    IF jsonb_typeof(e) <> 'object' OR e ->> 'id' IS NULL
       OR EXISTS (SELECT 1 FROM jsonb_object_keys(e) k WHERE k NOT IN ('id','effective_to')) THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: end[] items are {id, effective_to}' USING ERRCODE = 'L5422';
    END IF;
  END LOOP;
END;
$$;

-- ---------------------------------------------------------------- preview (recipe step 4)
CREATE FUNCTION ledger.iam_preview_change_set(p_request_kind text, p_target_role_id uuid, p_beneficiary_user_id uuid,
                                              p_spec jsonb)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c    ledger.request_context;
  d    jsonb;
  v_id uuid;
BEGIN
  c := ledger.l5_ctx();
  IF p_request_kind = 'ACCESS_REVIEW' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: an access review uses iam_preview_access_review' USING ERRCODE = 'L5422';
  END IF;
  d := ledger.iam_evaluate_access(c.tenant_id, c.actor_user_id, 'iam.request_change');
  IF NOT COALESCE((d ->> 'allowed')::boolean, false) THEN
    RAISE EXCEPTION 'PERMISSION_DENIED: iam.request_change — %', d ->> 'detail' USING ERRCODE = 'L5403';
  END IF;
  PERFORM ledger._iam_validate_spec(c.tenant_id, p_request_kind, p_target_role_id, p_beneficiary_user_id, p_spec);
  INSERT INTO ledger.iam_change_requests (tenant_id, request_kind, target_role_id, beneficiary_user_id, spec, base_iam_revision,
                                          created_by)
  SELECT c.tenant_id, p_request_kind, p_target_role_id, p_beneficiary_user_id, p_spec, t.iam_revision, c.actor_user_id
    FROM ledger.tenants t WHERE t.id = c.tenant_id
  RETURNING id INTO v_id;
  RETURN jsonb_build_object('change_request_id', v_id::text)
      || ledger.approval_preview_open('MANAGE_IAM', v_id, ledger._iam_request_payload(c.tenant_id, v_id));
END;
$$;

-- ---------------------------------------------------------------- the shared commit core (also used by 0195)
-- Locks in canonical order and revokes the affected users' open approvals. Returns the ids it locked.
CREATE FUNCTION ledger._iam_lock_affected(p_tenant_id uuid, p_user_ids uuid[], p_own_token uuid,
                                          OUT preview_ids uuid[], OUT token_ids uuid[])
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_own_preview uuid;
BEGIN
  SELECT x.preview_id INTO v_own_preview FROM ledger.approval_tokens x WHERE x.tenant_id = p_tenant_id AND x.id = p_own_token;
  -- rank 49: approval_previews, then rank 50: approval_tokens (the own token is locked here too, in id order)
  SELECT COALESCE(array_agg(id ORDER BY id), '{}') INTO preview_ids FROM (
    SELECT p.id FROM ledger.approval_previews p
     WHERE p.tenant_id = p_tenant_id AND p.status = 'PENDING' AND p.requested_by = ANY (p_user_ids)
       AND p.id IS DISTINCT FROM v_own_preview
     ORDER BY p.id FOR UPDATE) s;
  SELECT COALESCE(array_agg(id ORDER BY id), '{}') INTO token_ids FROM (
    SELECT x.id FROM ledger.approval_tokens x
     WHERE x.tenant_id = p_tenant_id
       AND (x.id = p_own_token
            OR (x.consumed_at IS NULL AND x.revoked_at IS NULL
                AND (x.approved_by = ANY (p_user_ids) OR x.requested_by = ANY (p_user_ids))))
     ORDER BY x.id FOR UPDATE) s;
  token_ids := array_remove(token_ids, p_own_token);
END;
$$;

CREATE FUNCTION ledger._iam_revoke_locked(p_tenant_id uuid, p_preview_ids uuid[], p_token_ids uuid[], p_reason text,
                                          OUT previews_revoked integer, OUT tokens_revoked integer)
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  UPDATE ledger.approval_previews p SET status = 'REVOKED'
   WHERE p.tenant_id = p_tenant_id AND p.id = ANY (p_preview_ids) AND p.status = 'PENDING';
  GET DIAGNOSTICS previews_revoked = ROW_COUNT;
  UPDATE ledger.approval_tokens x SET revoked_at = now(), revoked_reason = left(p_reason, 200)
   WHERE x.tenant_id = p_tenant_id AND x.id = ANY (p_token_ids) AND x.consumed_at IS NULL AND x.revoked_at IS NULL;
  GET DIAGNOSTICS tokens_revoked = ROW_COUNT;
END;
$$;

-- ---------------------------------------------------------------- commit (recipe step 5)
CREATE FUNCTION ledger.iam_commit_change_set(p_change_request_id uuid, p_approval_token_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c         ledger.request_context;
  q         ledger.iam_change_requests;
  r         ledger.tenant_roles;
  tk        ledger.approval_tokens;
  d         jsonb;
  v_users   uuid[];
  v_lock    record;
  v_set     uuid;
  v_role_id uuid;
  v_perms   text[];
  v_rev     record;
  v_keys    integer := 0;
  v_solo    boolean;
  v_appr    integer;
  v_mode    text;
  e         jsonb;
  l         ledger.user_scope_limits;
BEGIN
  c := ledger.l5_ctx();
  d := ledger.iam_evaluate_access(c.tenant_id, c.actor_user_id, 'iam.request_change');
  IF NOT COALESCE((d ->> 'allowed')::boolean, false) THEN
    RAISE EXCEPTION 'PERMISSION_DENIED: iam.request_change — %', d ->> 'detail' USING ERRCODE = 'L5403';
  END IF;
  -- rank 1: the tenant row serializes every IAM commit of the tenant
  PERFORM 1 FROM ledger.tenants t WHERE t.id = c.tenant_id FOR UPDATE;
  SELECT * INTO q FROM ledger.iam_change_requests x WHERE x.tenant_id = c.tenant_id AND x.id = p_change_request_id;
  IF q.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: IAM change request %', p_change_request_id USING ERRCODE = 'P0002';
  END IF;
  IF q.request_kind = 'ACCESS_REVIEW' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: an access review commits through iam_commit_access_review' USING ERRCODE = 'L5422';
  END IF;
  -- rank 2: the affected users (immutable request fields decide who they are)
  IF q.request_kind IN ('USER_ROLE_CHANGE','USER_SCOPE_CHANGE') THEN
    v_users := ARRAY[q.beneficiary_user_id];
  ELSIF q.request_kind IN ('ROLE_UPDATE','ROLE_PERMISSIONS_REPLACE') THEN
    SELECT COALESCE(array_agg(u.id ORDER BY u.id), '{}') INTO v_users FROM ledger.users u
     WHERE u.tenant_id = c.tenant_id AND u.tenant_role_id = q.target_role_id;
  ELSE
    v_users := '{}';
  END IF;
  PERFORM 1 FROM ledger.users u WHERE u.tenant_id = c.tenant_id AND u.id = ANY (v_users) ORDER BY u.id FOR UPDATE;
  -- rank 39: the role and the request
  IF q.target_role_id IS NOT NULL THEN
    PERFORM 1 FROM ledger.tenant_roles x WHERE x.tenant_id = c.tenant_id AND x.id = q.target_role_id FOR UPDATE;
  END IF;
  SELECT * INTO q FROM ledger.iam_change_requests x WHERE x.tenant_id = c.tenant_id AND x.id = p_change_request_id FOR UPDATE;
  IF q.status <> 'PENDING' THEN
    RAISE EXCEPTION 'IAM_REQUEST_CLOSED: change request % is %', q.id, q.status USING ERRCODE = 'L5409';
  END IF;
  -- rank 41: the affected users' scope rows; rank 44: their live API keys (both before previews 49 / tokens 50)
  PERFORM 1 FROM ledger.user_scope_limits x WHERE x.tenant_id = c.tenant_id AND x.user_id = ANY (v_users) ORDER BY x.id FOR UPDATE;
  PERFORM 1 FROM ledger.api_keys k WHERE k.tenant_id = c.tenant_id AND k.actor_user_id = ANY (v_users) AND k.revoked_at IS NULL
   ORDER BY k.id FOR UPDATE;
  -- rank 49 / 50: the affected open approvals (and the own token)
  SELECT * INTO v_lock FROM ledger._iam_lock_affected(c.tenant_id, v_users, p_approval_token_id);
  -- the human approval, BEFORE any change
  PERFORM ledger.require_human_approval('MANAGE_IAM', q.id, p_approval_token_id,
                                        ledger.jcs_sha256(ledger._iam_request_payload(c.tenant_id, q.id)));
  SELECT * INTO tk FROM ledger.approval_tokens x WHERE x.tenant_id = c.tenant_id AND x.id = p_approval_token_id;

  -- the change set of this transaction (its guard re-checks the token, the OWNER approver and self-elevation)
  v_role_id := CASE WHEN q.request_kind = 'ROLE_CREATE' THEN ledger.gen_uuid_v7() ELSE q.target_role_id END;
  v_set := ledger._iam_open_change_set(c.tenant_id, q.request_kind, v_role_id, q.beneficiary_user_id, p_approval_token_id,
                                       tk.payload_sha256, c.actor_user_id, q.id);

  -- API keys above the new role are revoked BEFORE the role changes (tg_api_keys_validate judges the current role)
  IF q.request_kind = 'USER_ROLE_CHANGE' THEN
    SELECT * INTO r FROM ledger.tenant_roles x WHERE x.tenant_id = c.tenant_id AND x.id = q.target_role_id;
    UPDATE ledger.api_keys k SET revoked_at = now()
     WHERE k.tenant_id = c.tenant_id AND k.actor_user_id = q.beneficiary_user_id AND k.revoked_at IS NULL
       AND NOT ledger._iam_key_tier_allowed(r.base_pg_tier, r.legacy_role_class, k.tier);
    GET DIAGNOSTICS v_keys = ROW_COUNT;
    UPDATE ledger.users u SET tenant_role_id = r.id, role = r.legacy_role_class   -- role written: the dual floor fires
     WHERE u.tenant_id = c.tenant_id AND u.id = q.beneficiary_user_id;
  ELSIF q.request_kind = 'ROLE_CREATE' THEN
    INSERT INTO ledger.tenant_roles (id, tenant_id, role_code, role_name, base_pg_tier, legacy_role_class, scope_branch_mode,
                                     scope_warehouse_mode, default_max_doc_agorot, default_max_payment_run_agorot,
                                     default_max_je_agorot, default_max_payments_daily_agorot, is_system_role, is_active)
    VALUES (v_role_id, c.tenant_id, q.spec ->> 'role_code', q.spec ->> 'role_name', q.spec ->> 'base_pg_tier',
            q.spec ->> 'legacy_role_class', COALESCE(q.spec ->> 'scope_branch_mode', 'RESTRICTED_LIST'),
            COALESCE(q.spec ->> 'scope_warehouse_mode', 'RESTRICTED_LIST'),
            COALESCE((q.spec ->> 'default_max_doc_agorot')::bigint, 0), COALESCE((q.spec ->> 'default_max_payment_run_agorot')::bigint, 0),
            COALESCE((q.spec ->> 'default_max_je_agorot')::bigint, 0), COALESCE((q.spec ->> 'default_max_payments_daily_agorot')::bigint, 0),
            false, true);
    IF q.spec ? 'permissions' THEN
      INSERT INTO ledger.tenant_role_permissions (tenant_id, tenant_role_id, permission_code, change_set_id, granted_by)
      SELECT c.tenant_id, v_role_id, p, v_set, tk.approved_by FROM unnest(ledger._iam_spec_permissions(q.spec)) p;
    END IF;
  ELSIF q.request_kind = 'ROLE_UPDATE' THEN
    UPDATE ledger.tenant_roles x SET
           role_name = COALESCE(q.spec ->> 'role_name', x.role_name),
           base_pg_tier = COALESCE(q.spec ->> 'base_pg_tier', x.base_pg_tier),
           scope_branch_mode = COALESCE(q.spec ->> 'scope_branch_mode', x.scope_branch_mode),
           scope_warehouse_mode = COALESCE(q.spec ->> 'scope_warehouse_mode', x.scope_warehouse_mode),
           default_max_doc_agorot = COALESCE((q.spec ->> 'default_max_doc_agorot')::bigint, x.default_max_doc_agorot),
           default_max_payment_run_agorot = COALESCE((q.spec ->> 'default_max_payment_run_agorot')::bigint, x.default_max_payment_run_agorot),
           default_max_je_agorot = COALESCE((q.spec ->> 'default_max_je_agorot')::bigint, x.default_max_je_agorot),
           default_max_payments_daily_agorot = COALESCE((q.spec ->> 'default_max_payments_daily_agorot')::bigint,
                                                        x.default_max_payments_daily_agorot),
           is_active = COALESCE((q.spec ->> 'is_active')::boolean, x.is_active)
     WHERE x.tenant_id = c.tenant_id AND x.id = q.target_role_id
    RETURNING * INTO r;
    UPDATE ledger.api_keys k SET revoked_at = now()
     WHERE k.tenant_id = c.tenant_id AND k.actor_user_id = ANY (v_users) AND k.revoked_at IS NULL
       AND NOT ledger._iam_key_tier_allowed(r.base_pg_tier, r.legacy_role_class, k.tier);
    GET DIAGNOSTICS v_keys = ROW_COUNT;
  ELSIF q.request_kind = 'ROLE_PERMISSIONS_REPLACE' THEN
    v_perms := ledger._iam_spec_permissions(q.spec);
    DELETE FROM ledger.tenant_role_permissions p
     WHERE p.tenant_id = c.tenant_id AND p.tenant_role_id = q.target_role_id AND NOT (p.permission_code = ANY (v_perms));
    INSERT INTO ledger.tenant_role_permissions (tenant_id, tenant_role_id, permission_code, change_set_id, granted_by)
    SELECT c.tenant_id, q.target_role_id, p, v_set, tk.approved_by FROM unnest(v_perms) p
     WHERE NOT EXISTS (SELECT 1 FROM ledger.tenant_role_permissions x
                        WHERE x.tenant_id = c.tenant_id AND x.tenant_role_id = q.target_role_id AND x.permission_code = p);
  ELSIF q.request_kind = 'USER_SCOPE_CHANGE' THEN
    FOR e IN SELECT x FROM jsonb_array_elements(COALESCE(q.spec -> 'end', '[]')) x LOOP
      UPDATE ledger.user_scope_limits x SET effective_to = COALESCE((e ->> 'effective_to')::date, CURRENT_DATE - 1)
       WHERE x.tenant_id = c.tenant_id AND x.user_id = q.beneficiary_user_id AND x.id = (e ->> 'id')::uuid;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'NOT_FOUND: scope limit % of this user', e ->> 'id' USING ERRCODE = 'P0002';
      END IF;
    END LOOP;
    FOR e IN SELECT x FROM jsonb_array_elements(COALESCE(q.spec -> 'add', '[]')) x LOOP
      l := jsonb_populate_record(NULL::ledger.user_scope_limits, e);
      INSERT INTO ledger.user_scope_limits (tenant_id, user_id, scope_kind, branch_id, warehouse_id, customer_id, supplier_id,
                                            max_amount_agorot, allowed_values, effective_from, effective_to, change_set_id,
                                            granted_by)
      VALUES (c.tenant_id, q.beneficiary_user_id, l.scope_kind, l.branch_id, l.warehouse_id, l.customer_id, l.supplier_id,
              l.max_amount_agorot, l.allowed_values, COALESCE(l.effective_from, CURRENT_DATE), l.effective_to, v_set,
              tk.approved_by);
    END LOOP;
  END IF;

  UPDATE ledger.tenants t SET iam_revision = t.iam_revision + 1 WHERE t.id = c.tenant_id;
  UPDATE ledger.iam_change_requests x SET status = 'COMMITTED', committed_at = now()
   WHERE x.tenant_id = c.tenant_id AND x.id = q.id;
  SELECT * INTO v_rev FROM ledger._iam_revoke_locked(c.tenant_id, v_lock.preview_ids, v_lock.token_ids,
                                                     format('IAM change set %s (%s)', v_set, q.request_kind));

  -- SOLO_OWNER -> DUAL only when a SECOND distinct identity holds an approver role (spec §1.1: never for CPA / OPERATOR)
  IF q.request_kind = 'USER_ROLE_CHANGE' AND r.legacy_role_class IN ('OWNER','BOOKKEEPER') THEN
    SELECT t.solo_owner_mode INTO v_solo FROM ledger.tenants t WHERE t.id = c.tenant_id;
    SELECT count(DISTINCT COALESCE(ledger._iam_global_identity(c.tenant_id, u.id)::text, u.id::text)) INTO v_appr
      FROM ledger.users u WHERE u.tenant_id = c.tenant_id AND u.is_active AND u.role IN ('OWNER','BOOKKEEPER');
    IF v_solo AND v_appr >= 2 THEN
      PERFORM ledger._iam_record_mode_transition(c.tenant_id, 'DUAL', 'SECOND_APPROVER_ACTIVATED', p_approval_token_id, NULL,
                                                 NULL, c.actor_user_id);
      v_mode := 'DUAL';
    END IF;
  END IF;

  RETURN jsonb_build_object('change_request_id', q.id::text, 'change_set_id', v_set::text, 'request_kind', q.request_kind,
                            'target_role_id', v_role_id::text, 'beneficiary_user_id', q.beneficiary_user_id::text,
                            'committed', true, 'approval_token_id', p_approval_token_id::text,
                            'iam_revision', (SELECT t.iam_revision FROM ledger.tenants t WHERE t.id = c.tenant_id),
                            'affected_user_ids', to_jsonb(v_users), 'previews_revoked', v_rev.previews_revoked,
                            'tokens_revoked', v_rev.tokens_revoked, 'api_keys_revoked', v_keys, 'tenant_mode', v_mode);
END;
$$;

-- ---------------------------------------------------------------- tenant mode transitions (guard-only seam)
-- SECOND_APPROVER_ACTIVATED flips tenants.solo_owner_mode true -> false (the direction Ring 3 allows).
-- DUAL -> SOLO_OWNER cannot set solo_owner_mode back to true: Ring 3 trg_r3_tenants_solo_owner (one-way) refuses it.
-- Until that trigger learns the offboarding / downgrade path (INTEGRATION NEEDED), the seam refuses those reasons.
CREATE FUNCTION ledger._iam_record_mode_transition(p_tenant_id uuid, p_to_mode text, p_reason text, p_approval_token_id uuid,
                                                   p_trigger_offboarding_id uuid, p_money_freeze_until timestamptz,
                                                   p_actor_user_id uuid)
RETURNS uuid
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_from text;
  v_id   uuid;
BEGIN
  IF p_reason IN ('LAST_SECOND_APPROVER_OFFBOARDED','OWNER_REQUESTED_DOWNGRADE') THEN
    RAISE EXCEPTION 'TENANT_MODE_DOWNGRADE_UNAVAILABLE: % needs solo_owner_mode false -> true, which the Ring 3 one-way trigger refuses',
      p_reason USING ERRCODE = 'L5409';
  END IF;
  SELECT CASE WHEN t.solo_owner_mode THEN 'SOLO_OWNER' ELSE 'DUAL' END INTO v_from
    FROM ledger.tenants t WHERE t.id = p_tenant_id FOR UPDATE;
  IF v_from IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: tenant %', p_tenant_id USING ERRCODE = 'P0002';
  END IF;
  INSERT INTO ledger.tenant_mode_transitions (tenant_id, from_mode, to_mode, transition_reason, trigger_offboarding_id,
                                              approval_token_id, money_freeze_until, actor_user_id)
  VALUES (p_tenant_id, v_from, p_to_mode, p_reason, p_trigger_offboarding_id, p_approval_token_id, p_money_freeze_until,
          p_actor_user_id)
  RETURNING id INTO v_id;
  IF p_to_mode = 'DUAL' THEN
    UPDATE ledger.tenants t SET solo_owner_mode = false WHERE t.id = p_tenant_id;
  END IF;
  RETURN v_id;
END;
$$;

-- ---------------------------------------------------------------- console reads (iam.read)
CREATE FUNCTION ledger._iam_require_read()
RETURNS ledger.request_context
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context;
  d jsonb;
BEGIN
  c := ledger.l5_ctx();
  d := ledger.iam_evaluate_access(c.tenant_id, c.actor_user_id, 'iam.read');
  IF NOT COALESCE((d ->> 'allowed')::boolean, false) THEN
    RAISE EXCEPTION 'PERMISSION_DENIED: iam.read — %', d ->> 'detail' USING ERRCODE = 'L5403';
  END IF;
  RETURN c;
END;
$$;

CREATE FUNCTION ledger.iam_list_roles()
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context;
BEGIN
  c := ledger._iam_require_read();
  RETURN jsonb_build_object('iam_revision', (SELECT t.iam_revision FROM ledger.tenants t WHERE t.id = c.tenant_id),
    'roles', COALESCE((SELECT jsonb_agg(ledger._iam_role_json(c.tenant_id, r.id)
                                        || jsonb_build_object('active_users', (SELECT count(*) FROM ledger.users u
                                             WHERE u.tenant_id = r.tenant_id AND u.tenant_role_id = r.id AND u.is_active))
                                        ORDER BY r.is_system_role DESC, r.role_code)
                         FROM ledger.tenant_roles r WHERE r.tenant_id = c.tenant_id), '[]'::jsonb));
END;
$$;

CREATE FUNCTION ledger.iam_list_change_requests(p_status text DEFAULT NULL, p_limit integer DEFAULT 50)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context;
BEGIN
  c := ledger._iam_require_read();
  RETURN jsonb_build_object('items', COALESCE((SELECT jsonb_agg(x ORDER BY x ->> 'created_at' DESC) FROM (
      SELECT to_jsonb(q) - 'tenant_id' || jsonb_build_object('change_set_id', s.id, 'applied_at', s.applied_at,
               'approval_token_id', s.approval_token_id) AS x
        FROM ledger.iam_change_requests q
        LEFT JOIN ledger.iam_change_sets s ON s.tenant_id = q.tenant_id AND s.change_request_id = q.id
       WHERE q.tenant_id = c.tenant_id AND (p_status IS NULL OR q.status = p_status)
       ORDER BY q.created_at DESC LIMIT LEAST(GREATEST(COALESCE(p_limit, 50), 1), 500)) z), '[]'::jsonb));
END;
$$;

CREATE FUNCTION ledger.iam_list_permission_catalog()
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  PERFORM ledger._iam_require_read();
  RETURN COALESCE((SELECT jsonb_agg(to_jsonb(p) ORDER BY p.permission_code) FROM ledger.permission_catalog p), '[]'::jsonb);
END;
$$;

CREATE FUNCTION ledger.iam_user_scope(p_user_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context;
  v jsonb;
BEGIN
  c := ledger._iam_require_read();
  v := ledger._iam_user_json(c.tenant_id, p_user_id);
  IF v IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: user %', p_user_id USING ERRCODE = 'P0002';
  END IF;
  RETURN v || jsonb_build_object('last_access_review_at',
                (SELECT u.last_access_review_at FROM ledger.users u WHERE u.tenant_id = c.tenant_id AND u.id = p_user_id));
END;
$$;

-- ---------------------------------------------------------------- ownership + grants
DO $$
DECLARE
  f regprocedure;
BEGIN
  FOREACH f IN ARRAY ARRAY[
      'ledger._iam_key_tier_allowed(text,text,text)'::regprocedure,
      'ledger._iam_role_json(uuid,uuid)'::regprocedure,
      'ledger._iam_user_json(uuid,uuid)'::regprocedure,
      'ledger._iam_request_payload(uuid,uuid)'::regprocedure,
      'ledger._iam_spec_permissions(jsonb)'::regprocedure,
      'ledger._iam_validate_spec(uuid,text,uuid,uuid,jsonb)'::regprocedure,
      'ledger.iam_preview_change_set(text,uuid,uuid,jsonb)'::regprocedure,
      'ledger._iam_lock_affected(uuid,uuid[],uuid)'::regprocedure,
      'ledger._iam_revoke_locked(uuid,uuid[],uuid[],text)'::regprocedure,
      'ledger.iam_commit_change_set(uuid,uuid)'::regprocedure,
      'ledger._iam_record_mode_transition(uuid,text,text,uuid,uuid,timestamptz,uuid)'::regprocedure,
      'ledger._iam_require_read()'::regprocedure,
      'ledger.iam_list_roles()'::regprocedure,
      'ledger.iam_list_change_requests(text,integer)'::regprocedure,
      'ledger.iam_list_permission_catalog()'::regprocedure,
      'ledger.iam_user_scope(uuid)'::regprocedure] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END $$;
GRANT EXECUTE ON FUNCTION ledger.iam_preview_change_set(text,uuid,uuid,jsonb) TO il_erp_preview;
GRANT EXECUTE ON FUNCTION ledger.iam_commit_change_set(uuid,uuid) TO il_erp_tier3_post;
GRANT EXECUTE ON FUNCTION ledger.iam_list_roles() TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;
GRANT EXECUTE ON FUNCTION ledger.iam_list_change_requests(text,integer)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;
GRANT EXECUTE ON FUNCTION ledger.iam_list_permission_catalog()
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;
GRANT EXECUTE ON FUNCTION ledger.iam_user_scope(uuid) TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;
