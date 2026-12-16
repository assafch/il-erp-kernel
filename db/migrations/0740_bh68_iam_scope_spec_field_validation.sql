-- ============================================================================
-- 0740 — BH-68: the IAM preview validates every field of each scope-limit row of a USER_SCOPE_CHANGE.
--
-- Defect: POST /v1/previews/iam-change-set (USER_SCOPE_CHANGE) took add[0] = {scope_kind:'MAX_DOC_AGOROT',
-- max_amount_agorot:1000, effective_from:'2026-02-30'} and answered 201. The owner minted the approval token, and
-- POST /v1/iam/change-requests/{id}/commit answered HTTP 500 (SQLSTATE 22008; 22007 for 'not-a-date'; the same for
-- effective_to and month 13). A non-numeric amount, a null scope_kind or a bad uuid also passed the preview and failed
-- only at the commit, with 422 details that named internal relations and columns.
-- Rules: the gateway error contract (src/layer5/errors.ts): malformed input is a 4xx, never a 500. The preview is what
-- the owner approves, so it refuses a change that cannot commit (0720 does this for an overlap).
--
-- Fix: ledger._iam_validate_spec (called only by ledger.iam_preview_change_set, before the request and the preview are
-- written) refuses, with L5422 VALIDATION_FAILED and the field path (spec.add[i].<field>, spec.end[i].<field>):
--   spec.add / spec.end   present but not a JSON array (jsonb_array_elements would raise an unmapped 22023);
--   add[i].scope_kind     missing, not a string, or not one of the kinds of user_scope_limits_scope_kind_check;
--   add[i].branch_id / warehouse_id / customer_id / supplier_id   present (not null) but not a uuid string;
--   add[i].max_amount_agorot   present (not null) but not a JSON integer in 0 .. 9223372036854775807;
--   add[i].allowed_values      present (not null) but not an array of strings or numbers (the commit stores them as text);
--   add[i].effective_from / effective_to   present (not null) but not a 'YYYY-MM-DD' string that is a real calendar
--                          date (pg_input_is_valid alone takes 'today', 'infinity' and 'epoch');
--   add[i].effective_to   before effective_from (before today when effective_from is absent: the commit's default);
--   end[i].id             not a uuid string, or not a scope limit of this user in this tenant;
--   end[i].effective_to   not a real calendar date; the resulting end (default: yesterday, as the commit writes it)
--                          before the limit's start; or later than the stored end of an ended limit (never extended).
-- Not checked here (the commit stays the final word, tests/layer6-b/rbac.test.ts #22 needs these previews to pass):
-- the discriminator combination of a row, the existence of a referenced branch / warehouse / customer / supplier, and an
-- overlap between two add[] items of one spec. src/layer5/errors.ts maps 22007 / 22008 to 422 as a safety net.
--
-- ledger._iam_validate_spec keeps its signature, owner il_erp_guard, ACL (il_erp_guard only, no PUBLIC), SECURITY
-- DEFINER, STABLE and search_path. Started from pg_get_functiondef on a DB migrated through 0720. It only reads (one
-- tenant-scoped read of user_scope_limits for end[] ids; no lock).
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger._iam_validate_spec(p_tenant_id uuid, p_kind text, p_target_role_id uuid, p_beneficiary uuid, p_spec jsonb)
 RETURNS void
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  r       ledger.tenant_roles;
  u       ledger.users;
  v_keys  text[];
  v_allow text[];
  v_bad   text;
  e       jsonb;
  -- 0740 (BH-68)
  v_i     bigint;
  v_k     text;
  v_from  date;
  v_to    date;
  v_lim   ledger.user_scope_limits;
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
  -- 0740 (BH-68): add / end are JSON arrays when present (a JSON null or object would reach jsonb_array_elements)
  FOREACH v_k IN ARRAY ARRAY['add','end'] LOOP
    IF p_spec ? v_k AND jsonb_typeof(p_spec -> v_k) <> 'array' THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: spec.% must be an array', v_k USING ERRCODE = 'L5422';
    END IF;
  END LOOP;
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

  -- 0740 (BH-68): every field of each add[] row, so the commit's INSERT cannot fail on a malformed value
  FOR e, v_i IN SELECT x, n - 1 FROM jsonb_array_elements(COALESCE(p_spec -> 'add', '[]')) WITH ORDINALITY t(x, n) LOOP
    IF jsonb_typeof(e -> 'scope_kind') IS DISTINCT FROM 'string'
       OR NOT (e ->> 'scope_kind' = ANY (ARRAY['BRANCH','WAREHOUSE','COUNTERPARTY_CUSTOMER','COUNTERPARTY_SUPPLIER',
               'MAX_DOC_AGOROT','MAX_PAYMENT_RUN_AGOROT','MAX_JE_AGOROT','MAX_PAYMENTS_DAILY_AGOROT',
               'MAX_PAYMENTS_PER_COUNTERPARTY_30D_AGOROT','ALLOWED_DOC_TYPES'])) THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: spec.add[%].scope_kind must be one of BRANCH, WAREHOUSE, COUNTERPARTY_CUSTOMER, COUNTERPARTY_SUPPLIER, MAX_DOC_AGOROT, MAX_PAYMENT_RUN_AGOROT, MAX_JE_AGOROT, MAX_PAYMENTS_DAILY_AGOROT, MAX_PAYMENTS_PER_COUNTERPARTY_30D_AGOROT, ALLOWED_DOC_TYPES', v_i
        USING ERRCODE = 'L5422';
    END IF;
    FOREACH v_k IN ARRAY ARRAY['branch_id','warehouse_id','customer_id','supplier_id'] LOOP
      IF jsonb_typeof(e -> v_k) IS DISTINCT FROM 'null' AND e ? v_k
         AND (jsonb_typeof(e -> v_k) <> 'string' OR NOT pg_input_is_valid(e ->> v_k, 'uuid')) THEN
        RAISE EXCEPTION 'VALIDATION_FAILED: spec.add[%].% must be a uuid', v_i, v_k USING ERRCODE = 'L5422';
      END IF;
    END LOOP;
    IF e ? 'max_amount_agorot' AND jsonb_typeof(e -> 'max_amount_agorot') <> 'null'
       AND (CASE WHEN jsonb_typeof(e -> 'max_amount_agorot') <> 'number' OR (e ->> 'max_amount_agorot') !~ '^[0-9]{1,19}$'
                 THEN true
                 ELSE (e ->> 'max_amount_agorot')::numeric > 9223372036854775807 END) THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: spec.add[%].max_amount_agorot must be a whole number of agorot from 0 to 9223372036854775807', v_i
        USING ERRCODE = 'L5422';
    END IF;
    IF e ? 'allowed_values' AND jsonb_typeof(e -> 'allowed_values') <> 'null'
       AND (jsonb_typeof(e -> 'allowed_values') <> 'array'
            OR EXISTS (SELECT 1 FROM jsonb_array_elements(e -> 'allowed_values') a WHERE jsonb_typeof(a) NOT IN ('string','number'))) THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: spec.add[%].allowed_values must be an array of codes (strings or numbers)', v_i USING ERRCODE = 'L5422';
    END IF;
    FOREACH v_k IN ARRAY ARRAY['effective_from','effective_to'] LOOP
      IF e ? v_k AND jsonb_typeof(e -> v_k) <> 'null'
         AND (jsonb_typeof(e -> v_k) <> 'string' OR (e ->> v_k) !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$'
              OR NOT pg_input_is_valid(e ->> v_k, 'date')) THEN
        RAISE EXCEPTION 'VALIDATION_FAILED: spec.add[%].% must be a real calendar date (YYYY-MM-DD)', v_i, v_k
          USING ERRCODE = 'L5422';
      END IF;
    END LOOP;
    v_from := COALESCE((e ->> 'effective_from')::date, CURRENT_DATE);
    v_to   := (e ->> 'effective_to')::date;
    IF v_to < v_from THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: spec.add[%].effective_to % is before effective_from % (today when effective_from is absent)',
        v_i, v_to, v_from USING ERRCODE = 'L5422';
    END IF;
  END LOOP;

  -- 0740 (BH-68): every end[] row names a limit of this user, and its new end is a valid end for that limit
  FOR e, v_i IN SELECT x, n - 1 FROM jsonb_array_elements(COALESCE(p_spec -> 'end', '[]')) WITH ORDINALITY t(x, n) LOOP
    IF jsonb_typeof(e -> 'id') <> 'string' OR NOT pg_input_is_valid(e ->> 'id', 'uuid') THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: spec.end[%].id must be a uuid', v_i USING ERRCODE = 'L5422';
    END IF;
    IF e ? 'effective_to' AND jsonb_typeof(e -> 'effective_to') <> 'null'
       AND (jsonb_typeof(e -> 'effective_to') <> 'string' OR (e ->> 'effective_to') !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$'
            OR NOT pg_input_is_valid(e ->> 'effective_to', 'date')) THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: spec.end[%].effective_to must be a real calendar date (YYYY-MM-DD)', v_i
        USING ERRCODE = 'L5422';
    END IF;
    SELECT * INTO v_lim FROM ledger.user_scope_limits x
     WHERE x.tenant_id = p_tenant_id AND x.user_id = p_beneficiary AND x.id = (e ->> 'id')::uuid;
    IF v_lim.id IS NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: spec.end[%].id is not a scope limit of this user', v_i USING ERRCODE = 'L5422';
    END IF;
    v_to := COALESCE((e ->> 'effective_to')::date, CURRENT_DATE - 1);   -- the end the commit writes
    IF v_to < v_lim.effective_from THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: spec.end[%].effective_to % is before the start % of the limit (the default end is yesterday)',
        v_i, v_to, v_lim.effective_from USING ERRCODE = 'L5422';
    END IF;
    IF v_lim.effective_to IS NOT NULL AND v_to > v_lim.effective_to THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: spec.end[%] would extend a limit that already ended on % (an ended limit is never extended)',
        v_i, v_lim.effective_to USING ERRCODE = 'L5422';
    END IF;
  END LOOP;
END;
$function$;

-- CREATE OR REPLACE keeps the owner and the ACL; restate them so a rebuilt DB matches.
ALTER FUNCTION ledger._iam_validate_spec(uuid,text,uuid,uuid,jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._iam_validate_spec(uuid,text,uuid,uuid,jsonb) FROM PUBLIC;
