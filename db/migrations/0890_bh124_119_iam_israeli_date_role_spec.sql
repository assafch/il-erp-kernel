-- ============================================================================
-- 0890 — BH-124: the IAM change-set functions use the Israeli date, not the session date.
--        BH-119 (part 2): the IAM preview refuses a ROLE_CREATE / ROLE_UPDATE spec value that the commit would refuse.
--
-- BH-124 defect: ledger._iam_validate_spec, ledger.iam_preview_change_set, ledger.iam_commit_change_set and
-- ledger._iam_user_json used CURRENT_DATE, and the column default of ledger.user_scope_limits.effective_from was
-- CURRENT_DATE: the date of the session time zone. ledger.iam_evaluate_access reads the limits with the Israeli date
-- ((now() AT TIME ZONE 'Asia/Jerusalem')::date). The kernel does not pin the session time zone (the server default is
-- deployment config). When the session date was one day ahead of the Israeli date, a new limit (JE cap, document cap,
-- warehouse scope) started "tomorrow" in Israeli terms and was ignored until midnight: an over-limit entry posted with
-- no owner approval. When the session date was one day behind (UTC after Israeli midnight), the default end of an
-- end[] item (yesterday) was two Israeli days back and a limit that started yesterday could not be ended.
-- Rule: research/05-schema/06-iam-cybersecurity-privacy-spec.md section 3 and C-25; every statutory date of the kernel
-- is an Israeli date (BH-12).
-- Fix: every CURRENT_DATE in the four functions is (now() AT TIME ZONE 'Asia/Jerusalem')::date (the expression that
-- iam_evaluate_access already uses), and so is the column default of user_scope_limits.effective_from. The expression is
-- written inline, not through a helper function: a column default runs with the rights of the inserting role, and an
-- inline expression needs no EXECUTE grant.
--
-- BH-119 defect: POST /v1/previews/iam-change-set with ROLE_CREATE {base_pg_tier:'NOPE'} (or a role_code that breaks
-- the pattern, a blank role_name, a bad scope mode, a non-numeric default_max_*) answered 201. The owner minted the
-- approval and the commit failed on a tenant_roles CHECK (or a cast) with the raw pg text in the 422 detail. Class of
-- BH-68 / BH-91: the preview is what the owner approves, so it refuses a spec that cannot commit.
-- Fix: ledger._iam_spec_role_fields(spec, kind) (new) checks every tenant_roles field the commit writes from the spec,
-- against the same rules as the table CHECKs and the commit's casts:
--   role_code         string, ^[A-Z][A-Z0-9_]{1,29}$                     (tenant_roles_role_code_check)
--   role_name         string, not blank                                  (tenant_roles_role_name_check)
--   base_pg_tier      TIER1_READ | TIER2_DRAFT | TIER2_ISSUE | TIER3_POST | CPA_AUDITOR (tenant_roles_base_pg_tier_check)
--   legacy_role_class string (the class list is checked by _iam_validate_spec as before)
--   scope_branch_mode, scope_warehouse_mode  ALL | RESTRICTED_LIST       (the two mode CHECKs)
--   default_max_doc_agorot, default_max_payment_run_agorot, default_max_je_agorot, default_max_payments_daily_agorot
--                     a whole JSON number from 0 to 9223372036854775807  (the ::bigint casts and the >= 0 CHECKs)
--   is_active         a JSON boolean                                     (the ::boolean cast; ROLE_UPDATE only)
-- A JSON null in an optional field keeps its present meaning (the commit's COALESCE). L5422 VALIDATION_FAILED with
-- the field path. _iam_validate_spec calls it for ROLE_CREATE and ROLE_UPDATE.
--
-- Function ownership (bug hunt round 6, task 5): these IAM functions are task 5's. Each function is replaced here once.
-- Every replaced function keeps its signature, owner il_erp_guard, ACL, SECURITY DEFINER, volatility and search_path:
-- started from pg_get_functiondef on a DB migrated through 0831; only the date expression and (for _iam_validate_spec)
-- the call of the new helper changed. The new helper: SECURITY DEFINER, owner il_erp_guard, IMMUTABLE, pinned
-- search_path, no PUBLIC execute.
-- ============================================================================

CREATE FUNCTION ledger._iam_spec_role_fields(p_spec jsonb, p_kind text)
 RETURNS void
 LANGUAGE plpgsql
 IMMUTABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v_k text;
BEGIN
  -- text fields: a JSON string when present (a JSON null keeps the present value on ROLE_UPDATE)
  FOREACH v_k IN ARRAY ARRAY['role_code','role_name','base_pg_tier','legacy_role_class','scope_branch_mode','scope_warehouse_mode'] LOOP
    IF p_spec ? v_k AND jsonb_typeof(p_spec -> v_k) <> 'null' AND jsonb_typeof(p_spec -> v_k) <> 'string' THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: spec.% must be a string', v_k USING ERRCODE = 'L5422';
    END IF;
  END LOOP;
  IF p_kind = 'ROLE_CREATE' AND (p_spec ->> 'role_code') !~ '^[A-Z][A-Z0-9_]{1,29}$' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: spec.role_code must be 2 to 30 characters: an upper-case letter, then upper-case letters, digits or _'
      USING ERRCODE = 'L5422';
  END IF;
  IF p_spec ->> 'role_name' IS NOT NULL AND btrim(p_spec ->> 'role_name') = '' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: spec.role_name must not be blank' USING ERRCODE = 'L5422';
  END IF;
  IF p_spec ->> 'base_pg_tier' IS NOT NULL
     AND (p_spec ->> 'base_pg_tier') NOT IN ('TIER1_READ','TIER2_DRAFT','TIER2_ISSUE','TIER3_POST','CPA_AUDITOR') THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: spec.base_pg_tier must be TIER1_READ, TIER2_DRAFT, TIER2_ISSUE, TIER3_POST or CPA_AUDITOR'
      USING ERRCODE = 'L5422';
  END IF;
  FOREACH v_k IN ARRAY ARRAY['scope_branch_mode','scope_warehouse_mode'] LOOP
    IF p_spec ->> v_k IS NOT NULL AND (p_spec ->> v_k) NOT IN ('ALL','RESTRICTED_LIST') THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: spec.% must be ALL or RESTRICTED_LIST', v_k USING ERRCODE = 'L5422';
    END IF;
  END LOOP;
  FOREACH v_k IN ARRAY ARRAY['default_max_doc_agorot','default_max_payment_run_agorot','default_max_je_agorot',
                             'default_max_payments_daily_agorot'] LOOP
    IF p_spec ? v_k AND jsonb_typeof(p_spec -> v_k) <> 'null'
       AND (CASE WHEN jsonb_typeof(p_spec -> v_k) <> 'number' OR (p_spec ->> v_k) !~ '^[0-9]{1,19}$' THEN true
                 ELSE (p_spec ->> v_k)::numeric > 9223372036854775807 END) THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: spec.% must be a whole number of agorot from 0 to 9223372036854775807', v_k
        USING ERRCODE = 'L5422';
    END IF;
  END LOOP;
  IF p_spec ? 'is_active' AND jsonb_typeof(p_spec -> 'is_active') NOT IN ('null','boolean') THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: spec.is_active must be true or false' USING ERRCODE = 'L5422';
  END IF;
END;
$function$;

ALTER FUNCTION ledger._iam_spec_role_fields(jsonb,text) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._iam_spec_role_fields(jsonb,text) FROM PUBLIC;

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
    -- 0820 (BH-91): every text field fits its tenant_roles column (role_code, role_name: the commit's INSERT)
    PERFORM ledger._iam_spec_text_lengths('ledger.tenant_roles'::regclass, p_spec, 'spec');
    -- 0890 (BH-119): every tenant_roles field meets the table CHECKs and the commit's casts
    PERFORM ledger._iam_spec_role_fields(p_spec, p_kind);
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
    -- 0820 (BH-91): every text field fits its tenant_roles column (role_name: the commit's UPDATE)
    IF p_kind = 'ROLE_UPDATE' THEN
      PERFORM ledger._iam_spec_text_lengths('ledger.tenant_roles'::regclass, p_spec, 'spec');
      -- 0890 (BH-119): every tenant_roles field meets the table CHECKs and the commit's casts
      PERFORM ledger._iam_spec_role_fields(p_spec, p_kind);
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
    -- 0820 (BH-91): every text field of the row fits its user_scope_limits column (the commit's INSERT)
    PERFORM ledger._iam_spec_text_lengths('ledger.user_scope_limits'::regclass, e, format('spec.add[%s]', v_i));
    v_from := COALESCE((e ->> 'effective_from')::date, (now() AT TIME ZONE 'Asia/Jerusalem')::date);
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
    v_to := COALESCE((e ->> 'effective_to')::date, (now() AT TIME ZONE 'Asia/Jerusalem')::date - 1);   -- the end the commit writes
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

CREATE OR REPLACE FUNCTION ledger.iam_preview_change_set(p_request_kind text, p_target_role_id uuid, p_beneficiary_user_id uuid, p_spec jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c    ledger.request_context;
  d    jsonb;
  v_id uuid;
  e    jsonb;
  v_hit uuid;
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
  -- BH-56: an add[] item that overlaps a stored limit of the same user and kind (after this spec's end[] items)
  IF p_request_kind = 'USER_SCOPE_CHANGE'
     AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(COALESCE(p_spec -> 'end', '[]')) x
                      WHERE NOT pg_input_is_valid(x ->> 'id', 'uuid')
                         OR (x ->> 'effective_to' IS NOT NULL AND NOT pg_input_is_valid(x ->> 'effective_to', 'date'))) THEN
    FOR e IN SELECT x FROM jsonb_array_elements(COALESCE(p_spec -> 'add', '[]')) x LOOP
      CONTINUE WHEN e ->> 'scope_kind' IS NULL OR NOT (e ->> 'scope_kind' LIKE 'MAX_%' OR e ->> 'scope_kind' = 'ALLOWED_DOC_TYPES');
      CONTINUE WHEN (e ->> 'effective_from' IS NOT NULL AND NOT pg_input_is_valid(e ->> 'effective_from', 'date'))
                 OR (e ->> 'effective_to' IS NOT NULL AND NOT pg_input_is_valid(e ->> 'effective_to', 'date'));
      CONTINUE WHEN (e ->> 'effective_to')::date < COALESCE((e ->> 'effective_from')::date, (now() AT TIME ZONE 'Asia/Jerusalem')::date);
      SELECT s.id INTO v_hit
        FROM (SELECT x.id, x.effective_from,
                     CASE WHEN en.item IS NULL THEN x.effective_to
                          ELSE COALESCE((en.item ->> 'effective_to')::date, (now() AT TIME ZONE 'Asia/Jerusalem')::date - 1) END AS effective_to
                FROM ledger.user_scope_limits x
                LEFT JOIN LATERAL (SELECT y AS item FROM jsonb_array_elements(COALESCE(p_spec -> 'end', '[]')) y
                                    WHERE (y ->> 'id')::uuid = x.id LIMIT 1) en ON true
               WHERE x.tenant_id = c.tenant_id AND x.user_id = p_beneficiary_user_id AND x.scope_kind = e ->> 'scope_kind') s
       WHERE s.effective_from <= COALESCE((e ->> 'effective_to')::date, 'infinity'::date)
         AND COALESCE((e ->> 'effective_from')::date, (now() AT TIME ZONE 'Asia/Jerusalem')::date) <= COALESCE(s.effective_to, 'infinity'::date)
       ORDER BY s.id
       LIMIT 1;
      IF v_hit IS NOT NULL THEN
        RAISE EXCEPTION 'IAM_SCOPE_LIMIT_OVERLAP: the new % limit overlaps scope limit % of this user; end it in end[] first',
          e ->> 'scope_kind', v_hit USING ERRCODE = 'L5422';
      END IF;
    END LOOP;
  END IF;
  INSERT INTO ledger.iam_change_requests (tenant_id, request_kind, target_role_id, beneficiary_user_id, spec, base_iam_revision,
                                          created_by)
  SELECT c.tenant_id, p_request_kind, p_target_role_id, p_beneficiary_user_id, p_spec, t.iam_revision, c.actor_user_id
    FROM ledger.tenants t WHERE t.id = c.tenant_id
  RETURNING id INTO v_id;
  RETURN jsonb_build_object('change_request_id', v_id::text)
      || ledger.approval_preview_open('MANAGE_IAM', v_id, ledger._iam_request_payload(c.tenant_id, v_id));
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.iam_commit_change_set(p_change_request_id uuid, p_approval_token_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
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
      UPDATE ledger.user_scope_limits x SET effective_to = COALESCE((e ->> 'effective_to')::date, (now() AT TIME ZONE 'Asia/Jerusalem')::date - 1)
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
              l.max_amount_agorot, l.allowed_values, COALESCE(l.effective_from, (now() AT TIME ZONE 'Asia/Jerusalem')::date), l.effective_to, v_set,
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
$function$;

CREATE OR REPLACE FUNCTION ledger._iam_user_json(p_tenant_id uuid, p_user_id uuid)
 RETURNS jsonb
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
  SELECT jsonb_build_object('id', u.id, 'username', u.username, 'role', u.role, 'tenant_role_id', u.tenant_role_id,
           'role_code', r.role_code, 'is_active', u.is_active, 'is_system', u.is_system, 'access_valid_until', u.access_valid_until,
           'revision', u.revision,
           'scope_limits', COALESCE((SELECT jsonb_agg(to_jsonb(l) - 'tenant_id' - 'created_at' ORDER BY l.id)
                                       FROM ledger.user_scope_limits l
                                      WHERE l.tenant_id = u.tenant_id AND l.user_id = u.id
                                        AND (l.effective_to IS NULL OR l.effective_to >= (now() AT TIME ZONE 'Asia/Jerusalem')::date)), '[]'::jsonb))
    FROM ledger.users u LEFT JOIN ledger.tenant_roles r ON r.tenant_id = u.tenant_id AND r.id = u.tenant_role_id
   WHERE u.tenant_id = p_tenant_id AND u.id = p_user_id
$function$;

-- BH-124: a scope limit inserted without effective_from starts on the Israeli date (iam_evaluate_access reads it so)
ALTER TABLE ledger.user_scope_limits ALTER COLUMN effective_from SET DEFAULT ((now() AT TIME ZONE 'Asia/Jerusalem')::date);
