-- ============================================================================
-- 0820 — BH-91: the IAM preview refuses a spec text value that is longer than the column the commit writes it to.
--
-- Defect: POST /v1/previews/iam-change-set took ROLE_CREATE {role_code:'SYN_LN_X', role_name:<61 characters>} (and a
-- role_code of 31 characters, and ROLE_UPDATE {role_name:<61 characters>}) and answered 201. The owner minted the
-- approval token; POST /v1/iam/change-requests/{id}/commit failed with SQLSTATE 22001 (value too long for type
-- character varying(60) / (30)), which src/layer5/errors.ts did not map: 500 INTERNAL on every retry, and the approved
-- request could never be applied.
-- Rules: the round-4 rule of BH-68/69/70 (malformed or out-of-range input is a 4xx, never a 500); 0740: the preview is
-- what the owner approves, so it validates every spec field and the commit cannot fail on a malformed value.
--
-- Fix:
--   ledger._iam_spec_text_lengths(rel, obj, path) (new): for every key of the JSON object `obj` that names a bounded text
--     column of `rel` (varchar(n) / char(n), or an array of them), the text the commit writes (obj ->> key, whatever the
--     JSON type of the value; for an array column, each element) must have at most n characters (char_length: a
--     Hebrew letter is one character). Else L5422 VALIDATION_FAILED with the
--     field path and the limit. The limits are read from pg_attribute at call time, not written here, so a column
--     that is widened, narrowed or added later is checked as it is.
--   ledger._iam_validate_spec calls it for every table the commit writes a spec text into, under the same key name:
--     ROLE_CREATE / ROLE_UPDATE spec -> ledger.tenant_roles (role_code varchar(30), role_name varchar(60) today);
--     USER_SCOPE_CHANGE add[i]      -> ledger.user_scope_limits (no bounded text column today: scope_kind and
--                                      allowed_values are text).
--   Not through this helper: spec.permissions (tenant_role_permissions.permission_code) must name a row of
--   permission_catalog (_iam_spec_permissions), so it is never longer than the catalog code; spec.reason and the whole
--   spec live in iam_change_requests.spec (jsonb, unbounded); end[] writes only a date.
--   src/layer5/errors.ts maps 22001 to 422 VALIDATION_FAILED for every route as a safety net.
--
-- ledger._iam_validate_spec keeps its signature, owner il_erp_guard, ACL (il_erp_guard only, no PUBLIC), SECURITY
-- DEFINER, STABLE and search_path. Started from pg_get_functiondef on a DB migrated through 0770 (identical to 0740).
-- The new helper: SECURITY DEFINER, owner il_erp_guard, STABLE, pinned search_path, no PUBLIC execute; it reads only
-- the catalog (pg_attribute) and takes no lock.
-- ============================================================================

CREATE FUNCTION ledger._iam_spec_text_lengths(p_rel regclass, p_obj jsonb, p_path text)
 RETURNS void
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  a record;
  v jsonb;
BEGIN
  IF p_obj IS NULL OR jsonb_typeof(p_obj) <> 'object' THEN
    RETURN;
  END IF;
  FOR a IN
    SELECT at.attname::text AS col, at.atttypmod - 4 AS max_len,
           at.atttypid IN ('pg_catalog._varchar'::regtype, 'pg_catalog._bpchar'::regtype) AS is_array
      FROM pg_attribute at
     WHERE at.attrelid = p_rel AND at.attnum > 0 AND NOT at.attisdropped AND at.atttypmod > 4
       AND at.atttypid IN ('pg_catalog.varchar'::regtype, 'pg_catalog.bpchar'::regtype,
                           'pg_catalog._varchar'::regtype, 'pg_catalog._bpchar'::regtype)
       AND p_obj ? at.attname::text
     ORDER BY at.attnum
  LOOP
    v := p_obj -> a.col;
    -- a scalar column gets p_obj ->> col (the commit's text of ANY JSON value: a string, a number, an array, an object);
    -- an array column gets each element's text
    IF (NOT a.is_array AND jsonb_typeof(v) <> 'null' AND char_length(p_obj ->> a.col) > a.max_len)
       OR (a.is_array AND jsonb_typeof(v) = 'array'
           AND EXISTS (SELECT 1 FROM jsonb_array_elements(v) x
                        WHERE jsonb_typeof(x) <> 'null' AND char_length(x #>> '{}') > a.max_len)) THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: %.% is longer than % characters', p_path, a.col, a.max_len USING ERRCODE = 'L5422';
    END IF;
  END LOOP;
END;
$function$;

ALTER FUNCTION ledger._iam_spec_text_lengths(regclass,jsonb,text) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._iam_spec_text_lengths(regclass,jsonb,text) FROM PUBLIC;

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
