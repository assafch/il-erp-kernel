-- ============================================================================
-- 1001 — OQ-46, OQ-59 & OQ-54:
--   1. OQ-54: Defer the 6 payroll payable roles from PACK_FINANCE_OPS seal
--      (required only when a payroll entry is actually posted).
--   2. OQ-46 & OQ-59: Allow post-seal assignment of missing system_role accounts
--      and prospective reassignment of existing system_role accounts via
--      ledger.manage_account_system_role_post_seal(), guarded by OWNER approval
--      token + full audit log (historical journal entries stay immutable).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------------------- 1. OQ-54: PACK_FINANCE_OPS seal roles
CREATE OR REPLACE FUNCTION ledger._seal_required_roles(p_tenant_id uuid)
 RETURNS TABLE(system_role text, needed_by text)
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
  WITH packs AS (
    SELECT p.pack_code, p.inventory_gl_mode
      FROM ledger.tenant_enabled_packs p
     WHERE p.tenant_id = p_tenant_id AND p.disabled_at IS NULL
  ), bonded AS (
    SELECT EXISTS (SELECT 1 FROM ledger.warehouses w
                    WHERE w.tenant_id = p_tenant_id AND w.valuation_pool = 'BONDED' AND w.is_active) AS has
  ), req (ord, pack_code, mode, role, bonded_only) AS (VALUES
    (1,  'PACK_INVENTORY_COMMERCE', 'PERPETUAL', 'INVENTORY_NON_BONDED',       false),
    (2,  'PACK_INVENTORY_COMMERCE', 'PERPETUAL', 'COGS_DEFAULT',               false),
    (3,  'PACK_INVENTORY_COMMERCE', 'PERPETUAL', 'GRNI_CLEARING',              false),
    (4,  'PACK_INVENTORY_COMMERCE', 'PERPETUAL', 'INVENTORY_SHRINKAGE_ADJ',    false),
    (5,  'PACK_INVENTORY_COMMERCE', 'PERPETUAL', 'INVENTORY_NRV_WRITEDOWN',    false),
    (6,  'PACK_INVENTORY_COMMERCE', 'PERPETUAL', 'FX_DIFF',                    false),
    (7,  'PACK_INVENTORY_COMMERCE', 'PERPETUAL', 'INVENTORY_BONDED',           true),
    (11, 'PACK_INVENTORY_COMMERCE', 'PERIODIC',  'INVENTORY_NON_BONDED',       false),
    (12, 'PACK_INVENTORY_COMMERCE', 'PERIODIC',  'GRNI_CLEARING',              false),
    (13, 'PACK_INVENTORY_COMMERCE', 'PERIODIC',  'INVENTORY_CHANGE_PERIODIC',  false),
    (21, 'PACK_IMPORT_LANDED_COST', NULL,        'CUSTOMS_AUTHORITY_PAYABLE',  false),
    (22, 'PACK_IMPORT_LANDED_COST', NULL,        'LANDED_COST_ACCRUAL',        false),
    (23, 'PACK_IMPORT_LANDED_COST', NULL,        'VAT_INPUT_IMPORT_OTHER',     false),
    (24, 'PACK_IMPORT_LANDED_COST', NULL,        'VAT_INPUT_IMPORT_EQUIPMENT', false),
    (25, 'PACK_IMPORT_LANDED_COST', NULL,        'PURCHASE_PRICE_VARIANCE',    false),
    (26, 'PACK_IMPORT_LANDED_COST', NULL,        'INVENTORY_NON_BONDED',       false),
    (27, 'PACK_IMPORT_LANDED_COST', NULL,        'COGS_DEFAULT',               false),
    (28, 'PACK_IMPORT_LANDED_COST', NULL,        'INVENTORY_SHRINKAGE_ADJ',    false),
    (29, 'PACK_IMPORT_LANDED_COST', NULL,        'INVENTORY_BONDED',           true),
    (31, 'PACK_FIXED_ASSETS',       NULL,        'ASSET_DISPOSAL_CLEARING',    false),
    -- OQ-54 (2026-12-14): the 6 payroll payable roles are required only when posting payroll, not at Finance Ops seal
    (47, 'PACK_FINANCE_OPS',        NULL,        'FX_DIFF',                    false)
  )
  SELECT q.role, q.pack_code || COALESCE(' ' || q.mode, '')
    FROM req q
    JOIN packs p ON p.pack_code = q.pack_code AND (q.mode IS NULL OR p.inventory_gl_mode = q.mode)
   CROSS JOIN bonded b
   WHERE NOT q.bonded_only OR b.has
   ORDER BY q.ord
$function$;
ALTER FUNCTION ledger._seal_required_roles(p_tenant_id uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._seal_required_roles(p_tenant_id uuid) FROM PUBLIC;

-- ---------------------------------------------------------------------------- 2. OQ-46 & OQ-59: approval action + resolver
DO $$
DECLARE
  v_def  text;
  v_vals text[];
  v_old  text[];
BEGIN
  SELECT pg_get_constraintdef(oid) INTO v_def FROM pg_constraint
   WHERE conrelid = 'ledger.approval_tokens'::regclass AND conname = 'approval_tokens_action_type_check';
  IF v_def ~ '''\{[A-Z0-9_,]+\}''' THEN
    v_vals := string_to_array((regexp_match(v_def, '''\{([A-Z0-9_,]+)\}'''))[1], ',');
  ELSE
    SELECT array_agg(m[1] ORDER BY ord) INTO v_vals
      FROM regexp_matches(v_def, '''([A-Z0-9_]+)''', 'g') WITH ORDINALITY AS x(m, ord);
  END IF;
  v_old := v_vals;
  IF NOT ('MANAGE_ACCOUNT_SYSTEM_ROLE' = ANY (v_vals)) THEN
    v_vals := array_append(v_vals, 'MANAGE_ACCOUNT_SYSTEM_ROLE');
  END IF;
  IF NOT (v_old <@ v_vals) THEN
    RAISE EXCEPTION '1001: rebuilt action list would drop values';
  END IF;
  ALTER TABLE ledger.approval_tokens DROP CONSTRAINT approval_tokens_action_type_check;
  EXECUTE format('ALTER TABLE ledger.approval_tokens ADD CONSTRAINT approval_tokens_action_type_check CHECK (action_type = ANY (%L::text[]))',
                 v_vals);
END
$$;

CREATE OR REPLACE FUNCTION ledger.resolve_gl_account_role_target(
  p_tenant_id uuid,
  p_target_id uuid,
  OUT target_revision bigint,
  OUT created_by uuid
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM ledger.gl_accounts a WHERE a.tenant_id = p_tenant_id AND a.id = p_target_id) THEN
    RAISE EXCEPTION 'NOT_FOUND: gl account %', p_target_id USING ERRCODE = 'P0002';
  END IF;
  target_revision := 0;
  created_by := NULL;
END;
$$;
ALTER FUNCTION ledger.resolve_gl_account_role_target(uuid, uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.resolve_gl_account_role_target(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.resolve_gl_account_role_target(uuid, uuid) TO il_erp_guard;

INSERT INTO ledger.approval_action_registry (action_type, resolver, console_only, allowed_approver_roles, registered_in_migration)
VALUES ('MANAGE_ACCOUNT_SYSTEM_ROLE', 'ledger.resolve_gl_account_role_target(uuid,uuid)', true, '{OWNER}',
        '1001_oq46_oq59_oq54_post_seal_roles_and_payroll_defer.sql')
ON CONFLICT (action_type) DO NOTHING;

UPDATE ledger.permission_catalog
   SET approves_action_types = array_append(approves_action_types, 'MANAGE_ACCOUNT_SYSTEM_ROLE')
 WHERE permission_code = 'ledger.migration_seal'
   AND NOT ('MANAGE_ACCOUNT_SYSTEM_ROLE' = ANY (approves_action_types));

-- ---------------------------------------------------------------------------- 3. OQ-46 & OQ-59: post-seal guarded writer
CREATE OR REPLACE FUNCTION ledger.manage_account_system_role_post_seal(
  p_tenant_id uuid,
  p_account_id uuid,
  p_system_role text,
  p_approval_token_id uuid
)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant uuid := ledger.current_tenant_id();
  v_actor      uuid;
  a            ledger.gl_accounts;
  v_prev       ledger.gl_accounts;
  v_pair       ledger.gl_accounts;
  v_pair_role  text;
  v_needs      text;
BEGIN
  PERFORM ledger.l6_guard_irreversible('MANAGE_ACCOUNT_SYSTEM_ROLE', 'ledger.migration_seal');
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  v_actor := ledger._r3_actor(p_tenant_id);

  IF p_system_role IS NULL OR NOT EXISTS (SELECT 1 FROM ledger._system_role_rules() r WHERE r.system_role = p_system_role) THEN
    RAISE EXCEPTION 'SYSTEM_ROLE_NOT_ASSIGNABLE: % is not a valid system role', p_system_role USING ERRCODE = '22023';
  END IF;

  SELECT * INTO a FROM ledger.gl_accounts x WHERE x.tenant_id = p_tenant_id AND x.id = p_account_id FOR UPDATE;
  IF a.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: gl account %', p_account_id USING ERRCODE = 'P0002';
  END IF;
  IF a.system_role IS NOT NULL AND a.system_role <> p_system_role THEN
    RAISE EXCEPTION 'SYSTEM_ROLE_ALREADY_SET: account % holds %', a.account_no, a.system_role USING ERRCODE = '23505';
  END IF;
  IF NOT a.is_active THEN
    RAISE EXCEPTION 'ACCOUNT_INACTIVE: account % is inactive', a.account_no USING ERRCODE = '22023';
  END IF;

  v_pair_role := CASE p_system_role WHEN 'VAT_INPUT_EQUIPMENT' THEN 'VAT_INPUT_OTHER'
                                    WHEN 'VAT_INPUT_IMPORT_EQUIPMENT' THEN 'VAT_INPUT_IMPORT_OTHER' END;
  IF v_pair_role IS NOT NULL THEN
    SELECT * INTO v_pair FROM ledger.gl_accounts x
     WHERE x.tenant_id = p_tenant_id AND x.system_role = v_pair_role ORDER BY x.id LIMIT 1;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger._system_role_rules() r
                  WHERE r.system_role = p_system_role
                    AND r.account_class = a.account_class AND r.normal_side = a.normal_side AND a.subledger_kind = ANY (r.subledger_kinds))
     OR (v_pair.id IS NOT NULL AND (a.account_class, a.normal_side) <> (v_pair.account_class, v_pair.normal_side)) THEN
    SELECT string_agg(r.account_class || '/' || r.normal_side || '/' || array_to_string(r.subledger_kinds, '|'), ' or ' ORDER BY r.account_class, r.normal_side)
      INTO v_needs FROM ledger._system_role_rules() r WHERE r.system_role = p_system_role;
    IF v_pair.id IS NOT NULL THEN
      v_needs := v_pair.account_class || '/' || v_pair.normal_side || '/GENERAL (as ' || v_pair_role || ')';
    END IF;
    RAISE EXCEPTION 'SYSTEM_ROLE_CLASS_MISMATCH: % needs %, account % is %/%/%', p_system_role, v_needs,
      a.account_no, a.account_class, a.normal_side, a.subledger_kind USING ERRCODE = '22023';
  END IF;

  -- Consume OWNER approval token before mutating gl_accounts
  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'MANAGE_ACCOUNT_SYSTEM_ROLE', p_account_id, v_actor);

  -- Lock and clear previous holder if prospectively reassigning
  SELECT * INTO v_prev FROM ledger.gl_accounts x
   WHERE x.tenant_id = p_tenant_id AND x.system_role = p_system_role AND x.id <> p_account_id
   FOR UPDATE;
  IF v_prev.id IS NOT NULL THEN
    UPDATE ledger.gl_accounts SET system_role = NULL WHERE tenant_id = p_tenant_id AND id = v_prev.id;
  END IF;

  IF a.system_role IS DISTINCT FROM p_system_role THEN
    UPDATE ledger.gl_accounts SET system_role = p_system_role WHERE tenant_id = p_tenant_id AND id = p_account_id;
  END IF;

  PERFORM ledger.append_audit_event(
    p_tenant_id,
    CASE WHEN v_prev.id IS NOT NULL THEN 'GL_ACCOUNT_SYSTEM_ROLE_REASSIGNED' ELSE 'GL_ACCOUNT_SYSTEM_ROLE_ASSIGNED' END,
    'gl_accounts',
    p_account_id,
    v_actor,
    NULL,
    NULL,
    jsonb_build_object(
      'account_no', a.account_no,
      'system_role', p_system_role,
      'post_seal', true,
      'approval_token_id', p_approval_token_id,
      'previous_account_id', v_prev.id,
      'previous_account_no', v_prev.account_no
    )
  );
  RETURN p_account_id;
END;
$function$;
ALTER FUNCTION ledger.manage_account_system_role_post_seal(uuid, uuid, text, uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.manage_account_system_role_post_seal(uuid, uuid, text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.manage_account_system_role_post_seal(uuid, uuid, text, uuid) TO il_erp_tier3_post;
