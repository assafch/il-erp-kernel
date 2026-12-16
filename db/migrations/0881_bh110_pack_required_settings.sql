-- ============================================================================
-- 0881 — BH-110: a pack preview refuses a missing or bad required setting with a domain code.
--
-- Defect. ledger.preview_pack_action('ENABLE_PACK', 'PACK_IMPORT_LANDED_COST', NULL) was accepted with settings {}
-- and a human approved it in the console; ledger.enable_pack then failed with the raw 23514 of the check constraint
-- tenant_enabled_packs_check1 (import_receipt_rate_source is required). 0445 says the preview answers a bad request
-- with its code before a human approves.
--
-- The required settings of each pack (the CHECKs of ledger.tenant_enabled_packs):
--   PACK_INVENTORY_COMMERCE  inventory_costing_method, inventory_gl_mode (enable_pack defaults them: MOVING_AVERAGE,
--                            PERPETUAL, so they are never missing)
--   PACK_IMPORT_LANDED_COST  import_receipt_rate_source
--   PACK_FIXED_ASSETS        depreciation_proration_mode, disposal_vat_policy
--   PACK_FINANCE_OPS         none
-- and the allowed values (the value CHECKs; allow_negative_stock is a boolean, NOT NULL).
--
-- Fix:
--   1. ledger._r4_apply_pack_settings (the settings check that preview_pack_action, enable_pack and
--      update_pack_settings call) also refuses a value that is JSON null, not one of the allowed values, or not a
--      boolean for allow_negative_stock: PACK_SETTING_INVALID (L5422) instead of a raw 23514 / 23502 / 22P02 later.
--   2. New ledger._pack_required_settings_assert(tenant, pack, settings): a required setting that is neither in the
--      settings nor on the tenant's (disabled) pack row is PACK_SETTING_REQUIRED (L5422).
--   3. ledger.preview_pack_action (ENABLE_PACK) runs it, and refuses PACK_IMPORT_LANDED_COST without an enabled
--      PACK_INVENTORY_COMMERCE (PACK_DEPENDENCY_MISSING, L5409) as enable_pack does. ledger.enable_pack runs the settings
--      checks before it reads the token, so it answers the same domain code, never a constraint name.
-- Kept: the payload binding of 0440 (_pack_token_payload_assert), the guards, DISABLE_PACK, UPDATE_PACK_SETTINGS,
-- and the solo-owner rules of _r3_consume_token.
-- Bodies from pg_get_functiondef on a DB migrated through 0831; owner, grants, SECURITY DEFINER, volatility and
-- search_path are kept.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE OR REPLACE FUNCTION ledger._r4_apply_pack_settings(p_row_id uuid, p_settings jsonb, p_allow_locked boolean)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v_unknown TEXT;
        v_bad     TEXT;
BEGIN
  IF p_settings IS NULL OR p_settings = '{}'::jsonb THEN RETURN; END IF;
  IF jsonb_typeof(p_settings) <> 'object' THEN
    RAISE EXCEPTION 'PACK_SETTINGS_INVALID: settings must be a JSON object' USING ERRCODE = '22023';
  END IF;
  SELECT string_agg(k, ',') INTO v_unknown FROM jsonb_object_keys(p_settings) k
   WHERE k NOT IN ('inventory_costing_method','inventory_gl_mode','import_receipt_rate_source',
                   'depreciation_proration_mode','disposal_vat_policy','allow_negative_stock');
  IF v_unknown IS NOT NULL THEN
    RAISE EXCEPTION 'PACK_SETTING_UNKNOWN: %', v_unknown USING ERRCODE = '22023';
  END IF;
  -- 0881 (BH-110): the allowed values of tenant_enabled_packs, as a domain code (not a constraint name later)
  SELECT string_agg(e.k, ',' ORDER BY e.k) INTO v_bad FROM jsonb_each(p_settings) e(k, v)
   WHERE jsonb_typeof(e.v) = 'null'
      OR (e.k = 'inventory_costing_method'
          AND (jsonb_typeof(e.v) <> 'string' OR e.v #>> '{}' NOT IN ('MOVING_AVERAGE', 'FIFO')))
      OR (e.k = 'inventory_gl_mode'
          AND (jsonb_typeof(e.v) <> 'string' OR e.v #>> '{}' NOT IN ('PERPETUAL', 'PERIODIC')))
      OR (e.k = 'import_receipt_rate_source'
          AND (jsonb_typeof(e.v) <> 'string' OR e.v #>> '{}' NOT IN ('BOI_EVENT_DATE', 'CUSTOMS_DECLARATION')))
      OR (e.k = 'depreciation_proration_mode'
          AND (jsonb_typeof(e.v) <> 'string' OR e.v #>> '{}' NOT IN ('EXACT_DAYS', 'WHOLE_MONTHS')))
      OR (e.k = 'disposal_vat_policy'
          AND (jsonb_typeof(e.v) <> 'string'
               OR e.v #>> '{}' NOT IN ('EXEMPT_WHEN_BLOCKED_FULL_WHEN_PARTIAL', 'PRO_RATA_PARTIAL')))
      OR (e.k = 'allow_negative_stock'
          AND NOT (jsonb_typeof(e.v) = 'boolean'
                   OR (jsonb_typeof(e.v) = 'string' AND pg_input_is_valid(e.v #>> '{}', 'boolean'))));
  IF v_bad IS NOT NULL THEN
    RAISE EXCEPTION 'PACK_SETTING_INVALID: % has no allowed value', v_bad USING ERRCODE = 'L5422';
  END IF;
  IF NOT p_allow_locked AND (p_settings ? 'inventory_gl_mode' OR p_settings ? 'inventory_costing_method') THEN
    RAISE EXCEPTION 'PACK_SETTING_LOCKED: inventory_gl_mode / inventory_costing_method change only through the Pack A fiscal-year-start RPC'
      USING ERRCODE = '42501';
  END IF;
  IF p_row_id IS NULL THEN RETURN; END IF;
  UPDATE ledger.tenant_enabled_packs SET
    inventory_costing_method    = CASE WHEN p_settings ? 'inventory_costing_method' THEN p_settings->>'inventory_costing_method' ELSE inventory_costing_method END,
    inventory_gl_mode           = CASE WHEN p_settings ? 'inventory_gl_mode' THEN p_settings->>'inventory_gl_mode' ELSE inventory_gl_mode END,
    import_receipt_rate_source  = CASE WHEN p_settings ? 'import_receipt_rate_source' THEN p_settings->>'import_receipt_rate_source' ELSE import_receipt_rate_source END,
    depreciation_proration_mode = CASE WHEN p_settings ? 'depreciation_proration_mode' THEN p_settings->>'depreciation_proration_mode' ELSE depreciation_proration_mode END,
    disposal_vat_policy         = CASE WHEN p_settings ? 'disposal_vat_policy' THEN p_settings->>'disposal_vat_policy' ELSE disposal_vat_policy END,
    allow_negative_stock        = CASE WHEN p_settings ? 'allow_negative_stock' THEN (p_settings->>'allow_negative_stock')::boolean ELSE allow_negative_stock END
  WHERE id = p_row_id;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger._pack_required_settings_assert(p_tenant_id uuid, p_pack_code text, p_settings jsonb)
 RETURNS void
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
-- BH-110 (0881): the required settings of a pack (the CHECKs of tenant_enabled_packs) when it is enabled. A setting
-- counts as given when it is in p_settings or on the tenant's earlier (disabled) row of the pack, which enable_pack
-- keeps on a re-enable. PACK_INVENTORY_COMMERCE has defaults in enable_pack (MOVING_AVERAGE, PERPETUAL).
DECLARE
  r         ledger.tenant_enabled_packs%ROWTYPE;
  v_s       jsonb := CASE WHEN jsonb_typeof(p_settings) = 'object' THEN p_settings ELSE '{}'::jsonb END;
  v_missing text[];
BEGIN
  SELECT * INTO r FROM ledger.tenant_enabled_packs x WHERE x.tenant_id = p_tenant_id AND x.pack_code = p_pack_code;
  v_missing := array_remove(ARRAY[
    CASE WHEN p_pack_code = 'PACK_IMPORT_LANDED_COST'
          AND COALESCE(v_s ->> 'import_receipt_rate_source', r.import_receipt_rate_source) IS NULL
         THEN 'import_receipt_rate_source' END,
    CASE WHEN p_pack_code = 'PACK_FIXED_ASSETS'
          AND COALESCE(v_s ->> 'depreciation_proration_mode', r.depreciation_proration_mode) IS NULL
         THEN 'depreciation_proration_mode' END,
    CASE WHEN p_pack_code = 'PACK_FIXED_ASSETS'
          AND COALESCE(v_s ->> 'disposal_vat_policy', r.disposal_vat_policy) IS NULL
         THEN 'disposal_vat_policy' END], NULL);
  IF cardinality(v_missing) > 0 THEN
    RAISE EXCEPTION 'PACK_SETTING_REQUIRED: % needs %', p_pack_code, array_to_string(v_missing, ', ')
      USING ERRCODE = 'L5422';
  END IF;
END;
$function$;

ALTER FUNCTION ledger._pack_required_settings_assert(uuid,text,jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._pack_required_settings_assert(uuid,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger._pack_required_settings_assert(uuid,text,jsonb) TO il_erp_guard;

-- preview_pack_action: + the dependency and the required settings of ENABLE_PACK
CREATE OR REPLACE FUNCTION ledger.preview_pack_action(p_action_type text, p_pack_code text, p_settings jsonb DEFAULT NULL::jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c       ledger.request_context;
  v_pl    jsonb;
  v_sha   bytea;
  v_tgt   uuid;
  v_id    uuid;
  v_on    boolean;
  v_exp   timestamptz := now() + INTERVAL '30 minutes';
BEGIN
  PERFORM ledger.l6_guard('inventory.manage_settings');   -- 0440: WRITE (the pack function itself is IRREVERSIBLE)
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  IF p_action_type IS NULL OR p_action_type NOT IN ('ENABLE_PACK','UPDATE_PACK_SETTINGS','DISABLE_PACK') THEN
    RAISE EXCEPTION 'PACK_ACTION_UNKNOWN: % (ENABLE_PACK, UPDATE_PACK_SETTINGS or DISABLE_PACK)', p_action_type USING ERRCODE = 'L5422';   -- 0445
  END IF;
  IF p_pack_code IS NULL OR p_pack_code NOT IN ('PACK_INVENTORY_COMMERCE','PACK_IMPORT_LANDED_COST','PACK_FIXED_ASSETS','PACK_FINANCE_OPS') THEN
    RAISE EXCEPTION 'PACK_CODE_UNKNOWN: %', p_pack_code USING ERRCODE = 'L5422';   -- 0445
  END IF;
  v_on := ledger.pack_enabled(c.tenant_id, p_pack_code);
  IF p_action_type = 'ENABLE_PACK' AND v_on THEN
    RAISE EXCEPTION 'PACK_ALREADY_ENABLED: %', p_pack_code USING ERRCODE = 'L5409';
  ELSIF p_action_type <> 'ENABLE_PACK' AND NOT v_on THEN
    RAISE EXCEPTION 'PACK_NOT_ENABLED: %', p_pack_code USING ERRCODE = 'L5409';
  END IF;
  -- 0881 (BH-110): the dependency check of enable_pack, before a human approves
  IF p_action_type = 'ENABLE_PACK' AND p_pack_code = 'PACK_IMPORT_LANDED_COST'
     AND NOT ledger.pack_enabled(c.tenant_id, 'PACK_INVENTORY_COMMERCE') THEN
    RAISE EXCEPTION 'PACK_DEPENDENCY_MISSING: PACK_IMPORT_LANDED_COST requires PACK_INVENTORY_COMMERCE' USING ERRCODE = 'L5409';
  END IF;
  IF p_action_type = 'DISABLE_PACK' THEN
    IF p_settings IS NOT NULL AND p_settings <> '{}'::jsonb THEN
      RAISE EXCEPTION 'PACK_SETTINGS_INVALID: DISABLE_PACK takes no settings' USING ERRCODE = 'L5422';   -- 0445
    END IF;
    v_pl := jsonb_build_object('pack_code', p_pack_code);
  ELSE
    BEGIN   -- 0445: a settings refusal is a 422 for the caller (PACK_SETTING_UNKNOWN 22023, PACK_SETTING_LOCKED 42501)
      PERFORM ledger._r4_apply_pack_settings(NULL, p_settings, p_action_type = 'ENABLE_PACK');   -- key validation only
    EXCEPTION WHEN invalid_parameter_value OR insufficient_privilege THEN
      IF SQLERRM ~ '^PACK_SETTING' THEN
        RAISE EXCEPTION '%', SQLERRM USING ERRCODE = 'L5422';
      END IF;
      RAISE;
    END;
    IF p_action_type = 'ENABLE_PACK' THEN
      PERFORM ledger._pack_required_settings_assert(c.tenant_id, p_pack_code, p_settings);   -- 0881 (BH-110): L5422
    END IF;
    v_pl := jsonb_build_object('pack_code', p_pack_code, 'settings', COALESCE(p_settings, '{}'::jsonb));
  END IF;
  v_sha := ledger.jcs_sha256(v_pl);
  v_tgt := ledger.pack_token_target(c.tenant_id, p_pack_code);

  UPDATE ledger.approval_previews p SET status = 'SUPERSEDED'
   WHERE p.tenant_id = c.tenant_id AND p.action_type = p_action_type AND p.target_id = v_tgt AND p.status = 'PENDING';
  INSERT INTO ledger.approval_previews (tenant_id, environment, action_type, target_id, target_revision, payload_canonical,
         payload_sha256, requested_by, requested_via_credential_kind, requested_via_credential_id, request_id, expires_at)
  VALUES (c.tenant_id, c.environment, p_action_type, v_tgt, 0, v_pl, v_sha, c.actor_user_id,
          c.credential_kind, c.credential_id, c.request_id, v_exp)
  RETURNING id INTO v_id;
  PERFORM ledger._approvals_mark_legacy_preview_owner(v_id, p_action_type, NULL);

  RETURN jsonb_build_object('preview_id', v_id::text, 'action_type', p_action_type, 'target_id', v_tgt::text,
                            'target_revision', 0, 'payload_sha256', encode(v_sha, 'hex'), 'payload', v_pl,
                            'expires_at', v_exp, 'approval', 'a human must approve this preview in a console session');
END;
$function$;

-- enable_pack: + the settings checks before the token
CREATE OR REPLACE FUNCTION ledger.enable_pack(p_tenant_id uuid, p_pack_code text, p_settings jsonb, p_approval_token_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_row   ledger.tenant_enabled_packs%ROWTYPE;
BEGIN
  PERFORM ledger.l6_guard_irreversible(
    p_action => 'ENABLE_PACK',
    p_permission_code => 'inventory.manage_settings');   -- L6 S3 (0320): IRREVERSIBLE
  v_actor := ledger._r4_pack_admin_prelude(p_tenant_id, p_pack_code);
  SELECT * INTO v_row FROM ledger.tenant_enabled_packs WHERE tenant_id = p_tenant_id AND pack_code = p_pack_code;
  IF FOUND AND v_row.disabled_at IS NULL THEN
    RAISE EXCEPTION 'PACK_ALREADY_ENABLED: %', p_pack_code USING ERRCODE = '23505';
  END IF;
  IF p_pack_code = 'PACK_IMPORT_LANDED_COST' AND NOT ledger.pack_enabled(p_tenant_id, 'PACK_INVENTORY_COMMERCE') THEN
    RAISE EXCEPTION 'PACK_DEPENDENCY_MISSING: PACK_IMPORT_LANDED_COST requires PACK_INVENTORY_COMMERCE' USING ERRCODE = '42501';
  END IF;
  -- 0881 (BH-110): the settings checks of the preview (domain codes), before the token is read
  PERFORM ledger._r4_apply_pack_settings(NULL, p_settings, true);   -- key and value validation only
  PERFORM ledger._pack_required_settings_assert(p_tenant_id, p_pack_code, p_settings);
  PERFORM ledger._pack_token_payload_assert(p_tenant_id, p_approval_token_id, jsonb_build_object('pack_code', p_pack_code, 'settings', COALESCE(p_settings, '{}'::jsonb)));   -- 0440
  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'ENABLE_PACK',
                                   ledger.pack_token_target(p_tenant_id, p_pack_code), v_actor);        -- rank 50
  IF v_row.id IS NULL THEN
    PERFORM ledger._r4_apply_pack_settings(NULL, p_settings, true);   -- key validation only
    INSERT INTO ledger.tenant_enabled_packs (tenant_id, pack_code, enabled_by, approval_token_id,
      inventory_costing_method, inventory_gl_mode, import_receipt_rate_source,
      depreciation_proration_mode, disposal_vat_policy, allow_negative_stock)
    VALUES (p_tenant_id, p_pack_code, v_actor, p_approval_token_id,
      CASE WHEN p_pack_code = 'PACK_INVENTORY_COMMERCE' THEN COALESCE(p_settings->>'inventory_costing_method', 'MOVING_AVERAGE') END,
      CASE WHEN p_pack_code = 'PACK_INVENTORY_COMMERCE' THEN COALESCE(p_settings->>'inventory_gl_mode', 'PERPETUAL') END,
      p_settings->>'import_receipt_rate_source', p_settings->>'depreciation_proration_mode',
      p_settings->>'disposal_vat_policy', COALESCE((p_settings->>'allow_negative_stock')::boolean, false))
    RETURNING * INTO v_row;
  ELSE
    UPDATE ledger.tenant_enabled_packs
       SET enabled_by = v_actor, approval_token_id = p_approval_token_id, enabled_at = now(),
           disabled_at = NULL, disabled_by = NULL
     WHERE id = v_row.id;
    PERFORM ledger._r4_apply_pack_settings(v_row.id, p_settings, true);
  END IF;
  PERFORM ledger.append_audit_event(p_tenant_id, 'PACK_ENABLED', 'tenant_enabled_packs', v_row.id, v_actor, NULL, NULL,
    jsonb_build_object('pack_code', p_pack_code, 'settings', COALESCE(p_settings, '{}'::jsonb), 'approval_token_id', p_approval_token_id));
  RETURN v_row.id;
END;
$function$;
