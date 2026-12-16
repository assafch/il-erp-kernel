-- ============================================================================
-- 0445 — Cut-over 2: ledger.preview_pack_action (0440) answers a bad request with its code.
--
-- The refusals PACK_ACTION_UNKNOWN, PACK_CODE_UNKNOWN, PACK_SETTINGS_INVALID used SQLSTATE 22023, and the settings check
-- (_r4_apply_pack_settings: PACK_SETTING_UNKNOWN 22023, PACK_SETTING_LOCKED 42501) passed through. The Layer 5 gateway
-- maps 22023 to 500 INTERNAL and 42501 to 404. They are now L5422: HTTP 422 with the code and the reason.
-- Body from pg_get_functiondef on a DB migrated through 0444; only the ERRCODEs and the settings-check block change.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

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
