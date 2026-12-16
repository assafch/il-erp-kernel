-- ============================================================================
-- 0440 — Cut-over 2: a console approval path for the legacy pack actions, and a solo OWNER who acts on it.
--
-- Before: enable_pack / update_pack_settings / disable_pack consumed only a Ring 3 token minted by a second approver,
-- or a raw SOLO_OWNER_STEPUP token. approval_preview_open serves only registry-governed actions, so a human could not
-- approve a pack action in the console, and a one-OWNER tenant could not enable a pack at all.
--
-- 1. ledger.preview_pack_action(action_type, pack_code, settings): a legacy preview (like preview_ap_inbox_booking)
--    for ENABLE_PACK, UPDATE_PACK_SETTINGS and DISABLE_PACK. Guard: inventory.manage_settings. Target:
--    ledger.pack_token_target(tenant, pack). Payload: {pack_code, settings} ({pack_code} for DISABLE_PACK).
--    A human approves it in the console (mint_approval_token): DUAL, or SOLO_OWNER_STEPUP with a fresh WebAuthn step-up.
-- 2. ledger._pack_token_payload_assert: a console-minted token (preview_id set) binds the payload. The pack function
--    refuses other settings than the human approved (APPROVAL_PAYLOAD_MISMATCH). A Ring 3 token (no preview) is unchanged.
--    set_inventory_guardrails binds its own payload, which no preview writes, so a console pack-settings token never
--    serves it.
-- 3. ledger._r3_consume_token: the acting user may equal the approver only on a solo tenant, for a console-minted
--    SOLO_OWNER_STEPUP-mode token of an active OWNER whose approving session is not revoked. Every other check stays.
-- Every CREATE OR REPLACE starts from pg_get_functiondef on a freshly migrated DB (0401 state); owners and grants stay.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE FUNCTION ledger._pack_token_payload_assert(p_tenant_id uuid, p_token_id uuid, p_payload jsonb)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  t ledger.approval_tokens;
BEGIN
  SELECT * INTO t FROM ledger.approval_tokens x WHERE x.tenant_id = p_tenant_id AND x.id = p_token_id;
  IF t.id IS NULL OR t.preview_id IS NULL THEN
    RETURN;   -- unknown token: _r3_consume_token refuses it; a Ring 3 token carries no approved payload
  END IF;
  IF NOT ledger._l5_ct_equal(t.payload_sha256, ledger.jcs_sha256(p_payload)) THEN
    RAISE EXCEPTION 'APPROVAL_PAYLOAD_MISMATCH: the pack action differs from what the human approved' USING ERRCODE = '42501';
  END IF;
END;
$function$;
ALTER FUNCTION ledger._pack_token_payload_assert(uuid, uuid, jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._pack_token_payload_assert(uuid, uuid, jsonb) FROM PUBLIC;

CREATE FUNCTION ledger.preview_pack_action(p_action_type text, p_pack_code text, p_settings jsonb DEFAULT NULL)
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
    RAISE EXCEPTION 'PACK_ACTION_UNKNOWN: % (ENABLE_PACK, UPDATE_PACK_SETTINGS or DISABLE_PACK)', p_action_type USING ERRCODE = '22023';
  END IF;
  IF p_pack_code IS NULL OR p_pack_code NOT IN ('PACK_INVENTORY_COMMERCE','PACK_IMPORT_LANDED_COST','PACK_FIXED_ASSETS','PACK_FINANCE_OPS') THEN
    RAISE EXCEPTION 'PACK_CODE_UNKNOWN: %', p_pack_code USING ERRCODE = '22023';
  END IF;
  v_on := ledger.pack_enabled(c.tenant_id, p_pack_code);
  IF p_action_type = 'ENABLE_PACK' AND v_on THEN
    RAISE EXCEPTION 'PACK_ALREADY_ENABLED: %', p_pack_code USING ERRCODE = 'L5409';
  ELSIF p_action_type <> 'ENABLE_PACK' AND NOT v_on THEN
    RAISE EXCEPTION 'PACK_NOT_ENABLED: %', p_pack_code USING ERRCODE = 'L5409';
  END IF;
  IF p_action_type = 'DISABLE_PACK' THEN
    IF p_settings IS NOT NULL AND p_settings <> '{}'::jsonb THEN
      RAISE EXCEPTION 'PACK_SETTINGS_INVALID: DISABLE_PACK takes no settings' USING ERRCODE = '22023';
    END IF;
    v_pl := jsonb_build_object('pack_code', p_pack_code);
  ELSE
    PERFORM ledger._r4_apply_pack_settings(NULL, p_settings, p_action_type = 'ENABLE_PACK');   -- key validation only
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
ALTER FUNCTION ledger.preview_pack_action(text, text, jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.preview_pack_action(text, text, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.preview_pack_action(text, text, jsonb) TO il_erp_preview;

CREATE OR REPLACE FUNCTION ledger._r3_consume_token(p_tenant_id uuid, p_token_id uuid, p_action text, p_target_id uuid, p_actor uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_tok  ledger.approval_tokens%ROWTYPE;
  v_solo BOOLEAN;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  IF p_token_id IS NULL THEN
    RAISE EXCEPTION 'R3_TOKEN_REQUIRED: % requires an approval token', p_action USING ERRCODE = '42501';
  END IF;
  SELECT * INTO v_tok FROM ledger.approval_tokens
   WHERE tenant_id = p_tenant_id AND id = p_token_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R3_TOKEN_INVALID: token % not found for tenant', p_token_id USING ERRCODE = '42501';
  END IF;
  IF v_tok.consumed_at IS NOT NULL THEN
    RAISE EXCEPTION 'R3_TOKEN_REPLAY: token % was already consumed', p_token_id USING ERRCODE = '42501';
  END IF;
  IF v_tok.expires_at <= now() THEN
    RAISE EXCEPTION 'R3_TOKEN_EXPIRED: token % expired', p_token_id USING ERRCODE = '42501';
  END IF;
  IF v_tok.target_id IS DISTINCT FROM p_target_id THEN
    RAISE EXCEPTION 'R3_TOKEN_TARGET_MISMATCH: token % targets %, not %', p_token_id, v_tok.target_id, p_target_id
      USING ERRCODE = '42501';
  END IF;
  SELECT solo_owner_mode INTO v_solo FROM ledger.tenants WHERE id = p_tenant_id;
  IF v_tok.action_type = 'SOLO_OWNER_STEPUP' THEN
    IF NOT v_solo THEN
      RAISE EXCEPTION 'R3_SOLO_STEPUP_DENIED: tenant is in DUAL mode' USING ERRCODE = '42501';
    END IF;
  ELSIF v_tok.action_type <> p_action THEN
    RAISE EXCEPTION 'R3_TOKEN_ACTION_MISMATCH: token is %, % required', v_tok.action_type, p_action
      USING ERRCODE = '42501';
  ELSIF v_tok.approved_by = p_actor
        -- 0440: a solo tenant's OWNER may act on its own console approval. mint_approval_token wrote approval_mode
        -- SOLO_OWNER_STEPUP only after a fresh WebAuthn step-up, and preview_id / console session are set only by
        -- the mint (tg_l5_approval_token_insert_gate). Action and target are checked above.
        AND NOT (v_solo AND v_tok.approval_mode = 'SOLO_OWNER_STEPUP'
                 AND v_tok.preview_id IS NOT NULL AND v_tok.approved_via_console_session_id IS NOT NULL
                 AND EXISTS (SELECT 1 FROM ledger.users u
                               JOIN ledger.console_sessions s ON s.tenant_id = u.tenant_id
                                                             AND s.id = v_tok.approved_via_console_session_id
                              WHERE u.tenant_id = p_tenant_id AND u.id = v_tok.approved_by
                                AND u.role = 'OWNER' AND u.is_active AND NOT u.is_system AND s.revoked_at IS NULL)) THEN
    RAISE EXCEPTION 'R3_SELF_APPROVAL: approver must differ from the acting user' USING ERRCODE = '42501';
  END IF;
  -- both users locked FOR SHARE so neither can be deactivated mid-approval (R3-ADJ-03)
  PERFORM 1 FROM ledger.users
    WHERE tenant_id = p_tenant_id AND id IN (v_tok.approved_by, p_actor)
      AND is_active AND NOT is_system AND role IN ('OWNER','BOOKKEEPER')
    FOR SHARE;
  IF NOT EXISTS (SELECT 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = v_tok.approved_by
                   AND is_active AND NOT is_system AND role IN ('OWNER','BOOKKEEPER')) THEN
    RAISE EXCEPTION 'R3_APPROVER_INVALID: approver is not an active approver user' USING ERRCODE = '42501';
  END IF;
  -- I2 item 1: the approver still holds a permission that approves the action (a SOLO_OWNER_STEPUP token: the action it serves)
  PERFORM ledger._approval_assert_approver_permitted(p_tenant_id, v_tok.approved_by,
            CASE WHEN v_tok.action_type = 'SOLO_OWNER_STEPUP' THEN p_action ELSE v_tok.action_type END);
  UPDATE ledger.approval_tokens SET consumed_at = now() WHERE tenant_id = p_tenant_id AND id = p_token_id;
  RETURN v_tok.approved_by;
END;
$function$;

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

CREATE OR REPLACE FUNCTION ledger.update_pack_settings(p_tenant_id uuid, p_pack_code text, p_settings jsonb, p_approval_token_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_id    UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible(
    p_action => 'UPDATE_PACK_SETTINGS',
    p_permission_code => 'inventory.manage_settings');   -- L6 S3 (0320): IRREVERSIBLE
  v_actor := ledger._r4_pack_admin_prelude(p_tenant_id, p_pack_code);
  SELECT id INTO v_id FROM ledger.tenant_enabled_packs
   WHERE tenant_id = p_tenant_id AND pack_code = p_pack_code AND disabled_at IS NULL;
  IF v_id IS NULL THEN
    RAISE EXCEPTION 'PACK_NOT_ENABLED: %', p_pack_code USING ERRCODE = '42501';
  END IF;
  PERFORM ledger._pack_token_payload_assert(p_tenant_id, p_approval_token_id, jsonb_build_object('pack_code', p_pack_code, 'settings', COALESCE(p_settings, '{}'::jsonb)));   -- 0440
  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'UPDATE_PACK_SETTINGS',
                                   ledger.pack_token_target(p_tenant_id, p_pack_code), v_actor);
  PERFORM ledger._r4_apply_pack_settings(v_id, p_settings, false);
  PERFORM ledger.append_audit_event(p_tenant_id, 'PACK_SETTINGS_UPDATED', 'tenant_enabled_packs', v_id, v_actor, NULL, NULL,
    jsonb_build_object('pack_code', p_pack_code, 'settings', COALESCE(p_settings, '{}'::jsonb), 'approval_token_id', p_approval_token_id));
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.disable_pack(p_tenant_id uuid, p_pack_code text, p_approval_token_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_id    UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible(
    p_action => 'DISABLE_PACK',
    p_permission_code => 'inventory.manage_settings');   -- L6 S3 (0320): IRREVERSIBLE
  v_actor := ledger._r4_pack_admin_prelude(p_tenant_id, p_pack_code);
  SELECT id INTO v_id FROM ledger.tenant_enabled_packs
   WHERE tenant_id = p_tenant_id AND pack_code = p_pack_code AND disabled_at IS NULL;
  IF v_id IS NULL THEN
    RAISE EXCEPTION 'PACK_NOT_ENABLED: %', p_pack_code USING ERRCODE = '42501';
  END IF;
  IF p_pack_code = 'PACK_INVENTORY_COMMERCE' AND ledger.pack_enabled(p_tenant_id, 'PACK_IMPORT_LANDED_COST') THEN
    RAISE EXCEPTION 'PACK_DEPENDENCY_ACTIVE: disable PACK_IMPORT_LANDED_COST first' USING ERRCODE = '42501';
  END IF;
  PERFORM ledger.r4_before_disable_pack(p_tenant_id, p_pack_code);   -- pack hook (0036 stub; packs refuse open work)
  PERFORM ledger._pack_token_payload_assert(p_tenant_id, p_approval_token_id, jsonb_build_object('pack_code', p_pack_code));   -- 0440
  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'DISABLE_PACK',
                                   ledger.pack_token_target(p_tenant_id, p_pack_code), v_actor);
  UPDATE ledger.tenant_enabled_packs SET disabled_at = now(), disabled_by = v_actor WHERE id = v_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'PACK_DISABLED', 'tenant_enabled_packs', v_id, v_actor, NULL, NULL,
    jsonb_build_object('pack_code', p_pack_code, 'approval_token_id', p_approval_token_id));
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.set_inventory_guardrails(p_tenant_id uuid, p_below_cost_sale_mode text, p_min_margin_bps integer, p_enforce_serial_on_delivery boolean, p_duplicate_sku_in_order_mode text, p_approval_token_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v_actor UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible(
    p_action => 'SET_INVENTORY_GUARDRAILS',
    p_permission_code => 'inventory.manage_settings');   -- L6 S3 (0320): IRREVERSIBLE
  v_actor := ledger._r3_actor(p_tenant_id);
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_INVENTORY_COMMERCE', ARRAY[]::date[], ARRAY[]::uuid[]);
  PERFORM ledger._pack_token_payload_assert(p_tenant_id, p_approval_token_id, jsonb_build_object('pack_code', 'PACK_INVENTORY_COMMERCE', 'guardrails', jsonb_build_object(
    'below_cost_sale_mode', p_below_cost_sale_mode, 'min_margin_bps', p_min_margin_bps,
    'enforce_serial_on_delivery', p_enforce_serial_on_delivery, 'duplicate_sku_in_order_mode', p_duplicate_sku_in_order_mode)));   -- 0440
  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'UPDATE_PACK_SETTINGS',
                                   ledger.pack_token_target(p_tenant_id, 'PACK_INVENTORY_COMMERCE'), v_actor);  -- 50
  INSERT INTO ledger.tenant_inventory_guardrails (tenant_id, duplicate_sku_in_order_mode, below_cost_sale_mode, min_margin_bps,
    enforce_serial_on_delivery, updated_by, updated_at)
  VALUES (p_tenant_id, COALESCE(p_duplicate_sku_in_order_mode, 'WARN'), COALESCE(p_below_cost_sale_mode, 'WARN'), p_min_margin_bps,
    COALESCE(p_enforce_serial_on_delivery, true), v_actor, now())
  ON CONFLICT (tenant_id) DO UPDATE SET
    duplicate_sku_in_order_mode = EXCLUDED.duplicate_sku_in_order_mode, below_cost_sale_mode = EXCLUDED.below_cost_sale_mode,
    min_margin_bps = EXCLUDED.min_margin_bps, enforce_serial_on_delivery = EXCLUDED.enforce_serial_on_delivery,
    updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at;
  PERFORM ledger.append_audit_event(p_tenant_id, 'INV_GUARDRAILS_UPDATED', 'tenant_inventory_guardrails', p_tenant_id, v_actor, NULL, NULL,
    jsonb_build_object('below_cost_sale_mode', p_below_cost_sale_mode, 'min_margin_bps', p_min_margin_bps,
                       'enforce_serial_on_delivery', p_enforce_serial_on_delivery, 'approval_token_id', p_approval_token_id));
END;
$function$;
