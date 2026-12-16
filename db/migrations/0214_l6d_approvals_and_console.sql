-- ============================================================================
-- 0214 — Layer 6 lane D (part 5): ROTATE_KMS_KEY + MANAGE_IP_ALLOWLIST through the 0175 registry recipe, console reads,
--        the OWNER bypass request / cancel, and the worker KMS key lookups.
--
--   Approval target = the tenant row itself (target_id = tenant_id):
--     ROTATE_KMS_KEY       revision = tenants.kms_revision              (bumped by every KMS commit)
--     MANAGE_IP_ALLOWLIST  revision = tenants.network_policy_revision   (bumped by every allowlist / mode commit)
--   Both are console_only and approved by an OWNER only ('{OWNER}'); the requester (OWNER or BOOKKEEPER) can never
--   approve their own preview (the mint's dual-control rule). One commit = one change = one token.
--
--   l6d_resolve_kms_policy / l6d_resolve_network_policy   resolvers (exact 0175 shape)
--   l6d_kms_preview(jsonb)  / l6d_kms_commit(jsonb, uuid)  ops PROVISION | ROTATE | RETIRE | SHRED
--   l6d_ipal_preview(jsonb) / l6d_ipal_commit(jsonb, uuid) ops ADD | DEACTIVATE | SET_MODE
--   l6d_ipal_bypass_request(uuid) / l6d_ipal_bypass_cancel(uuid)
--   l6d_kms_keys_list() / l6d_kms_events_list(uuid,int) / l6d_ipal_list() / l6d_scan_jobs_list(text,int)
--   l6d_kms_key_for_encrypt / l6d_kms_key_for_decrypt / l6d_kms_attach_wrapped_dek   (workers; no key material leaves
--                                                       the DB except the WRAPPED DEK, which only the KMS can unwrap)
--   tg_l6d_tenants_policy_guard   revisions never go down; an ipal_*_mode change must bump network_policy_revision
--
-- Lock order: tenants (1, FOR NO KEY UPDATE) -> tenant_kms_keys / kms_key_events / tenant_ip_allowlists /
-- ip_allowlist_bypass_grants (43).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- tenants: policy columns move only forward
CREATE FUNCTION ledger.tg_l6d_tenants_policy_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF NEW.kms_revision < OLD.kms_revision OR NEW.network_policy_revision < OLD.network_policy_revision THEN
    RAISE EXCEPTION 'POLICY_REVISION_MONOTONIC: kms_revision / network_policy_revision never decrease' USING ERRCODE = '42501';
  END IF;
  IF (NEW.ipal_console_mode, NEW.ipal_rest_mode, NEW.ipal_mcp_mode)
       IS DISTINCT FROM (OLD.ipal_console_mode, OLD.ipal_rest_mode, OLD.ipal_mcp_mode)
     AND NEW.network_policy_revision <= OLD.network_policy_revision THEN
    RAISE EXCEPTION 'IPAL_MODE_NEEDS_APPROVAL: an allowlist mode changes only through an approved MANAGE_IP_ALLOWLIST commit'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_l6d_tenants_policy_guard
  BEFORE UPDATE ON ledger.tenants
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6d_tenants_policy_guard();
ALTER TABLE ledger.tenants ENABLE ALWAYS TRIGGER trg_l6d_tenants_policy_guard;

-- ---------------------------------------------------------------- resolvers (0175 recipe, exact shape)
CREATE FUNCTION ledger.l6d_resolve_kms_policy(p_tenant_id uuid, p_target_id uuid,
                                              OUT target_revision bigint, OUT created_by uuid)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, ledger AS $$
BEGIN
  SELECT t.kms_revision INTO target_revision FROM ledger.tenants t WHERE t.id = p_tenant_id AND p_target_id = p_tenant_id;
  IF NOT FOUND THEN   -- the target of a KMS change is always the caller's own tenant
    RAISE EXCEPTION 'NOT_FOUND: KMS policy %', p_target_id USING ERRCODE = 'P0002';
  END IF;
  created_by := NULL;
END $$;

CREATE FUNCTION ledger.l6d_resolve_network_policy(p_tenant_id uuid, p_target_id uuid,
                                                  OUT target_revision bigint, OUT created_by uuid)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, ledger AS $$
BEGIN
  SELECT t.network_policy_revision INTO target_revision FROM ledger.tenants t
   WHERE t.id = p_tenant_id AND p_target_id = p_tenant_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'NOT_FOUND: network policy %', p_target_id USING ERRCODE = 'P0002';
  END IF;
  created_by := NULL;
END $$;

ALTER FUNCTION ledger.l6d_resolve_kms_policy(uuid,uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.l6d_resolve_kms_policy(uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.l6d_resolve_kms_policy(uuid,uuid) TO il_erp_guard;
ALTER FUNCTION ledger.l6d_resolve_network_policy(uuid,uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.l6d_resolve_network_policy(uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.l6d_resolve_network_policy(uuid,uuid) TO il_erp_guard;

INSERT INTO ledger.approval_action_registry (action_type, resolver, console_only, allowed_approver_roles,
                                            registered_in_migration)
VALUES ('ROTATE_KMS_KEY', 'ledger.l6d_resolve_kms_policy(uuid,uuid)', true, '{OWNER}', '0214_l6d_approvals_and_console.sql'),
       ('MANAGE_IP_ALLOWLIST', 'ledger.l6d_resolve_network_policy(uuid,uuid)', true, '{OWNER}',
        '0214_l6d_approvals_and_console.sql');

-- ---------------------------------------------------------------- the console actor (OWNER / BOOKKEEPER, never MCP / AGENT)
CREATE FUNCTION ledger._l6d_console_actor(p_owner_only boolean DEFAULT false)
RETURNS ledger.users
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context;
  u ledger.users;
BEGIN
  c := ledger.l5_ctx();
  IF c.channel = 'MCP' OR c.key_class = 'AGENT' THEN
    RAISE EXCEPTION 'CONSOLE_ONLY_ACTION: the security console is not available on channel % / key class %', c.channel,
      COALESCE(c.key_class, c.credential_kind) USING ERRCODE = 'L5403';
  END IF;
  SELECT * INTO u FROM ledger.users x WHERE x.tenant_id = c.tenant_id AND x.id = c.actor_user_id;
  IF u.id IS NULL OR NOT u.is_active
     OR u.role NOT IN ('OWNER','BOOKKEEPER') OR (p_owner_only AND u.role <> 'OWNER') THEN
    RAISE EXCEPTION 'SECURITY_ROLE_REQUIRED: this needs an active %', CASE WHEN p_owner_only THEN 'OWNER' ELSE 'OWNER or BOOKKEEPER' END
      USING ERRCODE = 'L5403';
  END IF;
  RETURN u;
END;
$$;

CREATE FUNCTION ledger._l6d_change_keys_check(p_change jsonb, p_allowed text[])
RETURNS void
LANGUAGE plpgsql
IMMUTABLE
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  k text;
BEGIN
  IF p_change IS NULL OR jsonb_typeof(p_change) <> 'object' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: the change must be a JSON object' USING ERRCODE = 'L5422';
  END IF;
  FOR k IN SELECT jsonb_object_keys(p_change) LOOP
    IF NOT k = ANY (p_allowed) THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: unknown field % (allowed: %)', k, array_to_string(p_allowed, ', ') USING ERRCODE = 'L5422';
    END IF;
  END LOOP;
END;
$$;

-- ---------------------------------------------------------------- KMS change -> canonical payload (preview and commit)
CREATE FUNCTION ledger._l6d_kms_change_payload(t ledger.tenants, p_change jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_op      text := p_change ->> 'op';
  v_purpose text := p_change ->> 'key_purpose';
  v_year    smallint;
  v_ver     integer;
  v_active  ledger.tenant_kms_keys;
  v_target  ledger.tenant_kms_keys;
  v_max     integer;
  v_dek     bytea;
  v_sdek    bytea;
  v_prot    date;
BEGIN
  PERFORM ledger._l6d_change_keys_check(p_change, ARRAY['op','key_purpose','retention_tax_year','key_version','kms_provider',
            'kms_key_ref','secondary_wrap_provider','secondary_key_ref','wrapped_dek_hex','secondary_wrapped_dek_hex',
            'protects_until']);
  IF v_op IS NULL OR v_op NOT IN ('PROVISION','ROTATE','RETIRE','SHRED') THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: op must be PROVISION, ROTATE, RETIRE or SHRED' USING ERRCODE = 'L5422';
  END IF;
  IF v_purpose IS NULL OR v_purpose NOT IN ('SECRETS_VAULT','OAUTH_SECRETS','MFA_SECRETS','CRM_CONSENT_HMAC','AP_ATTACHMENTS',
                                            'BACKUP_ENCRYPT') THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: unknown key_purpose %', v_purpose USING ERRCODE = 'L5422';
  END IF;
  BEGIN
    v_year := CASE WHEN v_purpose = 'AP_ATTACHMENTS'
                   THEN COALESCE((p_change ->> 'retention_tax_year')::smallint, extract(year FROM now())::smallint) END;
    v_ver  := (p_change ->> 'key_version')::integer;
    v_dek  := decode(p_change ->> 'wrapped_dek_hex', 'hex');
    v_sdek := decode(p_change ->> 'secondary_wrapped_dek_hex', 'hex');
    v_prot := (p_change ->> 'protects_until')::date;
  EXCEPTION WHEN others THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: retention_tax_year / key_version are integers, protects_until a date, DEKs hex'
      USING ERRCODE = 'L5422';
  END;
  IF v_purpose <> 'AP_ATTACHMENTS' AND p_change ? 'retention_tax_year' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: retention_tax_year is only for AP_ATTACHMENTS keys' USING ERRCODE = 'L5422';
  END IF;

  SELECT * INTO v_active FROM ledger.tenant_kms_keys k
   WHERE k.tenant_id = t.id AND k.environment = t.environment AND k.key_purpose = v_purpose
     AND COALESCE(k.retention_tax_year, 0) = COALESCE(v_year, 0) AND k.status = 'ACTIVE';
  SELECT max(k.key_version) INTO v_max FROM ledger.tenant_kms_keys k
   WHERE k.tenant_id = t.id AND k.environment = t.environment AND k.key_purpose = v_purpose;

  IF v_op IN ('PROVISION','ROTATE') THEN
    IF v_ver IS NOT NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: the server picks the new key_version' USING ERRCODE = 'L5422';
    END IF;
    IF (p_change ->> 'kms_provider') IS NULL OR (p_change ->> 'kms_key_ref') IS NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: kms_provider and kms_key_ref are required' USING ERRCODE = 'L5422';
    END IF;
    IF v_op = 'PROVISION' AND v_active.id IS NOT NULL THEN
      RAISE EXCEPTION 'KMS_KEY_EXISTS: % already has ACTIVE version % (use ROTATE)', v_purpose, v_active.key_version
        USING ERRCODE = 'L5409';
    END IF;
    IF v_op = 'ROTATE' AND v_active.id IS NULL THEN
      RAISE EXCEPTION 'KMS_NO_ACTIVE_KEY: % has no ACTIVE key to rotate (use PROVISION)', v_purpose USING ERRCODE = 'L5409';
    END IF;
    IF v_op = 'ROTATE' AND EXISTS (SELECT 1 FROM ledger.tenant_kms_keys k
                                    WHERE k.tenant_id = t.id AND k.environment = t.environment AND k.key_purpose = v_purpose
                                      AND COALESCE(k.retention_tax_year, 0) = COALESCE(v_year, 0) AND k.status = 'ROTATING') THEN
      RAISE EXCEPTION 'KMS_ROTATION_IN_PROGRESS: retire the ROTATING % key (after re-wrapping) before the next rotation', v_purpose
        USING ERRCODE = 'L5409';
    END IF;
    RETURN jsonb_strip_nulls(jsonb_build_object(
      'action', 'ROTATE_KMS_KEY', 'tenant_id', t.id::text, 'environment', t.environment, 'op', v_op,
      'key_purpose', v_purpose, 'retention_tax_year', v_year,
      'from_version', v_active.key_version, 'new_version', COALESCE(v_max, 0) + 1,
      'kms_provider', p_change ->> 'kms_provider', 'kms_key_ref', p_change ->> 'kms_key_ref',
      'secondary_wrap_provider', p_change ->> 'secondary_wrap_provider', 'secondary_key_ref', p_change ->> 'secondary_key_ref',
      'wrapped_dek_hex', encode(v_dek, 'hex'), 'secondary_wrapped_dek_hex', encode(v_sdek, 'hex'),
      'protects_until', v_prot::text));
  END IF;

  -- RETIRE / SHRED name one existing version
  IF v_ver IS NULL OR (p_change - 'op' - 'key_purpose' - 'key_version' - 'retention_tax_year') <> '{}'::jsonb THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: % takes key_purpose, key_version (and retention_tax_year for AP_ATTACHMENTS) only', v_op
      USING ERRCODE = 'L5422';
  END IF;
  SELECT * INTO v_target FROM ledger.tenant_kms_keys k
   WHERE k.tenant_id = t.id AND k.environment = t.environment AND k.key_purpose = v_purpose AND k.key_version = v_ver;
  IF v_target.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: % key version %', v_purpose, v_ver USING ERRCODE = 'P0002';
  END IF;
  IF v_op = 'RETIRE' AND v_target.status <> 'ROTATING' THEN
    RAISE EXCEPTION 'KMS_LIFECYCLE: only a ROTATING key is retired (version % is %)', v_ver, v_target.status USING ERRCODE = 'L5409';
  END IF;
  IF v_op = 'SHRED' AND v_target.status <> 'RETIRED' THEN
    RAISE EXCEPTION 'KMS_LIFECYCLE: only a RETIRED key is shredded (version % is %)', v_ver, v_target.status USING ERRCODE = 'L5409';
  END IF;
  RETURN jsonb_strip_nulls(jsonb_build_object(
    'action', 'ROTATE_KMS_KEY', 'tenant_id', t.id::text, 'environment', t.environment, 'op', v_op,
    'key_purpose', v_purpose, 'retention_tax_year', v_target.retention_tax_year, 'key_version', v_ver,
    'kms_key_id', v_target.id::text, 'kms_provider', v_target.kms_provider, 'kms_key_ref', v_target.kms_key_ref,
    'from_status', v_target.status));
END;
$$;

CREATE FUNCTION ledger.l6d_kms_preview(p_change jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  u ledger.users := ledger._l6d_console_actor(false);
  t ledger.tenants;
BEGIN
  SELECT * INTO t FROM ledger.tenants x WHERE x.id = u.tenant_id;
  RETURN ledger.approval_preview_open('ROTATE_KMS_KEY', t.id, ledger._l6d_kms_change_payload(t, p_change));
END;
$$;

CREATE FUNCTION ledger.l6d_kms_commit(p_change jsonb, p_approval_token_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  u       ledger.users := ledger._l6d_console_actor(false);
  t       ledger.tenants;
  p       jsonb;
  v_old   ledger.tenant_kms_keys;
  v_new   ledger.tenant_kms_keys;
  v_kind  text;
BEGIN
  SELECT * INTO t FROM ledger.tenants x WHERE x.id = u.tenant_id FOR NO KEY UPDATE;
  p := ledger._l6d_kms_change_payload(t, p_change);
  PERFORM ledger.require_human_approval('ROTATE_KMS_KEY', t.id, p_approval_token_id, ledger.jcs_sha256(p));

  IF p ->> 'op' IN ('PROVISION','ROTATE') THEN
    IF p ->> 'op' = 'ROTATE' THEN
      SELECT * INTO v_old FROM ledger.tenant_kms_keys k
       WHERE k.tenant_id = t.id AND k.environment = t.environment AND k.key_purpose = p ->> 'key_purpose'
         AND k.key_version = (p ->> 'from_version')::integer FOR UPDATE;
      UPDATE ledger.tenant_kms_keys k SET status = 'ROTATING' WHERE k.id = v_old.id;
    END IF;
    INSERT INTO ledger.tenant_kms_keys (tenant_id, environment, key_purpose, retention_tax_year, key_version, kms_provider,
           kms_key_ref, wrapped_dek, secondary_wrap_provider, secondary_key_ref, secondary_wrapped_dek, protects_until, rotated_by)
    VALUES (t.id, t.environment, p ->> 'key_purpose', (p ->> 'retention_tax_year')::smallint, (p ->> 'new_version')::integer,
            p ->> 'kms_provider', p ->> 'kms_key_ref', decode(p ->> 'wrapped_dek_hex', 'hex'), p ->> 'secondary_wrap_provider',
            p ->> 'secondary_key_ref', decode(p ->> 'secondary_wrapped_dek_hex', 'hex'), (p ->> 'protects_until')::date, u.id)
    RETURNING * INTO v_new;
    v_kind := CASE p ->> 'op' WHEN 'PROVISION' THEN 'INITIAL_PROVISION' ELSE 'ROTATED_IN' END;
  ELSE
    SELECT * INTO v_new FROM ledger.tenant_kms_keys k WHERE k.tenant_id = t.id AND k.id = (p ->> 'kms_key_id')::uuid FOR UPDATE;
    IF p ->> 'op' = 'RETIRE' THEN
      UPDATE ledger.tenant_kms_keys k SET status = 'RETIRED' WHERE k.id = v_new.id RETURNING * INTO v_new;
      v_kind := 'RETIRED';
    ELSE
      UPDATE ledger.tenant_kms_keys k SET status = 'SHREDDED' WHERE k.id = v_new.id RETURNING * INTO v_new;
      v_kind := 'SHREDDED';
    END IF;
  END IF;
  INSERT INTO ledger.kms_key_events (tenant_id, kms_key_id, event_kind, approval_token_id, actor_user_id)
  VALUES (t.id, v_new.id, v_kind, p_approval_token_id, u.id);
  UPDATE ledger.tenants x SET kms_revision = x.kms_revision + 1 WHERE x.id = t.id;

  RETURN jsonb_build_object('op', p ->> 'op', 'event_kind', v_kind, 'kms_key_id', v_new.id::text,
                            'key_purpose', v_new.key_purpose, 'key_version', v_new.key_version, 'status', v_new.status,
                            'previous_version', v_old.key_version, 'previous_status', CASE WHEN v_old.id IS NOT NULL THEN 'ROTATING' END,
                            'kms_revision', t.kms_revision + 1);
END;
$$;

-- ---------------------------------------------------------------- IP allowlist change -> canonical payload
CREATE FUNCTION ledger._l6d_ipal_change_payload(t ledger.tenants, p_change jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_op   text := p_change ->> 'op';
  v_ch   text := p_change ->> 'channel';
  v_cidr cidr;
  v_exp  timestamptz;
  a      ledger.tenant_ip_allowlists;
BEGIN
  IF v_op IS NULL OR v_op NOT IN ('ADD','DEACTIVATE','SET_MODE') THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: op must be ADD, DEACTIVATE or SET_MODE' USING ERRCODE = 'L5422';
  END IF;
  IF v_op = 'ADD' THEN
    PERFORM ledger._l6d_change_keys_check(p_change, ARRAY['op','channel','cidr','label','applies_to_role','expires_at']);
    IF v_ch IS NULL OR v_ch NOT IN ('CONSOLE','REST','MCP') THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: channel must be CONSOLE, REST or MCP' USING ERRCODE = 'L5422';
    END IF;
    BEGIN
      v_cidr := (p_change ->> 'cidr')::cidr;
      v_exp  := (p_change ->> 'expires_at')::timestamptz;
    EXCEPTION WHEN others THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: cidr must be a CIDR (host bits zero) and expires_at a timestamp' USING ERRCODE = 'L5422';
    END;
    IF v_cidr IS NULL OR length(btrim(COALESCE(p_change ->> 'label', ''))) = 0 THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: cidr and label are required' USING ERRCODE = 'L5422';
    END IF;
    IF v_exp IS NOT NULL AND v_exp <= now() THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: expires_at is in the past' USING ERRCODE = 'L5422';
    END IF;
    IF EXISTS (SELECT 1 FROM ledger.tenant_ip_allowlists x
                WHERE x.tenant_id = t.id AND x.environment = t.environment AND x.channel = v_ch AND x.is_active
                  AND COALESCE(x.applies_to_role, '*') = COALESCE(p_change ->> 'applies_to_role', '*') AND x.cidr = v_cidr) THEN
      RAISE EXCEPTION 'IPAL_DUPLICATE: % is already allowed on %', v_cidr, v_ch USING ERRCODE = 'L5409';
    END IF;
    RETURN jsonb_strip_nulls(jsonb_build_object(
      'action', 'MANAGE_IP_ALLOWLIST', 'tenant_id', t.id::text, 'environment', t.environment, 'op', v_op,
      'channel', v_ch, 'cidr', v_cidr::text, 'label', btrim(p_change ->> 'label'),
      'applies_to_role', p_change ->> 'applies_to_role',
      'expires_at', to_char(v_exp AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
      'channel_mode', ledger._l6d_ipal_mode(t, v_ch)));
  ELSIF v_op = 'DEACTIVATE' THEN
    PERFORM ledger._l6d_change_keys_check(p_change, ARRAY['op','allowlist_id']);
    BEGIN
      SELECT * INTO a FROM ledger.tenant_ip_allowlists x
       WHERE x.tenant_id = t.id AND x.id = (p_change ->> 'allowlist_id')::uuid;
    EXCEPTION WHEN invalid_text_representation THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: allowlist_id must be a uuid' USING ERRCODE = 'L5422';
    END;
    IF a.id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: allowlist row %', p_change ->> 'allowlist_id' USING ERRCODE = 'P0002';
    END IF;
    IF NOT a.is_active THEN
      RAISE EXCEPTION 'IPAL_ALREADY_INACTIVE: allowlist row % was deactivated at %', a.id, a.deactivated_at USING ERRCODE = 'L5409';
    END IF;
    RETURN jsonb_strip_nulls(jsonb_build_object(
      'action', 'MANAGE_IP_ALLOWLIST', 'tenant_id', t.id::text, 'environment', t.environment, 'op', v_op,
      'allowlist_id', a.id::text, 'channel', a.channel, 'cidr', a.cidr::text, 'label', a.label,
      'applies_to_role', a.applies_to_role, 'channel_mode', ledger._l6d_ipal_mode(t, a.channel)));
  END IF;
  -- SET_MODE
  PERFORM ledger._l6d_change_keys_check(p_change, ARRAY['op','channel','mode']);
  IF v_ch IS NULL OR v_ch NOT IN ('CONSOLE','REST','MCP') OR (p_change ->> 'mode') IS NULL
     OR (p_change ->> 'mode') NOT IN ('OFF','ENFORCE') THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: SET_MODE needs channel CONSOLE|REST|MCP and mode OFF|ENFORCE' USING ERRCODE = 'L5422';
  END IF;
  IF ledger._l6d_ipal_mode(t, v_ch) = p_change ->> 'mode' THEN
    RAISE EXCEPTION 'IPAL_MODE_UNCHANGED: % is already %', v_ch, p_change ->> 'mode' USING ERRCODE = 'L5409';
  END IF;
  RETURN jsonb_build_object('action', 'MANAGE_IP_ALLOWLIST', 'tenant_id', t.id::text, 'environment', t.environment,
                            'op', v_op, 'channel', v_ch, 'from_mode', ledger._l6d_ipal_mode(t, v_ch), 'mode', p_change ->> 'mode',
                            'active_rows', (SELECT count(*) FROM ledger.tenant_ip_allowlists x
                                             WHERE x.tenant_id = t.id AND x.environment = t.environment AND x.channel = v_ch
                                               AND x.is_active AND (x.expires_at IS NULL OR x.expires_at > now())));
END;
$$;

CREATE FUNCTION ledger.l6d_ipal_preview(p_change jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  u ledger.users := ledger._l6d_console_actor(false);
  t ledger.tenants;
BEGIN
  SELECT * INTO t FROM ledger.tenants x WHERE x.id = u.tenant_id;
  RETURN ledger.approval_preview_open('MANAGE_IP_ALLOWLIST', t.id, ledger._l6d_ipal_change_payload(t, p_change));
END;
$$;

CREATE FUNCTION ledger.l6d_ipal_commit(p_change jsonb, p_approval_token_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  u     ledger.users := ledger._l6d_console_actor(false);
  t     ledger.tenants;
  p     jsonb;
  v_id  uuid;
BEGIN
  SELECT * INTO t FROM ledger.tenants x WHERE x.id = u.tenant_id FOR NO KEY UPDATE;
  p := ledger._l6d_ipal_change_payload(t, p_change);
  PERFORM ledger.require_human_approval('MANAGE_IP_ALLOWLIST', t.id, p_approval_token_id, ledger.jcs_sha256(p));

  IF p ->> 'op' = 'ADD' THEN
    INSERT INTO ledger.tenant_ip_allowlists (tenant_id, environment, channel, applies_to_role, cidr, label, expires_at,
           approval_token_id, created_by)
    VALUES (t.id, t.environment, p ->> 'channel', p ->> 'applies_to_role', (p ->> 'cidr')::cidr, p ->> 'label',
            (p ->> 'expires_at')::timestamptz, p_approval_token_id, u.id)
    RETURNING id INTO v_id;
    UPDATE ledger.tenants x SET network_policy_revision = x.network_policy_revision + 1 WHERE x.id = t.id;
  ELSIF p ->> 'op' = 'DEACTIVATE' THEN
    UPDATE ledger.tenant_ip_allowlists x
       SET is_active = false, deactivated_at = now(), deactivated_by = u.id, deactivation_approval_token_id = p_approval_token_id
     WHERE x.tenant_id = t.id AND x.id = (p ->> 'allowlist_id')::uuid
    RETURNING id INTO v_id;
    UPDATE ledger.tenants x SET network_policy_revision = x.network_policy_revision + 1 WHERE x.id = t.id;
  ELSE
    UPDATE ledger.tenants x
       SET ipal_console_mode = CASE WHEN p ->> 'channel' = 'CONSOLE' THEN p ->> 'mode' ELSE x.ipal_console_mode END,
           ipal_rest_mode    = CASE WHEN p ->> 'channel' = 'REST'    THEN p ->> 'mode' ELSE x.ipal_rest_mode END,
           ipal_mcp_mode     = CASE WHEN p ->> 'channel' = 'MCP'     THEN p ->> 'mode' ELSE x.ipal_mcp_mode END,
           network_policy_revision = x.network_policy_revision + 1
     WHERE x.id = t.id;
  END IF;
  -- the same check the deferred constraint triggers run at COMMIT, here for an early and clear error
  PERFORM ledger._l6d_ipal_assert_no_lockout(t.id);
  RETURN jsonb_strip_nulls(jsonb_build_object('op', p ->> 'op', 'allowlist_id', v_id::text, 'channel', p ->> 'channel',
                                              'mode', p ->> 'mode', 'network_policy_revision', t.network_policy_revision + 1));
END;
$$;

-- ---------------------------------------------------------------- OWNER emergency bypass (24 h delay, 2 h window)
CREATE FUNCTION ledger.l6d_ipal_bypass_request(p_hw_mfa_factor_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  u ledger.users := ledger._l6d_console_actor(true);
  c ledger.request_context := ledger.l5_ctx();
  g ledger.ip_allowlist_bypass_grants;
BEGIN
  IF c.credential_kind <> 'CONSOLE_SESSION' THEN
    RAISE EXCEPTION 'CONSOLE_ONLY_ACTION: a bypass grant is requested from the OWNER''s own console session' USING ERRCODE = 'L5403';
  END IF;
  PERFORM 1 FROM ledger.tenants x WHERE x.id = u.tenant_id FOR NO KEY UPDATE;
  INSERT INTO ledger.ip_allowlist_bypass_grants (tenant_id, user_id, hw_mfa_factor_id, usable_from, expires_at)
  VALUES (u.tenant_id, u.id, p_hw_mfa_factor_id, now() + INTERVAL '24 hours', now() + INTERVAL '26 hours')
  RETURNING * INTO g;
  RETURN jsonb_build_object('bypass_grant_id', g.id::text, 'requested_at', g.requested_at, 'usable_from', g.usable_from,
                            'expires_at', g.expires_at, 'channel', 'CONSOLE');
END;
$$;

CREATE FUNCTION ledger.l6d_ipal_bypass_cancel(p_bypass_grant_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  u ledger.users := ledger._l6d_console_actor(true);
  g ledger.ip_allowlist_bypass_grants;
BEGIN
  PERFORM 1 FROM ledger.tenants x WHERE x.id = u.tenant_id FOR NO KEY UPDATE;
  SELECT * INTO g FROM ledger.ip_allowlist_bypass_grants x WHERE x.tenant_id = u.tenant_id AND x.id = p_bypass_grant_id FOR UPDATE;
  IF g.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: bypass grant %', p_bypass_grant_id USING ERRCODE = 'P0002';
  END IF;
  IF g.cancelled_at IS NOT NULL OR g.used_at IS NOT NULL OR g.expires_at <= now() THEN
    RAISE EXCEPTION 'IPAL_BYPASS_CLOSED: the grant is already cancelled, used or expired' USING ERRCODE = 'L5409';
  END IF;
  UPDATE ledger.ip_allowlist_bypass_grants x SET cancelled_at = now(), cancelled_by = u.id WHERE x.id = g.id RETURNING * INTO g;
  RETURN jsonb_build_object('bypass_grant_id', g.id::text, 'cancelled_at', g.cancelled_at, 'cancelled_by', g.cancelled_by::text);
END;
$$;

-- ---------------------------------------------------------------- console reads (metadata only: never a DEK, never a token)
CREATE FUNCTION ledger.l6d_kms_keys_list()
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  u ledger.users := ledger._l6d_console_actor(false);
BEGIN
  RETURN jsonb_build_object(
    'kms_revision', (SELECT t.kms_revision FROM ledger.tenants t WHERE t.id = u.tenant_id),
    'keys', COALESCE((SELECT jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
              'kms_key_id', k.id::text, 'environment', k.environment, 'key_purpose', k.key_purpose,
              'retention_tax_year', k.retention_tax_year, 'key_version', k.key_version, 'kms_provider', k.kms_provider,
              'kms_key_ref', k.kms_key_ref, 'secondary_wrap_provider', k.secondary_wrap_provider, 'status', k.status,
              'has_wrapped_dek', k.wrapped_dek IS NOT NULL, 'protects_until', k.protects_until, 'activated_at', k.activated_at,
              'retired_at', k.retired_at, 'shredded_at', k.shredded_at))
              ORDER BY k.key_purpose, k.retention_tax_year NULLS FIRST, k.key_version)
       FROM ledger.tenant_kms_keys k WHERE k.tenant_id = u.tenant_id), '[]'::jsonb));
END;
$$;

CREATE FUNCTION ledger.l6d_kms_events_list(p_kms_key_id uuid DEFAULT NULL, p_limit integer DEFAULT 100)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  u ledger.users := ledger._l6d_console_actor(false);
BEGIN
  RETURN COALESCE((SELECT jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
            'event_id', e.id::text, 'kms_key_id', e.kms_key_id::text, 'event_kind', e.event_kind,
            'approval_token_id', e.approval_token_id::text, 'actor_user_id', e.actor_user_id::text, 'created_at', e.created_at))
            ORDER BY e.created_at DESC, e.id DESC)
     FROM (SELECT * FROM ledger.kms_key_events x
            WHERE x.tenant_id = u.tenant_id AND (p_kms_key_id IS NULL OR x.kms_key_id = p_kms_key_id)
            ORDER BY x.created_at DESC, x.id DESC LIMIT LEAST(GREATEST(COALESCE(p_limit, 100), 1), 500)) e), '[]'::jsonb);
END;
$$;

CREATE FUNCTION ledger.l6d_ipal_list()
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  u ledger.users := ledger._l6d_console_actor(false);
  t ledger.tenants;
BEGIN
  SELECT * INTO t FROM ledger.tenants x WHERE x.id = u.tenant_id;
  RETURN jsonb_build_object(
    'network_policy_revision', t.network_policy_revision,
    'modes', jsonb_build_object('CONSOLE', t.ipal_console_mode, 'REST', t.ipal_rest_mode, 'MCP', t.ipal_mcp_mode),
    'rows', COALESCE((SELECT jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
              'allowlist_id', a.id::text, 'channel', a.channel, 'applies_to_role', a.applies_to_role, 'cidr', a.cidr::text,
              'label', a.label, 'is_active', a.is_active, 'expires_at', a.expires_at, 'deactivated_at', a.deactivated_at,
              'created_by', a.created_by::text, 'created_at', a.created_at)) ORDER BY a.channel, a.created_at)
       FROM ledger.tenant_ip_allowlists a WHERE a.tenant_id = t.id AND a.environment = t.environment), '[]'::jsonb),
    'bypass_grants', COALESCE((SELECT jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
              'bypass_grant_id', g.id::text, 'user_id', g.user_id::text, 'requested_at', g.requested_at,
              'usable_from', g.usable_from, 'expires_at', g.expires_at, 'used_at', g.used_at, 'cancelled_at', g.cancelled_at,
              'cancelled_by', g.cancelled_by::text)) ORDER BY g.requested_at DESC)
       FROM ledger.ip_allowlist_bypass_grants g WHERE g.tenant_id = t.id), '[]'::jsonb));
END;
$$;

CREATE FUNCTION ledger.l6d_scan_jobs_list(p_status text DEFAULT NULL, p_limit integer DEFAULT 100)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  u ledger.users := ledger._l6d_console_actor(false);
BEGIN
  RETURN COALESCE((SELECT jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
            'scan_job_id', j.id::text, 'source_kind', j.source_kind, 'ap_inbox_file_id', j.ap_inbox_file_id::text,
            'scan_status', j.scan_status, 'attempt_count', j.attempt_count, 'detected_mime', j.detected_mime,
            'file_size_bytes', j.file_size_bytes, 'engine_name', j.engine_name, 'signatures_version', j.signatures_version,
            'reason', j.engine_verdict_jsonb ->> 'reason', 'scanned_at', j.scanned_at, 'created_at', j.created_at))
            ORDER BY j.created_at DESC, j.id DESC)
     FROM (SELECT * FROM ledger.attachment_scan_jobs x
            WHERE x.tenant_id = u.tenant_id AND (p_status IS NULL OR x.scan_status = p_status)
            ORDER BY x.created_at DESC, x.id DESC LIMIT LEAST(GREATEST(COALESCE(p_limit, 100), 1), 500)) j), '[]'::jsonb);
END;
$$;

-- ---------------------------------------------------------------- worker KMS lookups (the wrapped DEK only; the KMS unwraps it)
CREATE FUNCTION ledger.l6d_kms_key_for_encrypt(p_tenant_id uuid, p_environment text, p_key_purpose text,
                                               p_retention_tax_year smallint DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  k ledger.tenant_kms_keys;
BEGIN
  SELECT * INTO k FROM ledger.tenant_kms_keys x
   WHERE x.tenant_id = p_tenant_id AND x.environment = p_environment AND x.key_purpose = p_key_purpose
     AND COALESCE(x.retention_tax_year, 0) = COALESCE(p_retention_tax_year, 0) AND x.status = 'ACTIVE';
  IF k.id IS NULL THEN
    RAISE EXCEPTION 'KMS_NO_ACTIVE_KEY: no ACTIVE % key' , p_key_purpose USING ERRCODE = 'L5409';
  END IF;
  IF k.wrapped_dek IS NULL THEN
    RAISE EXCEPTION 'KMS_DEK_NOT_ATTACHED: the ACTIVE % key (version %) has no wrapped DEK yet', p_key_purpose, k.key_version
      USING ERRCODE = 'L5409';
  END IF;
  RETURN jsonb_build_object('kms_key_id', k.id::text, 'key_purpose', k.key_purpose, 'key_version', k.key_version,
                            'kms_provider', k.kms_provider, 'kms_key_ref', k.kms_key_ref,
                            'wrapped_dek_hex', encode(k.wrapped_dek, 'hex'));
END;
$$;

CREATE FUNCTION ledger.l6d_kms_key_for_decrypt(p_tenant_id uuid, p_environment text, p_key_purpose text, p_key_version integer)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  k ledger.tenant_kms_keys;
BEGIN
  SELECT * INTO k FROM ledger.tenant_kms_keys x
   WHERE x.tenant_id = p_tenant_id AND x.environment = p_environment AND x.key_purpose = p_key_purpose
     AND x.key_version = p_key_version;
  IF k.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: % key version %', p_key_purpose, p_key_version USING ERRCODE = 'P0002';
  END IF;
  IF k.status = 'SHREDDED' THEN   -- crypto-shredded: the ciphertext is permanently unreadable
    RAISE EXCEPTION 'KMS_KEY_SHREDDED: % key version % was shredded at %', p_key_purpose, p_key_version, k.shredded_at
      USING ERRCODE = 'L5410';
  END IF;
  IF k.wrapped_dek IS NULL THEN
    RAISE EXCEPTION 'KMS_DEK_NOT_ATTACHED: % key version % has no wrapped DEK', p_key_purpose, p_key_version USING ERRCODE = 'L5409';
  END IF;
  RETURN jsonb_build_object('kms_key_id', k.id::text, 'key_purpose', k.key_purpose, 'key_version', k.key_version,
                            'status', k.status, 'kms_provider', k.kms_provider, 'kms_key_ref', k.kms_key_ref,
                            'wrapped_dek_hex', encode(k.wrapped_dek, 'hex'),
                            'secondary_wrap_provider', k.secondary_wrap_provider, 'secondary_key_ref', k.secondary_key_ref,
                            'secondary_wrapped_dek_hex', encode(k.secondary_wrapped_dek, 'hex'));
END;
$$;

CREATE FUNCTION ledger.l6d_kms_attach_wrapped_dek(p_tenant_id uuid, p_kms_key_id uuid, p_wrapped_dek bytea,
                                                  p_secondary_wrapped_dek bytea DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  k ledger.tenant_kms_keys;
BEGIN
  SELECT * INTO k FROM ledger.tenant_kms_keys x WHERE x.tenant_id = p_tenant_id AND x.id = p_kms_key_id FOR UPDATE;
  IF k.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: KMS key %', p_kms_key_id USING ERRCODE = 'P0002';
  END IF;
  IF k.status <> 'ACTIVE' THEN
    RAISE EXCEPTION 'KMS_LIFECYCLE: a wrapped DEK is attached to an ACTIVE key only (key is %)', k.status USING ERRCODE = 'L5409';
  END IF;
  -- set-once is enforced by the tenant_kms_keys guard (0210)
  UPDATE ledger.tenant_kms_keys x
     SET wrapped_dek = COALESCE(x.wrapped_dek, p_wrapped_dek),
         secondary_wrapped_dek = CASE WHEN x.secondary_wrap_provider IS NULL THEN x.secondary_wrapped_dek
                                      ELSE COALESCE(x.secondary_wrapped_dek, p_secondary_wrapped_dek) END
   WHERE x.id = k.id
  RETURNING * INTO k;
  IF k.wrapped_dek IS DISTINCT FROM p_wrapped_dek THEN   -- a wrapped DEK is ciphertext, not a secret: plain compare
    RAISE EXCEPTION 'KMS_DEK_ALREADY_SET: key % already has a different wrapped DEK', k.id USING ERRCODE = 'L5409';
  END IF;
  RETURN jsonb_build_object('kms_key_id', k.id::text, 'key_version', k.key_version, 'has_wrapped_dek', true,
                            'has_secondary_wrapped_dek', k.secondary_wrapped_dek IS NOT NULL);
END;
$$;

-- ---------------------------------------------------------------- ownership and grants
DO $$
DECLARE
  f regprocedure;
  r text;
BEGIN
  FOREACH f IN ARRAY ARRAY[
      'ledger.tg_l6d_tenants_policy_guard()'::regprocedure,
      'ledger._l6d_console_actor(boolean)'::regprocedure,
      'ledger._l6d_change_keys_check(jsonb,text[])'::regprocedure,
      'ledger._l6d_kms_change_payload(ledger.tenants,jsonb)'::regprocedure,
      'ledger._l6d_ipal_change_payload(ledger.tenants,jsonb)'::regprocedure,
      'ledger.l6d_kms_preview(jsonb)'::regprocedure,
      'ledger.l6d_kms_commit(jsonb,uuid)'::regprocedure,
      'ledger.l6d_ipal_preview(jsonb)'::regprocedure,
      'ledger.l6d_ipal_commit(jsonb,uuid)'::regprocedure,
      'ledger.l6d_ipal_bypass_request(uuid)'::regprocedure,
      'ledger.l6d_ipal_bypass_cancel(uuid)'::regprocedure,
      'ledger.l6d_kms_keys_list()'::regprocedure,
      'ledger.l6d_kms_events_list(uuid,integer)'::regprocedure,
      'ledger.l6d_ipal_list()'::regprocedure,
      'ledger.l6d_scan_jobs_list(text,integer)'::regprocedure,
      'ledger.l6d_kms_key_for_encrypt(uuid,text,text,smallint)'::regprocedure,
      'ledger.l6d_kms_key_for_decrypt(uuid,text,text,integer)'::regprocedure,
      'ledger.l6d_kms_attach_wrapped_dek(uuid,uuid,bytea,bytea)'::regprocedure] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
  -- previews: the gateway's PREVIEW role
  GRANT EXECUTE ON FUNCTION ledger.l6d_kms_preview(jsonb) TO il_erp_preview;
  GRANT EXECUTE ON FUNCTION ledger.l6d_ipal_preview(jsonb) TO il_erp_preview;
  -- commits: TIER3_POST only (a console session with a fresh WebAuthn step-up)
  GRANT EXECUTE ON FUNCTION ledger.l6d_kms_commit(jsonb,uuid) TO il_erp_tier3_post;
  GRANT EXECUTE ON FUNCTION ledger.l6d_ipal_commit(jsonb,uuid) TO il_erp_tier3_post;
  -- console reads and the bypass request / cancel: any tier role (the function itself requires OWNER / BOOKKEEPER)
  FOREACH r IN ARRAY ARRAY['il_erp_tier1_ro','il_erp_tier2_draft','il_erp_tier2_issue','il_erp_tier3_post'] LOOP
    EXECUTE format('GRANT EXECUTE ON FUNCTION ledger.l6d_kms_keys_list() TO %I', r);
    EXECUTE format('GRANT EXECUTE ON FUNCTION ledger.l6d_kms_events_list(uuid,integer) TO %I', r);
    EXECUTE format('GRANT EXECUTE ON FUNCTION ledger.l6d_ipal_list() TO %I', r);
    EXECUTE format('GRANT EXECUTE ON FUNCTION ledger.l6d_scan_jobs_list(text,integer) TO %I', r);
    EXECUTE format('GRANT EXECUTE ON FUNCTION ledger.l6d_ipal_bypass_request(uuid) TO %I', r);
    EXECUTE format('GRANT EXECUTE ON FUNCTION ledger.l6d_ipal_bypass_cancel(uuid) TO %I', r);
  END LOOP;
  -- worker key lookups: the platform workers that encrypt / decrypt tenant secrets and attachments
  FOREACH r IN ARRAY ARRAY['il_erp_sig_verifier','il_erp_shaam_worker','il_erp_treasury_worker','il_erp_webhook_worker',
                           'il_erp_backup_verifier'] LOOP
    EXECUTE format('GRANT EXECUTE ON FUNCTION ledger.l6d_kms_key_for_encrypt(uuid,text,text,smallint) TO %I', r);
    EXECUTE format('GRANT EXECUTE ON FUNCTION ledger.l6d_kms_key_for_decrypt(uuid,text,text,integer) TO %I', r);
    EXECUTE format('GRANT EXECUTE ON FUNCTION ledger.l6d_kms_attach_wrapped_dek(uuid,uuid,bytea,bytea) TO %I', r);
  END LOOP;
END $$;
