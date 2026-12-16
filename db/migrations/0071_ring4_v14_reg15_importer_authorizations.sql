-- ============================================================================
-- 0071 — Ring 4 v1.4 regulatory appendix: REG-15 importer / customs-broker authorizations
--        (#70 importer_authorizations; spec §5.2 #2, torture test §5.3 #46)
--
-- Owns:
--   ledger.r4_register_importer_authorization(tenant, payload)      register a 168 POA / annual declaration
--   ledger.r4_renew_importer_authorization(tenant, id, valid_to)    renewal -> re-arms the 30d/7d alerts
--   ledger.r4_revoke_importer_authorization(tenant, id, reason)
--   ledger.check_importer_authorization_expiry_alerts(tenant, as_of) the daily 07:00 job (spec signature)
--   tg_importer_auth_rearm_alerts                                    BEFORE UPDATE OF valid_to
--   ledger.r4_check_importer_authorization(tenant, decl_date, settlement_mode, broker_supplier_id)
--   ledger.r4_check_customs_declaration_authorization(tenant, declaration_id)
--       the smart-card gate Pack B calls from post_customs_declaration() / post_import_vat_declaration()
--       (raises CUSTOMS_POA_OR_ANNUAL_DECL_EXPIRED / CUSTOMS_SMART_CARD_CERT_REQUIRED, SQLSTATE 23514 = HTTP 422)
-- Not owned: customs_declarations freeze / #89 reconcile triggers / the journal_vat_facts R guard (Pack B).
-- ============================================================================

-- "blank" for a smart-card certificate reference: btrim() only strips ASCII spaces, so a value made of
-- NBSP / zero-width / tab characters passes the #70 CHECK — this helper is the stricter test.
CREATE FUNCTION ledger._r4r_is_blank(p text)
RETURNS boolean
LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog
AS $$
  SELECT p IS NULL OR regexp_replace(p, '[[:space:]   -‏    　﻿]', '', 'g') = '';
$$;

-- ---------------------------------------------------------------------------
-- §1 guards on #70
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.tg_importer_auth_rearm_alerts()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF NEW.valid_to IS DISTINCT FROM OLD.valid_to THEN
    NEW.alert_30d_sent_at := NULL;
    NEW.alert_7d_sent_at  := NULL;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER tg_importer_auth_rearm_alerts
  BEFORE UPDATE OF valid_to ON ledger.importer_authorizations
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_importer_auth_rearm_alerts();
ALTER TABLE ledger.importer_authorizations ENABLE ALWAYS TRIGGER tg_importer_auth_rearm_alerts;

-- alert stamps are server-side (only the expiry job writes them); ACTIVE needs a real certificate;
-- broker POAs name a customs-broker supplier; REVOKED/EXPIRED are terminal
CREATE FUNCTION ledger.tg_r4r_importer_auth_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_job boolean := COALESCE((CASE WHEN pg_has_role(current_user, 'il_erp_guard', 'MEMBER') THEN current_setting('ledger.r4r_importer_alert_job', true) END) = NEW.tenant_id::text, false);
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF num_nonnulls(NEW.alert_30d_sent_at, NEW.alert_7d_sent_at) > 0 THEN
      RAISE EXCEPTION 'IMPORTER_AUTH_ALERT_SERVER_SIDE: alert stamps are written by check_importer_authorization_expiry_alerts() only'
        USING ERRCODE = '42501';
    END IF;
    IF NEW.status <> 'ACTIVE' THEN
      RAISE EXCEPTION 'IMPORTER_AUTH_STATUS_INVALID: authorizations are registered ACTIVE' USING ERRCODE = '23514';
    END IF;
  ELSE
    IF OLD.status IN ('EXPIRED','REVOKED') AND (NEW.status, NEW.valid_to, NEW.smart_card_cert_ref) IS DISTINCT FROM (OLD.status, OLD.valid_to, OLD.smart_card_cert_ref) THEN
      RAISE EXCEPTION 'IMPORTER_AUTH_TERMINAL: a % authorization is not renewed in place — register a new one', OLD.status
        USING ERRCODE = '23514';
    END IF;
    IF NOT v_job AND (NEW.alert_30d_sent_at, NEW.alert_7d_sent_at) IS DISTINCT FROM (OLD.alert_30d_sent_at, OLD.alert_7d_sent_at)
       AND NOT (NEW.alert_30d_sent_at IS NULL AND NEW.alert_7d_sent_at IS NULL AND NEW.valid_to IS DISTINCT FROM OLD.valid_to) THEN
      RAISE EXCEPTION 'IMPORTER_AUTH_ALERT_SERVER_SIDE: alert stamps are written by check_importer_authorization_expiry_alerts() only'
        USING ERRCODE = '42501';
    END IF;
    IF (NEW.tenant_id, NEW.auth_kind, NEW.customs_broker_supplier_id, NEW.valid_from)
       IS DISTINCT FROM (OLD.tenant_id, OLD.auth_kind, OLD.customs_broker_supplier_id, OLD.valid_from) THEN
      RAISE EXCEPTION 'IMPORTER_AUTH_IMMUTABLE: kind, broker and valid_from are frozen' USING ERRCODE = '23514';
    END IF;
  END IF;
  IF NEW.status = 'ACTIVE' AND ledger._r4r_is_blank(NEW.smart_card_cert_ref) THEN
    RAISE EXCEPTION 'CUSTOMS_SMART_CARD_CERT_REQUIRED: an ACTIVE authorization needs a smart-card certificate reference'
      USING ERRCODE = '23514';
  END IF;
  IF NEW.auth_kind = 'ANNUAL_IMPORTER_DECLARATION' AND NEW.customs_broker_supplier_id IS NOT NULL THEN
    RAISE EXCEPTION 'IMPORTER_AUTH_BROKER_MISPLACED: an annual importer declaration names no broker' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4r_importer_auth_guard
  BEFORE INSERT OR UPDATE ON ledger.importer_authorizations
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4r_importer_auth_guard();
ALTER TABLE ledger.importer_authorizations ENABLE ALWAYS TRIGGER trg_r4r_importer_auth_guard;
-- trigger order: "tg_importer_auth_rearm_alerts" < "trg_r4r_importer_auth_guard" (name order), so the guard sees the re-armed row

-- ---------------------------------------------------------------------------
-- §2 RPCs: register / renew / revoke
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4r_fy_end_plus_7y(p date)
RETURNS date
LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog
AS $$ SELECT (make_date(EXTRACT(YEAR FROM p)::int, 12, 31) + INTERVAL '7 years')::date $$;

CREATE FUNCTION ledger.r4_register_importer_authorization(p_tenant_id UUID, p_payload JSONB)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  v_id    UUID;
  v_to    DATE := (p_payload->>'valid_to')::date;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_IMPORT_LANDED_COST');
  v_actor := ledger._r3_actor(p_tenant_id);
  INSERT INTO ledger.importer_authorizations (tenant_id, auth_kind, customs_broker_supplier_id, auth_ref_no, smart_card_cert_ref,
                                              valid_from, valid_to, attachment_scan_job_id, retain_until)
  VALUES (p_tenant_id, p_payload->>'auth_kind', (p_payload->>'customs_broker_supplier_id')::uuid, p_payload->>'auth_ref_no',
          p_payload->>'smart_card_cert_ref', (p_payload->>'valid_from')::date, v_to,
          (p_payload->>'attachment_scan_job_id')::uuid,
          GREATEST(COALESCE((p_payload->>'retain_until')::date, ledger._r4r_fy_end_plus_7y(v_to)), ledger._r4r_fy_end_plus_7y(v_to)))
  RETURNING id INTO v_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'IMPORTER_AUTHORIZATION_REGISTERED', 'importer_authorizations', v_id, v_actor, NULL, NULL,
    jsonb_build_object('auth_kind', p_payload->>'auth_kind', 'valid_to', v_to));
  RETURN v_id;
END;
$$;

CREATE FUNCTION ledger.r4_renew_importer_authorization(p_tenant_id UUID, p_authorization_id UUID, p_new_valid_to DATE,
                                                       p_new_smart_card_cert_ref TEXT DEFAULT NULL)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  v_old   ledger.importer_authorizations%ROWTYPE;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_IMPORT_LANDED_COST');
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_old FROM ledger.importer_authorizations
   WHERE tenant_id = p_tenant_id AND id = p_authorization_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'IMPORTER_AUTH_NOT_FOUND: %', p_authorization_id USING ERRCODE = 'P0002';
  END IF;
  IF p_new_valid_to IS NULL OR p_new_valid_to <= v_old.valid_to THEN
    RAISE EXCEPTION 'IMPORTER_AUTH_RENEWAL_INVALID: a renewal extends valid_to beyond %', v_old.valid_to USING ERRCODE = '22023';
  END IF;
  UPDATE ledger.importer_authorizations
     SET valid_to = p_new_valid_to,
         smart_card_cert_ref = COALESCE(p_new_smart_card_cert_ref, smart_card_cert_ref),
         retain_until = GREATEST(retain_until, ledger._r4r_fy_end_plus_7y(p_new_valid_to))
   WHERE tenant_id = p_tenant_id AND id = p_authorization_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'IMPORTER_AUTHORIZATION_RENEWED', 'importer_authorizations', p_authorization_id, v_actor,
    NULL, NULL, jsonb_build_object('old_valid_to', v_old.valid_to, 'new_valid_to', p_new_valid_to));
END;
$$;

CREATE FUNCTION ledger.r4_revoke_importer_authorization(p_tenant_id UUID, p_authorization_id UUID, p_reason TEXT)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_IMPORT_LANDED_COST');
  v_actor := ledger._r3_actor(p_tenant_id);
  IF ledger._r4r_is_blank(p_reason) THEN
    RAISE EXCEPTION 'IMPORTER_AUTH_REASON_REQUIRED' USING ERRCODE = '22023';
  END IF;
  UPDATE ledger.importer_authorizations SET status = 'REVOKED'
   WHERE tenant_id = p_tenant_id AND id = p_authorization_id AND status = 'ACTIVE';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'IMPORTER_AUTH_NOT_FOUND: no ACTIVE authorization %', p_authorization_id USING ERRCODE = 'P0002';
  END IF;
  PERFORM ledger.append_audit_event(p_tenant_id, 'IMPORTER_AUTHORIZATION_REVOKED', 'importer_authorizations', p_authorization_id, v_actor,
    NULL, NULL, jsonb_build_object('reason', p_reason));
END;
$$;

-- ---------------------------------------------------------------------------
-- §3 the daily expiry job (spec signature, §5.2 #2)
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.check_importer_authorization_expiry_alerts(p_tenant_id UUID, p_as_of DATE DEFAULT CURRENT_DATE)
RETURNS TABLE (authorization_id UUID, auth_kind TEXT, days_remaining INTEGER, alert_tier TEXT, new_status TEXT)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  r       RECORD;
  v_days  INTEGER;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  -- spec text says "PERFORM ledger.pack_enabled(...)" (a discarded boolean); the gate must refuse, so require_pack
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_IMPORT_LANDED_COST');
  v_actor := ledger._r3_actor(p_tenant_id);
  PERFORM set_config('ledger.r4r_importer_alert_job', p_tenant_id::text, true);
  FOR r IN SELECT ia.id, ia.auth_kind, ia.valid_to, ia.alert_30d_sent_at, ia.alert_7d_sent_at
             FROM ledger.importer_authorizations ia
            WHERE ia.tenant_id = p_tenant_id AND ia.status = 'ACTIVE'
            ORDER BY ia.id
              FOR UPDATE LOOP
    v_days := r.valid_to - p_as_of;
    authorization_id := r.id; auth_kind := r.auth_kind; days_remaining := v_days;
    IF r.valid_to < p_as_of THEN
      UPDATE ledger.importer_authorizations ia SET status = 'EXPIRED' WHERE ia.tenant_id = p_tenant_id AND ia.id = r.id;
      PERFORM ledger.append_audit_event(p_tenant_id, 'IMPORTER_AUTHORIZATION_EXPIRED', 'importer_authorizations', r.id, v_actor,
        NULL, NULL, jsonb_build_object('auth_kind', r.auth_kind, 'valid_to', r.valid_to, 'as_of', p_as_of));
      alert_tier := 'EXPIRED'; new_status := 'EXPIRED';
      RETURN NEXT;
    ELSIF v_days BETWEEN 0 AND 7 AND r.alert_7d_sent_at IS NULL THEN
      UPDATE ledger.importer_authorizations ia
         SET alert_7d_sent_at = now(), alert_30d_sent_at = COALESCE(ia.alert_30d_sent_at, now())
       WHERE ia.tenant_id = p_tenant_id AND ia.id = r.id;
      PERFORM ledger.append_audit_event(p_tenant_id, 'IMPORTER_AUTHORIZATION_EXPIRING', 'importer_authorizations', r.id, v_actor,
        NULL, NULL, jsonb_build_object('tier', 'DAYS_7', 'days_remaining', v_days, 'valid_to', r.valid_to));
      alert_tier := 'DAYS_7'; new_status := 'ACTIVE';
      RETURN NEXT;
    ELSIF v_days BETWEEN 8 AND 30 AND r.alert_30d_sent_at IS NULL THEN
      UPDATE ledger.importer_authorizations ia SET alert_30d_sent_at = now()
       WHERE ia.tenant_id = p_tenant_id AND ia.id = r.id;
      PERFORM ledger.append_audit_event(p_tenant_id, 'IMPORTER_AUTHORIZATION_EXPIRING', 'importer_authorizations', r.id, v_actor,
        NULL, NULL, jsonb_build_object('tier', 'DAYS_30', 'days_remaining', v_days, 'valid_to', r.valid_to));
      alert_tier := 'DAYS_30'; new_status := 'ACTIVE';
      RETURN NEXT;
    END IF;
  END LOOP;
  PERFORM set_config('ledger.r4r_importer_alert_job', '', true);
END;
$$;

-- ---------------------------------------------------------------------------
-- §4 smart-card gate (Pack B wires it into post_customs_declaration / post_import_vat_declaration)
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.r4_check_importer_authorization(p_tenant_id UUID, p_declaration_date DATE,
                                                       p_settlement_mode TEXT, p_broker_supplier_id UUID)
RETURNS VOID
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_cert TEXT;
  v_found boolean;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  IF p_declaration_date IS NULL OR p_settlement_mode NOT IN ('CUSTOMS_BROKER_AP','DIRECT_CUSTOMS_PAYABLE') THEN
    RAISE EXCEPTION 'CUSTOMS_AUTH_CHECK_INVALID: declaration date and a known settlement mode are required' USING ERRCODE = '22023';
  END IF;
  -- annual importer declaration: ACTIVE and covering the declaration date (best certificate wins)
  SELECT bool_or(true), (array_agg(ia.smart_card_cert_ref ORDER BY ledger._r4r_is_blank(ia.smart_card_cert_ref), ia.id))[1]
    INTO v_found, v_cert
    FROM ledger.importer_authorizations ia
   WHERE ia.tenant_id = p_tenant_id AND ia.auth_kind = 'ANNUAL_IMPORTER_DECLARATION' AND ia.status = 'ACTIVE'
     AND ia.valid_from <= p_declaration_date AND ia.valid_to >= p_declaration_date;
  IF v_found IS NULL THEN
    RAISE EXCEPTION 'CUSTOMS_POA_OR_ANNUAL_DECL_EXPIRED: no ACTIVE annual importer declaration covers %', p_declaration_date
      USING ERRCODE = '23514';
  END IF;
  IF ledger._r4r_is_blank(v_cert) THEN
    RAISE EXCEPTION 'CUSTOMS_SMART_CARD_CERT_REQUIRED: the annual importer declaration has no smart-card certificate'
      USING ERRCODE = '23514';
  END IF;
  IF p_settlement_mode = 'CUSTOMS_BROKER_AP' THEN
    IF p_broker_supplier_id IS NULL THEN
      RAISE EXCEPTION 'CUSTOMS_POA_OR_ANNUAL_DECL_EXPIRED: broker settlement without a broker' USING ERRCODE = '23514';
    END IF;
    v_found := NULL; v_cert := NULL;
    SELECT bool_or(true), (array_agg(ia.smart_card_cert_ref ORDER BY ledger._r4r_is_blank(ia.smart_card_cert_ref), ia.id))[1]
      INTO v_found, v_cert
      FROM ledger.importer_authorizations ia
     WHERE ia.tenant_id = p_tenant_id AND ia.auth_kind = 'CUSTOMS_BROKER_POA_168' AND ia.status = 'ACTIVE'
       AND ia.customs_broker_supplier_id = p_broker_supplier_id
       AND ia.valid_from <= p_declaration_date AND ia.valid_to >= p_declaration_date;
    IF v_found IS NULL THEN
      RAISE EXCEPTION 'CUSTOMS_POA_OR_ANNUAL_DECL_EXPIRED: no ACTIVE 168 power of attorney for broker % covers %',
        p_broker_supplier_id, p_declaration_date USING ERRCODE = '23514';
    END IF;
    IF ledger._r4r_is_blank(v_cert) THEN
      RAISE EXCEPTION 'CUSTOMS_SMART_CARD_CERT_REQUIRED: the broker power of attorney has no smart-card certificate'
        USING ERRCODE = '23514';
    END IF;
  END IF;
END;
$$;

CREATE FUNCTION ledger.r4_check_customs_declaration_authorization(p_tenant_id UUID, p_declaration_id UUID)
RETURNS VOID
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v ledger.customs_declarations%ROWTYPE;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  SELECT * INTO v FROM ledger.customs_declarations WHERE tenant_id = p_tenant_id AND id = p_declaration_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'CUSTOMS_DECLARATION_NOT_FOUND: %', p_declaration_id USING ERRCODE = 'P0002';
  END IF;
  PERFORM ledger.r4_check_importer_authorization(p_tenant_id, v.declaration_date, v.settlement_mode, v.broker_supplier_id);
END;
$$;

-- ---------------------------------------------------------------------------
-- §5 ownership + grants
-- ---------------------------------------------------------------------------
DO $$
DECLARE f TEXT;
BEGIN
  FOREACH f IN ARRAY ARRAY[
    'ledger._r4r_is_blank(text)', 'ledger.tg_importer_auth_rearm_alerts()', 'ledger.tg_r4r_importer_auth_guard()',
    'ledger._r4r_fy_end_plus_7y(date)', 'ledger.r4_register_importer_authorization(uuid,jsonb)',
    'ledger.r4_renew_importer_authorization(uuid,uuid,date,text)', 'ledger.r4_revoke_importer_authorization(uuid,uuid,text)',
    'ledger.check_importer_authorization_expiry_alerts(uuid,date)', 'ledger.r4_check_importer_authorization(uuid,date,text,uuid)',
    'ledger.r4_check_customs_declaration_authorization(uuid,uuid)'] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END $$;
GRANT EXECUTE ON FUNCTION ledger.tg_importer_auth_rearm_alerts(), ledger.tg_r4r_importer_auth_guard(), ledger._r4r_is_blank(text)
  TO il_erp_owner, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;
GRANT EXECUTE ON FUNCTION ledger.r4_register_importer_authorization(uuid,jsonb), ledger.r4_renew_importer_authorization(uuid,uuid,date,text),
  ledger.r4_revoke_importer_authorization(uuid,uuid,text), ledger.check_importer_authorization_expiry_alerts(uuid,date),
  ledger.r4_check_importer_authorization(uuid,date,text,uuid), ledger.r4_check_customs_declaration_authorization(uuid,uuid)
  TO il_erp_tier3_post;

DO $$
DECLARE r RECORD;
BEGIN
  FOR r IN SELECT p.oid::regprocedure AS sig FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = 'ledger' AND has_function_privilege('public', p.oid, 'EXECUTE') LOOP
    EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM PUBLIC', r.sig);
  END LOOP;
END $$;
