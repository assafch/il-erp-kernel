-- ============================================================================
-- 0250 — Layer 6 integration lane I3 (part 1): the cross-lane foreign keys that lanes A, C, D and E left as seams.
--
--   Every FK is added NOT VALID and then VALIDATEd in this migration, ON DELETE RESTRICT. A target that is a tenant
--   table gets a composite (tenant_id, ...) FK. platform_operators, global_identities and break_glass_access_logs
--   are platform tables (simple FK). privacy_officers is dual scope (tenant_id NULL = the platform DPO), so dpo_id
--   uses a simple FK, the same way lane E's own dpo_id columns do (0220); the tenant scope is a trigger.
--
--   lane D  ip_allowlist_bypass_grants (tenant_id, hw_mfa_factor_id)      -> user_mfa_factors (tenant_id, id)
--   lane C  break_glass_access_logs.operator_id / co_approver_id         -> platform_operators (id)
--   lane C  break_glass_revocations.revoked_by_operator_id               -> platform_operators (id)
--   lane C  security_incident_events.platform_operator_id / co_approving_operator_id -> platform_operators (id)
--   lane C  security_events.global_identity_id                           -> global_identities (id)
--   lane C  security_incidents.dpo_id                                    -> privacy_officers (id)
--           + trg_l6i3_security_incidents_dpo (lane E's _l6e_tg_dpo_scope: this tenant's or the platform's officer)
--   lane E  pii_access_logs.break_glass_id                               -> break_glass_access_logs (id)
--   lane A  user_mfa_factors (tenant_id, environment, totp_key_purpose_gen, totp_key_version)
--                                                                        -> tenant_kms_keys (MFA_SECRETS)
--   lane A  mfa_recovery_batches (tenant_id, environment, hmac_key_purpose_gen, hmac_key_version)
--                                                                        -> tenant_kms_keys (MFA_SECRETS)
--   ring 4  customs_declarations (tenant_id, attachment_scan_job_id)    -> attachment_scan_jobs (tenant_id, id)
--
--   MFA_SECRETS keys. Lane D's tenant seed (_l6d_seed_kms_keys) provisions SECRETS_VAULT, OAUTH_SECRETS and
--   AP_ATTACHMENTS v1 only. This migration:
--     * backfills MFA_SECRETS v1 for every existing tenant (v1 needs no kms_key_events row, the same rule as lane D's seed);
--     * adds trg_l6i3_mfa_kms_fill (BEFORE INSERT on the two MFA tables): when a row names v1 and the tenant has no
--       MFA_SECRETS v1 yet, it provisions v1 (lazy bootstrap for tenants created after this migration). It never
--       creates any other version: v2+ exist only through an approved ROTATE_KMS_KEY.
--       INTEGRATION NEEDED: add MFA_SECRETS to the tenant seed (lane D function / I2 tenant trigger); this lazy path
--       then never fires.
--     * adds trg_l6i3_mfa_kms_usable: new MFA ciphertext (a TOTP secret, a recovery batch HMAC) only under an ACTIVE or
--       ROTATING MFA_SECRETS version, the rule lane D's tg_l6d_kms_key_usable applies to its five tables.
--     SHREDDED: an MFA_SECRETS key can never be shredded (tenant_kms_keys CHECK + lane D's guard, torture #20), so an
--     MFA factor can never point at a SHREDDED key. With the FK in place this is now proved end to end (tests/layer6-i3).
--
--   Not added (reported): importer_authorizations.attachment_scan_job_id (not named in the I3 brief),
--   identity_auth_locks.ip_hash_key_version (no key table names it).
--
-- Lock order: the fill trigger takes no row lock beyond the tenant_kms_keys insert (rank: KMS keys are written before
-- the referencing MFA row, the same order as lane D's AP-file fill trigger).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- lane D -> lane A
ALTER TABLE ledger.ip_allowlist_bypass_grants
  ADD CONSTRAINT fk_l6i3_iabg_hw_factor FOREIGN KEY (tenant_id, hw_mfa_factor_id)
  REFERENCES ledger.user_mfa_factors (tenant_id, id) ON DELETE RESTRICT NOT VALID;
ALTER TABLE ledger.ip_allowlist_bypass_grants VALIDATE CONSTRAINT fk_l6i3_iabg_hw_factor;

-- ---------------------------------------------------------------- lane C -> lane A (platform operators, global identities)
ALTER TABLE ledger.break_glass_access_logs
  ADD CONSTRAINT fk_l6i3_bgal_operator FOREIGN KEY (operator_id)
  REFERENCES ledger.platform_operators (id) ON DELETE RESTRICT NOT VALID;
ALTER TABLE ledger.break_glass_access_logs VALIDATE CONSTRAINT fk_l6i3_bgal_operator;
ALTER TABLE ledger.break_glass_access_logs
  ADD CONSTRAINT fk_l6i3_bgal_co_approver FOREIGN KEY (co_approver_id)
  REFERENCES ledger.platform_operators (id) ON DELETE RESTRICT NOT VALID;
ALTER TABLE ledger.break_glass_access_logs VALIDATE CONSTRAINT fk_l6i3_bgal_co_approver;

ALTER TABLE ledger.break_glass_revocations
  ADD CONSTRAINT fk_l6i3_bgr_operator FOREIGN KEY (revoked_by_operator_id)
  REFERENCES ledger.platform_operators (id) ON DELETE RESTRICT NOT VALID;
ALTER TABLE ledger.break_glass_revocations VALIDATE CONSTRAINT fk_l6i3_bgr_operator;

ALTER TABLE ledger.security_incident_events
  ADD CONSTRAINT fk_l6i3_sie_operator FOREIGN KEY (platform_operator_id)
  REFERENCES ledger.platform_operators (id) ON DELETE RESTRICT NOT VALID;
ALTER TABLE ledger.security_incident_events VALIDATE CONSTRAINT fk_l6i3_sie_operator;
ALTER TABLE ledger.security_incident_events
  ADD CONSTRAINT fk_l6i3_sie_co_operator FOREIGN KEY (co_approving_operator_id)
  REFERENCES ledger.platform_operators (id) ON DELETE RESTRICT NOT VALID;
ALTER TABLE ledger.security_incident_events VALIDATE CONSTRAINT fk_l6i3_sie_co_operator;

ALTER TABLE ledger.security_events
  ADD CONSTRAINT fk_l6i3_se_global_identity FOREIGN KEY (global_identity_id)
  REFERENCES ledger.global_identities (id) ON DELETE RESTRICT NOT VALID;
ALTER TABLE ledger.security_events VALIDATE CONSTRAINT fk_l6i3_se_global_identity;

-- _sec_emit REPLACED (pg_get_functiondef of main, then edited; owner/ACL/SECURITY DEFINER/VOLATILE unchanged).
-- A security event must never be lost to the FK above: a LOGIN_FAILED for an identity id that does not exist (a probe,
-- a stale client) is still written, with global_identity_id NULL and details.note_code = 'UNKNOWN_GLOBAL_IDENTITY'.
CREATE OR REPLACE FUNCTION ledger._sec_emit(p_scope text, p_tenant_id uuid, p_event_type text, p_severity text, p_details jsonb, p_client_ip inet DEFAULT NULL::inet, p_actor_user_id uuid DEFAULT NULL::uuid, p_global_identity_id uuid DEFAULT NULL::uuid, p_break_glass_id uuid DEFAULT NULL::uuid, p_country_code text DEFAULT NULL::text, p_occurrence_count integer DEFAULT 1)
 RETURNS ledger.security_events
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_hash bytea;
  v_ipv  smallint;
  v_gid  uuid := p_global_identity_id;
  v_det  jsonb := COALESCE(p_details, '{}'::jsonb);
BEGIN
  IF v_gid IS NOT NULL AND NOT EXISTS (SELECT 1 FROM ledger.global_identities g WHERE g.id = v_gid) THEN
    v_gid := NULL;
    IF NOT (v_det ? 'note_code') THEN
      v_det := v_det || jsonb_build_object('note_code', 'UNKNOWN_GLOBAL_IDENTITY');
    END IF;
  END IF;
  SELECT h.ip_hash, h.key_version INTO v_hash, v_ipv FROM ledger._sec_ip_hash(p_client_ip) h;
  RETURN ledger._sec_insert_event(p_scope, p_tenant_id, p_event_type, p_severity, ledger._sec_clean_details(v_det),
                                  v_hash, v_ipv, p_actor_user_id, v_gid, p_break_glass_id, p_country_code,
                                  p_occurrence_count);
END;
$function$;

-- ---------------------------------------------------------------- lane C -> lane E (DPO)
ALTER TABLE ledger.security_incidents
  ADD CONSTRAINT fk_l6i3_si_dpo FOREIGN KEY (dpo_id)
  REFERENCES ledger.privacy_officers (id) ON DELETE RESTRICT NOT VALID;
ALTER TABLE ledger.security_incidents VALIDATE CONSTRAINT fk_l6i3_si_dpo;
-- the same scope rule lane E applies to its own dpo_id columns (0221): this tenant's officer or the platform DPO, not ended
CREATE TRIGGER trg_l6i3_security_incidents_dpo
  BEFORE INSERT OR UPDATE OF dpo_id ON ledger.security_incidents
  FOR EACH ROW EXECUTE FUNCTION ledger._l6e_tg_dpo_scope();
ALTER TABLE ledger.security_incidents ENABLE ALWAYS TRIGGER trg_l6i3_security_incidents_dpo;

-- ---------------------------------------------------------------- lane E -> lane C (break-glass reads)
ALTER TABLE ledger.pii_access_logs
  ADD CONSTRAINT fk_l6i3_pal_break_glass FOREIGN KEY (break_glass_id)
  REFERENCES ledger.break_glass_access_logs (id) ON DELETE RESTRICT NOT VALID;
ALTER TABLE ledger.pii_access_logs VALIDATE CONSTRAINT fk_l6i3_pal_break_glass;

-- ---------------------------------------------------------------- lane A -> lane D (MFA_SECRETS)
-- provision MFA_SECRETS v1 for one tenant / environment (idempotent; v1 needs no kms_key_events row)
CREATE FUNCTION ledger._l6i3_seed_mfa_kms_key(p_tenant_id uuid, p_environment text)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  INSERT INTO ledger.tenant_kms_keys (tenant_id, environment, key_purpose, key_version, kms_provider, kms_key_ref)
  SELECT p_tenant_id, p_environment, 'MFA_SECRETS', 1, 'LOCAL_HSM_PKCS11',
         format('pkcs11:token=il-erp-local;object=%s-mfa_secrets-v1', p_tenant_id)
   WHERE NOT EXISTS (SELECT 1 FROM ledger.tenant_kms_keys k
                      WHERE k.tenant_id = p_tenant_id AND k.environment = p_environment
                        AND k.key_purpose = 'MFA_SECRETS' AND k.key_version = 1);
END;
$$;

-- BEFORE INSERT: lazy v1 bootstrap, then the usable-key rule. Named trg_l6i3_mfa_kms_* (fill sorts before usable).
CREATE FUNCTION ledger.tg_l6i3_mfa_kms_fill()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_ver int := CASE TG_TABLE_NAME WHEN 'user_mfa_factors' THEN (to_jsonb(NEW) ->> 'totp_key_version')::int
                                  WHEN 'mfa_recovery_batches' THEN (to_jsonb(NEW) ->> 'hmac_key_version')::int END;
BEGIN
  IF v_ver = 1 THEN
    PERFORM ledger._l6i3_seed_mfa_kms_key(NEW.tenant_id, NEW.environment);
  END IF;
  RETURN NEW;
END;
$$;

CREATE FUNCTION ledger.tg_l6i3_mfa_kms_usable()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_col text := CASE TG_TABLE_NAME WHEN 'user_mfa_factors' THEN 'totp_key_version'
                                   WHEN 'mfa_recovery_batches' THEN 'hmac_key_version' END;
  v_ver int;
  v_st  text;
BEGIN
  IF v_col IS NULL THEN
    RAISE EXCEPTION 'KMS_TRIGGER_UNMAPPED: % has no MFA key column', TG_TABLE_NAME;
  END IF;
  v_ver := (to_jsonb(NEW) ->> v_col)::int;
  IF TG_OP = 'UPDATE' AND (to_jsonb(OLD) ->> v_col)::int IS NOT DISTINCT FROM v_ver THEN
    RETURN NEW;
  END IF;
  IF v_ver IS NULL THEN
    RETURN NEW;   -- WebAuthn factors carry no MFA ciphertext (the FK is MATCH SIMPLE as well)
  END IF;
  SELECT k.status INTO v_st FROM ledger.tenant_kms_keys k
   WHERE k.tenant_id = NEW.tenant_id AND k.environment = NEW.environment AND k.key_purpose = 'MFA_SECRETS'
     AND k.key_version = v_ver;
  IF v_st IS NOT NULL AND v_st NOT IN ('ACTIVE','ROTATING') THEN
    RAISE EXCEPTION 'KMS_KEY_NOT_USABLE: MFA_SECRETS v% is % (it may only decrypt existing secrets)', v_ver, v_st
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;   -- a missing key version is reported by the FK
END;
$$;

DO $$
DECLARE
  t text;
  c text;
BEGIN
  FOREACH t IN ARRAY ARRAY['user_mfa_factors','mfa_recovery_batches'] LOOP
    c := CASE t WHEN 'user_mfa_factors' THEN 'totp_key_version' ELSE 'hmac_key_version' END;
    EXECUTE format('CREATE TRIGGER trg_l6i3_mfa_kms_fill BEFORE INSERT ON ledger.%I '
                   'FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6i3_mfa_kms_fill()', t);
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ALWAYS TRIGGER trg_l6i3_mfa_kms_fill', t);
    EXECUTE format('CREATE TRIGGER trg_l6i3_mfa_kms_usable BEFORE INSERT OR UPDATE OF %I ON ledger.%I '
                   'FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6i3_mfa_kms_usable()', c, t);
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ALWAYS TRIGGER trg_l6i3_mfa_kms_usable', t);
  END LOOP;
END $$;

DO $$
DECLARE
  f regprocedure;
BEGIN
  FOREACH f IN ARRAY ARRAY['ledger._l6i3_seed_mfa_kms_key(uuid,text)'::regprocedure,
                           'ledger.tg_l6i3_mfa_kms_fill()'::regprocedure,
                           'ledger.tg_l6i3_mfa_kms_usable()'::regprocedure] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END $$;

-- backfill: MFA_SECRETS v1 for every existing tenant (as the key owner's guard, the same way 0210 seeded v1 keys)
SELECT ledger._l6i3_seed_mfa_kms_key(t.id, t.environment) FROM ledger.tenants t;

ALTER TABLE ledger.user_mfa_factors
  ADD CONSTRAINT fk_l6i3_umf_kms_key FOREIGN KEY (tenant_id, environment, totp_key_purpose_gen, totp_key_version)
  REFERENCES ledger.tenant_kms_keys (tenant_id, environment, key_purpose, key_version) ON DELETE RESTRICT NOT VALID;
ALTER TABLE ledger.user_mfa_factors VALIDATE CONSTRAINT fk_l6i3_umf_kms_key;

ALTER TABLE ledger.mfa_recovery_batches
  ADD CONSTRAINT fk_l6i3_mrb_kms_key FOREIGN KEY (tenant_id, environment, hmac_key_purpose_gen, hmac_key_version)
  REFERENCES ledger.tenant_kms_keys (tenant_id, environment, key_purpose, key_version) ON DELETE RESTRICT NOT VALID;
ALTER TABLE ledger.mfa_recovery_batches VALIDATE CONSTRAINT fk_l6i3_mrb_kms_key;

-- ---------------------------------------------------------------- ring 4 -> lane D (customs evidence scan job)
ALTER TABLE ledger.customs_declarations
  ADD CONSTRAINT fk_l6i3_cd_scan_job FOREIGN KEY (tenant_id, attachment_scan_job_id)
  REFERENCES ledger.attachment_scan_jobs (tenant_id, id) ON DELETE RESTRICT NOT VALID;
ALTER TABLE ledger.customs_declarations VALIDATE CONSTRAINT fk_l6i3_cd_scan_job;
