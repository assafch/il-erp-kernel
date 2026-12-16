-- ============================================================================
-- 0364 — Layer 6 phase 2 lane P3 (part 5): lane D leftovers.
--
--   _l6d_seed_kms_keys(tenant, env)      REPLACED (pg_get_functiondef of main, then edited; owner il_erp_guard,
--                                        SECURITY DEFINER, VOLATILE, ACL unchanged). The tenant KMS seed (AFTER INSERT
--                                        trigger tg_l6d_tenants_seed_kms) now also creates MFA_SECRETS v1, with the same
--                                        key ref format I3's _l6i3_seed_mfa_kms_key used
--                                        (pkcs11:token=il-erp-local;object=<tenant>-mfa_secrets-v1).
--                                        Backfill: every existing tenant (idempotent, NOT EXISTS per purpose).
--                                        I3's lazy path (trg_l6i3_mfa_kms_fill + _l6i3_seed_mfa_kms_key) is now dead:
--                                        every tenant has MFA_SECRETS v1 from its first transaction. It is NOT dropped
--                                        (lane rule: never DROP an existing object); tests/layer6-p3 prove it no longer
--                                        inserts anything.
--   fk_p3_importer_auth_scan_job         NEW FK importer_authorizations (tenant_id, attachment_scan_job_id)
--                                        -> attachment_scan_jobs (tenant_id, id), ON DELETE RESTRICT. NOT VALID, then
--                                        VALIDATE.
--   fk_p3_identity_auth_locks_ip_key     NEW FK identity_auth_locks (ip_hash_key_version)
--                                        -> security_ip_hash_keys (key_version), ON DELETE RESTRICT. The key ring is a
--                                        platform table (no tenant_id), so the FK is simple. NOT VALID, then VALIDATE.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE OR REPLACE FUNCTION ledger._l6d_seed_kms_keys(p_tenant_id uuid, p_environment text)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
BEGIN
  -- P3 (0364): MFA_SECRETS joins the tenant seed (was I3's lazy fill)
  INSERT INTO ledger.tenant_kms_keys (tenant_id, environment, key_purpose, retention_tax_year, key_version, kms_provider, kms_key_ref)
  SELECT p_tenant_id, p_environment, p.purpose,
         CASE WHEN p.purpose = 'AP_ATTACHMENTS' THEN EXTRACT(YEAR FROM now())::smallint END,
         1, 'LOCAL_HSM_PKCS11',
         format('pkcs11:token=il-erp-local;object=%s-%s-v1', p_tenant_id, lower(p.purpose))
    FROM unnest(ARRAY['SECRETS_VAULT','OAUTH_SECRETS','AP_ATTACHMENTS','MFA_SECRETS']) AS p(purpose)
   WHERE NOT EXISTS (SELECT 1 FROM ledger.tenant_kms_keys k
                      WHERE k.tenant_id = p_tenant_id AND k.environment = p_environment
                        AND k.key_purpose = p.purpose AND k.key_version = 1);
END;
$function$;

-- backfill: tenants created before 0364 (idempotent)
SELECT ledger._l6d_seed_kms_keys(t.id, t.environment) FROM ledger.tenants t;

-- ---------------------------------------------------------------- FKs
ALTER TABLE ledger.importer_authorizations
  ADD CONSTRAINT fk_p3_importer_auth_scan_job FOREIGN KEY (tenant_id, attachment_scan_job_id)
  REFERENCES ledger.attachment_scan_jobs (tenant_id, id) ON DELETE RESTRICT NOT VALID;
ALTER TABLE ledger.importer_authorizations VALIDATE CONSTRAINT fk_p3_importer_auth_scan_job;

ALTER TABLE ledger.identity_auth_locks
  ADD CONSTRAINT fk_p3_identity_auth_locks_ip_key FOREIGN KEY (ip_hash_key_version)
  REFERENCES ledger.security_ip_hash_keys (key_version) ON DELETE RESTRICT NOT VALID;
ALTER TABLE ledger.identity_auth_locks VALIDATE CONSTRAINT fk_p3_identity_auth_locks_ip_key;
