-- ============================================================================
-- il-erp-kernel | Layer 5 infrastructure lane
-- Migration 0114: function ownership, PUBLIC revoke, least-privilege grants.
--   il_erp_vendor_admin    -> #1 only
--   il_erp_backup_verifier -> #4, #15 only (reads), backup_run_*() functions
--   il_erp_webhook_worker  -> #10, #11, #12 only (reads), claim/mark/purge/challenge
--   tiers (no CPA)         -> read #10 / #12; tier3 registers / rotates / activates
--   #11 secrets            -> REVOKE ALL from every tier, CPA and helper role
-- ============================================================================

-- ----------------------------------------------------------------------------
-- 1. Functions: SECURITY DEFINER -> il_erp_guard; nothing is executable by PUBLIC
-- ----------------------------------------------------------------------------
DO $$
DECLARE
  r RECORD;
BEGIN
  FOR r IN
    SELECT p.oid::regprocedure AS sig, p.prosecdef
      FROM pg_proc p
     WHERE p.pronamespace = 'ledger'::regnamespace
       AND (p.proname LIKE 'tg\_l5i\_%' OR p.proname LIKE '\_l5i\_%'
            OR p.proname = ANY (ARRAY[
              'webhook_event_types','set_kernel_vendor_identity',
              'backup_run_start','backup_run_record_tenant_result','backup_run_complete',
              'append_tenant_statutory_notice','upsert_tenant_accessibility_settings',
              'webhook_registration_payload_sha256','register_webhook_endpoint',
              'mark_webhook_challenge_verified','set_webhook_endpoint_active',
              'rotate_webhook_endpoint_secret','enqueue_webhook_event',
              'webhook_claim_deliveries','webhook_mark_delivered','webhook_mark_failed',
              'webhook_purge_expired']))
  LOOP
    IF r.prosecdef THEN
      EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', r.sig);
    END IF;
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', r.sig);
  END LOOP;
END
$$;

GRANT EXECUTE ON FUNCTION ledger.webhook_event_types() TO il_erp_guard;
GRANT EXECUTE ON FUNCTION ledger._l5i_actor(UUID) TO il_erp_guard;

GRANT EXECUTE ON FUNCTION
  ledger.set_kernel_vendor_identity(TEXT, TEXT, TEXT, TEXT, TEXT, TEXT)
TO il_erp_vendor_admin, il_erp_guard;

GRANT EXECUTE ON FUNCTION
  ledger.backup_run_start(TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, UUID),
  ledger.backup_run_record_tenant_result(UUID, UUID, JSONB, BYTEA, UUID, BYTEA, BOOLEAN),
  ledger.backup_run_complete(UUID, TEXT, BYTEA, BYTEA, TEXT, BOOLEAN, TEXT)
TO il_erp_backup_verifier, il_erp_guard;

GRANT EXECUTE ON FUNCTION
  ledger.append_tenant_statutory_notice(UUID, TEXT, DATE, TEXT, TEXT, TEXT, DATE),
  ledger.upsert_tenant_accessibility_settings(UUID, TEXT, TEXT, TEXT, DATE, TEXT[], TEXT, TEXT),
  ledger.webhook_registration_payload_sha256(TEXT, TEXT[]),
  ledger.register_webhook_endpoint(UUID, TEXT, TEXT[], UUID, BYTEA, INTEGER),
  ledger.set_webhook_endpoint_active(UUID, UUID, BOOLEAN),
  ledger.rotate_webhook_endpoint_secret(UUID, UUID, BYTEA, INTEGER, INTEGER)
TO il_erp_tier3_post, il_erp_guard;

GRANT EXECUTE ON FUNCTION
  ledger.mark_webhook_challenge_verified(UUID, UUID),
  ledger.webhook_claim_deliveries(INTEGER, INTEGER),
  ledger.webhook_mark_delivered(UUID, SMALLINT, INTEGER),
  ledger.webhook_mark_failed(UUID, SMALLINT, INTEGER, TEXT),
  ledger.webhook_purge_expired(INTEGER)
TO il_erp_webhook_worker, il_erp_guard;

-- outbox insert: only from inside kernel (il_erp_guard) functions
GRANT EXECUTE ON FUNCTION ledger.enqueue_webhook_event(UUID, TEXT, UUID, TEXT, TIMESTAMPTZ, UUID) TO il_erp_guard;

-- RLS policy evaluation for the helper roles' own reads
GRANT EXECUTE ON FUNCTION ledger.current_tenant_id() TO il_erp_webhook_worker, il_erp_backup_verifier;

-- ----------------------------------------------------------------------------
-- 2. Tables
-- ----------------------------------------------------------------------------
DO $$
DECLARE
  v_tbl TEXT;
BEGIN
  FOREACH v_tbl IN ARRAY ARRAY[
    'kernel_vendor_identity','backup_verification_runs','backup_verification_tenant_results',
    'tenant_statutory_notices','tenant_accessibility_settings',
    'webhook_endpoints','webhook_endpoint_secrets','webhook_deliveries'
  ] LOOP
    EXECUTE format('REVOKE ALL ON ledger.%I FROM PUBLIC', v_tbl);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON ledger.%I TO il_erp_guard', v_tbl);
  END LOOP;
END
$$;

-- #1: identity is read by the statutory exports (A000) — read-only for tiers
GRANT SELECT ON ledger.kernel_vendor_identity
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_vendor_admin;

-- #4 / #15: managed only by il_erp_backup_verifier (writes go through the functions)
GRANT SELECT ON ledger.backup_verification_runs TO il_erp_backup_verifier;
GRANT SELECT ON ledger.backup_verification_tenant_results
  TO il_erp_backup_verifier, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- #16 / #19: tenant-readable (screen 7, /accessibility-statement); writes via functions
GRANT SELECT ON ledger.tenant_statutory_notices, ledger.tenant_accessibility_settings
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- #10 / #12: tenant tiers may read their own endpoints and delivery log (no CPA)
GRANT SELECT ON ledger.webhook_endpoints, ledger.webhook_deliveries
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_webhook_worker;

-- #11: isolated secrets — explicit REVOKE from every tier, CPA and helper role
REVOKE ALL ON ledger.webhook_endpoint_secrets
  FROM PUBLIC, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post,
       il_erp_cpa_auditor, il_erp_shaam_worker, il_erp_treasury_worker, il_erp_backup_verifier,
       il_erp_vendor_admin, il_erp_sig_verifier, il_erp_security_officer, il_erp_gateway;
GRANT SELECT ON ledger.webhook_endpoint_secrets TO il_erp_webhook_worker;
