-- ============================================================================
-- 0225 — Layer 6 lane E, part 6: ownership, SECURITY DEFINER, and grants for every lane E object (0220–0224).
--
--   functions      owner il_erp_guard, REVOKE ALL FROM PUBLIC, pinned search_path (set in each CREATE).
--                  SECURITY DEFINER for all of them EXCEPT two trigger functions that must see the calling role:
--                    _l6e_tg_pii_log_guard          (DELETE only by il_erp_guard inside the retention purge)
--                    _l6e_tg_processing_restricted  (processing_restricted_at only by il_erp_guard inside a DSAR)
--   tables         il_erp_guard: SELECT, INSERT, UPDATE, DELETE (append-only / one-way rules are triggers).
--                  No tier, CPA or PUBLIC access to any lane E table (pii_access_logs is read only via
--                  privacy_read_pii_access_log(), which logs the read).
--   views          v_suppliers_public, v_customers_public: SELECT to the tier roles and il_erp_cpa_auditor.
--   EXECUTE        reads (logged): all tiers + CPA.   writes: tier2_draft, tier2_issue, tier3_post (a console
--                  session needs a fresh step-up). The user's role is checked again inside every function.
--                  watchdog + anchor: il_erp_security_officer (anchor also il_erp_siem_exporter).
--                  purge: il_erp_retention_worker.   redeem: il_erp_gateway.   platform DPO: il_erp_security_officer.
-- ============================================================================
RESET ROLE;
SET search_path = pg_catalog, public, ledger;

DO $$
DECLARE
  f record;
BEGIN
  FOR f IN
    SELECT p.oid::regprocedure AS sig, p.proname
      FROM pg_proc p
     WHERE p.pronamespace = 'ledger'::regnamespace
       AND (p.proname LIKE '\_l6e\_%' OR p.proname LIKE 'privacy\_%'
            OR p.proname IN ('read_supplier_bank','read_customer_identity','read_payroll_batches','read_payroll_batch_lines',
                             'read_bank_cashflow_actuals','read_bank_cashflow_forecast','retention_blocks_erasure',
                             'export_dsar_bundle','anonymize_non_statutory_pii','tg_ppa_database_notices_due_date'))
  LOOP
    IF f.proname NOT IN ('_l6e_tg_pii_log_guard','_l6e_tg_processing_restricted') THEN
      EXECUTE format('ALTER FUNCTION %s SECURITY DEFINER', f.sig);
    END IF;
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f.sig);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f.sig);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f.sig);
  END LOOP;
END
$$;

-- ---------------------------------------------------------------- tables: guard only
DO $$
DECLARE v_tbl text;
BEGIN
  FOREACH v_tbl IN ARRAY ARRAY[
    'privacy_officers','pii_access_logs','pii_access_log_subjects','pii_access_log_anchors','privacy_dsar_requests',
    'privacy_anonymization_log','privacy_database_definitions','ppa_database_notices','privacy_minimization_reviews',
    'dpa_subprocessors','security_audit_cycles','privacy_collection_notices','privacy_download_grants'
  ] LOOP
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON ledger.%I TO il_erp_guard', v_tbl);
  END LOOP;
END
$$;

-- ---------------------------------------------------------------- views
GRANT SELECT ON ledger.v_suppliers_public, ledger.v_customers_public
  TO il_erp_guard, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ---------------------------------------------------------------- EXECUTE: logged reads (all tiers + CPA)
GRANT EXECUTE ON FUNCTION
  ledger.read_supplier_bank(uuid,text),
  ledger.read_customer_identity(uuid,text),
  ledger.read_payroll_batches(smallint,integer),
  ledger.read_payroll_batch_lines(uuid),
  ledger.read_bank_cashflow_actuals(date,date),
  ledger.read_bank_cashflow_forecast(date,date,uuid),
  ledger.privacy_issue_attachment_download(uuid),
  ledger.privacy_read_pii_access_log(text,uuid,integer),
  ledger.retention_blocks_erasure(text,uuid),
  ledger.privacy_retention_until(text,uuid),
  ledger.privacy_officer_list(),
  ledger.privacy_dsar_list(text),
  ledger.privacy_audit_cycle_due_alerts(date),
  ledger.privacy_ppa_count_subjects(),
  ledger.privacy_compliance_overview()
TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ---------------------------------------------------------------- EXECUTE: writes (tier2 / tier3 only)
GRANT EXECUTE ON FUNCTION
  ledger.privacy_officer_appoint(text,text,text,boolean,uuid,date),
  ledger.privacy_officer_end(uuid,date),
  ledger.privacy_dsar_open(text,text,uuid,timestamptz),
  ledger.privacy_dsar_transition(uuid,text,uuid),
  ledger.export_dsar_bundle(uuid,jsonb,uuid),
  ledger.anonymize_non_statutory_pii(uuid,jsonb,uuid),
  ledger.privacy_dsar_restrict(uuid),
  ledger.privacy_dsar_export(uuid),
  ledger.privacy_dbdef_publish(text,text,text[],text[],text,jsonb,text,uuid,date,text),
  ledger.privacy_minimization_review_run(smallint),
  ledger.privacy_minimization_review_advance(uuid,text,uuid),
  ledger.privacy_subprocessor_register(text,text,text,date,date,uuid),
  ledger.privacy_subprocessor_record_report(uuid,date),
  ledger.privacy_subprocessor_deactivate(uuid),
  ledger.privacy_audit_cycle_record(text,text,date,uuid,integer,date),
  ledger.privacy_audit_cycle_set_findings(uuid,integer),
  ledger.privacy_audit_cycle_signoff(uuid),
  ledger.privacy_collection_notice_publish(text,text,text,text,timestamptz),
  ledger.privacy_ppa_record_notice(text,bigint,timestamptz,jsonb,jsonb,uuid,uuid),
  ledger.privacy_ppa_mark(uuid,text,text)
TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- ---------------------------------------------------------------- EXECUTE: platform roles
GRANT EXECUTE ON FUNCTION ledger.privacy_audit_watchdog(uuid)                     TO il_erp_security_officer;
GRANT EXECUTE ON FUNCTION ledger.privacy_record_pii_log_anchor(uuid,text)         TO il_erp_security_officer, il_erp_siem_exporter;
GRANT EXECUTE ON FUNCTION ledger.privacy_platform_officer_appoint(text,text,text,date) TO il_erp_security_officer;
GRANT EXECUTE ON FUNCTION ledger.privacy_purge_pii_access_logs(uuid)              TO il_erp_retention_worker;
GRANT EXECUTE ON FUNCTION ledger.privacy_redeem_download_grant(text)              TO il_erp_gateway;
GRANT USAGE ON SCHEMA ledger TO il_erp_security_officer, il_erp_siem_exporter, il_erp_gateway;
