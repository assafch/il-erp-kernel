-- ============================================================================
-- 0472 — CPA report 5 (v_wht_856_summary): mark suppliers without an Israeli VAT id.
--
-- 0470 added suppliers.vat_registration_status = 'UNREGISTERED' (no Israeli VAT id). Their withholding rows still reach
-- report 5, where the VAT id cell was empty. The cell now reads 'לא רשום (UNREGISTERED)', so the CPA sees that the
-- supplier must be classified before Form 856 (which 0470 already refuses for the year). Only the console report reads
-- this view. It starts from pg_get_viewdef on the migrated view and replaces only that expression.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- The view is security_invoker: every reader needs SELECT on the column. 0470 granted it to most tiers, not to
-- il_erp_cpa_auditor and il_erp_tier2_issue. The status is a classification, not PII.
GRANT SELECT (vat_registration_status) ON ledger.suppliers TO il_erp_cpa_auditor, il_erp_tier2_issue;

DO $$
DECLARE
  v_def text := pg_get_viewdef('ledger.v_wht_856_summary'::regclass);
  v_old text := '(s.vat_id)::text AS supplier_vat_id';
  v_new text := 'COALESCE((s.vat_id)::text, CASE WHEN (s.vat_registration_status = ''UNREGISTERED''::text) THEN ''לא רשום (UNREGISTERED)''::text ELSE NULL::text END) AS supplier_vat_id';
BEGIN
  IF position(v_old IN v_def) = 0 THEN
    RAISE EXCEPTION '0472: v_wht_856_summary supplier_vat_id expression not in the expected form';
  END IF;
  EXECUTE 'SET LOCAL ROLE il_erp_owner';
  EXECUTE 'CREATE OR REPLACE VIEW ledger.v_wht_856_summary WITH (security_invoker = true) AS ' || replace(v_def, v_old, v_new);
  EXECUTE 'RESET ROLE';
END $$;
