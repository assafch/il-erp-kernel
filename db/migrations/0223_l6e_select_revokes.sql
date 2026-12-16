-- ============================================================================
-- 0223 — Layer 6 lane E, part 4: SELECT revokes on PII datasets (§1.1.4 L6-ADJ-02, PRIV-06, REG-21).
-- Tier roles and the CPA auditor stop reading these datasets directly. They read them through the logged
-- ledger.read_<dataset>() functions (0222), which write pii_access_logs (#33/#34) on every call.
--
--   suppliers bank columns (bank_code, bank_branch, bank_account, iban, bic_swift):
--       revoked from tier1_ro, tier2_draft, tier2_issue, cpa_auditor. Column-level: every other supplier column
--       stays readable (v_suppliers_public is the projection for new code).
--       KEPT for tier3_post: the Ring 3 invoker trigger tg_r3_payment_items_gate reads the bank columns when a
--       tier3 payment run inserts payment_run_items (INTEGRATION NEEDED in the lane report).
--   payroll_batches, payroll_batch_lines:
--       revoked from tier1_ro, tier2_draft, tier2_issue, tier3_post, cpa_auditor.
--       tier2_draft / tier2_issue keep SELECT (id, tenant_id) on payroll_batches only: the Ring 4 draft path does
--       INSERT ... RETURNING id and UPDATE ... WHERE id (INTEGRATION NEEDED).
--   customers.vat_id (B2C national id): NOT revoked. Layer 5 invoker functions l5_ar_open_items / l5_ar_payment_match
--       do SELECT * FROM customers. read_customer_identity() + v_customers_public ship now (INTEGRATION NEEDED).
-- SECURITY DEFINER functions owned by il_erp_guard keep their access: il_erp_guard is not touched here.
-- 0220 adds suppliers.processing_restricted_at before this migration, so the column grant includes it.
-- ============================================================================
RESET ROLE;
SET search_path = pg_catalog, public, ledger;

DO $$
DECLARE
  r    text;
  cols text;
BEGIN
  SELECT string_agg(quote_ident(column_name), ', ' ORDER BY ordinal_position) INTO cols
    FROM information_schema.columns
   WHERE table_schema = 'ledger' AND table_name = 'suppliers'
     AND column_name NOT IN ('bank_code','bank_branch','bank_account','iban','bic_swift');
  FOREACH r IN ARRAY ARRAY['il_erp_tier1_ro','il_erp_tier2_draft','il_erp_tier2_issue','il_erp_cpa_auditor'] LOOP
    EXECUTE format('REVOKE SELECT ON ledger.suppliers FROM %I', r);
    EXECUTE format('GRANT SELECT (%s) ON ledger.suppliers TO %I', cols, r);
  END LOOP;

  FOREACH r IN ARRAY ARRAY['il_erp_tier1_ro','il_erp_tier2_draft','il_erp_tier2_issue','il_erp_tier3_post','il_erp_cpa_auditor'] LOOP
    EXECUTE format('REVOKE SELECT ON ledger.payroll_batches FROM %I', r);
    EXECUTE format('REVOKE SELECT ON ledger.payroll_batch_lines FROM %I', r);
  END LOOP;
END
$$;

GRANT SELECT (id, tenant_id) ON ledger.payroll_batches TO il_erp_tier2_draft, il_erp_tier2_issue;
