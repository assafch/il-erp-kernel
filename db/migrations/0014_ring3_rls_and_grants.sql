-- ============================================================================
-- il-erp-kernel | Ring 3: Open Banking & Treasury
-- Migration 0014: ENABLE + FORCE RLS, tenant-isolation policy and TRUNCATE
--                 block on every Ring 3 tenant table; least-privilege grants.
-- Status / ownership columns are further gated by triggers in 0015.
-- R3-ADJ-15: open_banking_credentials is readable ONLY by il_erp_treasury_worker
--            and il_erp_guard (no tier, no CPA, no PUBLIC).
-- ============================================================================

SET LOCAL ROLE il_erp_owner;

-- Guard-only permit rows for business-origin reconciliation cancellation (R3-ADJ-11).
-- A GUC could be forged by any caller; a row that only il_erp_guard may write cannot.
CREATE TABLE ledger._r3_cancel_permits (
  tenant_id   UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  backend_pid INTEGER      NOT NULL,
  tx_id       xid8         NOT NULL,
  recon_id    UUID         NOT NULL,
  created_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
  PRIMARY KEY (backend_pid, tx_id, recon_id),
  FOREIGN KEY (tenant_id, recon_id) REFERENCES ledger.reconciliations(tenant_id, id) ON DELETE RESTRICT
);

DO $$
DECLARE
  v_tbl TEXT;
BEGIN
  FOREACH v_tbl IN ARRAY ARRAY[
    'bank_accounts','cashboxes','cashbox_counts','card_acquirers','corporate_cards',
    'open_banking_connections','open_banking_credentials','open_banking_external_accounts',
    'card_billing_cycles','bank_feed_batches','recon_rules','cashflow_categories',
    'bank_feed_transactions','bank_feed_provider_aliases','acquirer_settlement_batches',
    'external_recon_bank_lines','treasury_transfers','check_maturity_postings','supplier_bank_change_requests',
    'payment_runs','payment_run_items','payment_run_item_allocations','masav_batches','fx_revaluation_runs',
    'tenant_tax_advance_rates','statutory_tax_payments','bank_feed_tx_claims','cashflow_forecast_items',
    'vat_filings','recon_suggestions','customer_masav_mandates','masav_debit_runs','masav_debit_run_items',
    'cashflow_scenarios','cashflow_scenario_adjustments','masav_return_files','masav_return_items',
    'open_banking_pisp_initiations','shva_emv_terminals','_r3_cancel_permits'
  ] LOOP
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ROW LEVEL SECURITY;', v_tbl);
    EXECUTE format('ALTER TABLE ledger.%I FORCE  ROW LEVEL SECURITY;', v_tbl);
    EXECUTE format(
      'CREATE POLICY p_tenant_iso ON ledger.%I FOR ALL
         USING      (tenant_id = ledger.current_tenant_id())
         WITH CHECK (tenant_id = ledger.current_tenant_id());',
      v_tbl
    );
    EXECUTE format(
      'CREATE TRIGGER trg_%I_no_truncate BEFORE TRUNCATE ON ledger.%I
         FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate();',
      v_tbl, v_tbl
    );
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ALWAYS TRIGGER trg_%I_no_truncate;', v_tbl, v_tbl);
  END LOOP;
END
$$;

RESET ROLE;

-- ============================================================================
-- Grants
-- ============================================================================
DO $$
DECLARE
  v_tbl TEXT;
  v_all CONSTANT TEXT[] := ARRAY[
    'bank_accounts','cashboxes','cashbox_counts','card_acquirers','corporate_cards',
    'open_banking_connections','open_banking_external_accounts',
    'card_billing_cycles','bank_feed_batches','recon_rules','cashflow_categories',
    'bank_feed_transactions','bank_feed_provider_aliases','acquirer_settlement_batches',
    'external_recon_bank_lines','treasury_transfers','check_maturity_postings','supplier_bank_change_requests',
    'payment_runs','payment_run_items','payment_run_item_allocations','masav_batches','fx_revaluation_runs',
    'tenant_tax_advance_rates','statutory_tax_payments','bank_feed_tx_claims','cashflow_forecast_items',
    'vat_filings','recon_suggestions','customer_masav_mandates','masav_debit_runs','masav_debit_run_items',
    'cashflow_scenarios','cashflow_scenario_adjustments','masav_return_files','masav_return_items',
    'open_banking_pisp_initiations','shva_emv_terminals'];
BEGIN
  FOREACH v_tbl IN ARRAY v_all || ARRAY['open_banking_credentials','_r3_cancel_permits'] LOOP
    EXECUTE format('REVOKE ALL ON ledger.%I FROM PUBLIC', v_tbl);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON ledger.%I TO il_erp_guard', v_tbl);
  END LOOP;
  FOREACH v_tbl IN ARRAY v_all LOOP
    EXECUTE format('GRANT SELECT ON ledger.%I TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue,
                    il_erp_tier3_post, il_erp_cpa_auditor, il_erp_treasury_worker', v_tbl);
  END LOOP;

  -- Treasury operator (tier 3): master data + DRAFT-stage objects. Every status / approval /
  -- posting column is additionally gated by a guard-only trigger in 0015.
  FOREACH v_tbl IN ARRAY ARRAY[
    'bank_accounts','cashboxes','cashbox_counts','card_acquirers','corporate_cards','card_billing_cycles',
    'recon_rules','cashflow_categories','acquirer_settlement_batches','treasury_transfers',
    'payment_runs','payment_run_items','payment_run_item_allocations','masav_batches',
    'tenant_tax_advance_rates','cashflow_forecast_items','recon_suggestions','customer_masav_mandates',
    'masav_debit_runs','masav_debit_run_items','cashflow_scenarios','cashflow_scenario_adjustments',
    'shva_emv_terminals','open_banking_connections','open_banking_external_accounts','bank_feed_tx_claims'
  ] LOOP
    EXECUTE format('GRANT INSERT, UPDATE ON ledger.%I TO il_erp_tier3_post', v_tbl);
  END LOOP;
  GRANT DELETE ON ledger.payment_run_items, ledger.payment_run_item_allocations,
                  ledger.cashflow_scenario_adjustments, ledger.masav_debit_run_items
    TO il_erp_tier3_post;

  -- Feed ingestion worker (R3-ADJ-15): ingestion tables + its own secrets, nothing else.
  FOREACH v_tbl IN ARRAY ARRAY[
    'open_banking_connections','open_banking_external_accounts','bank_feed_batches',
    'bank_feed_transactions','bank_feed_provider_aliases','open_banking_pisp_initiations',
    'acquirer_settlement_batches'
  ] LOOP
    EXECUTE format('GRANT INSERT, UPDATE ON ledger.%I TO il_erp_treasury_worker', v_tbl);
  END LOOP;
END
$$;

-- R3-ADJ-15: isolated OAuth secrets — explicit REVOKE from every reader role
REVOKE ALL ON ledger.open_banking_credentials
  FROM PUBLIC, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post,
       il_erp_cpa_auditor, il_erp_shaam_worker, il_erp_backup_verifier, il_erp_vendor_admin,
       il_erp_sig_verifier, il_erp_security_officer;
GRANT SELECT, INSERT, UPDATE ON ledger.open_banking_credentials TO il_erp_treasury_worker;

-- Helpers the treasury worker needs for defaults, RLS policy evaluation and CHECKs
GRANT EXECUTE ON FUNCTION ledger.current_tenant_id(), ledger.gen_uuid_v7(),
  ledger.is_valid_il_bank_account(smallint, smallint, text), ledger.is_valid_il_id(text),
  ledger.contains_card_pan(text), ledger.tg_block_truncate()
TO il_erp_treasury_worker;
GRANT EXECUTE ON FUNCTION ledger.bind_authenticated_session(uuid, text),
  ledger.current_verified_session_actor(uuid)
TO il_erp_treasury_worker;
