# Lane S1 sweep: Rings 1-2 (103 functions)

- READ: 15
- WRITE: 15
- IRREVERSIBLE: 28
- INTERNAL: 45

Migrations: `0300` (35 new codes), `0301` ledger, `0302` documents, `0303` statutory. Each guarded body is
`pg_get_functiondef` of a fresh migrate of main plus ONE first statement. Owner, grants, SECURITY DEFINER / INVOKER,
volatility and search_path are unchanged (checked against `pg_proc` on a fresh migrate).

Scope: Rings 1-2 functions know no branch or warehouse. Where a function knows the amount or the counterparty, the
guard gets them (doc type `'JE'` uses the MAX_JE_AGOROT cap).

## Guarded functions

| function | class | code | break-glass action | scope passed |
|---|---|---|---|---|
| `attach_late_allocation` | WRITE | `vat.allocation_numbers` | - | - |
| `authorize_paper_destruction` | IRREVERSIBLE | `docs.paper_destruction` | AUTHORIZE_PAPER_DESTRUCTION | - |
| `bounce_check` | IRREVERSIBLE | `ledger.bounce_check` | BOUNCE_CHECK | - |
| `bulk_writeoff_small_balances` | IRREVERSIBLE | `ledger.writeoff` | BULK_WRITEOFF_SMALL_BALANCES | - |
| `cancel_reconciliation` | IRREVERSIBLE | `ledger.reconcile` | CANCEL_RECONCILIATION | - |
| `check_bank_accounts_completeness` | READ | `reports.integrity_checks` | - | - |
| `check_sequence_integrity` | READ | `reports.integrity_checks` | - | - |
| `check_shaam_oauth_expiry_alerts` | WRITE | `shaam.monitor` | - | - |
| `check_software_cert_expiry_alerts` | WRITE | `shaam.monitor` | - | - |
| `claim_document_original` | IRREVERSIBLE | `docs.issue_original` | CLAIM_DOCUMENT_ORIGINAL | - |
| `claim_or_read_document_original` | IRREVERSIBLE | `docs.issue_original` | CLAIM_DOCUMENT_ORIGINAL | - |
| `close_fiscal_year` | IRREVERSIBLE | `ledger.close_fiscal_year` | CLOSE_FISCAL_YEAR | - |
| `close_order_line_balance` | IRREVERSIBLE | `docs.close_order_balance` | CLOSE_ORDER_LINE_BALANCE | - |
| `close_period` | IRREVERSIBLE | `ledger.close_period` | CLOSE_PERIOD | - |
| `complete_document_signature` | IRREVERSIBLE | `docs.sign` | COMPLETE_DOCUMENT_SIGNATURE | - |
| `confirm_document_delivery_signature` | WRITE | `docs.delivery` | - | - |
| `create_open_format_transmission` | IRREVERSIBLE | `shaam.transmit` | CREATE_OPEN_FORMAT_TRANSMISSION | - |
| `create_reconciliation` | WRITE | `ledger.reconcile` | - | - |
| `import_document` | IRREVERSIBLE | `ledger.migration_import` | IMPORT_DOCUMENT | - |
| `import_journal_entry` | IRREVERSIBLE | `ledger.migration_import` | IMPORT_JOURNAL_ENTRY | - |
| `lock_form102_filing` | IRREVERSIBLE | `reports.file_form102` | LOCK_FORM102_FILING | - |
| `lock_vat_period` | IRREVERSIBLE | `vat.lock_period` | LOCK_VAT_PERIOD | - |
| `mark_sec40b_outage_log_transmitted` | IRREVERSIBLE | `shaam.transmit` | MARK_SEC40B_OUTAGE_LOG_TRANSMITTED | - |
| `net_customer_supplier_balances` | IRREVERSIBLE | `ledger.net_balances` | NET_CUSTOMER_SUPPLIER_BALANCES | NULL, NULL, 'JE', p_net_amount_agorot, p_supplier_id |
| `open_ap_dispute` | WRITE | `docs.ap_dispute` | - | - |
| `post_entry` | IRREVERSIBLE | `ledger.post_je` | POST_JE | NULL, NULL, 'JE', debit total of p_je_id |
| `read_security_audit_log` | READ | `reports.security_audit_log` | - | - |
| `record_annual_return_s131` | IRREVERSIBLE | `reports.file_annual_return` | RECORD_ANNUAL_RETURN_S131 | - |
| `record_delivery_paper_print` | WRITE | `docs.delivery` | - | - |
| `record_on_demand_backup_verification` | WRITE | `ledger.backup_verification` | - | - |
| `record_security_audit_head_anchor` | WRITE | `ledger.audit_anchor` | - | - |
| `record_statutory_export` | IRREVERSIBLE | `reports.statutory_export` | RECORD_STATUTORY_EXPORT | - |
| `record_statutory_transmission` | IRREVERSIBLE | `shaam.transmit` | RECORD_STATUTORY_TRANSMISSION | - |
| `record_withholding_tax_entry` | IRREVERSIBLE | `ledger.withholding_tax` | RECORD_WITHHOLDING_TAX_ENTRY | NULL, NULL, NULL, NULL, p_supplier_id |
| `reissue_reverse_charge_action3` | IRREVERSIBLE | `vat.reverse_charge` | REISSUE_REVERSE_CHARGE_ACTION3 | - |
| `reopen_period` | IRREVERSIBLE | `ledger.reopen_period` | REOPEN_PERIOD | - |
| `resolve_ap_dispute` | WRITE | `docs.ap_dispute_resolve` | - | - |
| `reverse_journal_entry` | IRREVERSIBLE | `ledger.post_je` | REVERSE_JOURNAL_ENTRY | NULL, NULL, 'JE', debit total of p_orig_je_id |
| `seal_migration` | IRREVERSIBLE | `ledger.migration_seal` | SEAL_MIGRATION | - |
| `set_record_legal_hold` | WRITE | `docs.legal_hold` | - | - |
| `set_tenant_feature_flag` | WRITE | `ledger.tenant_settings` | - | - |
| `set_tenant_lifecycle_status` | IRREVERSIBLE | `ledger.tenant_lifecycle` | SET_TENANT_LIFECYCLE_STATUS | - |
| `upsert_open_format_transmission_file` | WRITE | `shaam.transmit` | - | - |
| `upsert_shaam_minimum_amount` | WRITE | `shaam.configure` | - | - |
| `upsert_tenant_residency_and_retention` | WRITE | `ledger.tenant_settings` | - | - |
| `v_doc_export_c100` | READ | `docs.read` | - | - |
| `v_doc_export_d110` | READ | `docs.read` | - | - |
| `v_doc_export_d120` | READ | `docs.read` | - | - |
| `v_form_6111_report` | READ | `reports.form_6111` | - | - |
| `v_form_856_detail` | READ | `reports.form_856` | - | - |
| `v_form_856_monthly` | READ | `reports.form_856` | - | - |
| `v_gl_export_b100` | READ | `ledger.read` | - | - |
| `v_gl_export_b110` | READ | `ledger.read` | - | - |
| `v_trial_balance` | READ | `ledger.read` | - | - |
| `v_trial_balance_dynamic` | READ | `ledger.read` | - | - |
| `verify_original_claim_mac` | READ | `docs.read` | - | - |
| `verify_security_audit_chain` | READ | `reports.integrity_checks` | - | - |
| `void_order` | IRREVERSIBLE | `docs.void_order` | VOID_ORDER | - |

## INTERNAL (no change)

| function | why |
|---|---|
| `_count_non_developer_tenants` | helper of tg_software_meta_guard |
| `_get_statutory_export_type` | helper of tg_open_format_tx_guard |
| `_get_tenant_retention_years` | helper of tg_retention_delete_block |
| `append_audit_event` | audit-trail helper called by ~80 guarded functions |
| `bind_authenticated_session` | legacy identity binding (authentication, not a business action) |
| `calc_reg18_deductible_vat` | pure calculation |
| `calculate_statutory_retain_until` | pure calculation |
| `claim_idempotency_key` | request plumbing (idempotency record), no business data |
| `complete_idempotency_key` | request plumbing (idempotency record), no business data |
| `contains_card_pan` | pure calculation |
| `convert_fx_to_base` | pure calculation |
| `current_tenant_id` | context helper (RLS policies) |
| `current_verified_session_actor` | identity helper |
| `effective_wht_rate` | rate lookup used inside posting and tg_wht_ledger_guard |
| `gen_uuid_v7` | pure helper |
| `get_distinct_deployment_vat_count` | deployment check used by tg_software_meta_guard |
| `il_customs_decl_ok` | pure calculation |
| `is_deployment_strict_self_use` | deployment check (no tenant data) |
| `is_valid_il_bank_account` | pure calculation |
| `is_valid_il_id` | pure calculation |
| `log_security_access` | access-log writer; a guard here would drop the log of a refused read |
| `normalize_customs_decl` | pure calculation |
| `resolve_statutory_vat_rule` | statutory rate lookup (global rules), used inside posting |
| `round_half_up_div` | pure calculation |
| `tg_approval_tokens_guard` | trigger body |
| `tg_audit_events_guard` | trigger body |
| `tg_block_truncate` | trigger body |
| `tg_check_lifecycle_guard` | trigger body |
| `tg_customers_guard` | trigger body |
| `tg_doc_child_draft_only` | trigger body |
| `tg_document_signatures_guard` | trigger body |
| `tg_documents_guard` | trigger body |
| `tg_esign_consents_append_only` | trigger body |
| `tg_form102_filings_guard` | trigger body |
| `tg_journal_entries_guard` | trigger body |
| `tg_journal_line_dims_guard` | trigger body |
| `tg_journal_lines_guard` | trigger body |
| `tg_journal_vat_facts_guard` | trigger body |
| `tg_reconciliation_lines_guard` | trigger body |
| `tg_reconciliations_guard` | trigger body |
| `tg_signing_profiles_guard` | trigger body |
| `tg_supplier_wht_certs_lock` | trigger body |
| `tg_suppliers_guard` | trigger body |
| `tg_tenants_guard` | trigger body |
| `tg_wht_ledger_guard` | trigger body |

## New permission codes (0300)

| code | allowed_pg_tiers |
|---|---|
| `docs.ap_dispute` | TIER2_ISSUE, TIER3_POST |
| `docs.ap_dispute_resolve` | TIER3_POST |
| `docs.close_order_balance` | TIER2_ISSUE, TIER3_POST |
| `docs.delivery` | TIER2_ISSUE, TIER3_POST |
| `docs.issue_original` | TIER2_ISSUE, TIER3_POST |
| `docs.legal_hold` | TIER3_POST |
| `docs.paper_destruction` | TIER3_POST |
| `docs.sign` | TIER2_ISSUE, TIER3_POST |
| `docs.void_order` | TIER2_ISSUE, TIER3_POST |
| `ledger.audit_anchor` | CPA_AUDITOR |
| `ledger.backup_verification` | TIER3_POST |
| `ledger.bounce_check` | TIER3_POST |
| `ledger.close_fiscal_year` | TIER3_POST |
| `ledger.migration_import` | TIER3_POST |
| `ledger.migration_seal` | TIER3_POST |
| `ledger.net_balances` | TIER3_POST |
| `ledger.reconcile` | TIER3_POST |
| `ledger.reopen_period` | TIER3_POST |
| `ledger.tenant_lifecycle` | TIER3_POST |
| `ledger.tenant_settings` | TIER3_POST |
| `ledger.withholding_tax` | TIER3_POST |
| `ledger.writeoff` | TIER3_POST |
| `reports.file_annual_return` | TIER3_POST |
| `reports.file_form102` | TIER3_POST |
| `reports.form_6111` | TIER1_READ, TIER2_DRAFT, TIER2_ISSUE, TIER3_POST, CPA_AUDITOR |
| `reports.form_856` | TIER1_READ, TIER2_DRAFT, TIER2_ISSUE, TIER3_POST, CPA_AUDITOR |
| `reports.integrity_checks` | TIER1_READ, TIER2_DRAFT, TIER2_ISSUE, TIER3_POST, CPA_AUDITOR |
| `reports.security_audit_log` | CPA_AUDITOR |
| `reports.statutory_export` | TIER3_POST, CPA_AUDITOR |
| `shaam.configure` | TIER3_POST |
| `shaam.monitor` | TIER3_POST |
| `shaam.transmit` | TIER3_POST |
| `vat.allocation_numbers` | TIER3_POST |
| `vat.lock_period` | TIER3_POST |
| `vat.reverse_charge` | TIER3_POST |

Reused codes: `ledger.read`, `ledger.post_je`, `ledger.close_period`, `docs.read`.
## Decisions and open points

- `allowed_pg_tiers` of each new code = the PG tier roles that may EXECUTE its functions (manifest `callable_by`).
  So `reports.security_audit_log` and `ledger.audit_anchor` are CPA_AUDITOR only, as the database grants are. The REG-21
  fixture (`tests/compliance/reg-compliance-2026.test.ts`) now binds a CPA_AUDITOR key for its CPA read; it bound the
  OWNER's key before.
- Nested calls check the same request actor: `commit_ar_payment_match` -> `post_entry` (`ledger.post_je`) and
  `create_reconciliation` (`ledger.reconcile`); `bulk_writeoff_small_balances` and `net_customer_supplier_balances` ->
  `create_reconciliation`; Ring 3 `_r3_cancel_system_recon` -> `cancel_reconciliation`; `record_shaam_outcome` ->
  `attach_late_allocation`. OWNER / BOOKKEEPER hold all of them.
- Amounts: only `post_entry` / `reverse_journal_entry` (debit total of the entry) and `net_customer_supplier_balances`
  (`p_net_amount_agorot`) pass an amount, with doc type `'JE'` (MAX_JE_AGOROT). Counterparty: `p_supplier_id` for
  `net_customer_supplier_balances` and `record_withholding_tax_entry`.
- Tenant filter in scope lookups: the guard runs before the body's tenant check, and the functions are owned by
  `il_erp_guard` (BYPASSRLS). So the debit-total subquery filters by `ledger.current_tenant_id()`, never by
  `p_tenant_id`. A caller who passes another tenant's id and entry gets a NULL amount, and the refusal shows no
  foreign amount. Test: "JE cap: the amount is read in the caller's tenant only".

## INTEGRATION NEEDED

1. Non-tier roles that may EXECUTE a guarded function (the manifest `callable_by` lists tier roles only). They pass no
   guard today: SECURITY DEFINER functions reach `l6_guard`, but a WORKER request passes only the 5 SYSTEM_WORKER codes;
   SECURITY INVOKER `v_*` readers fail with 42501, because 0299 grants `l6_guard` to the 5 tiers only.

   | function | non-tier grantees |
   |---|---|
   | `attach_late_allocation`, `check_shaam_oauth_expiry_alerts`, `create_open_format_transmission`, `mark_sec40b_outage_log_transmitted`, `reissue_reverse_charge_action3`, `upsert_open_format_transmission_file` | shaam_worker |
   | `upsert_shaam_minimum_amount` | shaam_worker, vendor_admin |
   | `record_on_demand_backup_verification` | backup_verifier |
   | `read_security_audit_log`, `record_security_audit_head_anchor` (codes are CPA_AUDITOR only) | backup_verifier, security_officer |
   | `check_bank_accounts_completeness`, `check_sequence_integrity`, `verify_security_audit_chain` | backup_verifier, security_officer, shaam_worker, sig_verifier, vendor_admin |
   | `v_doc_export_c100`, `v_doc_export_d110`, `v_form_856_monthly` (INVOKER) | backup_verifier, security_officer, shaam_worker, sig_verifier, vendor_admin |
   | `v_doc_export_d120`, `v_form_6111_report`, `v_form_856_detail`, `v_gl_export_b100`, `v_gl_export_b110`, `v_trial_balance` (INVOKER) | shaam_worker |

   Decide per role: a SYSTEM_WORKER code list for the WORKER request, and/or EXECUTE on `l6_guard` for the INVOKER readers.
2. Ring 3 system reconciliation (`_r3_cancel_system_recon` -> `cancel_reconciliation`, `ledger.reconcile`) and SHAAM
   outcome (`record_shaam_outcome` -> `attach_late_allocation`, `vat.allocation_numbers`) fail in a WORKER request for the same reason.
3. Existing tenants do not get the 35 new codes: the system-role permissions are seeded once per tenant. A top-up
   change set is needed for tenants created before 0300.
4. The suite no longer proves the gateway login path for the `src/` callers of guarded functions (`ring2/shaam-client.ts`,
   `ring1/open-format-131.ts`, `compliance/statutory-report-renderer.ts`, `ring2/form-856.ts`,
   `compliance/quarterly-backup-verifier.ts`): the ring harnesses now run as admin, so seam rule 4 skips the guard.
