# Lane S2 sweep: Ring 3 (banking, treasury, payments)

Migrations: `0310_l6p2_s2_ring3_permissions.sql` (catalog rows), `0311_l6p2_s2_ring3_guards.sql` (guards).
Each guarded body is `pg_get_functiondef` from a fresh full migrate of main, plus one first statement. Owner,
SECURITY DEFINER, volatility, search_path and ACL are unchanged for all 82 functions (diffed in `pg_proc`).

Totals: READ 6, WRITE 8, IRREVERSIBLE 31, INTERNAL 37 (82).

IRREVERSIBLE = `l6_guard_irreversible` (blocked in break-glass). READ / WRITE = `l6_guard`.

Scope subqueries read the run / item / request / check / mandate with `ledger.current_tenant_id()`, not `p_tenant_id`:
the guard runs before `r3_require_tenant`, and `il_erp_guard` bypasses RLS.

| Function | Class | Code / note | Scope passed |
|---|---|---|---|
| `read_cashflow_actuals(p_tenant_id uuid, p_from date, p_to date)` | READ | `treasury.read` |  |
| `read_cashflow_forecast_by_currency(p_tenant_id uuid, p_from date, p_to date, p_scenario_id uuid)` | READ | `treasury.read` |  |
| `read_cashflow_forecast_consolidated_ils(p_tenant_id uuid, p_from date, p_to date, p_as_of date, p_scenario_id uuid, p_source text)` | READ | `treasury.read` |  |
| `read_cashflow_forecast_lines(p_tenant_id uuid, p_from date, p_to date, p_scenario_id uuid)` | READ | `treasury.read` |  |
| `read_masav_credit_file_input(p_tenant_id uuid, p_run_id uuid, p_creation_date date)` | READ | `payments.bank_file` | doc_type PAYMENT_RUN, counterparty = single supplier |
| `read_masav_debit_file_input(p_tenant_id uuid, p_run_id uuid, p_creation_date date)` | READ | `payments.bank_file` |  |
| `dismiss_recon_suggestion(p_tenant_id uuid, p_suggestion_id uuid)` | WRITE | `recon.match` |  |
| `generate_recon_suggestions(p_tenant_id uuid, p_bank_account_id uuid, p_from date, p_to date)` | WRITE | `system.worker_jobs` |  |
| `reject_supplier_bank_change(p_tenant_id uuid, p_request_id uuid, p_note text)` | WRITE | `treasury.supplier_bank_change` | counterparty = supplier |
| `request_supplier_bank_change(p_tenant_id uuid, p_supplier_id uuid, p_new_bank_code text, p_new_bank_branch text, p_new_bank_account text, p_new_iban text, p_new_bic_swift text, p_evidence_ref text)` | WRITE | `treasury.supplier_bank_change` | counterparty = supplier |
| `run_consent_expiry_alerts(p_tenant_id uuid)` | WRITE | `system.worker_jobs` |  |
| `submit_masav_debit_run(p_tenant_id uuid, p_run_id uuid)` | WRITE | `payments.prepare_run` |  |
| `submit_payment_run(p_tenant_id uuid, p_run_id uuid)` | WRITE | `payments.prepare_run` | doc_type PAYMENT_RUN, counterparty = single supplier |
| `verify_feed_batch_continuity(p_tenant_id uuid, p_batch_id uuid)` | WRITE | `system.worker_jobs` |  |
| `accept_recon_suggestion(p_tenant_id uuid, p_suggestion_id uuid)` | IRREVERSIBLE | `recon.match` |  |
| `activate_masav_mandate(p_tenant_id uuid, p_mandate_id uuid)` | IRREVERSIBLE | `payments.debit_approve` | counterparty = mandate's customer |
| `approve_masav_debit_run(p_tenant_id uuid, p_run_id uuid, p_token_id uuid)` | IRREVERSIBLE | `payments.debit_approve` |  |
| `approve_payment_run(p_tenant_id uuid, p_run_id uuid, p_token_id uuid)` | IRREVERSIBLE | `payments.approve_masav` | doc_type PAYMENT_RUN, amount = run net payable, counterparty = single supplier |
| `approve_recon_rule(p_tenant_id uuid, p_rule_id uuid, p_token_id uuid)` | IRREVERSIBLE | `recon.approve` |  |
| `approve_supplier_bank_change(p_tenant_id uuid, p_request_id uuid, p_token_id uuid)` | IRREVERSIBLE | `treasury.supplier_bank_change` | counterparty = supplier |
| `bounce_cleared_check(p_tenant_id uuid, p_check_id uuid, p_feed_tx_id uuid, p_reason text)` | IRREVERSIBLE | `bank.checks` | counterparty = check's customer |
| `cancel_treasury_transfer(p_tenant_id uuid, p_transfer_id uuid, p_cancel_date date, p_reason text)` | IRREVERSIBLE | `treasury.transfers` |  |
| `clear_deposited_checks(p_tenant_id uuid, p_deposit_doc_id uuid, p_check_ids uuid[], p_feed_tx_id uuid)` | IRREVERSIBLE | `bank.checks` |  |
| `close_card_cycle(p_tenant_id uuid, p_cycle_id uuid, p_bank_feed_tx_id uuid)` | IRREVERSIBLE | `cards.cycles` |  |
| `close_vat_period_with_settlement(p_tenant_id uuid, p_report_code character)` | IRREVERSIBLE | `treasury.statutory` |  |
| `create_external_reconciliation(p_tenant_id uuid, p_scope text, p_account_id uuid, p_recon_date date, p_gl_lines jsonb, p_bank_lines jsonb, p_override_token uuid)` | IRREVERSIBLE | `recon.match` |  |
| `decide_feed_overlap(p_tenant_id uuid, p_feed_tx_id uuid, p_is_duplicate boolean, p_duplicate_of uuid, p_token_id uuid)` | IRREVERSIBLE | `bank.feed_review` |  |
| `dispatch_masav_debit_run(p_tenant_id uuid, p_run_id uuid, p_file_sha256 bytea, p_storage_uri text)` | IRREVERSIBLE | `payments.debit_approve` |  |
| `dispatch_payment_run(p_tenant_id uuid, p_run_id uuid)` | IRREVERSIBLE | `payments.approve_masav` | doc_type PAYMENT_RUN, counterparty = single supplier |
| `exclude_external_account(p_tenant_id uuid, p_external_account_id uuid)` | IRREVERSIBLE | `bank.accounts_link` |  |
| `ingest_masav_return_file(p_tenant_id uuid, p_return_kind text, p_file_sha256 bytea, p_storage_uri text, p_institution_code text, p_return_date date, p_trailer_count integer, p_trailer_total_agorot bigint, p_items jsonb)` | IRREVERSIBLE | `payments.settle` |  |
| `link_card_reg6d_self_invoice(p_tenant_id uuid, p_bank_feed_tx_id uuid, p_journal_entry_id uuid)` | IRREVERSIBLE | `cards.cycles` |  |
| `link_external_account(p_tenant_id uuid, p_external_account_id uuid, p_bank_account_id uuid, p_corporate_card_id uuid, p_token_id uuid)` | IRREVERSIBLE | `bank.accounts_link` |  |
| `post_fx_revaluation(p_tenant_id uuid, p_period_id uuid, p_source text, p_token_id uuid)` | IRREVERSIBLE | `fx.revalue` |  |
| `record_statutory_tax_payment(p_tenant_id uuid, p_statutory_id uuid, p_feed_tx_id uuid)` | IRREVERSIBLE | `treasury.statutory` |  |
| `record_vat_filing(p_tenant_id uuid, p_report_code character, p_export_id uuid, p_portal_receipt_ref text)` | IRREVERSIBLE | `treasury.statutory` |  |
| `reject_masav_debit_item(p_tenant_id uuid, p_item_id uuid, p_return_date date, p_reason text, p_return_code text, p_return_feed_tx_id uuid)` | IRREVERSIBLE | `payments.settle` |  |
| `reject_payment_run_item(p_tenant_id uuid, p_item_id uuid, p_return_date date, p_reason text, p_cross_year_token uuid, p_return_feed_tx_id uuid)` | IRREVERSIBLE | `payments.settle` | doc_type PAYMENT_RUN, counterparty = item's supplier |
| `reverse_check_maturity(p_tenant_id uuid, p_check_id uuid, p_date date, p_reason text)` | IRREVERSIBLE | `bank.checks` | counterparty = check's customer |
| `settle_masav_debit_run(p_tenant_id uuid, p_run_id uuid, p_feed_tx_id uuid)` | IRREVERSIBLE | `payments.settle` |  |
| `settle_payment_run(p_tenant_id uuid, p_run_id uuid, p_feed_tx_id uuid)` | IRREVERSIBLE | `payments.settle` | doc_type PAYMENT_RUN, counterparty = single supplier |
| `settle_payment_run_item(p_tenant_id uuid, p_item_id uuid, p_feed_tx_id uuid)` | IRREVERSIBLE | `payments.settle` | doc_type PAYMENT_RUN, counterparty = item's supplier |
| `settle_treasury_transfer(p_tenant_id uuid, p_transfer_id uuid, p_dst_feed_tx_id uuid)` | IRREVERSIBLE | `treasury.transfers` |  |
| `start_treasury_transfer(p_tenant_id uuid, p_transfer_id uuid, p_src_feed_tx_id uuid)` | IRREVERSIBLE | `treasury.transfers` |  |
| `void_fx_revaluation(p_tenant_id uuid, p_run_id uuid, p_token_id uuid)` | IRREVERSIBLE | `fx.revalue` |  |
| `_r3_actor(p_tenant_id uuid)` | INTERNAL | helper: resolves the bound TIER3_POST actor |  |
| `_r3_check_external_shape(p_tenant_id uuid, p_recon_id uuid)` | INTERNAL | helper: recon shape check |  |
| `_r3_doc_ap_open(p_tenant_id uuid, p_doc_id uuid)` | INTERNAL | helper: open AP balance |  |
| `_r3_tenant_sealed(p_tenant_id uuid)` | INTERNAL | helper: sealed flag |  |
| `compute_il_due_date(p_base date, p_days integer, p_mode text)` | INTERNAL | pure calculation |  |
| `is_restricted(p_bank smallint, p_branch smallint, p_account text, p_on date)` | INTERNAL | lookup on the global BOI restricted list |  |
| `masav_ref20(p_ref text)` | INTERNAL | pure calculation |  |
| `r3_bank_in_directory(p_bank text, p_branch text)` | INTERNAL | lookup on the global bank directory |  |
| `r3_require_tenant(p_tenant_id uuid)` | INTERNAL | helper: tenant-context check |  |
| `tg_pisp_initiations_state_guard()` | INTERNAL | trigger body |  |
| `tg_r3_acquirer_batch()` | INTERNAL | trigger body |  |
| `tg_r3_advance_rate_history()` | INTERNAL | trigger body |  |
| `tg_r3_allocation_open_balance()` | INTERNAL | trigger body |  |
| `tg_r3_card_cycle_gate()` | INTERNAL | trigger body |  |
| `tg_r3_cashbox_count()` | INTERNAL | trigger body |  |
| `tg_r3_cashflow_category()` | INTERNAL | trigger body |  |
| `tg_r3_cit_base_only()` | INTERNAL | trigger body |  |
| `tg_r3_claims_gate()` | INTERNAL | trigger body |  |
| `tg_r3_claims_validate()` | INTERNAL | trigger body |  |
| `tg_r3_debit_run_no()` | INTERNAL | trigger body |  |
| `tg_r3_ext_lines_gate()` | INTERNAL | trigger body |  |
| `tg_r3_ext_lines_validate()` | INTERNAL | trigger body |  |
| `tg_r3_external_recon_shape()` | INTERNAL | trigger body |  |
| `tg_r3_forecast_item()` | INTERNAL | trigger body |  |
| `tg_r3_mandate_gate()` | INTERNAL | trigger body |  |
| `tg_r3_masav_batch()` | INTERNAL | trigger body |  |
| `tg_r3_masav_debit_gate()` | INTERNAL | trigger body |  |
| `tg_r3_ob_consent_alert_gate()` | INTERNAL | trigger body |  |
| `tg_r3_payment_items_gate()` | INTERNAL | trigger body |  |
| `tg_r3_payment_runs_gate()` | INTERNAL | trigger body |  |
| `tg_r3_recon_cancel_triage()` | INTERNAL | trigger body |  |
| `tg_r3_recon_origin_lock()` | INTERNAL | trigger body |  |
| `tg_r3_recon_rules_gate()` | INTERNAL | trigger body |  |
| `tg_r3_recon_suggestion_gate()` | INTERNAL | trigger body |  |
| `tg_r3_restricted_check_on_finalize()` | INTERNAL | trigger body |  |
| `tg_r3_treasury_transfer_gate()` | INTERNAL | trigger body |  |
| `tg_r3_vat_fact_not_from_treasury()` | INTERNAL | trigger body |  |

## New codes (0310, domain_ring 3, TIER3_POST only)

| Code | Guards | Approves |
|---|---|---|
| `payments.settle` | settle / reject payment and debit items, settle runs, Masav return files | SETTLE_PAYMENT_RUN, REVERSE_WHT_CROSS_YEAR |
| `payments.debit_approve` | mandate activation, debit run approve / dispatch | APPROVE_MASAV_DEBIT_RUN, VOID_MASAV_BATCH |
| `payments.bank_file` | Masav credit / debit file input (bank details, is_sensitive_pii) | - |
| `payments.override_payee_checks` | approver only | OVERRIDE_RESTRICTED_ACCOUNT, APPROVE_DUPLICATE_SUPPLIER_VAT |
| `treasury.transfers` | start / settle / cancel transfer | - |
| `treasury.statutory` | statutory tax payment, VAT filing, VAT period close | – (POST_TAX_ADVANCE_ACCRUAL moved to finance.tax_advance_post by 0390) |
| `bank.checks` | clear, bounce, reverse maturity | - |
| `bank.feed_review` | feed overlap decision | DECIDE_FEED_OVERLAP |
| `bank.accounts_link` | link / exclude Open Banking account | LINK_NON_BUSINESS_BANK_ACCOUNT |
| `recon.match` | suggestions accept / dismiss, external reconciliation | - |
| `recon.approve` | recon rule approval | APPROVE_RECON_RULE, MANUAL_BANK_MATCH_OVERRIDE, CREATE_RECON, CREATE_EXTERNAL_RECON, CANCEL_EXTERNAL_RECON |
| `cards.cycles` | card cycle close, reg. 6d self invoice link | - |
| `fx.revalue` | FX revaluation post / void | APPROVE_FX_REVAL, VOID_FX_REVAL |

Existing codes reused: `treasury.read`, `payments.prepare_run`, `payments.approve_masav`, `treasury.supplier_bank_change`,
`system.worker_jobs` (the three functions that il_erp_treasury_worker can execute; SYSTEM_WORKER holds only that code).

