# Layer 6 phase 2 — lane S3 sweep (Ring 4 pack A + v14 regulatory)

Migration: `db/migrations/0320_l6p2_s3_ring4a_guards.sql`. Tests: `tests/layer6-s3/guards.test.ts`.

Each guarded function calls `ledger.l6_guard(...)` or `ledger.l6_guard_irreversible(...)` as the first statement after `BEGIN`. Owner, SECURITY DEFINER, volatility, `search_path` and grants are unchanged (checked on a fresh migrate: 90 of 90 functions match main). Guard subqueries use `l6g_*` aliases so they never collide with plpgsql variables.

## Counts

| Class | Count |
|---|---|
| READ | 9 |
| WRITE | 28 |
| IRREVERSIBLE | 12 |
| INTERNAL | 41 |
| **Total** | **90** |

## New permission codes (domain_ring 4)

| Code | allowed_pg_tiers | approval token | PII |
|---|---|---|---|
| inventory.post_stock | T2_ISSUE, T3 | yes | no |
| inventory.post_valuation | T3 | yes | no |
| inventory.manage_settings | T3 | yes | no |
| pricing.read | all 5 tiers | no | no |
| sales.blanket_orders | T2_DRAFT, T2_ISSUE, T3 | no | no |
| sales.rma | T2_DRAFT, T2_ISSUE, T3 | no | no |
| consumer.manage | T2_DRAFT, T2_ISSUE, T3 | no | no |
| packaging.manage | T2_DRAFT, T2_ISSUE, T3 | no | no |
| packaging.file | T3 | yes | no |
| standards.read | all 5 tiers | no | no |
| importer.manage | T2_ISSUE, T3 | no | no |
| payroll.manage | T3 | no | yes |

Reused codes: `inventory.read`, `inventory.move`, `docs.finalize_invoice`, `payroll.read` (the existing `payroll.read` row is not changed).

## Classification

| Function | Args | Class | Code | Action | Scope / reason |
|---|---|---|---|---|---|
| `change_inventory_gl_mode_fy_start` | p_tenant_id uuid, p_fiscal_year_id uuid, p_settings jsonb, p_approval_token_id uuid | IRREVERSIBLE | inventory.manage_settings | CHANGE_INVENTORY_GL_MODE | - |
| `complete_warehouse_assembly` | p_tenant_id uuid, p_assembly_id uuid, p_actual_qty_scaled4 bigint, p_approval_token_id uuid | IRREVERSIBLE | inventory.post_stock | COMPLETE_WAREHOUSE_ASSEMBLY | warehouses |
| `disable_pack` | p_tenant_id uuid, p_pack_code text, p_approval_token_id uuid | IRREVERSIBLE | inventory.manage_settings | DISABLE_PACK | - |
| `enable_pack` | p_tenant_id uuid, p_pack_code text, p_settings jsonb, p_approval_token_id uuid | IRREVERSIBLE | inventory.manage_settings | ENABLE_PACK | - |
| `finalize_document` | p_tenant_id uuid, p_doc_id uuid, p_actor_user_id uuid, p_api_key_id uuid, p_approval_token_id uuid, p_override_token_id uuid | IRREVERSIBLE | docs.finalize_invoice | FINALIZE_DOCUMENT | branch, warehouses, doc_type, amount_agorot, counterparty |
| `post_inventory_nrv_writedown` | p_tenant_id uuid, p_item_id uuid, p_valuation_pool text, p_as_of_date date, p_net_realizable_value_agorot bigint, p_evidence_reason text, p_approval_token_id uuid, p_stock_count_id uuid | IRREVERSIBLE | inventory.post_valuation | POST_INVENTORY_NRV_WRITEDOWN | - |
| `post_periodic_closing_inventory` | p_tenant_id uuid, p_fiscal_year_id uuid, p_closing_inventory_agorot bigint, p_approval_token_id uuid | IRREVERSIBLE | inventory.post_valuation | POST_PERIODIC_CLOSING_INVENTORY | - |
| `post_stock_count` | p_tenant_id uuid, p_stock_count_id uuid, p_approval_token_id uuid | IRREVERSIBLE | inventory.post_stock | POST_STOCK_COUNT | warehouses |
| `r4_advance_tamir_filing` | p_tenant_id uuid, p_filing_id uuid, p_status text, p_cpa jsonb | IRREVERSIBLE | packaging.file | ADVANCE_TAMIR_FILING | - |
| `record_shaam_outcome` | p_tenant_id uuid, p_doc_id uuid, p_outcome_status text, p_transport_outcome text, p_actor_user_id uuid, p_alloc_no character varying, p_error_code character varying, p_error_msg text, p_response_payload jsonb, p_approval_token_id uuid | IRREVERSIBLE | docs.finalize_invoice | RECORD_SHAAM_OUTCOME | branch, warehouses, doc_type, amount_agorot, counterparty |
| `set_inventory_guardrails` | p_tenant_id uuid, p_below_cost_sale_mode text, p_min_margin_bps integer, p_enforce_serial_on_delivery boolean, p_duplicate_sku_in_order_mode text, p_approval_token_id uuid | IRREVERSIBLE | inventory.manage_settings | SET_INVENTORY_GUARDRAILS | - |
| `update_pack_settings` | p_tenant_id uuid, p_pack_code text, p_settings jsonb, p_approval_token_id uuid | IRREVERSIBLE | inventory.manage_settings | UPDATE_PACK_SETTINGS | - |
| `accrue_payroll_statutory_due_dates` | p_tenant_id uuid, p_report_code character, p_due_day smallint | WRITE | payroll.manage | - | - |
| `activate_blanket_order` | p_tenant_id uuid, p_blanket_order_id uuid | WRITE | sales.blanket_orders | - | counterparty |
| `advance_rma_status` | p_tenant_id uuid, p_rma_id uuid, p_new_status text | WRITE | sales.rma | - | warehouses, counterparty |
| `attach_rma_return_document` | p_tenant_id uuid, p_rma_id uuid, p_document_id uuid | WRITE | sales.rma | - | warehouses, counterparty |
| `authorize_rma` | p_tenant_id uuid, p_rma_no character varying, p_rma_kind text, p_customer_id uuid, p_item_id uuid, p_qty_scaled4 bigint, p_warehouse_id uuid, p_source_line_id uuid, p_serial_no text, p_notes text | WRITE | sales.rma | - | warehouses, counterparty |
| `check_importer_authorization_expiry_alerts` | p_tenant_id uuid, p_as_of date | WRITE | importer.manage | - | - |
| `close_blanket_order` | p_tenant_id uuid, p_blanket_order_id uuid | WRITE | sales.blanket_orders | - | counterparty |
| `expire_blanket_orders` | p_tenant_id uuid, p_as_of date | WRITE | sales.blanket_orders | - | - |
| `link_blanket_release` | p_tenant_id uuid, p_document_line_id uuid, p_blanket_order_line_id uuid | WRITE | sales.blanket_orders | - | counterparty |
| `lock_stock_count_for_review` | p_tenant_id uuid, p_stock_count_id uuid | WRITE | inventory.move | - | warehouses |
| `r4_decide_consumer_cancellation` | p_tenant_id uuid, p_cancellation_id uuid, p_status text, p_payload jsonb | WRITE | consumer.manage | - | counterparty |
| `r4_import_payroll_file` | p_tenant_id uuid, p_template_code text, p_header jsonb, p_file_text text, p_xlsx_rows jsonb | WRITE | payroll.manage | - | - |
| `r4_prepare_tamir_filing` | p_tenant_id uuid, p_reporting_year integer, p_filing_period text | WRITE | packaging.manage | - | - |
| `r4_record_consumer_price` | p_tenant_id uuid, p_payload jsonb | WRITE | consumer.manage | - | - |
| `r4_record_net_content_change` | p_tenant_id uuid, p_item_id uuid, p_new_value numeric, p_first_market_date date, p_disclosure_text_he text | WRITE | consumer.manage | - | - |
| `r4_refresh_packaging_exemption` | p_tenant_id uuid, p_tax_year integer, p_as_of date | WRITE | packaging.manage | - | - |
| `r4_register_consumer_cancellation` | p_tenant_id uuid, p_payload jsonb | WRITE | consumer.manage | - | counterparty |
| `r4_register_importer_authorization` | p_tenant_id uuid, p_payload jsonb | WRITE | importer.manage | - | counterparty |
| `r4_register_packaging_sheet` | p_tenant_id uuid, p_payload jsonb | WRITE | packaging.manage | - | - |
| `r4_register_reduced_conversion_factor` | p_tenant_id uuid, p_payload jsonb | WRITE | packaging.manage | - | - |
| `r4_register_replacement_item` | p_tenant_id uuid, p_payload jsonb, p_first_market_date date, p_disclosure_text_he text | WRITE | consumer.manage | - | - |
| `r4_renew_importer_authorization` | p_tenant_id uuid, p_authorization_id uuid, p_new_valid_to date, p_new_smart_card_cert_ref text | WRITE | importer.manage | - | counterparty |
| `r4_revoke_importer_authorization` | p_tenant_id uuid, p_authorization_id uuid, p_reason text | WRITE | importer.manage | - | counterparty |
| `r4_seed_payroll_import_templates` | p_tenant_id uuid | WRITE | payroll.manage | - | - |
| `r4_set_tamir_profile` | p_tenant_id uuid, p_payload jsonb | WRITE | packaging.manage | - | - |
| `restock_returned_serial` | p_tenant_id uuid, p_serial_id uuid | WRITE | inventory.move | - | warehouses |
| `unlink_blanket_release` | p_tenant_id uuid, p_document_line_id uuid | WRITE | sales.blanket_orders | - | counterparty |
| `v_tamir_packaging_report` | p_tenant_id uuid, p_from date, p_to date, p_filing_period text | WRITE | packaging.manage | - | - |
| `edi_price_check` | p_tenant_id uuid, p_customer_id uuid, p_customer_sku text, p_unit_price_micros bigint, p_date date, p_qty_scaled4 bigint | READ | pricing.read | - | counterparty |
| `inventory_valuation_asof` | p_tenant_id uuid, p_as_of date | READ | inventory.read | - | - |
| `m100_inventory_rows` | p_tenant_id uuid, p_fiscal_year_id uuid | READ | inventory.read | - | - |
| `r4_standards_audit_manifest` | p_tenant_id uuid, p_item_id uuid, p_import_case_id uuid, p_from date, p_to date | READ | standards.read | - | - |
| `reconcile_payroll_statutory_due_dates` | p_tenant_id uuid, p_tax_year integer, p_tax_month integer | READ | payroll.read | - | - |
| `resolve_item_price` | p_tenant_id uuid, p_customer_id uuid, p_item_id uuid, p_date date, p_qty_scaled4 bigint, p_uom_name text | READ | pricing.read | - | counterparty |
| `trace_serial` | p_tenant_id uuid, p_item_id uuid, p_serial_no text | READ | inventory.read | - | - |
| `v_b2c_catalog_prices` | p_tenant_id uuid, p_as_of timestamp with time zone | READ | pricing.read | - | - |
| `v_standards_distribution_channels` | p_item_id uuid, p_import_case_id uuid, p_from date, p_to date | READ | standards.read | - | - |
| `_r4r_has_new_claim` | p text | INTERNAL | - | - | pure helper (not SECURITY DEFINER) |
| `_r4r_is_blank` | p text | INTERNAL | - | - | pure helper (not SECURITY DEFINER) |
| `_r4r_json_is_int` | p jsonb, p_min numeric, p_max numeric | INTERNAL | - | - | pure helper (not SECURITY DEFINER) |
| `_r4r_net_content_base` | p_value numeric, p_unit text | INTERNAL | - | - | pure helper (not SECURITY DEFINER) |
| `_r4r_net_content_family` | p_unit text | INTERNAL | - | - | pure helper (not SECURITY DEFINER) |
| `_r4r_shrink_base` | p_new ledger.items, p_old ledger.items, p_op text, OUT old_val numeric, OUT old_unit text, OUT replaced uuid | INTERNAL | - | - | pure helper (not SECURITY DEFINER) |
| `_r4r_shrink_of` | p_tenant_id uuid, p_old_val numeric, p_old_unit text, p_new_val numeric, p_new_unit text, OUT old_s4 bigint, OUT new_s4 bigint, OUT unit text, OUT bps integer | INTERNAL | - | - | pure helper (not SECURITY DEFINER) |
| `_r4r_tamir_status_rank` | p text | INTERNAL | - | - | pure helper (not SECURITY DEFINER) |
| `_r4r_tg_append_only` |  | INTERNAL | - | - | trigger body |
| `pack_enabled` | p_tenant_id uuid, p_pack_code text | INTERNAL | - | - | helper (LANGUAGE sql): pack gate read by ~30 functions and triggers of every lane |
| `pack_token_target` | p_tenant_id uuid, p_pack_code text | INTERNAL | - | - | helper (LANGUAGE sql, not SECURITY DEFINER): deterministic token target id |
| `r4_check_compliance_readiness` | p_tenant_id uuid, p_item_id uuid, p_as_of date | INTERNAL | - | - | nested validator: tg_r4r_import_case_readiness_gate + every finalize (r4_before_document_finalize) |
| `r4_check_customs_declaration_authorization` | p_tenant_id uuid, p_declaration_id uuid | INTERNAL | - | - | nested validator around r4_check_importer_authorization (no SQL caller; read-only, raises only) |
| `r4_check_document_compliance_readiness` | p_tenant_id uuid, p_document_id uuid | INTERNAL | - | - | nested validator: r4_before_document_finalize (every finalize, incl. SHAAM credit notes) |
| `r4_check_importer_authorization` | p_tenant_id uuid, p_declaration_date date, p_settlement_mode text, p_broker_supplier_id uuid | INTERNAL | - | - | nested validator: _r4b_assert_importer_authorized (pack B customs hook, lane S4) |
| `r4_resolve_tamir_tariff` | p_tax_year integer, p_method text, p_family_code text, p_stream text, p_material_type text, p_eco_category text, p_grade text, p_recycled_pct integer | INTERNAL | - | - | pure calculation over the global tariff table (no tenant data) |
| `r4_tamir_fee_agorot` | p_weight_grams numeric, p_base_tariff_agorot_per_kg bigint, p_eco_bonus_malus_bps integer | INTERNAL | - | - | pure calculation (IMMUTABLE) |
| `r4_tamir_template_v2026_1` |  | INTERNAL | - | - | constant (IMMUTABLE) |
| `r4_validate_consumer_label` | p jsonb, p_storage_required boolean | INTERNAL | - | - | pure validation of a jsonb argument (IMMUTABLE) |
| `r4_validate_payroll_column_map` | p_map jsonb | INTERNAL | - | - | pure validation of a jsonb argument (IMMUTABLE) |
| `require_pack` | p_tenant_id uuid, p_pack_code text | INTERNAL | - | - | helper: pack gate called by ~55 functions of every lane |
| `require_tenant` | p_tenant_id uuid | INTERNAL | - | - | helper: tenant gate called by ~60 functions of every lane |
| `tg_approved_lab_deactivation_invalidate` |  | INTERNAL | - | - | trigger body |
| `tg_consumer_cancellation_set_deadline` |  | INTERNAL | - | - | trigger body |
| `tg_consumer_cancellation_window_and_exception_guard` |  | INTERNAL | - | - | trigger body |
| `tg_consumer_price_history_guard` |  | INTERNAL | - | - | trigger body |
| `tg_importer_auth_rearm_alerts` |  | INTERNAL | - | - | trigger body |
| `tg_items_shrinkflation_guard` |  | INTERNAL | - | - | trigger body |
| `tg_product_compliance_active_lab_guard` |  | INTERNAL | - | - | trigger body |
| `tg_r4d_01_payroll_state_gate` |  | INTERNAL | - | - | trigger body |
| `tg_r4r_commitment_letter_guard` |  | INTERNAL | - | - | trigger body |
| `tg_r4r_consumer_label_guard` |  | INTERNAL | - | - | trigger body |
| `tg_r4r_group4_consumer_sale_guard` |  | INTERNAL | - | - | trigger body |
| `tg_r4r_import_case_readiness_gate` |  | INTERNAL | - | - | trigger body |
| `tg_r4r_importer_auth_guard` |  | INTERNAL | - | - | trigger body |
| `tg_r4r_items_shrink_record` |  | INTERNAL | - | - | trigger body |
| `tg_r4r_packaging_exemption_guard` |  | INTERNAL | - | - | trigger body |
| `tg_r4r_packaging_sheet_guard` |  | INTERNAL | - | - | trigger body |
| `tg_r4r_payroll_template_guard` |  | INTERNAL | - | - | trigger body |
| `tg_r4r_tamir_filing_guard` |  | INTERNAL | - | - | trigger body |
| `tg_r4r_tamir_profile_guard` |  | INTERNAL | - | - | trigger body |

## Notes

1. Amounts: `post_inventory_nrv_writedown` and `post_periodic_closing_inventory` pass no amount. The JE amount is computed inside the body, after the guard. `r4_decide_consumer_cancellation` passes no amount either.
2. Pack administration (`enable_pack`, `disable_pack`, `update_pack_settings`) uses `inventory.manage_settings` for every pack.
3. Nested validators stay INTERNAL: `r4_check_compliance_readiness`, `r4_check_document_compliance_readiness` (runs inside every finalize), `r4_check_importer_authorization`, `r4_check_customs_declaration_authorization`. A guard there would charge every caller twice and refuse callers from other lanes.
4. DECLARE initializers run before the guard. The test "all 49 guarded functions refuse a LIGHT_APPROVER" calls every guarded function with dummy arguments and gets L5403 each time, so no initializer or argument check raises before the guard.
6. Scope denial (a branch- or warehouse-restricted user refused on a real row) has no test in this lane yet. The guards pass the scope arguments; `iam_evaluate_access` checks them.
7. Bodies: after removing the guard statement, all 49 bodies are identical to `pg_get_functiondef` on main.
5. Job-like functions (`expire_blanket_orders`, `check_importer_authorization_expiry_alerts`, `accrue_payroll_statutory_due_dates`) are WRITE. A WORKER context is refused, because their codes are not SYSTEM_WORKER codes.

