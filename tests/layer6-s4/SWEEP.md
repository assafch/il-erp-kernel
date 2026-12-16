# Layer 6 phase 2, lane S4: classification sweep

Scope: the 70 manifest rows of lane S4 (Ring 4 pack B, pack C, pack D, v14 reg17, v14 reg18).
Bodies come from `pg_get_functiondef` on a fresh full migrate of main. Owner, SECURITY DEFINER, search_path, volatility and grants are unchanged (metadata diff before / after: identical).

| Class | Count |
|---|---|
| READ | 9 |
| WRITE | 11 |
| IRREVERSIBLE | 23 |
| INTERNAL | 27 |
| Total | 70 |

Guard forms:
- READ / WRITE: `PERFORM ledger.l6_guard(<code>[, named scope args]);` as the first statement.
- IRREVERSIBLE: `PERFORM ledger.l6_guard_irreversible(<action>, <code>[, ...]);` as the first statement (refused inside a break-glass session).
- Six pack B functions set `v_actor := ledger._r3_actor(p_tenant_id)` in DECLARE. The initializer moved to the line after the guard, so the guard runs first. Behaviour is otherwise unchanged.
- `trigger_depth`: `IF pg_trigger_depth() = 0 THEN PERFORM ledger.l6_guard(...); END IF;`. A direct call is guarded. The call from the document-finalize trigger is covered by the guarded DML that fires it.

## Guarded functions

### 0331_l6p2_s4_guards_import_customs.sql: Ring 4 pack B (import files, landed cost, customs declarations, bonded release)

| Function | Class | Code | Irreversible action | Scope args / note |
|---|---|---|---|---|
| `calc_customs_duty` | READ | `customs.read` | – | – |
| `post_estimated_landed_cost` | IRREVERSIBLE | `import.post_landed_cost` | `POST_ESTIMATED_LANDED_COST` | – |
| `post_supplementary_import_cost` | IRREVERSIBLE | `import.post_landed_cost` | `POST_SUPPLEMENTARY_IMPORT_COST` | – |
| `close_import_case_landed_cost` | IRREVERSIBLE | `import.post_landed_cost` | `CLOSE_IMPORT_CASE` | – |
| `release_from_bonded_warehouse` | IRREVERSIBLE | `customs.release_bonded` | `RELEASE_BONDED_WAREHOUSE` | – |
| `post_import_vat_declaration` | IRREVERSIBLE | `customs.post_declaration` | `POST_IMPORT_VAT` | – |
| `post_broker_import_settlement` | IRREVERSIBLE | `customs.post_declaration` | `POST_BROKER_IMPORT_SETTLEMENT` | – |

### 0332_l6p2_s4_guards_fixed_assets.sql: Ring 4 pack C (fixed assets, depreciation, Form 1342)

| Function | Class | Code | Irreversible action | Scope args / note |
|---|---|---|---|---|
| `read_form_1342_fixed_assets` | READ | `assets.read` | – | – |
| `preview_depreciation_run` | WRITE | `assets.manage` | – | – |
| `activate_fixed_asset` | IRREVERSIBLE | `assets.post` | `ACTIVATE_FIXED_ASSET` | – |
| `dispose_fixed_asset` | IRREVERSIBLE | `assets.post` | `DISPOSE_FIXED_ASSET` | p_amount_agorot => p_proceeds_ex_vat_agorot |
| `post_depreciation_run` | IRREVERSIBLE | `assets.post` | `POST_DEPRECIATION_RUN` | – |
| `reverse_depreciation_run` | IRREVERSIBLE | `assets.post` | `REVERSE_DEPRECIATION_RUN` | – |

### 0333_l6p2_s4_guards_finance_ops.sql: Ring 4 pack D (budgets, deferrals, loans, payroll posting) + tax advance accrual (0069)

| Function | Class | Code | Irreversible action | Scope args / note |
|---|---|---|---|---|
| `create_budget` | WRITE | `finance.budget_manage` | – | – |
| `set_budget_line` | WRITE | `finance.budget_manage` | – | – |
| `approve_budget` | IRREVERSIBLE | `finance.budget_approve` | `APPROVE_BUDGET` | – |
| `read_budget_vs_actual` | READ | `finance.budget_read` | – | – |
| `post_deferral_line` | IRREVERSIBLE | `finance.deferrals_post` | `POST_DEFERRAL_LINE` | – |
| `cancel_deferral_schedule` | IRREVERSIBLE | `finance.deferrals_post` | `CANCEL_DEFERRAL` | – |
| `post_loan_installment` | IRREVERSIBLE | `finance.loans_post` | `POST_LOAN_INSTALLMENT` | – |
| `match_loan_installment_bank_line` | IRREVERSIBLE | `finance.loans` | `MATCH_LOAN_INSTALLMENT_BANK_LINE` | – |
| `match_loan_drawdown_bank_line` | IRREVERSIBLE | `finance.loans` | `MATCH_LOAN_DRAWDOWN_BANK_LINE` | – |
| `post_loan_current_portion_reclass` | IRREVERSIBLE | `finance.loans` | `POST_LOAN_CURRENT_PORTION_RECLASS` | – |
| `set_payroll_batch_lines` | WRITE | `finance.payroll_edit` | – | – |
| `post_payroll_batch` | IRREVERSIBLE | `finance.payroll_post` | `POST_PAYROLL_BATCH` | – |
| `reverse_payroll_batch` | IRREVERSIBLE | `finance.payroll_post` | `REVERSE_PAYROLL_BATCH` | – |
| `pay_payroll_wages` | IRREVERSIBLE | `finance.payroll_post` | `PAY_PAYROLL_WAGES` | – |
| `post_tax_advance_accrual` | IRREVERSIBLE | `finance.tax_advance_post` | `POST_TAX_ADVANCE_ACCRUAL` | – |

### 0334_l6p2_s4_guards_chemicals_quality.sql: Ring 4 v14 reg17 (chemicals, poison ledger, SDS, hazardous waste) + reg18 (quality, FEFO, recall)

| Function | Class | Code | Irreversible action | Scope args / note |
|---|---|---|---|---|
| `r4_check_chemical_label_render` | READ | `chemicals.read` | – | – |
| `r4_check_chemical_release` | READ | `chemicals.read` | – | – |
| `check_poison_permit_headroom` | READ | `chemicals.read` | – | direct call only (`pg_trigger_depth() = 0`) |
| `v_annual_hazardous_waste_report` | READ | `chemicals.read` | – | – |
| `r4_post_poison_ledger_for_document` | WRITE | `chemicals.manage` | – | direct call only (`pg_trigger_depth() = 0`) |
| `r4_register_sds_version` | WRITE | `chemicals.manage` | – | – |
| `r4_verify_sds_hebrew_label` | WRITE | `chemicals.manage` | – | – |
| `r4_hazwaste_filing_action` | IRREVERSIBLE | `chemicals.hazwaste_file` | `HAZWASTE_SUBMIT` | `SUBMIT` → irreversible guard; `VALIDATE` and other actions → `l6_guard` |
| `allocate_fefo_lots` | READ | `inventory.read` | – | p_warehouse_ids => ARRAY[p_warehouse_id] |
| `r4_check_cosmetic_compliance` | READ | `quality.read` | – | – |
| `r4_record_incoming_qc` | WRITE | `quality.manage` | – | – |
| `r4_record_recall_return` | WRITE | `quality.manage` | – | – |
| `r4_update_recall_notification` | WRITE | `quality.manage` | – | – |
| `execute_recall_drill` | WRITE | `quality.recall_execute` | – | – |
| `close_recall_event` | IRREVERSIBLE | `quality.recall_close` | `CLOSE_RECALL_EVENT` | – |

## INTERNAL (no guard)

| Function | Reason |
|---|---|
| `_r4b_cost_line_checks` | private helper (`_r4b_*`); called only by pack B triggers, other `_r4b_` helpers and guarded pack B functions |
| `_r4b_is_closed` | private helper (`_r4b_*`); called only by pack B triggers, other `_r4b_` helpers and guarded pack B functions |
| `pack_cd_token_payload` | pure payload digest; called only by `_r4cd_consume_token` |
| `tg_hazwaste_filing_completeness` | trigger function: runs inside DML that a guarded function or a granted table write performs |
| `tg_inventory_wms_segregation_guard` | trigger function: runs inside DML that a guarded function or a granted table write performs |
| `tg_r4c_fixed_asset_state_gate` | trigger function: runs inside DML that a guarded function or a granted table write performs |
| `tg_r4d_01_deferral_state_gate` | trigger function: runs inside DML that a guarded function or a granted table write performs |
| `tg_r4d_01_loan_line_state_gate` | trigger function: runs inside DML that a guarded function or a granted table write performs |
| `tg_r4d_01_loan_state_gate` | trigger function: runs inside DML that a guarded function or a granted table write performs |
| `tg_r4r_chem_compliance_guard` | trigger function: runs inside DML that a guarded function or a granted table write performs |
| `tg_r4r_chem_poison_release_gate` | trigger function: runs inside DML that a guarded function or a granted table write performs |
| `tg_r4r_cosmetic_compliance_guard` | trigger function: runs inside DML that a guarded function or a granted table write performs |
| `tg_r4r_cosmetic_lot_release_gate` | trigger function: runs inside DML that a guarded function or a granted table write performs |
| `tg_r4r_formulation_stales_sds` | trigger function: runs inside DML that a guarded function or a granted table write performs |
| `tg_r4r_incoming_qc_apply` | trigger function: runs inside DML that a guarded function or a granted table write performs |
| `tg_r4r_incoming_qc_guard` | trigger function: runs inside DML that a guarded function or a granted table write performs |
| `tg_r4r_lot_qc_default` | trigger function: runs inside DML that a guarded function or a granted table write performs |
| `tg_r4r_lot_status_guard` | trigger function: runs inside DML that a guarded function or a granted table write performs |
| `tg_r4r_poison_ledger_on_finalize` | trigger function: runs inside DML that a guarded function or a granted table write performs |
| `tg_r4r_poison_ledger_seq` | trigger function: runs inside DML that a guarded function or a granted table write performs |
| `tg_r4r_recall_event_guard` | trigger function: runs inside DML that a guarded function or a granted table write performs |
| `tg_r4r_recall_event_lots_guard` | trigger function: runs inside DML that a guarded function or a granted table write performs |
| `tg_r4r_recall_movement_guard` | trigger function: runs inside DML that a guarded function or a granted table write performs |
| `tg_r4r_recall_notifications_rollup` | trigger function: runs inside DML that a guarded function or a granted table write performs |
| `tg_r4r_sds_versions_append_only` | trigger function: runs inside DML that a guarded function or a granted table write performs |
| `tg_r4r_sds_versions_sync` | trigger function: runs inside DML that a guarded function or a granted table write performs |
| `tg_warehouse_locations_zone_guard` | trigger function: runs inside DML that a guarded function or a granted table write performs |

## New permission codes (0330, INSERT only)

`customs.read`, `import.post_landed_cost`, `customs.release_bonded`, `customs.post_declaration`, `assets.read`, `assets.post`, `finance.budget_read`, `finance.budget_manage`, `finance.budget_approve`, `finance.deferrals_post`, `finance.loans_post`, `finance.payroll_edit`, `finance.payroll_post`, `finance.tax_advance_post`, `chemicals.read`, `chemicals.manage`, `chemicals.hazwaste_file`, `quality.read`, `quality.manage`, `quality.recall_execute`, `quality.recall_close` (21).

Read codes allow all five tiers. Every other code allows TIER3_POST only. Reused existing codes: `assets.manage`, `finance.loans`, `inventory.read`.

## Notes

- `set_payroll_batch_lines` is also called by `r4_payroll_import_handoff` (lane S3). That caller now needs `finance.payroll_edit` too.
- `r4_hazwaste_filing_action` calls `v_annual_hazardous_waste_report`. Both guards run: `chemicals.hazwaste_file` and `chemicals.read`.
- Payroll posting uses `finance.*` codes. The `payroll.` prefix belongs to lane S3.
- System roles get the new codes only at bootstrap (`iam_seed_system_role_permissions`). Tenants seeded before 0330 need a backfill (integration).
- Tests: `tests/layer6-s4/sweep.test.ts` (each guarded function: owner passes, a TIER3_POST role without the code gets L5403; system-role lattice; 0240 approver rows; break-glass refusal of every irreversible function).
