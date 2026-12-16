# Layer 6 lane E (privacy) — torture map

Source: research/05-schema/06-iam-cybersecurity-privacy-spec.md §4 (#1–45) and §5.3 (#46–51), plus Ring 3 #36.
Tests: tests/layer6-e/privacy.test.ts (P) and tests/layer6-e/tamper.test.ts (T). Each test title carries its "#NN".

## Lane E items

| # | Status | Test | Notes |
|---|---|---|---|
| 1 | PARTIAL | P "#39 #6", P "#33 #34" | Tier roles and CPA get 42501 on payroll tables (column grant (id, tenant_id) kept for tier2, see INTEGRATION NEEDED). READONLY / OPERATOR get 403 from `read_payroll_*`. Missing: the role check uses lane E's `_l6e_role_allows` map, not lane B's `assert_permission_and_scope`. |
| 5 | PARTIAL | P "table #33 #34 (#5 #46)", P "#1 #5" | Supplier bank, customer identity and payroll reads write `pii_access_logs` + subject rows in the same statement (fail-closed). Missing: payroll reads with real rows (the fixture has no PACK_FINANCE_OPS, so `payroll_batches` stays empty); `read_payroll_batch_lines` runs only on an unknown id (raw SQLSTATE P0002 checked; its lines query plans on the fresh DB). No DENY row persists: a refused read rolls back its own log row (durable DENY needs lane C). |
| 6 | PARTIAL | P "#1 #5", P "#47 #6" | `retain_until >= created_at + 24 months` (CHECK, verified on every row). The purge removes nothing younger and skips the whole log while a security incident is open. Missing: log-level legal hold (no column for it yet); the delete path never ran on an expired row, so the subjects-first order and the purge bypass of the append-only trigger are unproven. |
| 37 | IMPLEMENTED | P "#37", P "#50 erasure" | Activity in year Y−6 → `RESTRICTED_BY_TAX_RETENTION` until FY end + 7 years; Y−8 → FULFILLED. `processing_restricted_at` is one-way and DSAR-only; `v_customers_public` hides the row. Retention years come from the DB clock. |
| 39 | PARTIAL | P "#39 #6" | Tier roles, CPA and READONLY cannot read `pii_access_logs`, `pii_access_log_subjects`, `privacy_dsar_requests`, `privacy_download_grants`. `security_events`, `security_incidents` and `tenant_ip_allowlists` belong to lane C. |
| 46 | PARTIAL | P "table #33 #34 (#5 #46)", P "#46", T "#46" | Six regulation-10 fields, HMAC chain, WORM anchor rows, watchdog (chain, anchors, ENABLE ALWAYS triggers, FORCE RLS, logger present, `security_audit_log` links). T weakens the trigger to origin mode and turns FORCE RLS off → `AUDIT_LOG_TAMPER_OR_DISABLED` + CRITICAL incident. Missing: a staged row edit / chain break (needs an append-only bypass, not done), daily archive job (`siem_export_watermarks` is lane C); DENY rows do not persist. |
| 47 | PARTIAL | P "#47 #6" | Over the rolling 24 h limit → `dlp_anomaly_flag = true` + `DLP_ANOMALY_BREACH` incident (HIGH). `auto_block_on_breach` → 42501 → 404. Missing: on auto-block the incident rolls back with the refused statement (durable write needs lane C's `il_erp_security_writer`). |
| 48 | PARTIAL | P "#48 PPA thresholds", P "#48 canonical subject count" | (a) 9,999 / 10,000 refused, 10,001 accepted. (b) 99,999 / 100,000 refused, 100,001 accepted; due date = Jerusalem date of the crossing + 30, also when detected late; the anchor cannot move. (c) Merge by valid Israeli id, by e-sign consented e-mail, by passport; a shared phone stays 2 people; anonymized excluded. Missing: `crm_leads` and `identity_alias_map` do not exist (Pack #5). (d) `UNAUTHORIZED_VIEW_WITHOUT_COPY` → OTHER LANE (C). |
| 49 | IMPLEMENTED | P "#49" ×4 | Database definitions (versions, annual review, sub-processor snapshot, private URI only, DPO checks), minimization review, sub-processors (one active per vendor + purpose), audit cycles (24 m / 18 m CHECK, critical-findings sign-off gate, 60/30/7-day alerts), collection notices. |
| 50 | IMPLEMENTED | P "#50 table #35", P "#50 erasure", P "#50 #37 supplier DSAR" | Customer and supplier subjects. Inspection bundle (logged EXPORT, SHA-256 bound to the DSAR) and erasure without Pack #5: contact fields cleared, processing restricted, `documents` / `journal_entries` counts unchanged. |
| 51 | PARTIAL | P "#51" | No credential → 401 (the spec says 403; the gateway answers 401 for "not authenticated" and rest.ts is out of scope). Wrong role → 403. Allowed → `pii_access_logs` DOWNLOAD row + single-use grant; `redeemDownload` signs ≤ 120 s; second use, forged token, bad shape → 403. Missing: lane D's `attachment_scan_jobs` / scan status (the signer uses `clean_uri`). |
| R3-36 | IMPLEMENTED | P "Ring 3 #36" | Cash-flow actuals and forecast through the gateway (console and REST) write a BANK_FEED READ row with the filter. Claim: every gateway-reachable cash-flow read is logged. The Ring 3 originals `read_cashflow_*` stay granted to the tiers for direct SQL (INTEGRATION NEEDED). |

## Tables #11, #33, #34, #35 (§2 items without their own torture number)

| Table | Test |
|---|---|
| #11 privacy_officers | P "table #11" (platform DPO via `il_erp_security_officer`, tenant DPO by OWNER only, end date, cross-tenant DPO refused) |
| #33 / #34 | see #5, #46 |
| #35 privacy_dsar_requests | P "#50 table #35" (30-day due date, DPO needed to close, closed is final) |

Routes over HTTP: P "routes" (query integers, path id + JSON body, bad integer → 400).

## Other lanes

| # | Status |
|---|---|
| 2, 3, 4, 7–10, 16, 17, 19–24, 41 | OTHER LANE (B: IAM, MFA, ABAC) |
| 11–15, 18, 31–36, 38, 42, 43 | OTHER LANE (C: identity, security events, incidents, IP, break-glass, headers) |
| 25–30 | OTHER LANE (D: KMS, attachments) |
| 40 | OTHER LANE (C). Lane E's own operations are `mcp: false`, `consoleOnly: true` (P "manifest"). |
| 44, 45 | OTHER LANE (platform / CI). Lane E passes `tools/spec-fk-lint.py` and a fresh PG16 migrate. |

## Totals

- IMPLEMENTED: 4 (#37, #49, #50, Ring 3 #36)
- PARTIAL: 8 (#1, #5, #6, #39, #46, #47, #48, #51)
- DEFERRED: 0
- OTHER LANE: 40 (spec items #1–51: 11 in lane E + 40 elsewhere = 51)
