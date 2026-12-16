# Layer 6 lane C — torture map

Spec: `research/05-schema/06-iam-cybersecurity-privacy-spec.md` §4 (#1–#45) and §5.3 (#46–#51).
Lane C tables: #4 `compliance_controls`, #8–#10 `break_glass_*`, #12 `security_events`, #13 `siem_export_watermarks`,
#14 `security_incidents` (extension of 0011), #15 `security_incident_events`. Also `security_event_outbox` and `security_ip_hash_keys` (lane-internal).
Tests: `tests/layer6-c/security.test.ts`. The test title for each item starts with `#NN`.

Status values:
- IMPLEMENTED: the test proves the whole item for the lane C tables.
- PARTIAL: the test proves the lane C part. The rest is named.
- DEFERRED: lane C cannot do it yet. The reason is named.
- OTHER LANE: the item does not touch lane C tables.

| # | Status | What is proved / what is missing |
|---|---|---|
| 1 | OTHER LANE | RBAC permissions (lane B). |
| 2 | OTHER LANE | PG tier lattice (lane B). |
| 3 | OTHER LANE | IAM change sets (lane B). |
| 4 | PARTIAL | Proved: channel `WORKER` from `il_erp_gateway` is refused by `begin_request` (7-arg and 6-arg). The 7-arg overload refuses a missing client IP. Missing: the key downgrade, the CI `pg_proc` gate and the WORKER begin path. These need lane B system users. |
| 5 | OTHER LANE | `pii_access_logs` (lane E). |
| 6 | PARTIAL | Proved: `sec_purge_security_events()` purges nothing younger than 24 months. The exporter role cannot delete directly. The purge also skips a tenant with an open incident (code path, no row is old enough to test). Missing: `purge_pii_access_logs()` and `legal_hold` (lane E). |
| 7–32 | OTHER LANE | Kill-switch, MFA, OIDC, KMS, IP allowlist, attachments (lanes A/B/D/E). |
| 33 | IMPLEMENTED | `CROSS_TENANT_PROBE` survives the rollback of the request transaction. `LOGIN_FAILED` is PLATFORM scope with no tenant. 500 concurrent writes give 0 errors, 0 deadlocks, 0 sequence gaps and an intact hash chain. No row reaches `audit_events`. Note: writers take one advisory chain lock (no row lock), held only by short writer transactions. |
| 34 | IMPLEMENTED | UPDATE, DELETE and TRUNCATE are refused for every role, the guard and the superuser included. No role inserts directly. `ip_hash` = HMAC-SHA256 with `ip_hash_key_version`, not a bare SHA-256. Rotation moves new events to the new key. The watermark only moves forward through `sec_siem_ack()`. A crash between delivery and ack loses and duplicates nothing. |
| 35 | PARTIAL | Proved: two different operators, two different challenges, 1..60 minutes. The session cannot start before the OWNER and the privacy officer are notified. A FAILED notice or no officer blocks it. Revocation (OWNER console or operator) stops an open session at its next read. The break-glass role has no table grants. A refused action rolls back its request, and a separate transaction logs `BREAK_GLASS_ACTION_REFUSED` with its SQLSTATE. A break-glass context cannot write `journal_entries`, `journal_lines`, `documents` or `document_lines` (42501, the superuser too). Missing: an FK to `platform_operators` (lane A seam). Expiry is enforced in `sec_begin_break_glass_session` and `_sec_bg_assert_live`, but no test waits for it. |
| 36 | PARTIAL | Proved: DETECTOR and VENDOR_SOC open without a token. The 0011 DLP path still opens incidents. Every transition needs a DECLARE_SECURITY_INCIDENT token approved by an OWNER who is not the incident subject. Severe downgrade needs a DPO review first. Close needs `contained_at`, the DPO and `ppa_notified_at`. CLOSED is terminal. Payload swap and replay are refused. Direct writes to #14 and #15 are refused. Missing: `scope = 'PLATFORM'` incidents (DEFERRED: 0011 `tenant_id NOT NULL` cannot be relaxed under the lane rules) and the `privacy_officers` FK on `dpo_id` (lane E seam). |
| 37 | OTHER LANE | DSAR versus retention (lane E). |
| 38 | PARTIAL | Proved for `break_glass_access_logs`: a forged `granted_at` is overwritten by `now()`, so the 60-minute TTL holds. Missing: `user_invitations` (lane B), `approval_tokens` (foundation). |
| 39 | PARTIAL | Proved for `security_events`, `security_incidents`, `security_incident_events`, `break_glass_*` and `siem_export_watermarks`. A READONLY or BOOKKEEPER user of the same tenant gets 404. The tier and CPA roles have no grant. Another tenant gets 404. The composite FK refuses a cross-tenant #15 row. Every `*_id`/`*_by` column of the lane C tables has an FK or is a named seam. Missing: `pii_access_logs` (lane E) and `tenant_ip_allowlists` (lane D). |
| 40 | PARTIAL | Proved for the break-glass, security-event, incident and compliance operations: all are console-only and `mcp: false`. The AGENT key gets 403 on MCP and REST. Every operation that touches a security table is on the MCP blocklist. Missing: the IAM, MFA, KMS and IP operations (lanes A/B/D). |
| 41 | OTHER LANE | Access review (lane B). |
| 42 | PARTIAL | Proved for `security_events.details_jsonb`: an allow-list drops unknown fields and redacts a national id, an IBAN, an `sk_live_` key, an e-mail and an IP. Missing: the request-log serializer of the gateway (Layer 5, not lane C). |
| 43 | OTHER LANE | HTTP security headers (console). |
| 44 | OTHER LANE | Supply chain CI. |
| 45 | OTHER LANE | Whole-schema DDL gate (gate 5 of this lane runs the fresh migrate). |
| 46 | OTHER LANE | `security_audit_log` and `pii_access_logs` archive (existing 0011 and lane E). |
| 47 | OTHER LANE | DLP engine (existing 0011 and lane E). The 0011 DLP path still opens incidents (see #36). |
| 48 | PARTIAL | Proved (d): `UNAUTHORIZED_VIEW_WITHOUT_COPY` on a MEDIUM or HIGH database is forced to `SEVERE_PPA_REPORTABLE` with `report_due_at = detected_at`. A downgrade needs a DPO review. Missing (a)–(c): `ppa_database_notices` (lane E). |
| 49 | OTHER LANE | Regs 2/15/16 tables (lane E). |
| 50 | OTHER LANE | DSAR bundle (lane E). |
| 51 | OTHER LANE | Attachment URLs (lane D). |

Totals (51 items): IMPLEMENTED 2 (#33, #34). PARTIAL 9 (#4, #6, #35, #36, #38, #39, #40, #42, #48). DEFERRED 0 whole
items. Two deferred parts sit inside PARTIAL rows: #36 PLATFORM scope and #4 WORKER begin path. OTHER LANE 40.
