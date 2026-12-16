# Layer 5 — §8 torture-test map (slice 1: gateway identity, approvals, AP-inbox pilot)

Source: `research/05-schema/05-api-mcp-audit-console-spec.md` §8. The heading says 44 tests; the list runs **#1–#47**
(#45–#47 were added in v1.4). All 47 are listed below.

Status values:

- **IMPLEMENTED**: a test in `tests/layer5/` whose title starts with `#NN` covers the item. *Partial* means only the
  named part is covered; the rest is deferred with a reason.
- **DEFERRED**: not built in this slice; the reason is given.
- **OTHER LANE**: belongs to the parallel infrastructure agent (`tests/layer5-infra/`): kernel_vendor_identity,
  backups, tenant_statutory_notices, tenant_accessibility_settings, webhooks.

**Totals: 15 IMPLEMENTED (10 of them partial) · 26 DEFERRED · 6 OTHER LANE = 47.** This is not "44/44".

| # | Item | Status | Where / why |
|---|------|--------|-------------|
| 1 | `request_context`, RESET ROLE, `set_config` forging, 50 concurrent requests | IMPLEMENTED (partial) | `security.test.ts` › "#1 request_context: zero grants…" and "#1 50 concurrent MCP requests…". A node `pg` Pool with 2 connections stands in for PgBouncer. PgBouncer itself is not part of the test rig. |
| 2 | `il_erp_gateway NOINHERIT` + tier map (5 tiers incl. `TIER2_ISSUE`) | IMPLEMENTED | `security.test.ts` › "#2 il_erp_gateway is NOINHERIT…" |
| 3 | `CONSOLE_SESSION` identity through `assert_actor()` into `audit_events` | DEFERRED | `begin_request('CONSOLE_SESSION', …)` exists and is used by the mint path. Bank-change approval, 1.31 production, period 13, `assert_actor()` and `audit_events.console_session_id` are not in this slice. |
| 4 | OIDC `(iss, sub)`, `__Host-` cookie, host pinning, `ENVIRONMENT_MISMATCH` | DEFERRED | No OIDC or host routing in this slice. The console is stood in for by a `console_sessions` row, and the cookie is only read, never issued. |
| 5 | Cross-tenant UUID → identical `404` + `CROSS_TENANT_PROBE` log | IMPLEMENTED (partial) | `security.test.ts` › "#5 a UUID of tenant B…" covers REST and MCP. The internal `CROSS_TENANT_PROBE` log line is deferred because there is no gateway logging sink yet. Also covers `GET /v1/previews/{id}` / `preview_get` (a definer read, so its tenant filter is tested directly) and that only the preview's requester sees `approval_token_id`. |
| 6 | `cpa_engagements` / `access_valid_until` enforcement | IMPLEMENTED (partial) | `security.test.ts` › "#6 a CPA without an active cpa_engagements row…" covers the API side. OIDC console login, 1.31 transmit `403` and period-13 RLS for drafts are deferred because those routes and flows are not in this slice. |
| 7 | AGENT firewall: REST `403 CHANNEL_FORBIDDEN` + DB `APPROVAL_TOKEN_REQUIRED` | IMPLEMENTED (partial) | `security.test.ts` › "#7 AGENT firewall…", "#7 legacy paths…" and "#7 manual journal entries…". Covered: every pilot route (also with malformed JSON, smuggled fields or no Idempotency-Key: validation runs after authentication, so the answer is still 403), mint, direct `finalize_document()` from an AGENT context with and without a legacy token, manual `post_entry()` from an AGENT context, an AGENT key bound through the legacy `bind_authenticated_session()`, and an AGENT key id passed as a plain parameter to `finalize_document()` / `post_entry()` with no request context (both refused with `AGENT_KEY_GATEWAY_ONLY`, migration 0098). A caller holding the gateway's own DB credentials who names no API key is still a legacy caller (pre-existing trust model). Issue-original and transmit routes do not exist yet. |
| 8 | A→B→A bait-and-switch → `409 REVISION_CONFLICT`; review URL `hash=` ignored | IMPLEMENTED (partial) | `security.test.ts` › "#8 A->B->A…" and "#8 payload hash…". The console review page is out of scope (§5). `GET /v1/previews/{id}` only ever returns the stored `payload_canonical`. |
| 9 | `il_erp_preview` isolation, no counter locks, no idempotency writes, `dry_run=true` → 400 | IMPLEMENTED | `security.test.ts` › "#9 a preview runs as il_erp_preview…". Previews also run `SET CONSTRAINTS ALL IMMEDIATE`. |
| 10 | Direct token INSERT → 42501; TOTP-only blocked; >15 min blocked; DUAL creator ≠ approver; solo owner | IMPLEMENTED (partial) | `security.test.ts` › the four "#10 …" tests, including an AGENT context that calls `mint_approval_token()` directly as the gateway role (`L5403 APPROVAL_MINT_CONSOLE_ONLY`). Solo-owner step-up is proven on `FINALIZE_DOCUMENT`. The `APPROVE_SUPPLIER_BANK_CHANGE` callback / hardware-key rule is deferred because the bank-change flow is not in this slice. |
| 11 | `SOLO_OWNER_STEPUP` with Ring 4 composite FKs (`POST_STOCK_COUNT`) | DEFERRED | Only `FINALIZE_DOCUMENT` (and the manual `POST_ENTRY` gate) are wired to `require_human_approval()` in this slice. Stock counts are not. |
| 12 | Idempotency v2: path in fingerprint, in-progress, identical replay, crash + takeover | IMPLEMENTED (partial) | `security.test.ts` › "#12 Idempotency-Key v2…" and "#12 crash simulation…". The gateway acquires and completes the key in the same transaction as the business change, so it never commits an IN_PROGRESS row: two parallel requests with one key serialize on the row and the second replays. `409 IDEMPOTENCY_IN_PROGRESS` and the takeover after `locked_until` are therefore reachable only through a lease committed by hand, which is how the crash test simulates them. `external_ref` is not needed for the pilot. |
| 13 | UI computation firewall (`TOTAL_MISMATCH`), `.strict()`, `resource_metadata` 16KB → 413 | IMPLEMENTED | `security.test.ts` › the two "#13 …" tests. |
| 14 | Multi-token `approvals:{}` map | DEFERRED | One token per commit in this slice. |
| 15 | `"מקור"` claim on `document_signatures`, HSM/WORM crash recovery | DEFERRED | §4 (PDF/PAdES) is out of scope. |
| 16 | PAdES-B-LTA + WORM clock + legal hold | DEFERRED | §4 is out of scope. |
| 17 | `18ב(ד)` digital-delivery matrix | DEFERRED | §4 is out of scope. |
| 18 | Verbatim `47(א3)` / `332` / cash-register texts | DEFERRED | §4 is out of scope. |
| 19 | Typst injection, SVG XXE, BiDi | IMPLEMENTED (partial) | `security.test.ts` › "#19 (BiDi part)…" covers stripping of RLO, isolates, marks and control characters on all request free text. Typst and SVG are deferred because there is no renderer in this slice. |
| 20 | 6 mandatory fields + `*** סוף הפלט ***` + "טיוטה" banner | DEFERRED | §5 and §6 (console, reports) are out of scope. |
| 21 | Annex 1 two-file 1.31 protocol | DEFERRED | §7 is out of scope. |
| 22 | 1.31 SANDBOX conformance | DEFERRED | §7 is out of scope. |
| 23 | 1.31 cut-off, `Asia/Jerusalem`, folders | DEFERRED | §7 is out of scope. |
| 24 | `vendor_customers_ledger` isolation + V1 SANDBOX lock | OTHER LANE | Vendor identity belongs to the infrastructure lane. |
| 25 | Edition source of truth, fail-closed manifest, boot attestation | DEFERRED | `kernel_edition_releases` is explicitly out of scope for this slice. |
| 26 | MCP allowlist without mint/webhooks; COA resource; secret isolation; Streamable HTTP Origin | IMPLEMENTED (partial) | `security.test.ts` › "#26 MCP allowlist…" and `contract.test.ts` › "#43 every REST route and MCP tool…". MCP resources (`erp://tenant/coa`) and Streamable HTTP `Origin` / `Mcp-Session-Id` checks are deferred because only the in-memory transport is built. |
| 27 | Rate limits → `429` | DEFERRED | No rate limiter in this slice. |
| 28 | HMAC cursor snapshot pagination | DEFERRED | No paginated report endpoints in this slice. |
| 29 | Webhooks console-only, composite FK, dual rotation, thin DTO | OTHER LANE | Webhooks (`webhook_endpoints`, `webhook_deliveries`, …). |
| 30 | Anti-SSRF socket pinning / DNS rebinding | OTHER LANE | Webhook delivery. |
| 31 | Webhook signature binds `Event-Id` | OTHER LANE | Webhook delivery. |
| 32 | Backups §25, `il_erp_backup_verifier`, statutory notices | OTHER LANE | `backup_verification_*` and `tenant_statutory_notices`. |
| 33 | Async SHAAM saga `202` + `REVERSE_CHARGE_A3` | DEFERRED | The pilot stays under the SHAAM threshold. The 700 SHAAM gate of Ring 2 is unchanged. |
| 34 | Report #3 (6111) | DEFERRED | §6 is out of scope. |
| 35 | Report #7 (PREPAYBOOK) | DEFERRED | §6 is out of scope. |
| 36 | `audit_events.row_hash` chain + daily WORM anchor | DEFERRED | The audit chain is not touched in this slice. `ledger.jcs()` is the canonicaliser it would reuse. |
| 37 | Screen 5 gap detector | DEFERRED | §5 is out of scope. |
| 38 | Screen 6 search criteria print + CSV | DEFERRED | §5 is out of scope. |
| 39 | PCN874 `0.00 ₪` gate → `422` | DEFERRED | No PCN874 API route in this slice. |
| 40 | JSON float / unsafe int → `400` | IMPLEMENTED | `security.test.ts` › "#40 a float or an unsafe integer…". `contract.test.ts` › "JCS…" adds the DB-side refusal. |
| 41 | Pack disabled → `403 PACK_DISABLED` on API and MCP | DEFERRED | The pilot assumes Pack A (inventory) is enabled. Pack gating of routes and tools is not built. |
| 42 | Console: one-step navigation to 1.31; session idle > 30 min / > 8 h → `401` | IMPLEMENTED (partial) | `security.test.ts` › "#42 a console session idle > 30 minutes…" also checks client binding. Navigation is UI and out of scope. |
| 43 | CI matrix OpenAPI ↔ `pg_proc` | IMPLEMENTED | `contract.test.ts` › both "#43 …" tests. The operation manifest stands in for OpenAPI. |
| 44 | End-to-end load: 100 mixed requests, 0 deadlocks / gaps / leaks / zombies, 100% audit match | DEFERRED | Workers and `audit_events` reconciliation are not in this slice. The 0-leak part is covered by #1 (50 concurrent requests). |
| 45 | Accessibility (ת"י 5568 / WCAG 2.1 AA / PDF/UA) | OTHER LANE | `tenant_accessibility_settings`. The UI is out of scope here. |
| 46 | Zero public attachment URLs | DEFERRED | No attachment or S3 routes in this slice. |
| 47 | `PROFORMA_332` verbatim + marketing-claim block in metadata | DEFERRED | §4 rendering is out of scope. A metadata text filter is not built. |

Non-§8 tests in this folder:

- `pilot.test.ts`: the end-to-end AP-inbox pilot, the mismatch case that stays `NEEDS_REVIEW`, and the per-line extracted-quantity check.
- `contract.test.ts` › "JCS…": byte-identical canonical JSON between SQL and TypeScript on a Hebrew payload.
- `contract.test.ts` › "FORCE RLS…": structural gates on 0095–0097.
