# Layer 5 infrastructure lane — §8 torture map

Scope: the infra-table lane only (migrations `0110`–`0114`, `src/layer5/webhooks/`, `src/layer5/backup/`).
The core lane (request_context, console sessions, approval previews, REST, MCP) owns every other §8 item.

| # | Spec item | Status | Where / why |
|---|---|---|---|
| 29 | Webhooks — console-only, composite FK, dual rotation, thin DTO | **IMPLEMENTED** (DB + signing parts) | `infra-db.test.ts` `#29 …` (9 tests + the combined `#29/#30/#31` end-to-end test): exact-payload approval token, single use, DUAL refused, direct-read RLS on endpoints and secrets, composite-FK cross-tenant injection → `23503`, thin-DTO CHECK refuses PII keys, rotation returns two secrets and the sender emits two `v1=`; `webhook-sender.test.ts` `#29 two-secret rotation`. |
| 29 | …"an MCP key tries to create a webhook → blocked" | **DEFERRED** | MCP tool surface and channel identity are the core lane. Here registration already needs a bound TIER3 actor + an approval token bound to URL+events; the core lane must keep `register_webhook_endpoint` out of the MCP allowlist and add `MANAGE_WEBHOOK` to `approval_tokens_action_type_check` **and** to the action list in `tg_r3_token_mint_by_approver` (DUAL tenants are blocked until then). |
| 30 | Webhook anti-SSRF | **IMPLEMENTED** | `webhook-sender.test.ts` `#30 …` (6 tests): IPv4/IPv6/mapped/NAT64/6to4/Teredo/ULA/metadata block list, URL policy, mixed-answer bogon, DNS rebinding with one resolution and IP pinned to port 443, redirects refused; `infra-db.test.ts` URL CHECK test and the end-to-end `#29/#30/#31` bogon retry. |
| 31 | Signature binds `X-IL-ERP-Event-Id` | **IMPLEMENTED** | `webhook-sender.test.ts` `#31 …`: swapped Event-Id, path, body, secret and ±300 s window all fail `HMAC-SHA256`; end-to-end test verifies both secrets on the stub. |
| 32 | Backups (§25) — verifier role, two Israeli sites, notices | **IMPLEMENTED** (DB part) | `infra-db.test.ts` `#32 …` (4 tests): tier-3 `status='VERIFIED'` → `42501`; same / foreign region → CHECK; per-tenant `row_counts` + `audit_chain_head_hash` checked against the live chain; VERIFIED runs sealed even for `il_erp_guard`; quarterly-verifier adapter. Screen 7 reading `tenant_statutory_notices` is console (core lane); the table, grants and RLS are tested in `#16`. |
| 24 | `vendor_customers_ledger` isolation + SANDBOX lock | **DEFERRED** | `vendor_customers_ledger` is not in this lane's table list (#1/#4/#10/#11/#12/#15/#16/#19). `kernel_vendor_identity` (#1) isolation is tested in `#1 kernel_vendor_identity`. |
| 26 | MCP allowlist, default-untrusted, secret isolation | **DEFERRED** (secret part covered) | MCP is the core lane. Secret isolation of `webhook_endpoint_secrets` is tested in `role matrix › #11 …` (no table or column privilege for any tier, CPA, other worker or the gateway login). |
| 45 | Accessibility (IS 5568, axe-core, veraPDF) | **DEFERRED** | UI/PDF gates need the console and PDF engine. This lane only stores `tenant_accessibility_settings` (#19: upsert, format CHECKs, default NVDA/JAWS/VoiceOver/TalkBack matrix, `logo_alt_text_he`), tested in `#19 …`. |

Totals for this lane: **4 IMPLEMENTED** (#29 partial, #30, #31, #32 partial) · **4 DEFERRED** (#29 MCP part, #24, #26, #45).
