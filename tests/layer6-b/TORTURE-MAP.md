# Layer 6 lane B — torture map (06-iam §4 #1–45, §5.3 #46–51)

Lane B owns: `permission_catalog` (#3), `tenant_roles` (#16), `iam_change_sets` (#17), `tenant_role_permissions` (#18),
`user_scope_limits` (#19), `tenant_mode_transitions` (#26), `access_review_attestations` (#27), the lane B parts of
`users` / `tenants` / `approval_tokens` / `approval_previews`, and the helpers `iam_change_requests` + `user_scope_usage`.
Tests: `tests/layer6-b/rbac.test.ts`. Status words: IMPLEMENTED, PARTIAL (what is missing), DEFERRED (reason), OTHER LANE.

| # | Item | Status | Where / what is missing |
|---|------|--------|-------------------------|
| 1 | Unified RBAC authority (payroll.read) | PARTIAL | `#1 (PARTIAL)`: the authority denies `payroll.read` to a clerk role. Missing: `read_payroll_batches()` / `read_payroll_batch_lines()` do not exist, and every tier role still has direct SELECT on `payroll_batches` (Ring 4 Pack D grants). INTEGRATION NEEDED. |
| 2 | Non-linear PG tier lattice | IMPLEMENTED | `#2`: create, tier change and catalog narrowing are all refused. |
| 3 | No IAM change without `iam_change_sets` + OWNER | IMPLEMENTED | `#3` ×3: direct DML refused for every role (forged GUC too), BOOKKEEPER cannot approve, OPERATOR cannot request, AGENT/MCP refused, DUAL self-elevation refused. |
| 4 | Key disable after downgrade + CI `pg_proc` + worker isolation | PARTIAL | `#4 (PARTIAL)`: the commit revokes keys above the new role in the same transaction. Missing: the `begin_request()` tier re-check (Layer 5 owned), the CI `pg_proc` gate, and `channel = 'WORKER'` isolation. |
| 5–8 | PII logs, retention, kill-switch, revival | OTHER LANE | lane A / privacy lane. |
| 9 | DUAL → SOLO_OWNER deadlock + 72h freeze | PARTIAL | `#9 (PARTIAL)`: INITIAL_PROVISIONING, SECOND_APPROVER_ACTIVATED (only for a second approver identity, never a CPA), solo OWNER may not change its own role, append-only history, `_iam_record_mode_transition` seam. Missing: the downgrade itself. Ring 3 `trg_r3_tenants_solo_owner` refuses `solo_owner_mode` false → true, `offboard_user()` and `tenants.money_freeze_until` are lane A. |
| 10–21 | Last OWNER, OIDC, brute force, onboarding, bootstrap, WebAuthn, MFA | OTHER LANE | lanes A / identity. #15 `bootstrap_tenant_owner()` should call `iam_seed_tenant_roles` (seam below). |
| 22 | ABAC fail-closed + discriminator + GiST | IMPLEMENTED | `#22`: discriminator CHECK, GiST overlap (23P01), cross-tenant / unknown warehouse (23503), expired cap falls back to the role default 0, only `effective_to` may change. |
| 23 | Smurfing, FX, negative amount, multi-warehouse | PARTIAL | `#23` ×2: rolling 24h cap, 30-day per-counterparty cap, `ABS()` for negatives and credit notes, every warehouse checked, FX = GREATEST(manual, BOI), no BOI rate fails closed. Tested on `assert_permission_and_scope` directly, including COMMITTED usage across requests and 2 concurrent requests (a per-user advisory lock serializes them). The Ring 3 payment guards do not call it yet. |
| 24 | Over-limit escalation to OWNER | PARTIAL | `#24`: `required_approver_role = 'OWNER'` refuses a BOOKKEEPER mint; the marker is one-way and guard-only. Missing: Ring 1–5 preview functions do not call `iam_mark_preview_owner_required()` yet. |
| 25–37 | KMS, DR, CDR, IP allowlist, security events, break-glass, incidents, DSAR | OTHER LANE | |
| 38 | Server `created_at` / `granted_at` | PARTIAL | `#38`: lane B tables reset `created_at` / `applied_at` / `granted_at` / `attested_at`; `approval_tokens` and `approval_previews` clamp a FUTURE `created_at` to `now()`. Past values stay (two existing tests back-date expired tokens). `user_invitations`, `break_glass_access_logs` are other lanes. |
| 39 | RLS on security tables + composite FKs | PARTIAL | `#39`: every lane B tenant table has FORCE RLS + `p_tenant_iso`, no PUBLIC grant, a TRUNCATE block, composite FKs; reads never cross tenants; no lane B function has PUBLIC execute. `security_events` etc. are other lanes. |
| 40 | MCP block on Layer 6 | PARTIAL | `#3 #40`: every lane B operation is `consoleOnly` and `mcp: false`. 9 of 12 also declare `touches` on `tenant_roles` / `iam_change_sets` (MCP blocklist). `iam_permission_catalog`, `iam_access_reviews_list` and `iam_tenant_mode` declare no `touches`; only `consoleOnly` keeps them off MCP. The REST smoke test shows an AGENT key is refused (403 CHANNEL_FORBIDDEN). The full Layer 6 MCP sweep is lane F. |
| 41 | Periodic access review | IMPLEMENTED | `#41`: users not reviewed for 180 days are flagged; OWNER-only MANAGE_IAM token; attestation + `last_access_review_at`; a revoked user must be inactive; one attestation per period; append-only. |
| 42–44 | Log serialization, console headers, supply chain | OTHER LANE | |
| 45 | 0 FK cycles, 0 PG16 DDL errors | PARTIAL | `#45 (PARTIAL)`: no FK cycle passes through a lane B table; gate 5 (fresh migrate) runs 0190–0195 with 0 errors. The whole-schema check is the integration gate. |
| 46–51 | §5.3 privacy items | OTHER LANE | |

Extra lane B tests (no torture number): bootstrap / backfill of every existing user into a system role; change set end to
end with a stale approval refused (REVISION_CONFLICT); approval revoke for a registry type AND a legacy (Ring 3) type;
the Ring 3 dual-approver floor still fires on a change-set role change.

**Totals (51 items):** IMPLEMENTED 4 (#2, #3, #22, #41) · PARTIAL 9 (#1, #4, #9, #23, #24, #38, #39, #40, #45) · OTHER LANE 38 (#5–8, #10–21, #25–37, #42–44, #46–51) · DEFERRED 0.
