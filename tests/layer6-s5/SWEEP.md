# Lane S5 sweep — Layer 5 functions

Migrations: `0340` (catalog), `0341` (guards), `0342` (OWNER marking of legacy previews).
Tests: `s5-sweep.test.ts`, `s5-ar-approvals.test.ts`. Fixture fix: `tests/layer5-infra/harness.ts` `openSession` uses
`directSqlDbUrl` (legacy direct-SQL tests open no request context; the 0299 seam refuses that on the gateway login). Base: fresh migrate of main (c0c04fc; S5 bodies are the same in 86c977f).

## Counts (34 manifest functions)

| Class | Count |
|---|---|
| READ | 8 |
| WRITE | 8 |
| IRREVERSIBLE | 6 |
| INTERNAL | 12 |

Owner, SECURITY DEFINER, volatility, search_path and grants are unchanged for all 37 functions (34 + 3 legacy previews).
`main-proc-snapshot.json` holds the main values. The structure test compares them.

## Classification

| Function | Class | Guard (first statement) |
|---|---|---|
| `l5_ap_inbox_get(uuid)` | READ | `l6_guard('docs.read')` |
| `l5_ap_inbox_list(text,int)` | READ | `l6_guard('docs.read')` |
| `l5_grni_unbilled(uuid)` | READ | `l6_guard('docs.read', counterparty => supplier)` |
| `l5_preview_get(uuid)` | READ | `l6_guard('approvals.review')` |
| `l5_ar_bank_credits_list(int)` | READ | `l6_guard('ar.read')` |
| `l5_ar_open_items(uuid)` | READ | `l6_guard('ar.read', counterparty => customer)` |
| `l5_ar_payment_match_get(uuid)` | READ | `l6_guard('ar.read')` |
| `cpa_report_gate(text)` | READ | predicate form: returns false without `exports.read_reports` (it is a view filter; it must not raise). Same rules as the 0299 seam: request actor checked; a session bound by API key checked; bare gateway login false |
| `l5_ap_inbox_match(uuid,uuid,jsonb)` | WRITE | `l6_guard('docs.draft_invoice', doc_type => '700')` |
| `_l5_set_draft_totals(...)` | WRITE | `l6_guard('docs.draft_invoice')` (helper: same code as its caller) |
| `l5_put_resource_metadata(...)` | WRITE | `l6_guard('docs.draft_invoice')` |
| `l5_ar_payment_match(uuid,uuid,jsonb)` | WRITE | `l6_guard('ar.match_payment', doc_type => '400', counterparty => customer)` |
| `_l5_ar_receipt_bank_gl(...)` | WRITE | `l6_guard('ar.match_payment')` (helper of the match) |
| `_l5_ar_draft_fee_entry(uuid)` | WRITE | `l6_guard('ar.match_payment')` (helper of the match) |
| `rotate_webhook_endpoint_secret(...)` | WRITE | `l6_guard('webhooks.manage')` |
| `upsert_tenant_accessibility_settings(...)` | WRITE | `l6_guard('portal.manage_accessibility')` |
| `commit_ap_inbox_booking(...)` | IRREVERSIBLE | `l6_guard_irreversible('FINALIZE_DOCUMENT', 'docs.finalize_invoice', doc_type => '700')` |
| `commit_ar_payment_match(...)` | IRREVERSIBLE | `l6_guard_irreversible('MATCH_AR_PAYMENT', 'ar.commit_payment_match', doc_type => '400')` |
| `post_loan_drawdown(..., uuid)` (8 args) | IRREVERSIBLE | `l6_guard_irreversible('POST_LOAN_DRAWDOWN', 'finance.loans')` |
| `register_webhook_endpoint(...)` | IRREVERSIBLE | `l6_guard_irreversible('MANAGE_WEBHOOK', 'webhooks.manage')` |
| `set_webhook_endpoint_active(...)` | IRREVERSIBLE / WRITE | activate: `l6_guard_irreversible('ACTIVATE_WEBHOOK_ENDPOINT', 'webhooks.manage')`; deactivate: `l6_guard('webhooks.manage')` (containment must work in break-glass) |
| `append_tenant_statutory_notice(...)` | IRREVERSIBLE | `l6_guard_irreversible('APPEND_STATUTORY_NOTICE', 'console.statutory_notices')` (append-only legal record) |
| `l5_ctx()`, `l5_current_context()` | INTERNAL | none (the guard itself reads them) |
| `authenticate_api_key(text,bytea)` | INTERNAL | none (runs before a request exists) |
| `idem_acquire`, `idem_complete`, `idem_release` | INTERNAL | none (gateway plumbing) |
| `jcs(jsonb)`, `jcs_sha256(jsonb)` | INTERNAL | none (pure, IMMUTABLE) |
| `_l5_require_tier(...)`, `_l5_ar_norm(text)` | INTERNAL | none (pure helpers) |
| `webhook_registration_payload_sha256(...)` | INTERNAL | none (pure hash) |
| `post_loan_drawdown(...)` (7 args) | INTERNAL | none (wrapper: calls the 8-arg version with a NULL token; that version holds the guard) |

Helpers and callers: `_l5_set_draft_totals` is called only by `l5_ap_inbox_match` (same code). `_l5_ar_receipt_bank_gl`
and `_l5_ar_draft_fee_entry` are called only by `l5_ar_payment_match` (same code). No commit or preview calls them. So no
role needs two codes for one call.

Five 0113 functions declared `v_actor UUID := ledger._l5i_actor(p_tenant_id)`. That ran before the guard. 0341 moves the
assignment to the line after the guard. The behaviour is the same.

## New permission codes (0340, domain ring 5)

| Code | Tiers | Approves |
|---|---|---|
| `ar.read` | TIER1_READ, TIER2_DRAFT, TIER2_ISSUE, TIER3_POST, CPA_AUDITOR | — |
| `ar.match_payment` | TIER2_DRAFT, TIER2_ISSUE, TIER3_POST | — |
| `ar.commit_payment_match` | TIER3_POST | `MATCH_AR_PAYMENT` |
| `webhooks.manage` | TIER3_POST | `MANAGE_WEBHOOK` |
| `portal.manage_accessibility` | TIER3_POST | — |
| `console.statutory_notices` | TIER3_POST | — |

Reused codes: `docs.read`, `docs.draft_invoice`, `docs.finalize_invoice` (S1), `approvals.review`, `finance.loans` (S4),
`exports.read_reports`.

## Task 2 — approver codes

Before 0340 no catalog row approved `MATCH_AR_PAYMENT` or `MANAGE_WEBHOOK`. So any OWNER / BOOKKEEPER-class approver passed.
Now the approver must hold the approving code. Proof:
- `s5-ar-approvals`: a BOOKKEEPER-class custom role without `ar.commit_payment_match` mints a real AR preview → `APPROVAL_PERMISSION_DENIED`. A system BOOKKEEPER mints → the agent commits.
- `s5-sweep`: `_approval_approver_permitted` and the bound-actor token insert for both action types.

## Task 3 — legacy previews and OWNER marking

These previews write `approval_previews` directly. They do not call `approval_preview_open`. 0342 adds one call after the
insert to `_approvals_mark_legacy_preview_owner(preview, action_type, amount)`. It uses the 0240 rule:
1. The registry allows only OWNER → mark.
2. Else: the requester's `iam_evaluate_access` on a code that approves the action type returns `OWNER_APPROVAL_REQUIRED` for the amount → mark.

| Preview | Action type | Amount |
|---|---|---|
| `preview_ap_inbox_booking` | FINALIZE_DOCUMENT | document total |
| `preview_ar_payment_match` | MATCH_AR_PAYMENT | receipt total |
| `loan_drawdown_preview` | POST_LOAN_DRAWDOWN | amount in ILS (FX converted; NULL if no valid rate) |

These three are in no manifest lane. 0342 does not add a permission guard to them. Their return JSON is unchanged.
End-to-end proof (AR and AP): requester cap 500.00 ILS, document 1,180.00 ILS → `required_approver_role = 'OWNER'`,
BOOKKEEPER mint refused (`APPROVAL_APPROVER_INVALID`), OWNER mint passes, the commit passes.
A requester who does not hold the approving code is never OWNER-marked (same rule as 0240: its result is
`PERMISSION_DENIED`, not `OWNER_APPROVAL_REQUIRED`).

## Deliberate tier cuts

- `docs.draft_invoice` has no TIER2_ISSUE. A TIER2_ISSUE custom role can no longer call `l5_ap_inbox_match`, `l5_put_resource_metadata`, `_l5_set_draft_totals`. The code belongs to S1.
- `approvals.review` has no TIER1_READ and no CPA_AUDITOR. Those tiers can no longer call `l5_preview_get`.

## Tenant scope of guard arguments

Every S5 guard passes only parameters or literals (permission code, doc type, `p_customer_id` / `p_supplier_id`). No guard
argument is a lookup by `p_tenant_id`, and no guard passes an amount. So a cross-tenant id cannot put another tenant's
amount or ids into a refusal. The counterparty refusal text is fixed. The 0342 amounts are read with
`tenant_id = c.tenant_id` (the request tenant). The structure test asserts the first rule.

## INTEGRATION NEEDED

1. 0342 replaces three functions that are in no manifest lane (`preview_ap_inbox_booking`, `preview_ar_payment_match`,
   `loan_drawdown_preview`). The plan row for S5 names this task. The bodies come from main. If another lane redefines one of
   them, the later migration wins silently. The orchestrator must confirm one owner.
2. Existing tenants: system-role grants are seeded at tenant bootstrap only. Backfill the six new codes into `tenant_role_permissions` of existing tenants (lane B). Until then their users get `PERMISSION_DENIED` on AR, webhooks, accessibility and notices.
3. The three legacy previews have no `l6_guard`. A lane must own them.
4. `finance.loans` (S4 prefix) and the `docs.*` codes (S1) are reused. A change there changes S5.
5. The TIER2_ISSUE and TIER1/CPA cuts above need an owner decision (add the tier to the code, or accept the cut).
6. Lane P3 owner decisions on break-glass can change which S5 functions are IRREVERSIBLE.
7. `commit_ar_payment_match` calls `finalize_document` (S1) and `create_external_reconciliation` (S2: now needs `recon.match`).
   After the merge a role needs `ar.commit_payment_match` and the codes of those callees. System OWNER / BOOKKEEPER hold all
   of them. A custom role must get them all.

## Unsure

1. Commits that consume an approval token pass no amount to the guard. The amount is judged at preview time (0342). If a requester's cap changes between preview and commit, the commit does not see it.
2. `cpa_report_gate`: a request without a user actor (WORKER) now sees no report rows. No current caller does this.
3. `_l5_ar_receipt_bank_gl` is STABLE. It is a lookup, guarded with the caller's WRITE code.
4. OWNER marking of `loan_drawdown_preview` has no end-to-end test (AR and AP have one). It uses the same helper.
5. The S5 manifest has no backup function. The `backup.` prefix is unused.
