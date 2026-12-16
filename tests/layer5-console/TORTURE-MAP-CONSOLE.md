# Torture map — console lane (spec 05 §5 screens, §6 CPA reports)

Spec: `research/05-schema/05-api-mcp-audit-console-spec.md` §8. Only the items that belong to §5 (Audit Console) or §6 (CPA reports) are listed.
Tests: `tests/layer5-console/console.test.ts` (C) and `tests/layer5-console/reports.test.ts` (R). Run with `TEST_DB_SUFFIX=lcon npx vitest run tests/layer5-console`.

- **IMPLEMENTED**: a named test covers the item. *(partial)* means the named sub-parts are deferred; the reason is given.
- **DEFERRED**: not built in this lane; the reason is given.

| # | Item (console / report part) | Status | Test or reason |
|---|---|---|---|
| 3 | Console approvals run as `CONSOLE_SESSION`, no `api_key_id` | IMPLEMENTED (partial) | For AP-inbox booking: C "end to end: agent preview -> human approves in the console (DUAL) -> the token works at commit" asserts `approved_via_console_session_id`. DEFERRED: supplier-bank change, 1.31 export and period-13 approvals have no console screen yet (screens 9a/9f, exports lane). |
| 4 | `__Host-` cookie; session id rotates on console login | IMPLEMENTED (partial) | C "cookie flags follow spec 05 §1.1, and login / step-up rotate the session id". DEFERRED: OIDC `(iss, sub)` binding (no OIDC yet; DEV stand-in only) and `api.` host pinning (REST lane). |
| 6 | Expired / missing `cpa_engagements` blocked in the console | IMPLEMENTED (partial) | R "a CPA sees rows only with an active engagement that includes REPORTS" (none, expired, EXPORTS-only, CPA role outside a request) and R "#6 the il_erp_cpa_auditor role itself (CPA_AUDITOR API key) reads rows with REPORTS, none with EXPORTS only". DEFERRED: `transmit` 403 and period-13-only drafts (no export or journal screens in this lane). |
| 8 | `/approvals/review/<id>?hash=` ignores the URL and shows the stored `payload_canonical` | IMPLEMENTED | C "end to end…" (fake `hash=` never appears; stored SHA-256 shown; approve with a different hash → 409 `PAYLOAD_CHANGED`). The A→B→A `REVISION_CONFLICT` part is enforced in `mint_approval_token` (layer5 lane). |
| 10 | TOTP-only cannot mint; requester cannot approve own change | IMPLEMENTED (partial) | C "refusals are shown with their reason: TOTP-only session, and the requester approving their own preview" (also after step-up). Solo-owner `APPROVE_SUPPLIER_BANK_CHANGE` DEFERRED: `solo_owner_mode` is one-way true→false in the schema, and there is no bank-change screen. |
| 20 | 6 Annex E(a) fields + `*** סוף הפלט ***` on all 9 reports (screen and PDF); "טיוטה" banner on screen 4 | IMPLEMENTED (partial) | Screen and SQL views: R "trial balance: the 6 Annex E(a) fields on every row…", R "the owner sees rows; the report screen prints the header fields, page numbers and the end marker" (all 14 views render header + marker). DEFERRED: PDF output (PDF lane) and screen 4 drafts banner. |
| 34 | Report #3 (6111): unmapped account fails closed (`422 FORM_6111_UNMAPPED_ACCOUNT`); overdraft re-class; `TAX_ADJUSTMENT` | IMPLEMENTED (partial) | R "#34 / #39 gates…" (422 + banner). DEFERRED: bank-in-credit re-class to short-term credit and the `TAX_ADJUSTMENT` section (need a tax-adjustment source table). |
| 35 | Report #7 PREPAYBOOK: 100,000 × 5% − 1,200 = 3,800 | IMPLEMENTED | R "#35 PREPAYBOOK: turnover 100,000 x 5% = 5,000, customer withholding 1,200 offsets the advance -> 3,800 payable" (a finalized 305 sale + a finalized 400 receipt with 1,200.00 withheld; the screen shows ₪ 3,800.00, never ₪ 4,940.00). |
| 37 | Screen 5 sequence-gap detector | DEFERRED | Screen 5 not built in this lane. |
| 38 | Screen 6 prints search criteria + `KEEP_PAPER_7_YEARS` | DEFERRED | Screen 6 not built in this lane. |
| 39 | PCN874 0.00 ₪ gate (`422 PCN874_GL_MISMATCH`) | IMPLEMENTED (partial) | The view computes facts vs GL per period and sets `gl_gate_status`; the screen returns 422 with a banner on mismatch. Tested: OK path only (R "#34 / #39 gates…"). DEFERRED: a forced 0.01 ₪ mismatch fixture. |
| 42 | One step from the main menu to 1.31; 30 min idle / 8 h absolute → 401 | IMPLEMENTED (partial) | C "#42: a session idle > 30 minutes or older than 8 hours is refused" (the DB raises 401, the console returns to login). DEFERRED: the 1.31 export screen (menu lists it as not built). |
| 11 | Solo owner approves `POST_STOCK_COUNT` as `SOLO_OWNER_STEPUP` | DEFERRED | No stock-count screen in the console; `solo_owner_mode` can only go true→false, so the console tests run on a DUAL tenant. The mint function's SOLO path is unchanged (layer5 lane). |
| 32 | Screen 7 reads `tenant_statutory_notices` (backups) | DEFERRED | Screen 7 not built in this lane. |
| 44 | End-to-end load test, console leg | DEFERRED | No load harness in this lane; the console uses the same `withRequest` path the layer5 lane load-tests. |
| 45 | Israeli standard 5568 / WCAG 2.1 AA (axe-core CI, contrast, screen readers) | DEFERRED | Pages are `lang="he" dir="rtl"`, labelled forms, `th scope`, light/dark contrast tokens, no JS. No axe-core gate: the lane may not add dependencies. |

## Totals

**16 items in scope: 10 IMPLEMENTED (8 of them partial) · 6 DEFERRED.**

- IMPLEMENTED: #8, #35; partial: #3, #4, #6, #10, #20, #34, #39, #42
- DEFERRED: #11, #32, #37, #38, #44, #45

## Screens (spec §5)

| Screen | Status |
|---|---|
| 9c Approvals queue + review + approve | IMPLEMENTED (`/approvals`, `/approvals/review/<id>`, `POST …/approve`) |
| CPA reports (§6) | IMPLEMENTED (`/reports`, `/reports/<view>`) |
| DEV login stand-in | IMPLEMENTED, only with `CONSOLE_DEV_LOGIN=1`, labelled DEV |
| DEV login on one LIVE test copy | IMPLEMENTED, opt-in `CONSOLE_DEV_LOGIN_TENANT=<uuid>` (needs `CONSOLE_DEV_LOGIN=1`, UUID checked at startup). Only that tenant opens; other LIVE tenants get `DEV_LOGIN_SANDBOX_ONLY`; every page names the test copy (`data-banner="test-copy"`). A DEV session there can mint a DUAL approval token. C "CONSOLE_DEV_LOGIN_TENANT opens exactly that one LIVE test copy…" |
| OIDC + WebAuthn login | DEFERRED |
| 9a API keys / agents, 9b agent activity + audit search, 9d AP inbox screen, 9e webhooks, 9f tenant settings / users / CPA engagements, screens 4–7 | DEFERRED |
