-- ============================================================================
-- 0733 — BH-73: the REST gateway login il_erp_gateway is no longer a member of il_erp_vendor_admin.
--
-- Defect. 0011 (line 56) granted il_erp_vendor_admin to il_erp_gateway. With no request context, the gateway login
-- could SET LOCAL ROLE il_erp_vendor_admin and then call ledger.set_kernel_vendor_identity,
-- ledger.set_worm_verifier_hmac_key and ledger.set_user_verified_national_id, and write the software-house customer
-- book (tester probe p6-worker-residual.ts, the vendor_* cases).
-- Rules: research/05-schema/05-api-mcp-audit-console-spec.md table row 5 (the vendor customer book is reachable only by
-- il_erp_vendor_admin on the vendor admin side, fully apart from the tenant console); 0299 rule 4 (a call with no
-- request context from the gateway login is a bug or an injection and must fail closed).
-- Facts checked before the change: no kernel code takes this role on the gateway login. apps/console (login.ts,
-- config.ts) and scripts/console-owner-bind.ts take it on DATABASE_ADMIN_URL; src/migration/history/db.ts takes it on
-- the admin login; scripts/generate-reg-demo-seed.ts and the tests take it through the admin harnesses.
-- Fix: REVOKE il_erp_vendor_admin FROM il_erp_gateway (the grant was made by the migration login, as this one is).
-- Kept: every other membership of il_erp_gateway. The worker and security roles stay (open owner decision OQ-25);
-- 0640 rule 2c is unchanged.
-- Note: role memberships are cluster-wide. On a cluster where the migrations run once, the revoke holds. On a shared
-- cluster (parallel test databases), every fresh migrate replays 0011 line 56 and grants the membership again until it
-- reaches its own 0733. The test therefore runs this file inside a rolled-back transaction from the 0011 state.
-- tests/bughunt/bh-66-67-73-helpers-vendor-book.test.ts
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

REVOKE il_erp_vendor_admin FROM il_erp_gateway;
