-- ============================================================================
-- 0340 — Layer 6 phase 2, sweep lane S5 (Layer 5): permission catalog rows (INSERT only; S5 prefixes, domain_ring 5).
--
-- The rows reach the system roles through allowed_pg_tiers (_iam_system_role_grants, 0192), for tenants seeded after
-- this migration. A tenant seeded BEFORE it keeps its old role grants until lane B grants the new codes (INTEGRATION
-- NEEDED in tests/layer6-s5/SWEEP.md).
--
--   ar.read                     READ     the Layer 5 AR reads (bank credits, open items, a payment match)
--   ar.match_payment            WRITE    propose a customer payment match (draft receipt 400 + bank fee draft)
--   ar.commit_payment_match     IRREVERSIBLE  commit a match; approves MATCH_AR_PAYMENT (before: any approver passed)
--   webhooks.manage             register / activate / deactivate / rotate a webhook endpoint; approves MANAGE_WEBHOOK
--                               (before: any approver passed)
--   portal.manage_accessibility the tenant accessibility statement settings
--   console.statutory_notices   record a statutory notice (append-only)
--
-- The approving code is also the performing code (the docs.finalize_invoice / finance.loans pattern), so lane B's
-- OWNER marking (0240, 0342) evaluates the requester against the code that a committer needs.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

INSERT INTO ledger.permission_catalog (permission_code, domain_ring, allowed_pg_tiers, approves_action_types, is_sensitive_pii,
                                       requires_approval_token, description_he)
VALUES
  ('ar.read',                     5, ARRAY['TIER1_READ','TIER2_DRAFT','TIER2_ISSUE','TIER3_POST','CPA_AUDITOR'], '{}', false, false,
   'צפייה בזיכויי בנק ובהתאמות תקבולים'),
  ('ar.match_payment',            5, ARRAY['TIER2_DRAFT','TIER2_ISSUE','TIER3_POST'], '{}', false, false,
   'הצעת התאמת תקבול לחשבוניות'),
  ('ar.commit_payment_match',     5, ARRAY['TIER3_POST'], ARRAY['MATCH_AR_PAYMENT'], false, true,
   'אישור ורישום התאמת תקבול'),
  ('webhooks.manage',             5, ARRAY['TIER3_POST'], ARRAY['MANAGE_WEBHOOK'], false, true,
   'ניהול נקודות קצה של Webhook'),
  ('portal.manage_accessibility', 5, ARRAY['TIER3_POST'], '{}', false, false,
   'הגדרות הצהרת נגישות'),
  ('console.statutory_notices',   5, ARRAY['TIER3_POST'], '{}', false, false,
   'רישום הודעות סטטוטוריות');
