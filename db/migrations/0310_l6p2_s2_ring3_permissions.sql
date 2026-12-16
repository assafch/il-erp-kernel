-- ============================================================================
-- 0310 — Layer 6 phase 2, lane S2 (Ring 3: banking, treasury, payments): permission catalog rows.
--
-- INSERT only. No existing row is changed. Every code is Ring 3 (domain_ring 3) and TIER3_POST only: every guarded
-- Ring 3 function also needs a bound TIER3_POST actor (_r3_actor), so a lower tier can never use these codes.
-- _iam_system_role_grants() gives the codes to OWNER and BOOKKEEPER through allowed_pg_tiers.
--
-- Codes used as guards in 0311 (with their functions): see tests/layer6-s2/SWEEP.md.
--
-- approves_action_types: the Ring 3 approval action types that no catalog row listed before this migration.
-- 0240 (_approval_approver_permitted) let EVERY approver pass an unlisted type. From now on the approver of each type
-- below must hold the listed code. The Ring 3 mint trigger already requires a bound TIER3_POST approver
-- (tg_r3_token_mint_by_approver), so OWNER and BOOKKEEPER approvers keep passing; a custom tenant role now needs the code.
--   SETTLE_PAYMENT_RUN, REVERSE_WHT_CROSS_YEAR          -> payments.settle
--   APPROVE_MASAV_DEBIT_RUN, VOID_MASAV_BATCH           -> payments.debit_approve
--   OVERRIDE_RESTRICTED_ACCOUNT, APPROVE_DUPLICATE_SUPPLIER_VAT -> payments.override_payee_checks
--   POST_TAX_ADVANCE_ACCRUAL                            -> treasury.statutory
--   DECIDE_FEED_OVERLAP                                 -> bank.feed_review
--   LINK_NON_BUSINESS_BANK_ACCOUNT                      -> bank.accounts_link
--   APPROVE_RECON_RULE, MANUAL_BANK_MATCH_OVERRIDE, CREATE_RECON, CREATE_EXTERNAL_RECON, CANCEL_EXTERNAL_RECON
--                                                       -> recon.approve
--   APPROVE_FX_REVAL, VOID_FX_REVAL                     -> fx.revalue
-- SOLO_OWNER_STEPUP is not listed: 0240 checks it at consume time against the action it serves.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

INSERT INTO ledger.permission_catalog (permission_code, domain_ring, allowed_pg_tiers, approves_action_types, is_sensitive_pii,
                                       requires_approval_token, description_he) VALUES
  ('payments.settle',               3, ARRAY['TIER3_POST'], ARRAY['SETTLE_PAYMENT_RUN','REVERSE_WHT_CROSS_YEAR'], false, false,
   'סליקת ריצות תשלום וגבייה, החזרות מס"ב'),
  ('payments.debit_approve',        3, ARRAY['TIER3_POST'], ARRAY['APPROVE_MASAV_DEBIT_RUN','VOID_MASAV_BATCH'], false, true,
   'הפעלת הרשאות חיוב, אישור ושידור ריצת חיוב מס"ב'),
  ('payments.bank_file',            3, ARRAY['TIER3_POST'], '{}', true, false,
   'קריאת נתוני קובץ מס"ב (כולל פרטי בנק)'),
  ('payments.override_payee_checks', 3, ARRAY['TIER3_POST'], ARRAY['OVERRIDE_RESTRICTED_ACCOUNT','APPROVE_DUPLICATE_SUPPLIER_VAT'], false, true,
   'אישור חריגה: חשבון מוגבל או ספק כפול'),
  ('treasury.transfers',            3, ARRAY['TIER3_POST'], '{}', false, false,
   'העברות בין חשבונות והמרות מט"ח'),
  ('treasury.statutory',            3, ARRAY['TIER3_POST'], ARRAY['POST_TAX_ADVANCE_ACCRUAL'], false, true,
   'תשלומי מס, דיווח מע"מ וסגירת תקופת מע"מ'),
  ('bank.checks',                   3, ARRAY['TIER3_POST'], '{}', false, false,
   'פירעון, חזרה וביטול פירעון שיקים'),
  ('bank.feed_review',              3, ARRAY['TIER3_POST'], ARRAY['DECIDE_FEED_OVERLAP'], false, false,
   'הכרעה בכפילות תנועות בנק'),
  ('bank.accounts_link',            3, ARRAY['TIER3_POST'], ARRAY['LINK_NON_BUSINESS_BANK_ACCOUNT'], false, true,
   'קישור או החרגה של חשבון בנקאות פתוחה'),
  ('recon.match',                   3, ARRAY['TIER3_POST'], '{}', false, false,
   'התאמות בנק וכרטיסים'),
  ('recon.approve',                 3, ARRAY['TIER3_POST'],
   ARRAY['APPROVE_RECON_RULE','MANUAL_BANK_MATCH_OVERRIDE','CREATE_RECON','CREATE_EXTERNAL_RECON','CANCEL_EXTERNAL_RECON'], false, true,
   'אישור כללי התאמה וחריגות התאמה'),
  ('cards.cycles',                  3, ARRAY['TIER3_POST'], '{}', false, false,
   'סגירת מחזור כרטיס אשראי וחשבונית עצמית 6ד'),
  ('fx.revalue',                    3, ARRAY['TIER3_POST'], ARRAY['APPROVE_FX_REVAL','VOID_FX_REVAL'], false, true,
   'שערוך מט"ח וביטולו');
