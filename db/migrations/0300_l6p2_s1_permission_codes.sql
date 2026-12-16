-- 0300  Layer 6 phase 2, lane S1: permission codes for the Ring 1-2 sweep (INSERT only, never UPDATE / DELETE).
--
-- allowed_pg_tiers = the PG tier roles that may EXECUTE the functions that use the code (manifest callable_by), so the
-- catalog lattice never grants more than the database grants. _iam_system_role_grants() derives the system-role
-- permissions from these tiers; a tenant created after this migration gets them through its bootstrap seed.
-- Existing codes reused by the sweep: ledger.read, ledger.post_je, ledger.close_period, docs.read.
-- The classification table is tests/layer6-s1/SWEEP.md.

INSERT INTO ledger.permission_catalog (permission_code, domain_ring, allowed_pg_tiers, approves_action_types, is_sensitive_pii,
                                       requires_approval_token, description_he) VALUES
  ('docs.ap_dispute', 2, ARRAY['TIER2_ISSUE', 'TIER3_POST'], '{}', false, false, 'פתיחת מחלוקת ספק'),
  ('docs.ap_dispute_resolve', 2, ARRAY['TIER3_POST'], '{}', false, false, 'סגירת מחלוקת ספק'),
  ('docs.close_order_balance', 2, ARRAY['TIER2_ISSUE', 'TIER3_POST'], '{}', false, true, 'סגירת יתרת שורת הזמנה'),
  ('docs.delivery', 2, ARRAY['TIER2_ISSUE', 'TIER3_POST'], '{}', false, false, 'אישור מסירת מסמך'),
  ('docs.issue_original', 2, ARRAY['TIER2_ISSUE', 'TIER3_POST'], '{}', false, false, 'הפקת מקור של מסמך'),
  ('docs.legal_hold', 2, ARRAY['TIER3_POST'], '{}', false, true, 'הקפאה משפטית של רשומה'),
  ('docs.paper_destruction', 2, ARRAY['TIER3_POST'], '{}', false, true, 'אישור השמדת מסמכי נייר'),
  ('docs.sign', 2, ARRAY['TIER2_ISSUE', 'TIER3_POST'], '{}', false, false, 'השלמת חתימה דיגיטלית'),
  ('docs.void_order', 2, ARRAY['TIER2_ISSUE', 'TIER3_POST'], '{}', false, true, 'ביטול הזמנה'),
  ('ledger.audit_anchor', 1, ARRAY['CPA_AUDITOR'], '{}', false, false, 'עיגון יומן ביקורת אבטחה'),
  ('ledger.backup_verification', 1, ARRAY['TIER3_POST'], '{}', false, false, 'רישום בדיקת גיבוי'),
  ('ledger.bounce_check', 1, ARRAY['TIER3_POST'], '{}', false, true, 'רישום שיק חוזר'),
  ('ledger.close_fiscal_year', 1, ARRAY['TIER3_POST'], '{}', false, true, 'סגירת שנת כספים'),
  ('ledger.migration_import', 1, ARRAY['TIER3_POST'], '{}', false, false, 'יבוא נתוני פתיחה'),
  ('ledger.migration_seal', 1, ARRAY['TIER3_POST'], '{}', false, false, 'נעילת יבוא נתוני פתיחה'),
  ('ledger.net_balances', 1, ARRAY['TIER3_POST'], '{}', false, true, 'קיזוז יתרות לקוח וספק'),
  ('ledger.reconcile', 1, ARRAY['TIER3_POST'], '{}', false, false, 'התאמת חשבונות וביטול התאמה'),
  ('ledger.reopen_period', 1, ARRAY['TIER3_POST'], '{}', false, true, 'פתיחה מחדש של תקופה'),
  ('ledger.tenant_lifecycle', 1, ARRAY['TIER3_POST'], '{}', false, true, 'שינוי מצב חברה'),
  ('ledger.tenant_settings', 1, ARRAY['TIER3_POST'], '{}', false, true, 'הגדרות חברה'),
  ('ledger.withholding_tax', 1, ARRAY['TIER3_POST'], '{}', false, false, 'רישום ניכוי מס במקור'),
  ('ledger.writeoff', 1, ARRAY['TIER3_POST'], '{}', false, true, 'מחיקת יתרות קטנות'),
  ('reports.file_annual_return', 2, ARRAY['TIER3_POST'], '{}', false, true, 'רישום הגשת דוח שנתי'),
  ('reports.file_form102', 2, ARRAY['TIER3_POST'], '{}', false, true, 'נעילת דיווח 102'),
  ('reports.form_6111', 2, ARRAY['TIER1_READ', 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST', 'CPA_AUDITOR'], '{}', false, false, 'דוח 6111'),
  ('reports.form_856', 2, ARRAY['TIER1_READ', 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST', 'CPA_AUDITOR'], '{}', true, false, 'דוח 856'),
  ('reports.integrity_checks', 2, ARRAY['TIER1_READ', 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST', 'CPA_AUDITOR'], '{}', false, false, 'בדיקות שלמות נתונים'),
  ('reports.security_audit_log', 2, ARRAY['CPA_AUDITOR'], '{}', false, false, 'צפייה ביומן ביקורת אבטחה'),
  ('reports.statutory_export', 2, ARRAY['TIER3_POST', 'CPA_AUDITOR'], '{}', false, false, 'רישום ייצוא סטטוטורי'),
  ('shaam.configure', 2, ARRAY['TIER3_POST'], '{}', false, false, 'הגדרות שע"ם'),
  ('shaam.monitor', 2, ARRAY['TIER3_POST'], '{}', false, false, 'התראות תוקף שע"ם ותעודה'),
  ('shaam.transmit', 2, ARRAY['TIER3_POST'], '{}', false, false, 'שידור לשע"ם'),
  ('vat.allocation_numbers', 2, ARRAY['TIER3_POST'], '{}', false, false, 'צירוף מספר הקצאה'),
  ('vat.lock_period', 2, ARRAY['TIER3_POST'], '{}', false, false, 'נעילת תקופת מע"מ'),
  ('vat.reverse_charge', 2, ARRAY['TIER3_POST'], '{}', false, true, 'הפקה מחדש בחיוב הפוך');
