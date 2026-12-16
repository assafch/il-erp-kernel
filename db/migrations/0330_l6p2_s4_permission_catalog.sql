-- 0330  Layer 6 phase 2, lane S4: permission codes for Ring 4 packs B / C / D and v14 reg17 / reg18.
--
-- INSERT only (the catalog is append-only). The system roles get each code through allowed_pg_tiers
-- (_iam_system_role_grants(): OWNER and BOOKKEEPER = every TIER3_POST code, OPERATOR = TIER2_DRAFT, READONLY = TIER1_READ,
-- CPA_AUDITOR = CPA_AUDITOR). A tenant seeded before this migration does not get the new codes on its system roles:
-- iam_seed_system_role_permissions() is idempotent and returns 0 once rows exist (INTEGRATION NEEDED, see the S4 report).
--
-- Approver rows (approves_action_types): a token for one of these action types can be minted and consumed only by a user
-- who holds the listed code (0240 _approval_approver_permitted). OWNER and BOOKKEEPER hold every one of them.
-- Existing codes reused by the S4 guards (no change to their rows): import.manage, assets.manage, finance.loans,
-- inventory.read (allocate_fefo_lots).

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

INSERT INTO ledger.permission_catalog (permission_code, domain_ring, allowed_pg_tiers, approves_action_types, is_sensitive_pii,
                                       requires_approval_token, description_he) VALUES
  -- pack B: import files, landed cost, customs
  ('customs.read',              4, ARRAY['TIER1_READ','TIER2_DRAFT','TIER2_ISSUE','TIER3_POST','CPA_AUDITOR'], '{}', false, false,
   'צפייה בתעריפי מכס וחישוב מכס'),
  ('import.post_landed_cost',   4, ARRAY['TIER3_POST'],
   ARRAY['POST_ESTIMATED_LANDED_COST','POST_SUPPLEMENTARY_IMPORT_COST','CLOSE_IMPORT_CASE'], false, true,
   'רישום עלות נחיתה וסגירת תיק יבוא'),
  ('customs.release_bonded',    4, ARRAY['TIER3_POST'], ARRAY['RELEASE_BONDED_WAREHOUSE'], false, true,
   'שחרור טובין ממחסן ערובה'),
  ('customs.post_declaration',  4, ARRAY['TIER3_POST'], ARRAY['POST_IMPORT_VAT','POST_BROKER_IMPORT_SETTLEMENT'], false, true,
   'רישום רשימון יבוא, מע"מ יבוא וחשבון עמיל מכס'),
  -- pack C: fixed assets
  ('assets.read',               4, ARRAY['TIER1_READ','TIER2_DRAFT','TIER2_ISSUE','TIER3_POST','CPA_AUDITOR'], '{}', false, false,
   'צפייה ברכוש קבוע וטופס 1342'),
  ('assets.post',               4, ARRAY['TIER3_POST'],
   ARRAY['ACTIVATE_FIXED_ASSET','DISPOSE_FIXED_ASSET','POST_DEPRECIATION_RUN','REVERSE_DEPRECIATION_RUN'], false, true,
   'הפעלה וגריעה של רכוש קבוע, רישום וביטול פחת'),
  -- pack D: budgets, deferrals, loans, payroll posting, tax advances
  ('finance.budget_read',       4, ARRAY['TIER1_READ','TIER2_DRAFT','TIER2_ISSUE','TIER3_POST','CPA_AUDITOR'], '{}', false, false,
   'צפייה בתקציב מול ביצוע'),
  ('finance.budget_manage',     4, ARRAY['TIER3_POST'], '{}', false, false, 'הקמה ועריכה של תקציב'),
  ('finance.budget_approve',    4, ARRAY['TIER3_POST'], '{}', false, false, 'אישור תקציב'),
  ('finance.deferrals_post',    4, ARRAY['TIER3_POST'], ARRAY['POST_DEFERRAL_LINE','CANCEL_DEFERRAL'], false, true,
   'רישום וביטול של הכנסות והוצאות נדחות'),
  ('finance.loans_post',        4, ARRAY['TIER3_POST'], ARRAY['POST_LOAN_INSTALLMENT'], false, true, 'רישום תשלום הלוואה'),
  ('finance.payroll_edit',      4, ARRAY['TIER3_POST'], '{}', true, false, 'עריכת שורות אצוות שכר'),
  ('finance.payroll_post',      4, ARRAY['TIER3_POST'], ARRAY['POST_PAYROLL_BATCH','REVERSE_PAYROLL_BATCH'], false, true,
   'רישום, ביטול ותשלום של אצוות שכר'),
  ('finance.tax_advance_post',  4, ARRAY['TIER3_POST'], ARRAY['POST_TAX_ADVANCE_ACCRUAL'], false, true, 'רישום הפרשת מקדמות מס'),
  -- v14 reg17: chemicals, poison ledger, SDS, hazardous waste
  ('chemicals.read',            4, ARRAY['TIER1_READ','TIER2_DRAFT','TIER2_ISSUE','TIER3_POST','CPA_AUDITOR'], '{}', false, false,
   'צפייה בתאימות חומרים מסוכנים, רעלים ודוח פסולת'),
  ('chemicals.manage',          4, ARRAY['TIER3_POST'], '{}', false, false, 'ניהול גיליונות בטיחות ופנקס רעלים'),
  ('chemicals.hazwaste_file',   4, ARRAY['TIER3_POST'], '{}', false, false, 'אימות והגשה של דוח פסולת מסוכנת שנתי'),
  -- v14 reg18: quality, recall
  ('quality.read',              4, ARRAY['TIER1_READ','TIER2_DRAFT','TIER2_ISSUE','TIER3_POST','CPA_AUDITOR'], '{}', false, false,
   'צפייה בתאימות קוסמטיקה ובקרת איכות'),
  ('quality.manage',            4, ARRAY['TIER3_POST'], '{}', false, false, 'בקרת איכות נכנסת וטיפול בהחזרות ובהודעות ריקול'),
  ('quality.recall_execute',    4, ARRAY['TIER3_POST'], '{}', false, false, 'הפעלת ריקול או תרגיל ריקול'),
  ('quality.recall_close',      4, ARRAY['TIER3_POST'], ARRAY['CLOSE_RECALL_EVENT'], false, true, 'סגירת אירוע ריקול');
