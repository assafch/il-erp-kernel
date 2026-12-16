-- ============================================================================
-- 0601 — BH-19: the documents summary of the Open Format 1.31 export (spec 1.31 section 6 item 3 = directive 2.6 b),
--        as a kernel function and as a console report (compliance matrix C-19: available from the Audit Console).
--
--   ledger.of131_appendix1_doc_types()        the 27 Appendix 1 document types (100 .. 910) with their Hebrew names.
--   ledger.of131_doc_summary(p_from, p_to [, p_tenant_id])  one row per Appendix 1 type (0 when the period has none), plus a row for
--     any other C100 type the export writes. It reads ledger.v_doc_export_c100(p_from, p_to): the same function and the
--     same date cut (C100[1230] doc_date) and type mapping (332 -> 300, 331 -> 330) as the 1.31 export, so the numbers
--     equal a parse of the C100 records of the file made for the same range:
--       doc_count / total_inc_vat_agorot   every C100 record of the type (cancelled ones too, as the file holds them)
--                                          and the sum of C100[1223] exactly as written: no sign is changed (a credit
--                                          document 330 / 710 adds with the sign stored on the document).
--       active_* / cancelled_*             the same records split by C100[1228] (cancelled = 1228 '1'); the two parts
--                                          never overlap and add up to doc_count / total_inc_vat_agorot.
--       first_doc_no / last_doc_no         the lowest and highest number of the type (shorter numbers first).
--     p_tenant_id (optional) narrows a session that sees several tenants (an admin login bypasses RLS); the
--     export and a tenant session need no tenant argument (RLS), exactly like v_doc_export_c100.
--   ledger.v_open_format_doc_summary          the console report (security_invoker, the 6 Annex E(a) header columns and
--     the end marker, like 0131), one output per fiscal year (period = the full fiscal year, the export's
--     "full tax year" cut). The CPA gate is a one-time filter of the body, so a session without REPORTS reads zero rows
--     and never reaches the guarded export reader.
--   ledger.cpa_report_catalog                 + the new view as report 1 view 2 (the 2.6 verification outputs: 2.6 a =
--     the trial balance, 2.6 b = this summary). Replaced from its live (0132) definition; security_invoker restated.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE FUNCTION ledger.of131_appendix1_doc_types()
RETURNS TABLE (doc_type_131 text, doc_type_name_he text, sort_no integer)
LANGUAGE sql
IMMUTABLE
SET search_path = pg_catalog, ledger
AS $$
  SELECT t.code, t.name_he, t.n
    FROM (VALUES
      (1,  '100', 'הזמנה'),
      (2,  '200', 'תעודת משלוח'),
      (3,  '205', 'תעודת משלוח סוכן'),
      (4,  '210', 'תעודת החזרה'),
      (5,  '300', 'חשבונית / חשבונית עסקה'),
      (6,  '305', 'חשבונית מס'),
      (7,  '310', 'חשבונית ריכוז'),
      (8,  '320', 'חשבונית מס / קבלה'),
      (9,  '330', 'חשבונית מס זיכוי'),
      (10, '340', 'חשבונית שריון'),
      (11, '345', 'חשבונית סוכן'),
      (12, '400', 'קבלה'),
      (13, '405', 'קבלה על תרומות'),
      (14, '410', 'יציאה מקופה'),
      (15, '420', 'הפקדת בנק'),
      (16, '500', 'הזמנת רכש'),
      (17, '600', 'תעודת משלוח רכש'),
      (18, '610', 'החזרת רכש'),
      (19, '700', 'חשבונית מס רכש'),
      (20, '710', 'זיכוי רכש'),
      (21, '800', 'יתרת פתיחה'),
      (22, '810', 'כניסה כללית למלאי'),
      (23, '820', 'יציאה כללית מהמלאי'),
      (24, '830', 'העברה בין מחסנים'),
      (25, '840', 'עדכון בעקבות ספירה'),
      (26, '900', 'דוח ייצור - כניסה'),
      (27, '910', 'דוח ייצור - יציאה')
    ) AS t(n, code, name_he)
$$;
ALTER FUNCTION ledger.of131_appendix1_doc_types() OWNER TO il_erp_owner;
REVOKE ALL ON FUNCTION ledger.of131_appendix1_doc_types() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.of131_appendix1_doc_types()
  TO il_erp_guard, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

CREATE FUNCTION ledger.of131_doc_summary(p_from date, p_to date, p_tenant_id uuid DEFAULT NULL)
RETURNS TABLE (
  sort_no                            integer,
  doc_type_131                       text,
  doc_type_name_he                   text,
  in_appendix_1                      boolean,
  doc_count                          integer,
  total_inc_vat_agorot               bigint,
  active_count                       integer,
  active_amount_after_discount_agorot bigint,
  active_vat_agorot                  bigint,
  active_total_inc_vat_agorot        bigint,
  cancelled_count                    integer,
  cancelled_total_inc_vat_agorot     bigint,
  first_doc_no                       text,
  last_doc_no                        text
)
LANGUAGE sql
STABLE
SET search_path = pg_catalog, ledger
AS $$
  WITH c AS (
    SELECT x.doc_type_131::text AS t, x.doc_no::text AS doc_no, x.is_cancelled_1228 AS cancelled,
           x.amount_after_discount_agorot AS after_disc, x.vat_amount_agorot AS vat, x.total_inc_vat_agorot AS total
      FROM ledger.v_doc_export_c100(p_from, p_to) x
     WHERE p_tenant_id IS NULL OR x.tenant_id = p_tenant_id
  ), agg AS (
    SELECT c.t,
           count(*)::integer                                              AS n,
           sum(c.total)::bigint                                           AS total,
           count(*) FILTER (WHERE NOT c.cancelled)::integer               AS n_active,
           COALESCE(sum(c.after_disc) FILTER (WHERE NOT c.cancelled), 0)::bigint AS a_after,
           COALESCE(sum(c.vat) FILTER (WHERE NOT c.cancelled), 0)::bigint AS a_vat,
           COALESCE(sum(c.total) FILTER (WHERE NOT c.cancelled), 0)::bigint AS a_total,
           count(*) FILTER (WHERE c.cancelled)::integer                   AS n_cancelled,
           COALESCE(sum(c.total) FILTER (WHERE c.cancelled), 0)::bigint   AS c_total,
           (array_agg(c.doc_no ORDER BY length(c.doc_no), c.doc_no))[1]  AS first_no,
           (array_agg(c.doc_no ORDER BY length(c.doc_no) DESC, c.doc_no DESC))[1] AS last_no
      FROM c
     GROUP BY c.t
  ), types AS (
    SELECT a.sort_no, a.doc_type_131, a.doc_type_name_he, true AS in_app1 FROM ledger.of131_appendix1_doc_types() a
    UNION ALL
    SELECT 1000 + row_number() OVER (ORDER BY g.t)::integer, g.t, 'סוג מסמך מחוץ לנספח 1', false
      FROM agg g WHERE NOT EXISTS (SELECT 1 FROM ledger.of131_appendix1_doc_types() a WHERE a.doc_type_131 = g.t)
  )
  SELECT ty.sort_no, ty.doc_type_131, ty.doc_type_name_he, ty.in_app1,
         COALESCE(g.n, 0), COALESCE(g.total, 0), COALESCE(g.n_active, 0), COALESCE(g.a_after, 0), COALESCE(g.a_vat, 0),
         COALESCE(g.a_total, 0), COALESCE(g.n_cancelled, 0), COALESCE(g.c_total, 0), g.first_no, g.last_no
    FROM types ty
    LEFT JOIN agg g ON g.t = ty.doc_type_131
   ORDER BY ty.sort_no
$$;
ALTER FUNCTION ledger.of131_doc_summary(date, date, uuid) OWNER TO il_erp_owner;
REVOKE ALL ON FUNCTION ledger.of131_doc_summary(date, date, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.of131_doc_summary(date, date, uuid)
  TO il_erp_guard, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ---------------------------------------------------------------- console report (same header shape as 0131)
CREATE VIEW ledger.v_open_format_doc_summary WITH (security_invoker = true) AS
WITH hdr AS (
  SELECT t.id AS h_tenant_id, t.legal_name::text AS h_taxpayer_name, t.vat_id::text AS h_taxpayer_vat_id
    FROM ledger.tenants t
   WHERE ledger.cpa_report_gate(current_user::text)
), body AS (
  SELECT fy.tenant_id, fy.start_date AS period_from, fy.end_date AS period_to, fy.tax_year,
         s.sort_no, s.doc_type_131, s.doc_type_name_he, s.doc_count, s.total_inc_vat_agorot, s.active_count,
         s.active_amount_after_discount_agorot, s.active_vat_agorot, s.active_total_inc_vat_agorot, s.cancelled_count,
         s.cancelled_total_inc_vat_agorot, s.first_doc_no, s.last_doc_no,
         'כמות וסכום: כל רשומות C100 מהסוג, כולל מבוטלים (1228=1), סכום שדה 1223 כפי שנכתב בקובץ (סימן הזיכוי כפי שנשמר במסמך); פעילים ומבוטלים מוצגים בנפרד וללא חפיפה; 0 לסוג ללא מסמכים'::text
           AS treatment_note_he
    FROM ledger.fiscal_years fy
    CROSS JOIN LATERAL ledger.of131_doc_summary(fy.start_date, fy.end_date, fy.tenant_id) s
   WHERE ledger.cpa_report_gate(current_user::text)          -- one-time filter: no export read without the gate
), numbered AS (
  SELECT b.*,
         row_number() OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to ORDER BY b.sort_no) AS h_rn,
         count(*)     OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to) AS h_rt
    FROM body b
    JOIN hdr h ON h.h_tenant_id = b.tenant_id
)
SELECT n.tenant_id,
       'DOCSUM'::text AS report_code,
       'ריכוז מסמכים לפי נספח 1 (סעיף 2.6 ב'')'::text AS report_title_he,
       h.h_taxpayer_name AS taxpayer_name,
       h.h_taxpayer_vat_id AS taxpayer_vat_id,
       n.period_from,
       n.period_to,
       now() AS generated_at,
       to_char(now() AT TIME ZONE 'Asia/Jerusalem', 'DD/MM/YYYY HH24:MI') || ' (Asia/Jerusalem)' AS generated_at_il,
       ((n.h_rn - 1) / 40 + 1)::integer AS page_no,
       ((n.h_rt - 1) / 40 + 1)::integer AS pages_total,
       n.h_rn::integer AS row_no,
       n.h_rt::integer AS rows_total,
       CASE WHEN n.h_rn = n.h_rt THEN '*** סוף פלט ***' END AS end_of_output_marker,
       n.tax_year, n.doc_type_131, n.doc_type_name_he, n.doc_count, n.total_inc_vat_agorot, n.active_count,
       n.active_amount_after_discount_agorot, n.active_vat_agorot, n.active_total_inc_vat_agorot, n.cancelled_count,
       n.cancelled_total_inc_vat_agorot, n.first_doc_no, n.last_doc_no, n.treatment_note_he
  FROM numbered n
  JOIN hdr h ON h.h_tenant_id = n.tenant_id;
ALTER VIEW ledger.v_open_format_doc_summary OWNER TO il_erp_owner;
REVOKE ALL ON ledger.v_open_format_doc_summary FROM PUBLIC;
GRANT SELECT ON ledger.v_open_format_doc_summary TO il_erp_guard, il_erp_cpa_auditor, il_erp_tier1_ro, il_erp_tier2_draft,
  il_erp_tier2_issue, il_erp_tier3_post;

-- ---------------------------------------------------------------- catalog: the live 0132 rows + report 1 view 2
CREATE OR REPLACE VIEW ledger.cpa_report_catalog WITH (security_invoker = true) AS
SELECT x.report_no, x.view_order, x.report_code, x.view_name, x.title_he, x.period_cut
  FROM (VALUES
    (1, 1, 'TB',       'v_trial_balance',              'מאזן בוחן',                                    'FISCAL_PERIOD'),
    (1, 2, 'DOCSUM',   'v_open_format_doc_summary',    'ריכוז מסמכים לפי נספח 1 (סעיף 2.6 ב'')',       'FISCAL_YEAR'),
    (2, 1, 'GL',       'v_account_ledger_report',      'כרטסת הנהלת חשבונות',                          'FISCAL_PERIOD'),
    (3, 1, '6111',     'v_form_6111_report',           'דוח התאמה למס במבנה טופס 6111',               'FISCAL_YEAR'),
    (4, 1, 'PCN874',   'v_pcn874_workpaper',           'גיליון עבודה מע"מ מפורט (PCN874)',             'VAT_PERIOD'),
    (5, 1, 'WHT856',   'v_wht_856_summary',            'ריכוז ניכוי במקור לספקים (856)',               'TAX_YEAR'),
    (6, 1, 'AGING',    'v_ar_ap_aging',                'גיול חובות לקוחות וספקים',                     'AS_OF_TODAY'),
    (6, 2, 'BANKREC',  'v_bank_unreconciled_gl_lines', 'תנועות בנק בספרים שלא הותאמו לדף הבנק',       'AS_OF_TODAY'),
    (6, 3, 'OBLIGO',   'v_cpa_customer_obligo',        'אובליגו לקוחות',                               'AS_OF_TODAY'),
    (7, 1, 'PREPAY',   'v_prepaybook_advances',        'פנקס מקדמות מס הכנסה',                         'FISCAL_YEAR'),
    (7, 2, 'UNBILLED', 'v_cpa_unbilled_deliveries',    'תעודות משלוח שטרם חויבו (חיתוך סוף שנה)',      'AS_OF_TODAY'),
    (7, 3, 'GRNI',     'v_cpa_grni_unbilled_receipts', 'קבלות טובין שטרם התקבלה עליהן חשבונית (חיתוך סוף שנה)', 'AS_OF_TODAY'),
    (8, 1, 'M100',     'v_open_format_m100',           'ספר מלאי — ריכוז תנועות פריט (M100)',          'FISCAL_PERIOD'),
    (9, 1, '1342',     'v_form_1342_fixed_assets',     'טופס י"א — רכוש קבוע ופחת (1342)',             'FISCAL_YEAR'),
    (9, 2, 'CASHFLOW', 'v_cpa_cashflow_actuals',       'תזרים מזומנים בפועל',                          'CALENDAR_MONTH')
  ) AS x(report_no, view_order, report_code, view_name, title_he, period_cut);
ALTER VIEW ledger.cpa_report_catalog SET (security_invoker = true);
