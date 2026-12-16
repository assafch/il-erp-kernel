-- ============================================================================
-- 0132 — Layer 5 console lane: catalog + grants for the §6 CPA report views (0131)
--
--   ledger.cpa_report_catalog   static list: report no. (1-9), code, view name, Hebrew title, how the period is cut
-- SELECT on every report view: il_erp_cpa_auditor (the CPA API tier) and the tenant runtime tiers (a console session
-- runs as il_erp_tier1_ro; a CPA console session too, gated by ledger.cpa_report_gate()). Never PUBLIC, the gateway
-- login, il_erp_preview or any worker role.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE VIEW ledger.cpa_report_catalog WITH (security_invoker = true) AS
SELECT x.report_no, x.view_order, x.report_code, x.view_name, x.title_he, x.period_cut
  FROM (VALUES
    (1, 1, 'TB',       'v_trial_balance',              'מאזן בוחן',                                    'FISCAL_PERIOD'),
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
ALTER VIEW ledger.cpa_report_catalog OWNER TO il_erp_owner;
REVOKE ALL ON ledger.cpa_report_catalog FROM PUBLIC;

DO $$
DECLARE
  v text;
BEGIN
  FOREACH v IN ARRAY ARRAY['cpa_report_catalog', 'v_trial_balance', 'v_account_ledger_report', 'v_form_6111_report',
                           'v_pcn874_workpaper', 'v_wht_856_summary', 'v_ar_ap_aging', 'v_bank_unreconciled_gl_lines',
                           'v_cpa_customer_obligo', 'v_prepaybook_advances', 'v_cpa_unbilled_deliveries',
                           'v_cpa_grni_unbilled_receipts', 'v_open_format_m100', 'v_form_1342_fixed_assets',
                           'v_cpa_cashflow_actuals'] LOOP
    EXECUTE format('GRANT SELECT ON ledger.%I TO il_erp_guard, il_erp_cpa_auditor, il_erp_tier1_ro, il_erp_tier2_draft,
                    il_erp_tier2_issue, il_erp_tier3_post', v);
  END LOOP;
END
$$;
