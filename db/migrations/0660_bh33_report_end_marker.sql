-- ============================================================================
-- 0660 — BH-33: the end marker of the console report views is "*** סוף הפלט ***" (compliance matrix C-05, Annex E(a)(3)).
--
-- The 15 views of ledger.cpa_report_catalog (0131 / 0132, 0560 for #1 and #2, 0601 for the 1.31 documents summary)
-- printed "*** סוף פלט ***" in end_of_output_marker. The binding text is "*** סוף הפלט ***". The renderer constant
-- STATUTORY_REPORT_END_MARKER (src/compliance/statutory-report-renderer.ts) changes with this migration.
--
-- Built from pg_get_viewdef(oid) of a DB migrated through 0613, with search_path = pg_catalog (every name qualified).
-- Only the marker literal changes: the columns, their types, the row counts, the row order (BH-02, 0560) and every amount
-- stay as they are. The marker stays on the last row of each (tenant_id, period_from, period_to) output only.
-- CREATE OR REPLACE VIEW keeps the owner (il_erp_owner) and the grants; security_invoker is stated again (a replace
-- without WITH clears it). No function holds the literal (pg_proc.prosrc), so no function is replaced.
-- Guard: the expected definition of each view (its live definition with the literal replaced), its ACL, options and
-- owner are captured BEFORE the replace and compared AFTER it. A view that another migration changed in between fails
-- this migration instead of being overwritten. Both sides go through the same parse and deparse: the expected text goes
-- into a temporary view of this migration (pg_temp, removed at once), because a deparse is not always a fixed point
-- (v_form_6111_report: an unnamed UNION ALL column gets "AS text" on the second deparse).
-- ============================================================================

RESET ROLE;
SET LOCAL search_path = pg_catalog;

CREATE TEMP TABLE bh33_views_before ON COMMIT DROP AS
SELECT c.oid, c.relname::text AS relname, c.relowner, c.relacl::text AS relacl, c.reloptions,
       replace(pg_get_viewdef(c.oid), '*** סוף פלט ***', '*** סוף הפלט ***') AS expected_def
  FROM pg_class c
 WHERE c.relnamespace = 'ledger'::regnamespace AND c.relkind = 'v' AND strpos(pg_get_viewdef(c.oid), 'סוף פלט') > 0;

DO $$
DECLARE
  v_names text[];
BEGIN
  SELECT array_agg(relname ORDER BY relname) INTO v_names FROM bh33_views_before;
  IF v_names IS DISTINCT FROM ARRAY['v_account_ledger_report', 'v_ar_ap_aging', 'v_bank_unreconciled_gl_lines',
       'v_cpa_cashflow_actuals', 'v_cpa_customer_obligo', 'v_cpa_grni_unbilled_receipts', 'v_cpa_unbilled_deliveries',
       'v_form_1342_fixed_assets', 'v_form_6111_report', 'v_open_format_doc_summary', 'v_open_format_m100',
       'v_pcn874_workpaper', 'v_prepaybook_advances', 'v_trial_balance', 'v_wht_856_summary'] THEN
    RAISE EXCEPTION '0660: the views that hold the old end marker are %, not the 15 console report views', v_names;
  END IF;
END
$$;

-- ---------------------------------------------------------------- report 1 view 1
CREATE OR REPLACE VIEW ledger.v_trial_balance WITH (security_invoker = true) AS
 WITH hdr AS (
         SELECT t.id AS h_tenant_id,
            (t.legal_name)::text AS h_taxpayer_name,
            (t.vat_id)::text AS h_taxpayer_vat_id
           FROM ledger.tenants t
          WHERE ledger.cpa_report_gate((CURRENT_USER)::text)
        ), body AS (
         SELECT fp.tenant_id,
            fp.start_date AS period_from,
            fp.end_date AS period_to,
            (fp.period_code)::text AS period_code,
            fp.period_kind,
            fp.period_seq,
            fy.tax_year,
            ga.id AS account_id,
            (ga.account_no)::text AS account_no,
            (ga.account_name)::text AS account_name,
            ga.account_class,
            (ga.trial_balance_code)::text AS trial_balance_code,
            (ga.trial_balance_desc)::text AS trial_balance_desc,
            (COALESCE(sum(m.signed) FILTER (WHERE (p.id <> fp.id)), (0)::numeric))::bigint AS opening_signed_agorot,
            (COALESCE(sum(m.debit) FILTER (WHERE (p.id = fp.id)), (0)::numeric))::bigint AS period_debit_agorot,
            (COALESCE(sum(m.credit) FILTER (WHERE (p.id = fp.id)), (0)::numeric))::bigint AS period_credit_agorot,
            (COALESCE(sum(m.signed), (0)::numeric))::bigint AS closing_signed_agorot
           FROM (((((ledger.fiscal_periods fp
             JOIN ledger.fiscal_years fy ON (((fy.tenant_id = fp.tenant_id) AND (fy.id = fp.fiscal_year_id))))
             JOIN ledger.fiscal_periods p ON ((p.tenant_id = fp.tenant_id)))
             JOIN ledger.fiscal_years py ON (((py.tenant_id = p.tenant_id) AND (py.id = p.fiscal_year_id) AND ((py.start_date < fy.start_date) OR ((p.fiscal_year_id = fp.fiscal_year_id) AND (p.period_seq <= fp.period_seq))))))
             JOIN ( SELECT je.tenant_id,
                    je.fiscal_period_id,
                    jl.account_id,
                    sum(jl.base_amount_agorot) FILTER (WHERE (jl.side = 'DEBIT'::text)) AS debit,
                    sum(jl.base_amount_agorot) FILTER (WHERE (jl.side = 'CREDIT'::text)) AS credit,
                    sum(
                        CASE jl.side
                            WHEN 'DEBIT'::text THEN jl.base_amount_agorot
                            ELSE (- jl.base_amount_agorot)
                        END) AS signed
                   FROM (ledger.journal_entries je
                     JOIN ledger.journal_lines jl ON (((jl.tenant_id = je.tenant_id) AND (jl.journal_entry_id = je.id))))
                  WHERE (je.status = 'POSTED'::text)
                  GROUP BY je.tenant_id, je.fiscal_period_id, jl.account_id) m ON (((m.tenant_id = p.tenant_id) AND (m.fiscal_period_id = p.id))))
             JOIN ledger.gl_accounts ga ON (((ga.tenant_id = fp.tenant_id) AND (ga.id = m.account_id))))
          GROUP BY fp.tenant_id, fp.id, fy.tax_year, ga.id
         HAVING ((COALESCE(sum(m.signed) FILTER (WHERE (p.fiscal_year_id <> fp.fiscal_year_id)), (0)::numeric) <> (0)::numeric) OR bool_or((p.fiscal_year_id = fp.fiscal_year_id)))
        ), numbered AS (
         SELECT b.tenant_id,
            b.period_from,
            b.period_to,
            b.period_code,
            b.period_kind,
            b.period_seq,
            b.tax_year,
            b.account_id,
            b.account_no,
            b.account_name,
            b.account_class,
            b.trial_balance_code,
            b.trial_balance_desc,
            b.opening_signed_agorot,
            b.period_debit_agorot,
            b.period_credit_agorot,
            b.closing_signed_agorot,
            row_number() OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to ORDER BY b.period_seq, b.account_no, b.account_id) AS h_rn,
            count(*) OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to) AS h_rt
           FROM (body b
             JOIN hdr h_1 ON ((h_1.h_tenant_id = b.tenant_id)))
        )
 SELECT n.tenant_id,
    'TB'::text AS report_code,
    'מאזן בוחן'::text AS report_title_he,
    h.h_taxpayer_name AS taxpayer_name,
    h.h_taxpayer_vat_id AS taxpayer_vat_id,
    n.period_from,
    n.period_to,
    now() AS generated_at,
    (to_char((now() AT TIME ZONE 'Asia/Jerusalem'::text), 'DD/MM/YYYY HH24:MI'::text) || ' (Asia/Jerusalem)'::text) AS generated_at_il,
    ((((n.h_rn - 1) / 40) + 1))::integer AS page_no,
    ((((n.h_rt - 1) / 40) + 1))::integer AS pages_total,
    (n.h_rn)::integer AS row_no,
    (n.h_rt)::integer AS rows_total,
        CASE
            WHEN (n.h_rn = n.h_rt) THEN '*** סוף הפלט ***'::text
            ELSE NULL::text
        END AS end_of_output_marker,
    n.period_code,
    n.period_kind,
    n.period_seq,
    n.tax_year,
    n.account_id,
    n.account_no,
    n.account_name,
    n.account_class,
    n.trial_balance_code,
    n.trial_balance_desc,
    n.opening_signed_agorot,
    n.period_debit_agorot,
    n.period_credit_agorot,
    n.closing_signed_agorot
   FROM (numbered n
     JOIN hdr h ON ((h.h_tenant_id = n.tenant_id)));

-- ---------------------------------------------------------------- report 1 view 2
CREATE OR REPLACE VIEW ledger.v_open_format_doc_summary WITH (security_invoker = true) AS
 WITH hdr AS (
         SELECT t.id AS h_tenant_id,
            (t.legal_name)::text AS h_taxpayer_name,
            (t.vat_id)::text AS h_taxpayer_vat_id
           FROM ledger.tenants t
          WHERE ledger.cpa_report_gate((CURRENT_USER)::text)
        ), body AS (
         SELECT fy.tenant_id,
            fy.start_date AS period_from,
            fy.end_date AS period_to,
            fy.tax_year,
            s.sort_no,
            s.doc_type_131,
            s.doc_type_name_he,
            s.doc_count,
            s.total_inc_vat_agorot,
            s.active_count,
            s.active_amount_after_discount_agorot,
            s.active_vat_agorot,
            s.active_total_inc_vat_agorot,
            s.cancelled_count,
            s.cancelled_total_inc_vat_agorot,
            s.first_doc_no,
            s.last_doc_no,
            'כמות וסכום: כל רשומות C100 מהסוג, כולל מבוטלים (1228=1), סכום שדה 1223 כפי שנכתב בקובץ (סימן הזיכוי כפי שנשמר במסמך); פעילים ומבוטלים מוצגים בנפרד וללא חפיפה; 0 לסוג ללא מסמכים'::text AS treatment_note_he
           FROM (ledger.fiscal_years fy
             CROSS JOIN LATERAL ledger.of131_doc_summary(fy.start_date, fy.end_date, fy.tenant_id) s(sort_no, doc_type_131, doc_type_name_he, in_appendix_1, doc_count, total_inc_vat_agorot, active_count, active_amount_after_discount_agorot, active_vat_agorot, active_total_inc_vat_agorot, cancelled_count, cancelled_total_inc_vat_agorot, first_doc_no, last_doc_no))
          WHERE ledger.cpa_report_gate((CURRENT_USER)::text)
        ), numbered AS (
         SELECT b.tenant_id,
            b.period_from,
            b.period_to,
            b.tax_year,
            b.sort_no,
            b.doc_type_131,
            b.doc_type_name_he,
            b.doc_count,
            b.total_inc_vat_agorot,
            b.active_count,
            b.active_amount_after_discount_agorot,
            b.active_vat_agorot,
            b.active_total_inc_vat_agorot,
            b.cancelled_count,
            b.cancelled_total_inc_vat_agorot,
            b.first_doc_no,
            b.last_doc_no,
            b.treatment_note_he,
            row_number() OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to ORDER BY b.sort_no) AS h_rn,
            count(*) OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to) AS h_rt
           FROM (body b
             JOIN hdr h_1 ON ((h_1.h_tenant_id = b.tenant_id)))
        )
 SELECT n.tenant_id,
    'DOCSUM'::text AS report_code,
    'ריכוז מסמכים לפי נספח 1 (סעיף 2.6 ב'')'::text AS report_title_he,
    h.h_taxpayer_name AS taxpayer_name,
    h.h_taxpayer_vat_id AS taxpayer_vat_id,
    n.period_from,
    n.period_to,
    now() AS generated_at,
    (to_char((now() AT TIME ZONE 'Asia/Jerusalem'::text), 'DD/MM/YYYY HH24:MI'::text) || ' (Asia/Jerusalem)'::text) AS generated_at_il,
    ((((n.h_rn - 1) / 40) + 1))::integer AS page_no,
    ((((n.h_rt - 1) / 40) + 1))::integer AS pages_total,
    (n.h_rn)::integer AS row_no,
    (n.h_rt)::integer AS rows_total,
        CASE
            WHEN (n.h_rn = n.h_rt) THEN '*** סוף הפלט ***'::text
            ELSE NULL::text
        END AS end_of_output_marker,
    n.tax_year,
    n.doc_type_131,
    n.doc_type_name_he,
    n.doc_count,
    n.total_inc_vat_agorot,
    n.active_count,
    n.active_amount_after_discount_agorot,
    n.active_vat_agorot,
    n.active_total_inc_vat_agorot,
    n.cancelled_count,
    n.cancelled_total_inc_vat_agorot,
    n.first_doc_no,
    n.last_doc_no,
    n.treatment_note_he
   FROM (numbered n
     JOIN hdr h ON ((h.h_tenant_id = n.tenant_id)));

-- ---------------------------------------------------------------- report 2 view 1
CREATE OR REPLACE VIEW ledger.v_account_ledger_report WITH (security_invoker = true) AS
 WITH hdr AS (
         SELECT t.id AS h_tenant_id,
            (t.legal_name)::text AS h_taxpayer_name,
            (t.vat_id)::text AS h_taxpayer_vat_id
           FROM ledger.tenants t
          WHERE ledger.cpa_report_gate((CURRENT_USER)::text)
        ), body AS (
         WITH lines AS (
                 SELECT fp.tenant_id,
                    fp.id AS fp_id,
                    fp.start_date,
                    fp.end_date,
                    fp.period_code,
                    fp.fiscal_year_id,
                    fp.period_seq,
                    ga.id AS account_id,
                    ga.account_no,
                    ga.account_name,
                    je.id AS je_id,
                    je.entry_no,
                    je.batch_no,
                    je.entry_mode,
                    je.posting_date,
                    je.doc_date,
                    je.value_date AS entry_value_date,
                    je.system_created_at,
                    je.ref_1,
                    je.ref_2,
                    je.description,
                    jl.id AS jl_id,
                    jl.line_no,
                    jl.side,
                    jl.base_amount_agorot,
                    jl.line_value_date,
                    jl.line_memo,
                    jl.counter_account_id,
                    jl.legacy_recon1,
                    jl.legacy_recon2,
                    jl.fx_currency_code,
                    jl.fx_amount_minor,
                    jl.fx_rate_micros,
                        CASE jl.side
                            WHEN 'DEBIT'::text THEN jl.base_amount_agorot
                            ELSE (- jl.base_amount_agorot)
                        END AS signed
                   FROM (((ledger.fiscal_periods fp
                     JOIN ledger.journal_entries je ON (((je.tenant_id = fp.tenant_id) AND (je.fiscal_period_id = fp.id) AND (je.status = 'POSTED'::text))))
                     JOIN ledger.journal_lines jl ON (((jl.tenant_id = je.tenant_id) AND (jl.journal_entry_id = je.id))))
                     JOIN ledger.gl_accounts ga ON (((ga.tenant_id = jl.tenant_id) AND (ga.id = jl.account_id))))
                ), opening AS (
                 SELECT fp.id AS fp_id,
                    m.account_id,
                    (sum(m.signed))::bigint AS opening
                   FROM ((((ledger.fiscal_periods fp
                     JOIN ledger.fiscal_years fy ON (((fy.tenant_id = fp.tenant_id) AND (fy.id = fp.fiscal_year_id))))
                     JOIN ledger.fiscal_periods p ON ((p.tenant_id = fp.tenant_id)))
                     JOIN ledger.fiscal_years py ON (((py.tenant_id = p.tenant_id) AND (py.id = p.fiscal_year_id) AND ((py.start_date < fy.start_date) OR ((p.fiscal_year_id = fp.fiscal_year_id) AND (p.period_seq < fp.period_seq))))))
                     JOIN ( SELECT je.tenant_id,
                            je.fiscal_period_id,
                            jl.account_id,
                            sum(jl.base_amount_agorot) FILTER (WHERE (jl.side = 'DEBIT'::text)) AS debit,
                            sum(jl.base_amount_agorot) FILTER (WHERE (jl.side = 'CREDIT'::text)) AS credit,
                            sum(
                                CASE jl.side
                                    WHEN 'DEBIT'::text THEN jl.base_amount_agorot
                                    ELSE (- jl.base_amount_agorot)
                                END) AS signed
                           FROM (ledger.journal_entries je
                             JOIN ledger.journal_lines jl ON (((jl.tenant_id = je.tenant_id) AND (jl.journal_entry_id = je.id))))
                          WHERE (je.status = 'POSTED'::text)
                          GROUP BY je.tenant_id, je.fiscal_period_id, jl.account_id) m ON (((m.tenant_id = p.tenant_id) AND (m.fiscal_period_id = p.id))))
                  GROUP BY fp.id, m.account_id
                )
         SELECT l.tenant_id,
            l.start_date AS period_from,
            l.end_date AS period_to,
            (l.period_code)::text AS period_code,
            l.account_id,
            (l.account_no)::text AS account_no,
            (l.account_name)::text AS account_name,
            l.entry_no,
            l.line_no,
            l.batch_no,
            l.entry_mode,
            l.posting_date,
            l.doc_date,
            l.entry_value_date,
            l.line_value_date,
            l.system_created_at,
            (l.ref_1)::text AS ref_1,
            (l.ref_2)::text AS ref_2,
            COALESCE(NULLIF((l.line_memo)::text, ''::text), (l.description)::text) AS details,
            (ca.account_no)::text AS counter_account_no,
            COALESCE(rc.internal_nos, (l.legacy_recon1)::text) AS recon_internal_1371,
            COALESCE(rc.external_nos, (l.legacy_recon2)::text) AS recon_external_1372,
            dm.dimensions_text,
            l.side,
                CASE
                    WHEN (l.side = 'DEBIT'::text) THEN l.base_amount_agorot
                    ELSE NULL::bigint
                END AS debit_agorot,
                CASE
                    WHEN (l.side = 'CREDIT'::text) THEN l.base_amount_agorot
                    ELSE NULL::bigint
                END AS credit_agorot,
            (l.fx_currency_code)::text AS fx_currency_code,
            l.fx_amount_minor,
            l.fx_rate_micros,
            COALESCE(o.opening, (0)::bigint) AS account_opening_signed_agorot,
            (((COALESCE(o.opening, (0)::bigint))::numeric + sum(l.signed) OVER (PARTITION BY l.fp_id, l.account_id ORDER BY l.posting_date, l.entry_no, l.line_no ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW)))::bigint AS running_balance_agorot
           FROM ((((lines l
             LEFT JOIN opening o ON (((o.fp_id = l.fp_id) AND (o.account_id = l.account_id))))
             LEFT JOIN ledger.gl_accounts ca ON (((ca.tenant_id = l.tenant_id) AND (ca.id = l.counter_account_id))))
             LEFT JOIN LATERAL ( SELECT string_agg((r.recon_no)::text, ','::text ORDER BY r.recon_no) FILTER (WHERE (r.recon_layer = 'INTERNAL'::text)) AS internal_nos,
                    string_agg((r.recon_no)::text, ','::text ORDER BY r.recon_no) FILTER (WHERE (r.recon_layer <> 'INTERNAL'::text)) AS external_nos
                   FROM (ledger.reconciliation_lines rl
                     JOIN ledger.reconciliations r ON (((r.tenant_id = rl.tenant_id) AND (r.id = rl.reconciliation_id) AND (r.status = 'ACTIVE'::text))))
                  WHERE ((rl.tenant_id = l.tenant_id) AND (rl.journal_line_id = l.jl_id))) rc ON (true))
             LEFT JOIN LATERAL ( SELECT string_agg((dv.value_code)::text, ','::text ORDER BY dv.value_code) AS dimensions_text
                   FROM (ledger.journal_line_dimensions jd
                     JOIN ledger.dimension_values dv ON (((dv.tenant_id = jd.tenant_id) AND (dv.id = jd.dimension_value_id))))
                  WHERE ((jd.tenant_id = l.tenant_id) AND (jd.journal_line_id = l.jl_id))) dm ON (true))
        ), numbered AS (
         SELECT b.tenant_id,
            b.period_from,
            b.period_to,
            b.period_code,
            b.account_id,
            b.account_no,
            b.account_name,
            b.entry_no,
            b.line_no,
            b.batch_no,
            b.entry_mode,
            b.posting_date,
            b.doc_date,
            b.entry_value_date,
            b.line_value_date,
            b.system_created_at,
            b.ref_1,
            b.ref_2,
            b.details,
            b.counter_account_no,
            b.recon_internal_1371,
            b.recon_external_1372,
            b.dimensions_text,
            b.side,
            b.debit_agorot,
            b.credit_agorot,
            b.fx_currency_code,
            b.fx_amount_minor,
            b.fx_rate_micros,
            b.account_opening_signed_agorot,
            b.running_balance_agorot,
            row_number() OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to ORDER BY b.account_no, b.account_id, b.posting_date, b.entry_no, b.line_no) AS h_rn,
            count(*) OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to) AS h_rt
           FROM (body b
             JOIN hdr h_1 ON ((h_1.h_tenant_id = b.tenant_id)))
        )
 SELECT n.tenant_id,
    'GL'::text AS report_code,
    'כרטסת הנהלת חשבונות'::text AS report_title_he,
    h.h_taxpayer_name AS taxpayer_name,
    h.h_taxpayer_vat_id AS taxpayer_vat_id,
    n.period_from,
    n.period_to,
    now() AS generated_at,
    (to_char((now() AT TIME ZONE 'Asia/Jerusalem'::text), 'DD/MM/YYYY HH24:MI'::text) || ' (Asia/Jerusalem)'::text) AS generated_at_il,
    ((((n.h_rn - 1) / 40) + 1))::integer AS page_no,
    ((((n.h_rt - 1) / 40) + 1))::integer AS pages_total,
    (n.h_rn)::integer AS row_no,
    (n.h_rt)::integer AS rows_total,
        CASE
            WHEN (n.h_rn = n.h_rt) THEN '*** סוף הפלט ***'::text
            ELSE NULL::text
        END AS end_of_output_marker,
    n.period_code,
    n.account_id,
    n.account_no,
    n.account_name,
    n.entry_no,
    n.line_no,
    n.batch_no,
    n.entry_mode,
    n.posting_date,
    n.doc_date,
    n.entry_value_date,
    n.line_value_date,
    n.system_created_at,
    n.ref_1,
    n.ref_2,
    n.details,
    n.counter_account_no,
    n.recon_internal_1371,
    n.recon_external_1372,
    n.dimensions_text,
    n.side,
    n.debit_agorot,
    n.credit_agorot,
    n.fx_currency_code,
    n.fx_amount_minor,
    n.fx_rate_micros,
    n.account_opening_signed_agorot,
    n.running_balance_agorot
   FROM (numbered n
     JOIN hdr h ON ((h.h_tenant_id = n.tenant_id)));

-- ---------------------------------------------------------------- report 3 view 1
CREATE OR REPLACE VIEW ledger.v_form_6111_report WITH (security_invoker = true) AS
 WITH hdr AS (
         SELECT t.id AS h_tenant_id,
            (t.legal_name)::text AS h_taxpayer_name,
            (t.vat_id)::text AS h_taxpayer_vat_id
           FROM ledger.tenants t
          WHERE ledger.cpa_report_gate((CURRENT_USER)::text)
        ), body AS (
         WITH bal AS (
                 SELECT fy.tenant_id,
                    fy.id AS fy_id,
                    fy.start_date,
                    fy.end_date,
                    fy.tax_year,
                    ga.id AS account_id,
                    ga.account_no,
                    ga.account_class,
                    ga.subledger_kind,
                    ga.form_6111_code,
                    ga.form_6111_code_debit,
                    ga.form_6111_code_credit,
                    (sum(
                        CASE jl.side
                            WHEN 'DEBIT'::text THEN jl.base_amount_agorot
                            ELSE (- jl.base_amount_agorot)
                        END))::bigint AS bal
                   FROM ((((ledger.fiscal_years fy
                     JOIN ledger.journal_entries je ON (((je.tenant_id = fy.tenant_id) AND (je.status = 'POSTED'::text) AND (je.posting_date <= fy.end_date))))
                     JOIN ledger.fiscal_periods p ON (((p.tenant_id = je.tenant_id) AND (p.id = je.fiscal_period_id) AND (NOT ((p.fiscal_year_id = fy.id) AND (p.period_kind = 'CLOSING'::text))))))
                     JOIN ledger.journal_lines jl ON (((jl.tenant_id = je.tenant_id) AND (jl.journal_entry_id = je.id))))
                     JOIN ledger.gl_accounts ga ON (((ga.tenant_id = jl.tenant_id) AND (ga.id = jl.account_id))))
                  WHERE ((ga.account_class = ANY (ARRAY['ASSET'::text, 'LIABILITY'::text, 'EQUITY'::text])) OR (p.fiscal_year_id = fy.id))
                  GROUP BY fy.tenant_id, fy.id, ga.id
                ), mapped AS (
                 SELECT b.tenant_id,
                    b.fy_id,
                    b.start_date,
                    b.end_date,
                    b.tax_year,
                    b.account_id,
                    b.account_no,
                    b.account_class,
                    b.subledger_kind,
                    b.form_6111_code,
                    b.form_6111_code_debit,
                    b.form_6111_code_credit,
                    b.bal,
                        CASE
                            WHEN ((b.bal < 0) AND (b.subledger_kind = 'BANK'::text)) THEN b.form_6111_code_credit
                            WHEN (b.bal < 0) THEN COALESCE(b.form_6111_code_credit, b.form_6111_code)
                            ELSE COALESCE(b.form_6111_code_debit, b.form_6111_code)
                        END AS code
                   FROM bal b
                  WHERE (b.bal <> 0)
                ), agg AS (
                 SELECT m.tenant_id,
                    m.fy_id,
                    m.start_date,
                    m.end_date,
                    m.tax_year,
                    m.code,
                    (sum(m.bal))::bigint AS amount_signed_agorot,
                    (count(*))::integer AS accounts_count,
                    string_agg((m.account_no)::text, ','::text ORDER BY m.account_no) AS account_nos
                   FROM mapped m
                  GROUP BY m.tenant_id, m.fy_id, m.start_date, m.end_date, m.tax_year, m.code
                ), rows_ AS (
                 SELECT a.tenant_id,
                    a.fy_id,
                    a.start_date,
                    a.end_date,
                    a.tax_year,
                    a.code,
                    a.amount_signed_agorot,
                    a.accounts_count,
                    a.account_nos
                   FROM agg a
                UNION ALL
                 SELECT fy.tenant_id,
                    fy.id,
                    fy.start_date,
                    fy.end_date,
                    fy.tax_year,
                    c.code,
                    (0)::bigint AS int8,
                    0,
                    NULL::text
                   FROM (ledger.fiscal_years fy
                     CROSS JOIN ledger.form_6111_codes c)
                  WHERE ((c.statement_section = 'TAX_ADJUSTMENT'::text) AND (EXISTS ( SELECT 1
                           FROM agg x
                          WHERE ((x.tenant_id = fy.tenant_id) AND (x.fy_id = fy.id)))) AND (NOT (EXISTS ( SELECT 1
                           FROM agg x
                          WHERE ((x.tenant_id = fy.tenant_id) AND (x.fy_id = fy.id) AND (x.code = c.code))))))
                ), sec AS (
                 SELECT r.tenant_id,
                    r.fy_id,
                    r.start_date,
                    r.end_date,
                    r.tax_year,
                    r.code,
                    r.amount_signed_agorot,
                    r.accounts_count,
                    r.account_nos,
                    COALESCE(c.statement_section, 'UNMAPPED'::text) AS statement_section,
                    c.description_he,
                        CASE COALESCE(c.statement_section, 'UNMAPPED'::text)
                            WHEN 'PNL_REVENUE'::text THEN 1
                            WHEN 'PNL_COGS'::text THEN 2
                            WHEN 'PNL_EXPENSE'::text THEN 3
                            WHEN 'PNL_FINANCE'::text THEN 4
                            WHEN 'TAX_ADJUSTMENT'::text THEN 5
                            WHEN 'BALANCE_SHEET_ASSET'::text THEN 6
                            WHEN 'BALANCE_SHEET_LIAB_EQUITY'::text THEN 7
                            ELSE 8
                        END AS section_order
                   FROM (rows_ r
                     LEFT JOIN ledger.form_6111_codes c ON ((c.code = r.code)))
                )
         SELECT s.tenant_id,
            s.start_date AS period_from,
            s.end_date AS period_to,
            s.tax_year,
            s.section_order,
            s.statement_section,
            (s.code)::text AS form_6111_code,
            s.description_he,
                CASE
                    WHEN (s.code IS NULL) THEN 'FORM_6111_UNMAPPED_ACCOUNT'::text
                    ELSE 'MAPPED'::text
                END AS mapping_status,
            s.amount_signed_agorot,
            s.accounts_count,
            s.account_nos,
            (sum(s.amount_signed_agorot) FILTER (WHERE (s.statement_section = 'BALANCE_SHEET_ASSET'::text)) OVER (PARTITION BY s.tenant_id, s.fy_id))::bigint AS assets_total_agorot,
            ((- sum(s.amount_signed_agorot) FILTER (WHERE (s.statement_section = 'BALANCE_SHEET_LIAB_EQUITY'::text)) OVER (PARTITION BY s.tenant_id, s.fy_id)))::bigint AS liab_equity_total_agorot,
            ((- sum(s.amount_signed_agorot) FILTER (WHERE (s.statement_section ~~ 'PNL\_%'::text)) OVER (PARTITION BY s.tenant_id, s.fy_id)))::bigint AS pnl_profit_agorot,
            (count(*) FILTER (WHERE (s.code IS NULL)) OVER (PARTITION BY s.tenant_id, s.fy_id))::integer AS unmapped_rows,
            ((COALESCE(sum(s.amount_signed_agorot) FILTER (WHERE (s.statement_section = ANY (ARRAY['BALANCE_SHEET_ASSET'::text, 'BALANCE_SHEET_LIAB_EQUITY'::text]))) OVER (PARTITION BY s.tenant_id, s.fy_id), (0)::numeric) + COALESCE(sum(s.amount_signed_agorot) FILTER (WHERE (s.statement_section ~~ 'PNL\_%'::text)) OVER (PARTITION BY s.tenant_id, s.fy_id), (0)::numeric)))::bigint AS balance_diff_agorot
           FROM sec s
        ), numbered AS (
         SELECT b.tenant_id,
            b.period_from,
            b.period_to,
            b.tax_year,
            b.section_order,
            b.statement_section,
            b.form_6111_code,
            b.description_he,
            b.mapping_status,
            b.amount_signed_agorot,
            b.accounts_count,
            b.account_nos,
            b.assets_total_agorot,
            b.liab_equity_total_agorot,
            b.pnl_profit_agorot,
            b.unmapped_rows,
            b.balance_diff_agorot,
            row_number() OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to ORDER BY b.section_order, b.form_6111_code) AS h_rn,
            count(*) OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to) AS h_rt
           FROM (body b
             JOIN hdr h_1 ON ((h_1.h_tenant_id = b.tenant_id)))
        )
 SELECT n.tenant_id,
    '6111'::text AS report_code,
    'דוח התאמה למס במבנה טופס 6111'::text AS report_title_he,
    h.h_taxpayer_name AS taxpayer_name,
    h.h_taxpayer_vat_id AS taxpayer_vat_id,
    n.period_from,
    n.period_to,
    now() AS generated_at,
    (to_char((now() AT TIME ZONE 'Asia/Jerusalem'::text), 'DD/MM/YYYY HH24:MI'::text) || ' (Asia/Jerusalem)'::text) AS generated_at_il,
    ((((n.h_rn - 1) / 40) + 1))::integer AS page_no,
    ((((n.h_rt - 1) / 40) + 1))::integer AS pages_total,
    (n.h_rn)::integer AS row_no,
    (n.h_rt)::integer AS rows_total,
        CASE
            WHEN (n.h_rn = n.h_rt) THEN '*** סוף הפלט ***'::text
            ELSE NULL::text
        END AS end_of_output_marker,
    n.tax_year,
    n.statement_section,
    n.form_6111_code,
    n.description_he,
    n.mapping_status,
    n.amount_signed_agorot,
    n.accounts_count,
    n.account_nos,
    COALESCE(n.assets_total_agorot, (0)::bigint) AS assets_total_agorot,
    COALESCE(n.liab_equity_total_agorot, (0)::bigint) AS liab_equity_total_agorot,
    COALESCE(n.pnl_profit_agorot, (0)::bigint) AS pnl_profit_agorot,
    n.unmapped_rows,
    n.balance_diff_agorot,
    (n.balance_diff_agorot = 0) AS is_balanced
   FROM (numbered n
     JOIN hdr h ON ((h.h_tenant_id = n.tenant_id)));

-- ---------------------------------------------------------------- report 4 view 1
CREATE OR REPLACE VIEW ledger.v_pcn874_workpaper WITH (security_invoker = true) AS
 WITH hdr AS (
         SELECT t.id AS h_tenant_id,
            (t.legal_name)::text AS h_taxpayer_name,
            (t.vat_id)::text AS h_taxpayer_vat_id
           FROM ledger.tenants t
          WHERE ledger.cpa_report_gate((CURRENT_USER)::text)
        ), body AS (
         WITH codes(code, cat, ord, direction) AS (
                 VALUES ('S'::text,NULL::text,1,'OUTPUT'::text), ('L'::text,NULL::text,2,'OUTPUT'::text), ('M'::text,NULL::text,3,'OUTPUT'::text), ('Y'::text,NULL::text,4,'OUTPUT'::text), ('I'::text,NULL::text,5,'OUTPUT'::text), ('T'::text,'OTHER'::text,6,'INPUT'::text), ('T'::text,'EQUIPMENT'::text,7,'INPUT'::text), ('K'::text,'OTHER'::text,8,'INPUT'::text), ('R'::text,'OTHER'::text,9,'INPUT'::text), ('R'::text,'EQUIPMENT'::text,10,'INPUT'::text), ('P'::text,'OTHER'::text,11,'INPUT'::text), ('P'::text,'EQUIPMENT'::text,12,'INPUT'::text), ('H'::text,'OTHER'::text,13,'INPUT'::text), ('H'::text,'EQUIPMENT'::text,14,'INPUT'::text), ('C'::text,'OTHER'::text,15,'INPUT'::text), ('C'::text,'EQUIPMENT'::text,16,'INPUT'::text)
                ), facts AS (
                 SELECT f_1.tenant_id,
                    f_1.vat_period_id,
                    (f_1.pcn874_tx_type)::text AS code,
                    f_1.input_category AS cat,
                    sum(f_1.doc_count) AS doc_count,
                    (sum(f_1.base_agorot))::bigint AS base_agorot,
                    (sum(f_1.vat_total_agorot))::bigint AS vat_total_agorot,
                    (sum(f_1.vat_deductible_agorot))::bigint AS vat_deductible_agorot,
                    (sum(f_1.vat_non_deductible_agorot))::bigint AS vat_non_deductible_agorot
                   FROM (ledger.journal_vat_facts f_1
                     JOIN ledger.journal_entries je ON (((je.tenant_id = f_1.tenant_id) AND (je.id = f_1.journal_entry_id) AND (je.status = 'POSTED'::text))))
                  GROUP BY f_1.tenant_id, f_1.vat_period_id, f_1.pcn874_tx_type, f_1.input_category
                ), gl AS (
                 SELECT je.tenant_id,
                    je.fiscal_period_id AS period_id,
                    (COALESCE((- sum(
                        CASE jl.side
                            WHEN 'DEBIT'::text THEN jl.base_amount_agorot
                            ELSE (- jl.base_amount_agorot)
                        END) FILTER (WHERE (ga.system_role = 'VAT_OUTPUT'::text))), (0)::numeric))::bigint AS gl_output_vat_agorot,
                    (COALESCE(sum(
                        CASE jl.side
                            WHEN 'DEBIT'::text THEN jl.base_amount_agorot
                            ELSE (- jl.base_amount_agorot)
                        END) FILTER (WHERE (ga.system_role ~~ 'VAT\_INPUT\_%'::text)), (0)::numeric))::bigint AS gl_input_vat_agorot
                   FROM ((ledger.journal_entries je
                     JOIN ledger.journal_lines jl ON (((jl.tenant_id = je.tenant_id) AND (jl.journal_entry_id = je.id))))
                     JOIN ledger.gl_accounts ga ON (((ga.tenant_id = jl.tenant_id) AND (ga.id = jl.account_id))))
                  WHERE ((je.status = 'POSTED'::text) AND (je.entry_mode IS DISTINCT FROM 'OPENING_BALANCE'::text) AND ((ga.system_role = 'VAT_OUTPUT'::text) OR (ga.system_role ~~ 'VAT\_INPUT\_%'::text)))
                  GROUP BY je.tenant_id, je.fiscal_period_id
                ), periods AS (
                 SELECT facts.tenant_id,
                    facts.vat_period_id AS period_id
                   FROM facts
                UNION
                 SELECT gl.tenant_id,
                    gl.period_id
                   FROM gl
                ), totals AS (
                 SELECT pr.tenant_id,
                    pr.period_id,
                    (COALESCE(( SELECT sum(x.vat_total_agorot) AS sum
                           FROM facts x
                          WHERE ((x.tenant_id = pr.tenant_id) AND (x.vat_period_id = pr.period_id) AND (x.code = ANY (ARRAY['S'::text, 'L'::text, 'M'::text, 'Y'::text, 'I'::text])))), (0)::numeric))::bigint AS facts_output_vat_agorot,
                    (COALESCE(( SELECT sum(x.vat_deductible_agorot) AS sum
                           FROM facts x
                          WHERE ((x.tenant_id = pr.tenant_id) AND (x.vat_period_id = pr.period_id) AND (x.code <> ALL (ARRAY['S'::text, 'L'::text, 'M'::text, 'Y'::text, 'I'::text])))), (0)::numeric))::bigint AS facts_input_deductible_agorot,
                    COALESCE(g.gl_output_vat_agorot, (0)::bigint) AS gl_output_vat_agorot,
                    COALESCE(g.gl_input_vat_agorot, (0)::bigint) AS gl_input_vat_agorot
                   FROM (periods pr
                     LEFT JOIN gl g ON (((g.tenant_id = pr.tenant_id) AND (g.period_id = pr.period_id))))
                )
         SELECT fp.tenant_id,
            fp.start_date AS period_from,
            fp.end_date AS period_to,
            (fp.vat_report_period)::text AS vat_report_period,
            c.ord AS code_order,
            c.code AS pcn874_tx_type,
            c.cat AS input_category,
            c.direction,
            COALESCE(f.doc_count, (0)::bigint) AS doc_count,
            COALESCE(f.base_agorot, (0)::bigint) AS base_agorot,
            COALESCE(f.vat_total_agorot, (0)::bigint) AS vat_total_agorot,
            COALESCE(f.vat_deductible_agorot, (0)::bigint) AS vat_deductible_agorot,
            COALESCE(f.vat_non_deductible_agorot, (0)::bigint) AS vat_non_deductible_agorot,
            t.facts_output_vat_agorot,
            t.gl_output_vat_agorot,
            (t.facts_output_vat_agorot - t.gl_output_vat_agorot) AS output_gl_diff_agorot,
            t.facts_input_deductible_agorot,
            t.gl_input_vat_agorot,
            (t.facts_input_deductible_agorot - t.gl_input_vat_agorot) AS input_gl_diff_agorot,
                CASE
                    WHEN ((t.facts_output_vat_agorot = t.gl_output_vat_agorot) AND (t.facts_input_deductible_agorot = t.gl_input_vat_agorot)) THEN 'OK'::text
                    ELSE 'PCN874_GL_MISMATCH'::text
                END AS gl_gate_status
           FROM (((totals t
             JOIN ledger.fiscal_periods fp ON (((fp.tenant_id = t.tenant_id) AND (fp.id = t.period_id))))
             CROSS JOIN codes c)
             LEFT JOIN facts f ON (((f.tenant_id = t.tenant_id) AND (f.vat_period_id = t.period_id) AND (f.code = c.code) AND (NOT (f.cat IS DISTINCT FROM c.cat)))))
        ), numbered AS (
         SELECT b.tenant_id,
            b.period_from,
            b.period_to,
            b.vat_report_period,
            b.code_order,
            b.pcn874_tx_type,
            b.input_category,
            b.direction,
            b.doc_count,
            b.base_agorot,
            b.vat_total_agorot,
            b.vat_deductible_agorot,
            b.vat_non_deductible_agorot,
            b.facts_output_vat_agorot,
            b.gl_output_vat_agorot,
            b.output_gl_diff_agorot,
            b.facts_input_deductible_agorot,
            b.gl_input_vat_agorot,
            b.input_gl_diff_agorot,
            b.gl_gate_status,
            row_number() OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to ORDER BY b.code_order) AS h_rn,
            count(*) OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to) AS h_rt
           FROM (body b
             JOIN hdr h_1 ON ((h_1.h_tenant_id = b.tenant_id)))
        )
 SELECT n.tenant_id,
    'PCN874'::text AS report_code,
    'גיליון עבודה מע"מ מפורט (PCN874)'::text AS report_title_he,
    h.h_taxpayer_name AS taxpayer_name,
    h.h_taxpayer_vat_id AS taxpayer_vat_id,
    n.period_from,
    n.period_to,
    now() AS generated_at,
    (to_char((now() AT TIME ZONE 'Asia/Jerusalem'::text), 'DD/MM/YYYY HH24:MI'::text) || ' (Asia/Jerusalem)'::text) AS generated_at_il,
    ((((n.h_rn - 1) / 40) + 1))::integer AS page_no,
    ((((n.h_rt - 1) / 40) + 1))::integer AS pages_total,
    (n.h_rn)::integer AS row_no,
    (n.h_rt)::integer AS rows_total,
        CASE
            WHEN (n.h_rn = n.h_rt) THEN '*** סוף הפלט ***'::text
            ELSE NULL::text
        END AS end_of_output_marker,
    n.vat_report_period,
    n.pcn874_tx_type,
    n.input_category,
    n.direction,
    n.doc_count,
    n.base_agorot,
    n.vat_total_agorot,
    n.vat_deductible_agorot,
    n.vat_non_deductible_agorot,
    n.facts_output_vat_agorot,
    n.gl_output_vat_agorot,
    n.output_gl_diff_agorot,
    n.facts_input_deductible_agorot,
    n.gl_input_vat_agorot,
    n.input_gl_diff_agorot,
    n.gl_gate_status
   FROM (numbered n
     JOIN hdr h ON ((h.h_tenant_id = n.tenant_id)));

-- ---------------------------------------------------------------- report 5 view 1
CREATE OR REPLACE VIEW ledger.v_wht_856_summary WITH (security_invoker = true) AS
 WITH hdr AS (
         SELECT t.id AS h_tenant_id,
            (t.legal_name)::text AS h_taxpayer_name,
            (t.vat_id)::text AS h_taxpayer_vat_id
           FROM ledger.tenants t
          WHERE ledger.cpa_report_gate((CURRENT_USER)::text)
        ), body AS (
         SELECT w.tenant_id,
            make_date((w.tax_year)::integer, 1, 1) AS period_from,
            make_date((w.tax_year)::integer, 12, 31) AS period_to,
            w.tax_year,
            COALESCE((s.vat_id)::text,
                CASE
                    WHEN (s.vat_registration_status = 'UNREGISTERED'::text) THEN 'לא רשום (UNREGISTERED)'::text
                    ELSE NULL::text
                END) AS supplier_vat_id,
            (s.legal_name)::text AS supplier_name,
            (w.deduction_type_code)::text AS deduction_type_code,
            w.system1000_section_no,
            (count(*))::integer AS payments_count,
            (count(DISTINCT w.tax_month))::integer AS months_with_payments,
            (sum(w.gross_payment_inc_vat_agorot))::bigint AS gross_payment_agorot,
            (sum(w.net_payment_ex_vat_agorot))::bigint AS net_payment_ex_vat_agorot,
            (sum(w.tax_withheld_agorot))::bigint AS tax_withheld_agorot,
            (sum((COALESCE(w.surtax_all_sources_agorot, (0)::bigint) + COALESCE(w.surtax_capital_agorot, (0)::bigint))))::bigint AS surtax_agorot
           FROM (ledger.withholding_tax_ledger w
             JOIN ledger.suppliers s ON (((s.tenant_id = w.tenant_id) AND (s.id = w.supplier_id))))
          GROUP BY w.tenant_id, w.tax_year, s.id, w.deduction_type_code, w.system1000_section_no
        ), numbered AS (
         SELECT b.tenant_id,
            b.period_from,
            b.period_to,
            b.tax_year,
            b.supplier_vat_id,
            b.supplier_name,
            b.deduction_type_code,
            b.system1000_section_no,
            b.payments_count,
            b.months_with_payments,
            b.gross_payment_agorot,
            b.net_payment_ex_vat_agorot,
            b.tax_withheld_agorot,
            b.surtax_agorot,
            row_number() OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to ORDER BY b.supplier_vat_id, b.deduction_type_code, b.system1000_section_no) AS h_rn,
            count(*) OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to) AS h_rt
           FROM (body b
             JOIN hdr h_1 ON ((h_1.h_tenant_id = b.tenant_id)))
        )
 SELECT n.tenant_id,
    'WHT856'::text AS report_code,
    'ריכוז ניכוי במקור לספקים (856)'::text AS report_title_he,
    h.h_taxpayer_name AS taxpayer_name,
    h.h_taxpayer_vat_id AS taxpayer_vat_id,
    n.period_from,
    n.period_to,
    now() AS generated_at,
    (to_char((now() AT TIME ZONE 'Asia/Jerusalem'::text), 'DD/MM/YYYY HH24:MI'::text) || ' (Asia/Jerusalem)'::text) AS generated_at_il,
    ((((n.h_rn - 1) / 40) + 1))::integer AS page_no,
    ((((n.h_rt - 1) / 40) + 1))::integer AS pages_total,
    (n.h_rn)::integer AS row_no,
    (n.h_rt)::integer AS rows_total,
        CASE
            WHEN (n.h_rn = n.h_rt) THEN '*** סוף הפלט ***'::text
            ELSE NULL::text
        END AS end_of_output_marker,
    n.tax_year,
    n.supplier_vat_id,
    n.supplier_name,
    n.deduction_type_code,
    n.system1000_section_no,
    n.payments_count,
    n.months_with_payments,
    n.gross_payment_agorot,
    n.net_payment_ex_vat_agorot,
    n.tax_withheld_agorot,
    n.surtax_agorot
   FROM (numbered n
     JOIN hdr h ON ((h.h_tenant_id = n.tenant_id)));

-- ---------------------------------------------------------------- report 6 view 1
CREATE OR REPLACE VIEW ledger.v_ar_ap_aging WITH (security_invoker = true) AS
 WITH hdr AS (
         SELECT t.id AS h_tenant_id,
            (t.legal_name)::text AS h_taxpayer_name,
            (t.vat_id)::text AS h_taxpayer_vat_id
           FROM ledger.tenants t
          WHERE ledger.cpa_report_gate((CURRENT_USER)::text)
        ), body AS (
         SELECT o.tenant_id,
            CURRENT_DATE AS period_from,
            CURRENT_DATE AS period_to,
                CASE ga.subledger_kind
                    WHEN 'CUSTOMER'::text THEN 'AR'::text
                    ELSE 'AP'::text
                END AS ledger_side,
            (ga.account_no)::text AS account_no,
            (ga.account_name)::text AS account_name,
            (count(*))::integer AS open_items,
            (COALESCE(sum(o.open_signed_agorot) FILTER (WHERE ((CURRENT_DATE - COALESCE(o.value_date, o.posting_date)) <= 30)), (0)::numeric))::bigint AS age_0_30_agorot,
            (COALESCE(sum(o.open_signed_agorot) FILTER (WHERE (((CURRENT_DATE - COALESCE(o.value_date, o.posting_date)) >= 31) AND ((CURRENT_DATE - COALESCE(o.value_date, o.posting_date)) <= 60))), (0)::numeric))::bigint AS age_31_60_agorot,
            (COALESCE(sum(o.open_signed_agorot) FILTER (WHERE (((CURRENT_DATE - COALESCE(o.value_date, o.posting_date)) >= 61) AND ((CURRENT_DATE - COALESCE(o.value_date, o.posting_date)) <= 90))), (0)::numeric))::bigint AS age_61_90_agorot,
            (COALESCE(sum(o.open_signed_agorot) FILTER (WHERE (((CURRENT_DATE - COALESCE(o.value_date, o.posting_date)) >= 91) AND ((CURRENT_DATE - COALESCE(o.value_date, o.posting_date)) <= 120))), (0)::numeric))::bigint AS age_91_120_agorot,
            (COALESCE(sum(o.open_signed_agorot) FILTER (WHERE ((CURRENT_DATE - COALESCE(o.value_date, o.posting_date)) > 120)), (0)::numeric))::bigint AS age_over_120_agorot,
            (sum(o.open_signed_agorot))::bigint AS open_total_agorot
           FROM (ledger.v_open_items o
             JOIN ledger.gl_accounts ga ON (((ga.tenant_id = o.tenant_id) AND (ga.id = o.account_id))))
          WHERE ((ga.subledger_kind = ANY (ARRAY['CUSTOMER'::text, 'SUPPLIER'::text])) AND (o.open_signed_agorot <> 0))
          GROUP BY o.tenant_id, ga.id
        ), numbered AS (
         SELECT b.tenant_id,
            b.period_from,
            b.period_to,
            b.ledger_side,
            b.account_no,
            b.account_name,
            b.open_items,
            b.age_0_30_agorot,
            b.age_31_60_agorot,
            b.age_61_90_agorot,
            b.age_91_120_agorot,
            b.age_over_120_agorot,
            b.open_total_agorot,
            row_number() OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to ORDER BY b.ledger_side, b.account_no) AS h_rn,
            count(*) OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to) AS h_rt
           FROM (body b
             JOIN hdr h_1 ON ((h_1.h_tenant_id = b.tenant_id)))
        )
 SELECT n.tenant_id,
    'AGING'::text AS report_code,
    'גיול חובות לקוחות וספקים'::text AS report_title_he,
    h.h_taxpayer_name AS taxpayer_name,
    h.h_taxpayer_vat_id AS taxpayer_vat_id,
    n.period_from,
    n.period_to,
    now() AS generated_at,
    (to_char((now() AT TIME ZONE 'Asia/Jerusalem'::text), 'DD/MM/YYYY HH24:MI'::text) || ' (Asia/Jerusalem)'::text) AS generated_at_il,
    ((((n.h_rn - 1) / 40) + 1))::integer AS page_no,
    ((((n.h_rt - 1) / 40) + 1))::integer AS pages_total,
    (n.h_rn)::integer AS row_no,
    (n.h_rt)::integer AS rows_total,
        CASE
            WHEN (n.h_rn = n.h_rt) THEN '*** סוף הפלט ***'::text
            ELSE NULL::text
        END AS end_of_output_marker,
    n.ledger_side,
    n.account_no,
    n.account_name,
    n.open_items,
    n.age_0_30_agorot,
    n.age_31_60_agorot,
    n.age_61_90_agorot,
    n.age_91_120_agorot,
    n.age_over_120_agorot,
    n.open_total_agorot
   FROM (numbered n
     JOIN hdr h ON ((h.h_tenant_id = n.tenant_id)));

-- ---------------------------------------------------------------- report 6 view 2
CREATE OR REPLACE VIEW ledger.v_bank_unreconciled_gl_lines WITH (security_invoker = true) AS
 WITH hdr AS (
         SELECT t.id AS h_tenant_id,
            (t.legal_name)::text AS h_taxpayer_name,
            (t.vat_id)::text AS h_taxpayer_vat_id
           FROM ledger.tenants t
          WHERE ledger.cpa_report_gate((CURRENT_USER)::text)
        ), body AS (
         SELECT je.tenant_id,
            CURRENT_DATE AS period_from,
            CURRENT_DATE AS period_to,
            (ga.account_no)::text AS account_no,
            (ga.account_name)::text AS account_name,
            je.entry_no,
            jl.line_no,
            je.posting_date,
            COALESCE(jl.line_value_date, je.value_date) AS value_date,
            (je.ref_1)::text AS ref_1,
            COALESCE(NULLIF((jl.line_memo)::text, ''::text), (je.description)::text) AS details,
                CASE jl.side
                    WHEN 'DEBIT'::text THEN jl.base_amount_agorot
                    ELSE (- jl.base_amount_agorot)
                END AS signed_agorot
           FROM ((ledger.journal_entries je
             JOIN ledger.journal_lines jl ON (((jl.tenant_id = je.tenant_id) AND (jl.journal_entry_id = je.id))))
             JOIN ledger.gl_accounts ga ON (((ga.tenant_id = jl.tenant_id) AND (ga.id = jl.account_id) AND (ga.subledger_kind = 'BANK'::text))))
          WHERE ((je.status = 'POSTED'::text) AND (NOT (EXISTS ( SELECT 1
                   FROM (ledger.reconciliation_lines rl
                     JOIN ledger.reconciliations r ON (((r.tenant_id = rl.tenant_id) AND (r.id = rl.reconciliation_id))))
                  WHERE ((rl.tenant_id = jl.tenant_id) AND (rl.journal_line_id = jl.id) AND (r.status = 'ACTIVE'::text) AND (r.recon_layer <> 'INTERNAL'::text))))))
        ), numbered AS (
         SELECT b.tenant_id,
            b.period_from,
            b.period_to,
            b.account_no,
            b.account_name,
            b.entry_no,
            b.line_no,
            b.posting_date,
            b.value_date,
            b.ref_1,
            b.details,
            b.signed_agorot,
            row_number() OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to ORDER BY b.account_no, b.posting_date, b.entry_no, b.line_no) AS h_rn,
            count(*) OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to) AS h_rt
           FROM (body b
             JOIN hdr h_1 ON ((h_1.h_tenant_id = b.tenant_id)))
        )
 SELECT n.tenant_id,
    'BANKREC'::text AS report_code,
    'תנועות בנק בספרים שלא הותאמו לדף הבנק'::text AS report_title_he,
    h.h_taxpayer_name AS taxpayer_name,
    h.h_taxpayer_vat_id AS taxpayer_vat_id,
    n.period_from,
    n.period_to,
    now() AS generated_at,
    (to_char((now() AT TIME ZONE 'Asia/Jerusalem'::text), 'DD/MM/YYYY HH24:MI'::text) || ' (Asia/Jerusalem)'::text) AS generated_at_il,
    ((((n.h_rn - 1) / 40) + 1))::integer AS page_no,
    ((((n.h_rt - 1) / 40) + 1))::integer AS pages_total,
    (n.h_rn)::integer AS row_no,
    (n.h_rt)::integer AS rows_total,
        CASE
            WHEN (n.h_rn = n.h_rt) THEN '*** סוף הפלט ***'::text
            ELSE NULL::text
        END AS end_of_output_marker,
    n.account_no,
    n.account_name,
    n.entry_no,
    n.line_no,
    n.posting_date,
    n.value_date,
    n.ref_1,
    n.details,
    n.signed_agorot
   FROM (numbered n
     JOIN hdr h ON ((h.h_tenant_id = n.tenant_id)));

-- ---------------------------------------------------------------- report 6 view 3
CREATE OR REPLACE VIEW ledger.v_cpa_customer_obligo WITH (security_invoker = true) AS
 WITH hdr AS (
         SELECT t.id AS h_tenant_id,
            (t.legal_name)::text AS h_taxpayer_name,
            (t.vat_id)::text AS h_taxpayer_vat_id
           FROM ledger.tenants t
          WHERE ledger.cpa_report_gate((CURRENT_USER)::text)
        ), body AS (
         SELECT o.tenant_id,
            CURRENT_DATE AS period_from,
            CURRENT_DATE AS period_to,
            (o.billing_customer_no)::text AS customer_no,
            (o.billing_customer_name)::text AS customer_name,
            o.credit_limit_agorot,
            o.credit_hold,
            o.gl_ar_agorot,
            o.open_checks_agorot,
            o.open_orders_agorot,
            o.open_delivery_notes_agorot,
            o.pending_shaam_agorot,
            o.total_obligo_agorot
           FROM ledger.v_customer_obligo o
        ), numbered AS (
         SELECT b.tenant_id,
            b.period_from,
            b.period_to,
            b.customer_no,
            b.customer_name,
            b.credit_limit_agorot,
            b.credit_hold,
            b.gl_ar_agorot,
            b.open_checks_agorot,
            b.open_orders_agorot,
            b.open_delivery_notes_agorot,
            b.pending_shaam_agorot,
            b.total_obligo_agorot,
            row_number() OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to ORDER BY b.customer_no) AS h_rn,
            count(*) OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to) AS h_rt
           FROM (body b
             JOIN hdr h_1 ON ((h_1.h_tenant_id = b.tenant_id)))
        )
 SELECT n.tenant_id,
    'OBLIGO'::text AS report_code,
    'אובליגו לקוחות'::text AS report_title_he,
    h.h_taxpayer_name AS taxpayer_name,
    h.h_taxpayer_vat_id AS taxpayer_vat_id,
    n.period_from,
    n.period_to,
    now() AS generated_at,
    (to_char((now() AT TIME ZONE 'Asia/Jerusalem'::text), 'DD/MM/YYYY HH24:MI'::text) || ' (Asia/Jerusalem)'::text) AS generated_at_il,
    ((((n.h_rn - 1) / 40) + 1))::integer AS page_no,
    ((((n.h_rt - 1) / 40) + 1))::integer AS pages_total,
    (n.h_rn)::integer AS row_no,
    (n.h_rt)::integer AS rows_total,
        CASE
            WHEN (n.h_rn = n.h_rt) THEN '*** סוף הפלט ***'::text
            ELSE NULL::text
        END AS end_of_output_marker,
    n.customer_no,
    n.customer_name,
    n.credit_limit_agorot,
    n.credit_hold,
    n.gl_ar_agorot,
    n.open_checks_agorot,
    n.open_orders_agorot,
    n.open_delivery_notes_agorot,
    n.pending_shaam_agorot,
    n.total_obligo_agorot
   FROM (numbered n
     JOIN hdr h ON ((h.h_tenant_id = n.tenant_id)));

-- ---------------------------------------------------------------- report 7 view 1
CREATE OR REPLACE VIEW ledger.v_prepaybook_advances WITH (security_invoker = true) AS
 WITH hdr AS (
         SELECT t.id AS h_tenant_id,
            (t.legal_name)::text AS h_taxpayer_name,
            (t.vat_id)::text AS h_taxpayer_vat_id
           FROM ledger.tenants t
          WHERE ledger.cpa_report_gate((CURRENT_USER)::text)
        ), body AS (
         WITH per AS (
                 SELECT fp.tenant_id,
                    fp.id AS period_id,
                    fp.start_date,
                    fp.end_date,
                    fp.period_seq,
                    fp.period_code,
                    fy.start_date AS fy_start,
                    fy.end_date AS fy_end,
                    fy.tax_year
                   FROM (ledger.fiscal_periods fp
                     JOIN ledger.fiscal_years fy ON (((fy.tenant_id = fp.tenant_id) AND (fy.id = fp.fiscal_year_id))))
                  WHERE (fp.period_kind = 'REGULAR'::text)
                ), turn AS (
                 SELECT f.tenant_id,
                    f.vat_period_id AS period_id,
                    (sum(f.base_agorot))::bigint AS turnover
                   FROM (ledger.journal_vat_facts f
                     JOIN ledger.journal_entries je ON (((je.tenant_id = f.tenant_id) AND (je.id = f.journal_entry_id) AND (je.status = 'POSTED'::text))))
                  WHERE ((f.pcn874_tx_type = ANY (ARRAY['S'::bpchar, 'L'::bpchar, 'Y'::bpchar, 'I'::bpchar])) AND (NOT (EXISTS ( SELECT 1
                           FROM (ledger.journal_lines jl
                             JOIN ledger.gl_accounts ga ON (((ga.tenant_id = jl.tenant_id) AND (ga.id = jl.account_id))))
                          WHERE ((jl.tenant_id = je.tenant_id) AND (jl.journal_entry_id = je.id) AND (ga.system_role = 'ASSET_DISPOSAL_CLEARING'::text))))))
                  GROUP BY f.tenant_id, f.vat_period_id
                ), wht AS (
                 SELECT p.tenant_id,
                    p.period_id,
                    (sum(d.withholding_tax_agorot))::bigint AS offset_agorot
                   FROM (per p
                     JOIN ledger.documents d ON (((d.tenant_id = p.tenant_id) AND (d.doc_type = '400'::bpchar) AND (d.status = 'FINALIZED'::text) AND (d.customer_id IS NOT NULL) AND (NOT COALESCE(d.is_cancelled_1228, false)) AND ((d.doc_date >= p.start_date) AND (d.doc_date <= p.end_date)))))
                  GROUP BY p.tenant_id, p.period_id
                ), calc AS (
                 SELECT p.tenant_id,
                    p.period_id,
                    p.start_date,
                    p.end_date,
                    p.period_seq,
                    p.period_code,
                    p.fy_start,
                    p.fy_end,
                    p.tax_year,
                    r.advance_mode,
                    r.rate_bps,
                    r.fixed_amount_agorot,
                    COALESCE(t.turnover, (0)::bigint) AS turnover_net_agorot,
                    COALESCE(w.offset_agorot, (0)::bigint) AS customer_wht_offset_agorot
                   FROM (((per p
                     LEFT JOIN turn t ON (((t.tenant_id = p.tenant_id) AND (t.period_id = p.period_id))))
                     LEFT JOIN wht w ON (((w.tenant_id = p.tenant_id) AND (w.period_id = p.period_id))))
                     LEFT JOIN LATERAL ( SELECT x.advance_mode,
                            x.rate_bps,
                            x.fixed_amount_agorot
                           FROM ledger.tenant_tax_advance_rates x
                          WHERE ((x.tenant_id = p.tenant_id) AND (x.effective_from <= p.start_date) AND ((x.effective_to IS NULL) OR (x.effective_to >= p.start_date)))
                          ORDER BY x.effective_from DESC
                         LIMIT 1) r ON (true))
                  WHERE ((r.advance_mode IS NOT NULL) OR (t.turnover IS NOT NULL) OR (w.offset_agorot IS NOT NULL))
                )
         SELECT c.tenant_id,
            c.fy_start AS period_from,
            c.fy_end AS period_to,
            c.tax_year,
            c.period_seq,
            (c.period_code)::text AS period_code,
            c.start_date AS month_from,
            c.end_date AS month_to,
            c.advance_mode,
            c.rate_bps,
            c.turnover_net_agorot,
                CASE
                    WHEN (c.advance_mode = 'FIXED_AMOUNT'::text) THEN c.fixed_amount_agorot
                    WHEN (c.advance_mode = 'PERCENT_OF_TURNOVER'::text) THEN ledger.round_half_up_div(((c.turnover_net_agorot)::numeric * (c.rate_bps)::numeric), (10000)::numeric)
                    ELSE (0)::bigint
                END AS gross_advance_agorot,
            c.customer_wht_offset_agorot
           FROM calc c
        ), numbered AS (
         SELECT b.tenant_id,
            b.period_from,
            b.period_to,
            b.tax_year,
            b.period_seq,
            b.period_code,
            b.month_from,
            b.month_to,
            b.advance_mode,
            b.rate_bps,
            b.turnover_net_agorot,
            b.gross_advance_agorot,
            b.customer_wht_offset_agorot,
            row_number() OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to ORDER BY b.period_seq) AS h_rn,
            count(*) OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to) AS h_rt
           FROM (body b
             JOIN hdr h_1 ON ((h_1.h_tenant_id = b.tenant_id)))
        )
 SELECT n.tenant_id,
    'PREPAY'::text AS report_code,
    'פנקס מקדמות מס הכנסה'::text AS report_title_he,
    h.h_taxpayer_name AS taxpayer_name,
    h.h_taxpayer_vat_id AS taxpayer_vat_id,
    n.period_from,
    n.period_to,
    now() AS generated_at,
    (to_char((now() AT TIME ZONE 'Asia/Jerusalem'::text), 'DD/MM/YYYY HH24:MI'::text) || ' (Asia/Jerusalem)'::text) AS generated_at_il,
    ((((n.h_rn - 1) / 40) + 1))::integer AS page_no,
    ((((n.h_rt - 1) / 40) + 1))::integer AS pages_total,
    (n.h_rn)::integer AS row_no,
    (n.h_rt)::integer AS rows_total,
        CASE
            WHEN (n.h_rn = n.h_rt) THEN '*** סוף הפלט ***'::text
            ELSE NULL::text
        END AS end_of_output_marker,
    n.tax_year,
    n.period_seq,
    n.period_code,
    n.month_from,
    n.month_to,
    n.advance_mode,
    n.rate_bps,
    n.turnover_net_agorot,
    n.gross_advance_agorot,
    n.customer_wht_offset_agorot,
    (n.gross_advance_agorot - n.customer_wht_offset_agorot) AS advance_payable_agorot
   FROM (numbered n
     JOIN hdr h ON ((h.h_tenant_id = n.tenant_id)));

-- ---------------------------------------------------------------- report 7 view 2
CREATE OR REPLACE VIEW ledger.v_cpa_unbilled_deliveries WITH (security_invoker = true) AS
 WITH hdr AS (
         SELECT t.id AS h_tenant_id,
            (t.legal_name)::text AS h_taxpayer_name,
            (t.vat_id)::text AS h_taxpayer_vat_id
           FROM ledger.tenants t
          WHERE ledger.cpa_report_gate((CURRENT_USER)::text)
        ), body AS (
         SELECT u.tenant_id,
            CURRENT_DATE AS period_from,
            CURRENT_DATE AS period_to,
            (u.doc_no)::text AS doc_no,
            u.doc_date,
            u.line_no,
            u.delivered_qty_scaled4,
            u.billed_qty_scaled4,
            u.unbilled_qty_scaled4,
            u.unbilled_amount_agorot
           FROM ledger.v_unbilled_deliveries u
          WHERE (u.unbilled_qty_scaled4 <> (0)::numeric)
        ), numbered AS (
         SELECT b.tenant_id,
            b.period_from,
            b.period_to,
            b.doc_no,
            b.doc_date,
            b.line_no,
            b.delivered_qty_scaled4,
            b.billed_qty_scaled4,
            b.unbilled_qty_scaled4,
            b.unbilled_amount_agorot,
            row_number() OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to ORDER BY b.doc_date, b.doc_no, b.line_no) AS h_rn,
            count(*) OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to) AS h_rt
           FROM (body b
             JOIN hdr h_1 ON ((h_1.h_tenant_id = b.tenant_id)))
        )
 SELECT n.tenant_id,
    'UNBILLED'::text AS report_code,
    'תעודות משלוח שטרם חויבו (חיתוך סוף שנה)'::text AS report_title_he,
    h.h_taxpayer_name AS taxpayer_name,
    h.h_taxpayer_vat_id AS taxpayer_vat_id,
    n.period_from,
    n.period_to,
    now() AS generated_at,
    (to_char((now() AT TIME ZONE 'Asia/Jerusalem'::text), 'DD/MM/YYYY HH24:MI'::text) || ' (Asia/Jerusalem)'::text) AS generated_at_il,
    ((((n.h_rn - 1) / 40) + 1))::integer AS page_no,
    ((((n.h_rt - 1) / 40) + 1))::integer AS pages_total,
    (n.h_rn)::integer AS row_no,
    (n.h_rt)::integer AS rows_total,
        CASE
            WHEN (n.h_rn = n.h_rt) THEN '*** סוף הפלט ***'::text
            ELSE NULL::text
        END AS end_of_output_marker,
    n.doc_no,
    n.doc_date,
    n.line_no,
    n.delivered_qty_scaled4,
    n.billed_qty_scaled4,
    n.unbilled_qty_scaled4,
    n.unbilled_amount_agorot
   FROM (numbered n
     JOIN hdr h ON ((h.h_tenant_id = n.tenant_id)));

-- ---------------------------------------------------------------- report 7 view 3
CREATE OR REPLACE VIEW ledger.v_cpa_grni_unbilled_receipts WITH (security_invoker = true) AS
 WITH hdr AS (
         SELECT t.id AS h_tenant_id,
            (t.legal_name)::text AS h_taxpayer_name,
            (t.vat_id)::text AS h_taxpayer_vat_id
           FROM ledger.tenants t
          WHERE ledger.cpa_report_gate((CURRENT_USER)::text)
        ), body AS (
         SELECT u.tenant_id,
            CURRENT_DATE AS period_from,
            CURRENT_DATE AS period_to,
            (u.doc_type)::text AS doc_type,
            (u.doc_no)::text AS doc_no,
            u.doc_date,
            u.line_no,
            u.qty_scaled4,
            u.invoiced_qty_scaled4,
            (((u.qty_scaled4)::numeric - u.invoiced_qty_scaled4))::bigint AS unbilled_qty_scaled4,
            u.unbilled_value_agorot
           FROM ledger.v_grni_unbilled_receipts u
          WHERE (((u.qty_scaled4)::numeric - u.invoiced_qty_scaled4) <> (0)::numeric)
        ), numbered AS (
         SELECT b.tenant_id,
            b.period_from,
            b.period_to,
            b.doc_type,
            b.doc_no,
            b.doc_date,
            b.line_no,
            b.qty_scaled4,
            b.invoiced_qty_scaled4,
            b.unbilled_qty_scaled4,
            b.unbilled_value_agorot,
            row_number() OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to ORDER BY b.doc_date, b.doc_no, b.line_no) AS h_rn,
            count(*) OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to) AS h_rt
           FROM (body b
             JOIN hdr h_1 ON ((h_1.h_tenant_id = b.tenant_id)))
        )
 SELECT n.tenant_id,
    'GRNI'::text AS report_code,
    'קבלות טובין שטרם התקבלה עליהן חשבונית (חיתוך סוף שנה)'::text AS report_title_he,
    h.h_taxpayer_name AS taxpayer_name,
    h.h_taxpayer_vat_id AS taxpayer_vat_id,
    n.period_from,
    n.period_to,
    now() AS generated_at,
    (to_char((now() AT TIME ZONE 'Asia/Jerusalem'::text), 'DD/MM/YYYY HH24:MI'::text) || ' (Asia/Jerusalem)'::text) AS generated_at_il,
    ((((n.h_rn - 1) / 40) + 1))::integer AS page_no,
    ((((n.h_rt - 1) / 40) + 1))::integer AS pages_total,
    (n.h_rn)::integer AS row_no,
    (n.h_rt)::integer AS rows_total,
        CASE
            WHEN (n.h_rn = n.h_rt) THEN '*** סוף הפלט ***'::text
            ELSE NULL::text
        END AS end_of_output_marker,
    n.doc_type,
    n.doc_no,
    n.doc_date,
    n.line_no,
    n.qty_scaled4,
    n.invoiced_qty_scaled4,
    n.unbilled_qty_scaled4,
    n.unbilled_value_agorot
   FROM (numbered n
     JOIN hdr h ON ((h.h_tenant_id = n.tenant_id)));

-- ---------------------------------------------------------------- report 8 view 1
CREATE OR REPLACE VIEW ledger.v_open_format_m100 WITH (security_invoker = true) AS
 WITH hdr AS (
         SELECT t.id AS h_tenant_id,
            (t.legal_name)::text AS h_taxpayer_name,
            (t.vat_id)::text AS h_taxpayer_vat_id
           FROM ledger.tenants t
          WHERE ledger.cpa_report_gate((CURRENT_USER)::text)
        ), body AS (
         SELECT fp.tenant_id,
            fp.start_date AS period_from,
            fp.end_date AS period_to,
            (fp.period_code)::text AS period_code,
            (i.internal_sku)::text AS item_sku,
            (i.item_name)::text AS item_name,
            (w.warehouse_code)::text AS warehouse_code,
            (COALESCE(sum(m.qty_delta_scaled4) FILTER (WHERE (m.movement_date < fp.start_date)), (0)::numeric))::bigint AS opening_qty_scaled4,
            (COALESCE(sum(m.qty_delta_scaled4) FILTER (WHERE ((m.movement_date >= fp.start_date) AND (m.qty_delta_scaled4 > 0))), (0)::numeric))::bigint AS in_qty_scaled4,
            (COALESCE((- sum(m.qty_delta_scaled4) FILTER (WHERE ((m.movement_date >= fp.start_date) AND (m.qty_delta_scaled4 < 0)))), (0)::numeric))::bigint AS out_qty_scaled4,
            (sum(m.qty_delta_scaled4))::bigint AS closing_qty_scaled4,
            (COALESCE(sum(abs(m.total_cost_agorot)) FILTER (WHERE ((m.movement_date >= fp.start_date) AND (m.qty_delta_scaled4 > 0))), (0)::numeric))::bigint AS in_cost_agorot,
            (COALESCE(sum(abs(m.total_cost_agorot)) FILTER (WHERE ((m.movement_date >= fp.start_date) AND (m.qty_delta_scaled4 < 0))), (0)::numeric))::bigint AS out_cost_agorot,
            (count(*) FILTER (WHERE (m.movement_date >= fp.start_date)))::integer AS movements_in_period
           FROM (((ledger.fiscal_periods fp
             JOIN ledger.inventory_movements m ON (((m.tenant_id = fp.tenant_id) AND (m.movement_date <= fp.end_date))))
             JOIN ledger.items i ON (((i.tenant_id = m.tenant_id) AND (i.id = m.item_id))))
             JOIN ledger.warehouses w ON (((w.tenant_id = m.tenant_id) AND (w.id = m.warehouse_id))))
          WHERE (fp.period_kind = 'REGULAR'::text)
          GROUP BY fp.tenant_id, fp.id, i.id, w.id
        ), numbered AS (
         SELECT b.tenant_id,
            b.period_from,
            b.period_to,
            b.period_code,
            b.item_sku,
            b.item_name,
            b.warehouse_code,
            b.opening_qty_scaled4,
            b.in_qty_scaled4,
            b.out_qty_scaled4,
            b.closing_qty_scaled4,
            b.in_cost_agorot,
            b.out_cost_agorot,
            b.movements_in_period,
            row_number() OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to ORDER BY b.item_sku, b.warehouse_code) AS h_rn,
            count(*) OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to) AS h_rt
           FROM (body b
             JOIN hdr h_1 ON ((h_1.h_tenant_id = b.tenant_id)))
        )
 SELECT n.tenant_id,
    'M100'::text AS report_code,
    'ספר מלאי — ריכוז תנועות פריט (M100)'::text AS report_title_he,
    h.h_taxpayer_name AS taxpayer_name,
    h.h_taxpayer_vat_id AS taxpayer_vat_id,
    n.period_from,
    n.period_to,
    now() AS generated_at,
    (to_char((now() AT TIME ZONE 'Asia/Jerusalem'::text), 'DD/MM/YYYY HH24:MI'::text) || ' (Asia/Jerusalem)'::text) AS generated_at_il,
    ((((n.h_rn - 1) / 40) + 1))::integer AS page_no,
    ((((n.h_rt - 1) / 40) + 1))::integer AS pages_total,
    (n.h_rn)::integer AS row_no,
    (n.h_rt)::integer AS rows_total,
        CASE
            WHEN (n.h_rn = n.h_rt) THEN '*** סוף הפלט ***'::text
            ELSE NULL::text
        END AS end_of_output_marker,
    n.period_code,
    n.item_sku,
    n.item_name,
    n.warehouse_code,
    n.opening_qty_scaled4,
    n.in_qty_scaled4,
    n.out_qty_scaled4,
    n.closing_qty_scaled4,
    n.in_cost_agorot,
    n.out_cost_agorot,
    n.movements_in_period
   FROM (numbered n
     JOIN hdr h ON ((h.h_tenant_id = n.tenant_id)));

-- ---------------------------------------------------------------- report 9 view 1
CREATE OR REPLACE VIEW ledger.v_form_1342_fixed_assets WITH (security_invoker = true) AS
 WITH hdr AS (
         SELECT t.id AS h_tenant_id,
            (t.legal_name)::text AS h_taxpayer_name,
            (t.vat_id)::text AS h_taxpayer_vat_id
           FROM ledger.tenants t
          WHERE ledger.cpa_report_gate((CURRENT_USER)::text)
        ), body AS (
         SELECT fy.tenant_id,
            fy.start_date AS period_from,
            fy.end_date AS period_to,
            fy.tax_year,
            (fa.asset_no)::text AS asset_no,
            (fa.asset_name)::text AS asset_name,
            (ac.category_code)::text AS category_code,
            (ac.statutory_rate_code)::text AS statutory_rate_code,
            fa.acquisition_date,
            fa.in_service_date,
            fa.total_depreciable_cost_agorot AS cost_agorot,
            fa.annual_rate_bps,
            (((COALESCE(fa.opening_accumulated_depreciation_agorot, (0)::bigint))::numeric + COALESCE(sum(dl.depreciation_agorot) FILTER (WHERE (dl.period_to < fy.start_date)), (0)::numeric)))::bigint AS accum_opening_agorot,
            (COALESCE(sum(dl.depreciation_agorot) FILTER (WHERE (dl.period_from >= fy.start_date)), (0)::numeric))::bigint AS depreciation_year_agorot,
                CASE
                    WHEN ((fa.disposal_date >= fy.start_date) AND (fa.disposal_date <= fy.end_date)) THEN fa.disposal_date
                    ELSE NULL::date
                END AS disposal_date,
                CASE
                    WHEN ((fa.disposal_date >= fy.start_date) AND (fa.disposal_date <= fy.end_date)) THEN fa.disposal_proceeds_ex_vat_agorot
                    ELSE NULL::bigint
                END AS disposal_proceeds_agorot
           FROM (((ledger.fiscal_years fy
             JOIN ledger.fixed_assets fa ON (((fa.tenant_id = fy.tenant_id) AND (fa.status <> 'DRAFT'::text) AND (fa.acquisition_date <= fy.end_date) AND ((fa.disposal_date IS NULL) OR (fa.disposal_date >= fy.start_date)))))
             LEFT JOIN ledger.asset_categories ac ON (((ac.tenant_id = fa.tenant_id) AND (ac.id = fa.category_id))))
             LEFT JOIN (ledger.depreciation_lines dl
             JOIN ledger.depreciation_runs dr ON (((dr.tenant_id = dl.tenant_id) AND (dr.id = dl.depreciation_run_id) AND (dr.status = 'POSTED'::text)))) ON (((dl.tenant_id = fa.tenant_id) AND (dl.fixed_asset_id = fa.id) AND (dl.reversed_at IS NULL) AND (dl.period_to <= fy.end_date))))
          GROUP BY fy.tenant_id, fy.id, fa.id, ac.id
        ), numbered AS (
         SELECT b.tenant_id,
            b.period_from,
            b.period_to,
            b.tax_year,
            b.asset_no,
            b.asset_name,
            b.category_code,
            b.statutory_rate_code,
            b.acquisition_date,
            b.in_service_date,
            b.cost_agorot,
            b.annual_rate_bps,
            b.accum_opening_agorot,
            b.depreciation_year_agorot,
            b.disposal_date,
            b.disposal_proceeds_agorot,
            row_number() OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to ORDER BY b.asset_no) AS h_rn,
            count(*) OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to) AS h_rt
           FROM (body b
             JOIN hdr h_1 ON ((h_1.h_tenant_id = b.tenant_id)))
        )
 SELECT n.tenant_id,
    '1342'::text AS report_code,
    'טופס י"א — רכוש קבוע ופחת (1342)'::text AS report_title_he,
    h.h_taxpayer_name AS taxpayer_name,
    h.h_taxpayer_vat_id AS taxpayer_vat_id,
    n.period_from,
    n.period_to,
    now() AS generated_at,
    (to_char((now() AT TIME ZONE 'Asia/Jerusalem'::text), 'DD/MM/YYYY HH24:MI'::text) || ' (Asia/Jerusalem)'::text) AS generated_at_il,
    ((((n.h_rn - 1) / 40) + 1))::integer AS page_no,
    ((((n.h_rt - 1) / 40) + 1))::integer AS pages_total,
    (n.h_rn)::integer AS row_no,
    (n.h_rt)::integer AS rows_total,
        CASE
            WHEN (n.h_rn = n.h_rt) THEN '*** סוף הפלט ***'::text
            ELSE NULL::text
        END AS end_of_output_marker,
    n.tax_year,
    n.asset_no,
    n.asset_name,
    n.category_code,
    n.statutory_rate_code,
    n.acquisition_date,
    n.in_service_date,
    n.cost_agorot,
    n.annual_rate_bps,
    n.accum_opening_agorot,
    n.depreciation_year_agorot,
    (n.accum_opening_agorot + n.depreciation_year_agorot) AS accum_closing_agorot,
    n.disposal_date,
    n.disposal_proceeds_agorot,
    ((n.cost_agorot - n.accum_opening_agorot) - n.depreciation_year_agorot) AS nbv_closing_agorot
   FROM (numbered n
     JOIN hdr h ON ((h.h_tenant_id = n.tenant_id)));

-- ---------------------------------------------------------------- report 9 view 2
CREATE OR REPLACE VIEW ledger.v_cpa_cashflow_actuals WITH (security_invoker = true) AS
 WITH hdr AS (
         SELECT t.id AS h_tenant_id,
            (t.legal_name)::text AS h_taxpayer_name,
            (t.vat_id)::text AS h_taxpayer_vat_id
           FROM ledger.tenants t
          WHERE ledger.cpa_report_gate((CURRENT_USER)::text)
        ), body AS (
         SELECT a.tenant_id,
            (date_trunc('month'::text, (a.cash_date)::timestamp with time zone))::date AS period_from,
            ((date_trunc('month'::text, (a.cash_date)::timestamp with time zone) + '1 mon -1 days'::interval))::date AS period_to,
            a.cash_date,
            (a.currency_code)::text AS currency_code,
            a.cashflow_category_id,
            a.tx_count,
            a.net_minor,
            a.net_base_agorot
           FROM ledger.v_cashflow_actuals a
        ), numbered AS (
         SELECT b.tenant_id,
            b.period_from,
            b.period_to,
            b.cash_date,
            b.currency_code,
            b.cashflow_category_id,
            b.tx_count,
            b.net_minor,
            b.net_base_agorot,
            row_number() OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to ORDER BY b.cash_date, b.currency_code, b.cashflow_category_id) AS h_rn,
            count(*) OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to) AS h_rt
           FROM (body b
             JOIN hdr h_1 ON ((h_1.h_tenant_id = b.tenant_id)))
        )
 SELECT n.tenant_id,
    'CASHFLOW'::text AS report_code,
    'תזרים מזומנים בפועל'::text AS report_title_he,
    h.h_taxpayer_name AS taxpayer_name,
    h.h_taxpayer_vat_id AS taxpayer_vat_id,
    n.period_from,
    n.period_to,
    now() AS generated_at,
    (to_char((now() AT TIME ZONE 'Asia/Jerusalem'::text), 'DD/MM/YYYY HH24:MI'::text) || ' (Asia/Jerusalem)'::text) AS generated_at_il,
    ((((n.h_rn - 1) / 40) + 1))::integer AS page_no,
    ((((n.h_rt - 1) / 40) + 1))::integer AS pages_total,
    (n.h_rn)::integer AS row_no,
    (n.h_rt)::integer AS rows_total,
        CASE
            WHEN (n.h_rn = n.h_rt) THEN '*** סוף הפלט ***'::text
            ELSE NULL::text
        END AS end_of_output_marker,
    n.cash_date,
    n.currency_code,
    n.cashflow_category_id,
    n.tx_count,
    n.net_minor,
    n.net_base_agorot
   FROM (numbered n
     JOIN hdr h ON ((h.h_tenant_id = n.tenant_id)));

-- the replace changed the literal only, and kept security_invoker, the owner and the grants; no object holds the old text
DO $$
DECLARE
  r record;
  v_left text;
  v_expected text;
BEGIN
  FOR r IN SELECT b.relname, b.expected_def, pg_get_viewdef(c.oid) AS live_def, b.relacl, c.relacl::text AS live_acl,
                  b.reloptions, c.reloptions AS live_options, b.relowner, c.relowner AS live_owner,
                  has_table_privilege('public', c.oid, 'SELECT') AS pub
             FROM bh33_views_before b JOIN pg_class c ON c.oid = b.oid LOOP
    -- the expected text through the same parse and deparse as the replaced view (a temporary view of this migration)
    EXECUTE 'CREATE TEMP VIEW bh33_expected AS ' || rtrim(r.expected_def, E'; \n');
    v_expected := pg_get_viewdef('pg_temp.bh33_expected'::regclass);
    EXECUTE 'DROP VIEW pg_temp.bh33_expected';
    IF r.live_def IS DISTINCT FROM v_expected THEN
      RAISE EXCEPTION '0660: % differs from its live definition in more than the end marker', r.relname;
    END IF;
    IF r.live_acl IS DISTINCT FROM r.relacl OR r.live_options IS DISTINCT FROM r.reloptions OR r.live_owner <> r.relowner
       OR NOT ('security_invoker=true' = ANY (r.live_options)) OR pg_get_userbyid(r.live_owner) <> 'il_erp_owner' OR r.pub THEN
      RAISE EXCEPTION '0660: % lost security_invoker, its owner or its grants', r.relname;
    END IF;
  END LOOP;
  SELECT string_agg(x, ', ') INTO v_left FROM (
    SELECT schemaname || '.' || viewname AS x FROM pg_views WHERE strpos(definition, 'סוף פלט') > 0
    UNION ALL SELECT schemaname || '.' || matviewname FROM pg_matviews WHERE strpos(definition, 'סוף פלט') > 0
    UNION ALL SELECT p.oid::regprocedure::text FROM pg_proc p WHERE strpos(p.prosrc, 'סוף פלט') > 0) s;
  IF v_left IS NOT NULL THEN
    RAISE EXCEPTION '0660: still holds the old end marker: %', v_left;
  END IF;
END
$$;
