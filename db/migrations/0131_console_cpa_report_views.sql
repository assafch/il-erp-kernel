-- ============================================================================
-- 0131 — Layer 5 console lane: the 9 certified CPA reports of spec 05 §6 as views
--
-- Every view is WITH (security_invoker = true) and carries the same Annex E(a) header (research/02-tax-regulations/
-- 01-bookkeeping-directives-s36-appE.md §3.3) on every row, followed by the report's own columns:
--   1 taxpayer      taxpayer_name, taxpayer_vat_id                         (ledger.tenants)
--   2 period        period_from, period_to                                 (fiscal period / fiscal year / "as of" date)
--   3 nature        report_code, report_title_he
--   4 produced at   generated_at (timestamptz), generated_at_il (Asia/Jerusalem text)
--   5 page number   page_no / pages_total (40 rows per page), row_no / rows_total
--   6 end marker    end_of_output_marker = '*** סוף פלט ***' on the LAST row of each (tenant, period_from, period_to)
--                   output only (spec 05 §4 / §6: on the last page only); NULL on every other row.
-- Row numbering, paging and the marker are partitioned by (tenant_id, period_from, period_to): a reader must select
-- whole partitions (filter on those keys only) for the marker to land on the last printed row.
-- Access: each view joins the tenant header through ledger.cpa_report_gate(current_user) (0130), so a CPA without an
-- active cpa_engagements row with scope REPORTS, or the CPA role outside an authenticated request, gets zero rows.
-- Only POSTED journal entries and FINALIZED documents are read: drafts never reach a certified report.
--
-- Views (primary view per report first):
--   #1 v_trial_balance                     #2 v_account_ledger_report          #3 v_form_6111_report
--   #4 v_pcn874_workpaper                  #5 v_wht_856_summary
--   #6 v_ar_ap_aging, v_bank_unreconciled_gl_lines, v_cpa_customer_obligo (wraps v_customer_obligo)
--   #7 v_prepaybook_advances, v_cpa_unbilled_deliveries, v_cpa_grni_unbilled_receipts (wrap the Ring 4 views)
--   #8 v_open_format_m100                  #9 v_form_1342_fixed_assets, v_cpa_cashflow_actuals (wraps v_cashflow_actuals)
-- Existing views (v_customer_obligo, v_cashflow_actuals, v_open_items, v_unbilled_deliveries, v_grni_unbilled_receipts)
-- are read, never replaced. ledger.cpa_report_catalog (0132) lists the 13 views per report.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- migration-local generator (pg_temp: gone at the end of the session, never part of the schema)
CREATE FUNCTION pg_temp.mk_cpa_view(p_name text, p_code text, p_title text, p_body text, p_order text, p_cols text)
RETURNS void
LANGUAGE plpgsql
AS $f$
BEGIN
  EXECUTE format($v$
CREATE VIEW ledger.%I WITH (security_invoker = true) AS
WITH hdr AS (
  SELECT t.id AS h_tenant_id, t.legal_name::text AS h_taxpayer_name, t.vat_id::text AS h_taxpayer_vat_id
    FROM ledger.tenants t
   WHERE ledger.cpa_report_gate(current_user::text)
), body AS (
%s
), numbered AS (
  SELECT b.*,
         row_number() OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to ORDER BY %s) AS h_rn,
         count(*)     OVER (PARTITION BY b.tenant_id, b.period_from, b.period_to) AS h_rt
    FROM body b
    JOIN hdr h ON h.h_tenant_id = b.tenant_id
)
SELECT n.tenant_id,
       %L::text AS report_code,
       %L::text AS report_title_he,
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
       %s
  FROM numbered n
  JOIN hdr h ON h.h_tenant_id = n.tenant_id
$v$, p_name, p_body, p_order, p_code, p_title, p_cols);
  EXECUTE format('ALTER VIEW ledger.%I OWNER TO il_erp_owner', p_name);
  EXECUTE format('REVOKE ALL ON ledger.%I FROM PUBLIC', p_name);
END;
$f$;

-- ---------------------------------------------------------------- #1 trial balance (2.6 א', B110 codes)
-- One output per fiscal period (OPENING 0, REGULAR 1-12, ADJUSTMENT 13, CLOSING 14): opening = earlier periods of the
-- same fiscal year, movement = this period, closing = opening + movement. Choosing period 13 vs 14 is the
-- "include year-end closing" switch (p_include_closing).
SELECT pg_temp.mk_cpa_view('v_trial_balance', 'TB', 'מאזן בוחן', $b$
  SELECT fp.tenant_id, fp.start_date AS period_from, fp.end_date AS period_to,
         fp.period_code::text AS period_code, fp.period_kind, fp.period_seq, fy.tax_year,
         ga.id AS account_id, ga.account_no::text AS account_no, ga.account_name::text AS account_name, ga.account_class,
         ga.trial_balance_code::text AS trial_balance_code, ga.trial_balance_desc::text AS trial_balance_desc,
         COALESCE(sum(s.signed) FILTER (WHERE p.period_seq < fp.period_seq), 0)::bigint                AS opening_signed_agorot,
         COALESCE(sum(s.amt) FILTER (WHERE p.id = fp.id AND s.side = 'DEBIT'), 0)::bigint               AS period_debit_agorot,
         COALESCE(sum(s.amt) FILTER (WHERE p.id = fp.id AND s.side = 'CREDIT'), 0)::bigint              AS period_credit_agorot,
         COALESCE(sum(s.signed), 0)::bigint                                                             AS closing_signed_agorot
    FROM ledger.fiscal_periods fp
    JOIN ledger.fiscal_years fy  ON fy.tenant_id = fp.tenant_id AND fy.id = fp.fiscal_year_id
    JOIN ledger.fiscal_periods p ON p.tenant_id = fp.tenant_id AND p.fiscal_year_id = fp.fiscal_year_id
                                AND p.period_seq <= fp.period_seq
    JOIN ledger.journal_entries je ON je.tenant_id = p.tenant_id AND je.fiscal_period_id = p.id AND je.status = 'POSTED'
    JOIN LATERAL (
      SELECT jl.account_id, jl.side, jl.base_amount_agorot AS amt,
             CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END AS signed
        FROM ledger.journal_lines jl
       WHERE jl.tenant_id = je.tenant_id AND jl.journal_entry_id = je.id) s ON true
    JOIN ledger.gl_accounts ga ON ga.tenant_id = fp.tenant_id AND ga.id = s.account_id
   GROUP BY fp.tenant_id, fp.id, fy.tax_year, ga.id
$b$, 'b.account_no, b.account_id',
$c$ n.period_code, n.period_kind, n.period_seq, n.tax_year, n.account_id, n.account_no, n.account_name, n.account_class,
    n.trial_balance_code, n.trial_balance_desc, n.opening_signed_agorot, n.period_debit_agorot, n.period_credit_agorot,
    n.closing_signed_agorot $c$);

-- ---------------------------------------------------------------- #2 account ledger (כרטסת) in chronological order
-- 5 dates (posting, document, entry value, line value, system), INTERNAL (1371) / EXTERNAL (1372) reconciliation
-- references, dimensions, FX amount and rate. Opening = earlier periods of the same fiscal year.
SELECT pg_temp.mk_cpa_view('v_account_ledger_report', 'GL', 'כרטסת הנהלת חשבונות', $b$
  WITH lines AS (
    SELECT fp.tenant_id, fp.id AS fp_id, fp.start_date, fp.end_date, fp.period_code, fp.fiscal_year_id, fp.period_seq,
           ga.id AS account_id, ga.account_no, ga.account_name, je.id AS je_id, je.entry_no, je.batch_no, je.entry_mode,
           je.posting_date, je.doc_date, je.value_date AS entry_value_date, je.system_created_at, je.ref_1, je.ref_2,
           je.description, jl.id AS jl_id, jl.line_no, jl.side, jl.base_amount_agorot, jl.line_value_date, jl.line_memo,
           jl.counter_account_id, jl.legacy_recon1, jl.legacy_recon2, jl.fx_currency_code, jl.fx_amount_minor,
           jl.fx_rate_micros,
           CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END AS signed
      FROM ledger.fiscal_periods fp
      JOIN ledger.journal_entries je ON je.tenant_id = fp.tenant_id AND je.fiscal_period_id = fp.id AND je.status = 'POSTED'
      JOIN ledger.journal_lines jl  ON jl.tenant_id = je.tenant_id AND jl.journal_entry_id = je.id
      JOIN ledger.gl_accounts ga    ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
  ), opening AS (
    SELECT fp.id AS fp_id, jl.account_id,
           sum(CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END)::bigint AS opening
      FROM ledger.fiscal_periods fp
      JOIN ledger.fiscal_periods p   ON p.tenant_id = fp.tenant_id AND p.fiscal_year_id = fp.fiscal_year_id
                                    AND p.period_seq < fp.period_seq
      JOIN ledger.journal_entries je ON je.tenant_id = p.tenant_id AND je.fiscal_period_id = p.id AND je.status = 'POSTED'
      JOIN ledger.journal_lines jl  ON jl.tenant_id = je.tenant_id AND jl.journal_entry_id = je.id
     GROUP BY fp.id, jl.account_id
  )
  SELECT l.tenant_id, l.start_date AS period_from, l.end_date AS period_to, l.period_code::text AS period_code,
         l.account_id, l.account_no::text AS account_no, l.account_name::text AS account_name,
         l.entry_no, l.line_no, l.batch_no, l.entry_mode,
         l.posting_date, l.doc_date, l.entry_value_date, l.line_value_date, l.system_created_at,
         l.ref_1::text AS ref_1, l.ref_2::text AS ref_2,
         COALESCE(NULLIF(l.line_memo::text, ''), l.description::text) AS details,
         ca.account_no::text AS counter_account_no,
         COALESCE(rc.internal_nos, l.legacy_recon1::text) AS recon_internal_1371,
         COALESCE(rc.external_nos, l.legacy_recon2::text) AS recon_external_1372,
         dm.dimensions_text,
         l.side,
         CASE WHEN l.side = 'DEBIT'  THEN l.base_amount_agorot END AS debit_agorot,
         CASE WHEN l.side = 'CREDIT' THEN l.base_amount_agorot END AS credit_agorot,
         l.fx_currency_code::text AS fx_currency_code, l.fx_amount_minor, l.fx_rate_micros,
         COALESCE(o.opening, 0)::bigint AS account_opening_signed_agorot,
         (COALESCE(o.opening, 0) + sum(l.signed) OVER (PARTITION BY l.fp_id, l.account_id
                                                       ORDER BY l.posting_date, l.entry_no, l.line_no
                                                       ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW))::bigint
           AS running_balance_agorot
    FROM lines l
    LEFT JOIN opening o ON o.fp_id = l.fp_id AND o.account_id = l.account_id
    LEFT JOIN ledger.gl_accounts ca ON ca.tenant_id = l.tenant_id AND ca.id = l.counter_account_id
    LEFT JOIN LATERAL (
      SELECT string_agg(r.recon_no::text, ',' ORDER BY r.recon_no) FILTER (WHERE r.recon_layer = 'INTERNAL')  AS internal_nos,
             string_agg(r.recon_no::text, ',' ORDER BY r.recon_no) FILTER (WHERE r.recon_layer <> 'INTERNAL') AS external_nos
        FROM ledger.reconciliation_lines rl
        JOIN ledger.reconciliations r ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id AND r.status = 'ACTIVE'
       WHERE rl.tenant_id = l.tenant_id AND rl.journal_line_id = l.jl_id) rc ON true
    LEFT JOIN LATERAL (
      SELECT string_agg(dv.value_code::text, ',' ORDER BY dv.value_code) AS dimensions_text
        FROM ledger.journal_line_dimensions jd
        JOIN ledger.dimension_values dv ON dv.tenant_id = jd.tenant_id AND dv.id = jd.dimension_value_id
       WHERE jd.tenant_id = l.tenant_id AND jd.journal_line_id = l.jl_id) dm ON true
$b$, 'b.account_no, b.account_id, b.posting_date, b.entry_no, b.line_no',
$c$ n.period_code, n.account_id, n.account_no, n.account_name, n.entry_no, n.line_no, n.batch_no, n.entry_mode,
    n.posting_date, n.doc_date, n.entry_value_date, n.line_value_date, n.system_created_at, n.ref_1, n.ref_2, n.details,
    n.counter_account_no, n.recon_internal_1371, n.recon_external_1372, n.dimensions_text, n.side, n.debit_agorot,
    n.credit_agorot, n.fx_currency_code, n.fx_amount_minor, n.fx_rate_micros, n.account_opening_signed_agorot,
    n.running_balance_agorot $c$);

-- ---------------------------------------------------------------- #3 Form 6111 (P&L, balance sheet, tax adjustment)
-- Balance-sheet accounts: cumulative balance up to the fiscal year end (closing period excluded). P&L accounts: the
-- fiscal year's movement (closing period excluded). Debit balances map to COALESCE(form_6111_code_debit,
-- form_6111_code); credit balances to COALESCE(form_6111_code_credit, form_6111_code). A BANK account in credit
-- (overdraft) must carry form_6111_code_credit. Accounts that resolve to no code are rows with
-- mapping_status = 'FORM_6111_UNMAPPED_ACCOUNT' (the API answers 422 on them). TAX_ADJUSTMENT codes are always listed.
SELECT pg_temp.mk_cpa_view('v_form_6111_report', '6111', 'דוח התאמה למס במבנה טופס 6111', $b$
  WITH bal AS (
    SELECT fy.tenant_id, fy.id AS fy_id, fy.start_date, fy.end_date, fy.tax_year,
           ga.id AS account_id, ga.account_no, ga.account_class, ga.subledger_kind,
           ga.form_6111_code, ga.form_6111_code_debit, ga.form_6111_code_credit,
           sum(CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END)::bigint AS bal
      FROM ledger.fiscal_years fy
      JOIN ledger.journal_entries je ON je.tenant_id = fy.tenant_id AND je.status = 'POSTED' AND je.posting_date <= fy.end_date
      JOIN ledger.fiscal_periods p   ON p.tenant_id = je.tenant_id AND p.id = je.fiscal_period_id
                                    AND NOT (p.fiscal_year_id = fy.id AND p.period_kind = 'CLOSING')
      JOIN ledger.journal_lines jl  ON jl.tenant_id = je.tenant_id AND jl.journal_entry_id = je.id
      JOIN ledger.gl_accounts ga    ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
     WHERE ga.account_class IN ('ASSET','LIABILITY','EQUITY') OR p.fiscal_year_id = fy.id
     GROUP BY fy.tenant_id, fy.id, ga.id
  ), mapped AS (
    SELECT b.*,
           CASE
             WHEN b.bal < 0 AND b.subledger_kind = 'BANK' THEN b.form_6111_code_credit
             WHEN b.bal < 0 THEN COALESCE(b.form_6111_code_credit, b.form_6111_code)
             ELSE COALESCE(b.form_6111_code_debit, b.form_6111_code)
           END AS code
      FROM bal b
     WHERE b.bal <> 0
  ), agg AS (
    SELECT m.tenant_id, m.fy_id, m.start_date, m.end_date, m.tax_year, m.code,
           sum(m.bal)::bigint AS amount_signed_agorot, count(*)::integer AS accounts_count,
           string_agg(m.account_no::text, ',' ORDER BY m.account_no) AS account_nos
      FROM mapped m
     GROUP BY m.tenant_id, m.fy_id, m.start_date, m.end_date, m.tax_year, m.code
  ), rows_ AS (
    SELECT a.tenant_id, a.fy_id, a.start_date, a.end_date, a.tax_year, a.code, a.amount_signed_agorot, a.accounts_count,
           a.account_nos
      FROM agg a
    UNION ALL
    SELECT fy.tenant_id, fy.id, fy.start_date, fy.end_date, fy.tax_year, c.code, 0::bigint, 0, NULL
      FROM ledger.fiscal_years fy
      CROSS JOIN ledger.form_6111_codes c
     WHERE c.statement_section = 'TAX_ADJUSTMENT'
       AND EXISTS (SELECT 1 FROM agg x WHERE x.tenant_id = fy.tenant_id AND x.fy_id = fy.id)
       AND NOT EXISTS (SELECT 1 FROM agg x WHERE x.tenant_id = fy.tenant_id AND x.fy_id = fy.id AND x.code = c.code)
  ), sec AS (
    SELECT r.*, COALESCE(c.statement_section, 'UNMAPPED') AS statement_section, c.description_he,
           CASE COALESCE(c.statement_section, 'UNMAPPED')
             WHEN 'PNL_REVENUE' THEN 1 WHEN 'PNL_COGS' THEN 2 WHEN 'PNL_EXPENSE' THEN 3 WHEN 'PNL_FINANCE' THEN 4
             WHEN 'TAX_ADJUSTMENT' THEN 5 WHEN 'BALANCE_SHEET_ASSET' THEN 6 WHEN 'BALANCE_SHEET_LIAB_EQUITY' THEN 7
             ELSE 8 END AS section_order
      FROM rows_ r
      LEFT JOIN ledger.form_6111_codes c ON c.code = r.code
  )
  SELECT s.tenant_id, s.start_date AS period_from, s.end_date AS period_to, s.tax_year, s.section_order,
         s.statement_section, s.code::text AS form_6111_code, s.description_he,
         CASE WHEN s.code IS NULL THEN 'FORM_6111_UNMAPPED_ACCOUNT' ELSE 'MAPPED' END AS mapping_status,
         s.amount_signed_agorot, s.accounts_count, s.account_nos,
         (sum(s.amount_signed_agorot) FILTER (WHERE s.statement_section = 'BALANCE_SHEET_ASSET')
            OVER (PARTITION BY s.tenant_id, s.fy_id))::bigint AS assets_total_agorot,
         (-sum(s.amount_signed_agorot) FILTER (WHERE s.statement_section = 'BALANCE_SHEET_LIAB_EQUITY')
            OVER (PARTITION BY s.tenant_id, s.fy_id))::bigint AS liab_equity_total_agorot,
         (-sum(s.amount_signed_agorot) FILTER (WHERE s.statement_section LIKE 'PNL\_%')
            OVER (PARTITION BY s.tenant_id, s.fy_id))::bigint AS pnl_profit_agorot,
         (count(*) FILTER (WHERE s.code IS NULL) OVER (PARTITION BY s.tenant_id, s.fy_id))::integer AS unmapped_rows,
         (COALESCE(sum(s.amount_signed_agorot) FILTER (WHERE s.statement_section IN ('BALANCE_SHEET_ASSET','BALANCE_SHEET_LIAB_EQUITY'))
                     OVER (PARTITION BY s.tenant_id, s.fy_id), 0)
          + COALESCE(sum(s.amount_signed_agorot) FILTER (WHERE s.statement_section LIKE 'PNL\_%')
                     OVER (PARTITION BY s.tenant_id, s.fy_id), 0))::bigint AS balance_diff_agorot
    FROM sec s
$b$, 'b.section_order, b.form_6111_code NULLS LAST',
$c$ n.tax_year, n.statement_section, n.form_6111_code, n.description_he, n.mapping_status, n.amount_signed_agorot,
    n.accounts_count, n.account_nos, COALESCE(n.assets_total_agorot, 0) AS assets_total_agorot,
    COALESCE(n.liab_equity_total_agorot, 0) AS liab_equity_total_agorot, COALESCE(n.pnl_profit_agorot, 0) AS pnl_profit_agorot,
    n.unmapped_rows, n.balance_diff_agorot, (n.balance_diff_agorot = 0) AS is_balanced $c$);

-- ---------------------------------------------------------------- #4 PCN874 VAT workpaper
-- One output per VAT period: the 11 transaction codes (input codes split OTHER / EQUIPMENT, K only OTHER), each with
-- document count, base and VAT, plus the period's hard 0.00 gate against the GL VAT accounts
-- (gl_gate_status = 'PCN874_GL_MISMATCH' when either difference is not zero).
SELECT pg_temp.mk_cpa_view('v_pcn874_workpaper', 'PCN874', 'גיליון עבודה מע"מ מפורט (PCN874)', $b$
  WITH codes(code, cat, ord, direction) AS (
    VALUES ('S', NULL::text, 1, 'OUTPUT'), ('L', NULL, 2, 'OUTPUT'), ('M', NULL, 3, 'OUTPUT'), ('Y', NULL, 4, 'OUTPUT'),
           ('I', NULL, 5, 'OUTPUT'), ('T', 'OTHER', 6, 'INPUT'), ('T', 'EQUIPMENT', 7, 'INPUT'), ('K', 'OTHER', 8, 'INPUT'),
           ('R', 'OTHER', 9, 'INPUT'), ('R', 'EQUIPMENT', 10, 'INPUT'), ('P', 'OTHER', 11, 'INPUT'),
           ('P', 'EQUIPMENT', 12, 'INPUT'), ('H', 'OTHER', 13, 'INPUT'), ('H', 'EQUIPMENT', 14, 'INPUT'),
           ('C', 'OTHER', 15, 'INPUT'), ('C', 'EQUIPMENT', 16, 'INPUT')
  ), facts AS (
    SELECT f.tenant_id, f.vat_period_id, f.pcn874_tx_type::text AS code, f.input_category AS cat,
           sum(f.doc_count)::bigint AS doc_count, sum(f.base_agorot)::bigint AS base_agorot,
           sum(f.vat_total_agorot)::bigint AS vat_total_agorot, sum(f.vat_deductible_agorot)::bigint AS vat_deductible_agorot,
           sum(f.vat_non_deductible_agorot)::bigint AS vat_non_deductible_agorot
      FROM ledger.journal_vat_facts f
      JOIN ledger.journal_entries je ON je.tenant_id = f.tenant_id AND je.id = f.journal_entry_id AND je.status = 'POSTED'
     GROUP BY f.tenant_id, f.vat_period_id, f.pcn874_tx_type, f.input_category
  ), gl AS (
    SELECT je.tenant_id, je.fiscal_period_id AS period_id,
           COALESCE(-sum(CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END)
                     FILTER (WHERE ga.system_role = 'VAT_OUTPUT'), 0)::bigint AS gl_output_vat_agorot,
           COALESCE(sum(CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END)
                     FILTER (WHERE ga.system_role LIKE 'VAT\_INPUT\_%'), 0)::bigint AS gl_input_vat_agorot
      FROM ledger.journal_entries je
      JOIN ledger.journal_lines jl ON jl.tenant_id = je.tenant_id AND jl.journal_entry_id = je.id
      JOIN ledger.gl_accounts ga   ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
     WHERE je.status = 'POSTED' AND (ga.system_role = 'VAT_OUTPUT' OR ga.system_role LIKE 'VAT\_INPUT\_%')
     GROUP BY je.tenant_id, je.fiscal_period_id
  ), periods AS (
    SELECT tenant_id, vat_period_id AS period_id FROM facts
    UNION
    SELECT tenant_id, period_id FROM gl
  ), totals AS (
    SELECT pr.tenant_id, pr.period_id,
           COALESCE((SELECT sum(x.vat_total_agorot) FROM facts x
                      WHERE x.tenant_id = pr.tenant_id AND x.vat_period_id = pr.period_id
                        AND x.code IN ('S','L','M','Y','I')), 0)::bigint AS facts_output_vat_agorot,
           COALESCE((SELECT sum(x.vat_deductible_agorot) FROM facts x
                      WHERE x.tenant_id = pr.tenant_id AND x.vat_period_id = pr.period_id
                        AND x.code NOT IN ('S','L','M','Y','I')), 0)::bigint AS facts_input_deductible_agorot,
           COALESCE(g.gl_output_vat_agorot, 0) AS gl_output_vat_agorot,
           COALESCE(g.gl_input_vat_agorot, 0)  AS gl_input_vat_agorot
      FROM periods pr
      LEFT JOIN gl g ON g.tenant_id = pr.tenant_id AND g.period_id = pr.period_id
  )
  SELECT fp.tenant_id, fp.start_date AS period_from, fp.end_date AS period_to, fp.vat_report_period::text AS vat_report_period,
         c.ord AS code_order, c.code AS pcn874_tx_type, c.cat AS input_category, c.direction,
         COALESCE(f.doc_count, 0)::bigint AS doc_count, COALESCE(f.base_agorot, 0)::bigint AS base_agorot,
         COALESCE(f.vat_total_agorot, 0)::bigint AS vat_total_agorot,
         COALESCE(f.vat_deductible_agorot, 0)::bigint AS vat_deductible_agorot,
         COALESCE(f.vat_non_deductible_agorot, 0)::bigint AS vat_non_deductible_agorot,
         t.facts_output_vat_agorot, t.gl_output_vat_agorot,
         (t.facts_output_vat_agorot - t.gl_output_vat_agorot)::bigint AS output_gl_diff_agorot,
         t.facts_input_deductible_agorot, t.gl_input_vat_agorot,
         (t.facts_input_deductible_agorot - t.gl_input_vat_agorot)::bigint AS input_gl_diff_agorot,
         CASE WHEN t.facts_output_vat_agorot = t.gl_output_vat_agorot AND t.facts_input_deductible_agorot = t.gl_input_vat_agorot
              THEN 'OK' ELSE 'PCN874_GL_MISMATCH' END AS gl_gate_status
    FROM totals t
    JOIN ledger.fiscal_periods fp ON fp.tenant_id = t.tenant_id AND fp.id = t.period_id
    CROSS JOIN codes c
    LEFT JOIN facts f ON f.tenant_id = t.tenant_id AND f.vat_period_id = t.period_id AND f.code = c.code
                     AND f.cat IS NOT DISTINCT FROM c.cat
$b$, 'b.code_order',
$c$ n.vat_report_period, n.pcn874_tx_type, n.input_category, n.direction, n.doc_count, n.base_agorot, n.vat_total_agorot,
    n.vat_deductible_agorot, n.vat_non_deductible_agorot, n.facts_output_vat_agorot, n.gl_output_vat_agorot,
    n.output_gl_diff_agorot, n.facts_input_deductible_agorot, n.gl_input_vat_agorot, n.input_gl_diff_agorot,
    n.gl_gate_status $c$);

-- ---------------------------------------------------------------- #5 withholding at source to suppliers (856 summary)
-- Per tax year x supplier x deduction type (07 and 08 stay separate rows), surtax shown apart. Supplier withholding only:
-- payroll 102 lives in form102_filings and never reaches this ledger.
SELECT pg_temp.mk_cpa_view('v_wht_856_summary', 'WHT856', 'ריכוז ניכוי במקור לספקים (856)', $b$
  SELECT w.tenant_id, make_date(w.tax_year, 1, 1) AS period_from, make_date(w.tax_year, 12, 31) AS period_to,
         w.tax_year, s.vat_id::text AS supplier_vat_id, s.legal_name::text AS supplier_name,
         w.deduction_type_code::text AS deduction_type_code, w.system1000_section_no,
         count(*)::integer AS payments_count, count(DISTINCT w.tax_month)::integer AS months_with_payments,
         sum(w.gross_payment_inc_vat_agorot)::bigint AS gross_payment_agorot,
         sum(w.net_payment_ex_vat_agorot)::bigint AS net_payment_ex_vat_agorot,
         sum(w.tax_withheld_agorot)::bigint AS tax_withheld_agorot,
         sum(COALESCE(w.surtax_all_sources_agorot, 0) + COALESCE(w.surtax_capital_agorot, 0))::bigint AS surtax_agorot
    FROM ledger.withholding_tax_ledger w
    JOIN ledger.suppliers s ON s.tenant_id = w.tenant_id AND s.id = w.supplier_id
   GROUP BY w.tenant_id, w.tax_year, s.id, w.deduction_type_code, w.system1000_section_no
$b$, 'b.supplier_vat_id, b.deduction_type_code, b.system1000_section_no',
$c$ n.tax_year, n.supplier_vat_id, n.supplier_name, n.deduction_type_code, n.system1000_section_no, n.payments_count,
    n.months_with_payments, n.gross_payment_agorot, n.net_payment_ex_vat_agorot, n.tax_withheld_agorot,
    n.surtax_agorot $c$);

-- ---------------------------------------------------------------- #6 aging, obligo, bank lines not matched to a statement
SELECT pg_temp.mk_cpa_view('v_ar_ap_aging', 'AGING', 'גיול חובות לקוחות וספקים', $b$
  SELECT o.tenant_id, current_date AS period_from, current_date AS period_to,
         CASE ga.subledger_kind WHEN 'CUSTOMER' THEN 'AR' ELSE 'AP' END AS ledger_side,
         ga.account_no::text AS account_no, ga.account_name::text AS account_name,
         count(*)::integer AS open_items,
         COALESCE(sum(o.open_signed_agorot) FILTER (WHERE current_date - COALESCE(o.value_date, o.posting_date) <= 30), 0)::bigint AS age_0_30_agorot,
         COALESCE(sum(o.open_signed_agorot) FILTER (WHERE current_date - COALESCE(o.value_date, o.posting_date) BETWEEN 31 AND 60), 0)::bigint AS age_31_60_agorot,
         COALESCE(sum(o.open_signed_agorot) FILTER (WHERE current_date - COALESCE(o.value_date, o.posting_date) BETWEEN 61 AND 90), 0)::bigint AS age_61_90_agorot,
         COALESCE(sum(o.open_signed_agorot) FILTER (WHERE current_date - COALESCE(o.value_date, o.posting_date) BETWEEN 91 AND 120), 0)::bigint AS age_91_120_agorot,
         COALESCE(sum(o.open_signed_agorot) FILTER (WHERE current_date - COALESCE(o.value_date, o.posting_date) > 120), 0)::bigint AS age_over_120_agorot,
         sum(o.open_signed_agorot)::bigint AS open_total_agorot
    FROM ledger.v_open_items o
    JOIN ledger.gl_accounts ga ON ga.tenant_id = o.tenant_id AND ga.id = o.account_id
   WHERE ga.subledger_kind IN ('CUSTOMER','SUPPLIER') AND o.open_signed_agorot <> 0
   GROUP BY o.tenant_id, ga.id
$b$, 'b.ledger_side, b.account_no',
$c$ n.ledger_side, n.account_no, n.account_name, n.open_items, n.age_0_30_agorot, n.age_31_60_agorot, n.age_61_90_agorot,
    n.age_91_120_agorot, n.age_over_120_agorot, n.open_total_agorot $c$);

SELECT pg_temp.mk_cpa_view('v_bank_unreconciled_gl_lines', 'BANKREC', 'תנועות בנק בספרים שלא הותאמו לדף הבנק', $b$
  SELECT je.tenant_id, current_date AS period_from, current_date AS period_to,
         ga.account_no::text AS account_no, ga.account_name::text AS account_name, je.entry_no, jl.line_no,
         je.posting_date, COALESCE(jl.line_value_date, je.value_date) AS value_date, je.ref_1::text AS ref_1,
         COALESCE(NULLIF(jl.line_memo::text, ''), je.description::text) AS details,
         CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END::bigint AS signed_agorot
    FROM ledger.journal_entries je
    JOIN ledger.journal_lines jl ON jl.tenant_id = je.tenant_id AND jl.journal_entry_id = je.id
    JOIN ledger.gl_accounts ga   ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id AND ga.subledger_kind = 'BANK'
   WHERE je.status = 'POSTED'
     AND NOT EXISTS (SELECT 1 FROM ledger.reconciliation_lines rl
                       JOIN ledger.reconciliations r ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
                      WHERE rl.tenant_id = jl.tenant_id AND rl.journal_line_id = jl.id
                        AND r.status = 'ACTIVE' AND r.recon_layer <> 'INTERNAL')
$b$, 'b.account_no, b.posting_date, b.entry_no, b.line_no',
$c$ n.account_no, n.account_name, n.entry_no, n.line_no, n.posting_date, n.value_date, n.ref_1, n.details,
    n.signed_agorot $c$);

SELECT pg_temp.mk_cpa_view('v_cpa_customer_obligo', 'OBLIGO', 'אובליגו לקוחות', $b$
  SELECT o.tenant_id, current_date AS period_from, current_date AS period_to, o.billing_customer_no::text AS customer_no,
         o.billing_customer_name::text AS customer_name, o.credit_limit_agorot, o.credit_hold, o.gl_ar_agorot,
         o.open_checks_agorot, o.open_orders_agorot, o.open_delivery_notes_agorot, o.pending_shaam_agorot,
         o.total_obligo_agorot
    FROM ledger.v_customer_obligo o
$b$, 'b.customer_no',
$c$ n.customer_no, n.customer_name, n.credit_limit_agorot, n.credit_hold, n.gl_ar_agorot, n.open_checks_agorot,
    n.open_orders_agorot, n.open_delivery_notes_agorot, n.pending_shaam_agorot, n.total_obligo_agorot $c$);

-- ---------------------------------------------------------------- #7 year-end cut-off + advances book (PREPAYBOOK)
-- One output per fiscal year, one row per REGULAR month: (1) net turnover = base of sales facts S/L/Y/I (no VAT, no
-- M, no entry touching an ASSET_DISPOSAL_CLEARING account), (2) gross advance = turnover x rate (or the fixed amount),
-- (3) customer withholding offset = withholding on FINALIZED customer receipts (400) of the month, set off against
-- the ADVANCE (never against turnover), (4) payable = gross advance - offset.
SELECT pg_temp.mk_cpa_view('v_prepaybook_advances', 'PREPAY', 'פנקס מקדמות מס הכנסה', $b$
  WITH per AS (
    SELECT fp.tenant_id, fp.id AS period_id, fp.start_date, fp.end_date, fp.period_seq, fp.period_code,
           fy.start_date AS fy_start, fy.end_date AS fy_end, fy.tax_year
      FROM ledger.fiscal_periods fp
      JOIN ledger.fiscal_years fy ON fy.tenant_id = fp.tenant_id AND fy.id = fp.fiscal_year_id
     WHERE fp.period_kind = 'REGULAR'
  ), turn AS (
    SELECT f.tenant_id, f.vat_period_id AS period_id, sum(f.base_agorot)::bigint AS turnover
      FROM ledger.journal_vat_facts f
      JOIN ledger.journal_entries je ON je.tenant_id = f.tenant_id AND je.id = f.journal_entry_id AND je.status = 'POSTED'
     WHERE f.pcn874_tx_type IN ('S','L','Y','I')
       AND NOT EXISTS (SELECT 1 FROM ledger.journal_lines jl
                         JOIN ledger.gl_accounts ga ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
                        WHERE jl.tenant_id = je.tenant_id AND jl.journal_entry_id = je.id
                          AND ga.system_role = 'ASSET_DISPOSAL_CLEARING')
     GROUP BY f.tenant_id, f.vat_period_id
  ), wht AS (
    SELECT p.tenant_id, p.period_id, sum(d.withholding_tax_agorot)::bigint AS offset_agorot
      FROM per p
      JOIN ledger.documents d ON d.tenant_id = p.tenant_id AND d.doc_type = '400' AND d.status = 'FINALIZED'
                             AND d.customer_id IS NOT NULL AND NOT COALESCE(d.is_cancelled_1228, false)
                             AND d.doc_date BETWEEN p.start_date AND p.end_date
     GROUP BY p.tenant_id, p.period_id
  ), calc AS (
    SELECT p.*, r.advance_mode, r.rate_bps, r.fixed_amount_agorot,
           COALESCE(t.turnover, 0)::bigint AS turnover_net_agorot, COALESCE(w.offset_agorot, 0)::bigint AS customer_wht_offset_agorot
      FROM per p
      LEFT JOIN turn t ON t.tenant_id = p.tenant_id AND t.period_id = p.period_id
      LEFT JOIN wht w  ON w.tenant_id = p.tenant_id AND w.period_id = p.period_id
      LEFT JOIN LATERAL (
        SELECT x.advance_mode, x.rate_bps, x.fixed_amount_agorot
          FROM ledger.tenant_tax_advance_rates x
         WHERE x.tenant_id = p.tenant_id AND x.effective_from <= p.start_date
           AND (x.effective_to IS NULL OR x.effective_to >= p.start_date)
         ORDER BY x.effective_from DESC LIMIT 1) r ON true
     WHERE r.advance_mode IS NOT NULL OR t.turnover IS NOT NULL OR w.offset_agorot IS NOT NULL
  )
  SELECT c.tenant_id, c.fy_start AS period_from, c.fy_end AS period_to, c.tax_year, c.period_seq,
         c.period_code::text AS period_code, c.start_date AS month_from, c.end_date AS month_to,
         c.advance_mode, c.rate_bps, c.turnover_net_agorot,
         (CASE WHEN c.advance_mode = 'FIXED_AMOUNT' THEN c.fixed_amount_agorot
               WHEN c.advance_mode = 'PERCENT_OF_TURNOVER'
                 THEN ledger.round_half_up_div((c.turnover_net_agorot::numeric * c.rate_bps), 10000::numeric)
               ELSE 0 END)::bigint AS gross_advance_agorot,
         c.customer_wht_offset_agorot
    FROM calc c
$b$, 'b.period_seq',
$c$ n.tax_year, n.period_seq, n.period_code, n.month_from, n.month_to, n.advance_mode, n.rate_bps, n.turnover_net_agorot,
    n.gross_advance_agorot, n.customer_wht_offset_agorot,
    (n.gross_advance_agorot - n.customer_wht_offset_agorot)::bigint AS advance_payable_agorot $c$);

SELECT pg_temp.mk_cpa_view('v_cpa_unbilled_deliveries', 'UNBILLED', 'תעודות משלוח שטרם חויבו (חיתוך סוף שנה)', $b$
  SELECT u.tenant_id, current_date AS period_from, current_date AS period_to, u.doc_no::text AS doc_no, u.doc_date,
         u.line_no, u.delivered_qty_scaled4, u.billed_qty_scaled4, u.unbilled_qty_scaled4, u.unbilled_amount_agorot
    FROM ledger.v_unbilled_deliveries u
   WHERE u.unbilled_qty_scaled4 <> 0
$b$, 'b.doc_date, b.doc_no, b.line_no',
$c$ n.doc_no, n.doc_date, n.line_no, n.delivered_qty_scaled4, n.billed_qty_scaled4, n.unbilled_qty_scaled4,
    n.unbilled_amount_agorot $c$);

SELECT pg_temp.mk_cpa_view('v_cpa_grni_unbilled_receipts', 'GRNI', 'קבלות טובין שטרם התקבלה עליהן חשבונית (חיתוך סוף שנה)', $b$
  SELECT u.tenant_id, current_date AS period_from, current_date AS period_to, u.doc_type::text AS doc_type,
         u.doc_no::text AS doc_no, u.doc_date, u.line_no, u.qty_scaled4, u.invoiced_qty_scaled4,
         (u.qty_scaled4 - u.invoiced_qty_scaled4)::bigint AS unbilled_qty_scaled4, u.unbilled_value_agorot
    FROM ledger.v_grni_unbilled_receipts u
   WHERE u.qty_scaled4 - u.invoiced_qty_scaled4 <> 0
$b$, 'b.doc_date, b.doc_no, b.line_no',
$c$ n.doc_type, n.doc_no, n.doc_date, n.line_no, n.qty_scaled4, n.invoiced_qty_scaled4, n.unbilled_qty_scaled4,
    n.unbilled_value_agorot $c$);

-- ---------------------------------------------------------------- #8 stock book (M100 summary per item and warehouse)
-- One output per REGULAR fiscal period: opening quantity (all movements before the period), in, out, closing, and the
-- cost of the movements in and out of the period. Rows exist only where Pack A inventory tables hold movements.
SELECT pg_temp.mk_cpa_view('v_open_format_m100', 'M100', 'ספר מלאי — ריכוז תנועות פריט (M100)', $b$
  SELECT fp.tenant_id, fp.start_date AS period_from, fp.end_date AS period_to, fp.period_code::text AS period_code,
         i.internal_sku::text AS item_sku, i.item_name::text AS item_name, w.warehouse_code::text AS warehouse_code,
         COALESCE(sum(m.qty_delta_scaled4) FILTER (WHERE m.movement_date < fp.start_date), 0)::bigint AS opening_qty_scaled4,
         COALESCE(sum(m.qty_delta_scaled4) FILTER (WHERE m.movement_date >= fp.start_date AND m.qty_delta_scaled4 > 0), 0)::bigint AS in_qty_scaled4,
         COALESCE(-sum(m.qty_delta_scaled4) FILTER (WHERE m.movement_date >= fp.start_date AND m.qty_delta_scaled4 < 0), 0)::bigint AS out_qty_scaled4,
         sum(m.qty_delta_scaled4)::bigint AS closing_qty_scaled4,
         COALESCE(sum(abs(m.total_cost_agorot)) FILTER (WHERE m.movement_date >= fp.start_date AND m.qty_delta_scaled4 > 0), 0)::bigint AS in_cost_agorot,
         COALESCE(sum(abs(m.total_cost_agorot)) FILTER (WHERE m.movement_date >= fp.start_date AND m.qty_delta_scaled4 < 0), 0)::bigint AS out_cost_agorot,
         count(*) FILTER (WHERE m.movement_date >= fp.start_date)::integer AS movements_in_period
    FROM ledger.fiscal_periods fp
    JOIN ledger.inventory_movements m ON m.tenant_id = fp.tenant_id AND m.movement_date <= fp.end_date
    JOIN ledger.items i      ON i.tenant_id = m.tenant_id AND i.id = m.item_id
    JOIN ledger.warehouses w ON w.tenant_id = m.tenant_id AND w.id = m.warehouse_id
   WHERE fp.period_kind = 'REGULAR'
   GROUP BY fp.tenant_id, fp.id, i.id, w.id
$b$, 'b.item_sku, b.warehouse_code',
$c$ n.period_code, n.item_sku, n.item_name, n.warehouse_code, n.opening_qty_scaled4, n.in_qty_scaled4, n.out_qty_scaled4,
    n.closing_qty_scaled4, n.in_cost_agorot, n.out_cost_agorot, n.movements_in_period $c$);

-- ---------------------------------------------------------------- #9 fixed assets (Form 1342 / טופס י"א) + cash flow
-- Per fiscal year x asset (not DRAFT, acquired by year end, not disposed before year start). Depreciation from POSTED
-- runs only, reversed lines excluded.
SELECT pg_temp.mk_cpa_view('v_form_1342_fixed_assets', '1342', 'טופס י"א — רכוש קבוע ופחת (1342)', $b$
  SELECT fy.tenant_id, fy.start_date AS period_from, fy.end_date AS period_to, fy.tax_year,
         fa.asset_no::text AS asset_no, fa.asset_name::text AS asset_name, ac.category_code::text AS category_code,
         ac.statutory_rate_code::text AS statutory_rate_code, fa.acquisition_date, fa.in_service_date,
         fa.total_depreciable_cost_agorot AS cost_agorot, fa.annual_rate_bps,
         (COALESCE(fa.opening_accumulated_depreciation_agorot, 0)
          + COALESCE(sum(dl.depreciation_agorot) FILTER (WHERE dl.period_to < fy.start_date), 0))::bigint AS accum_opening_agorot,
         COALESCE(sum(dl.depreciation_agorot) FILTER (WHERE dl.period_from >= fy.start_date), 0)::bigint AS depreciation_year_agorot,
         CASE WHEN fa.disposal_date BETWEEN fy.start_date AND fy.end_date THEN fa.disposal_date END AS disposal_date,
         CASE WHEN fa.disposal_date BETWEEN fy.start_date AND fy.end_date THEN fa.disposal_proceeds_ex_vat_agorot END
           AS disposal_proceeds_agorot
    FROM ledger.fiscal_years fy
    JOIN ledger.fixed_assets fa ON fa.tenant_id = fy.tenant_id AND fa.status <> 'DRAFT' AND fa.acquisition_date <= fy.end_date
                               AND (fa.disposal_date IS NULL OR fa.disposal_date >= fy.start_date)
    LEFT JOIN ledger.asset_categories ac ON ac.tenant_id = fa.tenant_id AND ac.id = fa.category_id
    LEFT JOIN (ledger.depreciation_lines dl
               JOIN ledger.depreciation_runs dr ON dr.tenant_id = dl.tenant_id AND dr.id = dl.depreciation_run_id
                                               AND dr.status = 'POSTED')
           ON dl.tenant_id = fa.tenant_id AND dl.fixed_asset_id = fa.id AND dl.reversed_at IS NULL
          AND dl.period_to <= fy.end_date
   GROUP BY fy.tenant_id, fy.id, fa.id, ac.id
$b$, 'b.asset_no',
$c$ n.tax_year, n.asset_no, n.asset_name, n.category_code, n.statutory_rate_code, n.acquisition_date, n.in_service_date,
    n.cost_agorot, n.annual_rate_bps, n.accum_opening_agorot, n.depreciation_year_agorot,
    (n.accum_opening_agorot + n.depreciation_year_agorot)::bigint AS accum_closing_agorot, n.disposal_date,
    n.disposal_proceeds_agorot,
    (n.cost_agorot - n.accum_opening_agorot - n.depreciation_year_agorot)::bigint AS nbv_closing_agorot $c$);

SELECT pg_temp.mk_cpa_view('v_cpa_cashflow_actuals', 'CASHFLOW', 'תזרים מזומנים בפועל', $b$
  SELECT a.tenant_id, date_trunc('month', a.cash_date)::date AS period_from,
         (date_trunc('month', a.cash_date) + INTERVAL '1 month - 1 day')::date AS period_to,
         a.cash_date, a.currency_code::text AS currency_code, a.cashflow_category_id, a.tx_count, a.net_minor,
         a.net_base_agorot
    FROM ledger.v_cashflow_actuals a
$b$, 'b.cash_date, b.currency_code, b.cashflow_category_id',
$c$ n.cash_date, n.currency_code, n.cashflow_category_id, n.tx_count, n.net_minor, n.net_base_agorot $c$);

DROP FUNCTION pg_temp.mk_cpa_view(text, text, text, text, text, text);
