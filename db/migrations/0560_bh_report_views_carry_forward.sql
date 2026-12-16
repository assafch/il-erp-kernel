-- ============================================================================
-- 0560 — CPA report views #1 (v_trial_balance) and #2 (v_account_ledger_report): balances brought forward from
--        earlier fiscal years, and a total row order for the trial balance (bughunt BH-01, BH-02).
--
-- BH-01. Both views took the opening balance of a fiscal period from the earlier periods of the SAME fiscal year only.
-- The kernel carries a balance into the next year without an opening entry: close_fiscal_year and the history loader
-- post the year change in period 14 of the earlier year, and open_fiscal_year (0550) posts nothing. So every period
-- of a later year printed opening 0 and a wrong closing. The kernel function ledger.v_trial_balance(p_from, p_to,
-- p_include_closing) is cumulative (every POSTED line before p_from). The views now agree with it:
--   opening = every POSTED line in the periods of EARLIER fiscal years (all periods, 13 and 14 included)
--           + every POSTED line in the earlier periods (period_seq) of the same fiscal year.
--   The period-14 entry of the earlier year moves the profit-and-loss accounts, so they do not carry twice. The first
--   year has no earlier year, so its period-00 opening entry still counts once.
-- Trial balance rows: an account is listed for a period when it has a line in the same fiscal year up to that period
-- (as before) or a non-zero balance brought forward from earlier years (new).
-- Account ledger rows: unchanged (one row per posted line of the period). Only the opening and the running balance
-- change.
--
-- BH-02. Periods 13 and 14 have the same dates, so the partition (tenant_id, period_from, period_to) holds each account
-- twice, and the row order (account_no, account_id) had ties. The order is now (period_seq, account_no, account_id): a
-- total order. Paging and the end marker stay per (tenant_id, period_from, period_to): one marker, on the last row.
--
-- Built from pg_get_viewdef() of a DB migrated through 0551. Columns, order and types are unchanged. CREATE OR REPLACE
-- VIEW keeps the owner (il_erp_owner) and the grants of 0132; security_invoker is stated again. The Annex E header
-- fields and the end marker are not touched.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE OR REPLACE VIEW ledger.v_trial_balance WITH (security_invoker = true) AS
 WITH hdr AS (
         SELECT t.id AS h_tenant_id,
            t.legal_name::text AS h_taxpayer_name,
            t.vat_id::text AS h_taxpayer_vat_id
           FROM ledger.tenants t
          WHERE ledger.cpa_report_gate(CURRENT_USER::text)
        ), body AS (
         SELECT fp.tenant_id,
            fp.start_date AS period_from,
            fp.end_date AS period_to,
            fp.period_code::text AS period_code,
            fp.period_kind,
            fp.period_seq,
            fy.tax_year,
            ga.id AS account_id,
            ga.account_no::text AS account_no,
            ga.account_name::text AS account_name,
            ga.account_class,
            ga.trial_balance_code::text AS trial_balance_code,
            ga.trial_balance_desc::text AS trial_balance_desc,
            COALESCE(sum(m.signed) FILTER (WHERE p.id <> fp.id), 0::numeric)::bigint AS opening_signed_agorot,
            COALESCE(sum(m.debit) FILTER (WHERE p.id = fp.id), 0::numeric)::bigint AS period_debit_agorot,
            COALESCE(sum(m.credit) FILTER (WHERE p.id = fp.id), 0::numeric)::bigint AS period_credit_agorot,
            COALESCE(sum(m.signed), 0::numeric)::bigint AS closing_signed_agorot
           FROM ledger.fiscal_periods fp
             JOIN ledger.fiscal_years fy ON fy.tenant_id = fp.tenant_id AND fy.id = fp.fiscal_year_id
             JOIN ledger.fiscal_periods p ON p.tenant_id = fp.tenant_id
             JOIN ledger.fiscal_years py ON py.tenant_id = p.tenant_id AND py.id = p.fiscal_year_id AND (py.start_date < fy.start_date OR p.fiscal_year_id = fp.fiscal_year_id AND p.period_seq <= fp.period_seq)
             JOIN ( SELECT je.tenant_id,
                    je.fiscal_period_id,
                    jl.account_id,
                    sum(jl.base_amount_agorot) FILTER (WHERE jl.side = 'DEBIT'::text) AS debit,
                    sum(jl.base_amount_agorot) FILTER (WHERE jl.side = 'CREDIT'::text) AS credit,
                    sum(
                        CASE jl.side
                            WHEN 'DEBIT'::text THEN jl.base_amount_agorot
                            ELSE - jl.base_amount_agorot
                        END) AS signed
                   FROM ledger.journal_entries je
                     JOIN ledger.journal_lines jl ON jl.tenant_id = je.tenant_id AND jl.journal_entry_id = je.id
                  WHERE je.status = 'POSTED'::text
                  GROUP BY je.tenant_id, je.fiscal_period_id, jl.account_id) m ON m.tenant_id = p.tenant_id AND m.fiscal_period_id = p.id
             JOIN ledger.gl_accounts ga ON ga.tenant_id = fp.tenant_id AND ga.id = m.account_id
          GROUP BY fp.tenant_id, fp.id, fy.tax_year, ga.id
         HAVING COALESCE(sum(m.signed) FILTER (WHERE p.fiscal_year_id <> fp.fiscal_year_id), 0::numeric) <> 0::numeric OR bool_or(p.fiscal_year_id = fp.fiscal_year_id)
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
           FROM body b
             JOIN hdr h_1 ON h_1.h_tenant_id = b.tenant_id
        )
 SELECT n.tenant_id,
    'TB'::text AS report_code,
    'מאזן בוחן'::text AS report_title_he,
    h.h_taxpayer_name AS taxpayer_name,
    h.h_taxpayer_vat_id AS taxpayer_vat_id,
    n.period_from,
    n.period_to,
    now() AS generated_at,
    to_char((now() AT TIME ZONE 'Asia/Jerusalem'::text), 'DD/MM/YYYY HH24:MI'::text) || ' (Asia/Jerusalem)'::text AS generated_at_il,
    ((n.h_rn - 1) / 40 + 1)::integer AS page_no,
    ((n.h_rt - 1) / 40 + 1)::integer AS pages_total,
    n.h_rn::integer AS row_no,
    n.h_rt::integer AS rows_total,
        CASE
            WHEN n.h_rn = n.h_rt THEN '*** סוף פלט ***'::text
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
   FROM numbered n
     JOIN hdr h ON h.h_tenant_id = n.tenant_id;

CREATE OR REPLACE VIEW ledger.v_account_ledger_report WITH (security_invoker = true) AS
 WITH hdr AS (
         SELECT t.id AS h_tenant_id,
            t.legal_name::text AS h_taxpayer_name,
            t.vat_id::text AS h_taxpayer_vat_id
           FROM ledger.tenants t
          WHERE ledger.cpa_report_gate(CURRENT_USER::text)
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
                            ELSE - jl.base_amount_agorot
                        END AS signed
                   FROM ledger.fiscal_periods fp
                     JOIN ledger.journal_entries je ON je.tenant_id = fp.tenant_id AND je.fiscal_period_id = fp.id AND je.status = 'POSTED'::text
                     JOIN ledger.journal_lines jl ON jl.tenant_id = je.tenant_id AND jl.journal_entry_id = je.id
                     JOIN ledger.gl_accounts ga ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
                ), opening AS (
         SELECT fp.id AS fp_id,
            m.account_id,
            sum(m.signed)::bigint AS opening
           FROM ledger.fiscal_periods fp
             JOIN ledger.fiscal_years fy ON fy.tenant_id = fp.tenant_id AND fy.id = fp.fiscal_year_id
             JOIN ledger.fiscal_periods p ON p.tenant_id = fp.tenant_id
             JOIN ledger.fiscal_years py ON py.tenant_id = p.tenant_id AND py.id = p.fiscal_year_id AND (py.start_date < fy.start_date OR p.fiscal_year_id = fp.fiscal_year_id AND p.period_seq < fp.period_seq)
             JOIN ( SELECT je.tenant_id,
                    je.fiscal_period_id,
                    jl.account_id,
                    sum(jl.base_amount_agorot) FILTER (WHERE jl.side = 'DEBIT'::text) AS debit,
                    sum(jl.base_amount_agorot) FILTER (WHERE jl.side = 'CREDIT'::text) AS credit,
                    sum(
                        CASE jl.side
                            WHEN 'DEBIT'::text THEN jl.base_amount_agorot
                            ELSE - jl.base_amount_agorot
                        END) AS signed
                   FROM ledger.journal_entries je
                     JOIN ledger.journal_lines jl ON jl.tenant_id = je.tenant_id AND jl.journal_entry_id = je.id
                  WHERE je.status = 'POSTED'::text
                  GROUP BY je.tenant_id, je.fiscal_period_id, jl.account_id) m ON m.tenant_id = p.tenant_id AND m.fiscal_period_id = p.id
          GROUP BY fp.id, m.account_id
        )
         SELECT l.tenant_id,
            l.start_date AS period_from,
            l.end_date AS period_to,
            l.period_code::text AS period_code,
            l.account_id,
            l.account_no::text AS account_no,
            l.account_name::text AS account_name,
            l.entry_no,
            l.line_no,
            l.batch_no,
            l.entry_mode,
            l.posting_date,
            l.doc_date,
            l.entry_value_date,
            l.line_value_date,
            l.system_created_at,
            l.ref_1::text AS ref_1,
            l.ref_2::text AS ref_2,
            COALESCE(NULLIF(l.line_memo::text, ''::text), l.description::text) AS details,
            ca.account_no::text AS counter_account_no,
            COALESCE(rc.internal_nos, l.legacy_recon1::text) AS recon_internal_1371,
            COALESCE(rc.external_nos, l.legacy_recon2::text) AS recon_external_1372,
            dm.dimensions_text,
            l.side,
                CASE
                    WHEN l.side = 'DEBIT'::text THEN l.base_amount_agorot
                    ELSE NULL::bigint
                END AS debit_agorot,
                CASE
                    WHEN l.side = 'CREDIT'::text THEN l.base_amount_agorot
                    ELSE NULL::bigint
                END AS credit_agorot,
            l.fx_currency_code::text AS fx_currency_code,
            l.fx_amount_minor,
            l.fx_rate_micros,
            COALESCE(o.opening, 0::bigint) AS account_opening_signed_agorot,
            (COALESCE(o.opening, 0::bigint)::numeric + sum(l.signed) OVER (PARTITION BY l.fp_id, l.account_id ORDER BY l.posting_date, l.entry_no, l.line_no ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW))::bigint AS running_balance_agorot
           FROM lines l
             LEFT JOIN opening o ON o.fp_id = l.fp_id AND o.account_id = l.account_id
             LEFT JOIN ledger.gl_accounts ca ON ca.tenant_id = l.tenant_id AND ca.id = l.counter_account_id
             LEFT JOIN LATERAL ( SELECT string_agg(r.recon_no::text, ','::text ORDER BY r.recon_no) FILTER (WHERE r.recon_layer = 'INTERNAL'::text) AS internal_nos,
                    string_agg(r.recon_no::text, ','::text ORDER BY r.recon_no) FILTER (WHERE r.recon_layer <> 'INTERNAL'::text) AS external_nos
                   FROM ledger.reconciliation_lines rl
                     JOIN ledger.reconciliations r ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id AND r.status = 'ACTIVE'::text
                  WHERE rl.tenant_id = l.tenant_id AND rl.journal_line_id = l.jl_id) rc ON true
             LEFT JOIN LATERAL ( SELECT string_agg(dv.value_code::text, ','::text ORDER BY dv.value_code) AS dimensions_text
                   FROM ledger.journal_line_dimensions jd
                     JOIN ledger.dimension_values dv ON dv.tenant_id = jd.tenant_id AND dv.id = jd.dimension_value_id
                  WHERE jd.tenant_id = l.tenant_id AND jd.journal_line_id = l.jl_id) dm ON true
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
           FROM body b
             JOIN hdr h_1 ON h_1.h_tenant_id = b.tenant_id
        )
 SELECT n.tenant_id,
    'GL'::text AS report_code,
    'כרטסת הנהלת חשבונות'::text AS report_title_he,
    h.h_taxpayer_name AS taxpayer_name,
    h.h_taxpayer_vat_id AS taxpayer_vat_id,
    n.period_from,
    n.period_to,
    now() AS generated_at,
    to_char((now() AT TIME ZONE 'Asia/Jerusalem'::text), 'DD/MM/YYYY HH24:MI'::text) || ' (Asia/Jerusalem)'::text AS generated_at_il,
    ((n.h_rn - 1) / 40 + 1)::integer AS page_no,
    ((n.h_rt - 1) / 40 + 1)::integer AS pages_total,
    n.h_rn::integer AS row_no,
    n.h_rt::integer AS rows_total,
        CASE
            WHEN n.h_rn = n.h_rt THEN '*** סוף פלט ***'::text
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
   FROM numbered n
     JOIN hdr h ON h.h_tenant_id = n.tenant_id;

-- the replace must keep security_invoker, the owner and the absence of PUBLIC access
DO $$
DECLARE
  r record;
BEGIN
  FOR r IN SELECT c.relname, c.reloptions, pg_get_userbyid(c.relowner) AS owner,
                  has_table_privilege('public', c.oid, 'SELECT') AS pub,
                  has_table_privilege('il_erp_cpa_auditor', c.oid, 'SELECT') AS cpa,
                  has_table_privilege('il_erp_tier1_ro', c.oid, 'SELECT') AS t1
             FROM pg_class c
            WHERE c.oid IN ('ledger.v_trial_balance'::regclass, 'ledger.v_account_ledger_report'::regclass) LOOP
    IF r.reloptions IS NULL OR NOT ('security_invoker=true' = ANY (r.reloptions)) OR r.owner <> 'il_erp_owner'
       OR r.pub OR NOT r.cpa OR NOT r.t1 THEN
      RAISE EXCEPTION '0560: % lost security_invoker, its owner or its grants', r.relname;
    END IF;
  END LOOP;
END
$$;
