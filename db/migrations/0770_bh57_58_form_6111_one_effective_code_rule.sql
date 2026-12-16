-- ============================================================================
-- 0770 — BH-57 / BH-58: one Form 6111 effective-code rule for the report function and the CPA view.
--
-- The Form 6111 report had two implementations with two rules:
--   ledger.v_form_6111_report(date, date) (0671): a balance-sheet account took the credit-side code for a credit balance
--     and the debit-side code for a debit balance when set, else form_6111_code; a P&L account took form_6111_code.
--     There was no BANK rule: a bank overdraft with only form_6111_code netted into the asset code, with no error (BH-57).
--   the CPA view ledger.v_form_6111_report (0131, body 0660): COALESCE(side code, form_6111_code) by the sign of the
--     balance for EVERY class (BANK with a credit balance: form_6111_code_credit, no fallback). An expense account with
--     only a debit-side code was MAPPED in the view and refused by the function (BH-58).
--
-- Rule (spec 05 §6 report 3 and test 34; ring 1 spec gl_accounts): a bank account in credit is short-term credit, not a
-- negative asset, so it needs form_6111_code_credit; opposite balances of balance-sheet accounts (customers, suppliers,
-- VAT) are classified by side; the side codes belong to balance-sheet accounts; an unmapped account gives
-- 422 FORM_6111_UNMAPPED_ACCOUNT.
--
-- Fix: the rule lives in ONE function, ledger.form_6111_effective_code(class, subledger kind, amount, code, debit-side
-- code, credit-side code), and both paths call it:
--   ASSET / LIABILITY / EQUITY: amount < 0 and BANK -> the credit-side code (no fallback: NULL = unmapped);
--                               amount < 0 -> the credit-side code, else form_6111_code;
--                               amount > 0 -> the debit-side code, else form_6111_code; amount 0 -> form_6111_code.
--   REVENUE / COGS / EXPENSE:   form_6111_code only (a side-only code is unmapped in both paths).
-- Each path passes the amount it already used (the function: the closing balance for the balance-sheet classes, the
-- movement in the range for P&L; the view: the fiscal-year balance). Unmapped with a non-zero amount: the function raises
-- FORM_6111_UNMAPPED_ACCOUNT (23514, the count only, BH-45) and the view shows its unmapped row.
--
-- The helper is a pure calculation like ledger.round_half_up_div: owner il_erp_owner, IMMUTABLE, SECURITY INVOKER, a
-- pinned search path, no PUBLIC execute, EXECUTE for every role that can run the report function or read the view (both
-- run as the invoker).
--
-- Built from pg_get_viewdef(oid) (search_path = pg_catalog) and pg_get_functiondef(oid) of a DB migrated through 0720.
-- Only the effective-code expression changes. Kept: the view columns, their types, its row numbering, pages and end
-- marker (BH-33, BH-43), security_invoker, owner and grants; the function's l6_guard call first and its fail-closed
-- count (BH-45), RETURNS TABLE, plpgsql, STABLE, SECURITY INVOKER, search path, owner and grants. Guard: the live
-- definitions must be the 0720 ones (md5) before the replace; owner, ACL, options and columns are compared after it.
-- ============================================================================

RESET ROLE;
SET LOCAL search_path = pg_catalog;

DO $$
BEGIN
  IF md5(pg_get_viewdef('ledger.v_form_6111_report'::regclass)) <> '1bcaad6922e9cc5a7c7c1a3b3407e7ea'
     OR (SELECT md5(prosrc) FROM pg_proc WHERE oid = 'ledger.v_form_6111_report(date, date)'::regprocedure)
        <> '8d6ce4e211c52baa1908de98e6212644' THEN
    RAISE EXCEPTION '0770: ledger.v_form_6111_report (view or function) is not the 0660 / 0671 definition';
  END IF;
  IF to_regprocedure('ledger.form_6111_effective_code(text, text, bigint, character, character, character)') IS NOT NULL THEN
    RAISE EXCEPTION '0770: ledger.form_6111_effective_code already exists';
  END IF;
END
$$;

CREATE TEMP VIEW bh57_shape AS
SELECT 'view'::text AS kind, c.oid, c.relowner AS owner, c.relacl::text AS acl, c.reloptions::text AS opts,
       NULL::boolean AS secdef, NULL::"char" AS vol, NULL::text AS cfg,
       (SELECT string_agg(a.attname || ' ' || format_type(a.atttypid, a.atttypmod), ', ' ORDER BY a.attnum)
          FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped) AS shape
  FROM pg_class c WHERE c.oid = 'ledger.v_form_6111_report'::regclass
UNION ALL
SELECT 'function', p.oid, p.proowner, p.proacl::text, NULL, p.prosecdef, p.provolatile, p.proconfig::text,
       pg_get_function_result(p.oid) || ' / ' || pg_get_function_identity_arguments(p.oid) || ' / ' || l.lanname
  FROM pg_proc p JOIN pg_language l ON l.oid = p.prolang WHERE p.oid = 'ledger.v_form_6111_report(date, date)'::regprocedure;

CREATE TEMP TABLE bh57_before ON COMMIT DROP AS SELECT * FROM bh57_shape;

-- ---------------------------------------------------------------- the rule
CREATE FUNCTION ledger.form_6111_effective_code(p_account_class text, p_subledger_kind text, p_amount_agorot bigint,
                                                p_code character, p_code_debit character, p_code_credit character)
 RETURNS character
 LANGUAGE sql
 IMMUTABLE PARALLEL SAFE
 SET search_path TO 'pg_catalog'
AS $function$
  SELECT CASE
           WHEN p_account_class IN ('ASSET', 'LIABILITY', 'EQUITY') THEN
             CASE
               -- a bank account in credit is short-term credit, not a negative asset: the credit-side code or unmapped
               WHEN p_amount_agorot < 0 AND p_subledger_kind = 'BANK' THEN p_code_credit
               WHEN p_amount_agorot < 0 THEN COALESCE(p_code_credit, p_code)
               WHEN p_amount_agorot > 0 THEN COALESCE(p_code_debit, p_code)
               ELSE p_code
             END
           -- REVENUE / COGS / EXPENSE: the side codes are for balance-sheet accounts only
           ELSE p_code
         END
$function$;

COMMENT ON FUNCTION ledger.form_6111_effective_code(text, text, bigint, character, character, character) IS
  'BH-57/58 (0770): the one Form 6111 effective-code rule of ledger.v_form_6111_report (function and CPA view). NULL = unmapped.';

ALTER FUNCTION ledger.form_6111_effective_code(text, text, bigint, character, character, character) OWNER TO il_erp_owner;
REVOKE ALL ON FUNCTION ledger.form_6111_effective_code(text, text, bigint, character, character, character) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.form_6111_effective_code(text, text, bigint, character, character, character)
  TO il_erp_guard, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker;

-- ---------------------------------------------------------------- the CPA view (report 3)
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
                    ledger.form_6111_effective_code(b.account_class, b.subledger_kind, b.bal, b.form_6111_code, b.form_6111_code_debit, b.form_6111_code_credit) AS code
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
                    NULL::text AS text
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

-- ---------------------------------------------------------------- the report function (BH-45 fail-closed kept)
CREATE OR REPLACE FUNCTION ledger.v_form_6111_report(p_from date, p_to date)
 RETURNS TABLE(form_6111_code character, statement_section text, description_he text, amount_agorot bigint, amount_nis bigint)
 LANGUAGE plpgsql
 STABLE
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
#variable_conflict use_column
DECLARE
  v_unmapped integer;
BEGIN
  PERFORM ledger.l6_guard('reports.form_6111');   -- L6 phase 2 (S1): READ
  -- BH-45: an account with an amount in the range and no effective 6111 code must not vanish from the form
  SELECT count(*)::integer INTO v_unmapped
    FROM (
      SELECT
        -- BH-57 / BH-58: the one effective-code rule (0770), the same call as the CPA view ledger.v_form_6111_report
        ledger.form_6111_effective_code(tb.account_class, tb.subledger_kind,
          CASE
            WHEN tb.account_class IN ('ASSET','LIABILITY','EQUITY') THEN tb.closing_balance_agorot
            ELSE (tb.period_debit_agorot - tb.period_credit_agorot)
          END,
          tb.form_6111_code, tb.form_6111_code_debit, tb.form_6111_code_credit) AS effective_code,
        CASE
          WHEN tb.account_class IN ('ASSET','LIABILITY','EQUITY') THEN tb.closing_balance_agorot
          ELSE (tb.period_debit_agorot - tb.period_credit_agorot)
        END AS signed_agorot
      FROM ledger.v_trial_balance(p_from, p_to, false) tb
    ) x
   WHERE x.effective_code IS NULL AND x.signed_agorot <> 0;
  IF v_unmapped > 0 THEN
    RAISE EXCEPTION 'FORM_6111_UNMAPPED_ACCOUNT: % account(s) with an amount in the range have no Form 6111 code; map them before the form is built', v_unmapped
      USING ERRCODE = '23514';
  END IF;

  RETURN QUERY
  WITH tb AS (
    SELECT * FROM ledger.v_trial_balance(p_from, p_to, false)
  ),
  mapped AS (
    SELECT
      ledger.form_6111_effective_code(tb.account_class, tb.subledger_kind,
        CASE
          WHEN tb.account_class IN ('ASSET','LIABILITY','EQUITY') THEN tb.closing_balance_agorot
          ELSE (tb.period_debit_agorot - tb.period_credit_agorot)
        END,
        tb.form_6111_code, tb.form_6111_code_debit, tb.form_6111_code_credit) AS effective_code,
      CASE
        WHEN tb.account_class IN ('ASSET','LIABILITY','EQUITY') THEN tb.closing_balance_agorot
        ELSE (tb.period_debit_agorot - tb.period_credit_agorot)
      END AS signed_agorot
    FROM tb
    WHERE tb.form_6111_code IS NOT NULL
       OR tb.form_6111_code_credit IS NOT NULL
       OR tb.form_6111_code_debit IS NOT NULL
  )
  SELECT
    f.code AS form_6111_code,
    f.statement_section,
    f.description_he,
    -- Report signed amount according to section natural presentation:
    -- Assets & COGS & Expenses: positive for debit (+signed_agorot)
    -- Liabilities/Equity & Revenue: positive for credit (-signed_agorot)
    SUM(
      CASE
        WHEN f.statement_section IN ('BALANCE_SHEET_LIAB_EQUITY', 'PNL_REVENUE') THEN -m.signed_agorot
        ELSE m.signed_agorot
      END
    )::BIGINT AS amount_agorot,
    ledger.round_half_up_div(
      SUM(
        CASE
          WHEN f.statement_section IN ('BALANCE_SHEET_LIAB_EQUITY', 'PNL_REVENUE') THEN -m.signed_agorot
          ELSE m.signed_agorot
        END
      )::NUMERIC,
      100::NUMERIC
    ) AS amount_nis
  FROM mapped m
  JOIN ledger.form_6111_codes f ON f.code = m.effective_code
  GROUP BY f.code, f.statement_section, f.description_he
  HAVING SUM(m.signed_agorot) <> 0
  ORDER BY f.code;
END;
$function$;

DO $$
DECLARE
  v_missing text;
  h oid := 'ledger.form_6111_effective_code(text, text, bigint, character, character, character)'::regprocedure;
BEGIN
  IF (SELECT count(*) FROM bh57_before) <> 2
     OR EXISTS (SELECT 1 FROM bh57_before b FULL JOIN bh57_shape a ON a.kind = b.kind
                 WHERE a.oid IS DISTINCT FROM b.oid OR a.owner IS DISTINCT FROM b.owner OR a.acl IS DISTINCT FROM b.acl
                    OR a.opts IS DISTINCT FROM b.opts OR a.secdef IS DISTINCT FROM b.secdef OR a.vol IS DISTINCT FROM b.vol
                    OR a.cfg IS DISTINCT FROM b.cfg OR a.shape IS DISTINCT FROM b.shape)
     OR (SELECT reloptions FROM pg_class WHERE oid = 'ledger.v_form_6111_report'::regclass) IS DISTINCT FROM ARRAY['security_invoker=true']
     OR strpos((SELECT prosrc FROM pg_proc WHERE oid = 'ledger.v_form_6111_report(date, date)'::regprocedure),
               E'BEGIN\n  PERFORM ledger.l6_guard(''reports.form_6111'');') = 0 THEN
    RAISE EXCEPTION '0770: ledger.v_form_6111_report lost its owner, grants, options, security, volatility, search path, shape or guard';
  END IF;
  -- the helper: a pure invoker function that every reader of the report can run
  IF (SELECT pg_get_userbyid(proowner) <> 'il_erp_owner' OR prosecdef OR provolatile <> 'i'
             OR proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog'] FROM pg_proc WHERE oid = h)
     OR has_function_privilege('public', h, 'EXECUTE') THEN
    RAISE EXCEPTION '0770: ledger.form_6111_effective_code has the wrong owner, security, volatility, search path or PUBLIC execute';
  END IF;
  SELECT string_agg(rolname::text, ', ' ORDER BY rolname) INTO v_missing
    FROM pg_roles
   WHERE NOT rolsuper AND rolname !~ '^pg_'   -- the predefined roles (pg_read_all_data) read every table, run no function
     AND (has_function_privilege(oid, 'ledger.v_form_6111_report(date, date)'::regprocedure, 'EXECUTE')
          OR has_table_privilege(oid, 'ledger.v_form_6111_report', 'SELECT'))
     AND NOT has_function_privilege(oid, h, 'EXECUTE');
  IF v_missing IS NOT NULL THEN
    RAISE EXCEPTION '0770: roles that read the 6111 report cannot run ledger.form_6111_effective_code: %', v_missing;
  END IF;
END
$$;

DROP VIEW pg_temp.bh57_shape;
