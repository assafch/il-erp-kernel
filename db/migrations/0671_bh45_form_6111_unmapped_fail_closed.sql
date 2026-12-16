-- ============================================================================
-- 0671 — BH-45: ledger.v_form_6111_report(p_from, p_to) fails closed on an account with no Form 6111 code.
--
-- Spec 05 (api-mcp-audit-console) §6 item 3: the 6111 report carries 422 FORM_6111_UNMAPPED_ACCOUNT. The function kept
-- only accounts with a 6111 code (WHERE ... IS NOT NULL) and then joined the effective code to form_6111_codes, so an
-- account with no code, or a balance-sheet account whose balance side has no code (a credit-only code with a debit
-- balance, and the reverse), vanished from the form. With unmapped accounts it returned 0 rows or a partial form and
-- raised nothing.
--
-- Fix: before the form is built, count the accounts with a non-zero amount in the range (the same amount the form uses:
-- the closing balance for ASSET / LIABILITY / EQUITY, the period movement for the profit-and-loss classes) and no
-- effective 6111 code. If any, raise FORM_6111_UNMAPPED_ACCOUNT with SQLSTATE 23514 (src/layer5/errors.ts: 422). The
-- message names the count only, never the accounts' data. Accounts with a zero amount in the range do not raise.
-- The effective code is unchanged (the gl_accounts 6111 columns have foreign keys to form_6111_codes, so an effective
-- code is never unknown). The form rows themselves are unchanged.
--
-- The CPA view ledger.v_form_6111_report keeps its FORM_6111_UNMAPPED_ACCOUNT row (the screen that tells the user what
-- to map); it is not touched here.
--
-- Built from pg_get_functiondef() of a DB migrated through 0670. Kept: the l6_guard call first, the RETURNS TABLE,
-- STABLE, SECURITY INVOKER, the search path, the owner and the grants (CREATE OR REPLACE keeps the owner and the ACL;
-- the guard below compares them). The language moves from sql to plpgsql so that the function can raise.
-- ============================================================================

RESET ROLE;
SET LOCAL search_path = pg_catalog;

CREATE TEMP TABLE bh45_fn_before ON COMMIT DROP AS
SELECT p.oid, p.proowner, p.proacl::text AS proacl, p.prosecdef, p.provolatile, p.proconfig,
       pg_get_function_result(p.oid) AS result
  FROM pg_proc p WHERE p.oid = 'ledger.v_form_6111_report(date, date)'::regprocedure;

DO $$
BEGIN
  IF (SELECT l.lanname FROM pg_proc p JOIN pg_language l ON l.oid = p.prolang
       WHERE p.oid = 'ledger.v_form_6111_report(date, date)'::regprocedure) <> 'sql'
     OR strpos((SELECT prosrc FROM pg_proc WHERE oid = 'ledger.v_form_6111_report(date, date)'::regprocedure),
               'WHERE tb.form_6111_code IS NOT NULL') = 0 THEN
    RAISE EXCEPTION '0671: ledger.v_form_6111_report(date, date) is not the 0303 definition';
  END IF;
END
$$;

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
        CASE
          WHEN tb.account_class IN ('ASSET','LIABILITY','EQUITY') THEN
            CASE
              WHEN tb.closing_balance_agorot < 0 AND tb.form_6111_code_credit IS NOT NULL THEN tb.form_6111_code_credit
              WHEN tb.closing_balance_agorot > 0 AND tb.form_6111_code_debit  IS NOT NULL THEN tb.form_6111_code_debit
              ELSE tb.form_6111_code
            END
          ELSE tb.form_6111_code
        END AS effective_code,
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
      CASE
        WHEN tb.account_class IN ('ASSET','LIABILITY','EQUITY') THEN
          CASE
            WHEN tb.closing_balance_agorot < 0 AND tb.form_6111_code_credit IS NOT NULL THEN tb.form_6111_code_credit
            WHEN tb.closing_balance_agorot > 0 AND tb.form_6111_code_debit  IS NOT NULL THEN tb.form_6111_code_debit
            ELSE tb.form_6111_code
          END
        ELSE tb.form_6111_code
      END AS effective_code,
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
  b record;
  a record;
BEGIN
  SELECT * INTO b FROM bh45_fn_before;
  SELECT p.oid, p.proowner, p.proacl::text AS proacl, p.prosecdef, p.provolatile, p.proconfig, pg_get_function_result(p.oid) AS result
    INTO a FROM pg_proc p WHERE p.oid = 'ledger.v_form_6111_report(date, date)'::regprocedure;
  IF a.oid <> b.oid OR a.proowner <> b.proowner OR a.proacl IS DISTINCT FROM b.proacl OR a.prosecdef <> b.prosecdef
     OR a.provolatile <> b.provolatile OR a.proconfig IS DISTINCT FROM b.proconfig OR a.result <> b.result
     OR a.prosecdef OR a.provolatile <> 's' OR pg_get_userbyid(a.proowner) <> 'il_erp_owner'
     OR has_function_privilege('public', a.oid, 'EXECUTE') THEN
    RAISE EXCEPTION '0671: ledger.v_form_6111_report(date, date) lost its owner, grants, security, volatility, search path or result';
  END IF;
END
$$;
