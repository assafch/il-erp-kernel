-- ============================================================================
-- 0830 — BH-74: the 1.31 account export B110[1417] uses the one Form 6111 effective-code rule.
--
-- Defect: ledger.v_gl_export_b110(date, date) (live body from 0301) feeds B110 field 1417 of the 1.31 file
-- (src/ring1/open-format-131.ts). It picked the Form 6111 code with its own CASE: the credit-side code when the closing
-- balance is below 0, the debit-side code when above 0, else form_6111_code, for EVERY class and with no BANK rule.
-- Migration 0770 (BH-57 / BH-58) put the rule in ONE function, ledger.form_6111_effective_code, which the report
-- function ledger.v_form_6111_report(date, date) and the CPA view ledger.v_form_6111_report call. So:
--   - a profit-and-loss account with a side code got the side code in 1417; the report uses form_6111_code (or calls the
--     account unmapped when it has only a side code);
--   - a bank account in credit with no credit-side code got its asset code in 1417; the report calls it unmapped.
-- Rule: research/05-schema/01-ring1-ledger-core-spec.md table 15 (gl_accounts.form_6111_code is B110[1417]; the side
-- codes are for balance-sheet accounts); research/05-schema/05-api-mcp-audit-console-spec.md report 3 and test 34 (a
-- bank account in credit is short-term credit and needs form_6111_code_credit); 0770 header.
--
-- Fix: the export calls ledger.form_6111_effective_code with the same inputs as the report function: the account class,
-- the subledger kind, the closing balance for ASSET / LIABILITY / EQUITY and the movement in the range
-- (debit - credit) for REVENUE / COGS / EXPENSE, and the three code columns of ledger.v_trial_balance. Nothing else in
-- the function changes.
--
-- An account the report calls unmapped (the helper gives NULL): B110[1417] is written as for an account with no code
-- today (the exporter writes '0000' for NULL). Spec 01 §4.8 makes 1417 mandatory only for a taxpayer that must file
-- Form 6111, so the 1.31 export is NOT refused (the report function stays fail-closed, BH-45). The exporter counts the
-- accounts with a non-zero amount (the report's amount) and no effective code, and states the count in the Appendix 4
-- completion report (form6111UnmappedAccounts).
--
-- No fourth copy of the rule: the live functions and views whose source names form_6111_code_debit or
-- form_6111_code_credit are v_trial_balance / v_trial_balance_dynamic (they pass the columns through), the report
-- function and the CPA view (0770) and this function.
--
-- Built from pg_get_functiondef() of a DB migrated through 0770. Kept: the signature, RETURNS TABLE, LANGUAGE sql,
-- STABLE, SECURITY INVOKER, search path, owner and grants, and the l6_guard call first. Guard: the live body must be the
-- 0301 one (md5) before the replace; owner, ACL, security, volatility, search path and result shape are compared after.
-- The history loaded so far holds no 6111 code, so its re-export is byte-equal (1417 = 0000 before and after).
-- ============================================================================

RESET ROLE;
SET LOCAL search_path = pg_catalog;

DO $$
BEGIN
  IF (SELECT md5(prosrc) FROM pg_proc WHERE oid = 'ledger.v_gl_export_b110(date, date)'::regprocedure)
     <> 'd791e0054a8312efb005ca1acaaa6fb3' THEN
    RAISE EXCEPTION '0830: ledger.v_gl_export_b110(date, date) is not the 0301 definition';
  END IF;
END
$$;

CREATE TEMP TABLE bh74_before ON COMMIT DROP AS
SELECT p.oid, p.proowner AS owner, p.proacl::text AS acl, p.prosecdef AS secdef, p.provolatile AS vol, p.proconfig::text AS cfg,
       pg_get_function_result(p.oid) || ' / ' || pg_get_function_identity_arguments(p.oid) || ' / ' || l.lanname AS shape
  FROM pg_proc p JOIN pg_language l ON l.oid = p.prolang
 WHERE p.oid = 'ledger.v_gl_export_b110(date, date)'::regprocedure;

CREATE OR REPLACE FUNCTION ledger.v_gl_export_b110(p_from date, p_to date)
 RETURNS TABLE(tenant_id uuid, account_no character varying, account_name character varying, trial_balance_code character varying, trial_balance_desc character varying, street character varying, house_no character varying, city character varying, zip character varying, country character varying, country_code character, parent_account_no character varying, opening_balance_agorot bigint, total_debit_agorot bigint, total_credit_agorot bigint, form_6111_code character, counterparty_vat_id character, branch_code character varying, opening_balance_fx bigint, opening_fx_currency character, opening_fx_minor_units smallint)
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
  SELECT ledger.l6_guard('ledger.read');   -- L6 phase 2 (S1): READ
  WITH tb AS (
    SELECT * FROM ledger.v_trial_balance(p_from, p_to, false)
  ),
  fx_open AS (
    SELECT
      jl.tenant_id,
      jl.account_id,
      SUM(CASE jl.side WHEN 'DEBIT' THEN jl.fx_amount_minor ELSE -jl.fx_amount_minor END)::BIGINT AS fx_open_minor,
      MIN(jl.fx_currency_code)::CHAR(3) AS fx_ccy
    FROM ledger.journal_lines jl
    JOIN ledger.journal_entries je
      ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
    JOIN ledger.fiscal_periods fp
      ON fp.tenant_id = je.tenant_id AND fp.id = je.fiscal_period_id
    WHERE je.status = 'POSTED'
      AND jl.fx_currency_code IS NOT NULL
      AND (je.posting_date < p_from OR (je.posting_date = p_from AND fp.period_kind = 'OPENING'))
    GROUP BY jl.tenant_id, jl.account_id
    HAVING COUNT(DISTINCT jl.fx_currency_code) = 1
  )
  SELECT
    ga.tenant_id,
    ga.account_no,
    ga.account_name,
    ga.trial_balance_code,
    ga.trial_balance_desc,
    ga.street,
    ga.house_no,
    ga.city,
    ga.zip,
    ga.country,
    ga.country_code,
    pa.account_no AS parent_account_no,
    tb.opening_balance_agorot,
    tb.period_debit_agorot  AS total_debit_agorot,
    tb.period_credit_agorot AS total_credit_agorot,
    -- BH-74 (0830): the one effective-code rule (0770) with the inputs of ledger.v_form_6111_report(date, date);
    -- NULL (unmapped) is written as for an account with no code
    ledger.form_6111_effective_code(tb.account_class, tb.subledger_kind,
      CASE
        WHEN tb.account_class IN ('ASSET','LIABILITY','EQUITY') THEN tb.closing_balance_agorot
        ELSE (tb.period_debit_agorot - tb.period_credit_agorot)
      END,
      tb.form_6111_code, tb.form_6111_code_debit, tb.form_6111_code_credit) AS form_6111_code,
    ga.counterparty_vat_id,
    b.branch_code,
    CASE WHEN ga.is_single_fx_currency THEN COALESCE(fxo.fx_open_minor, 0) ELSE NULL END AS opening_balance_fx,
    CASE WHEN ga.is_single_fx_currency THEN COALESCE(fxo.fx_ccy, CASE WHEN ga.default_currency <> 'ILS' THEN ga.default_currency ELSE NULL END) ELSE NULL END AS opening_fx_currency,
    cur.minor_units AS opening_fx_minor_units
  FROM ledger.gl_accounts ga
  JOIN tb
    ON tb.tenant_id = ga.tenant_id AND tb.account_id = ga.id
  LEFT JOIN ledger.gl_accounts pa
    ON pa.tenant_id = ga.tenant_id AND pa.id = ga.parent_account_id
  LEFT JOIN ledger.branches b
    ON b.tenant_id = ga.tenant_id AND b.id = ga.branch_id
  LEFT JOIN fx_open fxo
    ON fxo.tenant_id = ga.tenant_id AND fxo.account_id = ga.id
  LEFT JOIN ledger.currencies cur
    ON cur.code = COALESCE(fxo.fx_ccy, ga.default_currency)
  ORDER BY ga.account_no;
$function$;

DO $$
DECLARE
  f oid := 'ledger.v_gl_export_b110(date, date)'::regprocedure;
  h oid := 'ledger.form_6111_effective_code(text, text, bigint, character, character, character)'::regprocedure;
  v_missing text;
BEGIN
  IF (SELECT count(*) FROM bh74_before) <> 1
     OR EXISTS (SELECT 1 FROM bh74_before b
                  JOIN pg_proc p ON p.oid = b.oid JOIN pg_language l ON l.oid = p.prolang
                 WHERE p.proowner IS DISTINCT FROM b.owner OR p.proacl::text IS DISTINCT FROM b.acl
                    OR p.prosecdef IS DISTINCT FROM b.secdef OR p.provolatile IS DISTINCT FROM b.vol
                    OR p.proconfig::text IS DISTINCT FROM b.cfg
                    OR pg_get_function_result(p.oid) || ' / ' || pg_get_function_identity_arguments(p.oid) || ' / ' || l.lanname
                       IS DISTINCT FROM b.shape)
     OR strpos((SELECT prosrc FROM pg_proc WHERE oid = f), E'\n  SELECT ledger.l6_guard(''ledger.read'');') <> 1
     OR strpos((SELECT prosrc FROM pg_proc WHERE oid = f), 'ga.form_6111_code_credit') > 0 THEN
    RAISE EXCEPTION '0830: ledger.v_gl_export_b110 lost its owner, grants, security, volatility, search path, shape or guard';
  END IF;
  -- every role that runs the export can run the rule (both run as the invoker)
  SELECT string_agg(rolname::text, ', ' ORDER BY rolname) INTO v_missing
    FROM pg_roles
   WHERE NOT rolsuper AND rolname !~ '^pg_'
     AND has_function_privilege(oid, f, 'EXECUTE')
     AND NOT has_function_privilege(oid, h, 'EXECUTE');
  IF v_missing IS NOT NULL THEN
    RAISE EXCEPTION '0830: roles that run ledger.v_gl_export_b110 cannot run ledger.form_6111_effective_code: %', v_missing;
  END IF;
END
$$;
