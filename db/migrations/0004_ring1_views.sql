-- ============================================================================
-- il-erp-kernel | Ring 1: Ledger Core
-- Migration 0004: Security-Invoker Reporting & Statutory Export Views/Functions
-- Every View uses `WITH (security_invoker = true)` and filters `je.status = 'POSTED'`!
-- Single date-cutoff predicate shared between B100, B110, Trial Balance, and Form 6111.
-- ============================================================================

SET LOCAL ROLE il_erp_owner;

-- ----------------------------------------------------------------------------
-- 1. v_trial_balance(p_from, p_to, p_include_closing) (ADJ-08, ADJ-10, ADJ-17)
--    SECURITY INVOKER: executes strictly under caller's RLS policy!
--    Mathematical Invariant:
--      OpeningSet = posting_date < p_from OR (posting_date = p_from AND period_kind = 'OPENING')
--      PeriodSet  = posting_date BETWEEN p_from AND p_to
--                   AND NOT (posting_date = p_from AND period_kind = 'OPENING')
--                   AND (p_include_closing OR period_kind <> 'CLOSING')
--      opening_balance_agorot + period_debit_agorot - period_credit_agorot = closing_balance_agorot
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.v_trial_balance(
  p_from            DATE,
  p_to              DATE,
  p_include_closing BOOLEAN DEFAULT false
)
RETURNS TABLE (
  tenant_id              UUID,
  account_id             UUID,
  account_no             VARCHAR(15),
  account_name           VARCHAR(50),
  account_class          TEXT,
  normal_side            TEXT,
  subledger_kind         TEXT,
  trial_balance_code     VARCHAR(15),
  trial_balance_desc     VARCHAR(30),
  form_6111_code         CHAR(4),
  form_6111_code_credit  CHAR(4),
  form_6111_code_debit   CHAR(4),
  opening_balance_agorot BIGINT,
  period_debit_agorot    BIGINT,
  period_credit_agorot   BIGINT,
  closing_balance_agorot BIGINT
)
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
  WITH posted_lines AS (
    SELECT
      jl.tenant_id,
      jl.account_id,
      jl.side,
      jl.base_amount_agorot,
      je.posting_date,
      fp.period_kind
    FROM ledger.journal_lines jl
    JOIN ledger.journal_entries je
      ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
    JOIN ledger.fiscal_periods fp
      ON fp.tenant_id = je.tenant_id AND fp.id = je.fiscal_period_id
    WHERE je.status = 'POSTED'
      AND je.posting_date <= p_to
  ),
  agg AS (
    SELECT
      pl.tenant_id,
      pl.account_id,
      COALESCE(SUM(
        CASE WHEN pl.side = 'DEBIT' THEN pl.base_amount_agorot ELSE -pl.base_amount_agorot END
      ) FILTER (
        WHERE pl.posting_date < p_from
           OR (pl.posting_date = p_from AND pl.period_kind = 'OPENING')
      ), 0)::BIGINT AS opening_balance_agorot,
      COALESCE(SUM(pl.base_amount_agorot) FILTER (
        WHERE pl.side = 'DEBIT'
          AND pl.posting_date BETWEEN p_from AND p_to
          AND NOT (pl.posting_date = p_from AND pl.period_kind = 'OPENING')
          AND (p_include_closing OR pl.period_kind <> 'CLOSING')
      ), 0)::BIGINT AS period_debit_agorot,
      COALESCE(SUM(pl.base_amount_agorot) FILTER (
        WHERE pl.side = 'CREDIT'
          AND pl.posting_date BETWEEN p_from AND p_to
          AND NOT (pl.posting_date = p_from AND pl.period_kind = 'OPENING')
          AND (p_include_closing OR pl.period_kind <> 'CLOSING')
      ), 0)::BIGINT AS period_credit_agorot
    FROM posted_lines pl
    GROUP BY pl.tenant_id, pl.account_id
  )
  SELECT
    ga.tenant_id,
    ga.id AS account_id,
    ga.account_no,
    ga.account_name,
    ga.account_class,
    ga.normal_side,
    ga.subledger_kind,
    ga.trial_balance_code,
    ga.trial_balance_desc,
    ga.form_6111_code,
    ga.form_6111_code_credit,
    ga.form_6111_code_debit,
    COALESCE(a.opening_balance_agorot, 0)::BIGINT AS opening_balance_agorot,
    COALESCE(a.period_debit_agorot, 0)::BIGINT    AS period_debit_agorot,
    COALESCE(a.period_credit_agorot, 0)::BIGINT   AS period_credit_agorot,
    (COALESCE(a.opening_balance_agorot, 0) + COALESCE(a.period_debit_agorot, 0) - COALESCE(a.period_credit_agorot, 0))::BIGINT AS closing_balance_agorot
  FROM ledger.gl_accounts ga
  LEFT JOIN agg a
    ON a.tenant_id = ga.tenant_id AND a.account_id = ga.id
  ORDER BY ga.account_no;
$$;

-- ----------------------------------------------------------------------------
-- 2. v_open_items (WITH security_invoker = true; signed allocation math — ADJ-07, Test #10, #15)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE VIEW ledger.v_open_items
WITH (security_invoker = true)
AS
WITH active_allocs AS (
  SELECT
    rl.tenant_id,
    rl.journal_line_id,
    SUM(rl.allocated_signed_agorot)::BIGINT AS allocated_signed_agorot,
    SUM(rl.allocated_fx_signed_minor)::BIGINT AS allocated_fx_signed_minor
  FROM ledger.reconciliation_lines rl
  JOIN ledger.reconciliations r
    ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
  WHERE r.status = 'ACTIVE'
  GROUP BY rl.tenant_id, rl.journal_line_id
)
SELECT
  jl.tenant_id,
  jl.id AS journal_line_id,
  jl.journal_entry_id,
  je.entry_no,
  jl.line_no,
  jl.account_id,
  ga.account_no,
  ga.account_name,
  je.posting_date,
  COALESCE(jl.line_value_date, je.value_date) AS value_date,
  COALESCE(NULLIF(jl.line_ref_1, ''), je.ref_1) AS ref_1,
  COALESCE(NULLIF(jl.line_memo, ''), je.description) AS memo,
  jl.side,
  (CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END)::BIGINT AS line_signed_agorot,
  COALESCE(aa.allocated_signed_agorot, 0)::BIGINT AS allocated_signed_agorot,
  ((CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END) - COALESCE(aa.allocated_signed_agorot, 0))::BIGINT AS open_signed_agorot,
  jl.fx_currency_code,
  CASE
    WHEN jl.fx_amount_minor IS NULL THEN NULL
    WHEN jl.side = 'DEBIT' THEN jl.fx_amount_minor
    ELSE -jl.fx_amount_minor
  END::BIGINT AS line_fx_signed_minor,
  CASE
    WHEN jl.fx_amount_minor IS NULL THEN NULL
    ELSE (
      (CASE jl.side WHEN 'DEBIT' THEN jl.fx_amount_minor ELSE -jl.fx_amount_minor END)
      - COALESCE(aa.allocated_fx_signed_minor, 0)
    )
  END::BIGINT AS open_fx_signed_minor
FROM ledger.journal_lines jl
JOIN ledger.journal_entries je
  ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
JOIN ledger.gl_accounts ga
  ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
LEFT JOIN active_allocs aa
  ON aa.tenant_id = jl.tenant_id AND aa.journal_line_id = jl.id
WHERE je.status = 'POSTED'
  AND ((CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END) - COALESCE(aa.allocated_signed_agorot, 0)) <> 0;

-- ----------------------------------------------------------------------------
-- 3. v_gl_export_b100 (Single unified 1.31 predicate — ADJ-10, ADJ-15, ADJ-16)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.v_gl_export_b100(
  p_from DATE,
  p_to   DATE
)
RETURNS TABLE (
  tenant_id           UUID,
  entry_no            BIGINT,
  line_no             INTEGER,
  batch_no            INTEGER,
  entry_type_label    VARCHAR(15),
  ref_1               VARCHAR(20),
  ref_1_doc_type      CHAR(3),
  ref_2               VARCHAR(20),
  ref_2_doc_type      CHAR(3),
  description         VARCHAR(50),
  posting_date        DATE,
  value_date          DATE,
  account_no          VARCHAR(15),
  counter_account_no  VARCHAR(15),
  dc_indicator        CHAR(1),
  fx_currency_code    CHAR(3),
  fx_minor_units      SMALLINT,
  base_amount_agorot  BIGINT,
  fx_amount_minor     BIGINT,
  quantity_scaled     BIGINT,
  reconciliation_1    VARCHAR(10),
  reconciliation_2    VARCHAR(10),
  branch_code         VARCHAR(7),
  entry_creation_date DATE,
  operator_username   VARCHAR(9)
)
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
  SELECT
    je.tenant_id,
    je.entry_no,
    jl.line_no,
    COALESCE(je.batch_no, 0)::INTEGER AS batch_no,
    je.entry_type_label,
    COALESCE(NULLIF(jl.line_ref_1, ''), je.ref_1) AS ref_1,
    je.ref_1_doc_type,
    COALESCE(NULLIF(jl.line_ref_2, ''), je.ref_2) AS ref_2,
    je.ref_2_doc_type,
    COALESCE(NULLIF(jl.line_memo, ''), je.description) AS description,
    je.posting_date,
    COALESCE(jl.line_value_date, je.value_date) AS value_date,
    ga.account_no,
    ca.account_no AS counter_account_no,
    (CASE jl.side WHEN 'DEBIT' THEN '1' ELSE '2' END)::CHAR(1) AS dc_indicator,
    jl.fx_currency_code,
    cur.minor_units AS fx_minor_units,
    jl.base_amount_agorot,
    jl.fx_amount_minor,
    jl.quantity_scaled,
    COALESCE(
      (
        SELECT MAX(r.recon_no)::text
          FROM ledger.reconciliation_lines rl
          JOIN ledger.reconciliations r
            ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
         WHERE rl.tenant_id = jl.tenant_id
           AND rl.journal_line_id = jl.id
           AND r.recon_scope = 'INTERNAL'
           AND r.status = 'ACTIVE'
           AND r.recon_date <= p_to
      ),
      jl.legacy_recon1
    )::VARCHAR(10) AS reconciliation_1,
    jl.legacy_recon2 AS reconciliation_2,
    b.branch_code,
    COALESCE(je.legacy_created_on, (je.system_created_at AT TIME ZONE 'Asia/Jerusalem')::date) AS entry_creation_date,
    u.username AS operator_username
  FROM ledger.journal_lines jl
  JOIN ledger.journal_entries je
    ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
  JOIN ledger.fiscal_periods fp
    ON fp.tenant_id = je.tenant_id AND fp.id = je.fiscal_period_id
  JOIN ledger.gl_accounts ga
    ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
  LEFT JOIN ledger.gl_accounts ca
    ON ca.tenant_id = jl.tenant_id AND ca.id = jl.counter_account_id
  LEFT JOIN ledger.currencies cur
    ON cur.code = jl.fx_currency_code
  LEFT JOIN ledger.branches b
    ON b.tenant_id = je.tenant_id AND b.id = je.branch_id
  JOIN ledger.users u
    ON u.tenant_id = je.tenant_id AND u.id = je.posted_by
  WHERE je.status = 'POSTED'
    AND je.posting_date BETWEEN p_from AND p_to
    AND NOT (je.posting_date = p_from AND fp.period_kind = 'OPENING')
    AND fp.period_kind <> 'CLOSING'
  ORDER BY je.entry_no, jl.line_no;
$$;

-- ----------------------------------------------------------------------------
-- 4. v_gl_export_b110 (Derived from IDENTICAL predicate as v_trial_balance & v_gl_export_b100!)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.v_gl_export_b110(
  p_from DATE,
  p_to   DATE
)
RETURNS TABLE (
  tenant_id               UUID,
  account_no              VARCHAR(15),
  account_name            VARCHAR(50),
  trial_balance_code      VARCHAR(15),
  trial_balance_desc      VARCHAR(30),
  street                  VARCHAR(50),
  house_no                VARCHAR(10),
  city                    VARCHAR(30),
  zip                     VARCHAR(8),
  country                 VARCHAR(30),
  country_code            CHAR(2),
  parent_account_no       VARCHAR(15),
  opening_balance_agorot  BIGINT,
  total_debit_agorot      BIGINT,
  total_credit_agorot     BIGINT,
  form_6111_code          CHAR(4),
  counterparty_vat_id     CHAR(9),
  branch_code             VARCHAR(7),
  opening_balance_fx      BIGINT,
  opening_fx_currency     CHAR(3),
  opening_fx_minor_units  SMALLINT
)
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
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
    CASE
      WHEN tb.closing_balance_agorot < 0 AND ga.form_6111_code_credit IS NOT NULL THEN ga.form_6111_code_credit
      WHEN tb.closing_balance_agorot > 0 AND ga.form_6111_code_debit  IS NOT NULL THEN ga.form_6111_code_debit
      ELSE ga.form_6111_code
    END AS form_6111_code,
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
$$;

-- ----------------------------------------------------------------------------
-- 5. v_form_6111_report(p_from, p_to) — Reclassifies Bank Overdraft (credit)
--    & Supplier Debit / VAT Refund (debit) dynamically, P&L NOT zeroed by seq 14!
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.v_form_6111_report(
  p_from DATE,
  p_to   DATE
)
RETURNS TABLE (
  form_6111_code    CHAR(4),
  statement_section TEXT,
  description_he    TEXT,
  amount_agorot     BIGINT,
  amount_nis        BIGINT
)
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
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
$$;

-- Grants for all runtime roles
GRANT SELECT ON ledger.v_open_items
  TO il_erp_guard, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier3_post, il_erp_cpa_auditor;

GRANT EXECUTE ON FUNCTION
  ledger.v_trial_balance(DATE, DATE, BOOLEAN),
  ledger.v_gl_export_b100(DATE, DATE),
  ledger.v_gl_export_b110(DATE, DATE),
  ledger.v_form_6111_report(DATE, DATE)
TO il_erp_guard, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier3_post, il_erp_cpa_auditor;

RESET ROLE;
