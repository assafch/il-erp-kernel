-- ============================================================================
-- il-erp-kernel | Ring 2: Documents, SHAAM v2, e-Sign, Checks, 856 & AP Inbox
-- Migration 0009: Security-Invoker Views (v_customer_obligo, 1.31 C100/D110/D120,
--                 and Form 856 / 102 Reporting Views)
-- ============================================================================

SET LOCAL ROLE il_erp_owner;

-- ----------------------------------------------------------------------------
-- 1. v_customer_obligo (WITH security_invoker = true — R2-ADJ-12, Test #20!)
--    Aggregated at credit_group_id = COALESCE(billing_customer_id, id):
--    + GL AR balance across all group customers
--    + Open incoming checks (IN_DRAWER, DEPOSITED_CUSTODY)
--    + Open unfulfilled 100 Sales Orders (incl. VAT & doc discount)
--    + Open uninvoiced 200 Delivery Notes (excl. NON_SALE_DELIVERY, excl. 340 reservations,
--      minus 210 returns, minus quantities already linked to FINALIZED or PENDING_SHAAM 305/310!)
--    + PENDING_SHAAM invoices (305/310/320)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE VIEW ledger.v_customer_obligo
WITH (security_invoker = true)
AS
WITH cust_groups AS (
  SELECT
    c.tenant_id,
    c.id AS customer_id,
    COALESCE(c.billing_customer_id, c.id) AS credit_group_id,
    c.gl_account_id
  FROM ledger.customers c
),
gl_ar AS (
  SELECT
    cg.tenant_id,
    cg.credit_group_id,
    COALESCE(SUM(CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END), 0)::BIGINT AS gl_ar_agorot
  FROM cust_groups cg
  JOIN ledger.journal_lines jl
    ON jl.tenant_id = cg.tenant_id AND jl.account_id = cg.gl_account_id
  JOIN ledger.journal_entries je
    ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id AND je.status = 'POSTED'
  GROUP BY cg.tenant_id, cg.credit_group_id
),
open_checks AS (
  SELECT
    cg.tenant_id,
    cg.credit_group_id,
    COALESCE(SUM(ch.base_agorot), 0)::BIGINT AS open_checks_agorot
  FROM cust_groups cg
  JOIN ledger.checks ch
    ON ch.tenant_id = cg.tenant_id
   AND ch.customer_id = cg.customer_id
   AND ch.direction = 'INCOMING'
   AND ch.status IN ('IN_DRAWER', 'DEPOSITED_CUSTODY')
  GROUP BY cg.tenant_id, cg.credit_group_id
),
pending_shaam AS (
  SELECT
    cg.tenant_id,
    cg.credit_group_id,
    COALESCE(SUM(d.total_inc_vat_agorot), 0)::BIGINT AS pending_shaam_agorot
  FROM cust_groups cg
  JOIN ledger.documents d
    ON d.tenant_id = cg.tenant_id
   AND d.customer_id = cg.customer_id
   AND d.status = 'PENDING_SHAAM'
   AND d.doc_type IN ('305', '310', '320')
  GROUP BY cg.tenant_id, cg.credit_group_id
),
open_orders_and_dn AS (
  SELECT
    cg.tenant_id,
    cg.credit_group_id,
    COALESCE(SUM(
      CASE
        WHEN d.doc_type = '100' THEN
          GREATEST(0,
            ledger.round_half_up_div(
              ((dl.line_total_ex_vat_agorot - dl.line_doc_discount_alloc_agorot + dl.line_vat_agorot)::numeric)
              * GREATEST(0, dl.quantity_scaled4 - COALESCE(ful.used_qty, 0))::numeric,
              NULLIF(ABS(dl.quantity_scaled4), 0)::numeric
            )
          )
        ELSE 0
      END
    ), 0)::BIGINT AS open_orders_agorot,
    COALESCE(SUM(
      CASE
        WHEN d.doc_type IN ('200', '205') AND COALESCE(ds.series_purpose, 'STANDARD') <> 'NON_SALE_DELIVERY' THEN
          GREATEST(0,
            ledger.round_half_up_div(
              ((dl.line_total_ex_vat_agorot - dl.line_doc_discount_alloc_agorot + dl.line_vat_agorot)::numeric)
              * GREATEST(0, dl.quantity_scaled4 - COALESCE(ful.used_qty, 0))::numeric,
              NULLIF(ABS(dl.quantity_scaled4), 0)::numeric
            )
          )
        ELSE 0
      END
    ), 0)::BIGINT AS open_delivery_notes_agorot
  FROM cust_groups cg
  JOIN ledger.documents d
    ON d.tenant_id = cg.tenant_id
   AND d.customer_id = cg.customer_id
   AND d.status = 'FINALIZED'
   AND d.doc_type IN ('100', '200', '205')
  LEFT JOIN ledger.document_series ds
    ON ds.tenant_id = d.tenant_id AND ds.id = d.series_id
  JOIN ledger.document_lines dl
    ON dl.tenant_id = d.tenant_id AND dl.document_id = d.id AND dl.quantity_scaled4 > 0
  -- Exclude 200 lines fulfilling a 340 Reservation Invoice (already billed in GL AR!)
  LEFT JOIN LATERAL (
    SELECT 1 AS is_res
      FROM ledger.document_line_links rl
      JOIN ledger.documents sd ON sd.tenant_id = rl.tenant_id AND sd.id = rl.source_doc_id
     WHERE rl.tenant_id = dl.tenant_id
       AND rl.target_doc_id = d.id
       AND (rl.target_line_id = dl.id OR rl.target_line_id IS NULL)
       AND rl.link_kind = 'RESERVATION_FULFILLMENT'
       AND sd.doc_type = '340'
       AND sd.status = 'FINALIZED'
     LIMIT 1
  ) res340 ON true
  LEFT JOIN LATERAL (
    SELECT COALESCE(SUM(ABS(dll.linked_qty_scaled4)), 0)::BIGINT AS used_qty
      FROM ledger.document_line_links dll
      JOIN ledger.documents td ON td.tenant_id = dll.tenant_id AND td.id = dll.target_doc_id
     WHERE dll.tenant_id = dl.tenant_id
       AND dll.source_line_id = dl.id
       AND dll.link_kind IN ('FULFILLMENT', 'CONSOLIDATION', 'RETURN_AGAINST')
       AND td.status IN ('FINALIZED', 'PENDING_SHAAM')
  ) ful ON true
  WHERE res340.is_res IS NULL
  GROUP BY cg.tenant_id, cg.credit_group_id
)
SELECT
  b.tenant_id,
  b.id AS credit_group_id,
  b.customer_no AS billing_customer_no,
  b.legal_name AS billing_customer_name,
  b.credit_limit_agorot,
  b.credit_hold,
  COALESCE(g.gl_ar_agorot, 0)::BIGINT                 AS gl_ar_agorot,
  COALESCE(oc.open_checks_agorot, 0)::BIGINT          AS open_checks_agorot,
  COALESCE(oo.open_orders_agorot, 0)::BIGINT          AS open_orders_agorot,
  COALESCE(oo.open_delivery_notes_agorot, 0)::BIGINT  AS open_delivery_notes_agorot,
  COALESCE(ps.pending_shaam_agorot, 0)::BIGINT        AS pending_shaam_agorot,
  (
    COALESCE(g.gl_ar_agorot, 0)
    + COALESCE(oc.open_checks_agorot, 0)
    + COALESCE(oo.open_orders_agorot, 0)
    + COALESCE(oo.open_delivery_notes_agorot, 0)
    + COALESCE(ps.pending_shaam_agorot, 0)
  )::BIGINT AS total_obligo_agorot
FROM ledger.customers b
LEFT JOIN gl_ar g               ON g.tenant_id  = b.tenant_id AND g.credit_group_id  = b.id
LEFT JOIN open_checks oc        ON oc.tenant_id = b.tenant_id AND oc.credit_group_id = b.id
LEFT JOIN open_orders_and_dn oo ON oo.tenant_id = b.tenant_id AND oo.credit_group_id = b.id
LEFT JOIN pending_shaam ps      ON ps.tenant_id = b.tenant_id AND ps.credit_group_id = b.id
WHERE b.billing_customer_id IS NULL;

-- ----------------------------------------------------------------------------
-- 2. Open Format 1.31 Document Export Views (C100, D110, D120) — SECURITY INVOKER
--    Maps 332 -> 300 (R2-ADJ-04), Asia/Jerusalem 1205/1206, deterministic header_line_link_id!
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.v_doc_export_c100(p_from DATE, p_to DATE)
RETURNS TABLE (
  tenant_id                     UUID,
  document_id                   UUID,
  header_line_link_id           INTEGER,
  doc_type_131                  CHAR(3),
  doc_no                        VARCHAR(20),
  issue_date_il                 DATE,
  issue_time_il                 CHAR(4),
  counterparty_name             VARCHAR(50),
  street                        VARCHAR(50),
  house_no                      VARCHAR(10),
  city                          VARCHAR(30),
  zip                           VARCHAR(8),
  country                       VARCHAR(30),
  country_code                  CHAR(2),
  phone                         VARCHAR(15),
  counterparty_vat_id           CHAR(9),
  value_date                    DATE,
  fx_total_minor                BIGINT,
  fx_currency_code              CHAR(3),
  fx_minor_units                SMALLINT,
  amount_before_discount_agorot BIGINT,
  doc_discount_agorot           BIGINT,
  amount_after_discount_agorot  BIGINT,
  vat_amount_agorot             BIGINT,
  total_inc_vat_agorot          BIGINT,
  withholding_tax_agorot        BIGINT,
  counterparty_account_key      VARCHAR(15),
  reconciliation_field          VARCHAR(10),
  is_cancelled_1228             BOOLEAN,
  doc_date                      DATE,
  branch_code                   VARCHAR(7),
  operator_username             VARCHAR(9)
)
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
  SELECT
    d.tenant_id,
    d.id AS document_id,
    ROW_NUMBER() OVER (ORDER BY d.doc_date, d.doc_type, d.doc_no, d.id)::INTEGER AS header_line_link_id,
    (CASE WHEN d.doc_type = '332' THEN '300' ELSE d.doc_type END)::CHAR(3) AS doc_type_131,
    d.doc_no,
    (d.issue_timestamp AT TIME ZONE 'Asia/Jerusalem')::date AS issue_date_il,
    to_char(d.issue_timestamp AT TIME ZONE 'Asia/Jerusalem', 'HH24MI')::CHAR(4) AS issue_time_il,
    d.snapshot_name AS counterparty_name,
    d.snapshot_street AS street,
    d.snapshot_house_no AS house_no,
    d.snapshot_city AS city,
    d.snapshot_zip AS zip,
    d.snapshot_country AS country,
    d.snapshot_country_code AS country_code,
    d.snapshot_phone AS phone,
    d.snapshot_vat_id AS counterparty_vat_id,
    d.value_date,
    CASE WHEN d.currency_code <> 'ILS' THEN d.fx_total_minor ELSE NULL END AS fx_total_minor,
    CASE WHEN d.currency_code <> 'ILS' THEN d.currency_code  ELSE NULL END AS fx_currency_code,
    cur.minor_units AS fx_minor_units,
    d.amount_before_discount_agorot,
    d.doc_discount_agorot,
    d.amount_after_discount_agorot,
    d.vat_amount_agorot,
    d.total_inc_vat_agorot,
    d.withholding_tax_agorot,
    d.snapshot_account_key AS counterparty_account_key,
    d.legacy_recon_field AS reconciliation_field,
    d.is_cancelled_1228,
    d.doc_date,
    b.branch_code,
    u.username AS operator_username
  FROM ledger.documents d
  LEFT JOIN ledger.currencies cur ON cur.code = d.currency_code
  LEFT JOIN ledger.branches b     ON b.tenant_id = d.tenant_id AND b.id = d.branch_id
  JOIN ledger.users u             ON u.tenant_id = d.tenant_id AND u.id = COALESCE(d.finalized_by, d.created_by)
  WHERE d.status IN ('FINALIZED', 'CANCELLED_BEFORE_ISSUE', 'VOIDED_ORDER')
    AND d.doc_date BETWEEN p_from AND p_to
  ORDER BY d.doc_date, d.doc_type, d.doc_no, d.id;
$$;

CREATE OR REPLACE FUNCTION ledger.v_doc_export_d110(p_from DATE, p_to DATE)
RETURNS TABLE (
  tenant_id                UUID,
  document_id              UUID,
  header_line_link_id      INTEGER,
  doc_type_131             CHAR(3),
  doc_no                   VARCHAR(20),
  line_no                  INTEGER,
  base_doc_type_131        CHAR(3),
  base_doc_no              VARCHAR(20),
  base_doc_branch_code     VARCHAR(7),
  transaction_type         CHAR(1),
  internal_sku             VARCHAR(20),
  description              VARCHAR(30),
  manufacturer_name        VARCHAR(50),
  serial_number            VARCHAR(30),
  trans_uom_desc           VARCHAR(20),
  quantity_scaled4         BIGINT,
  unit_price_ex_vat_micros BIGINT,
  line_discount_agorot     BIGINT,
  line_total_ex_vat_agorot BIGINT,
  vat_rate_bps_snapshot    INTEGER,
  branch_code              VARCHAR(7),
  doc_date                 DATE
)
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
  WITH hdr AS (
    SELECT * FROM ledger.v_doc_export_c100(p_from, p_to)
  )
  SELECT
    dl.tenant_id,
    dl.document_id,
    h.header_line_link_id,
    h.doc_type_131,
    h.doc_no,
    dl.line_no,
    (CASE WHEN sd.doc_type = '332' THEN '300' ELSE sd.doc_type END)::CHAR(3) AS base_doc_type_131,
    sd.doc_no AS base_doc_no,
    sb.branch_code AS base_doc_branch_code,
    dl.transaction_type,
    dl.sku_snapshot AS internal_sku,
    dl.description,
    dl.manufacturer_name,
    dl.serial_number,
    dl.trans_uom_desc,
    dl.quantity_scaled4,
    dl.unit_price_ex_vat_micros,
    dl.line_discount_agorot,
    dl.line_total_ex_vat_agorot,
    dl.vat_rate_bps_snapshot,
    h.branch_code,
    h.doc_date
  FROM hdr h
  JOIN ledger.document_lines dl
    ON dl.tenant_id = h.tenant_id AND dl.document_id = h.document_id
  LEFT JOIN ledger.document_line_links dll
    ON dll.tenant_id = dl.tenant_id AND dll.target_line_id = dl.id AND dll.is_primary_base_doc = true
  LEFT JOIN ledger.documents sd
    ON sd.tenant_id = dll.tenant_id AND sd.id = dll.source_doc_id
  LEFT JOIN ledger.branches sb
    ON sb.tenant_id = sd.tenant_id AND sb.id = sd.branch_id
  ORDER BY h.header_line_link_id, dl.line_no;
$$;

CREATE OR REPLACE FUNCTION ledger.v_doc_export_d120(p_from DATE, p_to DATE)
RETURNS TABLE (
  tenant_id           UUID,
  document_id         UUID,
  header_line_link_id INTEGER,
  doc_type_131        CHAR(3),
  doc_no              VARCHAR(20),
  payment_line_no     INTEGER,
  payment_method      CHAR(1),
  bank_code           INTEGER,
  bank_branch         INTEGER,
  bank_account_norm   VARCHAR(15),
  check_no_norm       VARCHAR(10),
  due_date            DATE,
  amount_agorot       BIGINT,
  acquirer_code       CHAR(1),
  card_brand_name     VARCHAR(20),
  credit_tx_type      CHAR(1),
  branch_code         VARCHAR(7),
  doc_date            DATE
)
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
  WITH hdr AS (
    SELECT * FROM ledger.v_doc_export_c100(p_from, p_to)
  )
  SELECT
    dp.tenant_id,
    dp.document_id,
    h.header_line_link_id,
    h.doc_type_131,
    h.doc_no,
    dp.payment_line_no,
    dp.payment_method,
    dp.bank_code,
    dp.bank_branch,
    dp.bank_account_norm,
    dp.check_no_norm,
    dp.due_date,
    dp.amount_agorot,
    dp.acquirer_code,
    dp.card_brand_name,
    dp.credit_tx_type,
    h.branch_code,
    h.doc_date
  FROM hdr h
  JOIN ledger.document_payments dp
    ON dp.tenant_id = h.tenant_id AND dp.document_id = h.document_id
  ORDER BY h.header_line_link_id, dp.payment_line_no;
$$;

-- ----------------------------------------------------------------------------
-- 3. Form 856 (2026 Edition) Reporting Functions — SECURITY INVOKER
--    Combines withholding_tax_ledger + Ring 1 year-end supplier credit balance (60.14)!
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.v_form_856_detail(p_tax_year SMALLINT)
RETURNS TABLE (
  supplier_id                  UUID,
  residency_code_856           CHAR(1),
  entity_type_856              CHAR(1),
  recipient_tax_id             CHAR(9),
  form856_supplier_num         VARCHAR(14),
  recipient_name               VARCHAR(50),
  latin_name_856               VARCHAR(22),
  street_and_house             TEXT,
  city                         VARCHAR(30),
  deduction_type_code          CHAR(2),
  withholding_rate_pct_applied SMALLINT,
  assessing_office_name_code   VARCHAR(12),
  occupation_856               VARCHAR(14),
  gross_payment_agorot         BIGINT,
  tax_withheld_agorot          BIGINT,
  bank_withheld_tax_agorot     BIGINT,
  vat_reg6a_agorot             BIGINT,
  surtax_all_sources_agorot    BIGINT,
  surtax_capital_agorot        BIGINT,
  year_end_credit_bal_agorot   BIGINT
)
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
  WITH year_end_tb AS (
    SELECT account_id, closing_balance_agorot
      FROM ledger.v_trial_balance(
        make_date(p_tax_year::int, 1, 1),
        make_date(p_tax_year::int, 12, 31),
        false
      )
  ),
  grouped AS (
    SELECT
      w.tenant_id,
      w.supplier_id,
      w.deduction_type_code,
      w.withholding_rate_pct_applied,
      SUM(w.gross_payment_inc_vat_agorot)::BIGINT AS gross_ag,
      SUM(w.tax_withheld_agorot)::BIGINT          AS tax_ag,
      SUM(w.bank_withheld_tax_agorot)::BIGINT     AS bank_tax_ag,
      SUM(w.vat_reg6a_agorot)::BIGINT             AS v6a_ag,
      SUM(w.surtax_all_sources_agorot)::BIGINT    AS sur_all_ag,
      SUM(w.surtax_capital_agorot)::BIGINT        AS sur_cap_ag,
      ROW_NUMBER() OVER (PARTITION BY w.supplier_id ORDER BY w.deduction_type_code, w.withholding_rate_pct_applied) AS sup_rn
    FROM ledger.withholding_tax_ledger w
    WHERE w.tax_year = p_tax_year
    GROUP BY w.tenant_id, w.supplier_id, w.deduction_type_code, w.withholding_rate_pct_applied
    HAVING SUM(w.gross_payment_inc_vat_agorot) <> 0 OR SUM(w.tax_withheld_agorot) <> 0
  )
  SELECT
    g.supplier_id,
    s.residency_code_856,
    s.entity_type_856,
    CASE WHEN g.deduction_type_code IN ('07','08') THEN '999999999'::char(9)
         ELSE COALESCE(s.income_tax_file_no, s.vat_id, '000000000'::char(9))
    END AS recipient_tax_id,
    s.form856_supplier_num,
    s.legal_name AS recipient_name,
    s.latin_name_856,
    TRIM(COALESCE(s.street, '') || ' ' || COALESCE(s.house_no, '')) AS street_and_house,
    s.city,
    g.deduction_type_code,
    g.withholding_rate_pct_applied,
    s.assessing_office_name_code,
    s.occupation_856,
    g.gross_ag AS gross_payment_agorot,
    g.tax_ag AS tax_withheld_agorot,
    g.bank_tax_ag AS bank_withheld_tax_agorot,
    g.v6a_ag AS vat_reg6a_agorot,
    g.sur_all_ag AS surtax_all_sources_agorot,
    g.sur_cap_ag AS surtax_capital_agorot,
    -- Put year-end supplier credit balance (credit = negative closing_balance_agorot -> positive credit balance!) once per supplier
    CASE WHEN g.sup_rn = 1 THEN GREATEST(0, -COALESCE(tb.closing_balance_agorot, 0)) ELSE 0 END::BIGINT AS year_end_credit_bal_agorot
  FROM grouped g
  JOIN ledger.suppliers s ON s.tenant_id = g.tenant_id AND s.id = g.supplier_id
  LEFT JOIN year_end_tb tb ON tb.account_id = s.gl_account_id
  ORDER BY s.form856_supplier_num, g.deduction_type_code, g.withholding_rate_pct_applied;
$$;

CREATE OR REPLACE FUNCTION ledger.v_form_856_monthly(p_tax_year SMALLINT)
RETURNS TABLE (
  tax_month            SMALLINT,
  recipients_count     BIGINT,
  gross_non_div_agorot BIGINT,
  tax_non_div_agorot   BIGINT,
  vat_reg6a_agorot     BIGINT,
  gross_div_agorot     BIGINT,
  tax_div_agorot       BIGINT
)
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
  SELECT
    m.mon::SMALLINT AS tax_month,
    COUNT(DISTINCT w.supplier_id)::BIGINT AS recipients_count,
    COALESCE(SUM(w.gross_payment_inc_vat_agorot) FILTER (WHERE NOT w.is_dividend), 0)::BIGINT AS gross_non_div_agorot,
    COALESCE(SUM(w.tax_withheld_agorot)          FILTER (WHERE NOT w.is_dividend), 0)::BIGINT AS tax_non_div_agorot,
    COALESCE(SUM(w.vat_reg6a_agorot), 0)::BIGINT AS vat_reg6a_agorot,
    COALESCE(SUM(w.gross_payment_inc_vat_agorot) FILTER (WHERE w.is_dividend),     0)::BIGINT AS gross_div_agorot,
    COALESCE(SUM(w.tax_withheld_agorot)          FILTER (WHERE w.is_dividend),     0)::BIGINT AS tax_div_agorot
  FROM generate_series(1, 12) AS m(mon)
  LEFT JOIN ledger.withholding_tax_ledger w
    ON w.tax_year = p_tax_year AND w.tax_month = m.mon
  GROUP BY m.mon
  ORDER BY m.mon;
$$;

GRANT SELECT ON ledger.v_customer_obligo
  TO il_erp_guard, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker;

GRANT EXECUTE ON FUNCTION
  ledger.v_doc_export_c100(DATE, DATE),
  ledger.v_doc_export_d110(DATE, DATE),
  ledger.v_doc_export_d120(DATE, DATE),
  ledger.v_form_856_detail(SMALLINT),
  ledger.v_form_856_monthly(SMALLINT)
TO il_erp_guard, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker;

RESET ROLE;
