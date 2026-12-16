-- ============================================================================
-- 1044 — WP-16 (management-reports): Cursor-paged document & GL reads, P&L
--        and Balance Sheet over Form 6111, sales summary with COGS/profit per
--        customer/item/agent/period, as-of AR/AP aging by basis, and
--        unverified VAT-ID report.
--
-- Security & statutory invariants:
--   - All 7 gateway functions are STABLE, SECURITY DEFINER, owned by
--     il_erp_guard, REVOKE ALL FROM PUBLIC, pinned search_path, granted to
--     il_erp_tier1_ro..il_erp_cpa_auditor.
--   - Every function enforces ledger.l6_guard(...) and tenant isolation via
--     ledger.l5_ctx().
--   - All monetary values are exact integer BIGINT agorot (zero floats).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ----------------------------------------------------------------------------
-- Internal cursor helpers (base64url encode/decode, owned by il_erp_guard)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger._wp16_b64url_encode(p_text text)
RETURNS text
LANGUAGE sql
IMMUTABLE
SET search_path TO 'pg_catalog'
AS $function$
  SELECT rtrim(
    translate(
      replace(encode(convert_to(p_text, 'UTF8'), 'base64'), E'\n', ''),
      '+/',
      '-_'
    ),
    '='
  );
$function$;

ALTER FUNCTION ledger._wp16_b64url_encode(text) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._wp16_b64url_encode(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger._wp16_b64url_encode(text) TO il_erp_guard;

CREATE OR REPLACE FUNCTION ledger._wp16_b64url_decode(p_cursor text)
RETURNS text
LANGUAGE plpgsql
IMMUTABLE
SET search_path TO 'pg_catalog'
AS $function$
DECLARE
  v_b64 text;
  v_mod integer;
BEGIN
  IF p_cursor IS NULL OR btrim(p_cursor) = '' OR p_cursor !~ '^[A-Za-z0-9_-]+$' THEN
    RAISE EXCEPTION 'INVALID_CURSOR: malformed cursor token' USING ERRCODE = 'L5400';
  END IF;
  v_b64 := translate(p_cursor, '-_', '+/');
  v_mod := length(v_b64) % 4;
  IF v_mod = 1 THEN
    RAISE EXCEPTION 'INVALID_CURSOR: invalid base64url length' USING ERRCODE = 'L5400';
  ELSIF v_mod = 2 THEN
    v_b64 := v_b64 || '==';
  ELSIF v_mod = 3 THEN
    v_b64 := v_b64 || '=';
  END IF;
  RETURN convert_from(decode(v_b64, 'base64'), 'UTF8');
EXCEPTION
  WHEN others THEN
    RAISE EXCEPTION 'INVALID_CURSOR: cannot decode cursor token' USING ERRCODE = 'L5400';
END;
$function$;

ALTER FUNCTION ledger._wp16_b64url_decode(text) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._wp16_b64url_decode(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger._wp16_b64url_decode(text) TO il_erp_guard;

-- ----------------------------------------------------------------------------
-- 1. ledger.gw_doc_list_paged(jsonb)
--    Keyset cursor-paged document list ordered by (doc_date DESC, id DESC).
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_doc_list_paged(p_payload jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_payload     jsonb := COALESCE(p_payload, '{}'::jsonb);
  v_lim         integer := LEAST(GREATEST(COALESCE((v_payload->>'limit')::integer, 50), 1), 500);
  v_doc_type    text := NULLIF(btrim(v_payload->>'doc_type'), '');
  v_status      text := NULLIF(btrim(v_payload->>'status'), '');
  v_customer_id uuid := NULLIF(btrim(v_payload->>'customer_id'), '')::uuid;
  v_supplier_id uuid := NULLIF(btrim(v_payload->>'supplier_id'), '')::uuid;
  v_from_date   date := NULLIF(btrim(v_payload->>'from_date'), '')::date;
  v_to_date     date := NULLIF(btrim(v_payload->>'to_date'), '')::date;
  v_cursor      text := NULLIF(btrim(v_payload->>'cursor'), '');
  v_cur_raw     text;
  v_cur_parts   text[];
  v_cur_date    date;
  v_cur_id      uuid;
  v_items       jsonb;
  v_has_more    boolean := false;
  v_next_cursor text := NULL;
  v_last_date   date;
  v_last_id     uuid;
BEGIN
  PERFORM ledger.l6_guard('docs.read');
  c := ledger.l5_ctx();

  IF v_from_date IS NOT NULL AND v_to_date IS NOT NULL AND v_from_date > v_to_date THEN
    RAISE EXCEPTION 'INVALID_DATE_RANGE: from_date must be <= to_date' USING ERRCODE = 'L5400';
  END IF;

  IF v_cursor IS NOT NULL THEN
    v_cur_raw := ledger._wp16_b64url_decode(v_cursor);
    v_cur_parts := string_to_array(v_cur_raw, '|');
    IF array_length(v_cur_parts, 1) <> 2 THEN
      RAISE EXCEPTION 'INVALID_CURSOR: expected (doc_date|id)' USING ERRCODE = 'L5400';
    END IF;
    BEGIN
      v_cur_date := v_cur_parts[1]::date;
      v_cur_id   := v_cur_parts[2]::uuid;
    EXCEPTION WHEN others THEN
      RAISE EXCEPTION 'INVALID_CURSOR: invalid cursor key values' USING ERRCODE = 'L5400';
    END;
  END IF;

  WITH fetched AS (
    SELECT d.id,
           btrim(d.doc_type) AS doc_type,
           d.status,
           d.doc_no,
           d.doc_date,
           d.posting_date,
           d.due_date,
           d.customer_id,
           d.supplier_id,
           d.snapshot_name,
           btrim(d.currency_code) AS currency_code,
           d.amount_after_discount_agorot,
           d.vat_amount_agorot,
           d.total_inc_vat_agorot,
           row_number() OVER (ORDER BY d.doc_date DESC, d.id DESC) AS rn
      FROM ledger.documents d
     WHERE d.tenant_id = c.tenant_id
       AND (v_doc_type IS NULL OR btrim(d.doc_type) = v_doc_type)
       AND (v_status IS NULL OR d.status = v_status)
       AND (v_customer_id IS NULL OR d.customer_id = v_customer_id)
       AND (v_supplier_id IS NULL OR d.supplier_id = v_supplier_id)
       AND (v_from_date IS NULL OR d.doc_date >= v_from_date)
       AND (v_to_date IS NULL OR d.doc_date <= v_to_date)
       AND (v_cursor IS NULL OR (d.doc_date, d.id) < (v_cur_date, v_cur_id))
     ORDER BY d.doc_date DESC, d.id DESC
     LIMIT v_lim + 1
  ),
  kept AS (
    SELECT * FROM fetched WHERE rn <= v_lim
  )
  SELECT COALESCE(
           jsonb_agg(
             jsonb_build_object(
               'id', k.id::text,
               'doc_type', k.doc_type,
               'status', k.status,
               'doc_no', k.doc_no,
               'doc_date', k.doc_date,
               'posting_date', k.posting_date,
               'due_date', k.due_date,
               'customer_id', k.customer_id::text,
               'supplier_id', k.supplier_id::text,
               'snapshot_name', k.snapshot_name,
               'currency_code', k.currency_code,
               'amount_after_discount_agorot', k.amount_after_discount_agorot,
               'vat_amount_agorot', k.vat_amount_agorot,
               'total_inc_vat_agorot', k.total_inc_vat_agorot
             )
             ORDER BY k.rn
           ),
           '[]'::jsonb
         ),
         EXISTS (SELECT 1 FROM fetched WHERE rn > v_lim),
         (SELECT k2.doc_date FROM kept k2 ORDER BY k2.rn DESC LIMIT 1),
         (SELECT k2.id       FROM kept k2 ORDER BY k2.rn DESC LIMIT 1)
    INTO v_items, v_has_more, v_last_date, v_last_id
    FROM kept k;

  IF v_has_more AND v_last_date IS NOT NULL AND v_last_id IS NOT NULL THEN
    v_next_cursor := ledger._wp16_b64url_encode(to_char(v_last_date, 'YYYY-MM-DD') || '|' || v_last_id::text);
  END IF;

  RETURN jsonb_build_object(
    'items', v_items,
    'count', jsonb_array_length(v_items),
    'limit', v_lim,
    'has_more', v_has_more,
    'next_cursor', v_next_cursor
  );
END;
$function$;

ALTER FUNCTION ledger.gw_doc_list_paged(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_doc_list_paged(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_doc_list_paged(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- 2. ledger.gw_report_gl_paged(jsonb)
--    Keyset cursor-paged General Ledger lines ordered by
--    (posting_date ASC, entry_no ASC, line_no ASC, journal_line_id ASC).
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_report_gl_paged(p_payload jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c              ledger.request_context;
  v_payload      jsonb := COALESCE(p_payload, '{}'::jsonb);
  v_lim          integer := LEAST(GREATEST(COALESCE((v_payload->>'limit')::integer, 100), 1), 500);
  v_account_id   uuid := NULLIF(btrim(v_payload->>'account_id'), '')::uuid;
  v_from_date    date := NULLIF(btrim(v_payload->>'from_date'), '')::date;
  v_to_date      date := NULLIF(btrim(v_payload->>'to_date'), '')::date;
  v_cursor       text := NULLIF(btrim(v_payload->>'cursor'), '');
  v_cur_raw      text;
  v_cur_parts    text[];
  v_cur_date     date;
  v_cur_entry_no bigint;
  v_cur_line_no  integer;
  v_cur_id       uuid;
  v_rows         jsonb;
  v_has_more     boolean := false;
  v_next_cursor  text := NULL;
  v_last_date    date;
  v_last_entry   bigint;
  v_last_line    integer;
  v_last_id      uuid;
BEGIN
  PERFORM ledger.l6_guard('exports.read_reports');
  c := ledger.l5_ctx();

  IF v_from_date IS NOT NULL AND v_to_date IS NOT NULL AND v_from_date > v_to_date THEN
    RAISE EXCEPTION 'INVALID_DATE_RANGE: from_date must be <= to_date' USING ERRCODE = 'L5400';
  END IF;

  IF v_cursor IS NOT NULL THEN
    v_cur_raw := ledger._wp16_b64url_decode(v_cursor);
    v_cur_parts := string_to_array(v_cur_raw, '|');
    IF array_length(v_cur_parts, 1) <> 4 THEN
      RAISE EXCEPTION 'INVALID_CURSOR: expected (posting_date|entry_no|line_no|journal_line_id)' USING ERRCODE = 'L5400';
    END IF;
    BEGIN
      v_cur_date     := v_cur_parts[1]::date;
      v_cur_entry_no := v_cur_parts[2]::bigint;
      v_cur_line_no  := v_cur_parts[3]::integer;
      v_cur_id       := v_cur_parts[4]::uuid;
    EXCEPTION WHEN others THEN
      RAISE EXCEPTION 'INVALID_CURSOR: invalid cursor key values' USING ERRCODE = 'L5400';
    END;
  END IF;

  WITH fetched AS (
    SELECT jl.id AS journal_line_id,
           je.id AS journal_entry_id,
           je.entry_no,
           jl.line_no,
           je.posting_date,
           je.doc_date,
           COALESCE(jl.line_value_date, je.value_date) AS value_date,
           je.entry_mode,
           jl.account_id,
           ga.account_no::text AS account_no,
           ga.account_name::text AS account_name,
           ga.account_class,
           ca.account_no::text AS counter_account_no,
           jl.side,
           CASE WHEN jl.side = 'DEBIT'  THEN jl.base_amount_agorot ELSE 0::bigint END AS debit_agorot,
           CASE WHEN jl.side = 'CREDIT' THEN jl.base_amount_agorot ELSE 0::bigint END AS credit_agorot,
           CASE WHEN jl.side = 'DEBIT'  THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END AS signed_agorot,
           COALESCE(NULLIF(jl.line_ref_1::text, ''), je.ref_1::text) AS ref_1,
           COALESCE(NULLIF(jl.line_ref_2::text, ''), je.ref_2::text) AS ref_2,
           COALESCE(NULLIF(jl.line_memo::text, ''), je.description::text) AS memo,
           btrim(jl.fx_currency_code::text) AS fx_currency_code,
           jl.fx_amount_minor,
           jl.fx_rate_micros,
           row_number() OVER (ORDER BY je.posting_date ASC, je.entry_no ASC, jl.line_no ASC, jl.id ASC) AS rn
      FROM ledger.journal_lines jl
      JOIN ledger.journal_entries je
        ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
      JOIN ledger.gl_accounts ga
        ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
      LEFT JOIN ledger.gl_accounts ca
        ON ca.tenant_id = jl.tenant_id AND ca.id = jl.counter_account_id
     WHERE jl.tenant_id = c.tenant_id
       AND je.status = 'POSTED'
       AND (v_account_id IS NULL OR jl.account_id = v_account_id)
       AND (v_from_date IS NULL OR je.posting_date >= v_from_date)
       AND (v_to_date IS NULL OR je.posting_date <= v_to_date)
       AND (
         v_cursor IS NULL
         OR (je.posting_date, je.entry_no, jl.line_no, jl.id)
            > (v_cur_date, v_cur_entry_no, v_cur_line_no, v_cur_id)
       )
     ORDER BY je.posting_date ASC, je.entry_no ASC, jl.line_no ASC, jl.id ASC
     LIMIT v_lim + 1
  ),
  kept AS (
    SELECT * FROM fetched WHERE rn <= v_lim
  )
  SELECT COALESCE(
           jsonb_agg(
             jsonb_build_object(
               'journal_line_id', k.journal_line_id::text,
               'journal_entry_id', k.journal_entry_id::text,
               'entry_no', k.entry_no,
               'line_no', k.line_no,
               'posting_date', k.posting_date,
               'doc_date', k.doc_date,
               'value_date', k.value_date,
               'entry_mode', k.entry_mode,
               'account_id', k.account_id::text,
               'account_no', k.account_no,
               'account_name', k.account_name,
               'account_class', k.account_class,
               'counter_account_no', k.counter_account_no,
               'side', k.side,
               'debit_agorot', k.debit_agorot,
               'credit_agorot', k.credit_agorot,
               'signed_agorot', k.signed_agorot,
               'ref_1', k.ref_1,
               'ref_2', k.ref_2,
               'memo', k.memo,
               'fx_currency_code', k.fx_currency_code,
               'fx_amount_minor', k.fx_amount_minor,
               'fx_rate_micros', k.fx_rate_micros
             )
             ORDER BY k.rn
           ),
           '[]'::jsonb
         ),
         EXISTS (SELECT 1 FROM fetched WHERE rn > v_lim),
         (SELECT k2.posting_date    FROM kept k2 ORDER BY k2.rn DESC LIMIT 1),
         (SELECT k2.entry_no        FROM kept k2 ORDER BY k2.rn DESC LIMIT 1),
         (SELECT k2.line_no         FROM kept k2 ORDER BY k2.rn DESC LIMIT 1),
         (SELECT k2.journal_line_id FROM kept k2 ORDER BY k2.rn DESC LIMIT 1)
    INTO v_rows, v_has_more, v_last_date, v_last_entry, v_last_line, v_last_id
    FROM kept k;

  IF v_has_more AND v_last_id IS NOT NULL THEN
    v_next_cursor := ledger._wp16_b64url_encode(
      to_char(v_last_date, 'YYYY-MM-DD') || '|' || v_last_entry::text || '|' || v_last_line::text || '|' || v_last_id::text
    );
  END IF;

  RETURN jsonb_build_object(
    'report_code', 'GENERAL_LEDGER',
    'rows', v_rows,
    'count', jsonb_array_length(v_rows),
    'limit', v_lim,
    'has_more', v_has_more,
    'next_cursor', v_next_cursor
  );
END;
$function$;

ALTER FUNCTION ledger.gw_report_gl_paged(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_report_gl_paged(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_report_gl_paged(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- 3. ledger.gw_report_pnl(jsonb)
--    Profit & Loss summary over Form 6111 / account sections for
--    from_date..to_date (exact integer BIGINT agorot).
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_report_pnl(p_payload jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                     ledger.request_context;
  v_payload             jsonb := COALESCE(p_payload, '{}'::jsonb);
  v_from_date           date := NULLIF(btrim(v_payload->>'from_date'), '')::date;
  v_to_date             date := NULLIF(btrim(v_payload->>'to_date'), '')::date;
  v_include_closing     boolean := COALESCE((v_payload->>'include_closing_entries')::boolean, false);
  v_revenue             bigint := 0;
  v_cogs                bigint := 0;
  v_opex                bigint := 0;
  v_finance_net         bigint := 0;
  v_gross_profit        bigint := 0;
  v_operating_profit    bigint := 0;
  v_net_profit          bigint := 0;
  v_unmapped_accounts   integer := 0;
  v_lines               jsonb := '[]'::jsonb;
BEGIN
  PERFORM ledger.l6_guard('exports.read_reports');
  c := ledger.l5_ctx();

  IF v_from_date IS NULL OR v_to_date IS NULL THEN
    RAISE EXCEPTION 'DATE_RANGE_REQUIRED: from_date and to_date are required' USING ERRCODE = 'L5400';
  END IF;
  IF v_from_date > v_to_date THEN
    RAISE EXCEPTION 'INVALID_DATE_RANGE: from_date must be <= to_date' USING ERRCODE = 'L5400';
  END IF;

  WITH acct_bal AS (
    SELECT ga.id AS account_id,
           ga.account_no::text AS account_no,
           ga.account_class,
           ga.subledger_kind,
           ga.form_6111_code,
           ga.form_6111_code_debit,
           ga.form_6111_code_credit,
           SUM(
             CASE jl.side
               WHEN 'DEBIT' THEN jl.base_amount_agorot
               ELSE -jl.base_amount_agorot
             END
           )::bigint AS bal_agorot
      FROM ledger.journal_entries je
      JOIN ledger.fiscal_periods fp
        ON fp.tenant_id = je.tenant_id AND fp.id = je.fiscal_period_id
      JOIN ledger.journal_lines jl
        ON jl.tenant_id = je.tenant_id AND jl.journal_entry_id = je.id
      JOIN ledger.gl_accounts ga
        ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
     WHERE je.tenant_id = c.tenant_id
       AND je.status = 'POSTED'
       AND je.posting_date BETWEEN v_from_date AND v_to_date
       AND (v_include_closing OR fp.period_kind <> 'CLOSING')
       AND ga.account_class IN ('REVENUE', 'COGS', 'EXPENSE')
     GROUP BY ga.id
    HAVING SUM(
             CASE jl.side
               WHEN 'DEBIT' THEN jl.base_amount_agorot
               ELSE -jl.base_amount_agorot
             END
           ) <> 0
  ),
  mapped AS (
    SELECT b.account_id,
           b.account_no,
           b.account_class,
           b.bal_agorot,
           ledger.form_6111_effective_code(
             b.account_class, b.subledger_kind, b.bal_agorot,
             b.form_6111_code, b.form_6111_code_debit, b.form_6111_code_credit
           ) AS eff_code
      FROM acct_bal b
  ),
  classified AS (
    SELECT m.account_id,
           m.account_no,
           m.bal_agorot,
           m.eff_code,
           CASE
             WHEN f.statement_section IN ('PNL_REVENUE', 'PNL_COGS', 'PNL_EXPENSE', 'PNL_FINANCE')
               THEN f.statement_section
             WHEN m.account_class = 'REVENUE' THEN 'PNL_REVENUE'
             WHEN m.account_class = 'COGS'    THEN 'PNL_COGS'
             ELSE 'PNL_EXPENSE'
           END AS section,
           f.description_he
      FROM mapped m
      LEFT JOIN ledger.form_6111_codes f ON f.code = m.eff_code
  ),
  grouped AS (
    SELECT cl.section,
           CASE cl.section
             WHEN 'PNL_REVENUE' THEN 1
             WHEN 'PNL_COGS'    THEN 2
             WHEN 'PNL_EXPENSE' THEN 3
             WHEN 'PNL_FINANCE' THEN 4
             ELSE 5
           END AS section_order,
           btrim(cl.eff_code::text) AS form_6111_code,
           COALESCE(cl.description_he, 'Unmapped ' || cl.section) AS description_he,
           SUM(cl.bal_agorot)::bigint AS amount_signed_agorot,
           CASE
             WHEN cl.section = 'PNL_REVENUE' THEN (-SUM(cl.bal_agorot))::bigint
             ELSE SUM(cl.bal_agorot)::bigint
           END AS amount_agorot,
           COUNT(*)::integer AS accounts_count,
           array_agg(cl.account_no ORDER BY cl.account_no) AS account_nos
      FROM classified cl
     GROUP BY cl.section, btrim(cl.eff_code::text), COALESCE(cl.description_he, 'Unmapped ' || cl.section)
  )
  SELECT COALESCE(SUM(g.amount_agorot) FILTER (WHERE g.section = 'PNL_REVENUE'), 0)::bigint,
         COALESCE(SUM(g.amount_agorot) FILTER (WHERE g.section = 'PNL_COGS'), 0)::bigint,
         COALESCE(SUM(g.amount_agorot) FILTER (WHERE g.section = 'PNL_EXPENSE'), 0)::bigint,
         COALESCE(SUM(g.amount_agorot) FILTER (WHERE g.section = 'PNL_FINANCE'), 0)::bigint,
         (SELECT COUNT(*)::integer FROM classified WHERE eff_code IS NULL),
         COALESCE(
           jsonb_agg(
             jsonb_build_object(
               'section', g.section,
               'form_6111_code', g.form_6111_code,
               'description_he', g.description_he,
               'mapping_status', CASE WHEN g.form_6111_code IS NULL THEN 'UNMAPPED' ELSE 'MAPPED' END,
               'amount_agorot', g.amount_agorot,
               'amount_signed_agorot', g.amount_signed_agorot,
               'accounts_count', g.accounts_count,
               'account_nos', to_jsonb(g.account_nos)
             )
             ORDER BY g.section_order, g.form_6111_code NULLS LAST
           ),
           '[]'::jsonb
         )
    INTO v_revenue, v_cogs, v_opex, v_finance_net, v_unmapped_accounts, v_lines
    FROM grouped g;

  v_gross_profit     := v_revenue - v_cogs;
  v_operating_profit := v_gross_profit - v_opex;
  v_net_profit       := v_operating_profit - v_finance_net;

  RETURN jsonb_build_object(
    'report_code', 'PNL',
    'from_date', v_from_date,
    'to_date', v_to_date,
    'revenue_agorot', v_revenue,
    'cogs_agorot', v_cogs,
    'gross_profit_agorot', v_gross_profit,
    'operating_expenses_agorot', v_opex,
    'operating_profit_agorot', v_operating_profit,
    'finance_net_agorot', v_finance_net,
    'net_profit_agorot', v_net_profit,
    'unmapped_accounts_count', v_unmapped_accounts,
    'lines', v_lines
  );
END;
$function$;

ALTER FUNCTION ledger.gw_report_pnl(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_report_pnl(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_report_pnl(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- 4. ledger.gw_report_balance_sheet(jsonb)
--    Balance Sheet as of as_of_date by Form 6111 / account section with
--    current-period unclosed net profit and exact balance check.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_report_balance_sheet(p_payload jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                    ledger.request_context;
  v_payload            jsonb := COALESCE(p_payload, '{}'::jsonb);
  v_as_of_date         date := COALESCE(
                         NULLIF(btrim(v_payload->>'as_of_date'), '')::date,
                         (now() AT TIME ZONE 'Asia/Jerusalem')::date
                       );
  v_assets             bigint := 0;
  v_liabilities        bigint := 0;
  v_equity             bigint := 0;
  v_current_net_profit bigint := 0;
  v_total_equity       bigint := 0;
  v_liab_and_equity    bigint := 0;
  v_balance_diff       bigint := 0;
  v_unmapped_accounts  integer := 0;
  v_lines              jsonb := '[]'::jsonb;
BEGIN
  PERFORM ledger.l6_guard('exports.read_reports');
  c := ledger.l5_ctx();

  WITH acct_bal AS (
    SELECT ga.id AS account_id,
           ga.account_no::text AS account_no,
           ga.account_class,
           ga.subledger_kind,
           ga.form_6111_code,
           ga.form_6111_code_debit,
           ga.form_6111_code_credit,
           SUM(
             CASE jl.side
               WHEN 'DEBIT' THEN jl.base_amount_agorot
               ELSE -jl.base_amount_agorot
             END
           )::bigint AS bal_agorot
      FROM ledger.journal_entries je
      JOIN ledger.journal_lines jl
        ON jl.tenant_id = je.tenant_id AND jl.journal_entry_id = je.id
      JOIN ledger.gl_accounts ga
        ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
     WHERE je.tenant_id = c.tenant_id
       AND je.status = 'POSTED'
       AND je.posting_date <= v_as_of_date
     GROUP BY ga.id
    HAVING SUM(
             CASE jl.side
               WHEN 'DEBIT' THEN jl.base_amount_agorot
               ELSE -jl.base_amount_agorot
             END
           ) <> 0
  ),
  bs_accounts AS (
    SELECT b.account_id,
           b.account_no,
           b.account_class,
           b.bal_agorot,
           ledger.form_6111_effective_code(
             b.account_class, b.subledger_kind, b.bal_agorot,
             b.form_6111_code, b.form_6111_code_debit, b.form_6111_code_credit
           ) AS eff_code
      FROM acct_bal b
     WHERE b.account_class IN ('ASSET', 'LIABILITY', 'EQUITY')
  ),
  classified AS (
    SELECT m.account_id,
           m.account_no,
           m.bal_agorot,
           m.eff_code,
           CASE
             WHEN f.statement_section = 'BALANCE_SHEET_ASSET' THEN 'ASSET'
             WHEN f.statement_section = 'BALANCE_SHEET_LIAB_EQUITY' THEN
               CASE
                 WHEN m.account_class = 'EQUITY' OR btrim(m.eff_code::text) >= '9000' THEN 'EQUITY'
                 ELSE 'LIABILITY'
               END
             ELSE m.account_class
           END AS section,
           f.description_he
      FROM bs_accounts m
      LEFT JOIN ledger.form_6111_codes f ON f.code = m.eff_code
  ),
  grouped AS (
    SELECT cl.section,
           CASE cl.section
             WHEN 'ASSET'     THEN 1
             WHEN 'LIABILITY' THEN 2
             WHEN 'EQUITY'    THEN 3
             ELSE 4
           END AS section_order,
           btrim(cl.eff_code::text) AS form_6111_code,
           COALESCE(cl.description_he, 'Unmapped ' || cl.section) AS description_he,
           SUM(cl.bal_agorot)::bigint AS amount_signed_agorot,
           CASE
             WHEN cl.section = 'ASSET' THEN SUM(cl.bal_agorot)::bigint
             ELSE (-SUM(cl.bal_agorot))::bigint
           END AS amount_agorot,
           COUNT(*)::integer AS accounts_count,
           array_agg(cl.account_no ORDER BY cl.account_no) AS account_nos
      FROM classified cl
     GROUP BY cl.section, btrim(cl.eff_code::text), COALESCE(cl.description_he, 'Unmapped ' || cl.section)
  ),
  pnl_ytd AS (
    SELECT COALESCE(SUM(-b.bal_agorot), 0)::bigint AS net_profit_agorot
      FROM acct_bal b
     WHERE b.account_class IN ('REVENUE', 'COGS', 'EXPENSE')
  )
  SELECT COALESCE(SUM(g.amount_agorot) FILTER (WHERE g.section = 'ASSET'), 0)::bigint,
         COALESCE(SUM(g.amount_agorot) FILTER (WHERE g.section = 'LIABILITY'), 0)::bigint,
         COALESCE(SUM(g.amount_agorot) FILTER (WHERE g.section = 'EQUITY'), 0)::bigint,
         (SELECT net_profit_agorot FROM pnl_ytd),
         (SELECT COUNT(*)::integer FROM classified WHERE eff_code IS NULL),
         COALESCE(
           jsonb_agg(
             jsonb_build_object(
               'section', g.section,
               'form_6111_code', g.form_6111_code,
               'description_he', g.description_he,
               'mapping_status', CASE WHEN g.form_6111_code IS NULL THEN 'UNMAPPED' ELSE 'MAPPED' END,
               'amount_agorot', g.amount_agorot,
               'amount_signed_agorot', g.amount_signed_agorot,
               'accounts_count', g.accounts_count,
               'account_nos', to_jsonb(g.account_nos)
             )
             ORDER BY g.section_order, g.form_6111_code NULLS LAST
           ),
           '[]'::jsonb
         )
    INTO v_assets, v_liabilities, v_equity, v_current_net_profit, v_unmapped_accounts, v_lines
    FROM grouped g;

  v_total_equity    := v_equity + v_current_net_profit;
  v_liab_and_equity := v_liabilities + v_total_equity;
  v_balance_diff    := v_assets - v_liab_and_equity;

  RETURN jsonb_build_object(
    'report_code', 'BALANCE_SHEET',
    'as_of_date', v_as_of_date,
    'assets_agorot', v_assets,
    'liabilities_agorot', v_liabilities,
    'equity_agorot', v_equity,
    'current_period_net_profit_agorot', v_current_net_profit,
    'total_equity_agorot', v_total_equity,
    'total_liabilities_and_equity_agorot', v_liab_and_equity,
    'balance_diff_agorot', v_balance_diff,
    'is_balanced', (v_balance_diff = 0),
    'unmapped_accounts_count', v_unmapped_accounts,
    'lines', v_lines
  );
END;
$function$;

ALTER FUNCTION ledger.gw_report_balance_sheet(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_report_balance_sheet(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_report_balance_sheet(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- 5. ledger.gw_report_sales_summary(jsonb)
--    Sales totals with cost & gross profit grouped by CUSTOMER / ITEM / AGENT
--    / PERIOD over finalized sales docs (305/310/320/330), with exact line
--    COGS from inventory_movements (nullable when no stock movement exists).
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_report_sales_summary(p_payload jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_payload     jsonb := COALESCE(p_payload, '{}'::jsonb);
  v_group_by    text := UPPER(COALESCE(NULLIF(btrim(v_payload->>'group_by'), ''), 'CUSTOMER'));
  v_granularity text := UPPER(COALESCE(NULLIF(btrim(v_payload->>'period_granularity'), ''), 'MONTH'));
  v_from_date   date := NULLIF(btrim(v_payload->>'from_date'), '')::date;
  v_to_date     date := NULLIF(btrim(v_payload->>'to_date'), '')::date;
  v_customer_id uuid := NULLIF(btrim(v_payload->>'customer_id'), '')::uuid;
  v_item_id     uuid := NULLIF(btrim(v_payload->>'item_id'), '')::uuid;
  v_rows        jsonb := '[]'::jsonb;
  v_totals      jsonb;
BEGIN
  PERFORM ledger.l6_guard('exports.read_reports');
  c := ledger.l5_ctx();

  IF v_group_by NOT IN ('CUSTOMER', 'ITEM', 'AGENT', 'PERIOD') THEN
    RAISE EXCEPTION 'INVALID_GROUP_BY: group_by must be CUSTOMER, ITEM, AGENT, or PERIOD' USING ERRCODE = 'L5400';
  END IF;
  IF v_granularity NOT IN ('MONTH', 'QUARTER', 'YEAR') THEN
    RAISE EXCEPTION 'INVALID_GRANULARITY: period_granularity must be MONTH, QUARTER, or YEAR' USING ERRCODE = 'L5400';
  END IF;
  IF v_from_date IS NOT NULL AND v_to_date IS NOT NULL AND v_from_date > v_to_date THEN
    RAISE EXCEPTION 'INVALID_DATE_RANGE: from_date must be <= to_date' USING ERRCODE = 'L5400';
  END IF;

  WITH sales_lines AS (
    SELECT d.id AS document_id,
           btrim(d.doc_type) AS doc_type,
           d.doc_date,
           d.customer_id,
           cu.customer_no::text AS customer_no,
           COALESCE(cu.legal_name::text, d.snapshot_name::text) AS customer_name,
           dl.id AS line_id,
           dl.item_id,
           COALESCE(it.internal_sku::text, dl.sku_snapshot::text) AS item_sku,
           COALESCE(it.item_name::text, dl.description::text) AS item_name,
           dv.id AS agent_value_id,
           COALESCE(dv.value_code::text, 'UNASSIGNED') AS agent_code,
           COALESCE(dv.value_name, 'Unassigned') AS agent_name,
           CASE WHEN btrim(d.doc_type) = '330' THEN -dl.quantity_scaled4 ELSE dl.quantity_scaled4 END AS qty_scaled4,
           CASE WHEN btrim(d.doc_type) = '330'
                THEN -(dl.line_total_ex_vat_agorot - dl.line_doc_discount_alloc_agorot)
                ELSE  (dl.line_total_ex_vat_agorot - dl.line_doc_discount_alloc_agorot)
           END AS net_revenue_agorot,
           CASE WHEN btrim(d.doc_type) = '330' THEN -dl.line_vat_agorot ELSE dl.line_vat_agorot END AS vat_agorot,
           COALESCE(direct_cogs.cogs_agorot, linked_cogs.cogs_agorot) AS cogs_agorot
      FROM ledger.documents d
      JOIN ledger.document_lines dl
        ON dl.tenant_id = d.tenant_id AND dl.document_id = d.id
      LEFT JOIN ledger.customers cu
        ON cu.tenant_id = d.tenant_id AND cu.id = d.customer_id
      LEFT JOIN ledger.items it
        ON it.tenant_id = dl.tenant_id AND it.id = dl.item_id
      LEFT JOIN ledger.dimensions dim
        ON dim.tenant_id = dl.tenant_id AND UPPER(dim.dim_code) = 'AGENT'
      LEFT JOIN ledger.document_line_dimensions dld
        ON dld.tenant_id = dl.tenant_id
       AND dld.document_line_id = dl.id
       AND dld.dimension_id = dim.id
      LEFT JOIN ledger.dimension_values dv
        ON dv.tenant_id = dld.tenant_id AND dv.id = dld.dimension_value_id
      LEFT JOIN LATERAL (
        SELECT CASE WHEN COUNT(*) > 0 THEN SUM(-im.total_cost_agorot)::bigint ELSE NULL::bigint END AS cogs_agorot
          FROM ledger.inventory_movements im
         WHERE im.tenant_id = dl.tenant_id
           AND im.source_document_line_id = dl.id
           AND im.movement_kind IN (
             'SALES_DIRECT_305_320', 'SALES_DELIVERY_200', 'SALES_RETURN_210',
             'SALES_CREDIT_330', 'KIT_COMPONENT_OUT', 'KIT_COMPONENT_RETURN'
           )
      ) direct_cogs ON true
      LEFT JOIN LATERAL (
        SELECT CASE WHEN COUNT(*) > 0 THEN SUM(-im.total_cost_agorot)::bigint ELSE NULL::bigint END AS cogs_agorot
          FROM ledger.document_line_links dll
          JOIN ledger.inventory_movements im
            ON im.tenant_id = dll.tenant_id
           AND im.source_document_line_id = dll.source_line_id
           AND im.movement_kind IN (
             'SALES_DIRECT_305_320', 'SALES_DELIVERY_200', 'SALES_RETURN_210',
             'SALES_CREDIT_330', 'KIT_COMPONENT_OUT', 'KIT_COMPONENT_RETURN'
           )
         WHERE dll.tenant_id = dl.tenant_id
           AND dll.target_line_id = dl.id
           AND dll.link_kind IN ('FULFILLMENT', 'CONSOLIDATION')
      ) linked_cogs ON direct_cogs.cogs_agorot IS NULL
     WHERE d.tenant_id = c.tenant_id
       AND d.status = 'FINALIZED'
       AND btrim(d.doc_type) IN ('305', '310', '320', '330')
       AND (v_from_date IS NULL OR d.doc_date >= v_from_date)
       AND (v_to_date IS NULL OR d.doc_date <= v_to_date)
       AND (v_customer_id IS NULL OR d.customer_id = v_customer_id)
       AND (v_item_id IS NULL OR dl.item_id = v_item_id)
  ),
  keyed AS (
    SELECT sl.*,
           CASE v_group_by
             WHEN 'CUSTOMER' THEN COALESCE(sl.customer_id::text, 'UNASSIGNED')
             WHEN 'ITEM'     THEN COALESCE(sl.item_id::text, 'AD_HOC:' || COALESCE(sl.item_sku, sl.item_name))
             WHEN 'AGENT'    THEN sl.agent_code
             WHEN 'PERIOD'   THEN
               CASE v_granularity
                 WHEN 'MONTH'   THEN to_char(sl.doc_date, 'YYYY-MM')
                 WHEN 'QUARTER' THEN to_char(sl.doc_date, 'YYYY') || '-Q' || EXTRACT(QUARTER FROM sl.doc_date)::integer::text
                 WHEN 'YEAR'    THEN to_char(sl.doc_date, 'YYYY')
               END
           END AS grp_key,
           CASE v_group_by
             WHEN 'CUSTOMER' THEN sl.customer_no
             WHEN 'ITEM'     THEN sl.item_sku
             WHEN 'AGENT'    THEN sl.agent_code
             WHEN 'PERIOD'   THEN
               CASE v_granularity
                 WHEN 'MONTH'   THEN to_char(sl.doc_date, 'YYYY-MM')
                 WHEN 'QUARTER' THEN to_char(sl.doc_date, 'YYYY') || '-Q' || EXTRACT(QUARTER FROM sl.doc_date)::integer::text
                 WHEN 'YEAR'    THEN to_char(sl.doc_date, 'YYYY')
               END
           END AS grp_code,
           CASE v_group_by
             WHEN 'CUSTOMER' THEN sl.customer_name
             WHEN 'ITEM'     THEN sl.item_name
             WHEN 'AGENT'    THEN sl.agent_name
             WHEN 'PERIOD'   THEN
               CASE v_granularity
                 WHEN 'MONTH'   THEN to_char(sl.doc_date, 'YYYY-MM')
                 WHEN 'QUARTER' THEN to_char(sl.doc_date, 'YYYY') || '-Q' || EXTRACT(QUARTER FROM sl.doc_date)::integer::text
                 WHEN 'YEAR'    THEN to_char(sl.doc_date, 'YYYY')
               END
           END AS grp_label,
           CASE v_group_by
             WHEN 'CUSTOMER' THEN sl.customer_id
             WHEN 'ITEM'     THEN sl.item_id
             WHEN 'AGENT'    THEN sl.agent_value_id
             ELSE NULL::uuid
           END AS grp_id
      FROM sales_lines sl
  ),
  grouped AS (
    SELECT k.grp_key,
           MIN(k.grp_id::text) AS grp_id,
           MIN(k.grp_code) AS grp_code,
           MIN(k.grp_label) AS grp_label,
           COUNT(DISTINCT k.document_id)::integer AS doc_count,
           COUNT(*)::integer AS line_count,
           COUNT(k.cogs_agorot)::integer AS costed_line_count,
           SUM(k.qty_scaled4)::bigint AS quantity_scaled4,
           SUM(k.net_revenue_agorot)::bigint AS net_revenue_agorot,
           SUM(k.vat_agorot)::bigint AS vat_agorot,
           SUM(k.net_revenue_agorot + k.vat_agorot)::bigint AS gross_revenue_agorot,
           CASE WHEN COUNT(k.cogs_agorot) > 0 THEN SUM(k.cogs_agorot)::bigint ELSE NULL::bigint END AS cogs_agorot
      FROM keyed k
     GROUP BY k.grp_key
  ),
  totals_cte AS (
    SELECT COUNT(DISTINCT sl.document_id)::integer AS doc_count,
           COUNT(*)::integer AS line_count,
           COUNT(sl.cogs_agorot)::integer AS costed_line_count,
           COALESCE(SUM(sl.qty_scaled4), 0)::bigint AS quantity_scaled4,
           COALESCE(SUM(sl.net_revenue_agorot), 0)::bigint AS net_revenue_agorot,
           COALESCE(SUM(sl.vat_agorot), 0)::bigint AS vat_agorot,
           COALESCE(SUM(sl.net_revenue_agorot + sl.vat_agorot), 0)::bigint AS gross_revenue_agorot,
           CASE WHEN COUNT(sl.cogs_agorot) > 0 THEN SUM(sl.cogs_agorot)::bigint ELSE NULL::bigint END AS cogs_agorot
      FROM sales_lines sl
  )
  SELECT COALESCE(
           jsonb_agg(
             jsonb_build_object(
               'group_key', g.grp_key,
               'group_id', g.grp_id,
               'group_code', g.grp_code,
               'group_label', g.grp_label,
               'doc_count', g.doc_count,
               'line_count', g.line_count,
               'costed_line_count', g.costed_line_count,
               'quantity_scaled4', g.quantity_scaled4,
               'net_revenue_agorot', g.net_revenue_agorot,
               'vat_agorot', g.vat_agorot,
               'gross_revenue_agorot', g.gross_revenue_agorot,
               'cogs_agorot', g.cogs_agorot,
               'gross_profit_agorot', CASE WHEN g.cogs_agorot IS NOT NULL THEN (g.net_revenue_agorot - g.cogs_agorot)::bigint ELSE NULL::bigint END,
               'gross_margin_bps', CASE
                 WHEN g.cogs_agorot IS NOT NULL AND g.net_revenue_agorot <> 0
                   THEN ROUND(((g.net_revenue_agorot - g.cogs_agorot)::numeric * 10000) / g.net_revenue_agorot::numeric)::bigint
                 ELSE NULL::bigint
               END
             )
             ORDER BY
               CASE WHEN v_group_by = 'PERIOD' THEN g.grp_key ELSE NULL END ASC NULLS LAST,
               g.net_revenue_agorot DESC,
               g.grp_key ASC
           ),
           '[]'::jsonb
         ),
         (
           SELECT jsonb_build_object(
                    'doc_count', t.doc_count,
                    'line_count', t.line_count,
                    'costed_line_count', t.costed_line_count,
                    'quantity_scaled4', t.quantity_scaled4,
                    'net_revenue_agorot', t.net_revenue_agorot,
                    'vat_agorot', t.vat_agorot,
                    'gross_revenue_agorot', t.gross_revenue_agorot,
                    'cogs_agorot', t.cogs_agorot,
                    'gross_profit_agorot', CASE WHEN t.cogs_agorot IS NOT NULL THEN (t.net_revenue_agorot - t.cogs_agorot)::bigint ELSE NULL::bigint END,
                    'gross_margin_bps', CASE
                      WHEN t.cogs_agorot IS NOT NULL AND t.net_revenue_agorot <> 0
                        THEN ROUND(((t.net_revenue_agorot - t.cogs_agorot)::numeric * 10000) / t.net_revenue_agorot::numeric)::bigint
                      ELSE NULL::bigint
                    END
                  )
             FROM totals_cte t
         )
    INTO v_rows, v_totals
    FROM grouped g;

  RETURN jsonb_build_object(
    'report_code', 'SALES_SUMMARY',
    'group_by', v_group_by,
    'period_granularity', CASE WHEN v_group_by = 'PERIOD' THEN v_granularity ELSE NULL END,
    'from_date', v_from_date,
    'to_date', v_to_date,
    'count', jsonb_array_length(v_rows),
    'rows', v_rows,
    'totals', v_totals
  );
END;
$function$;

ALTER FUNCTION ledger.gw_report_sales_summary(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_report_sales_summary(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_report_sales_summary(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- 6. ledger.gw_report_aging(jsonb)
--    AR/AP aging buckets (current, 1_30, 31_60, 61_90, 90_plus) by
--    party_kind (CUSTOMER/SUPPLIER), basis (DUE_DATE/DOC_DATE), and as_of_date.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_report_aging(p_payload jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c            ledger.request_context;
  v_payload    jsonb := COALESCE(p_payload, '{}'::jsonb);
  v_party_kind text := UPPER(COALESCE(NULLIF(btrim(v_payload->>'party_kind'), ''), 'CUSTOMER'));
  v_basis      text := UPPER(COALESCE(NULLIF(btrim(v_payload->>'basis'), ''), 'DUE_DATE'));
  v_as_of_date date := COALESCE(
                 NULLIF(btrim(v_payload->>'as_of_date'), '')::date,
                 (now() AT TIME ZONE 'Asia/Jerusalem')::date
               );
  v_party_id   uuid := NULLIF(btrim(v_payload->>'party_id'), '')::uuid;
  v_rows       jsonb := '[]'::jsonb;
  v_totals     jsonb;
BEGIN
  PERFORM ledger.l6_guard('exports.read_reports');
  c := ledger.l5_ctx();

  IF v_party_kind NOT IN ('CUSTOMER', 'SUPPLIER') THEN
    RAISE EXCEPTION 'INVALID_PARTY_KIND: party_kind must be CUSTOMER or SUPPLIER' USING ERRCODE = 'L5400';
  END IF;
  IF v_basis NOT IN ('DUE_DATE', 'DOC_DATE') THEN
    RAISE EXCEPTION 'INVALID_AGING_BASIS: basis must be DUE_DATE or DOC_DATE' USING ERRCODE = 'L5400';
  END IF;

  WITH allocs_as_of AS (
    SELECT rl.journal_line_id,
           SUM(rl.allocated_signed_agorot)::bigint AS allocated_signed_agorot
      FROM ledger.reconciliation_lines rl
      JOIN ledger.reconciliations r
        ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
     WHERE rl.tenant_id = c.tenant_id
       AND r.status = 'ACTIVE'
       AND r.recon_layer = 'INTERNAL'
       AND r.recon_date <= v_as_of_date
     GROUP BY rl.journal_line_id
  ),
  open_lines AS (
    SELECT ga.id AS account_id,
           ga.account_no::text AS account_no,
           ga.account_name::text AS account_name,
           COALESCE(cu.id, su.id) AS party_id,
           COALESCE(cu.customer_no::text, su.supplier_no::text, ga.account_no::text) AS party_no,
           COALESCE(cu.legal_name::text, su.legal_name::text, ga.account_name::text) AS party_name,
           (
             CASE v_party_kind
               WHEN 'CUSTOMER' THEN
                 (CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END)
                 - COALESCE(aa.allocated_signed_agorot, 0::bigint)
               ELSE
                 -(
                   (CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END)
                   - COALESCE(aa.allocated_signed_agorot, 0::bigint)
                 )
             END
           )::bigint AS open_agorot,
           (
             v_as_of_date - CASE v_basis
               WHEN 'DUE_DATE' THEN COALESCE(d.due_date, jl.line_value_date, je.value_date, je.posting_date)
               WHEN 'DOC_DATE' THEN COALESCE(d.doc_date, je.doc_date, je.posting_date)
             END
           )::integer AS age_days
      FROM ledger.journal_lines jl
      JOIN ledger.journal_entries je
        ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
      JOIN ledger.gl_accounts ga
        ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
      LEFT JOIN allocs_as_of aa
        ON aa.journal_line_id = jl.id
      LEFT JOIN ledger.documents d
        ON d.tenant_id = je.tenant_id AND d.id = je.source_doc_id
      LEFT JOIN ledger.customers cu
        ON v_party_kind = 'CUSTOMER' AND cu.tenant_id = ga.tenant_id AND cu.gl_account_id = ga.id
      LEFT JOIN ledger.suppliers su
        ON v_party_kind = 'SUPPLIER' AND su.tenant_id = ga.tenant_id AND su.gl_account_id = ga.id
     WHERE jl.tenant_id = c.tenant_id
       AND je.status = 'POSTED'
       AND je.posting_date <= v_as_of_date
       AND ga.subledger_kind = v_party_kind
       AND (v_party_id IS NULL OR COALESCE(cu.id, su.id) = v_party_id)
       AND (
         (CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END)
         - COALESCE(aa.allocated_signed_agorot, 0::bigint)
       ) <> 0
  ),
  grouped AS (
    SELECT ol.account_id,
           ol.account_no,
           ol.party_id,
           ol.party_no,
           ol.party_name,
           COUNT(*)::integer AS open_items_count,
           COALESCE(SUM(ol.open_agorot) FILTER (WHERE ol.age_days <= 0), 0)::bigint AS bucket_current,
           COALESCE(SUM(ol.open_agorot) FILTER (WHERE ol.age_days BETWEEN 1 AND 30), 0)::bigint AS bucket_1_30,
           COALESCE(SUM(ol.open_agorot) FILTER (WHERE ol.age_days BETWEEN 31 AND 60), 0)::bigint AS bucket_31_60,
           COALESCE(SUM(ol.open_agorot) FILTER (WHERE ol.age_days BETWEEN 61 AND 90), 0)::bigint AS bucket_61_90,
           COALESCE(SUM(ol.open_agorot) FILTER (WHERE ol.age_days > 90), 0)::bigint AS bucket_90_plus,
           SUM(ol.open_agorot)::bigint AS total_open_agorot
      FROM open_lines ol
     GROUP BY ol.account_id, ol.account_no, ol.party_id, ol.party_no, ol.party_name
  )
  SELECT COALESCE(
           jsonb_agg(
             jsonb_build_object(
               'party_id', g.party_id::text,
               'party_no', g.party_no,
               'party_name', g.party_name,
               'account_id', g.account_id::text,
               'account_no', g.account_no,
               'open_items_count', g.open_items_count,
               'current_agorot', g.bucket_current,
               '1_30_agorot', g.bucket_1_30,
               '31_60_agorot', g.bucket_31_60,
               '61_90_agorot', g.bucket_61_90,
               '90_plus_agorot', g.bucket_90_plus,
               'buckets', jsonb_build_object(
                 'current', g.bucket_current,
                 '1_30', g.bucket_1_30,
                 '31_60', g.bucket_31_60,
                 '61_90', g.bucket_61_90,
                 '90_plus', g.bucket_90_plus
               ),
               'total_open_agorot', g.total_open_agorot
             )
             ORDER BY g.total_open_agorot DESC, g.account_no ASC
           ),
           '[]'::jsonb
         ),
         jsonb_build_object(
           'open_items_count', COALESCE(SUM(g.open_items_count), 0)::integer,
           'current', COALESCE(SUM(g.bucket_current), 0)::bigint,
           '1_30', COALESCE(SUM(g.bucket_1_30), 0)::bigint,
           '31_60', COALESCE(SUM(g.bucket_31_60), 0)::bigint,
           '61_90', COALESCE(SUM(g.bucket_61_90), 0)::bigint,
           '90_plus', COALESCE(SUM(g.bucket_90_plus), 0)::bigint,
           'total_open_agorot', COALESCE(SUM(g.total_open_agorot), 0)::bigint
         )
    INTO v_rows, v_totals
    FROM grouped g;

  RETURN jsonb_build_object(
    'report_code', 'AGING',
    'party_kind', v_party_kind,
    'basis', v_basis,
    'as_of_date', v_as_of_date,
    'count', jsonb_array_length(v_rows),
    'rows', v_rows,
    'totals', v_totals
  );
END;
$function$;

ALTER FUNCTION ledger.gw_report_aging(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_report_aging(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_report_aging(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- 7. ledger.gw_report_unverified_vat_ids(jsonb)
--    Lists customers and/or suppliers with missing, invalid checksum
--    (NOT ledger.is_valid_il_id), or unverified/unregistered VAT IDs.
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_report_unverified_vat_ids(p_payload jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                      ledger.request_context;
  v_payload              jsonb := COALESCE(p_payload, '{}'::jsonb);
  v_party_kind           text := UPPER(COALESCE(NULLIF(btrim(v_payload->>'party_kind'), ''), 'ALL'));
  v_include_inactive     boolean := COALESCE((v_payload->>'include_inactive')::boolean, false);
  v_include_exempt_kinds boolean := COALESCE((v_payload->>'include_exempt_kinds')::boolean, false);
  v_rows                 jsonb := '[]'::jsonb;
BEGIN
  PERFORM ledger.l6_guard('exports.read_reports');
  c := ledger.l5_ctx();

  IF v_party_kind NOT IN ('ALL', 'CUSTOMER', 'SUPPLIER') THEN
    RAISE EXCEPTION 'INVALID_PARTY_KIND: party_kind must be ALL, CUSTOMER, or SUPPLIER' USING ERRCODE = 'L5400';
  END IF;

  WITH cust_issues AS (
    SELECT 'CUSTOMER'::text AS party_kind,
           cu.id AS party_id,
           cu.customer_no::text AS party_no,
           cu.legal_name::text AS legal_name,
           cu.customer_kind AS party_subkind,
           NULLIF(btrim(cu.vat_id::text), '') AS vat_id,
           cu.legacy_tax_no_unverified::text AS unverified_tax_no,
           NULL::text AS vat_registration_status,
           CASE
             WHEN cu.legacy_tax_no_unverified IS NOT NULL THEN 'UNVERIFIED_LEGACY_VAT_ID'
             WHEN cu.vat_id IS NOT NULL AND NOT ledger.is_valid_il_id(cu.vat_id::text) THEN 'INVALID_CHECKSUM'
             ELSE 'MISSING_VAT_ID'
           END AS issue_code,
           cu.is_active
      FROM ledger.customers cu
     WHERE v_party_kind IN ('ALL', 'CUSTOMER')
       AND cu.tenant_id = c.tenant_id
       AND (v_include_inactive OR cu.is_active)
       AND (
         cu.legacy_tax_no_unverified IS NOT NULL
         OR (cu.vat_id IS NOT NULL AND NOT ledger.is_valid_il_id(cu.vat_id::text))
         OR (
           cu.vat_id IS NULL
           AND (
             v_include_exempt_kinds
             OR (NOT cu.is_walkin_b2c_pool AND cu.customer_kind NOT IN ('TOURIST', 'FOREIGN_EXPORT'))
           )
         )
       )
  ),
  supp_issues AS (
    SELECT 'SUPPLIER'::text AS party_kind,
           su.id AS party_id,
           su.supplier_no::text AS party_no,
           su.legal_name::text AS legal_name,
           su.supplier_kind AS party_subkind,
           NULLIF(btrim(su.vat_id::text), '') AS vat_id,
           NULL::text AS unverified_tax_no,
           su.vat_registration_status AS vat_registration_status,
           CASE
             WHEN su.vat_registration_status = 'UNREGISTERED' THEN 'UNREGISTERED_SUPPLIER'
             WHEN su.vat_id IS NOT NULL AND NOT ledger.is_valid_il_id(su.vat_id::text) THEN 'INVALID_CHECKSUM'
             ELSE 'MISSING_VAT_ID'
           END AS issue_code,
           su.is_active
      FROM ledger.suppliers su
     WHERE v_party_kind IN ('ALL', 'SUPPLIER')
       AND su.tenant_id = c.tenant_id
       AND (v_include_inactive OR su.is_active)
       AND (
         su.vat_registration_status = 'UNREGISTERED'
         OR (su.vat_id IS NOT NULL AND NOT ledger.is_valid_il_id(su.vat_id::text))
         OR (
           su.vat_id IS NULL
           AND su.vat_registration_status <> 'UNREGISTERED'
           AND (v_include_exempt_kinds OR su.supplier_kind NOT IN ('FOREIGN'))
         )
       )
  ),
  combined AS (
    SELECT * FROM cust_issues
    UNION ALL
    SELECT * FROM supp_issues
  )
  SELECT COALESCE(
           jsonb_agg(
             jsonb_build_object(
               'party_kind', x.party_kind,
               'party_id', x.party_id::text,
               'party_no', x.party_no,
               'legal_name', x.legal_name,
               'party_subkind', x.party_subkind,
               'vat_id', x.vat_id,
               'unverified_tax_no', x.unverified_tax_no,
               'vat_registration_status', x.vat_registration_status,
               'issue_code', x.issue_code,
               'is_active', x.is_active
             )
             ORDER BY x.party_kind ASC, x.issue_code ASC, x.party_no ASC
           ),
           '[]'::jsonb
         )
    INTO v_rows
    FROM combined x;

  RETURN jsonb_build_object(
    'report_code', 'UNVERIFIED_VAT_IDS',
    'party_kind', v_party_kind,
    'count', jsonb_array_length(v_rows),
    'rows', v_rows
  );
END;
$function$;

ALTER FUNCTION ledger.gw_report_unverified_vat_ids(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_report_unverified_vat_ids(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_report_unverified_vat_ids(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;
