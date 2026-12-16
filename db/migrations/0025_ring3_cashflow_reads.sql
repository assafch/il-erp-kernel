-- ============================================================================
-- 0025 — Ring 3: cash-flow read functions (#36, R3-ADJ-14) + what-if scenarios
-- ============================================================================
--   _r3_cashflow_rows (guard only)            one row per future cash movement, counted ONCE:
--     OPEN_700        a FINALIZED 700's AP open amount (subledger truth, 0020 _r3_doc_ap_open) minus
--                     allocations of APPROVED runs whose item is still INCLUDED; foreign 700 in its own
--                     currency (same proportional formula as 0023 FX revaluation)
--     RUN_ITEM        net payable of items of APPROVED runs (INCLUDED) and DISPATCHED / PARTIALLY_REJECTED
--                     runs (DISPATCHED) on the payment date; foreign items in their currency.
--                     OUTGOING_CHECK runs after dispatch: the ISSUED check is the row, not the item
--     RUN_WHT         the withheld part of those items (and of SETTLED ones), due the 15th of the next month,
--                     until a WHT_102_SUPPLIER statutory row exists for that month (then STATUTORY carries it)
--     CHECK_OUT       ISSUED outgoing checks on their due date
--     ACQUIRER        EXPECTED acquirer batches (may be negative)
--     TRANSFER_IN/OUT INITIATED transfers: both legs; IN_TRANSIT: the destination leg only
--     DEBIT_RUN       Masav customer collections: APPROVED (all items) / DISPATCHED (items not returned)
--     STATUTORY       ACCRUED statutory payments
--     FORECAST        PLANNED forecast items (SUPERSEDED / MATERIALIZED / CANCELLED never counted)
--   Customer invoices are NOT forecast here (spec lists none; a debit collection credits AR without
--   closing an invoice, so they would double count).
--   Overdue rows land on p_from (still to be paid); rows after p_to are outside the window.
--
--   read_cashflow_actuals(tenant, from, to)                         wraps v_cashflow_actuals (same predicates)
--   read_cashflow_forecast_lines(tenant, from, to, scenario)        the rows above after the scenario
--   read_cashflow_forecast_by_currency(tenant, from, to, scenario)  per date and currency, never mixed
--   read_cashflow_forecast_consolidated_ils(tenant, from, to, as_of, scenario, source)
--                                                                   per date in ILS at the latest rate <= as_of
--                                                                   (rate_unit honoured; a missing rate raises)
-- Scenarios are a pure read (nothing is written): EXCLUDE_ITEM / SHIFT_DAYS / SCALE_PCT act on a
-- forecast item or on a 700's OPEN_700 row only (a 700 already inside an approved run is committed and
-- is not moved by a scenario); ADD_HYPOTHETICAL_FLOW adds a signed row.
-- ============================================================================

CREATE FUNCTION ledger._r3_cashflow_rows(p_tenant_id UUID, p_from DATE, p_to DATE)
RETURNS TABLE (source_kind TEXT, source_id UUID, document_id UUID, forecast_item_id UUID,
               cash_date DATE, currency_code CHAR(3), signed_minor BIGINT)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  IF p_from IS NULL OR p_to IS NULL OR p_to < p_from THEN
    RAISE EXCEPTION 'R3_CASHFLOW_WINDOW: % .. % is not a window', p_from, p_to USING ERRCODE = '22023';
  END IF;
  RETURN QUERY
  WITH raw AS (
    -- OPEN_700
    SELECT 'OPEN_700'::text sk, d.id sid, d.id did, NULL::uuid fid, COALESCE(d.due_date, d.doc_date) dt, d.currency_code ccy,
           -(CASE WHEN d.currency_code = 'ILS' THEN o.remaining
                  ELSE ledger.round_half_up_div(d.fx_total_minor::numeric * o.remaining, d.total_inc_vat_agorot) END) amt
      FROM ledger.documents d
      CROSS JOIN LATERAL (
        SELECT ledger._r3_doc_ap_open(p_tenant_id, d.id)
               - COALESCE((SELECT sum(a.allocated_gross_agorot) FROM ledger.payment_run_item_allocations a
                             JOIN ledger.payment_run_items i ON i.tenant_id = a.tenant_id AND i.id = a.payment_run_item_id
                             JOIN ledger.payment_runs r ON r.tenant_id = i.tenant_id AND r.id = i.payment_run_id
                            WHERE a.tenant_id = p_tenant_id AND a.supplier_document_id = d.id
                              AND r.status = 'APPROVED' AND i.item_status = 'INCLUDED'), 0)::bigint AS remaining) o
     WHERE d.tenant_id = p_tenant_id AND d.doc_type = '700' AND d.status = 'FINALIZED' AND o.remaining > 0
    UNION ALL
    -- RUN_ITEM
    SELECT 'RUN_ITEM', i.id, NULL, NULL, r.payment_date, COALESCE(i.fx_currency_code, 'ILS'),
           -COALESCE(i.fx_net_minor, i.net_payable_agorot)
      FROM ledger.payment_run_items i JOIN ledger.payment_runs r ON r.tenant_id = i.tenant_id AND r.id = i.payment_run_id
     WHERE i.tenant_id = p_tenant_id
       AND ((r.status = 'APPROVED' AND i.item_status = 'INCLUDED')
         OR (r.status IN ('DISPATCHED','PARTIALLY_REJECTED') AND i.item_status = 'DISPATCHED' AND r.rail <> 'OUTGOING_CHECK'))
    UNION ALL
    -- RUN_WHT (PAYER-withheld part; leaves once the month's WHT_102_SUPPLIER statutory row exists)
    SELECT 'RUN_WHT', i.id, NULL, NULL,
           ledger._r3_tax_due_date(p_tenant_id, to_char(ledger._r3_item_wht_date(p_tenant_id, i.id), 'YYYYMM')::char(6), 15::smallint),
           'ILS', -i.wht_agorot
      FROM ledger.payment_run_items i JOIN ledger.payment_runs r ON r.tenant_id = i.tenant_id AND r.id = i.payment_run_id
     WHERE i.tenant_id = p_tenant_id AND i.wht_agorot > 0 AND i.wht_withheld_by = 'PAYER'
       AND ((r.status = 'APPROVED' AND i.item_status = 'INCLUDED')
         OR (r.status IN ('DISPATCHED','SETTLED','PARTIALLY_REJECTED','FULLY_REJECTED') AND i.item_status IN ('DISPATCHED','SETTLED')))
       AND NOT EXISTS (SELECT 1 FROM ledger.statutory_tax_payments s
                        WHERE s.tenant_id = p_tenant_id AND s.tax_kind = 'WHT_102_SUPPLIER'
                          AND s.report_period_code = to_char(ledger._r3_item_wht_date(p_tenant_id, i.id), 'YYYYMM'))
    UNION ALL
    -- CHECK_OUT
    SELECT 'CHECK_OUT', c.id, NULL, NULL, c.due_date, c.currency_code, -c.amount_minor
      FROM ledger.checks c
     WHERE c.tenant_id = p_tenant_id AND c.direction = 'OUTGOING' AND c.status = 'ISSUED'
    UNION ALL
    -- ACQUIRER
    SELECT 'ACQUIRER', b.id, NULL, NULL, b.settlement_date, 'ILS'::char(3), b.net_deposit_agorot
      FROM ledger.acquirer_settlement_batches b
     WHERE b.tenant_id = p_tenant_id AND b.status = 'EXPECTED'
    UNION ALL
    -- TRANSFER_OUT (INITIATED only: an IN_TRANSIT source leg already left the bank)
    SELECT 'TRANSFER_OUT', t.id, NULL, NULL, t.transfer_date, t.source_currency_code, -t.source_amount_minor
      FROM ledger.treasury_transfers t
     WHERE t.tenant_id = p_tenant_id AND t.status = 'INITIATED'
    UNION ALL
    -- TRANSFER_IN
    SELECT 'TRANSFER_IN', t.id, NULL, NULL, t.transfer_date, t.dest_currency_code, t.dest_amount_minor
      FROM ledger.treasury_transfers t
     WHERE t.tenant_id = p_tenant_id AND t.status IN ('INITIATED','IN_TRANSIT')
    UNION ALL
    -- DEBIT_RUN
    SELECT 'DEBIT_RUN', i.id, NULL, NULL, r.debit_value_date, 'ILS'::char(3), i.debit_agorot
      FROM ledger.masav_debit_run_items i JOIN ledger.masav_debit_runs r ON r.tenant_id = i.tenant_id AND r.id = i.masav_debit_run_id
     WHERE i.tenant_id = p_tenant_id
       AND ((r.status = 'APPROVED' AND i.item_status = 'INCLUDED') OR (r.status = 'DISPATCHED' AND i.item_status = 'DISPATCHED'))
    UNION ALL
    -- STATUTORY
    SELECT 'STATUTORY', s.id, NULL, NULL, s.due_date, 'ILS'::char(3), -s.amount_due_agorot
      FROM ledger.statutory_tax_payments s
     WHERE s.tenant_id = p_tenant_id AND s.status = 'ACCRUED' AND s.amount_due_agorot > 0
    UNION ALL
    -- FORECAST
    SELECT 'FORECAST', f.id, NULL, f.id, f.expected_date, f.currency_code,
           CASE WHEN c.direction = 'INFLOW' THEN f.amount_minor ELSE -f.amount_minor END
      FROM ledger.cashflow_forecast_items f
      JOIN ledger.cashflow_categories c ON c.tenant_id = f.tenant_id AND c.id = f.category_id
     WHERE f.tenant_id = p_tenant_id AND f.status = 'PLANNED'
  )
  SELECT raw.sk, raw.sid, raw.did, raw.fid, greatest(raw.dt, p_from), raw.ccy, raw.amt
    FROM raw WHERE raw.amt <> 0;
END;
$$;

-- exact product of basis-point factors (numeric, no floating point)
CREATE FUNCTION ledger._r3_bps_product(p_bps INTEGER[])
RETURNS NUMERIC
LANGUAGE plpgsql IMMUTABLE
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v NUMERIC := 1;
  b INTEGER;
BEGIN
  FOREACH b IN ARRAY COALESCE(p_bps, '{}') LOOP
    v := v * b;
  END LOOP;
  RETURN v;
END;
$$;

-- the forecast after a scenario (pure read). p_scenario_id NULL = baseline.
CREATE FUNCTION ledger.read_cashflow_forecast_lines(p_tenant_id UUID, p_from DATE, p_to DATE, p_scenario_id UUID DEFAULT NULL)
RETURNS TABLE (source_kind TEXT, source_id UUID, cash_date DATE, currency_code CHAR(3), signed_minor BIGINT)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  IF p_from IS NULL OR p_to IS NULL OR p_to < p_from THEN
    RAISE EXCEPTION 'R3_CASHFLOW_WINDOW: % .. % is not a window', p_from, p_to USING ERRCODE = '22023';
  END IF;
  IF p_scenario_id IS NOT NULL
     AND NOT EXISTS (SELECT 1 FROM ledger.cashflow_scenarios WHERE tenant_id = p_tenant_id AND id = p_scenario_id) THEN
    RAISE EXCEPTION 'R3_SCENARIO_NOT_FOUND: scenario % is not this tenant''s', p_scenario_id USING ERRCODE = 'P0002';
  END IF;
  RETURN QUERY
  WITH adj AS (
    SELECT a.* FROM ledger.cashflow_scenario_adjustments a
     WHERE a.tenant_id = p_tenant_id AND a.scenario_id = p_scenario_id
  ),
  base AS (   -- wide window: a shift may move a row into the asked window
    SELECT r.*, x.excluded, x.shift, x.scales
      FROM ledger._r3_cashflow_rows(p_tenant_id, p_from - 3660, p_to + 3660) r
      CROSS JOIN LATERAL (
        SELECT bool_or(a.adjustment_kind = 'EXCLUDE_ITEM') AS excluded,
               COALESCE(sum(a.shift_days) FILTER (WHERE a.adjustment_kind = 'SHIFT_DAYS'), 0)::int AS shift,
               array_agg(a.scale_bps ORDER BY a.id) FILTER (WHERE a.adjustment_kind = 'SCALE_PCT') AS scales
          FROM adj a
         WHERE a.target_forecast_item_id = r.forecast_item_id
            OR (r.source_kind = 'OPEN_700' AND a.target_document_id = r.document_id)) x
  ),
  moved AS (
    SELECT b.source_kind sk, b.source_id sid, greatest(b.cash_date + b.shift, p_from) dt, b.currency_code ccy,
           CASE WHEN b.scales IS NULL THEN b.signed_minor
                ELSE ledger.round_half_up_div(b.signed_minor::numeric * ledger._r3_bps_product(b.scales),
                                              10000::numeric ^ cardinality(b.scales)) END amt
      FROM base b
     WHERE NOT COALESCE(b.excluded, false)
    UNION ALL
    SELECT 'HYPOTHETICAL'::text, a.id, greatest(a.expected_date, p_from), a.currency_code, a.amount_minor
      FROM adj a WHERE a.adjustment_kind = 'ADD_HYPOTHETICAL_FLOW'
  )
  SELECT m.sk, m.sid, m.dt, m.ccy, m.amt FROM moved m
   WHERE m.dt <= p_to AND m.amt <> 0
   ORDER BY m.dt, m.ccy, m.sk, m.sid;
END;
$$;

CREATE FUNCTION ledger.read_cashflow_forecast_by_currency(p_tenant_id UUID, p_from DATE, p_to DATE, p_scenario_id UUID DEFAULT NULL)
RETURNS TABLE (cash_date DATE, currency_code CHAR(3), inflow_minor BIGINT, outflow_minor BIGINT, net_minor BIGINT)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  RETURN QUERY
  SELECT l.cash_date, l.currency_code,
         COALESCE(sum(l.signed_minor) FILTER (WHERE l.signed_minor > 0), 0)::bigint,
         COALESCE(-sum(l.signed_minor) FILTER (WHERE l.signed_minor < 0), 0)::bigint,
         sum(l.signed_minor)::bigint
    FROM ledger.read_cashflow_forecast_lines(p_tenant_id, p_from, p_to, p_scenario_id) l
   GROUP BY l.cash_date, l.currency_code
   ORDER BY l.cash_date, l.currency_code;
END;
$$;

CREATE FUNCTION ledger.read_cashflow_forecast_consolidated_ils(
  p_tenant_id UUID, p_from DATE, p_to DATE, p_as_of DATE, p_scenario_id UUID DEFAULT NULL, p_source TEXT DEFAULT 'BOI_OFFICIAL')
RETURNS TABLE (cash_date DATE, net_ils_agorot BIGINT)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_missing TEXT;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  IF p_as_of IS NULL OR p_source IS NULL OR p_source NOT IN ('BOI_OFFICIAL','MANUAL_OVERRIDE') THEN
    RAISE EXCEPTION 'R3_CASHFLOW_RATE_ARGS: as_of and a rate source are required' USING ERRCODE = '22023';
  END IF;
  SELECT string_agg(DISTINCT b.currency_code, ',' ORDER BY b.currency_code) INTO v_missing
    FROM ledger.read_cashflow_forecast_by_currency(p_tenant_id, p_from, p_to, p_scenario_id) b
   WHERE b.currency_code <> 'ILS'
     AND NOT EXISTS (SELECT 1 FROM ledger.fx_rates x WHERE x.tenant_id = p_tenant_id AND x.from_currency = b.currency_code
                       AND x.to_currency = 'ILS' AND x.source = p_source AND x.rate_date <= p_as_of);
  IF v_missing IS NOT NULL THEN
    RAISE EXCEPTION 'R3_FX_RATE_MISSING: no % rate on or before % for %', p_source, p_as_of, v_missing USING ERRCODE = 'P0002';
  END IF;
  RETURN QUERY
  SELECT b.cash_date,
         sum(CASE WHEN b.currency_code = 'ILS' THEN b.net_minor
                  ELSE ledger.convert_fx_to_base(b.net_minor, r.rate_micros, r.rate_unit, r.minor_units, 2::smallint) END)::bigint
    FROM ledger.read_cashflow_forecast_by_currency(p_tenant_id, p_from, p_to, p_scenario_id) b
    LEFT JOIN LATERAL (SELECT x.rate_micros, x.rate_unit, (SELECT cu.minor_units FROM ledger.currencies cu WHERE cu.code = x.from_currency) minor_units
                         FROM ledger.fx_rates x
                        WHERE x.tenant_id = p_tenant_id AND x.from_currency = b.currency_code AND x.to_currency = 'ILS'
                          AND x.source = p_source AND x.rate_date <= p_as_of
                        ORDER BY x.rate_date DESC LIMIT 1) r ON b.currency_code <> 'ILS'
   GROUP BY b.cash_date ORDER BY b.cash_date;
END;
$$;

CREATE FUNCTION ledger.read_cashflow_actuals(p_tenant_id UUID, p_from DATE, p_to DATE)
RETURNS TABLE (cash_date DATE, currency_code CHAR(3), cashflow_category_id UUID, tx_count BIGINT, net_minor BIGINT, net_base_agorot BIGINT)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  RETURN QUERY
  SELECT v.cash_date, v.currency_code, v.cashflow_category_id, v.tx_count, v.net_minor, v.net_base_agorot
    FROM ledger.v_cashflow_actuals v
   WHERE v.tenant_id = p_tenant_id AND v.cash_date BETWEEN p_from AND p_to
   ORDER BY v.cash_date, v.currency_code, v.cashflow_category_id;
END;
$$;

-- ============================================================================
-- §Z. ownership, PUBLIC revoke, grants
-- ============================================================================
DO $$
DECLARE f RECORD;
BEGIN
  FOR f IN SELECT p.oid::regprocedure AS sig FROM pg_proc p
            WHERE p.pronamespace = 'ledger'::regnamespace
              AND p.proname IN ('_r3_cashflow_rows','_r3_bps_product','read_cashflow_forecast_lines','read_cashflow_forecast_by_currency',
                                'read_cashflow_forecast_consolidated_ils','read_cashflow_actuals')
  LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f.sig);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f.sig);
  END LOOP;
END
$$;
GRANT EXECUTE ON FUNCTION ledger._r3_cashflow_rows(UUID, DATE, DATE), ledger._r3_bps_product(INTEGER[]) TO il_erp_guard;
GRANT EXECUTE ON FUNCTION
  ledger.read_cashflow_forecast_lines(UUID, DATE, DATE, UUID), ledger.read_cashflow_forecast_by_currency(UUID, DATE, DATE, UUID),
  ledger.read_cashflow_forecast_consolidated_ils(UUID, DATE, DATE, DATE, UUID, TEXT), ledger.read_cashflow_actuals(UUID, DATE, DATE)
TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_guard;
-- the actuals reader runs as il_erp_guard over the security_invoker view
GRANT SELECT ON ledger.v_cashflow_actuals TO il_erp_guard;
