-- ============================================================================
-- 1041 — WP-13 (`pack-a-inventory-operations`):
--   Pack A inventory operations gateway functions & `COMPLETE_ASSEMBLY`
--   approval preview support:
--     1. Extend `_posting_approval_payload` & `_posting_approval_preview_open`
--        to support `COMPLETE_ASSEMBLY` (preserving all 1020/1034 actions).
--     2. `ledger.gw_inventory_valuation_asof(jsonb)`
--     3. `ledger.gw_inventory_shortfalls_list(jsonb)`
--     4. `ledger.gw_inventory_m100_feed(jsonb)`
--     5. `ledger.gw_stock_count_upsert(jsonb)`
--     6. `ledger.gw_stock_count_preview(jsonb)`
--     7. `ledger.gw_stock_count_post(jsonb)`
--     8. `ledger.gw_assembly_complete_preview(jsonb)`
--     9. `ledger.gw_assembly_complete(jsonb)`
--    10. `ledger.gw_periodic_close_preview(jsonb)`
--    11. `ledger.gw_periodic_close_post(jsonb)`
--
-- Security & Compliance Invariants:
--   * Every function is `SECURITY DEFINER`, owned by `il_erp_guard`, pinned
--     `search_path`, `REVOKE ALL FROM PUBLIC`, granted only to intended roles.
--   * Tenant & actor come exclusively from `ledger.l5_ctx()` after `l6_guard`.
--   * Enforces `ledger.require_pack(c.tenant_id, 'PACK_INVENTORY_COMMERCE')`.
--   * All money and quantity math is integer `BIGINT` (agorot/micros/scaled4).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ============================================================================
-- PART 1: Extend _posting_approval_payload & _posting_approval_preview_open
--         with COMPLETE_ASSEMBLY (preserving all 0880/1020/1034 action types)
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger._posting_approval_payload(
  p_tenant_id uuid,
  p_action_type text,
  p_target_id uuid,
  p_params jsonb DEFAULT NULL::jsonb
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v jsonb;
BEGIN
  IF p_action_type = 'POST_IMPORT_VAT' THEN
    SELECT jsonb_build_object(
             'action_type', 'POST_IMPORT_VAT', 'declaration_id', d.id, 'declaration_no', d.declaration_no,
             'declaration_kind', d.declaration_kind, 'declaration_date', d.declaration_date,
             'posting_date', COALESCE((p_params ->> 'posting_date')::date, d.declaration_date),
             'import_case_id', d.import_case_id, 'importer_vat_id', d.importer_vat_id, 'settlement_mode', d.settlement_mode,
             'broker_supplier_id', d.broker_supplier_id, 'customs_taxable_base_agorot', d.customs_taxable_base_agorot,
             'duty_agorot', d.duty_agorot, 'purchase_tax_agorot', d.purchase_tax_agorot,
             'import_vat_agorot', d.import_vat_agorot, 'import_vat_rule_id', d.import_vat_rule_id,
             'input_category', d.input_category, 'line_count', l.n, 'lines_sha256', l.sha)
      INTO v
      FROM ledger.customs_declarations d
      CROSS JOIN LATERAL (
        SELECT count(*) AS n,
               encode(ledger.jcs_sha256(COALESCE(jsonb_agg(jsonb_build_array(x.line_no, x.item_id, x.hs_code,
                        x.customs_value_agorot, x.duty_agorot, x.purchase_tax_agorot, x.vat_agorot) ORDER BY x.line_no),
                        '[]'::jsonb)), 'hex') AS sha
          FROM ledger.customs_declaration_lines x
         WHERE x.tenant_id = d.tenant_id AND x.customs_declaration_id = d.id) l
     WHERE d.tenant_id = p_tenant_id AND d.id = p_target_id;

  ELSIF p_action_type = 'POST_STOCK_COUNT' THEN
    SELECT jsonb_build_object(
             'action_type', 'POST_STOCK_COUNT', 'stock_count_id', s.id, 'count_no', s.count_no, 'count_kind', s.count_kind,
             'warehouse_id', s.warehouse_id, 'fiscal_year_id', s.fiscal_year_id, 'balance_sheet_date', s.balance_sheet_date,
             'count_date', s.count_date, 'counted_by', s.counted_by, 'verified_by', s.verified_by,
             'variance_lines', r.n, 'variance_qty_scaled4', r.q, 'variance_value_agorot', r.v, 'reconciliation_sha256', r.sha)
      INTO v
      FROM ledger.stock_counts s
      CROSS JOIN LATERAL (
        SELECT count(*) FILTER (WHERE x.ownership_kind = 'OWNED' AND x.variance_qty_scaled4 <> 0) AS n,
               COALESCE(sum(x.variance_qty_scaled4) FILTER (WHERE x.ownership_kind = 'OWNED'), 0) AS q,
               COALESCE(sum(x.variance_value_agorot) FILTER (WHERE x.ownership_kind = 'OWNED'), 0) AS v,
               encode(ledger.jcs_sha256(COALESCE(jsonb_agg(jsonb_build_array(x.item_id, x.lot_id, x.ownership_kind,
                        x.total_counted_qty_scaled4, x.system_qty_at_cutoff_scaled4, x.variance_qty_scaled4,
                        x.server_unit_cost_micros, x.variance_value_agorot)
                        ORDER BY x.item_id, x.lot_id NULLS FIRST, x.ownership_kind, x.id), '[]'::jsonb)), 'hex') AS sha
          FROM ledger.stock_count_reconciliations x
         WHERE x.tenant_id = s.tenant_id AND x.stock_count_id = s.id) r
     WHERE s.tenant_id = p_tenant_id AND s.id = p_target_id;

  ELSIF p_action_type = 'POST_PERIODIC_CLOSE' THEN
    SELECT jsonb_build_object(
             'action_type', 'POST_PERIODIC_CLOSE', 'fiscal_year_id', fy.id, 'tax_year', fy.tax_year,
             'end_date', fy.end_date, 'closing_inventory_agorot', (p_params ->> 'closing_inventory_agorot')::bigint)
      INTO v
      FROM ledger.fiscal_years fy
     WHERE fy.tenant_id = p_tenant_id AND fy.id = p_target_id;

  ELSIF p_action_type = 'COMPLETE_ASSEMBLY' THEN
    SELECT jsonb_build_object(
             'action_type', 'COMPLETE_ASSEMBLY', 'assembly_id', wa.id, 'assembly_no', wa.assembly_no,
             'kit_item_id', wa.kit_item_id, 'warehouse_id', wa.warehouse_id, 'assembly_date', wa.assembly_date,
             'planned_qty_scaled4', wa.planned_qty_scaled4,
             'actual_qty_scaled4', COALESCE((p_params ->> 'actual_qty_scaled4')::bigint, wa.planned_qty_scaled4),
             'output_lot_id', wa.output_lot_id, 'line_count', l.n, 'lines_sha256', l.sha)
      INTO v
      FROM ledger.warehouse_assemblies wa
      CROSS JOIN LATERAL (
        SELECT count(*)::integer AS n,
               encode(ledger.jcs_sha256(COALESCE(jsonb_agg(jsonb_build_array(
                        x.line_no, x.component_item_id, x.lot_id, x.planned_qty_scaled4,
                        x.actual_consumed_qty_scaled4) ORDER BY x.line_no), '[]'::jsonb)), 'hex') AS sha
          FROM ledger.warehouse_assembly_lines x
         WHERE x.tenant_id = wa.tenant_id AND x.assembly_id = wa.id) l
     WHERE wa.tenant_id = p_tenant_id AND wa.id = p_target_id;

  ELSIF p_action_type = 'SHAAM_DECISION' THEN
    SELECT jsonb_build_object(
             'action_type', 'SHAAM_DECISION', 'document_id', d.id, 'doc_type', d.doc_type, 'doc_no', d.doc_no,
             'status', d.status, 'customer_id', d.customer_id, 'vat_amount_agorot', d.vat_amount_agorot,
             'total_inc_vat_agorot', d.total_inc_vat_agorot, 'outcome', p_params ->> 'outcome',
             'refusal', (SELECT jsonb_build_object('attempt_no', a.attempt_no, 'status', a.status,
                                                   'error_code', a.shaam_error_code)
                           FROM ledger.shaam_allocations a
                          WHERE a.tenant_id = d.tenant_id AND a.document_id = d.id
                            AND a.status IN ('REFUSED_460', 'REFUSED_461')
                          ORDER BY a.attempt_no DESC LIMIT 1))
      INTO v
      FROM ledger.documents d
     WHERE d.tenant_id = p_tenant_id AND d.id = p_target_id;

  -- OQ-45: daily operational approval payloads
  ELSIF p_action_type = 'OVERRIDE_NEGATIVE_STOCK' THEN
    SELECT jsonb_build_object(
             'action_type', 'OVERRIDE_NEGATIVE_STOCK', 'document_id', d.id, 'doc_type', btrim(d.doc_type),
             'status', d.status, 'customer_id', d.customer_id, 'supplier_id', d.supplier_id,
             'total_inc_vat_agorot', d.total_inc_vat_agorot, 'line_count', l.n, 'lines_sha256', l.sha)
      INTO v
      FROM ledger.documents d
      CROSS JOIN LATERAL (
        SELECT count(*) AS n,
               encode(ledger.jcs_sha256(COALESCE(jsonb_agg(jsonb_build_array(
                        x.line_no, x.item_id, x.warehouse_id, x.quantity_scaled4) ORDER BY x.line_no),
                        '[]'::jsonb)), 'hex') AS sha
          FROM ledger.document_lines x
         WHERE x.tenant_id = d.tenant_id AND x.document_id = d.id) l
     WHERE d.tenant_id = p_tenant_id AND d.id = p_target_id;

  ELSIF p_action_type = 'OVERRIDE_BELOW_COST' THEN
    SELECT jsonb_build_object(
             'action_type', 'OVERRIDE_BELOW_COST', 'document_id', d.id, 'doc_type', btrim(d.doc_type),
             'status', d.status, 'customer_id', d.customer_id,
             'total_inc_vat_agorot', d.total_inc_vat_agorot, 'line_count', l.n, 'lines_sha256', l.sha)
      INTO v
      FROM ledger.documents d
      CROSS JOIN LATERAL (
        SELECT count(*) AS n,
               encode(ledger.jcs_sha256(COALESCE(jsonb_agg(jsonb_build_array(
                        x.line_no, x.item_id, x.quantity_scaled4, x.line_total_ex_vat_agorot,
                        x.line_doc_discount_alloc_agorot) ORDER BY x.line_no),
                        '[]'::jsonb)), 'hex') AS sha
          FROM ledger.document_lines x
         WHERE x.tenant_id = d.tenant_id AND x.document_id = d.id) l
     WHERE d.tenant_id = p_tenant_id AND d.id = p_target_id;

  ELSIF p_action_type = 'MANUAL_BANK_MATCH_OVERRIDE' THEN
    SELECT jsonb_build_object(
             'action_type', 'MANUAL_BANK_MATCH_OVERRIDE',
             'first_bank_feed_tx_id', p_target_id,
             'scope', p_params ->> 'scope',
             'account_id', p_params ->> 'account_id',
             'recon_date', p_params ->> 'recon_date',
             'bank_lines_sha256', encode(ledger.jcs_sha256(COALESCE(p_params -> 'bank_lines', '[]'::jsonb)), 'hex'),
             'gl_lines_sha256', encode(ledger.jcs_sha256(COALESCE(p_params -> 'gl_lines', '[]'::jsonb)), 'hex'))
      INTO v
      FROM ledger.bank_feed_transactions b
     WHERE b.tenant_id = p_tenant_id AND b.id = p_target_id;

  ELSIF p_action_type = 'APPROVE_FX_REVAL' THEN
    SELECT jsonb_build_object(
             'action_type', 'APPROVE_FX_REVAL', 'fiscal_period_id', fp.id, 'period_code', fp.period_code,
             'as_of_date', fp.end_date, 'source', COALESCE(p_params ->> 'source', 'MANUAL_OVERRIDE'))
      INTO v
      FROM ledger.fiscal_periods fp
     WHERE fp.tenant_id = p_tenant_id AND fp.id = p_target_id;

  ELSIF p_action_type = 'VOID_FX_REVAL' THEN
    SELECT jsonb_build_object(
             'action_type', 'VOID_FX_REVAL', 'run_id', r.id, 'fiscal_period_id', r.fiscal_period_id,
             'as_of_date', r.as_of_date, 'auto_reverse_on_date', r.auto_reverse_on_date,
             'reval_je_id', r.reval_je_id, 'auto_reverse_je_id', r.auto_reverse_je_id, 'status', r.status)
      INTO v
      FROM ledger.fx_revaluation_runs r
     WHERE r.tenant_id = p_tenant_id AND r.id = p_target_id;

  ELSIF p_action_type = 'APPROVE_PAYMENT_RUN' THEN
    SELECT jsonb_build_object(
             'action_type', 'APPROVE_PAYMENT_RUN', 'run_id', r.id, 'status', r.status,
             'created_by', r.created_by,
             'item_count', (SELECT count(*)::integer FROM ledger.payment_run_items i
                             WHERE i.tenant_id = r.tenant_id AND i.payment_run_id = r.id),
             'total_net_payable_agorot', (SELECT COALESCE(sum(i.net_payable_agorot), 0)::bigint
                                            FROM ledger.payment_run_items i
                                           WHERE i.tenant_id = r.tenant_id AND i.payment_run_id = r.id),
             'payload_sha256', encode(ledger._r3_run_payload_sha256(p_tenant_id, r.id, false), 'hex'))
      INTO v
      FROM ledger.payment_runs r
     WHERE r.tenant_id = p_tenant_id AND r.id = p_target_id;

  ELSIF p_action_type = 'APPROVE_MASAV_DEBIT_RUN' THEN
    SELECT jsonb_build_object(
             'action_type', 'APPROVE_MASAV_DEBIT_RUN', 'run_id', r.id, 'status', r.status,
             'created_by', r.created_by, 'item_count', r.item_count,
             'total_debit_agorot', r.total_debit_agorot,
             'payload_sha256', encode(ledger._r3_debit_payload_sha256(p_tenant_id, r.id, false), 'hex'))
      INTO v
      FROM ledger.masav_debit_runs r
     WHERE r.tenant_id = p_tenant_id AND r.id = p_target_id;

  -- WP-06: daily operations & statutory overrides
  ELSIF p_action_type = 'FINALIZE_DOCUMENT' THEN
    SELECT jsonb_build_object(
             'action_type', 'FINALIZE_DOCUMENT', 'document_id', d.id, 'doc_type', btrim(d.doc_type),
             'status', d.status, 'doc_date', d.doc_date, 'customer_id', d.customer_id, 'supplier_id', d.supplier_id,
             'amount_after_discount_agorot', d.amount_after_discount_agorot,
             'vat_amount_agorot', d.vat_amount_agorot, 'total_inc_vat_agorot', d.total_inc_vat_agorot,
             'revision', d.revision, 'line_count', l.n, 'lines_sha256', l.sha)
      INTO v
      FROM ledger.documents d
      CROSS JOIN LATERAL (
        SELECT count(*)::integer AS n,
               encode(ledger.jcs_sha256(COALESCE(jsonb_agg(jsonb_build_array(
                        x.line_no, x.item_id, x.quantity_scaled4, x.line_total_ex_vat_agorot,
                        x.line_vat_agorot) ORDER BY x.line_no), '[]'::jsonb)), 'hex') AS sha
          FROM ledger.document_lines x
         WHERE x.tenant_id = d.tenant_id AND x.document_id = d.id) l
     WHERE d.tenant_id = p_tenant_id AND d.id = p_target_id;

  ELSIF p_action_type = 'POST_ENTRY' THEN
    SELECT jsonb_build_object(
             'action_type', 'POST_ENTRY', 'journal_entry_id', je.id, 'status', je.status,
             'entry_mode', je.entry_mode, 'posting_date', je.posting_date, 'doc_date', je.doc_date,
             'value_date', je.value_date, 'fiscal_period_id', je.fiscal_period_id,
             'total_debit_agorot', l.dr, 'total_credit_agorot', l.cr,
             'line_count', l.n, 'lines_sha256', l.sha)
      INTO v
      FROM ledger.journal_entries je
      CROSS JOIN LATERAL (
        SELECT count(*)::integer AS n,
               COALESCE(sum(x.base_amount_agorot) FILTER (WHERE x.side = 'DEBIT'), 0)::bigint AS dr,
               COALESCE(sum(x.base_amount_agorot) FILTER (WHERE x.side = 'CREDIT'), 0)::bigint AS cr,
               encode(ledger.jcs_sha256(COALESCE(jsonb_agg(jsonb_build_array(
                        x.line_no, x.account_id, x.side, x.base_amount_agorot) ORDER BY x.line_no),
                        '[]'::jsonb)), 'hex') AS sha
          FROM ledger.journal_lines x
         WHERE x.tenant_id = je.tenant_id AND x.journal_entry_id = je.id) l
     WHERE je.tenant_id = p_tenant_id AND je.id = p_target_id;

  ELSIF p_action_type = 'VOID_ORDER' THEN
    SELECT jsonb_build_object(
             'action_type', 'VOID_ORDER', 'document_id', d.id, 'doc_type', btrim(d.doc_type),
             'doc_no', d.doc_no, 'status', d.status, 'customer_id', d.customer_id,
             'supplier_id', d.supplier_id, 'total_inc_vat_agorot', d.total_inc_vat_agorot)
      INTO v
      FROM ledger.documents d
     WHERE d.tenant_id = p_tenant_id AND d.id = p_target_id;

  ELSIF p_action_type = 'CLOSE_ORDER_BALANCE' THEN
    SELECT jsonb_build_object(
             'action_type', 'CLOSE_ORDER_BALANCE', 'document_id', d.id, 'doc_type', btrim(d.doc_type),
             'doc_no', d.doc_no, 'status', d.status,
             'document_line_id', NULLIF(p_params ->> 'document_line_id', ''),
             'closed_qty_scaled4', (p_params ->> 'closed_qty_scaled4')::bigint,
             'reason', NULLIF(p_params ->> 'reason', ''))
      INTO v
      FROM ledger.documents d
     WHERE d.tenant_id = p_tenant_id AND d.id = p_target_id;

  ELSIF p_action_type = 'REVERSE_JOURNAL' THEN
    SELECT jsonb_build_object(
             'action_type', 'REVERSE_JOURNAL', 'journal_entry_id', je.id, 'entry_no', je.entry_no,
             'status', je.status, 'orig_posting_date', je.posting_date,
             'reversal_posting_date', COALESCE(NULLIF(p_params ->> 'posting_date', '')::date, je.posting_date),
             'total_debit_agorot', COALESCE((SELECT sum(jl.base_amount_agorot)::bigint
                                               FROM ledger.journal_lines jl
                                              WHERE jl.tenant_id = je.tenant_id AND jl.journal_entry_id = je.id
                                                AND jl.side = 'DEBIT'), 0))
      INTO v
      FROM ledger.journal_entries je
     WHERE je.tenant_id = p_tenant_id AND je.id = p_target_id;

  ELSIF p_action_type = 'OVERRIDE_INV_TIMING_14D' THEN
    SELECT jsonb_build_object(
             'action_type', 'OVERRIDE_INV_TIMING_14D', 'document_id', d.id, 'doc_type', btrim(d.doc_type),
             'status', d.status, 'doc_date', d.doc_date, 'tax_point_date', d.tax_point_date,
             'customer_id', d.customer_id, 'total_inc_vat_agorot', d.total_inc_vat_agorot,
             'reason', COALESCE(NULLIF(p_params ->> 'reason', ''), d.tax_point_override_reason))
      INTO v
      FROM ledger.documents d
     WHERE d.tenant_id = p_tenant_id AND d.id = p_target_id;

  ELSIF p_action_type = 'OVERRIDE_AP_UNVERIFIED' THEN
    SELECT jsonb_build_object(
             'action_type', 'OVERRIDE_AP_UNVERIFIED', 'document_id', d.id, 'doc_type', btrim(d.doc_type),
             'status', d.status, 'supplier_id', d.supplier_id, 'supplier_doc_no', d.supplier_doc_no,
             'vat_amount_agorot', d.vat_amount_agorot, 'total_inc_vat_agorot', d.total_inc_vat_agorot)
      INTO v
      FROM ledger.documents d
     WHERE d.tenant_id = p_tenant_id AND d.id = p_target_id;

  ELSIF p_action_type = 'OVERRIDE_WHT_RATE' THEN
    SELECT jsonb_build_object(
             'action_type', 'OVERRIDE_WHT_RATE', 'target_id', d.id, 'target_kind', 'DOCUMENT',
             'doc_type', btrim(d.doc_type), 'supplier_id', d.supplier_id,
             'total_inc_vat_agorot', d.total_inc_vat_agorot,
             'applied_rate_pct', (p_params ->> 'applied_rate_pct')::integer,
             'reason', NULLIF(p_params ->> 'reason', ''))
      INTO v
      FROM ledger.documents d
     WHERE d.tenant_id = p_tenant_id AND d.id = p_target_id;
    IF v IS NULL THEN
      SELECT jsonb_build_object(
               'action_type', 'OVERRIDE_WHT_RATE', 'target_id', s.id, 'target_kind', 'SUPPLIER',
               'supplier_id', s.id, 'supplier_vat_id', s.vat_id,
               'applied_rate_pct', (p_params ->> 'applied_rate_pct')::integer,
               'reason', NULLIF(p_params ->> 'reason', ''))
        INTO v
        FROM ledger.suppliers s
       WHERE s.tenant_id = p_tenant_id AND s.id = p_target_id;
    END IF;

  ELSIF p_action_type IN ('OVERRIDE_CASH_UNLINKED', 'OVERRIDE_CASH_DEAL_KIND') THEN
    SELECT jsonb_build_object(
             'action_type', p_action_type, 'document_id', d.id, 'doc_type', btrim(d.doc_type),
             'status', d.status, 'customer_id', d.customer_id, 'supplier_id', d.supplier_id,
             'total_inc_vat_agorot', d.total_inc_vat_agorot,
             'cash_deal_kind', COALESCE(NULLIF(p_params ->> 'cash_deal_kind', ''), d.cash_deal_kind),
             'reason', NULLIF(p_params ->> 'reason', ''))
      INTO v
      FROM ledger.documents d
     WHERE d.tenant_id = p_tenant_id AND d.id = p_target_id;

  ELSE
    RAISE EXCEPTION 'POSTING_APPROVAL_ACTION_UNKNOWN: %', p_action_type USING ERRCODE = 'L5422';
  END IF;
  RETURN v;
END;
$function$;

ALTER FUNCTION ledger._posting_approval_payload(uuid,text,uuid,jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._posting_approval_payload(uuid,text,uuid,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger._posting_approval_payload(uuid,text,uuid,jsonb) TO il_erp_guard;

CREATE OR REPLACE FUNCTION ledger._posting_approval_preview_open(
  p_action_type text,
  p_target_id uuid,
  p_payload jsonb,
  p_amount_agorot bigint,
  p_info jsonb
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c     ledger.request_context;
  v_sha bytea;
  v_id  uuid;
  v_rev bigint := 0;
  v_exp timestamptz := now() + INTERVAL '30 minutes';
BEGIN
  IF p_action_type IS NULL
     OR p_action_type NOT IN (
       'POST_IMPORT_VAT', 'POST_STOCK_COUNT', 'POST_PERIODIC_CLOSE', 'COMPLETE_ASSEMBLY', 'SHAAM_DECISION',
       'OVERRIDE_NEGATIVE_STOCK', 'OVERRIDE_BELOW_COST', 'MANUAL_BANK_MATCH_OVERRIDE',
       'APPROVE_FX_REVAL', 'VOID_FX_REVAL', 'APPROVE_PAYMENT_RUN', 'APPROVE_MASAV_DEBIT_RUN',
       'FINALIZE_DOCUMENT', 'POST_ENTRY', 'VOID_ORDER', 'CLOSE_ORDER_BALANCE', 'REVERSE_JOURNAL',
       'OVERRIDE_INV_TIMING_14D', 'OVERRIDE_AP_UNVERIFIED', 'OVERRIDE_WHT_RATE',
       'OVERRIDE_CASH_UNLINKED', 'OVERRIDE_CASH_DEAL_KIND'
     ) THEN
    RAISE EXCEPTION 'POSTING_APPROVAL_ACTION_UNKNOWN: %', p_action_type USING ERRCODE = 'L5422';
  END IF;
  IF p_target_id IS NULL OR p_payload IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: % target %', p_action_type, p_target_id USING ERRCODE = 'P0002';
  END IF;
  c := ledger.l5_ctx();

  IF p_action_type = 'FINALIZE_DOCUMENT' THEN
    SELECT COALESCE(d.revision, 0) INTO v_rev
      FROM ledger.documents d
     WHERE d.tenant_id = c.tenant_id AND d.id = p_target_id;
  END IF;

  v_sha := ledger.jcs_sha256(p_payload);

  UPDATE ledger.approval_previews p SET status = 'SUPERSEDED'
   WHERE p.tenant_id = c.tenant_id AND p.action_type = p_action_type
     AND p.target_id = p_target_id AND p.status = 'PENDING';

  INSERT INTO ledger.approval_previews (
    tenant_id, environment, action_type, target_id, target_revision, payload_canonical,
    payload_sha256, requested_by, requested_via_credential_kind, requested_via_credential_id,
    request_id, expires_at
  )
  VALUES (
    c.tenant_id, c.environment, p_action_type, p_target_id, v_rev, p_payload,
    v_sha, c.actor_user_id, c.credential_kind, c.credential_id,
    c.request_id, v_exp
  )
  RETURNING id INTO v_id;

  PERFORM ledger._approvals_mark_legacy_preview_owner(v_id, p_action_type, p_amount_agorot);

  RETURN jsonb_build_object(
    'preview_id', v_id::text,
    'action_type', p_action_type,
    'target_id', p_target_id::text,
    'target_revision', v_rev,
    'payload_sha256', encode(v_sha, 'hex'),
    'payload', p_payload,
    'info', COALESCE(p_info, '{}'::jsonb),
    'expires_at', v_exp,
    'approval', 'a human must approve this preview in a console session'
  );
END;
$function$;

ALTER FUNCTION ledger._posting_approval_preview_open(text,uuid,jsonb,bigint,jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._posting_approval_preview_open(text,uuid,jsonb,bigint,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger._posting_approval_preview_open(text,uuid,jsonb,bigint,jsonb) TO il_erp_guard;

-- ============================================================================
-- PART 2: Inventory Read Operations (Valuation, Shortfalls, Live M100 Feed)
-- ============================================================================

-- 1. ledger.gw_inventory_valuation_asof(jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_inventory_valuation_asof(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c         ledger.request_context;
  v_as_of   date;
  v_item_id uuid;
  v_pool    text;
  v_rows    jsonb;
  v_total   bigint;
  v_cnt     integer;
BEGIN
  PERFORM ledger.l6_guard('inventory.read');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER1_RO', 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_INVENTORY_COMMERCE');

  v_as_of   := COALESCE(NULLIF(p_payload ->> 'as_of', '')::date, CURRENT_DATE);
  v_item_id := NULLIF(p_payload ->> 'item_id', '')::uuid;
  v_pool    := NULLIF(p_payload ->> 'valuation_pool', '');

  WITH vals AS (
    SELECT v.item_id,
           i.internal_sku,
           i.item_name,
           i.base_uom,
           v.valuation_pool,
           v.qty_scaled4,
           v.unit_cost_micros,
           v.total_value_agorot
      FROM ledger.inventory_valuation_asof(c.tenant_id, v_as_of) v
      JOIN ledger.items i ON i.tenant_id = c.tenant_id AND i.id = v.item_id
     WHERE (v_item_id IS NULL OR v.item_id = v_item_id)
       AND (v_pool IS NULL OR v.valuation_pool = v_pool)
  )
  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'item_id', item_id::text,
           'internal_sku', internal_sku,
           'item_name', item_name,
           'uom_name', base_uom,
           'valuation_pool', valuation_pool,
           'qty_scaled4', qty_scaled4,
           'unit_cost_micros', unit_cost_micros,
           'total_value_agorot', total_value_agorot
         ) ORDER BY internal_sku, valuation_pool), '[]'::jsonb),
         COALESCE(sum(total_value_agorot), 0)::bigint,
         count(*)::integer
    INTO v_rows, v_total, v_cnt
    FROM vals;

  RETURN jsonb_build_object(
    'as_of', v_as_of,
    'item_count', v_cnt,
    'total_value_agorot', v_total,
    'rows', v_rows
  );
END;
$function$;

ALTER FUNCTION ledger.gw_inventory_valuation_asof(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_inventory_valuation_asof(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_inventory_valuation_asof(jsonb) TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- 2. ledger.gw_inventory_shortfalls_list(jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_inventory_shortfalls_list(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                 ledger.request_context;
  v_include_settled boolean;
  v_item_id         uuid;
  v_limit           integer;
  v_shortfalls      jsonb;
  v_exceptions      jsonb;
  v_open_count      integer;
  v_exc_count       integer;
BEGIN
  PERFORM ledger.l6_guard('inventory.read');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER1_RO', 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_INVENTORY_COMMERCE');

  v_include_settled := COALESCE((p_payload ->> 'include_settled')::boolean, false);
  v_item_id         := NULLIF(p_payload ->> 'item_id', '')::uuid;
  v_limit           := LEAST(GREATEST(COALESCE((p_payload ->> 'limit')::integer, 200), 1), 1000);

  WITH sf AS (
    SELECT q.id,
           q.item_id,
           i.internal_sku,
           i.item_name,
           q.valuation_pool,
           q.lot_id,
           q.outbound_movement_id,
           m.movement_kind,
           m.warehouse_id,
           q.shortfall_date,
           q.original_deficit_scaled4,
           q.remaining_deficit_scaled4,
           q.provisional_unit_cost_micros,
           q.settled_at
      FROM ledger.inventory_shortfall_queue q
      JOIN ledger.items i ON i.tenant_id = q.tenant_id AND i.id = q.item_id
      JOIN ledger.inventory_movements m ON m.tenant_id = q.tenant_id AND m.id = q.outbound_movement_id
     WHERE q.tenant_id = c.tenant_id
       AND (v_include_settled OR q.settled_at IS NULL)
       AND (v_item_id IS NULL OR q.item_id = v_item_id)
     ORDER BY q.shortfall_date DESC, q.id DESC
     LIMIT v_limit
  )
  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'id', id::text,
           'item_id', item_id::text,
           'internal_sku', internal_sku,
           'item_name', item_name,
           'valuation_pool', valuation_pool,
           'lot_id', lot_id::text,
           'outbound_movement_id', outbound_movement_id::text,
           'movement_kind', movement_kind,
           'warehouse_id', warehouse_id::text,
           'shortfall_date', shortfall_date,
           'original_deficit_scaled4', original_deficit_scaled4,
           'remaining_deficit_scaled4', remaining_deficit_scaled4,
           'provisional_unit_cost_micros', provisional_unit_cost_micros,
           'settled_at', settled_at
         )), '[]'::jsonb),
         count(*) FILTER (WHERE settled_at IS NULL)::integer
    INTO v_shortfalls, v_open_count
    FROM sf;

  WITH ex AS (
    SELECT m.id AS movement_id,
           m.movement_seq,
           m.movement_date,
           m.movement_kind,
           m.item_id,
           i.internal_sku,
           i.item_name,
           m.warehouse_id,
           m.valuation_pool,
           m.qty_delta_scaled4,
           m.unit_cost_micros,
           m.total_cost_agorot,
           CASE
             WHEN q.id IS NOT NULL AND q.settled_at IS NULL THEN 'OPEN_SHORTFALL'
             WHEN m.override_token_id IS NOT NULL THEN 'NEGATIVE_STOCK_OVERRIDE'
             ELSE 'ZERO_UNIT_COST'
           END AS exception_reason
      FROM ledger.inventory_movements m
      JOIN ledger.items i ON i.tenant_id = m.tenant_id AND i.id = m.item_id
      LEFT JOIN ledger.inventory_shortfall_queue q
        ON q.tenant_id = m.tenant_id AND q.outbound_movement_id = m.id
     WHERE m.tenant_id = c.tenant_id
       AND m.valuation_pool IN ('NON_BONDED', 'BONDED')
       AND (v_item_id IS NULL OR m.item_id = v_item_id)
       AND (
         m.unit_cost_micros = 0
         OR m.override_token_id IS NOT NULL
         OR (q.id IS NOT NULL AND q.settled_at IS NULL)
       )
     ORDER BY m.movement_seq DESC
     LIMIT v_limit
  )
  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'movement_id', movement_id::text,
           'movement_seq', movement_seq,
           'movement_date', movement_date,
           'movement_kind', movement_kind,
           'item_id', item_id::text,
           'internal_sku', internal_sku,
           'item_name', item_name,
           'warehouse_id', warehouse_id::text,
           'valuation_pool', valuation_pool,
           'qty_delta_scaled4', qty_delta_scaled4,
           'unit_cost_micros', unit_cost_micros,
           'total_cost_agorot', total_cost_agorot,
           'exception_reason', exception_reason
         )), '[]'::jsonb),
         count(*)::integer
    INTO v_exceptions, v_exc_count
    FROM ex;

  RETURN jsonb_build_object(
    'open_shortfall_count', v_open_count,
    'costing_exception_count', v_exc_count,
    'shortfalls', v_shortfalls,
    'costing_exceptions', v_exceptions
  );
END;
$function$;

ALTER FUNCTION ledger.gw_inventory_shortfalls_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_inventory_shortfalls_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_inventory_shortfalls_list(jsonb) TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- 3. ledger.gw_inventory_m100_feed(jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_inventory_m100_feed(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c          ledger.request_context;
  v_fy_id    uuid;
  v_tax_year integer;
  v_start    date;
  v_end      date;
  v_rows     jsonb;
  v_cnt      integer;
  v_total    bigint;
BEGIN
  PERFORM ledger.l6_guard('inventory.read');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER1_RO', 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_INVENTORY_COMMERCE');

  v_fy_id    := NULLIF(p_payload ->> 'fiscal_year_id', '')::uuid;
  v_tax_year := (p_payload ->> 'tax_year')::integer;
  v_start    := NULLIF(p_payload ->> 'date_from', '')::date;
  v_end      := NULLIF(p_payload ->> 'date_to', '')::date;

  IF v_fy_id IS NOT NULL THEN
    SELECT fy.start_date, fy.end_date, fy.tax_year INTO v_start, v_end, v_tax_year
      FROM ledger.fiscal_years fy
     WHERE fy.tenant_id = c.tenant_id AND fy.id = v_fy_id;
    IF v_end IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: fiscal year %', v_fy_id USING ERRCODE = 'P0002';
    END IF;
  ELSIF v_tax_year IS NOT NULL THEN
    SELECT fy.id, fy.start_date, fy.end_date INTO v_fy_id, v_start, v_end
      FROM ledger.fiscal_years fy
     WHERE fy.tenant_id = c.tenant_id AND fy.tax_year = v_tax_year;
    IF v_end IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: fiscal year %', v_tax_year USING ERRCODE = 'P0002';
    END IF;
  ELSIF v_start IS NOT NULL AND v_end IS NOT NULL THEN
    IF v_start > v_end THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: date_from must be <= date_to' USING ERRCODE = 'L5400';
    END IF;
  ELSE
    SELECT fy.id, fy.start_date, fy.end_date, fy.tax_year INTO v_fy_id, v_start, v_end, v_tax_year
      FROM ledger.fiscal_years fy
     WHERE fy.tenant_id = c.tenant_id
     ORDER BY (CURRENT_DATE BETWEEN fy.start_date AND fy.end_date) DESC, fy.end_date DESC
     LIMIT 1;
    IF v_end IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: no fiscal year configured for tenant' USING ERRCODE = 'P0002';
    END IF;
  END IF;

  WITH mv AS (
    SELECT m.item_id,
           COALESCE(sum(m.qty_delta_scaled4) FILTER (
             WHERE m.movement_date < v_start
                OR (m.movement_date = v_start AND m.movement_kind = 'OPENING_800')
           ), 0)::bigint AS opening_qty_scaled4,
           COALESCE(sum(m.qty_delta_scaled4) FILTER (
             WHERE m.movement_date BETWEEN v_start AND v_end
               AND m.qty_delta_scaled4 > 0
               AND NOT (m.movement_date = v_start AND m.movement_kind = 'OPENING_800')
           ), 0)::bigint AS total_in_qty_scaled4,
           COALESCE(sum(-m.qty_delta_scaled4) FILTER (
             WHERE m.movement_date BETWEEN v_start AND v_end
               AND m.qty_delta_scaled4 < 0
           ), 0)::bigint AS total_out_qty_scaled4
      FROM ledger.inventory_movements m
     WHERE m.tenant_id = c.tenant_id
       AND m.valuation_pool IN ('NON_BONDED', 'BONDED')
       AND m.movement_date <= v_end
     GROUP BY m.item_id
  ),
  val_raw AS (
    SELECT v.item_id, v.valuation_pool, v.qty_scaled4, v.total_value_agorot
      FROM ledger.inventory_valuation_asof(c.tenant_id, v_end) v
  ),
  val_agg AS (
    SELECT vr.item_id,
           COALESCE(sum(vr.total_value_agorot), 0)::bigint AS closing_value_agorot,
           COALESCE(max(CASE WHEN vr.valuation_pool = 'NON_BONDED' AND vr.qty_scaled4 > 0 AND vr.total_value_agorot > 0
                             THEN ledger._r4a_rdiv(vr.total_value_agorot::numeric * 10000, vr.qty_scaled4)
                             ELSE 0 END), 0)::bigint AS unit_cost_agorot,
           COALESCE(max(CASE WHEN vr.valuation_pool = 'BONDED' AND vr.qty_scaled4 > 0 AND vr.total_value_agorot > 0
                             THEN ledger._r4a_rdiv(vr.total_value_agorot::numeric * 10000, vr.qty_scaled4)
                             ELSE 0 END), 0)::bigint AS bonded_unit_cost_agorot
      FROM val_raw vr
     GROUP BY vr.item_id
  ),
  feed AS (
    SELECT i.id AS item_id,
           i.internal_sku AS catalog_sku,
           COALESCE(i.universal_barcode, '') AS universal_barcode,
           COALESCE(i.supplier_sku, '') AS supplier_sku,
           i.item_name,
           COALESCE(f.family_code, '') AS category_code,
           COALESCE(f.family_name, '') AS category_desc,
           i.base_uom AS uom_name,
           mv.opening_qty_scaled4,
           ledger._r4a_rdiv(mv.opening_qty_scaled4::numeric, 100) AS opening_qty_scaled2,
           mv.total_in_qty_scaled4,
           ledger._r4a_rdiv(mv.total_in_qty_scaled4::numeric, 100) AS total_in_qty_scaled2,
           mv.total_out_qty_scaled4,
           ledger._r4a_rdiv(mv.total_out_qty_scaled4::numeric, 100) AS total_out_qty_scaled2,
           (mv.opening_qty_scaled4 + mv.total_in_qty_scaled4 - mv.total_out_qty_scaled4)::bigint AS closing_qty_scaled4,
           ledger._r4a_rdiv((mv.opening_qty_scaled4 + mv.total_in_qty_scaled4 - mv.total_out_qty_scaled4)::numeric, 100) AS closing_qty_scaled2,
           COALESCE(va.unit_cost_agorot, 0)::bigint AS unit_cost_agorot,
           COALESCE(va.bonded_unit_cost_agorot, 0)::bigint AS bonded_unit_cost_agorot,
           COALESCE(va.closing_value_agorot, 0)::bigint AS closing_value_agorot
      FROM mv
      JOIN ledger.items i ON i.tenant_id = c.tenant_id AND i.id = mv.item_id
      LEFT JOIN ledger.item_families f ON f.tenant_id = i.tenant_id AND f.id = i.family_id
      LEFT JOIN val_agg va ON va.item_id = mv.item_id
  )
  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'item_id', item_id::text,
           'catalog_sku', catalog_sku,
           'universal_barcode', universal_barcode,
           'supplier_sku', supplier_sku,
           'item_name', item_name,
           'category_code', category_code,
           'category_desc', category_desc,
           'uom_name', uom_name,
           'opening_qty_scaled4', opening_qty_scaled4,
           'opening_qty_scaled2', opening_qty_scaled2,
           'total_in_qty_scaled4', total_in_qty_scaled4,
           'total_in_qty_scaled2', total_in_qty_scaled2,
           'total_out_qty_scaled4', total_out_qty_scaled4,
           'total_out_qty_scaled2', total_out_qty_scaled2,
           'closing_qty_scaled4', closing_qty_scaled4,
           'closing_qty_scaled2', closing_qty_scaled2,
           'unit_cost_agorot', unit_cost_agorot,
           'bonded_unit_cost_agorot', bonded_unit_cost_agorot,
           'closing_value_agorot', closing_value_agorot
         ) ORDER BY catalog_sku), '[]'::jsonb),
         count(*)::integer,
         COALESCE(sum(closing_value_agorot), 0)::bigint
    INTO v_rows, v_cnt, v_total
    FROM feed;

  RETURN jsonb_build_object(
    'fiscal_year_id', v_fy_id::text,
    'tax_year', v_tax_year,
    'date_from', v_start,
    'date_to', v_end,
    'item_count', v_cnt,
    'total_closing_value_agorot', v_total,
    'rows', v_rows
  );
END;
$function$;

ALTER FUNCTION ledger.gw_inventory_m100_feed(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_inventory_m100_feed(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_inventory_m100_feed(jsonb) TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- ============================================================================
-- PART 3: Stock Count Operations (Upsert, Preview, Post) — C-23 s.26
-- ============================================================================

-- 4. ledger.gw_stock_count_upsert(jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_stock_count_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_id          uuid;
  v_wh_id       uuid;
  v_fy_id       uuid;
  v_fy_end      date;
  v_sc          ledger.stock_counts%ROWTYPE;
  v_sheet_el    jsonb;
  v_line_el     jsonb;
  v_sheet_id    uuid;
  v_sheet_no    integer;
  v_line_no     integer;
  v_lock        boolean;
  v_recon_cnt   integer := NULL;
  v_sheets_out  jsonb;
  v_recons_out  jsonb;
BEGIN
  v_id    := NULLIF(p_payload ->> 'id', '')::uuid;
  v_wh_id := NULLIF(p_payload ->> 'warehouse_id', '')::uuid;
  IF v_wh_id IS NULL AND v_id IS NOT NULL THEN
    SELECT sc.warehouse_id INTO v_wh_id
      FROM ledger.stock_counts sc
     WHERE sc.tenant_id = ledger.current_tenant_id() AND sc.id = v_id;
  END IF;

  PERFORM ledger.l6_guard('inventory.move', NULL, CASE WHEN v_wh_id IS NOT NULL THEN ARRAY[v_wh_id] ELSE NULL END);
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_INVENTORY_COMMERCE');

  IF v_id IS NOT NULL THEN
    SELECT * INTO v_sc FROM ledger.stock_counts
     WHERE tenant_id = c.tenant_id AND id = v_id FOR UPDATE;
    IF v_sc.id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: stock count %', v_id USING ERRCODE = 'P0002';
    END IF;
    IF v_sc.status IN ('POSTED', 'CANCELLED') THEN
      RAISE EXCEPTION 'INV_COUNT_FINAL: count % is %', v_sc.count_no, v_sc.status USING ERRCODE = 'L5409';
    END IF;
    IF v_sc.status = 'LOCKED_FOR_REVIEW' THEN
      IF (p_payload ? 'sheets' OR p_payload ? 'lines') THEN
        RAISE EXCEPTION 'INV_COUNT_LOCKED: cannot modify sheets or lines while LOCKED_FOR_REVIEW' USING ERRCODE = 'L5409';
      END IF;
      UPDATE ledger.stock_counts
         SET verified_by = COALESCE(NULLIF(p_payload ->> 'verified_by', '')::uuid, verified_by),
             holder_confirmation_ref = CASE WHEN p_payload ? 'holder_confirmation_ref'
                                            THEN NULLIF(btrim(p_payload ->> 'holder_confirmation_ref'), '')
                                            ELSE holder_confirmation_ref END,
             status = CASE WHEN p_payload ->> 'status' = 'CANCELLED' THEN 'CANCELLED' ELSE status END
       WHERE tenant_id = c.tenant_id AND id = v_sc.id
      RETURNING * INTO v_sc;
    ELSE
      UPDATE ledger.stock_counts
         SET count_date = COALESCE(NULLIF(p_payload ->> 'count_date', '')::date, count_date),
             assessor_notice_ref = CASE WHEN p_payload ? 'assessor_notice_ref'
                                        THEN NULLIF(btrim(p_payload ->> 'assessor_notice_ref'), '')
                                        ELSE assessor_notice_ref END,
             assessor_notice_date = CASE WHEN p_payload ? 'assessor_notice_date'
                                         THEN NULLIF(p_payload ->> 'assessor_notice_date', '')::date
                                         ELSE assessor_notice_date END,
             holder_confirmation_ref = CASE WHEN p_payload ? 'holder_confirmation_ref'
                                            THEN NULLIF(btrim(p_payload ->> 'holder_confirmation_ref'), '')
                                            ELSE holder_confirmation_ref END,
             verified_by = CASE WHEN p_payload ? 'verified_by'
                                THEN NULLIF(p_payload ->> 'verified_by', '')::uuid
                                ELSE verified_by END,
             status = CASE WHEN p_payload ->> 'status' IN ('DRAFT', 'COUNTING', 'CANCELLED')
                           THEN p_payload ->> 'status'
                           ELSE status END
       WHERE tenant_id = c.tenant_id AND id = v_sc.id
      RETURNING * INTO v_sc;
    END IF;
  ELSE
    v_fy_id := NULLIF(p_payload ->> 'fiscal_year_id', '')::uuid;
    SELECT fy.end_date INTO v_fy_end
      FROM ledger.fiscal_years fy
     WHERE fy.tenant_id = c.tenant_id AND fy.id = v_fy_id;
    IF v_fy_end IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: fiscal year %', v_fy_id USING ERRCODE = 'P0002';
    END IF;

    INSERT INTO ledger.stock_counts (
      tenant_id, count_no, count_kind, fiscal_year_id, balance_sheet_date, count_date,
      warehouse_id, assessor_notice_ref, assessor_notice_date, holder_confirmation_ref,
      status, counted_by, verified_by
    )
    VALUES (
      c.tenant_id,
      btrim(p_payload ->> 'count_no'),
      p_payload ->> 'count_kind',
      v_fy_id,
      v_fy_end,
      (p_payload ->> 'count_date')::date,
      v_wh_id,
      NULLIF(btrim(p_payload ->> 'assessor_notice_ref'), ''),
      NULLIF(p_payload ->> 'assessor_notice_date', '')::date,
      NULLIF(btrim(p_payload ->> 'holder_confirmation_ref'), ''),
      COALESCE(NULLIF(p_payload ->> 'status', ''), 'COUNTING'),
      COALESCE(NULLIF(p_payload ->> 'counted_by', '')::uuid, c.actor_user_id),
      NULLIF(p_payload ->> 'verified_by', '')::uuid
    )
    RETURNING * INTO v_sc;
  END IF;

  -- Upsert sheets and nested lines when DRAFT/COUNTING
  IF v_sc.status IN ('DRAFT', 'COUNTING') THEN
    IF jsonb_typeof(p_payload -> 'sheets') = 'array' THEN
      FOR v_sheet_el IN SELECT * FROM jsonb_array_elements(p_payload -> 'sheets') LOOP
        v_sheet_no := (v_sheet_el ->> 'sheet_no')::integer;
        INSERT INTO ledger.stock_count_sheets (
          tenant_id, stock_count_id, sheet_no, location_desc, counter_names, signed_at
        )
        VALUES (
          c.tenant_id,
          v_sc.id,
          v_sheet_no,
          COALESCE(NULLIF(btrim(v_sheet_el ->> 'location_desc'), ''), 'Main'),
          COALESCE(NULLIF(btrim(v_sheet_el ->> 'counter_names'), ''), 'Counter'),
          NULLIF(v_sheet_el ->> 'signed_at', '')::timestamptz
        )
        ON CONFLICT (tenant_id, stock_count_id, sheet_no) DO UPDATE
           SET location_desc = EXCLUDED.location_desc,
               counter_names = EXCLUDED.counter_names,
               signed_at     = COALESCE(EXCLUDED.signed_at, ledger.stock_count_sheets.signed_at)
        RETURNING id INTO v_sheet_id;

        IF jsonb_typeof(v_sheet_el -> 'lines') = 'array' THEN
          v_line_no := 0;
          FOR v_line_el IN SELECT * FROM jsonb_array_elements(v_sheet_el -> 'lines') LOOP
            v_line_no := COALESCE((v_line_el ->> 'line_no')::integer, v_line_no + 1);
            INSERT INTO ledger.stock_count_lines (
              tenant_id, stock_count_id, sheet_id, line_no, item_id, lot_id,
              condition_code, consignment_owner_name, consignment_owner_address,
              counted_qty_scaled4, notes
            )
            VALUES (
              c.tenant_id,
              v_sc.id,
              v_sheet_id,
              v_line_no,
              (v_line_el ->> 'item_id')::uuid,
              NULLIF(v_line_el ->> 'lot_id', '')::uuid,
              COALESCE(NULLIF(v_line_el ->> 'condition_code', ''), 'GOOD'),
              NULLIF(btrim(v_line_el ->> 'consignment_owner_name'), ''),
              NULLIF(btrim(v_line_el ->> 'consignment_owner_address'), ''),
              (v_line_el ->> 'counted_qty_scaled4')::bigint,
              NULLIF(btrim(v_line_el ->> 'notes'), '')
            )
            ON CONFLICT (tenant_id, sheet_id, line_no) DO UPDATE
               SET item_id                   = EXCLUDED.item_id,
                   lot_id                    = EXCLUDED.lot_id,
                   condition_code            = EXCLUDED.condition_code,
                   consignment_owner_name    = EXCLUDED.consignment_owner_name,
                   consignment_owner_address = EXCLUDED.consignment_owner_address,
                   counted_qty_scaled4       = EXCLUDED.counted_qty_scaled4,
                   notes                     = EXCLUDED.notes;
          END LOOP;
        END IF;
      END LOOP;
    ELSIF jsonb_typeof(p_payload -> 'lines') = 'array' THEN
      -- Convenience: attach top-level lines to sheet 1
      INSERT INTO ledger.stock_count_sheets (
        tenant_id, stock_count_id, sheet_no, location_desc, counter_names
      )
      VALUES (
        c.tenant_id, v_sc.id, 1,
        COALESCE(NULLIF(btrim(p_payload ->> 'location_desc'), ''), 'Main'),
        COALESCE(NULLIF(btrim(p_payload ->> 'counter_names'), ''), 'Counter')
      )
      ON CONFLICT (tenant_id, stock_count_id, sheet_no) DO UPDATE
         SET location_desc = EXCLUDED.location_desc
      RETURNING id INTO v_sheet_id;

      v_line_no := 0;
      FOR v_line_el IN SELECT * FROM jsonb_array_elements(p_payload -> 'lines') LOOP
        v_line_no := COALESCE((v_line_el ->> 'line_no')::integer, v_line_no + 1);
        INSERT INTO ledger.stock_count_lines (
          tenant_id, stock_count_id, sheet_id, line_no, item_id, lot_id,
          condition_code, consignment_owner_name, consignment_owner_address,
          counted_qty_scaled4, notes
        )
        VALUES (
          c.tenant_id,
          v_sc.id,
          v_sheet_id,
          v_line_no,
          (v_line_el ->> 'item_id')::uuid,
          NULLIF(v_line_el ->> 'lot_id', '')::uuid,
          COALESCE(NULLIF(v_line_el ->> 'condition_code', ''), 'GOOD'),
          NULLIF(btrim(v_line_el ->> 'consignment_owner_name'), ''),
          NULLIF(btrim(v_line_el ->> 'consignment_owner_address'), ''),
          (v_line_el ->> 'counted_qty_scaled4')::bigint,
          NULLIF(btrim(v_line_el ->> 'notes'), '')
        )
        ON CONFLICT (tenant_id, sheet_id, line_no) DO UPDATE
           SET item_id                   = EXCLUDED.item_id,
               lot_id                    = EXCLUDED.lot_id,
               condition_code            = EXCLUDED.condition_code,
               consignment_owner_name    = EXCLUDED.consignment_owner_name,
               consignment_owner_address = EXCLUDED.consignment_owner_address,
               counted_qty_scaled4       = EXCLUDED.counted_qty_scaled4,
               notes                     = EXCLUDED.notes;
      END LOOP;
    END IF;

    v_lock := COALESCE((p_payload ->> 'lock_for_review')::boolean, false);
    IF v_lock THEN
      v_recon_cnt := ledger.lock_stock_count_for_review(c.tenant_id, v_sc.id);
      SELECT * INTO v_sc FROM ledger.stock_counts WHERE tenant_id = c.tenant_id AND id = v_sc.id;
    END IF;
  END IF;

  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'id', s.id::text,
           'sheet_no', s.sheet_no,
           'location_desc', s.location_desc,
           'counter_names', s.counter_names,
           'signed_at', s.signed_at,
           'line_count', (SELECT count(*)::integer FROM ledger.stock_count_lines l
                           WHERE l.tenant_id = s.tenant_id AND l.sheet_id = s.id)
         ) ORDER BY s.sheet_no), '[]'::jsonb)
    INTO v_sheets_out
    FROM ledger.stock_count_sheets s
   WHERE s.tenant_id = c.tenant_id AND s.stock_count_id = v_sc.id;

  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'id', r.id::text,
           'item_id', r.item_id::text,
           'lot_id', r.lot_id::text,
           'ownership_kind', r.ownership_kind,
           'total_counted_qty_scaled4', r.total_counted_qty_scaled4,
           'system_qty_at_cutoff_scaled4', r.system_qty_at_cutoff_scaled4,
           'variance_qty_scaled4', r.variance_qty_scaled4,
           'server_unit_cost_micros', r.server_unit_cost_micros,
           'variance_value_agorot', r.variance_value_agorot
         ) ORDER BY r.item_id, r.lot_id NULLS FIRST), '[]'::jsonb)
    INTO v_recons_out
    FROM ledger.stock_count_reconciliations r
   WHERE r.tenant_id = c.tenant_id AND r.stock_count_id = v_sc.id;

  RETURN jsonb_build_object(
    'id', v_sc.id::text,
    'count_no', v_sc.count_no,
    'count_kind', v_sc.count_kind,
    'fiscal_year_id', v_sc.fiscal_year_id::text,
    'balance_sheet_date', v_sc.balance_sheet_date,
    'count_date', v_sc.count_date,
    'warehouse_id', v_sc.warehouse_id::text,
    'cutoff_movement_seq', v_sc.cutoff_movement_seq,
    'status', v_sc.status,
    'counted_by', v_sc.counted_by::text,
    'verified_by', v_sc.verified_by::text,
    'reconciliation_count', COALESCE(v_recon_cnt, jsonb_array_length(v_recons_out)),
    'sheets', v_sheets_out,
    'reconciliations', v_recons_out
  );
END;
$function$;

ALTER FUNCTION ledger.gw_stock_count_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_stock_count_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_stock_count_upsert(jsonb) TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- 5. ledger.gw_stock_count_preview(jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_stock_count_preview(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c     ledger.request_context;
  v_id  uuid;
BEGIN
  v_id := NULLIF(p_payload ->> 'stock_count_id', '')::uuid;
  IF v_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: stock_count_id is required' USING ERRCODE = 'L5400';
  END IF;
  PERFORM ledger.l6_guard('inventory.post_stock', NULL,
    (SELECT array_agg(sc.warehouse_id) FROM ledger.stock_counts sc
      WHERE sc.tenant_id = ledger.current_tenant_id() AND sc.id = v_id AND sc.warehouse_id IS NOT NULL));
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_INVENTORY_COMMERCE');

  RETURN ledger.stock_count_approval_preview(v_id);
END;
$function$;

ALTER FUNCTION ledger.gw_stock_count_preview(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_stock_count_preview(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_stock_count_preview(jsonb) TO il_erp_tier3_post;

-- 6. ledger.gw_stock_count_post(jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_stock_count_post(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c        ledger.request_context;
  v_id     uuid;
  v_tok_id uuid;
  v_je_id  uuid;
  v_sc     ledger.stock_counts%ROWTYPE;
BEGIN
  v_id     := NULLIF(p_payload ->> 'stock_count_id', '')::uuid;
  v_tok_id := NULLIF(p_payload ->> 'approval_token_id', '')::uuid;
  IF v_id IS NULL OR v_tok_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: stock_count_id and approval_token_id are required' USING ERRCODE = 'L5400';
  END IF;
  PERFORM ledger.l6_guard('inventory.post_stock', NULL,
    (SELECT array_agg(sc.warehouse_id) FROM ledger.stock_counts sc
      WHERE sc.tenant_id = ledger.current_tenant_id() AND sc.id = v_id AND sc.warehouse_id IS NOT NULL));
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_INVENTORY_COMMERCE');

  v_je_id := ledger.post_stock_count(c.tenant_id, v_id, v_tok_id);

  SELECT * INTO v_sc FROM ledger.stock_counts WHERE tenant_id = c.tenant_id AND id = v_id;
  RETURN jsonb_build_object(
    'stock_count_id', v_sc.id::text,
    'count_no', v_sc.count_no,
    'status', v_sc.status,
    'cutoff_movement_seq', v_sc.cutoff_movement_seq,
    'doc_840_id', v_sc.doc_840_id::text,
    'adjustment_je_id', COALESCE(v_je_id, v_sc.adjustment_je_id)::text,
    'signed_at', v_sc.signed_at
  );
END;
$function$;

ALTER FUNCTION ledger.gw_stock_count_post(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_stock_count_post(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_stock_count_post(jsonb) TO il_erp_tier3_post;

-- ============================================================================
-- PART 4: Assembly Operations (COMPLETE_ASSEMBLY Preview & Complete)
-- ============================================================================

-- 7. ledger.gw_assembly_complete_preview(jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_assembly_complete_preview(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c        ledger.request_context;
  v_id     uuid;
  v_qty    bigint;
  wa       ledger.warehouse_assemblies%ROWTYPE;
  v_pl     jsonb;
BEGIN
  v_id := NULLIF(p_payload ->> 'assembly_id', '')::uuid;
  IF v_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: assembly_id is required' USING ERRCODE = 'L5400';
  END IF;
  PERFORM ledger.l6_guard('inventory.post_stock', NULL,
    (SELECT array_agg(x.warehouse_id) FROM ledger.warehouse_assemblies x
      WHERE x.tenant_id = ledger.current_tenant_id() AND x.id = v_id AND x.warehouse_id IS NOT NULL));
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_INVENTORY_COMMERCE');

  SELECT * INTO wa FROM ledger.warehouse_assemblies x
   WHERE x.tenant_id = c.tenant_id AND x.id = v_id;
  IF wa.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: warehouse assembly %', v_id USING ERRCODE = 'P0002';
  END IF;
  IF wa.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'INV_ASSEMBLY_STATE: assembly % is %, preview needs DRAFT', wa.assembly_no, wa.status USING ERRCODE = 'L5409';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger.warehouse_assembly_lines al
                  WHERE al.tenant_id = c.tenant_id AND al.assembly_id = wa.id) THEN
    RAISE EXCEPTION 'INV_ASSEMBLY_NO_LINES: assembly % has no components', wa.assembly_no USING ERRCODE = 'L5422';
  END IF;

  v_qty := COALESCE((p_payload ->> 'actual_qty_scaled4')::bigint, wa.planned_qty_scaled4);
  IF v_qty IS NULL OR v_qty <= 0 THEN
    RAISE EXCEPTION 'INV_ASSEMBLY_QTY: actual_qty_scaled4 must be positive' USING ERRCODE = 'L5422';
  END IF;

  v_pl := ledger._posting_approval_payload(
    c.tenant_id, 'COMPLETE_ASSEMBLY', wa.id, jsonb_build_object('actual_qty_scaled4', v_qty)
  );
  RETURN ledger._posting_approval_preview_open(
    'COMPLETE_ASSEMBLY', wa.id, v_pl, 0,
    jsonb_build_object(
      'assembly_no', wa.assembly_no,
      'assembly_date', wa.assembly_date,
      'planned_qty_scaled4', wa.planned_qty_scaled4,
      'actual_qty_scaled4', v_qty
    )
  );
END;
$function$;

ALTER FUNCTION ledger.gw_assembly_complete_preview(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_assembly_complete_preview(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_assembly_complete_preview(jsonb) TO il_erp_tier3_post;

-- 8. ledger.gw_assembly_complete(jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_assembly_complete(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c        ledger.request_context;
  v_id     uuid;
  v_tok_id uuid;
  v_qty    bigint;
  v_cost   bigint;
  wa       ledger.warehouse_assemblies%ROWTYPE;
BEGIN
  v_id     := NULLIF(p_payload ->> 'assembly_id', '')::uuid;
  v_tok_id := NULLIF(p_payload ->> 'approval_token_id', '')::uuid;
  IF v_id IS NULL OR v_tok_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: assembly_id and approval_token_id are required' USING ERRCODE = 'L5400';
  END IF;
  PERFORM ledger.l6_guard('inventory.post_stock', NULL,
    (SELECT array_agg(x.warehouse_id) FROM ledger.warehouse_assemblies x
      WHERE x.tenant_id = ledger.current_tenant_id() AND x.id = v_id AND x.warehouse_id IS NOT NULL));
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_INVENTORY_COMMERCE');

  SELECT * INTO wa FROM ledger.warehouse_assemblies x
   WHERE x.tenant_id = c.tenant_id AND x.id = v_id;
  IF wa.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: warehouse assembly %', v_id USING ERRCODE = 'P0002';
  END IF;
  v_qty := COALESCE((p_payload ->> 'actual_qty_scaled4')::bigint, wa.planned_qty_scaled4);

  PERFORM ledger._posting_token_payload_assert(
    c.tenant_id, v_tok_id, 'COMPLETE_ASSEMBLY', wa.id,
    ledger._posting_approval_payload(c.tenant_id, 'COMPLETE_ASSEMBLY', wa.id,
      jsonb_build_object('actual_qty_scaled4', v_qty))
  );

  v_cost := ledger.complete_warehouse_assembly(c.tenant_id, wa.id, v_qty, v_tok_id);

  SELECT * INTO wa FROM ledger.warehouse_assemblies x WHERE x.tenant_id = c.tenant_id AND x.id = v_id;
  RETURN jsonb_build_object(
    'assembly_id', wa.id::text,
    'assembly_no', wa.assembly_no,
    'status', wa.status,
    'actual_qty_scaled4', wa.actual_qty_scaled4,
    'total_components_cost_agorot', v_cost,
    'assembly_je_id', wa.assembly_je_id::text,
    'completed_at', wa.completed_at
  );
END;
$function$;

ALTER FUNCTION ledger.gw_assembly_complete(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_assembly_complete(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_assembly_complete(jsonb) TO il_erp_tier3_post;

-- ============================================================================
-- PART 5: Periodic Inventory Closing Operations (Preview & Post)
-- ============================================================================

-- 9. ledger.gw_periodic_close_preview(jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_periodic_close_preview(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c       ledger.request_context;
  v_fy_id uuid;
  v_close bigint;
BEGIN
  PERFORM ledger.l6_guard('inventory.post_valuation');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_INVENTORY_COMMERCE');

  v_fy_id := NULLIF(p_payload ->> 'fiscal_year_id', '')::uuid;
  IF v_fy_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: fiscal_year_id is required' USING ERRCODE = 'L5400';
  END IF;
  v_close := (p_payload ->> 'closing_inventory_agorot')::bigint;

  RETURN ledger.periodic_close_approval_preview(v_fy_id, v_close);
END;
$function$;

ALTER FUNCTION ledger.gw_periodic_close_preview(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_periodic_close_preview(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_periodic_close_preview(jsonb) TO il_erp_tier3_post;

-- 10. ledger.gw_periodic_close_post(jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_periodic_close_post(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c          ledger.request_context;
  v_fy_id    uuid;
  v_close    bigint;
  v_tok_id   uuid;
  v_close_id uuid;
  pc         ledger.periodic_inventory_closings%ROWTYPE;
BEGIN
  PERFORM ledger.l6_guard('inventory.post_valuation');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_INVENTORY_COMMERCE');

  v_fy_id  := NULLIF(p_payload ->> 'fiscal_year_id', '')::uuid;
  v_close  := (p_payload ->> 'closing_inventory_agorot')::bigint;
  v_tok_id := NULLIF(p_payload ->> 'approval_token_id', '')::uuid;
  IF v_fy_id IS NULL OR v_tok_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: fiscal_year_id and approval_token_id are required' USING ERRCODE = 'L5400';
  END IF;

  v_close_id := ledger.post_periodic_closing_inventory(c.tenant_id, v_fy_id, v_close, v_tok_id);

  SELECT * INTO pc FROM ledger.periodic_inventory_closings
   WHERE tenant_id = c.tenant_id AND id = v_close_id;

  RETURN jsonb_build_object(
    'id', pc.id::text,
    'fiscal_year_id', pc.fiscal_year_id::text,
    'fiscal_period_id', pc.fiscal_period_id::text,
    'closing_date', pc.closing_date,
    'opening_inventory_agorot', pc.opening_inventory_agorot,
    'closing_inventory_agorot', pc.closing_inventory_agorot,
    'inventory_change_agorot', pc.inventory_change_agorot,
    'year_end_grni_accrual_agorot', pc.year_end_grni_accrual_agorot,
    'closing_je_id', pc.closing_je_id::text,
    'grni_accrual_je_id', pc.grni_accrual_je_id::text,
    'grni_reversal_je_id', pc.grni_reversal_je_id::text,
    'status', pc.status,
    'posted_at', pc.posted_at
  );
END;
$function$;

ALTER FUNCTION ledger.gw_periodic_close_post(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_periodic_close_post(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_periodic_close_post(jsonb) TO il_erp_tier3_post;

RESET ROLE;
