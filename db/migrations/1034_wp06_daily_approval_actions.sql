-- ============================================================================
-- 1034 — WP-06 (daily-approval-actions):
--   1. Add canonical `REVERSE_JOURNAL` approval action type + permission mapping.
--   2. Extend `_posting_approval_payload` and `_posting_approval_preview_open`
--      for daily operational & override actions:
--        FINALIZE_DOCUMENT, POST_ENTRY (alias POST_JOURNAL), VOID_ORDER,
--        CLOSE_ORDER_BALANCE (alias CLOSE_ORDER), REVERSE_JOURNAL,
--        OVERRIDE_INV_TIMING_14D, OVERRIDE_AP_UNVERIFIED (alias OVERRIDE_UNVERIFIED_SUPPLIER),
--        OVERRIDE_WHT_RATE, OVERRIDE_CASH_UNLINKED (alias OVERRIDE_CASH_LAW),
--        OVERRIDE_CASH_DEAL_KIND.
--   3. Add `ledger.gw_preview_daily_action(jsonb)` preview creator.
--   4. Fix `ledger.void_order` to enforce single-use `VOID_ORDER` approval tokens
--      (preserving all existing Layer 6 guards) and update `ledger.gw_doc_finalize`
--      to consume console-minted `FINALIZE_DOCUMENT` tokens for AGENT keys.
--   5. Add token-enforced daily document/order actions:
--        ledger.gw_doc_void_order(jsonb)
--        ledger.gw_doc_close_order(jsonb)
--        ledger.gw_doc_discard_draft(jsonb)
--   6. Add two-step Journal Entry Draft workflow:
--        ledger.gw_journal_create_draft(jsonb)
--        ledger.gw_journal_update_draft(jsonb)
--        ledger.gw_journal_discard_draft(jsonb)
--        ledger.gw_journal_post_draft(jsonb)
--
-- Security & Tenant Isolation:
--   * Every gateway function is SECURITY DEFINER owned by `il_erp_guard`,
--     `SET search_path TO 'pg_catalog', 'public', 'ledger'`, REVOKE ALL FROM PUBLIC.
--   * Tenant & actor come exclusively from `ledger.l5_ctx()` after `ledger.l6_guard(...)`.
--   * Money is integer BIGINT agorot (10^-2 ILS) or micros (10^-4) ONLY.
--   * Immutability invariant (נספח ה'): discard/update strictly refused on non-DRAFT rows.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ============================================================================
-- PART 1: Add REVERSE_JOURNAL to approval_tokens_action_type_check & permission_catalog
-- ============================================================================

DO $$
DECLARE
  v_def      text;
  v_vals     text[];
  v_old      text[];
  v_unmapped text[];
  v_dups     text[];
BEGIN
  SELECT pg_get_constraintdef(oid) INTO v_def
    FROM pg_constraint
   WHERE conrelid = 'ledger.approval_tokens'::regclass
     AND conname = 'approval_tokens_action_type_check';

  IF v_def ~ '''\{[A-Z0-9_,]+\}''' THEN
    v_vals := string_to_array((regexp_match(v_def, '''\{([A-Z0-9_,]+)\}'''))[1], ',');
  ELSE
    SELECT array_agg(m[1] ORDER BY ord) INTO v_vals
      FROM regexp_matches(v_def, '''([A-Z0-9_]+)''', 'g') WITH ORDINALITY AS x(m, ord);
  END IF;

  v_old := v_vals;
  IF NOT ('REVERSE_JOURNAL' = ANY (v_vals)) THEN
    v_vals := array_append(v_vals, 'REVERSE_JOURNAL');
  END IF;

  IF NOT (v_old <@ v_vals) THEN
    RAISE EXCEPTION '1034: rebuilt action list would drop values';
  END IF;

  ALTER TABLE ledger.approval_tokens DROP CONSTRAINT approval_tokens_action_type_check;
  EXECUTE format(
    'ALTER TABLE ledger.approval_tokens ADD CONSTRAINT approval_tokens_action_type_check CHECK (action_type = ANY (%L::text[]))',
    v_vals
  );

  UPDATE ledger.permission_catalog
     SET approves_action_types = array_append(approves_action_types, 'REVERSE_JOURNAL')
   WHERE permission_code = 'ledger.post_je'
     AND NOT ('REVERSE_JOURNAL' = ANY (approves_action_types));

  WITH chk AS (
    SELECT unnest(string_to_array((regexp_match(pg_get_constraintdef(oid), '''\{([A-Z0-9_,]+)\}'''))[1], ',')) AS action_type
      FROM pg_constraint
     WHERE conrelid = 'ledger.approval_tokens'::regclass
       AND conname = 'approval_tokens_action_type_check'
  ), mapped AS (
    SELECT unnest(approves_action_types) AS action_type FROM ledger.permission_catalog
  )
  SELECT array_agg(c.action_type ORDER BY c.action_type) INTO v_unmapped
    FROM chk c LEFT JOIN mapped m ON m.action_type = c.action_type
   WHERE m.action_type IS NULL;
  IF v_unmapped IS NOT NULL THEN
    RAISE EXCEPTION '1034: unmapped approval action types remain: %', v_unmapped;
  END IF;

  SELECT array_agg(t ORDER BY t) INTO v_dups
    FROM (SELECT t FROM ledger.permission_catalog, unnest(approves_action_types) t GROUP BY t HAVING count(*) > 1) s;
  IF v_dups IS NOT NULL THEN
    RAISE EXCEPTION '1034: duplicate approval action mappings: %', v_dups;
  END IF;
END
$$;

CREATE OR REPLACE FUNCTION ledger.resolve_reverse_journal_target(
  p_tenant_id uuid,
  p_target_id uuid,
  OUT target_revision bigint,
  OUT created_by uuid
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  SELECT je.created_by INTO created_by
    FROM ledger.journal_entries je
   WHERE je.tenant_id = p_tenant_id AND je.id = p_target_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'NOT_FOUND: journal entry %', p_target_id USING ERRCODE = 'P0002';
  END IF;
  target_revision := 0;
END;
$$;
ALTER FUNCTION ledger.resolve_reverse_journal_target(uuid, uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.resolve_reverse_journal_target(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.resolve_reverse_journal_target(uuid, uuid) TO il_erp_guard;

INSERT INTO ledger.approval_action_registry (action_type, resolver, console_only, allowed_approver_roles, registered_in_migration)
VALUES ('REVERSE_JOURNAL', 'ledger.resolve_reverse_journal_target(uuid,uuid)', false, ARRAY['OWNER','BOOKKEEPER'],
        '1034_wp06_daily_approval_actions.sql')
ON CONFLICT (action_type) DO NOTHING;

-- ============================================================================
-- PART 2: Extend _posting_approval_payload & _posting_approval_preview_open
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
       'POST_IMPORT_VAT', 'POST_STOCK_COUNT', 'POST_PERIODIC_CLOSE', 'SHAAM_DECISION',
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

  -- mint_approval_token checks d.revision = p.target_revision for FINALIZE_DOCUMENT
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
-- PART 3: Gateway Preview Creator — ledger.gw_preview_daily_action(jsonb)
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger.gw_preview_daily_action(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c           ledger.request_context;
  v_raw_act   text;
  v_act       text;
  v_target_id uuid;
  v_params    jsonb;
  v_doc       ledger.documents%ROWTYPE;
  v_je        ledger.journal_entries%ROWTYPE;
  v_sup       ledger.suppliers%ROWTYPE;
  v_dr        bigint;
  v_cr        bigint;
  v_pl        jsonb;
BEGIN
  v_raw_act   := NULLIF(btrim(p_payload ->> 'action_type'), '');
  v_target_id := NULLIF(p_payload ->> 'target_id', '')::uuid;
  v_params    := COALESCE(p_payload -> 'params', '{}'::jsonb);

  -- Normalize friendly aliases to canonical DB approval_tokens.action_type values
  v_act := CASE v_raw_act
    WHEN 'POST_JOURNAL'                 THEN 'POST_ENTRY'
    WHEN 'CLOSE_ORDER'                  THEN 'CLOSE_ORDER_BALANCE'
    WHEN 'OVERRIDE_UNVERIFIED_SUPPLIER' THEN 'OVERRIDE_AP_UNVERIFIED'
    WHEN 'OVERRIDE_CASH_LAW'            THEN 'OVERRIDE_CASH_UNLINKED'
    ELSE v_raw_act
  END;

  IF v_act IS NULL OR v_act NOT IN (
    'FINALIZE_DOCUMENT', 'POST_ENTRY', 'VOID_ORDER', 'CLOSE_ORDER_BALANCE', 'REVERSE_JOURNAL',
    'OVERRIDE_INV_TIMING_14D', 'OVERRIDE_AP_UNVERIFIED', 'OVERRIDE_WHT_RATE',
    'OVERRIDE_CASH_UNLINKED', 'OVERRIDE_CASH_DEAL_KIND'
  ) THEN
    RAISE EXCEPTION 'POSTING_APPROVAL_ACTION_UNKNOWN: %', COALESCE(v_raw_act, 'NULL') USING ERRCODE = 'L5422';
  END IF;

  IF v_target_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: target_id is required' USING ERRCODE = 'L5422';
  END IF;

  -- Permission & tier checks per canonical action type
  IF v_act IN ('FINALIZE_DOCUMENT', 'OVERRIDE_INV_TIMING_14D', 'OVERRIDE_AP_UNVERIFIED',
               'OVERRIDE_CASH_UNLINKED', 'OVERRIDE_CASH_DEAL_KIND') THEN
    PERFORM ledger.l6_guard('docs.finalize_invoice',
      (SELECT l6g_d.branch_id FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_target_id),
      NULL,
      (SELECT l6g_d.doc_type::text FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_target_id),
      (SELECT l6g_d.total_inc_vat_agorot FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_target_id),
      (SELECT COALESCE(l6g_d.customer_id, l6g_d.supplier_id) FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_target_id));
    c := ledger.l5_ctx();
    PERFORM ledger._l5_require_tier(c, 'TIER2_ISSUE', 'TIER3_POST');

    SELECT * INTO v_doc FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = v_target_id;
    IF v_doc.id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: document %', v_target_id USING ERRCODE = 'P0002';
    END IF;
    IF v_doc.status <> 'DRAFT' THEN
      RAISE EXCEPTION 'DOCUMENT_NOT_DRAFT: document % is %', v_target_id, v_doc.status USING ERRCODE = 'L5409';
    END IF;
    v_pl := ledger._posting_approval_payload(c.tenant_id, v_act, v_doc.id, v_params);
    RETURN ledger._posting_approval_preview_open(
      v_act, v_doc.id, v_pl, v_doc.total_inc_vat_agorot,
      jsonb_build_object('doc_type', btrim(v_doc.doc_type), 'total_inc_vat_agorot', v_doc.total_inc_vat_agorot)
    );

  ELSIF v_act = 'VOID_ORDER' THEN
    PERFORM ledger.l6_guard('docs.void_order',
      (SELECT l6g_d.branch_id FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_target_id),
      NULL,
      (SELECT l6g_d.doc_type::text FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_target_id),
      (SELECT l6g_d.total_inc_vat_agorot FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_target_id),
      (SELECT COALESCE(l6g_d.customer_id, l6g_d.supplier_id) FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_target_id));
    c := ledger.l5_ctx();
    PERFORM ledger._l5_require_tier(c, 'TIER2_ISSUE', 'TIER3_POST');

    SELECT * INTO v_doc FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = v_target_id;
    IF v_doc.id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: document %', v_target_id USING ERRCODE = 'P0002';
    END IF;
    IF btrim(v_doc.doc_type) NOT IN ('100', '500') THEN
      RAISE EXCEPTION 'VOID_ORDER_INVALID_TYPE: Only orders (100/500) may be voided; got %', btrim(v_doc.doc_type) USING ERRCODE = 'L5422';
    END IF;
    IF v_doc.status <> 'FINALIZED' THEN
      RAISE EXCEPTION 'VOID_ORDER_NOT_FINALIZED: order % is %', v_target_id, v_doc.status USING ERRCODE = 'L5409';
    END IF;
    v_pl := ledger._posting_approval_payload(c.tenant_id, 'VOID_ORDER', v_doc.id, NULL);
    RETURN ledger._posting_approval_preview_open(
      'VOID_ORDER', v_doc.id, v_pl, v_doc.total_inc_vat_agorot,
      jsonb_build_object('doc_type', btrim(v_doc.doc_type), 'doc_no', v_doc.doc_no, 'total_inc_vat_agorot', v_doc.total_inc_vat_agorot)
    );

  ELSIF v_act = 'CLOSE_ORDER_BALANCE' THEN
    PERFORM ledger.l6_guard('docs.close_order_balance',
      (SELECT l6g_d.branch_id FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_target_id),
      NULL,
      (SELECT l6g_d.doc_type::text FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_target_id),
      (SELECT l6g_d.total_inc_vat_agorot FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_target_id),
      (SELECT COALESCE(l6g_d.customer_id, l6g_d.supplier_id) FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_target_id));
    c := ledger.l5_ctx();
    PERFORM ledger._l5_require_tier(c, 'TIER2_ISSUE', 'TIER3_POST');

    SELECT * INTO v_doc FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = v_target_id;
    IF v_doc.id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: document %', v_target_id USING ERRCODE = 'P0002';
    END IF;
    IF btrim(v_doc.doc_type) NOT IN ('100', '500') OR v_doc.status <> 'FINALIZED' THEN
      RAISE EXCEPTION 'CLOSE_ORDER_BALANCE_INVALID: Only FINALIZED orders (100/500) support balance closure (got % / %)',
        btrim(v_doc.doc_type), v_doc.status USING ERRCODE = 'L5409';
    END IF;
    v_pl := ledger._posting_approval_payload(c.tenant_id, 'CLOSE_ORDER_BALANCE', v_doc.id, v_params);
    RETURN ledger._posting_approval_preview_open(
      'CLOSE_ORDER_BALANCE', v_doc.id, v_pl, v_doc.total_inc_vat_agorot,
      jsonb_build_object('doc_type', btrim(v_doc.doc_type), 'doc_no', v_doc.doc_no)
    );

  ELSIF v_act = 'POST_ENTRY' THEN
    PERFORM ledger.l6_guard('ledger.post_je');
    c := ledger.l5_ctx();
    PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

    SELECT * INTO v_je FROM ledger.journal_entries je WHERE je.tenant_id = c.tenant_id AND je.id = v_target_id;
    IF v_je.id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: journal entry %', v_target_id USING ERRCODE = 'P0002';
    END IF;
    IF v_je.status <> 'DRAFT' THEN
      RAISE EXCEPTION 'JOURNAL_NOT_DRAFT: journal entry % is %', v_target_id, v_je.status USING ERRCODE = 'L5409';
    END IF;
    SELECT COALESCE(sum(jl.base_amount_agorot) FILTER (WHERE jl.side = 'DEBIT'), 0)::bigint,
           COALESCE(sum(jl.base_amount_agorot) FILTER (WHERE jl.side = 'CREDIT'), 0)::bigint
      INTO v_dr, v_cr
      FROM ledger.journal_lines jl
     WHERE jl.tenant_id = c.tenant_id AND jl.journal_entry_id = v_je.id;
    IF v_dr <> v_cr OR v_dr = 0 THEN
      RAISE EXCEPTION 'JOURNAL_UNBALANCED: debit % <> credit % (or zero)', v_dr, v_cr USING ERRCODE = 'L5422';
    END IF;
    v_pl := ledger._posting_approval_payload(c.tenant_id, 'POST_ENTRY', v_je.id, NULL);
    RETURN ledger._posting_approval_preview_open(
      'POST_ENTRY', v_je.id, v_pl, abs(v_dr),
      jsonb_build_object('posting_date', v_je.posting_date, 'total_debit_agorot', v_dr, 'total_credit_agorot', v_cr)
    );

  ELSIF v_act = 'REVERSE_JOURNAL' THEN
    PERFORM ledger.l6_guard('ledger.post_je');
    c := ledger.l5_ctx();
    PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

    SELECT * INTO v_je FROM ledger.journal_entries je WHERE je.tenant_id = c.tenant_id AND je.id = v_target_id;
    IF v_je.id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: journal entry %', v_target_id USING ERRCODE = 'P0002';
    END IF;
    IF v_je.status <> 'POSTED' THEN
      RAISE EXCEPTION 'JOURNAL_NOT_POSTED: journal entry % is %', v_target_id, v_je.status USING ERRCODE = 'L5409';
    END IF;
    SELECT COALESCE(sum(jl.base_amount_agorot) FILTER (WHERE jl.side = 'DEBIT'), 0)::bigint INTO v_dr
      FROM ledger.journal_lines jl
     WHERE jl.tenant_id = c.tenant_id AND jl.journal_entry_id = v_je.id;
    v_pl := ledger._posting_approval_payload(c.tenant_id, 'REVERSE_JOURNAL', v_je.id, v_params);
    RETURN ledger._posting_approval_preview_open(
      'REVERSE_JOURNAL', v_je.id, v_pl, abs(v_dr),
      jsonb_build_object('entry_no', v_je.entry_no, 'orig_posting_date', v_je.posting_date)
    );

  ELSIF v_act = 'OVERRIDE_WHT_RATE' THEN
    PERFORM ledger.l6_guard('ledger.withholding_tax');
    c := ledger.l5_ctx();
    PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

    SELECT * INTO v_doc FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = v_target_id;
    IF v_doc.id IS NOT NULL THEN
      IF v_doc.status <> 'DRAFT' THEN
        RAISE EXCEPTION 'DOCUMENT_NOT_DRAFT: document % is %', v_target_id, v_doc.status USING ERRCODE = 'L5409';
      END IF;
      v_pl := ledger._posting_approval_payload(c.tenant_id, 'OVERRIDE_WHT_RATE', v_doc.id, v_params);
      RETURN ledger._posting_approval_preview_open(
        'OVERRIDE_WHT_RATE', v_doc.id, v_pl, v_doc.total_inc_vat_agorot,
        jsonb_build_object('target_kind', 'DOCUMENT', 'doc_type', btrim(v_doc.doc_type))
      );
    ELSE
      SELECT * INTO v_sup FROM ledger.suppliers s WHERE s.tenant_id = c.tenant_id AND s.id = v_target_id;
      IF v_sup.id IS NULL THEN
        RAISE EXCEPTION 'NOT_FOUND: document or supplier %', v_target_id USING ERRCODE = 'P0002';
      END IF;
      v_pl := ledger._posting_approval_payload(c.tenant_id, 'OVERRIDE_WHT_RATE', v_sup.id, v_params);
      RETURN ledger._posting_approval_preview_open(
        'OVERRIDE_WHT_RATE', v_sup.id, v_pl, NULL,
        jsonb_build_object('target_kind', 'SUPPLIER', 'supplier_vat_id', v_sup.vat_id)
      );
    END IF;
  END IF;

  RAISE EXCEPTION 'POSTING_APPROVAL_ACTION_UNKNOWN: %', v_act USING ERRCODE = 'L5422';
END;
$function$;

ALTER FUNCTION ledger.gw_preview_daily_action(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_preview_daily_action(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_preview_daily_action(jsonb) TO il_erp_preview, il_erp_tier2_issue, il_erp_tier3_post;

-- ============================================================================
-- PART 4: Fix ledger.void_order token enforcement & update ledger.gw_doc_finalize
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger.void_order(
  p_tenant_id uuid,
  p_doc_id uuid,
  p_actor_user_id uuid,
  p_approval_token_id uuid DEFAULT NULL::uuid
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_doc        RECORD;
  v_used_cnt   BIGINT;
  v_tok        ledger.approval_tokens%ROWTYPE;
  v_ok         boolean;
BEGIN
  PERFORM ledger.l6_guard_irreversible('VOID_ORDER', 'docs.void_order');   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT * INTO v_doc FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Document % not found', p_doc_id USING ERRCODE = 'P0002';
  END IF;

  IF v_doc.doc_type NOT IN ('100', '500') THEN
    RAISE EXCEPTION 'VOID_ORDER_INVALID_TYPE: Only orders (100/500) may be voided; got %', v_doc.doc_type
      USING ERRCODE = '23514';
  END IF;

  IF v_doc.status <> 'FINALIZED' THEN
    RAISE EXCEPTION 'Only FINALIZED orders may be voided (current status=%)', v_doc.status
      USING ERRCODE = '23514';
  END IF;

  SELECT COUNT(*) INTO v_used_cnt
    FROM ledger.document_line_links dll
    JOIN ledger.documents td ON td.tenant_id = dll.tenant_id AND td.id = dll.target_doc_id
   WHERE dll.tenant_id = p_tenant_id
     AND dll.source_doc_id = p_doc_id
     AND td.status IN ('FINALIZED', 'PENDING_SHAAM');

  IF v_used_cnt > 0 THEN
    RAISE EXCEPTION 'VOID_ORDER_ALREADY_FULFILLED: Order % has % active downstream document link(s)', p_doc_id, v_used_cnt
      USING ERRCODE = '23514';
  END IF;

  -- WP-06: Enforce single-use VOID_ORDER approval token validation when provided
  IF p_approval_token_id IS NOT NULL THEN
    SELECT * INTO v_tok
      FROM ledger.approval_tokens
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
     FOR UPDATE;

    IF NOT FOUND
       OR v_tok.action_type <> 'VOID_ORDER'
       OR (v_tok.target_id IS NOT NULL AND v_tok.target_id <> p_doc_id)
       OR v_tok.consumed_at IS NOT NULL
       OR v_tok.expires_at <= now() THEN
      RAISE EXCEPTION 'INVALID_VOID_ORDER_TOKEN: Approval token % is invalid, wrong scope, expired, or already consumed',
        p_approval_token_id USING ERRCODE = 'L5403';
    END IF;

    IF v_tok.preview_id IS NOT NULL THEN
      PERFORM ledger._posting_token_payload_assert(
        p_tenant_id, p_approval_token_id, 'VOID_ORDER', p_doc_id,
        ledger._posting_approval_payload(p_tenant_id, 'VOID_ORDER', p_doc_id, NULL)
      );
      SELECT (u.is_active AND u.role IN ('OWNER', 'BOOKKEEPER') AND s.revoked_at IS NULL) INTO v_ok
        FROM ledger.users u
        JOIN ledger.console_sessions s
          ON s.tenant_id = u.tenant_id AND s.id = v_tok.approved_via_console_session_id
       WHERE u.tenant_id = p_tenant_id AND u.id = v_tok.approved_by;
      IF NOT COALESCE(v_ok, false) THEN
        RAISE EXCEPTION 'APPROVAL_TOKEN_INVALID: approver deactivated or approving session revoked' USING ERRCODE = 'L5403';
      END IF;
      PERFORM ledger._approval_assert_approver_permitted(p_tenant_id, v_tok.approved_by, 'VOID_ORDER');
      UPDATE ledger.approval_tokens
         SET consumed_at = now(), consumed_in_xid = pg_current_xact_id(), consumed_by = p_actor_user_id
       WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;
    ELSE
      UPDATE ledger.approval_tokens
         SET consumed_at = now(), consumed_by = p_actor_user_id
       WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;
    END IF;
  END IF;

  -- Enforce AGENT / tenant-policy human approval requirement inside gateway requests
  PERFORM ledger.require_human_approval('VOID_ORDER', p_doc_id);

  UPDATE ledger.documents SET status = 'VOIDED_ORDER'
   WHERE tenant_id = p_tenant_id AND id = p_doc_id;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'ORDER_VOIDED', 'documents', p_doc_id, p_actor_user_id, NULL, NULL,
    jsonb_build_object(
      'doc_type', btrim(v_doc.doc_type),
      'doc_no', v_doc.doc_no,
      'approval_token_id', p_approval_token_id
    )
  );
END;
$function$;

ALTER FUNCTION ledger.void_order(uuid,uuid,uuid,uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.void_order(uuid,uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.void_order(uuid,uuid,uuid,uuid) TO il_erp_tier2_issue, il_erp_tier3_post;

-- Update gw_doc_finalize so console-minted FINALIZE_DOCUMENT tokens are consumed before finalize_document
CREATE OR REPLACE FUNCTION ledger.gw_doc_finalize(
  p_document_id uuid,
  p_approval_token_id uuid DEFAULT NULL::uuid,
  p_override_token_id uuid DEFAULT NULL::uuid
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c      ledger.request_context;
  v_doc  ledger.documents%ROWTYPE;
  v_res  record;
BEGIN
  PERFORM ledger.l6_guard('docs.finalize_invoice',
    (SELECT l6g_d.branch_id FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id),
    (SELECT array_agg(DISTINCT l6g_z.w ORDER BY l6g_z.w) FROM (SELECT l6g_l.warehouse_id AS w FROM ledger.document_lines l6g_l WHERE l6g_l.tenant_id = ledger.current_tenant_id() AND l6g_l.document_id = p_document_id UNION SELECT l6g_l.to_warehouse_id FROM ledger.document_lines l6g_l WHERE l6g_l.tenant_id = ledger.current_tenant_id() AND l6g_l.document_id = p_document_id) l6g_z WHERE l6g_z.w IS NOT NULL),
    (SELECT l6g_d.doc_type::text FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id),
    (SELECT l6g_d.total_inc_vat_agorot FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id),
    (SELECT COALESCE(l6g_d.customer_id, l6g_d.supplier_id) FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id));
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_ISSUE', 'TIER3_POST');

  -- If caller supplied a console-minted FINALIZE_DOCUMENT token, validate & consume it in this xact
  IF p_approval_token_id IS NOT NULL AND EXISTS (
    SELECT 1 FROM ledger.approval_tokens t
     WHERE t.tenant_id = c.tenant_id AND t.id = p_approval_token_id
       AND t.action_type = 'FINALIZE_DOCUMENT' AND t.preview_id IS NOT NULL
  ) THEN
    SELECT * INTO v_doc FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = p_document_id;
    IF v_doc.id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: document %', p_document_id USING ERRCODE = 'P0002';
    END IF;
    PERFORM ledger._l5_consume_approval_token(
      p_approval_token_id, 'FINALIZE_DOCUMENT', v_doc.id, v_doc.revision,
      ledger.jcs_sha256(ledger._posting_approval_payload(c.tenant_id, 'FINALIZE_DOCUMENT', v_doc.id, NULL))
    );
  END IF;

  SELECT * INTO v_res FROM ledger.finalize_document(
    c.tenant_id,
    p_document_id,
    c.actor_user_id,
    CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END,
    p_approval_token_id,
    p_override_token_id
  );
  RETURN jsonb_build_object(
    'document_id', p_document_id::text,
    'final_status', v_res.final_status,
    'doc_no', v_res.doc_no,
    'journal_entry_no', v_res.journal_entry_no,
    'shaam_allocation_id', v_res.shaam_allocation_id::text
  );
END;
$function$;

ALTER FUNCTION ledger.gw_doc_finalize(uuid,uuid,uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_doc_finalize(uuid,uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_doc_finalize(uuid,uuid,uuid) TO il_erp_tier2_issue, il_erp_tier3_post;

-- ============================================================================
-- PART 5: Token-Enforced Daily Document/Order Actions
-- ============================================================================

-- 5.1 ledger.gw_doc_void_order(p_payload jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_doc_void_order(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c        ledger.request_context;
  v_doc_id uuid := NULLIF(p_payload ->> 'document_id', '')::uuid;
  v_tok_id uuid := NULLIF(p_payload ->> 'approval_token_id', '')::uuid;
  v_doc    ledger.documents%ROWTYPE;
BEGIN
  PERFORM ledger.l6_guard('docs.void_order',
    (SELECT l6g_d.branch_id FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_doc_id),
    NULL,
    (SELECT l6g_d.doc_type::text FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_doc_id),
    (SELECT l6g_d.total_inc_vat_agorot FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_doc_id),
    (SELECT COALESCE(l6g_d.customer_id, l6g_d.supplier_id) FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_doc_id));
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_ISSUE', 'TIER3_POST');

  IF v_doc_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: document_id is required' USING ERRCODE = 'L5422';
  END IF;
  IF v_tok_id IS NULL THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_REQUIRED: voiding an order requires a VOID_ORDER approval_token_id'
      USING ERRCODE = 'L5403';
  END IF;

  PERFORM ledger.void_order(c.tenant_id, v_doc_id, c.actor_user_id, v_tok_id);

  SELECT * INTO v_doc FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = v_doc_id;
  RETURN jsonb_build_object(
    'document_id', v_doc.id::text,
    'doc_type', btrim(v_doc.doc_type),
    'doc_no', v_doc.doc_no,
    'status', v_doc.status,
    'approval_token_id', v_tok_id::text
  );
END;
$function$;

ALTER FUNCTION ledger.gw_doc_void_order(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_doc_void_order(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_doc_void_order(jsonb) TO il_erp_tier2_issue, il_erp_tier3_post;

-- 5.2 ledger.gw_doc_close_order(p_payload jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_doc_close_order(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c          ledger.request_context;
  v_doc_id   uuid := NULLIF(p_payload ->> 'document_id', '')::uuid;
  v_line_id  uuid := NULLIF(p_payload ->> 'document_line_id', '')::uuid;
  v_qty      bigint := (p_payload ->> 'closed_qty_scaled4')::bigint;
  v_reason   varchar(120) := NULLIF(btrim(p_payload ->> 'reason'), '');
  v_tok_id   uuid := NULLIF(p_payload ->> 'approval_token_id', '')::uuid;
  v_doc      ledger.documents%ROWTYPE;
  v_line_rec record;
  v_res      record;
  v_closures jsonb := '[]'::jsonb;
  v_count    integer := 0;
  v_first    boolean := true;
  v_tok_row  ledger.approval_tokens%ROWTYPE;
  v_ok       boolean;
BEGIN
  PERFORM ledger.l6_guard('docs.close_order_balance',
    (SELECT l6g_d.branch_id FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_doc_id),
    NULL,
    (SELECT l6g_d.doc_type::text FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_doc_id),
    (SELECT l6g_d.total_inc_vat_agorot FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_doc_id),
    (SELECT COALESCE(l6g_d.customer_id, l6g_d.supplier_id) FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_doc_id));
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_ISSUE', 'TIER3_POST');

  IF v_doc_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: document_id is required' USING ERRCODE = 'L5422';
  END IF;
  IF v_reason IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: reason is required' USING ERRCODE = 'L5422';
  END IF;
  IF v_tok_id IS NULL THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_REQUIRED: closing order balance requires a CLOSE_ORDER_BALANCE approval_token_id'
      USING ERRCODE = 'L5403';
  END IF;

  SELECT * INTO v_doc FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = v_doc_id;
  IF v_doc.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: document %', v_doc_id USING ERRCODE = 'P0002';
  END IF;
  IF btrim(v_doc.doc_type) NOT IN ('100', '500') OR v_doc.status <> 'FINALIZED' THEN
    RAISE EXCEPTION 'CLOSE_ORDER_BALANCE_INVALID: Only FINALIZED orders (100/500) support balance closure (got % / %)',
      btrim(v_doc.doc_type), v_doc.status USING ERRCODE = 'L5409';
  END IF;

  -- Verify token scope & console payload hash before consuming inside close_order_line_balance
  SELECT * INTO v_tok_row FROM ledger.approval_tokens t
   WHERE t.tenant_id = c.tenant_id AND t.id = v_tok_id;
  IF v_tok_row.id IS NULL
     OR v_tok_row.action_type <> 'CLOSE_ORDER_BALANCE'
     OR (v_tok_row.target_id IS NOT NULL AND v_tok_row.target_id <> v_doc_id)
     OR v_tok_row.consumed_at IS NOT NULL
     OR v_tok_row.expires_at <= now() THEN
    RAISE EXCEPTION 'INVALID_CLOSE_ORDER_BALANCE_TOKEN: Approval token % is invalid, wrong scope, expired, or consumed',
      v_tok_id USING ERRCODE = 'L5403';
  END IF;

  IF v_tok_row.preview_id IS NOT NULL THEN
    PERFORM ledger._posting_token_payload_assert(
      c.tenant_id, v_tok_id, 'CLOSE_ORDER_BALANCE', v_doc_id,
      ledger._posting_approval_payload(
        c.tenant_id, 'CLOSE_ORDER_BALANCE', v_doc_id,
        jsonb_build_object(
          'document_line_id', v_line_id::text,
          'closed_qty_scaled4', v_qty,
          'reason', v_reason
        )
      )
    );
    SELECT (u.is_active AND u.role IN ('OWNER', 'BOOKKEEPER') AND s.revoked_at IS NULL) INTO v_ok
      FROM ledger.users u
      JOIN ledger.console_sessions s
        ON s.tenant_id = u.tenant_id AND s.id = v_tok_row.approved_via_console_session_id
     WHERE u.tenant_id = c.tenant_id AND u.id = v_tok_row.approved_by;
    IF NOT COALESCE(v_ok, false) THEN
      RAISE EXCEPTION 'APPROVAL_TOKEN_INVALID: approver deactivated or approving session revoked' USING ERRCODE = 'L5403';
    END IF;
    PERFORM ledger._approval_assert_approver_permitted(c.tenant_id, v_tok_row.approved_by, 'CLOSE_ORDER_BALANCE');
  END IF;

  IF v_line_id IS NOT NULL THEN
    -- Single line closure
    SELECT dl.id,
           dl.quantity_scaled4
             - COALESCE((SELECT sum(abs(dll.linked_qty_scaled4))::bigint
                           FROM ledger.document_line_links dll
                           JOIN ledger.documents td ON td.tenant_id = dll.tenant_id AND td.id = dll.target_doc_id
                          WHERE dll.tenant_id = dl.tenant_id AND dll.source_line_id = dl.id
                            AND dll.link_kind IN ('FULFILLMENT', 'CONSOLIDATION', 'RETURN_AGAINST')
                            AND td.status IN ('FINALIZED', 'PENDING_SHAAM')), 0)
             - COALESCE((SELECT sum(bc.closed_qty_scaled4)::bigint
                           FROM ledger.document_line_balance_closures bc
                          WHERE bc.tenant_id = dl.tenant_id AND bc.document_line_id = dl.id), 0) AS rem_qty
      INTO v_line_rec
      FROM ledger.document_lines dl
     WHERE dl.tenant_id = c.tenant_id AND dl.document_id = v_doc_id AND dl.id = v_line_id;

    IF v_line_rec.id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: order line % on document %', v_line_id, v_doc_id USING ERRCODE = 'P0002';
    END IF;
    IF COALESCE(v_qty, v_line_rec.rem_qty) <= 0 THEN
      RAISE EXCEPTION 'ORDER_NO_OPEN_BALANCE: line % has no remaining open balance', v_line_id USING ERRCODE = 'L5409';
    END IF;

    SELECT * INTO v_res FROM ledger.close_order_line_balance(
      c.tenant_id, v_line_id, COALESCE(v_qty, v_line_rec.rem_qty), v_reason, c.actor_user_id, v_tok_id
    );
    v_closures := v_closures || jsonb_build_object(
      'document_line_id', v_line_id::text,
      'closure_id', v_res.closure_id::text,
      'closed_qty_scaled4', COALESCE(v_qty, v_line_rec.rem_qty),
      'remaining_qty_scaled4', v_res.remaining_qty_scaled4
    );
    v_count := 1;
  ELSE
    -- Close remaining balance across all open lines of the order
    FOR v_line_rec IN
      SELECT dl.id,
             dl.quantity_scaled4
               - COALESCE((SELECT sum(abs(dll.linked_qty_scaled4))::bigint
                             FROM ledger.document_line_links dll
                             JOIN ledger.documents td ON td.tenant_id = dll.tenant_id AND td.id = dll.target_doc_id
                            WHERE dll.tenant_id = dl.tenant_id AND dll.source_line_id = dl.id
                              AND dll.link_kind IN ('FULFILLMENT', 'CONSOLIDATION', 'RETURN_AGAINST')
                              AND td.status IN ('FINALIZED', 'PENDING_SHAAM')), 0)
               - COALESCE((SELECT sum(bc.closed_qty_scaled4)::bigint
                             FROM ledger.document_line_balance_closures bc
                            WHERE bc.tenant_id = dl.tenant_id AND bc.document_line_id = dl.id), 0) AS rem_qty
        FROM ledger.document_lines dl
       WHERE dl.tenant_id = c.tenant_id AND dl.document_id = v_doc_id AND dl.quantity_scaled4 > 0
       ORDER BY dl.line_no
    LOOP
      IF v_line_rec.rem_qty > 0 THEN
        SELECT * INTO v_res FROM ledger.close_order_line_balance(
          c.tenant_id, v_line_rec.id, v_line_rec.rem_qty, v_reason, c.actor_user_id,
          CASE WHEN v_first THEN v_tok_id ELSE NULL END
        );
        v_first := false;
        v_count := v_count + 1;
        v_closures := v_closures || jsonb_build_object(
          'document_line_id', v_line_rec.id::text,
          'closure_id', v_res.closure_id::text,
          'closed_qty_scaled4', v_line_rec.rem_qty,
          'remaining_qty_scaled4', v_res.remaining_qty_scaled4
        );
      END IF;
    END LOOP;

    IF v_count = 0 THEN
      RAISE EXCEPTION 'ORDER_NO_OPEN_BALANCE: order % has no remaining open balance', v_doc_id USING ERRCODE = 'L5409';
    END IF;
  END IF;

  RETURN jsonb_build_object(
    'document_id', v_doc_id::text,
    'doc_type', btrim(v_doc.doc_type),
    'doc_no', v_doc.doc_no,
    'closed_line_count', v_count,
    'closures', v_closures,
    'approval_token_id', v_tok_id::text
  );
END;
$function$;

ALTER FUNCTION ledger.gw_doc_close_order(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_doc_close_order(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_doc_close_order(jsonb) TO il_erp_tier2_issue, il_erp_tier3_post;

-- 5.3 ledger.gw_doc_discard_draft(p_payload jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_doc_discard_draft(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c        ledger.request_context;
  v_doc_id uuid := NULLIF(p_payload ->> 'document_id', '')::uuid;
  v_doc    ledger.documents%ROWTYPE;
BEGIN
  PERFORM ledger.l6_guard('docs.draft_invoice',
    (SELECT l6g_d.branch_id FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_doc_id),
    NULL,
    (SELECT l6g_d.doc_type::text FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_doc_id),
    (SELECT l6g_d.total_inc_vat_agorot FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_doc_id),
    (SELECT COALESCE(l6g_d.customer_id, l6g_d.supplier_id) FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = v_doc_id));
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');

  IF v_doc_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: document_id is required' USING ERRCODE = 'L5422';
  END IF;

  SELECT * INTO v_doc FROM ledger.documents d
   WHERE d.tenant_id = c.tenant_id AND d.id = v_doc_id
   FOR UPDATE;

  IF v_doc.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: document %', v_doc_id USING ERRCODE = 'P0002';
  END IF;

  -- Immutability invariant (נספח ה'): NEVER delete non-DRAFT documents
  IF v_doc.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'DOCUMENT_NOT_DRAFT: cannot discard % document % (immutability invariant)',
      v_doc.status, v_doc_id USING ERRCODE = 'L5409';
  END IF;

  UPDATE ledger.approval_previews p SET status = 'SUPERSEDED'
   WHERE p.tenant_id = c.tenant_id AND p.target_id = v_doc_id AND p.status = 'PENDING';

  DELETE FROM ledger.document_line_dimensions dld
   WHERE dld.tenant_id = c.tenant_id
     AND dld.document_line_id IN (
       SELECT dl.id FROM ledger.document_lines dl
        WHERE dl.tenant_id = c.tenant_id AND dl.document_id = v_doc_id
     );
  DELETE FROM ledger.document_line_links dll
   WHERE dll.tenant_id = c.tenant_id
     AND (dll.target_doc_id = v_doc_id OR dll.source_doc_id = v_doc_id);
  DELETE FROM ledger.document_payments dp
   WHERE dp.tenant_id = c.tenant_id AND dp.document_id = v_doc_id;
  DELETE FROM ledger.document_lines dl
   WHERE dl.tenant_id = c.tenant_id AND dl.document_id = v_doc_id;
  DELETE FROM ledger.documents d
   WHERE d.tenant_id = c.tenant_id AND d.id = v_doc_id;

  PERFORM ledger.append_audit_event(
    c.tenant_id, 'DRAFT_DOCUMENT_DISCARDED', 'documents', v_doc_id, c.actor_user_id, NULL,
    CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END,
    jsonb_build_object('doc_type', btrim(v_doc.doc_type), 'doc_date', v_doc.doc_date)
  );

  RETURN jsonb_build_object(
    'document_id', v_doc_id::text,
    'doc_type', btrim(v_doc.doc_type),
    'discarded', true
  );
END;
$function$;

ALTER FUNCTION ledger.gw_doc_discard_draft(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_doc_discard_draft(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_doc_discard_draft(jsonb) TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- ============================================================================
-- PART 6: Two-Step Journal Entry Draft Workflow
-- ============================================================================

-- 6.1 ledger.gw_journal_create_draft(p_payload jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_journal_create_draft(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c          ledger.request_context;
  v_post_dt  date;
  v_doc_dt   date;
  v_val_dt   date;
  v_fp       ledger.fiscal_periods%ROWTYPE;
  v_je_id    uuid;
  v_line     jsonb;
  v_line_no  integer := 0;
  v_dr       bigint := 0;
  v_cr       bigint := 0;
  v_amt      bigint;
  v_side     text;
BEGIN
  PERFORM ledger.l6_guard('ledger.post_je');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');

  v_post_dt := (p_payload ->> 'posting_date')::date;
  IF v_post_dt IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: posting_date is required' USING ERRCODE = 'L5422';
  END IF;
  v_doc_dt := COALESCE(NULLIF(p_payload ->> 'doc_date', '')::date, v_post_dt);
  v_val_dt := COALESCE(NULLIF(p_payload ->> 'value_date', '')::date, v_post_dt);

  IF NULLIF(p_payload ->> 'fiscal_period_id', '') IS NOT NULL THEN
    SELECT * INTO v_fp FROM ledger.fiscal_periods fp
     WHERE fp.tenant_id = c.tenant_id AND fp.id = (p_payload ->> 'fiscal_period_id')::uuid;
  ELSE
    SELECT * INTO v_fp FROM ledger.fiscal_periods fp
     WHERE fp.tenant_id = c.tenant_id AND fp.period_kind = 'REGULAR'
       AND v_post_dt BETWEEN fp.start_date AND fp.end_date
     LIMIT 1;
  END IF;
  IF v_fp.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: no fiscal period for posting_date %', v_post_dt USING ERRCODE = 'P0002';
  END IF;

  INSERT INTO ledger.journal_entries (
    tenant_id, fiscal_year_id, fiscal_period_id, branch_id,
    status, sign_mode, entry_mode, entry_type_label,
    posting_date, doc_date, value_date,
    ref_1, ref_2, description, source_system, external_ref,
    created_by, created_via_api_key_id
  )
  VALUES (
    c.tenant_id, v_fp.fiscal_year_id, v_fp.id, NULLIF(p_payload ->> 'branch_id', '')::uuid,
    'DRAFT', 'POSITIVE',
    COALESCE(NULLIF(p_payload ->> 'entry_mode', ''), 'GENERAL'),
    COALESCE(NULLIF(p_payload ->> 'entry_type_label', ''), 'פקודה ידנית'),
    v_post_dt, v_doc_dt, v_val_dt,
    NULLIF(p_payload ->> 'ref_1', ''), NULLIF(p_payload ->> 'ref_2', ''),
    NULLIF(p_payload ->> 'description', ''), 'GATEWAY', NULLIF(p_payload ->> 'external_ref', ''),
    c.actor_user_id,
    CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END
  )
  RETURNING id INTO v_je_id;

  IF p_payload ? 'lines' AND jsonb_typeof(p_payload -> 'lines') = 'array' THEN
    FOR v_line IN SELECT value FROM jsonb_array_elements(p_payload -> 'lines') LOOP
      v_line_no := v_line_no + 1;
      v_side := v_line ->> 'side';
      v_amt := (v_line ->> 'base_amount_agorot')::bigint;
      IF v_side NOT IN ('DEBIT', 'CREDIT') OR v_amt IS NULL OR v_amt = 0 THEN
        RAISE EXCEPTION 'VALIDATION_FAILED: line % requires side DEBIT/CREDIT and non-zero integer base_amount_agorot',
          v_line_no USING ERRCODE = 'L5422';
      END IF;
      IF v_side = 'DEBIT' THEN v_dr := v_dr + v_amt; ELSE v_cr := v_cr + v_amt; END IF;
      INSERT INTO ledger.journal_lines (
        tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot,
        line_value_date, line_ref_1, line_ref_2, line_memo
      )
      VALUES (
        c.tenant_id, v_je_id, v_line_no, (v_line ->> 'account_id')::uuid, v_side, v_amt,
        NULLIF(v_line ->> 'line_value_date', '')::date,
        NULLIF(v_line ->> 'line_ref_1', ''), NULLIF(v_line ->> 'line_ref_2', ''),
        NULLIF(v_line ->> 'line_memo', '')
      );
    END LOOP;
  END IF;

  RETURN jsonb_build_object(
    'journal_entry_id', v_je_id::text,
    'status', 'DRAFT',
    'fiscal_period_id', v_fp.id::text,
    'posting_date', v_post_dt,
    'doc_date', v_doc_dt,
    'value_date', v_val_dt,
    'line_count', v_line_no,
    'total_debit_agorot', v_dr,
    'total_credit_agorot', v_cr,
    'is_balanced', (v_line_no >= 2 AND v_dr = v_cr)
  );
END;
$function$;

ALTER FUNCTION ledger.gw_journal_create_draft(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_journal_create_draft(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_journal_create_draft(jsonb) TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- 6.2 ledger.gw_journal_update_draft(p_payload jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_journal_update_draft(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c          ledger.request_context;
  v_je_id    uuid := NULLIF(p_payload ->> 'journal_entry_id', '')::uuid;
  v_je       ledger.journal_entries%ROWTYPE;
  v_post_dt  date;
  v_doc_dt   date;
  v_val_dt   date;
  v_fp       ledger.fiscal_periods%ROWTYPE;
  v_line     jsonb;
  v_line_no  integer := 0;
  v_dr       bigint := 0;
  v_cr       bigint := 0;
  v_amt      bigint;
  v_side     text;
BEGIN
  PERFORM ledger.l6_guard('ledger.post_je');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');

  IF v_je_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: journal_entry_id is required' USING ERRCODE = 'L5422';
  END IF;

  SELECT * INTO v_je FROM ledger.journal_entries je
   WHERE je.tenant_id = c.tenant_id AND je.id = v_je_id
   FOR UPDATE;

  IF v_je.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: journal entry %', v_je_id USING ERRCODE = 'P0002';
  END IF;

  -- Immutability invariant (נספח ה'): NEVER update POSTED journal entries
  IF v_je.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'JOURNAL_NOT_DRAFT: cannot update % journal entry % (use storno reversal)',
      v_je.status, v_je_id USING ERRCODE = 'L5409';
  END IF;

  v_post_dt := COALESCE(NULLIF(p_payload ->> 'posting_date', '')::date, v_je.posting_date);
  v_doc_dt  := COALESCE(NULLIF(p_payload ->> 'doc_date', '')::date, v_je.doc_date);
  v_val_dt  := COALESCE(NULLIF(p_payload ->> 'value_date', '')::date, v_je.value_date);

  IF NULLIF(p_payload ->> 'fiscal_period_id', '') IS NOT NULL THEN
    SELECT * INTO v_fp FROM ledger.fiscal_periods fp
     WHERE fp.tenant_id = c.tenant_id AND fp.id = (p_payload ->> 'fiscal_period_id')::uuid;
  ELSIF v_post_dt <> v_je.posting_date THEN
    SELECT * INTO v_fp FROM ledger.fiscal_periods fp
     WHERE fp.tenant_id = c.tenant_id AND fp.period_kind = 'REGULAR'
       AND v_post_dt BETWEEN fp.start_date AND fp.end_date
     LIMIT 1;
  ELSE
    SELECT * INTO v_fp FROM ledger.fiscal_periods fp
     WHERE fp.tenant_id = c.tenant_id AND fp.id = v_je.fiscal_period_id;
  END IF;
  IF v_fp.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: no fiscal period for posting_date %', v_post_dt USING ERRCODE = 'P0002';
  END IF;

  UPDATE ledger.journal_entries je
     SET fiscal_year_id   = v_fp.fiscal_year_id,
         fiscal_period_id = v_fp.id,
         branch_id        = CASE WHEN p_payload ? 'branch_id' THEN NULLIF(p_payload ->> 'branch_id', '')::uuid ELSE je.branch_id END,
         entry_mode       = COALESCE(NULLIF(p_payload ->> 'entry_mode', ''), je.entry_mode),
         entry_type_label = COALESCE(NULLIF(p_payload ->> 'entry_type_label', ''), je.entry_type_label),
         posting_date     = v_post_dt,
         doc_date         = v_doc_dt,
         value_date       = v_val_dt,
         ref_1            = CASE WHEN p_payload ? 'ref_1' THEN NULLIF(p_payload ->> 'ref_1', '') ELSE je.ref_1 END,
         ref_2            = CASE WHEN p_payload ? 'ref_2' THEN NULLIF(p_payload ->> 'ref_2', '') ELSE je.ref_2 END,
         description      = CASE WHEN p_payload ? 'description' THEN NULLIF(p_payload ->> 'description', '') ELSE je.description END,
         external_ref     = CASE WHEN p_payload ? 'external_ref' THEN NULLIF(p_payload ->> 'external_ref', '') ELSE je.external_ref END
   WHERE je.tenant_id = c.tenant_id AND je.id = v_je_id;

  IF p_payload ? 'lines' AND jsonb_typeof(p_payload -> 'lines') = 'array' THEN
    DELETE FROM ledger.journal_line_dimensions jld
     WHERE jld.tenant_id = c.tenant_id
       AND jld.journal_line_id IN (
         SELECT jl.id FROM ledger.journal_lines jl
          WHERE jl.tenant_id = c.tenant_id AND jl.journal_entry_id = v_je_id
       );
    DELETE FROM ledger.journal_lines jl
     WHERE jl.tenant_id = c.tenant_id AND jl.journal_entry_id = v_je_id;

    FOR v_line IN SELECT value FROM jsonb_array_elements(p_payload -> 'lines') LOOP
      v_line_no := v_line_no + 1;
      v_side := v_line ->> 'side';
      v_amt := (v_line ->> 'base_amount_agorot')::bigint;
      IF v_side NOT IN ('DEBIT', 'CREDIT') OR v_amt IS NULL OR v_amt = 0 THEN
        RAISE EXCEPTION 'VALIDATION_FAILED: line % requires side DEBIT/CREDIT and non-zero integer base_amount_agorot',
          v_line_no USING ERRCODE = 'L5422';
      END IF;
      IF v_side = 'DEBIT' THEN v_dr := v_dr + v_amt; ELSE v_cr := v_cr + v_amt; END IF;
      INSERT INTO ledger.journal_lines (
        tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot,
        line_value_date, line_ref_1, line_ref_2, line_memo
      )
      VALUES (
        c.tenant_id, v_je_id, v_line_no, (v_line ->> 'account_id')::uuid, v_side, v_amt,
        NULLIF(v_line ->> 'line_value_date', '')::date,
        NULLIF(v_line ->> 'line_ref_1', ''), NULLIF(v_line ->> 'line_ref_2', ''),
        NULLIF(v_line ->> 'line_memo', '')
      );
    END LOOP;
  ELSE
    SELECT count(*)::integer,
           COALESCE(sum(jl.base_amount_agorot) FILTER (WHERE jl.side = 'DEBIT'), 0)::bigint,
           COALESCE(sum(jl.base_amount_agorot) FILTER (WHERE jl.side = 'CREDIT'), 0)::bigint
      INTO v_line_no, v_dr, v_cr
      FROM ledger.journal_lines jl
     WHERE jl.tenant_id = c.tenant_id AND jl.journal_entry_id = v_je_id;
  END IF;

  -- Invalidate any pending approval previews since the draft changed
  UPDATE ledger.approval_previews p SET status = 'SUPERSEDED'
   WHERE p.tenant_id = c.tenant_id AND p.target_id = v_je_id AND p.status = 'PENDING';

  RETURN jsonb_build_object(
    'journal_entry_id', v_je_id::text,
    'status', 'DRAFT',
    'fiscal_period_id', v_fp.id::text,
    'posting_date', v_post_dt,
    'doc_date', v_doc_dt,
    'value_date', v_val_dt,
    'line_count', v_line_no,
    'total_debit_agorot', v_dr,
    'total_credit_agorot', v_cr,
    'is_balanced', (v_line_no >= 2 AND v_dr = v_cr)
  );
END;
$function$;

ALTER FUNCTION ledger.gw_journal_update_draft(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_journal_update_draft(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_journal_update_draft(jsonb) TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- 6.3 ledger.gw_journal_discard_draft(p_payload jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_journal_discard_draft(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c       ledger.request_context;
  v_je_id uuid := NULLIF(p_payload ->> 'journal_entry_id', '')::uuid;
  v_je    ledger.journal_entries%ROWTYPE;
BEGIN
  PERFORM ledger.l6_guard('ledger.post_je');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');

  IF v_je_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: journal_entry_id is required' USING ERRCODE = 'L5422';
  END IF;

  SELECT * INTO v_je FROM ledger.journal_entries je
   WHERE je.tenant_id = c.tenant_id AND je.id = v_je_id
   FOR UPDATE;

  IF v_je.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: journal entry %', v_je_id USING ERRCODE = 'P0002';
  END IF;

  -- Immutability invariant (נספח ה'): NEVER delete POSTED journal entries
  IF v_je.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'JOURNAL_NOT_DRAFT: cannot discard % journal entry % (immutability invariant)',
      v_je.status, v_je_id USING ERRCODE = 'L5409';
  END IF;

  UPDATE ledger.approval_previews p SET status = 'SUPERSEDED'
   WHERE p.tenant_id = c.tenant_id AND p.target_id = v_je_id AND p.status = 'PENDING';

  DELETE FROM ledger.journal_line_dimensions jld
   WHERE jld.tenant_id = c.tenant_id
     AND jld.journal_line_id IN (
       SELECT jl.id FROM ledger.journal_lines jl
        WHERE jl.tenant_id = c.tenant_id AND jl.journal_entry_id = v_je_id
     );
  DELETE FROM ledger.journal_vat_facts jvf
   WHERE jvf.tenant_id = c.tenant_id AND jvf.journal_entry_id = v_je_id;
  DELETE FROM ledger.journal_lines jl
   WHERE jl.tenant_id = c.tenant_id AND jl.journal_entry_id = v_je_id;
  DELETE FROM ledger.journal_entries je
   WHERE je.tenant_id = c.tenant_id AND je.id = v_je_id;

  PERFORM ledger.append_audit_event(
    c.tenant_id, 'DRAFT_JOURNAL_DISCARDED', 'journal_entries', v_je_id, c.actor_user_id, NULL,
    CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END,
    jsonb_build_object('posting_date', v_je.posting_date, 'entry_mode', v_je.entry_mode)
  );

  RETURN jsonb_build_object(
    'journal_entry_id', v_je_id::text,
    'discarded', true
  );
END;
$function$;

ALTER FUNCTION ledger.gw_journal_discard_draft(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_journal_discard_draft(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_journal_discard_draft(jsonb) TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- 6.4 ledger.gw_journal_post_draft(p_payload jsonb)
CREATE OR REPLACE FUNCTION ledger.gw_journal_post_draft(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c          ledger.request_context;
  v_je_id    uuid := NULLIF(p_payload ->> 'journal_entry_id', '')::uuid;
  v_tok_id   uuid := NULLIF(p_payload ->> 'approval_token_id', '')::uuid;
  v_je       ledger.journal_entries%ROWTYPE;
  v_pass_tok uuid := v_tok_id;
  v_entry_no bigint;
  v_dr       bigint;
  v_cr       bigint;
BEGIN
  PERFORM ledger.l6_guard('ledger.post_je');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

  IF v_je_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: journal_entry_id is required' USING ERRCODE = 'L5422';
  END IF;

  SELECT * INTO v_je FROM ledger.journal_entries je
   WHERE je.tenant_id = c.tenant_id AND je.id = v_je_id
   FOR UPDATE;

  IF v_je.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: journal entry %', v_je_id USING ERRCODE = 'P0002';
  END IF;

  IF v_je.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'JOURNAL_NOT_DRAFT: journal entry % is already %', v_je_id, v_je.status USING ERRCODE = 'L5409';
  END IF;

  -- If console-minted POST_ENTRY token is supplied, validate payload & consume in this xact
  -- so trg_l5_journal_post_gate -> require_human_approval('POST_ENTRY', je.id) succeeds for AGENT keys.
  IF v_tok_id IS NOT NULL AND EXISTS (
    SELECT 1 FROM ledger.approval_tokens t
     WHERE t.tenant_id = c.tenant_id AND t.id = v_tok_id
       AND t.action_type = 'POST_ENTRY' AND t.preview_id IS NOT NULL
  ) THEN
    PERFORM ledger._l5_consume_approval_token(
      v_tok_id, 'POST_ENTRY', v_je_id, 0,
      ledger.jcs_sha256(ledger._posting_approval_payload(c.tenant_id, 'POST_ENTRY', v_je_id, NULL))
    );
    v_pass_tok := NULL;
  END IF;

  v_entry_no := ledger.post_entry(
    c.tenant_id,
    v_je_id,
    c.actor_user_id,
    CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END,
    v_pass_tok
  );

  SELECT COALESCE(sum(jl.base_amount_agorot) FILTER (WHERE jl.side = 'DEBIT'), 0)::bigint,
         COALESCE(sum(jl.base_amount_agorot) FILTER (WHERE jl.side = 'CREDIT'), 0)::bigint
    INTO v_dr, v_cr
    FROM ledger.journal_lines jl
   WHERE jl.tenant_id = c.tenant_id AND jl.journal_entry_id = v_je_id;

  RETURN jsonb_build_object(
    'journal_entry_id', v_je_id::text,
    'entry_no', v_entry_no,
    'status', 'POSTED',
    'posting_date', v_je.posting_date,
    'total_debit_agorot', v_dr,
    'total_credit_agorot', v_cr
  );
END;
$function$;

ALTER FUNCTION ledger.gw_journal_post_draft(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_journal_post_draft(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_journal_post_draft(jsonb) TO il_erp_tier3_post;
