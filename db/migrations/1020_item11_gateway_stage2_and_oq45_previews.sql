-- ============================================================================
-- 1020 — Item 11: Gateway Stage 2 Core Routes (OQ-01), Period Reopen Commit
--        (OQ-11), and Console Approval Previews for Daily Operations (OQ-45).
--
-- Naming:
--   * Stage 2 gateway wrappers use the `gw_` prefix (never `l5_`/`preview_`/
--     `commit_`/`mint_`, preserving Layer 5 base contract test #43).
--   * OQ-45 previews use the `*_approval_preview` suffix (matching 0611 and 0880).
--
-- Security & Tenant Isolation:
--   * Every function is SECURITY DEFINER owned by `il_erp_guard`,
--     `SET search_path TO 'pg_catalog', 'public', 'ledger'`, REVOKE ALL FROM PUBLIC.
--   * No gateway wrapper accepts a `p_tenant_id` parameter; tenant and actor
--     come exclusively from `ledger.l5_ctx()` after `ledger.l6_guard(...)`.
--   * Every query on tenant tables/views explicitly filters `tenant_id = c.tenant_id`.
--   * Money is integer BIGINT agorot (10^-2 ILS) or micros (10^-4) ONLY.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ============================================================================
-- PART 1: OQ-45 — Extend _posting_approval_payload & _posting_approval_preview_open
--         for daily operational approval actions:
--           OVERRIDE_NEGATIVE_STOCK, OVERRIDE_BELOW_COST,
--           MANUAL_BANK_MATCH_OVERRIDE, APPROVE_FX_REVAL, VOID_FX_REVAL,
--           APPROVE_PAYMENT_RUN, APPROVE_MASAV_DEBIT_RUN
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

  ELSE
    RAISE EXCEPTION 'POSTING_APPROVAL_ACTION_UNKNOWN: %', p_action_type USING ERRCODE = 'L5422';
  END IF;
  RETURN v;
END;
$function$;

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
  v_exp timestamptz := now() + INTERVAL '30 minutes';
BEGIN
  IF p_action_type IS NULL
     OR p_action_type NOT IN (
       'POST_IMPORT_VAT', 'POST_STOCK_COUNT', 'POST_PERIODIC_CLOSE', 'SHAAM_DECISION',
       'OVERRIDE_NEGATIVE_STOCK', 'OVERRIDE_BELOW_COST', 'MANUAL_BANK_MATCH_OVERRIDE',
       'APPROVE_FX_REVAL', 'VOID_FX_REVAL', 'APPROVE_PAYMENT_RUN', 'APPROVE_MASAV_DEBIT_RUN'
     ) THEN
    RAISE EXCEPTION 'POSTING_APPROVAL_ACTION_UNKNOWN: %', p_action_type USING ERRCODE = 'L5422';
  END IF;
  IF p_target_id IS NULL OR p_payload IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: % target %', p_action_type, p_target_id USING ERRCODE = 'P0002';
  END IF;
  c := ledger.l5_ctx();
  v_sha := ledger.jcs_sha256(p_payload);

  UPDATE ledger.approval_previews p SET status = 'SUPERSEDED'
   WHERE p.tenant_id = c.tenant_id AND p.action_type = p_action_type AND p.target_id = p_target_id AND p.status = 'PENDING';
  INSERT INTO ledger.approval_previews (tenant_id, environment, action_type, target_id, target_revision, payload_canonical,
         payload_sha256, requested_by, requested_via_credential_kind, requested_via_credential_id, request_id, expires_at)
  VALUES (c.tenant_id, c.environment, p_action_type, p_target_id, 0, p_payload, v_sha, c.actor_user_id,
          c.credential_kind, c.credential_id, c.request_id, v_exp)
  RETURNING id INTO v_id;
  PERFORM ledger._approvals_mark_legacy_preview_owner(v_id, p_action_type, p_amount_agorot);

  RETURN jsonb_build_object('preview_id', v_id::text, 'action_type', p_action_type, 'target_id', p_target_id::text,
                            'target_revision', 0, 'payload_sha256', encode(v_sha, 'hex'), 'payload', p_payload,
                            'info', COALESCE(p_info, '{}'::jsonb), 'expires_at', v_exp,
                            'approval', 'a human must approve this preview in a console session');
END;
$function$;

-- Allow console minting (via ledger.mint_approval_token running as il_erp_guard) for the OQ-45 Ring 3 action types
-- (exact same security guard as 0243 for APPROVE_SUPPLIER_BANK_CHANGE).
CREATE OR REPLACE FUNCTION ledger.tg_r3_token_mint_by_approver()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c ledger.request_context;
BEGIN
  IF NEW.action_type IN (
       'APPROVE_SUPPLIER_BANK_CHANGE',
       'APPROVE_FX_REVAL', 'VOID_FX_REVAL',
       'APPROVE_PAYMENT_RUN', 'APPROVE_MASAV_DEBIT_RUN',
       'MANUAL_BANK_MATCH_OVERRIDE'
     ) AND NEW.approved_via_console_session_id IS NOT NULL THEN
    c := ledger.l5_current_context();
    IF current_user <> 'il_erp_guard' OR c.xid IS NULL OR c.credential_kind IS DISTINCT FROM 'CONSOLE_SESSION'
       OR c.credential_id IS DISTINCT FROM NEW.approved_via_console_session_id
       OR NEW.approved_by IS DISTINCT FROM c.actor_user_id THEN
      RAISE EXCEPTION 'R3_TOKEN_MINT_NOT_APPROVER: % approval can only be minted by its approver''s own console session', NEW.action_type
        USING ERRCODE = '42501';
    END IF;
  ELSIF NEW.action_type IN ('APPROVE_SUPPLIER_BANK_CHANGE','REVERIFY_SUPPLIER_BANK_CHANGE','APPROVE_PAYMENT_RUN',
       'DISPATCH_PAYMENT_RUN','APPROVE_AND_DISPATCH_PAYMENT_RUN','SETTLE_PAYMENT_RUN','APPROVE_FX_REVAL',
       'VOID_FX_REVAL','OVERRIDE_RESTRICTED_ACCOUNT','MANUAL_BANK_MATCH_OVERRIDE',
       'LINK_NON_BUSINESS_BANK_ACCOUNT','DECIDE_FEED_OVERLAP','APPROVE_RECON_RULE','VOID_MASAV_BATCH',
       'REVERSE_WHT_CROSS_YEAR','CREATE_RECON','CREATE_EXTERNAL_RECON','CANCEL_EXTERNAL_RECON',
       'POST_TAX_ADVANCE_ACCRUAL','APPROVE_DUPLICATE_SUPPLIER_VAT','SOLO_OWNER_STEPUP','APPROVE_MASAV_DEBIT_RUN')
     AND NEW.approved_by IS DISTINCT FROM ledger._r3_actor(NEW.tenant_id) THEN
    RAISE EXCEPTION 'R3_TOKEN_MINT_NOT_APPROVER: a Ring 3 approval token can only be minted by its approver''s own verified session'
      USING ERRCODE = '42501';
  END IF;
  IF NEW.action_type IN ('MANAGE_WEBHOOK','MATCH_AR_PAYMENT','POST_LOAN_DRAWDOWN') THEN
    c := ledger.l5_current_context();
    IF c.xid IS NOT NULL AND c.credential_kind = 'CONSOLE_SESSION' THEN
      IF NEW.approved_by IS DISTINCT FROM c.actor_user_id THEN
        RAISE EXCEPTION 'R3_TOKEN_MINT_NOT_APPROVER: a Layer 5 approval token can only be minted by its approver''s own console session'
          USING ERRCODE = '42501';
      END IF;
    ELSIF NEW.approved_by IS DISTINCT FROM ledger._r3_actor(NEW.tenant_id) THEN
      RAISE EXCEPTION 'R3_TOKEN_MINT_NOT_APPROVER: a Ring 3 approval token can only be minted by its approver''s own verified session'
        USING ERRCODE = '42501';
    END IF;
  END IF;
  IF COALESCE(ledger._approval_action_registered(NEW.action_type), false) THEN
    c := ledger.l5_current_context();
    IF c.xid IS NULL OR c.credential_kind IS DISTINCT FROM 'CONSOLE_SESSION' OR NEW.approved_by IS DISTINCT FROM c.actor_user_id THEN
      RAISE EXCEPTION 'R3_TOKEN_MINT_NOT_APPROVER: a registry-governed approval token can only be minted by its approver''s own console session'
        USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN NEW;
END;
$function$;

-- ----------------------------------------------------------------------------
-- OQ-45 Preview 1: OVERRIDE_NEGATIVE_STOCK
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.override_negative_stock_approval_preview(p_document_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c    ledger.request_context;
  d    ledger.documents%ROWTYPE;
  v_pl jsonb;
BEGIN
  PERFORM ledger.l6_guard('docs.finalize_invoice',
    (SELECT l6g_d.branch_id FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id),
    (SELECT array_agg(DISTINCT l6g_z.w ORDER BY l6g_z.w) FROM (SELECT l6g_l.warehouse_id AS w FROM ledger.document_lines l6g_l WHERE l6g_l.tenant_id = ledger.current_tenant_id() AND l6g_l.document_id = p_document_id UNION SELECT l6g_l.to_warehouse_id FROM ledger.document_lines l6g_l WHERE l6g_l.tenant_id = ledger.current_tenant_id() AND l6g_l.document_id = p_document_id) l6g_z WHERE l6g_z.w IS NOT NULL),
    (SELECT l6g_d.doc_type::text FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id),
    (SELECT l6g_d.total_inc_vat_agorot FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id),
    (SELECT COALESCE(l6g_d.customer_id, l6g_d.supplier_id) FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id));
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_ISSUE', 'TIER3_POST');
  IF NOT ledger.pack_enabled(c.tenant_id, 'PACK_INVENTORY_COMMERCE') THEN
    RAISE EXCEPTION 'PACK_NOT_ENABLED: PACK_INVENTORY_COMMERCE' USING ERRCODE = 'L5409';
  END IF;
  SELECT * INTO d FROM ledger.documents x WHERE x.tenant_id = c.tenant_id AND x.id = p_document_id;
  IF d.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: document %', p_document_id USING ERRCODE = 'P0002';
  END IF;
  IF d.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'DOCUMENT_NOT_DRAFT: document % is %', p_document_id, d.status USING ERRCODE = 'L5409';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM ledger.document_lines dl
      JOIN ledger.items i ON i.tenant_id = dl.tenant_id AND i.id = dl.item_id
     WHERE dl.tenant_id = c.tenant_id AND dl.document_id = d.id
       AND i.item_kind IN ('STOCK', 'PRE_ASSEMBLED_KIT')
  ) THEN
    RAISE EXCEPTION 'INV_NO_STOCK_LINES: document % has no stock lines', p_document_id USING ERRCODE = 'L5422';
  END IF;
  v_pl := ledger._posting_approval_payload(c.tenant_id, 'OVERRIDE_NEGATIVE_STOCK', d.id, NULL);
  RETURN ledger._posting_approval_preview_open('OVERRIDE_NEGATIVE_STOCK', d.id, v_pl, d.total_inc_vat_agorot,
           jsonb_build_object('doc_type', btrim(d.doc_type), 'total_inc_vat_agorot', d.total_inc_vat_agorot));
END;
$function$;

ALTER FUNCTION ledger.override_negative_stock_approval_preview(uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.override_negative_stock_approval_preview(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.override_negative_stock_approval_preview(uuid) TO il_erp_guard, il_erp_preview, il_erp_tier2_issue, il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- OQ-45 Preview 2: OVERRIDE_BELOW_COST
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.override_below_cost_approval_preview(p_document_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c    ledger.request_context;
  d    ledger.documents%ROWTYPE;
  v_pl jsonb;
BEGIN
  PERFORM ledger.l6_guard('docs.finalize_invoice',
    (SELECT l6g_d.branch_id FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id),
    (SELECT array_agg(DISTINCT l6g_z.w ORDER BY l6g_z.w) FROM (SELECT l6g_l.warehouse_id AS w FROM ledger.document_lines l6g_l WHERE l6g_l.tenant_id = ledger.current_tenant_id() AND l6g_l.document_id = p_document_id UNION SELECT l6g_l.to_warehouse_id FROM ledger.document_lines l6g_l WHERE l6g_l.tenant_id = ledger.current_tenant_id() AND l6g_l.document_id = p_document_id) l6g_z WHERE l6g_z.w IS NOT NULL),
    (SELECT l6g_d.doc_type::text FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id),
    (SELECT l6g_d.total_inc_vat_agorot FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id),
    (SELECT COALESCE(l6g_d.customer_id, l6g_d.supplier_id) FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id));
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_ISSUE', 'TIER3_POST');
  IF NOT ledger.pack_enabled(c.tenant_id, 'PACK_INVENTORY_COMMERCE') THEN
    RAISE EXCEPTION 'PACK_NOT_ENABLED: PACK_INVENTORY_COMMERCE' USING ERRCODE = 'L5409';
  END IF;
  SELECT * INTO d FROM ledger.documents x WHERE x.tenant_id = c.tenant_id AND x.id = p_document_id;
  IF d.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: document %', p_document_id USING ERRCODE = 'P0002';
  END IF;
  IF d.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'DOCUMENT_NOT_DRAFT: document % is %', p_document_id, d.status USING ERRCODE = 'L5409';
  END IF;
  IF btrim(d.doc_type) NOT IN ('100', '200', '305', '320') THEN
    RAISE EXCEPTION 'INV_BELOW_COST_DOC_TYPE: doc_type % is not a sales document', btrim(d.doc_type) USING ERRCODE = 'L5422';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM ledger.document_lines dl
      JOIN ledger.items i ON i.tenant_id = dl.tenant_id AND i.id = dl.item_id
     WHERE dl.tenant_id = c.tenant_id AND dl.document_id = d.id
       AND i.item_kind IN ('STOCK', 'PRE_ASSEMBLED_KIT')
  ) THEN
    RAISE EXCEPTION 'INV_NO_STOCK_LINES: document % has no stock lines', p_document_id USING ERRCODE = 'L5422';
  END IF;
  v_pl := ledger._posting_approval_payload(c.tenant_id, 'OVERRIDE_BELOW_COST', d.id, NULL);
  RETURN ledger._posting_approval_preview_open('OVERRIDE_BELOW_COST', d.id, v_pl, d.total_inc_vat_agorot,
           jsonb_build_object('doc_type', btrim(d.doc_type), 'total_inc_vat_agorot', d.total_inc_vat_agorot));
END;
$function$;

ALTER FUNCTION ledger.override_below_cost_approval_preview(uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.override_below_cost_approval_preview(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.override_below_cost_approval_preview(uuid) TO il_erp_guard, il_erp_preview, il_erp_tier2_issue, il_erp_tier3_post;

-- Bind console override token payloads inside finalize_document (keeps legacy non-preview tokens unchanged)
CREATE OR REPLACE FUNCTION ledger.finalize_document(
  p_tenant_id uuid,
  p_doc_id uuid,
  p_actor_user_id uuid,
  p_api_key_id uuid DEFAULT NULL::uuid,
  p_approval_token_id uuid DEFAULT NULL::uuid,
  p_override_token_id uuid DEFAULT NULL::uuid
)
RETURNS TABLE(final_status text, doc_no character varying, journal_entry_no bigint, shaam_allocation_id uuid)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_core_override UUID := p_override_token_id;
BEGIN
  -- L6 S3 (0320)
  PERFORM ledger.l6_guard_irreversible(
    p_action => 'FINALIZE_DOCUMENT',
    p_permission_code => 'docs.finalize_invoice',
    p_branch_id => (SELECT l6g_d.branch_id FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_doc_id),
    p_warehouse_ids => (SELECT array_agg(DISTINCT l6g_z.w ORDER BY l6g_z.w) FROM (SELECT l6g_l.warehouse_id AS w FROM ledger.document_lines l6g_l WHERE l6g_l.tenant_id = ledger.current_tenant_id() AND l6g_l.document_id = p_doc_id UNION SELECT l6g_l.to_warehouse_id FROM ledger.document_lines l6g_l WHERE l6g_l.tenant_id = ledger.current_tenant_id() AND l6g_l.document_id = p_doc_id) l6g_z WHERE l6g_z.w IS NOT NULL),
    p_doc_type => (SELECT l6g_d.doc_type::text FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_doc_id),
    p_amount_agorot => (SELECT l6g_d.total_inc_vat_agorot FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_doc_id),
    p_counterparty_id => (SELECT COALESCE(l6g_d.customer_id, l6g_d.supplier_id) FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_doc_id));
  IF ledger._r4a_doc_prelock(p_tenant_id, p_doc_id, p_actor_user_id) THEN
    PERFORM set_config('r4a.actor', p_actor_user_id::text, true);
    IF p_override_token_id IS NOT NULL AND EXISTS (
         SELECT 1 FROM ledger.approval_tokens WHERE tenant_id = p_tenant_id AND id = p_override_token_id
            AND action_type = 'OVERRIDE_NEGATIVE_STOCK') THEN
      PERFORM ledger._posting_token_payload_assert(p_tenant_id, p_override_token_id, 'OVERRIDE_NEGATIVE_STOCK', p_doc_id,
        ledger._posting_approval_payload(p_tenant_id, 'OVERRIDE_NEGATIVE_STOCK', p_doc_id, NULL));
      PERFORM 1 FROM ledger.users u JOIN ledger.approval_tokens t ON t.tenant_id = u.tenant_id AND t.approved_by = u.id
       WHERE t.tenant_id = p_tenant_id AND t.id = p_override_token_id FOR SHARE OF u;
      PERFORM set_config('r4a.override_token', p_override_token_id::text, true);
      v_core_override := NULL;
    ELSIF p_override_token_id IS NOT NULL AND EXISTS (
         SELECT 1 FROM ledger.approval_tokens WHERE tenant_id = p_tenant_id AND id = p_override_token_id
            AND action_type = 'OVERRIDE_BELOW_COST') THEN
      PERFORM ledger._posting_token_payload_assert(p_tenant_id, p_override_token_id, 'OVERRIDE_BELOW_COST', p_doc_id,
        ledger._posting_approval_payload(p_tenant_id, 'OVERRIDE_BELOW_COST', p_doc_id, NULL));
      PERFORM 1 FROM ledger.users u JOIN ledger.approval_tokens t ON t.tenant_id = u.tenant_id AND t.approved_by = u.id
       WHERE t.tenant_id = p_tenant_id AND t.id = p_override_token_id FOR SHARE OF u;
      PERFORM set_config('r4a.below_cost_token', p_override_token_id::text, true);
      v_core_override := NULL;
    END IF;
  END IF;
  RETURN QUERY SELECT * FROM ledger._r2_finalize_document_core(
    p_tenant_id, p_doc_id, p_actor_user_id, p_api_key_id, p_approval_token_id, v_core_override);
  PERFORM set_config('r4a.override_token', '', true);
  PERFORM set_config('r4a.below_cost_token', '', true);
END;
$function$;

-- ----------------------------------------------------------------------------
-- OQ-45 Preview 3: MANUAL_BANK_MATCH_OVERRIDE
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.manual_bank_match_override_approval_preview(
  p_scope text,
  p_account_id uuid,
  p_recon_date date,
  p_gl_lines jsonb,
  p_bank_lines jsonb
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c          ledger.request_context;
  v_first_tx uuid;
  v_amt      bigint;
  v_missing  integer;
  v_pl       jsonb;
BEGIN
  PERFORM ledger.l6_guard('recon.match');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  IF p_scope NOT IN ('EXTERNAL_BANK_ONESIDED', 'EXTERNAL_CARD_ONESIDED') THEN
    RAISE EXCEPTION 'R3_EXT_RECON_SCOPE: % is not a one-sided external scope', COALESCE(p_scope, 'NULL') USING ERRCODE = 'L5422';
  END IF;
  IF p_bank_lines IS NULL OR jsonb_typeof(p_bank_lines) <> 'array' OR jsonb_array_length(p_bank_lines) = 0 THEN
    RAISE EXCEPTION 'R3_EXT_RECON_SHAPE: bank_lines must be a non-empty array' USING ERRCODE = 'L5422';
  END IF;
  IF p_gl_lines IS NOT NULL AND jsonb_typeof(p_gl_lines) <> 'array' THEN
    RAISE EXCEPTION 'R3_EXT_RECON_SHAPE: gl_lines must be an array' USING ERRCODE = 'L5422';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger.gl_accounts a WHERE a.tenant_id = c.tenant_id AND a.id = p_account_id) THEN
    RAISE EXCEPTION 'NOT_FOUND: GL account %', p_account_id USING ERRCODE = 'P0002';
  END IF;
  SELECT min((e ->> 'bank_feed_tx_id')::text)::uuid,
         COALESCE(sum(abs((e ->> 'allocated_signed_agorot')::bigint)), 0)::bigint
    INTO v_first_tx, v_amt
    FROM jsonb_array_elements(p_bank_lines) e;
  IF v_first_tx IS NULL THEN
    RAISE EXCEPTION 'R3_EXT_RECON_SHAPE: bank_feed_tx_id is required on every bank line' USING ERRCODE = 'L5422';
  END IF;
  SELECT count(*)::integer INTO v_missing
    FROM (SELECT DISTINCT (e ->> 'bank_feed_tx_id')::uuid AS tx_id FROM jsonb_array_elements(p_bank_lines) e) q
    LEFT JOIN ledger.bank_feed_transactions b ON b.tenant_id = c.tenant_id AND b.id = q.tx_id
   WHERE b.id IS NULL;
  IF v_missing > 0 THEN
    RAISE EXCEPTION 'NOT_FOUND: % bank_feed_transaction(s) not found', v_missing USING ERRCODE = 'P0002';
  END IF;
  v_pl := ledger._posting_approval_payload(c.tenant_id, 'MANUAL_BANK_MATCH_OVERRIDE', v_first_tx,
            jsonb_build_object('scope', p_scope, 'account_id', p_account_id::text, 'recon_date', p_recon_date::text,
                               'bank_lines', p_bank_lines, 'gl_lines', COALESCE(p_gl_lines, '[]'::jsonb)));
  RETURN ledger._posting_approval_preview_open('MANUAL_BANK_MATCH_OVERRIDE', v_first_tx, v_pl, v_amt,
           jsonb_build_object('scope', p_scope, 'account_id', p_account_id::text, 'recon_date', p_recon_date::text,
                              'total_bank_abs_agorot', v_amt));
END;
$function$;

ALTER FUNCTION ledger.manual_bank_match_override_approval_preview(text,uuid,date,jsonb,jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.manual_bank_match_override_approval_preview(text,uuid,date,jsonb,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.manual_bank_match_override_approval_preview(text,uuid,date,jsonb,jsonb) TO il_erp_guard, il_erp_preview, il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- OQ-45 Preview 4: APPROVE_FX_REVAL
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.approve_fx_reval_approval_preview(
  p_period_id uuid,
  p_source text DEFAULT 'MANUAL_OVERRIDE'::text
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c      ledger.request_context;
  v_fp   ledger.fiscal_periods%ROWTYPE;
  v_next ledger.fiscal_periods%ROWTYPE;
  v_pl   jsonb;
BEGIN
  PERFORM ledger.l6_guard('fx.revalue');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  IF p_source NOT IN ('BOI_OFFICIAL', 'MANUAL_OVERRIDE') THEN
    RAISE EXCEPTION 'R3_FX_SOURCE_INVALID: %', COALESCE(p_source, 'NULL') USING ERRCODE = 'L5422';
  END IF;
  SELECT * INTO v_fp FROM ledger.fiscal_periods fp
   WHERE fp.tenant_id = c.tenant_id AND fp.id = p_period_id AND fp.period_kind = 'REGULAR';
  IF v_fp.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: regular fiscal period %', p_period_id USING ERRCODE = 'P0002';
  END IF;
  SELECT * INTO v_next FROM ledger.fiscal_periods fp
   WHERE fp.tenant_id = c.tenant_id AND fp.period_kind = 'REGULAR'
     AND (v_fp.end_date + 1) BETWEEN fp.start_date AND fp.end_date;
  IF v_next.id IS NULL OR v_next.gl_status <> 'OPEN' THEN
    RAISE EXCEPTION 'R3_FX_REVAL_NEXT_PERIOD_CLOSED: reversal day % must be in an OPEN period', v_fp.end_date + 1
      USING ERRCODE = 'L5409';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.fx_revaluation_runs r
              WHERE r.tenant_id = c.tenant_id AND r.fiscal_period_id = v_fp.id AND r.status = 'POSTED') THEN
    RAISE EXCEPTION 'R3_FX_REVAL_ALREADY_POSTED: period % already has a POSTED revaluation', v_fp.period_code
      USING ERRCODE = 'L5409';
  END IF;
  v_pl := ledger._posting_approval_payload(c.tenant_id, 'APPROVE_FX_REVAL', v_fp.id, jsonb_build_object('source', p_source));
  RETURN ledger._posting_approval_preview_open('APPROVE_FX_REVAL', v_fp.id, v_pl, NULL,
           jsonb_build_object('period_code', v_fp.period_code, 'as_of_date', v_fp.end_date, 'source', p_source));
END;
$function$;

ALTER FUNCTION ledger.approve_fx_reval_approval_preview(uuid,text) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.approve_fx_reval_approval_preview(uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.approve_fx_reval_approval_preview(uuid,text) TO il_erp_guard, il_erp_preview, il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- OQ-45 Preview 5: VOID_FX_REVAL
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.void_fx_reval_approval_preview(p_run_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c     ledger.request_context;
  v_run ledger.fx_revaluation_runs%ROWTYPE;
  v_pl  jsonb;
BEGIN
  PERFORM ledger.l6_guard('fx.revalue');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  SELECT * INTO v_run FROM ledger.fx_revaluation_runs r WHERE r.tenant_id = c.tenant_id AND r.id = p_run_id;
  IF v_run.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: FX revaluation run %', p_run_id USING ERRCODE = 'P0002';
  END IF;
  IF v_run.status <> 'POSTED' THEN
    RAISE EXCEPTION 'R3_FX_REVAL_NOT_POSTED: run is %', v_run.status USING ERRCODE = 'L5409';
  END IF;
  v_pl := ledger._posting_approval_payload(c.tenant_id, 'VOID_FX_REVAL', v_run.id, NULL);
  RETURN ledger._posting_approval_preview_open('VOID_FX_REVAL', v_run.id, v_pl, NULL,
           jsonb_build_object('run_id', v_run.id::text, 'as_of_date', v_run.as_of_date));
END;
$function$;

ALTER FUNCTION ledger.void_fx_reval_approval_preview(uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.void_fx_reval_approval_preview(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.void_fx_reval_approval_preview(uuid) TO il_erp_guard, il_erp_preview, il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- OQ-45 Preview 6: APPROVE_PAYMENT_RUN
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.approve_payment_run_approval_preview(p_run_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c     ledger.request_context;
  v_run ledger.payment_runs%ROWTYPE;
  v_sum bigint;
  v_pl  jsonb;
BEGIN
  PERFORM ledger.l6_guard('payments.approve_masav', NULL, NULL, 'PAYMENT_RUN',
    (SELECT COALESCE(sum(i.net_payable_agorot), 0)::bigint FROM ledger.payment_run_items i
      WHERE i.tenant_id = ledger.current_tenant_id() AND i.payment_run_id = p_run_id),
    (SELECT CASE WHEN count(DISTINCT i.supplier_id) = 1 THEN (array_agg(i.supplier_id))[1] END
       FROM ledger.payment_run_items i
      WHERE i.tenant_id = ledger.current_tenant_id() AND i.payment_run_id = p_run_id));
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  SELECT * INTO v_run FROM ledger.payment_runs r WHERE r.tenant_id = c.tenant_id AND r.id = p_run_id;
  IF v_run.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: payment run %', p_run_id USING ERRCODE = 'P0002';
  END IF;
  IF v_run.status <> 'PENDING_APPROVAL' THEN
    RAISE EXCEPTION 'R3_RUN_NOT_PENDING: payment run % is %', p_run_id, v_run.status USING ERRCODE = 'L5409';
  END IF;
  IF ledger._r3_run_payload_sha256(c.tenant_id, v_run.id, true) <> ledger._r3_run_payload_sha256(c.tenant_id, v_run.id, false) THEN
    RAISE EXCEPTION 'R3_RUN_SNAPSHOT_STALE: supplier bank details changed since run was built' USING ERRCODE = 'L5409';
  END IF;
  SELECT COALESCE(sum(i.net_payable_agorot), 0)::bigint INTO v_sum
    FROM ledger.payment_run_items i WHERE i.tenant_id = c.tenant_id AND i.payment_run_id = v_run.id;
  v_pl := ledger._posting_approval_payload(c.tenant_id, 'APPROVE_PAYMENT_RUN', v_run.id, NULL);
  RETURN ledger._posting_approval_preview_open('APPROVE_PAYMENT_RUN', v_run.id, v_pl, v_sum,
           jsonb_build_object('run_id', v_run.id::text, 'total_net_payable_agorot', v_sum));
END;
$function$;

ALTER FUNCTION ledger.approve_payment_run_approval_preview(uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.approve_payment_run_approval_preview(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.approve_payment_run_approval_preview(uuid) TO il_erp_guard, il_erp_preview, il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- OQ-45 Preview 7: APPROVE_MASAV_DEBIT_RUN
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.approve_masav_debit_run_approval_preview(p_run_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c     ledger.request_context;
  v_run ledger.masav_debit_runs%ROWTYPE;
  v_n   integer;
  v_sum bigint;
  v_pl  jsonb;
BEGIN
  PERFORM ledger.l6_guard('payments.debit_approve');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  SELECT * INTO v_run FROM ledger.masav_debit_runs r WHERE r.tenant_id = c.tenant_id AND r.id = p_run_id;
  IF v_run.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: MASAV debit run %', p_run_id USING ERRCODE = 'P0002';
  END IF;
  IF v_run.status <> 'SUBMITTED' THEN
    RAISE EXCEPTION 'R3_DEBIT_RUN_NOT_SUBMITTED: debit run % is %', p_run_id, v_run.status USING ERRCODE = 'L5409';
  END IF;
  SELECT count(*)::integer, COALESCE(sum(i.debit_agorot), 0)::bigint INTO v_n, v_sum
    FROM ledger.masav_debit_run_items i WHERE i.tenant_id = c.tenant_id AND i.masav_debit_run_id = v_run.id;
  IF v_n <> v_run.item_count OR v_sum <> v_run.total_debit_agorot THEN
    RAISE EXCEPTION 'R3_MASAV_CONTROL_MISMATCH: run says %/%, items are %/%',
      v_run.item_count, v_run.total_debit_agorot, v_n, v_sum USING ERRCODE = 'L5422';
  END IF;
  v_pl := ledger._posting_approval_payload(c.tenant_id, 'APPROVE_MASAV_DEBIT_RUN', v_run.id, NULL);
  RETURN ledger._posting_approval_preview_open('APPROVE_MASAV_DEBIT_RUN', v_run.id, v_pl, v_run.total_debit_agorot,
           jsonb_build_object('run_id', v_run.id::text, 'item_count', v_run.item_count,
                              'total_debit_agorot', v_run.total_debit_agorot));
END;
$function$;

ALTER FUNCTION ledger.approve_masav_debit_run_approval_preview(uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.approve_masav_debit_run_approval_preview(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.approve_masav_debit_run_approval_preview(uuid) TO il_erp_guard, il_erp_preview, il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- OQ-45 Commit Gateway Wrappers
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_external_recon_commit(
  p_scope text,
  p_account_id uuid,
  p_recon_date date,
  p_gl_lines jsonb,
  p_bank_lines jsonb,
  p_override_token_id uuid DEFAULT NULL::uuid
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c          ledger.request_context;
  v_first_tx uuid;
  v_res      record;
BEGIN
  PERFORM ledger.l6_guard('recon.match');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  IF p_override_token_id IS NOT NULL THEN
    SELECT min((e ->> 'bank_feed_tx_id')::text)::uuid INTO v_first_tx
      FROM jsonb_array_elements(COALESCE(p_bank_lines, '[]'::jsonb)) e;
    PERFORM ledger._posting_token_payload_assert(c.tenant_id, p_override_token_id, 'MANUAL_BANK_MATCH_OVERRIDE', v_first_tx,
      ledger._posting_approval_payload(c.tenant_id, 'MANUAL_BANK_MATCH_OVERRIDE', v_first_tx,
        jsonb_build_object('scope', p_scope, 'account_id', p_account_id::text, 'recon_date', p_recon_date::text,
                           'bank_lines', p_bank_lines, 'gl_lines', COALESCE(p_gl_lines, '[]'::jsonb))));
  END IF;
  SELECT * INTO v_res FROM ledger.create_external_reconciliation(
    c.tenant_id, p_scope, p_account_id, p_recon_date, p_gl_lines, p_bank_lines, p_override_token_id);
  RETURN jsonb_build_object('reconciliation_id', v_res.reconciliation_id::text, 'recon_no', v_res.recon_no);
END;
$function$;

ALTER FUNCTION ledger.gw_external_recon_commit(text,uuid,date,jsonb,jsonb,uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_external_recon_commit(text,uuid,date,jsonb,jsonb,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_external_recon_commit(text,uuid,date,jsonb,jsonb,uuid) TO il_erp_tier3_post;

CREATE OR REPLACE FUNCTION ledger.gw_fx_reval_post(
  p_period_id uuid,
  p_source text DEFAULT 'BOI_OFFICIAL'::text,
  p_approval_token_id uuid DEFAULT NULL::uuid
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c      ledger.request_context;
  v_run  uuid;
BEGIN
  PERFORM ledger.l6_guard('fx.revalue');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  IF p_approval_token_id IS NOT NULL THEN
    PERFORM ledger._posting_token_payload_assert(c.tenant_id, p_approval_token_id, 'APPROVE_FX_REVAL', p_period_id,
      ledger._posting_approval_payload(c.tenant_id, 'APPROVE_FX_REVAL', p_period_id,
        jsonb_build_object('source', p_source)));
  END IF;
  v_run := ledger.post_fx_revaluation(c.tenant_id, p_period_id, p_source, p_approval_token_id);
  RETURN jsonb_build_object('run_id', v_run::text, 'fiscal_period_id', p_period_id::text, 'source', p_source, 'status', 'POSTED');
END;
$function$;

ALTER FUNCTION ledger.gw_fx_reval_post(uuid,text,uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_fx_reval_post(uuid,text,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_fx_reval_post(uuid,text,uuid) TO il_erp_tier3_post;

CREATE OR REPLACE FUNCTION ledger.gw_fx_reval_void(
  p_run_id uuid,
  p_approval_token_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c ledger.request_context;
BEGIN
  PERFORM ledger.l6_guard('fx.revalue');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  PERFORM ledger._posting_token_payload_assert(c.tenant_id, p_approval_token_id, 'VOID_FX_REVAL', p_run_id,
    ledger._posting_approval_payload(c.tenant_id, 'VOID_FX_REVAL', p_run_id, NULL));
  PERFORM ledger.void_fx_revaluation(c.tenant_id, p_run_id, p_approval_token_id);
  RETURN jsonb_build_object('run_id', p_run_id::text, 'status', 'VOIDED_SAME_PERIOD');
END;
$function$;

ALTER FUNCTION ledger.gw_fx_reval_void(uuid,uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_fx_reval_void(uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_fx_reval_void(uuid,uuid) TO il_erp_tier3_post;

CREATE OR REPLACE FUNCTION ledger.gw_payment_run_approve(
  p_run_id uuid,
  p_approval_token_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c    ledger.request_context;
  v_no bigint;
BEGIN
  PERFORM ledger.l6_guard('payments.approve_masav', NULL, NULL, 'PAYMENT_RUN',
    (SELECT COALESCE(sum(i.net_payable_agorot), 0)::bigint FROM ledger.payment_run_items i
      WHERE i.tenant_id = ledger.current_tenant_id() AND i.payment_run_id = p_run_id),
    (SELECT CASE WHEN count(DISTINCT i.supplier_id) = 1 THEN (array_agg(i.supplier_id))[1] END
       FROM ledger.payment_run_items i
      WHERE i.tenant_id = ledger.current_tenant_id() AND i.payment_run_id = p_run_id));
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  PERFORM ledger._posting_token_payload_assert(c.tenant_id, p_approval_token_id, 'APPROVE_PAYMENT_RUN', p_run_id,
    ledger._posting_approval_payload(c.tenant_id, 'APPROVE_PAYMENT_RUN', p_run_id, NULL));
  v_no := ledger.approve_payment_run(c.tenant_id, p_run_id, p_approval_token_id);
  RETURN jsonb_build_object('run_id', p_run_id::text, 'run_no', v_no, 'status', 'APPROVED');
END;
$function$;

ALTER FUNCTION ledger.gw_payment_run_approve(uuid,uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_payment_run_approve(uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_payment_run_approve(uuid,uuid) TO il_erp_tier3_post;

CREATE OR REPLACE FUNCTION ledger.gw_masav_debit_run_approve(
  p_run_id uuid,
  p_approval_token_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c     ledger.request_context;
  v_sha bytea;
BEGIN
  PERFORM ledger.l6_guard('payments.debit_approve');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  PERFORM ledger._posting_token_payload_assert(c.tenant_id, p_approval_token_id, 'APPROVE_MASAV_DEBIT_RUN', p_run_id,
    ledger._posting_approval_payload(c.tenant_id, 'APPROVE_MASAV_DEBIT_RUN', p_run_id, NULL));
  v_sha := ledger.approve_masav_debit_run(c.tenant_id, p_run_id, p_approval_token_id);
  RETURN jsonb_build_object('run_id', p_run_id::text, 'approved_payload_sha256', encode(v_sha, 'hex'), 'status', 'APPROVED');
END;
$function$;

ALTER FUNCTION ledger.gw_masav_debit_run_approve(uuid,uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_masav_debit_run_approve(uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_masav_debit_run_approve(uuid,uuid) TO il_erp_tier3_post;

-- ============================================================================
-- PART 2: OQ-11 — Period Reopen Commit Gateway Wrapper
--         (Preview ledger.reopen_period_approval_preview already exists in 0611)
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger.gw_reopen_period_commit(
  p_fiscal_period_id uuid,
  p_approval_token_id uuid
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c    ledger.request_context;
  v_fp record;
BEGIN
  PERFORM ledger.l6_guard('ledger.reopen_period');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  PERFORM ledger.reopen_period(
    c.tenant_id,
    p_fiscal_period_id,
    c.actor_user_id,
    p_approval_token_id,
    CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END
  );
  SELECT fp.id, fp.period_code, fp.gl_status INTO v_fp
    FROM ledger.fiscal_periods fp
   WHERE fp.tenant_id = c.tenant_id AND fp.id = p_fiscal_period_id;
  RETURN jsonb_build_object('fiscal_period_id', v_fp.id::text, 'period_code', v_fp.period_code, 'gl_status', v_fp.gl_status);
END;
$function$;

ALTER FUNCTION ledger.gw_reopen_period_commit(uuid,uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_reopen_period_commit(uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_reopen_period_commit(uuid,uuid) TO il_erp_tier3_post;

-- ============================================================================
-- PART 3: OQ-01 — Core Gateway Stage 2 Wrappers (Documents, Journals, Reports,
--         Statutory Exports)
-- ============================================================================

-- Helper: recompute draft document totals server-side from lines (integer agorot ONLY)
CREATE OR REPLACE FUNCTION ledger._gw_recalc_draft_doc(p_tenant_id uuid, p_doc_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_doc    ledger.documents%ROWTYPE;
  v_before bigint := 0;
  v_after  bigint := 0;
  v_vat    bigint := 0;
  v_rem    bigint;
  v_n      integer;
  v_i      integer := 0;
  v_alloc  bigint;
  v_lvat   bigint;
  r        record;
BEGIN
  SELECT * INTO v_doc FROM ledger.documents d
   WHERE d.tenant_id = p_tenant_id AND d.id = p_doc_id FOR UPDATE;
  IF v_doc.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: document %', p_doc_id USING ERRCODE = 'P0002';
  END IF;
  IF v_doc.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'DOCUMENT_NOT_DRAFT: document % is %', p_doc_id, v_doc.status USING ERRCODE = 'L5409';
  END IF;

  SELECT COALESCE(sum(line_total_ex_vat_agorot), 0)::bigint, count(*)::integer
    INTO v_before, v_n
    FROM ledger.document_lines
   WHERE tenant_id = p_tenant_id AND document_id = p_doc_id;

  IF v_doc.doc_discount_agorot > 0 AND v_before > 0 THEN
    v_rem := v_doc.doc_discount_agorot;
    FOR r IN
      SELECT id, line_total_ex_vat_agorot, vat_rate_bps_snapshot
        FROM ledger.document_lines
       WHERE tenant_id = p_tenant_id AND document_id = p_doc_id
       ORDER BY line_no
    LOOP
      v_i := v_i + 1;
      IF v_i = v_n THEN
        v_alloc := v_rem;
      ELSE
        v_alloc := ledger.round_half_up_div((v_doc.doc_discount_agorot::numeric * r.line_total_ex_vat_agorot::numeric), v_before::numeric);
        v_rem := v_rem - v_alloc;
      END IF;
      v_lvat := ledger.round_half_up_div(((r.line_total_ex_vat_agorot - v_alloc)::numeric * r.vat_rate_bps_snapshot::numeric), 10000::numeric);
      UPDATE ledger.document_lines
         SET line_doc_discount_alloc_agorot = v_alloc, line_vat_agorot = v_lvat
       WHERE tenant_id = p_tenant_id AND id = r.id;
      v_vat := v_vat + v_lvat;
    END LOOP;
  ELSE
    UPDATE ledger.document_lines
       SET line_doc_discount_alloc_agorot = 0,
           line_vat_agorot = ledger.round_half_up_div((line_total_ex_vat_agorot::numeric * vat_rate_bps_snapshot::numeric), 10000::numeric)
     WHERE tenant_id = p_tenant_id AND document_id = p_doc_id;
    SELECT COALESCE(sum(line_vat_agorot), 0)::bigint INTO v_vat
      FROM ledger.document_lines
     WHERE tenant_id = p_tenant_id AND document_id = p_doc_id;
  END IF;

  v_after := v_before - v_doc.doc_discount_agorot;
  UPDATE ledger.documents
     SET amount_before_discount_agorot = v_before,
         amount_after_discount_agorot = v_after,
         vat_amount_agorot = v_vat,
         total_inc_vat_agorot = v_after + v_vat
   WHERE tenant_id = p_tenant_id AND id = p_doc_id;
END;
$function$;

ALTER FUNCTION ledger._gw_recalc_draft_doc(uuid,uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._gw_recalc_draft_doc(uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger._gw_recalc_draft_doc(uuid,uuid) TO il_erp_guard;

-- ----------------------------------------------------------------------------
-- Documents: create draft, upsert line, finalize, get, list
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_doc_create_draft(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_doc_type    char(3);
  v_doc_date    date;
  v_post_date   date;
  v_val_date    date;
  v_series_id   uuid;
  v_vat_fp_id   uuid;
  v_doc_id      uuid;
  v_line        jsonb;
  v_line_no     integer := 0;
  v_qty         bigint;
  v_unit_micros bigint;
  v_disc        bigint;
  v_line_net    bigint;
  v_vat_rule_id uuid;
  v_bps         integer;
  v_line_vat    bigint;
  v_doc_row     ledger.documents%ROWTYPE;
BEGIN
  PERFORM ledger.l6_guard('docs.draft_invoice',
    NULLIF(p_payload ->> 'branch_id', '')::uuid,
    NULL,
    p_payload ->> 'doc_type',
    NULL,
    COALESCE(NULLIF(p_payload ->> 'customer_id', '')::uuid, NULLIF(p_payload ->> 'supplier_id', '')::uuid));
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');

  v_doc_type := (p_payload ->> 'doc_type')::char(3);
  v_doc_date := (p_payload ->> 'doc_date')::date;
  v_post_date := COALESCE(NULLIF(p_payload ->> 'posting_date', '')::date, v_doc_date);
  v_val_date := COALESCE(NULLIF(p_payload ->> 'value_date', '')::date, v_doc_date);

  v_series_id := NULLIF(p_payload ->> 'series_id', '')::uuid;
  IF v_series_id IS NULL THEN
    SELECT ds.id INTO v_series_id
      FROM ledger.document_series ds
     WHERE ds.tenant_id = c.tenant_id AND ds.doc_type = v_doc_type AND ds.is_default = true AND ds.is_active = true
     LIMIT 1;
  END IF;

  v_vat_fp_id := NULLIF(p_payload ->> 'vat_period_id', '')::uuid;
  IF v_vat_fp_id IS NULL THEN
    SELECT fp.id INTO v_vat_fp_id
      FROM ledger.fiscal_periods fp
     WHERE fp.tenant_id = c.tenant_id AND fp.period_kind = 'REGULAR'
       AND v_post_date BETWEEN fp.start_date AND fp.end_date
     LIMIT 1;
  END IF;

  INSERT INTO ledger.documents (
    tenant_id, doc_type, series_id, branch_id, status,
    customer_id, supplier_id, supplier_doc_no,
    doc_date, posting_date, value_date, due_date, vat_period_id,
    dispatch_timestamp, currency_code, fx_rate_micros,
    doc_discount_agorot, notes, source_system, external_ref,
    created_by, created_via_api_key_id
  )
  VALUES (
    c.tenant_id, v_doc_type, v_series_id, NULLIF(p_payload ->> 'branch_id', '')::uuid, 'DRAFT',
    NULLIF(p_payload ->> 'customer_id', '')::uuid, NULLIF(p_payload ->> 'supplier_id', '')::uuid,
    NULLIF(p_payload ->> 'supplier_doc_no', ''),
    v_doc_date, v_post_date, v_val_date, NULLIF(p_payload ->> 'due_date', '')::date, v_vat_fp_id,
    COALESCE(NULLIF(p_payload ->> 'dispatch_timestamp', '')::timestamptz,
             CASE WHEN btrim(v_doc_type) IN ('200', '205') THEN now() ELSE NULL END),
    COALESCE(NULLIF(p_payload ->> 'currency_code', ''), 'ILS')::char(3),
    NULLIF(p_payload ->> 'fx_rate_micros', '')::bigint,
    COALESCE(NULLIF(p_payload ->> 'doc_discount_agorot', '')::bigint, 0),
    NULLIF(p_payload ->> 'notes', ''),
    'GATEWAY',
    NULLIF(p_payload ->> 'external_ref', ''),
    c.actor_user_id,
    CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END
  )
  RETURNING id INTO v_doc_id;

  IF p_payload ? 'lines' AND jsonb_typeof(p_payload -> 'lines') = 'array' THEN
    FOR v_line IN SELECT value FROM jsonb_array_elements(p_payload -> 'lines') LOOP
      v_line_no := v_line_no + 1;
      v_qty := (v_line ->> 'quantity_scaled4')::bigint;
      v_unit_micros := (v_line ->> 'unit_price_ex_vat_micros')::bigint;
      v_disc := COALESCE(NULLIF(v_line ->> 'line_discount_agorot', '')::bigint, 0);
      v_vat_rule_id := (v_line ->> 'vat_rule_id')::uuid;
      SELECT vr.statutory_rate_bps INTO v_bps
        FROM ledger.vat_rules vr
       WHERE vr.tenant_id = c.tenant_id AND vr.id = v_vat_rule_id;
      IF v_bps IS NULL THEN
        RAISE EXCEPTION 'NOT_FOUND: vat_rule %', v_vat_rule_id USING ERRCODE = 'P0002';
      END IF;
      -- Kernel calculates line net and VAT exclusively in integer agorot
      v_line_net := ledger.round_half_up_div((v_qty::numeric * v_unit_micros::numeric), 100000000::numeric) - v_disc;
      v_line_vat := ledger.round_half_up_div((v_line_net::numeric * v_bps::numeric), 10000::numeric);

      INSERT INTO ledger.document_lines (
        tenant_id, document_id, line_no, transaction_type, item_id, description,
        trans_uom_desc, quantity_scaled4, unit_price_ex_vat_micros,
        line_discount_agorot, line_total_ex_vat_agorot,
        vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot,
        warehouse_id, to_warehouse_id, lot_id
      )
      VALUES (
        c.tenant_id, v_doc_id, v_line_no,
        COALESCE(NULLIF(v_line ->> 'transaction_type', ''), '2')::char(1),
        NULLIF(v_line ->> 'item_id', '')::uuid,
        v_line ->> 'description',
        COALESCE(NULLIF(v_line ->> 'trans_uom_desc', ''), 'יחידה'),
        v_qty, v_unit_micros, v_disc, v_line_net,
        v_vat_rule_id, v_bps, v_line_vat,
        NULLIF(v_line ->> 'warehouse_id', '')::uuid,
        NULLIF(v_line ->> 'to_warehouse_id', '')::uuid,
        NULLIF(v_line ->> 'lot_id', '')::uuid
      );
    END LOOP;
    PERFORM ledger._gw_recalc_draft_doc(c.tenant_id, v_doc_id);
  END IF;

  SELECT * INTO v_doc_row FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = v_doc_id;
  RETURN jsonb_build_object(
    'document_id', v_doc_row.id::text,
    'doc_type', btrim(v_doc_row.doc_type),
    'status', v_doc_row.status,
    'doc_date', v_doc_row.doc_date,
    'posting_date', v_doc_row.posting_date,
    'amount_before_discount_agorot', v_doc_row.amount_before_discount_agorot,
    'doc_discount_agorot', v_doc_row.doc_discount_agorot,
    'amount_after_discount_agorot', v_doc_row.amount_after_discount_agorot,
    'vat_amount_agorot', v_doc_row.vat_amount_agorot,
    'total_inc_vat_agorot', v_doc_row.total_inc_vat_agorot,
    'line_count', v_line_no
  );
END;
$function$;

ALTER FUNCTION ledger.gw_doc_create_draft(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_doc_create_draft(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_doc_create_draft(jsonb) TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

CREATE OR REPLACE FUNCTION ledger.gw_doc_upsert_line(p_document_id uuid, p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_doc         ledger.documents%ROWTYPE;
  v_line_id     uuid;
  v_line_no     integer;
  v_qty         bigint;
  v_unit_micros bigint;
  v_disc        bigint;
  v_line_net    bigint;
  v_vat_rule_id uuid;
  v_bps         integer;
  v_line_vat    bigint;
BEGIN
  PERFORM ledger.l6_guard('docs.draft_invoice',
    (SELECT l6g_d.branch_id FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id),
    NULL,
    (SELECT l6g_d.doc_type::text FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id),
    NULL,
    (SELECT COALESCE(l6g_d.customer_id, l6g_d.supplier_id) FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id));
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');

  SELECT * INTO v_doc FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = p_document_id FOR UPDATE;
  IF v_doc.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: document %', p_document_id USING ERRCODE = 'P0002';
  END IF;
  IF v_doc.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'DOCUMENT_NOT_DRAFT: document % is %', p_document_id, v_doc.status USING ERRCODE = 'L5409';
  END IF;

  v_qty := (p_payload ->> 'quantity_scaled4')::bigint;
  v_unit_micros := (p_payload ->> 'unit_price_ex_vat_micros')::bigint;
  v_disc := COALESCE(NULLIF(p_payload ->> 'line_discount_agorot', '')::bigint, 0);
  v_vat_rule_id := (p_payload ->> 'vat_rule_id')::uuid;
  SELECT vr.statutory_rate_bps INTO v_bps
    FROM ledger.vat_rules vr WHERE vr.tenant_id = c.tenant_id AND vr.id = v_vat_rule_id;
  IF v_bps IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: vat_rule %', v_vat_rule_id USING ERRCODE = 'P0002';
  END IF;
  v_line_net := ledger.round_half_up_div((v_qty::numeric * v_unit_micros::numeric), 100000000::numeric) - v_disc;
  v_line_vat := ledger.round_half_up_div((v_line_net::numeric * v_bps::numeric), 10000::numeric);

  v_line_id := NULLIF(p_payload ->> 'line_id', '')::uuid;
  IF v_line_id IS NOT NULL THEN
    UPDATE ledger.document_lines
       SET transaction_type = COALESCE(NULLIF(p_payload ->> 'transaction_type', '')::char(1), transaction_type),
           item_id = COALESCE(NULLIF(p_payload ->> 'item_id', '')::uuid, item_id),
           description = p_payload ->> 'description',
           trans_uom_desc = COALESCE(NULLIF(p_payload ->> 'trans_uom_desc', ''), trans_uom_desc),
           quantity_scaled4 = v_qty,
           unit_price_ex_vat_micros = v_unit_micros,
           line_discount_agorot = v_disc,
           line_total_ex_vat_agorot = v_line_net,
           vat_rule_id = v_vat_rule_id,
           vat_rate_bps_snapshot = v_bps,
           line_vat_agorot = v_line_vat,
           warehouse_id = COALESCE(NULLIF(p_payload ->> 'warehouse_id', '')::uuid, warehouse_id),
           to_warehouse_id = COALESCE(NULLIF(p_payload ->> 'to_warehouse_id', '')::uuid, to_warehouse_id),
           lot_id = COALESCE(NULLIF(p_payload ->> 'lot_id', '')::uuid, lot_id)
     WHERE tenant_id = c.tenant_id AND document_id = p_document_id AND id = v_line_id
    RETURNING line_no INTO v_line_no;
    IF v_line_no IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: document_line %', v_line_id USING ERRCODE = 'P0002';
    END IF;
  ELSE
    SELECT COALESCE(NULLIF(p_payload ->> 'line_no', '')::integer,
                    (SELECT COALESCE(max(line_no), 0) + 1 FROM ledger.document_lines
                      WHERE tenant_id = c.tenant_id AND document_id = p_document_id))
      INTO v_line_no;
    INSERT INTO ledger.document_lines (
      tenant_id, document_id, line_no, transaction_type, item_id, description,
      trans_uom_desc, quantity_scaled4, unit_price_ex_vat_micros,
      line_discount_agorot, line_total_ex_vat_agorot,
      vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot,
      warehouse_id, to_warehouse_id, lot_id
    )
    VALUES (
      c.tenant_id, p_document_id, v_line_no,
      COALESCE(NULLIF(p_payload ->> 'transaction_type', ''), '2')::char(1),
      NULLIF(p_payload ->> 'item_id', '')::uuid,
      p_payload ->> 'description',
      COALESCE(NULLIF(p_payload ->> 'trans_uom_desc', ''), 'יחידה'),
      v_qty, v_unit_micros, v_disc, v_line_net,
      v_vat_rule_id, v_bps, v_line_vat,
      NULLIF(p_payload ->> 'warehouse_id', '')::uuid,
      NULLIF(p_payload ->> 'to_warehouse_id', '')::uuid,
      NULLIF(p_payload ->> 'lot_id', '')::uuid
    )
    RETURNING id INTO v_line_id;
  END IF;

  PERFORM ledger._gw_recalc_draft_doc(c.tenant_id, p_document_id);
  SELECT * INTO v_doc FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = p_document_id;
  RETURN jsonb_build_object(
    'document_id', p_document_id::text,
    'line_id', v_line_id::text,
    'line_no', v_line_no,
    'line_total_ex_vat_agorot', v_line_net,
    'line_vat_agorot', v_line_vat,
    'document_vat_amount_agorot', v_doc.vat_amount_agorot,
    'document_total_inc_vat_agorot', v_doc.total_inc_vat_agorot
  );
END;
$function$;

ALTER FUNCTION ledger.gw_doc_upsert_line(uuid,jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_doc_upsert_line(uuid,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_doc_upsert_line(uuid,jsonb) TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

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
  c     ledger.request_context;
  v_res record;
BEGIN
  PERFORM ledger.l6_guard('docs.finalize_invoice',
    (SELECT l6g_d.branch_id FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id),
    (SELECT array_agg(DISTINCT l6g_z.w ORDER BY l6g_z.w) FROM (SELECT l6g_l.warehouse_id AS w FROM ledger.document_lines l6g_l WHERE l6g_l.tenant_id = ledger.current_tenant_id() AND l6g_l.document_id = p_document_id UNION SELECT l6g_l.to_warehouse_id FROM ledger.document_lines l6g_l WHERE l6g_l.tenant_id = ledger.current_tenant_id() AND l6g_l.document_id = p_document_id) l6g_z WHERE l6g_z.w IS NOT NULL),
    (SELECT l6g_d.doc_type::text FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id),
    (SELECT l6g_d.total_inc_vat_agorot FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id),
    (SELECT COALESCE(l6g_d.customer_id, l6g_d.supplier_id) FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id));
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_ISSUE', 'TIER3_POST');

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

CREATE OR REPLACE FUNCTION ledger.gw_doc_get(p_document_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c      ledger.request_context;
  v_doc  ledger.documents%ROWTYPE;
  v_lines jsonb;
BEGIN
  PERFORM ledger.l6_guard('docs.read',
    (SELECT l6g_d.branch_id FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id),
    NULL,
    (SELECT l6g_d.doc_type::text FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id),
    NULL,
    (SELECT COALESCE(l6g_d.customer_id, l6g_d.supplier_id) FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id));
  c := ledger.l5_ctx();

  SELECT * INTO v_doc FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = p_document_id;
  IF v_doc.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: document %', p_document_id USING ERRCODE = 'P0002';
  END IF;
  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'id', l.id::text, 'line_no', l.line_no, 'item_id', l.item_id::text,
           'description', l.description, 'quantity_scaled4', l.quantity_scaled4,
           'unit_price_ex_vat_micros', l.unit_price_ex_vat_micros,
           'line_discount_agorot', l.line_discount_agorot,
           'line_total_ex_vat_agorot', l.line_total_ex_vat_agorot,
           'vat_rule_id', l.vat_rule_id::text, 'vat_rate_bps_snapshot', l.vat_rate_bps_snapshot,
           'line_vat_agorot', l.line_vat_agorot, 'warehouse_id', l.warehouse_id::text
         ) ORDER BY l.line_no), '[]'::jsonb)
    INTO v_lines
    FROM ledger.document_lines l
   WHERE l.tenant_id = c.tenant_id AND l.document_id = v_doc.id;

  RETURN jsonb_build_object(
    'id', v_doc.id::text,
    'doc_type', btrim(v_doc.doc_type),
    'status', v_doc.status,
    'doc_no', v_doc.doc_no,
    'supplier_doc_no', v_doc.supplier_doc_no,
    'customer_id', v_doc.customer_id::text,
    'supplier_id', v_doc.supplier_id::text,
    'doc_date', v_doc.doc_date,
    'posting_date', v_doc.posting_date,
    'value_date', v_doc.value_date,
    'currency_code', btrim(v_doc.currency_code),
    'amount_before_discount_agorot', v_doc.amount_before_discount_agorot,
    'doc_discount_agorot', v_doc.doc_discount_agorot,
    'amount_after_discount_agorot', v_doc.amount_after_discount_agorot,
    'vat_amount_agorot', v_doc.vat_amount_agorot,
    'total_inc_vat_agorot', v_doc.total_inc_vat_agorot,
    'lines', v_lines
  );
END;
$function$;

ALTER FUNCTION ledger.gw_doc_get(uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_doc_get(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_doc_get(uuid) TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

CREATE OR REPLACE FUNCTION ledger.gw_doc_list(
  p_doc_type text DEFAULT NULL::text,
  p_status text DEFAULT NULL::text,
  p_from date DEFAULT NULL::date,
  p_to date DEFAULT NULL::date,
  p_limit integer DEFAULT 50
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c     ledger.request_context;
  v_lim integer := LEAST(GREATEST(COALESCE(p_limit, 50), 1), 200);
  v_arr jsonb;
BEGIN
  PERFORM ledger.l6_guard('docs.read');
  c := ledger.l5_ctx();

  SELECT COALESCE(jsonb_agg(row_json), '[]'::jsonb) INTO v_arr
    FROM (
      SELECT jsonb_build_object(
               'id', d.id::text, 'doc_type', btrim(d.doc_type), 'status', d.status,
               'doc_no', d.doc_no, 'doc_date', d.doc_date, 'posting_date', d.posting_date,
               'customer_id', d.customer_id::text, 'supplier_id', d.supplier_id::text,
               'currency_code', btrim(d.currency_code),
               'vat_amount_agorot', d.vat_amount_agorot,
               'total_inc_vat_agorot', d.total_inc_vat_agorot
             ) AS row_json
        FROM ledger.documents d
       WHERE d.tenant_id = c.tenant_id
         AND (p_doc_type IS NULL OR btrim(d.doc_type) = p_doc_type)
         AND (p_status IS NULL OR d.status = p_status)
         AND (p_from IS NULL OR d.doc_date >= p_from)
         AND (p_to IS NULL OR d.doc_date <= p_to)
       ORDER BY d.doc_date DESC, d.id DESC
       LIMIT v_lim
    ) s;
  RETURN jsonb_build_object('items', v_arr, 'count', jsonb_array_length(v_arr));
END;
$function$;

ALTER FUNCTION ledger.gw_doc_list(text,text,date,date,integer) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_doc_list(text,text,date,date,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_doc_list(text,text,date,date,integer) TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- Journals: post manual entry, reverse/storno, get, list
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_journal_post(p_payload jsonb)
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
  v_entry_no bigint;
  v_line     jsonb;
  v_line_no  integer := 0;
  v_dr       bigint := 0;
  v_cr       bigint := 0;
  v_amt      bigint;
  v_side     text;
BEGIN
  PERFORM ledger.l6_guard('ledger.post_je');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

  v_post_dt := (p_payload ->> 'posting_date')::date;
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

  FOR v_line IN SELECT value FROM jsonb_array_elements(p_payload -> 'lines') LOOP
    v_line_no := v_line_no + 1;
    v_side := v_line ->> 'side';
    v_amt := (v_line ->> 'base_amount_agorot')::bigint;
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

  v_entry_no := ledger.post_entry(
    c.tenant_id,
    v_je_id,
    c.actor_user_id,
    CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END,
    NULLIF(p_payload ->> 'approval_token_id', '')::uuid
  );

  RETURN jsonb_build_object(
    'journal_entry_id', v_je_id::text,
    'entry_no', v_entry_no,
    'status', 'POSTED',
    'posting_date', v_post_dt,
    'total_debit_agorot', v_dr,
    'total_credit_agorot', v_cr
  );
END;
$function$;

ALTER FUNCTION ledger.gw_journal_post(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_journal_post(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_journal_post(jsonb) TO il_erp_tier3_post;

CREATE OR REPLACE FUNCTION ledger.gw_journal_reverse(
  p_journal_entry_id uuid,
  p_posting_date date DEFAULT NULL::date
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c         ledger.request_context;
  v_orig    ledger.journal_entries%ROWTYPE;
  v_post_dt date;
  v_fp_id   uuid;
  v_rev_id  uuid;
  v_rev_no  bigint;
BEGIN
  PERFORM ledger.l6_guard('ledger.post_je');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

  SELECT * INTO v_orig FROM ledger.journal_entries je
   WHERE je.tenant_id = c.tenant_id AND je.id = p_journal_entry_id;
  IF v_orig.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: journal entry %', p_journal_entry_id USING ERRCODE = 'P0002';
  END IF;
  v_post_dt := COALESCE(p_posting_date, v_orig.posting_date);
  SELECT fp.id INTO v_fp_id FROM ledger.fiscal_periods fp
   WHERE fp.tenant_id = c.tenant_id AND fp.period_kind = 'REGULAR'
     AND v_post_dt BETWEEN fp.start_date AND fp.end_date
   LIMIT 1;
  IF v_fp_id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: no fiscal period for reversal date %', v_post_dt USING ERRCODE = 'P0002';
  END IF;

  SELECT r.storno_je_id, r.storno_entry_no INTO v_rev_id, v_rev_no
    FROM ledger.reverse_journal_entry(
      c.tenant_id,
      p_journal_entry_id,
      v_fp_id,
      v_post_dt,
      c.actor_user_id,
      CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END
    ) r;
  RETURN jsonb_build_object(
    'original_journal_entry_id', p_journal_entry_id::text,
    'reversal_journal_entry_id', v_rev_id::text,
    'entry_no', v_rev_no,
    'posting_date', v_post_dt
  );
END;
$function$;

ALTER FUNCTION ledger.gw_journal_reverse(uuid,date) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_journal_reverse(uuid,date) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_journal_reverse(uuid,date) TO il_erp_tier3_post;

CREATE OR REPLACE FUNCTION ledger.gw_journal_get(p_journal_entry_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c       ledger.request_context;
  v_je    ledger.journal_entries%ROWTYPE;
  v_lines jsonb;
BEGIN
  PERFORM ledger.l6_guard('ledger.read');
  c := ledger.l5_ctx();

  SELECT * INTO v_je FROM ledger.journal_entries je
   WHERE je.tenant_id = c.tenant_id AND je.id = p_journal_entry_id;
  IF v_je.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: journal entry %', p_journal_entry_id USING ERRCODE = 'P0002';
  END IF;

  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'id', jl.id::text, 'line_no', jl.line_no, 'account_id', jl.account_id::text,
           'side', jl.side, 'base_amount_agorot', jl.base_amount_agorot,
           'fx_currency_code', btrim(jl.fx_currency_code), 'fx_amount_minor', jl.fx_amount_minor,
           'line_memo', jl.line_memo
         ) ORDER BY jl.line_no), '[]'::jsonb)
    INTO v_lines
    FROM ledger.journal_lines jl
   WHERE jl.tenant_id = c.tenant_id AND jl.journal_entry_id = v_je.id;

  RETURN jsonb_build_object(
    'id', v_je.id::text,
    'entry_no', v_je.entry_no,
    'status', v_je.status,
    'sign_mode', v_je.sign_mode,
    'entry_mode', v_je.entry_mode,
    'entry_type_label', v_je.entry_type_label,
    'posting_date', v_je.posting_date,
    'doc_date', v_je.doc_date,
    'value_date', v_je.value_date,
    'description', v_je.description,
    'reverses_entry_id', v_je.reverses_entry_id::text,
    'lines', v_lines
  );
END;
$function$;

ALTER FUNCTION ledger.gw_journal_get(uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_journal_get(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_journal_get(uuid) TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

CREATE OR REPLACE FUNCTION ledger.gw_journal_list(
  p_status text DEFAULT NULL::text,
  p_from date DEFAULT NULL::date,
  p_to date DEFAULT NULL::date,
  p_limit integer DEFAULT 50
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c     ledger.request_context;
  v_lim integer := LEAST(GREATEST(COALESCE(p_limit, 50), 1), 200);
  v_arr jsonb;
BEGIN
  PERFORM ledger.l6_guard('ledger.read');
  c := ledger.l5_ctx();

  SELECT COALESCE(jsonb_agg(row_json), '[]'::jsonb) INTO v_arr
    FROM (
      SELECT jsonb_build_object(
               'id', je.id::text, 'entry_no', je.entry_no, 'status', je.status,
               'entry_mode', je.entry_mode, 'posting_date', je.posting_date,
               'description', je.description, 'reverses_entry_id', je.reverses_entry_id::text
             ) AS row_json
        FROM ledger.journal_entries je
       WHERE je.tenant_id = c.tenant_id
         AND (p_status IS NULL OR je.status = p_status)
         AND (p_from IS NULL OR je.posting_date >= p_from)
         AND (p_to IS NULL OR je.posting_date <= p_to)
       ORDER BY je.posting_date DESC, je.entry_no DESC NULLS LAST, je.id DESC
       LIMIT v_lim
    ) s;
  RETURN jsonb_build_object('items', v_arr, 'count', jsonb_array_length(v_arr));
END;
$function$;

ALTER FUNCTION ledger.gw_journal_list(text,date,date,integer) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_journal_list(text,date,date,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_journal_list(text,date,date,integer) TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- Reports: Trial Balance, General Ledger, AR/AP Aging, VAT Summary
-- All guarded by exports.read_reports + cpa_report_gate (via views + explicit)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_report_trial_balance(
  p_from date DEFAULT NULL::date,
  p_to date DEFAULT NULL::date,
  p_period_code text DEFAULT NULL::text
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c     ledger.request_context;
  v_arr jsonb;
BEGIN
  PERFORM ledger.l6_guard('exports.read_reports');
  c := ledger.l5_ctx();
  SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY r.period_from, r.period_code, r.row_no), '[]'::jsonb)
    INTO v_arr
    FROM ledger.v_trial_balance r
   WHERE r.tenant_id = c.tenant_id
     AND (p_from IS NULL OR r.period_from >= p_from)
     AND (p_to IS NULL OR r.period_to <= p_to)
     AND (p_period_code IS NULL OR r.period_code = p_period_code);
  RETURN jsonb_build_object('report_code', 'TRIAL_BALANCE', 'rows', v_arr, 'count', jsonb_array_length(v_arr));
END;
$function$;

ALTER FUNCTION ledger.gw_report_trial_balance(date,date,text) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_report_trial_balance(date,date,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_report_trial_balance(date,date,text) TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

CREATE OR REPLACE FUNCTION ledger.gw_report_general_ledger(
  p_account_id uuid DEFAULT NULL::uuid,
  p_from date DEFAULT NULL::date,
  p_to date DEFAULT NULL::date,
  p_limit integer DEFAULT 200
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c     ledger.request_context;
  v_lim integer := LEAST(GREATEST(COALESCE(p_limit, 200), 1), 1000);
  v_arr jsonb;
BEGIN
  PERFORM ledger.l6_guard('exports.read_reports');
  c := ledger.l5_ctx();
  SELECT COALESCE(jsonb_agg(row_json), '[]'::jsonb) INTO v_arr
    FROM (
      SELECT to_jsonb(r) AS row_json
        FROM ledger.v_account_ledger_report r
       WHERE r.tenant_id = c.tenant_id
         AND (p_account_id IS NULL OR r.account_id = p_account_id)
         AND (p_from IS NULL OR r.posting_date >= p_from)
         AND (p_to IS NULL OR r.posting_date <= p_to)
       ORDER BY r.period_from, r.account_no, r.row_no
       LIMIT v_lim
    ) s;
  RETURN jsonb_build_object('report_code', 'GENERAL_LEDGER', 'rows', v_arr, 'count', jsonb_array_length(v_arr));
END;
$function$;

ALTER FUNCTION ledger.gw_report_general_ledger(uuid,date,date,integer) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_report_general_ledger(uuid,date,date,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_report_general_ledger(uuid,date,date,integer) TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

CREATE OR REPLACE FUNCTION ledger.gw_report_ar_ap_aging(p_side text DEFAULT NULL::text)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c     ledger.request_context;
  v_arr jsonb;
BEGIN
  PERFORM ledger.l6_guard('exports.read_reports');
  c := ledger.l5_ctx();
  SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY r.ledger_side, r.account_no), '[]'::jsonb)
    INTO v_arr
    FROM ledger.v_ar_ap_aging r
   WHERE r.tenant_id = c.tenant_id
     AND (p_side IS NULL OR r.ledger_side = p_side);
  RETURN jsonb_build_object('report_code', 'AGING', 'rows', v_arr, 'count', jsonb_array_length(v_arr));
END;
$function$;

ALTER FUNCTION ledger.gw_report_ar_ap_aging(text) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_report_ar_ap_aging(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_report_ar_ap_aging(text) TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

CREATE OR REPLACE FUNCTION ledger.gw_report_vat_summary(
  p_period_code text DEFAULT NULL::text,
  p_from date DEFAULT NULL::date,
  p_to date DEFAULT NULL::date
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c     ledger.request_context;
  v_arr jsonb;
BEGIN
  PERFORM ledger.l6_guard('exports.read_reports');
  c := ledger.l5_ctx();
  SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY r.period_from, r.vat_report_period, r.row_no), '[]'::jsonb)
    INTO v_arr
    FROM ledger.v_pcn874_workpaper r
   WHERE r.tenant_id = c.tenant_id
     AND (p_period_code IS NULL OR r.vat_report_period = p_period_code)
     AND (p_from IS NULL OR r.period_from >= p_from)
     AND (p_to IS NULL OR r.period_to <= p_to);
  RETURN jsonb_build_object('report_code', 'VAT_SUMMARY', 'rows', v_arr, 'count', jsonb_array_length(v_arr));
END;
$function$;

ALTER FUNCTION ledger.gw_report_vat_summary(text,date,date) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_report_vat_summary(text,date,date) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_report_vat_summary(text,date,date) TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- Statutory Exports: Open Format 1.31, PCN874, Form 856, Form 6111
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_export_open_format_131(
  p_from date DEFAULT NULL::date,
  p_to date DEFAULT NULL::date
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c       ledger.request_context;
  v_rows  jsonb;
  v_runs  jsonb;
BEGIN
  PERFORM ledger.l6_guard('exports.open_format_131');
  c := ledger.l5_ctx();
  IF NOT ledger.cpa_report_gate(CURRENT_USER::text) THEN
    RETURN jsonb_build_object('export_type', 'OPEN_FORMAT_131', 'summary_rows', '[]'::jsonb, 'recorded_exports', '[]'::jsonb, 'count', 0);
  END IF;
  SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY r.period_from, r.row_no), '[]'::jsonb)
    INTO v_rows
    FROM ledger.v_open_format_doc_summary r
   WHERE r.tenant_id = c.tenant_id
     AND (p_from IS NULL OR r.period_from >= p_from)
     AND (p_to IS NULL OR r.period_to <= p_to);
  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'id', e.id::text, 'period_from', e.period_from, 'period_to', e.period_to,
           'registered_edition', e.registered_edition, 'record_counts', e.record_counts,
           'summary_totals', e.summary_totals, 'exported_at', e.exported_at
         ) ORDER BY e.exported_at DESC), '[]'::jsonb)
    INTO v_runs
    FROM ledger.statutory_exports e
   WHERE e.tenant_id = c.tenant_id AND e.export_type = 'OPEN_FORMAT_131'
     AND (p_from IS NULL OR e.period_from >= p_from)
     AND (p_to IS NULL OR e.period_to <= p_to);
  RETURN jsonb_build_object(
    'export_type', 'OPEN_FORMAT_131',
    'summary_rows', v_rows,
    'recorded_exports', v_runs,
    'count', jsonb_array_length(v_rows)
  );
END;
$function$;

ALTER FUNCTION ledger.gw_export_open_format_131(date,date) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_export_open_format_131(date,date) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_export_open_format_131(date,date) TO il_erp_tier3_post, il_erp_cpa_auditor;

CREATE OR REPLACE FUNCTION ledger.gw_export_pcn874(
  p_period_code text DEFAULT NULL::text,
  p_from date DEFAULT NULL::date,
  p_to date DEFAULT NULL::date
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c      ledger.request_context;
  v_rows jsonb;
  v_runs jsonb;
BEGIN
  PERFORM ledger.l6_guard('exports.read_reports');
  c := ledger.l5_ctx();
  IF NOT ledger.cpa_report_gate(CURRENT_USER::text) THEN
    RETURN jsonb_build_object('export_type', 'PCN874', 'workpaper_rows', '[]'::jsonb, 'recorded_exports', '[]'::jsonb, 'count', 0);
  END IF;
  SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY r.period_from, r.vat_report_period, r.row_no), '[]'::jsonb)
    INTO v_rows
    FROM ledger.v_pcn874_workpaper r
   WHERE r.tenant_id = c.tenant_id
     AND (p_period_code IS NULL OR r.vat_report_period = p_period_code)
     AND (p_from IS NULL OR r.period_from >= p_from)
     AND (p_to IS NULL OR r.period_to <= p_to);
  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'id', e.id::text, 'period_from', e.period_from, 'period_to', e.period_to,
           'record_counts', e.record_counts, 'summary_totals', e.summary_totals,
           'exported_at', e.exported_at
         ) ORDER BY e.exported_at DESC), '[]'::jsonb)
    INTO v_runs
    FROM ledger.statutory_exports e
   WHERE e.tenant_id = c.tenant_id AND e.export_type = 'PCN874'
     AND (p_from IS NULL OR e.period_from >= p_from)
     AND (p_to IS NULL OR e.period_to <= p_to);
  RETURN jsonb_build_object(
    'export_type', 'PCN874',
    'workpaper_rows', v_rows,
    'recorded_exports', v_runs,
    'count', jsonb_array_length(v_rows)
  );
END;
$function$;

ALTER FUNCTION ledger.gw_export_pcn874(text,date,date) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_export_pcn874(text,date,date) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_export_pcn874(text,date,date) TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

CREATE OR REPLACE FUNCTION ledger.gw_export_form_856(p_tax_year smallint DEFAULT NULL::smallint)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c      ledger.request_context;
  v_rows jsonb;
BEGIN
  PERFORM ledger.l6_guard('reports.form_856');
  c := ledger.l5_ctx();
  IF NOT ledger.cpa_report_gate(CURRENT_USER::text) THEN
    RETURN jsonb_build_object('export_type', 'FORM_856', 'rows', '[]'::jsonb, 'count', 0);
  END IF;
  SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY r.period_from, r.row_no), '[]'::jsonb)
    INTO v_rows
    FROM ledger.v_wht_856_summary r
   WHERE r.tenant_id = c.tenant_id
     AND (p_tax_year IS NULL OR EXTRACT(YEAR FROM r.period_from)::smallint = p_tax_year);
  RETURN jsonb_build_object('export_type', 'FORM_856', 'tax_year', p_tax_year, 'rows', v_rows, 'count', jsonb_array_length(v_rows));
END;
$function$;

ALTER FUNCTION ledger.gw_export_form_856(smallint) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_export_form_856(smallint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_export_form_856(smallint) TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

CREATE OR REPLACE FUNCTION ledger.gw_export_form_6111(
  p_from date DEFAULT NULL::date,
  p_to date DEFAULT NULL::date
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c      ledger.request_context;
  v_rows jsonb;
BEGIN
  PERFORM ledger.l6_guard('reports.form_6111');
  c := ledger.l5_ctx();
  IF NOT ledger.cpa_report_gate(CURRENT_USER::text) THEN
    RETURN jsonb_build_object('export_type', 'FORM_6111', 'rows', '[]'::jsonb, 'count', 0);
  END IF;
  SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY r.period_from, r.row_no), '[]'::jsonb)
    INTO v_rows
    FROM ledger.v_form_6111_report r
   WHERE r.tenant_id = c.tenant_id
     AND (p_from IS NULL OR r.period_from >= p_from)
     AND (p_to IS NULL OR r.period_to <= p_to);
  RETURN jsonb_build_object('export_type', 'FORM_6111', 'rows', v_rows, 'count', jsonb_array_length(v_rows));
END;
$function$;

ALTER FUNCTION ledger.gw_export_form_6111(date,date) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_export_form_6111(date,date) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_export_form_6111(date,date) TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;
