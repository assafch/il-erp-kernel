-- ============================================================================
-- 1033 — WP-05: Document Gateway Payload Extensions, Line Links & Stock VAT Fix
--
-- Extends the Layer 5 document gateway (`gw_doc_create_draft`, `gw_doc_upsert_line`,
-- `gw_doc_get`) and adds N:M document line-link endpoints (`gw_doc_add_line_link`,
-- `gw_doc_list_line_links`):
--
--   1. Header statutory & operational fields on `gw_doc_create_draft`:
--      * `original_document_id`, `credit_reason`, `credit_return_evidence_ref` (C-01)
--      * `is_financial_credit` (header default applied to inline credit lines)
--      * `tax_point_date`, `tax_point_override_reason` (C-24 14-day timing)
--      * `customs_declaration_no` / alias `declaration_number` (C-20 PCN874 import VAT)
--      * `supplier_allocation_number_full` / alias `allocation_number` (C-18 input allocation)
--      * `payment_term_id`, `payment_terms_days` (computes `due_date` if omitted), `due_date`
--      * `shipping_address_id`, `incoterms`, `dispatch_timestamp` (C-12)
--
--   2. Line operational & statutory fields on `gw_doc_create_draft` & `gw_doc_upsert_line`:
--      * `import_case_id` (GRN 600 -> import case)
--      * `gl_account_override_id` (alias `line_account_id`), `gl_account_override_token_id`
--      * `item_family_code`
--      * `is_financial_credit_only` (alias `is_financial_credit`)
--      * `original_unit_cost_micros` (purchase return original cost, added to `document_lines`)
--      * Optional inline `source_document_line_id` + `linked_qty_scaled4` writing `document_line_links`
--
--   3. Stock-document VAT-rule conflict fix (`doc_type >= '800'`):
--      * `trg_dl_vat_rule_by_doc_type` requires `vat_rule_id IS NULL AND line_vat_agorot = 0`
--        for stock documents (`800`..`910`). Both `gw_doc_create_draft` and `gw_doc_upsert_line`
--        now allow `vat_rule_id = NULL` (setting `vat_rate_bps_snapshot = 0, line_vat_agorot = 0`)
--        when `doc_type >= '800'`, while still requiring `vat_rule_id` for `doc_type < '800'`.
--
--   4. Dedicated N:M `document_line_links` gateway functions (C-23 single-stock-move integrity):
--      * `ledger.gw_doc_add_line_link(uuid, jsonb)`
--      * `ledger.gw_doc_list_line_links(uuid)`
--
-- Security & Compliance Invariants:
--   * All functions are `SECURITY DEFINER`, owned by `il_erp_guard`, pinned `search_path`,
--     `REVOKE ALL FROM PUBLIC`, granted only to the intended tier roles.
--   * All L6 guards (`ledger.l6_guard`) and tier checks (`ledger._l5_require_tier`) preserved.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ----------------------------------------------------------------------------
-- 0. Optional original unit cost on document_lines (purchase returns 610/710)
-- ----------------------------------------------------------------------------
ALTER TABLE ledger.document_lines
  ADD COLUMN IF NOT EXISTS original_unit_cost_micros BIGINT
    CHECK (original_unit_cost_micros IS NULL OR original_unit_cost_micros >= 0);

-- ----------------------------------------------------------------------------
-- 1. Extended ledger.gw_doc_create_draft(jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_doc_create_draft(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                 ledger.request_context;
  v_doc_type        char(3);
  v_is_stock_doc    boolean;
  v_doc_date        date;
  v_post_date       date;
  v_val_date        date;
  v_due_date        date;
  v_payment_term_id uuid;
  v_terms_days      integer;
  v_pt              ledger.payment_terms%ROWTYPE;
  v_series_id       uuid;
  v_vat_fp_id       uuid;
  v_doc_id          uuid;
  v_hdr_fin_credit  boolean;
  v_decl_no         text;
  v_alloc_no        text;
  v_line            jsonb;
  v_line_no         integer := 0;
  v_line_id         uuid;
  v_qty             bigint;
  v_unit_micros     bigint;
  v_disc            bigint;
  v_line_net        bigint;
  v_vat_rule_id     uuid;
  v_bps             integer;
  v_line_vat        bigint;
  v_gl_override_id  uuid;
  v_fin_credit_only boolean;
  v_orig_cost       bigint;
  v_src_line_id     uuid;
  v_src_doc_id      uuid;
  v_link_kind       text;
  v_linked_qty      bigint;
  v_linked_amt      bigint;
  v_doc_row         ledger.documents%ROWTYPE;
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
  v_is_stock_doc := (btrim(v_doc_type) >= '800');
  v_doc_date := (p_payload ->> 'doc_date')::date;
  v_post_date := COALESCE(NULLIF(p_payload ->> 'posting_date', '')::date, v_doc_date);
  v_val_date := COALESCE(NULLIF(p_payload ->> 'value_date', '')::date, v_doc_date);

  v_payment_term_id := NULLIF(p_payload ->> 'payment_term_id', '')::uuid;
  v_terms_days := NULLIF(p_payload ->> 'payment_terms_days', '')::integer;
  v_due_date := NULLIF(p_payload ->> 'due_date', '')::date;

  IF v_due_date IS NULL AND v_terms_days IS NOT NULL THEN
    IF v_terms_days < 0 OR v_terms_days > 3650 THEN
      RAISE EXCEPTION 'INVALID_PAYMENT_TERMS_DAYS: payment_terms_days must be between 0 and 3650'
        USING ERRCODE = 'L5400';
    END IF;
    v_due_date := v_doc_date + v_terms_days;
  ELSIF v_due_date IS NULL AND v_payment_term_id IS NOT NULL THEN
    SELECT * INTO v_pt
      FROM ledger.payment_terms pt
     WHERE pt.tenant_id = c.tenant_id AND pt.id = v_payment_term_id;
    IF v_pt.id IS NOT NULL THEN
      IF v_pt.basis = 'IMMEDIATE' THEN
        v_due_date := v_doc_date;
      ELSIF v_pt.basis = 'NET_DAYS' THEN
        v_due_date := v_doc_date + v_pt.days_offset;
      ELSIF v_pt.basis = 'EOM_PLUS_DAYS' THEN
        v_due_date := ((date_trunc('month', v_doc_date) + interval '1 month - 1 day')::date
                       + make_interval(months => v_pt.months_offset, days => v_pt.days_offset))::date;
      END IF;
    END IF;
  END IF;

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

  v_decl_no := COALESCE(
    NULLIF(p_payload ->> 'customs_declaration_no', ''),
    NULLIF(p_payload ->> 'declaration_number', '')
  );
  v_alloc_no := COALESCE(
    NULLIF(p_payload ->> 'supplier_allocation_number_full', ''),
    NULLIF(p_payload ->> 'allocation_number', '')
  );
  v_hdr_fin_credit := COALESCE(
    (p_payload ->> 'is_financial_credit')::boolean,
    (p_payload ->> 'is_financial_credit_only')::boolean
  );

  INSERT INTO ledger.documents (
    tenant_id, doc_type, series_id, branch_id, status,
    customer_id, supplier_id, supplier_doc_no,
    shipping_address_id, payment_term_id, incoterms,
    original_document_id, credit_reason, credit_return_evidence_ref,
    tax_point_date, tax_point_override_reason,
    customs_declaration_no, supplier_allocation_number_full,
    doc_date, posting_date, value_date, due_date, vat_period_id,
    dispatch_timestamp, currency_code, fx_rate_micros,
    doc_discount_agorot, notes, source_system, external_ref,
    created_by, created_via_api_key_id
  )
  VALUES (
    c.tenant_id, v_doc_type, v_series_id, NULLIF(p_payload ->> 'branch_id', '')::uuid, 'DRAFT',
    NULLIF(p_payload ->> 'customer_id', '')::uuid, NULLIF(p_payload ->> 'supplier_id', '')::uuid,
    NULLIF(p_payload ->> 'supplier_doc_no', ''),
    NULLIF(p_payload ->> 'shipping_address_id', '')::uuid,
    v_payment_term_id,
    NULLIF(p_payload ->> 'incoterms', ''),
    NULLIF(p_payload ->> 'original_document_id', '')::uuid,
    NULLIF(p_payload ->> 'credit_reason', ''),
    NULLIF(p_payload ->> 'credit_return_evidence_ref', ''),
    NULLIF(p_payload ->> 'tax_point_date', '')::date,
    NULLIF(p_payload ->> 'tax_point_override_reason', ''),
    v_decl_no,
    v_alloc_no,
    v_doc_date, v_post_date, v_val_date, v_due_date, v_vat_fp_id,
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
      v_vat_rule_id := NULLIF(v_line ->> 'vat_rule_id', '')::uuid;

      IF v_is_stock_doc THEN
        IF v_vat_rule_id IS NOT NULL THEN
          RAISE EXCEPTION 'STOCK_DOCUMENT_LINE_HAS_VAT: doc_type % lines carry no VAT rule and no VAT', btrim(v_doc_type)
            USING ERRCODE = '23514';
        END IF;
        v_bps := 0;
        v_line_net := ledger.round_half_up_div((v_qty::numeric * v_unit_micros::numeric), 100000000::numeric) - v_disc;
        v_line_vat := 0;
      ELSE
        IF v_vat_rule_id IS NULL THEN
          RAISE EXCEPTION 'DOCUMENT_LINE_VAT_RULE_REQUIRED: doc_type % line needs vat_rule_id', btrim(v_doc_type)
            USING ERRCODE = '23502';
        END IF;
        SELECT vr.statutory_rate_bps INTO v_bps
          FROM ledger.vat_rules vr
         WHERE vr.tenant_id = c.tenant_id AND vr.id = v_vat_rule_id;
        IF v_bps IS NULL THEN
          RAISE EXCEPTION 'NOT_FOUND: vat_rule %', v_vat_rule_id USING ERRCODE = 'P0002';
        END IF;
        -- Kernel calculates line net and VAT exclusively in integer agorot
        v_line_net := ledger.round_half_up_div((v_qty::numeric * v_unit_micros::numeric), 100000000::numeric) - v_disc;
        v_line_vat := ledger.round_half_up_div((v_line_net::numeric * v_bps::numeric), 10000::numeric);
      END IF;

      v_gl_override_id := COALESCE(
        NULLIF(v_line ->> 'gl_account_override_id', '')::uuid,
        NULLIF(v_line ->> 'line_account_id', '')::uuid
      );
      v_fin_credit_only := COALESCE(
        (v_line ->> 'is_financial_credit_only')::boolean,
        (v_line ->> 'is_financial_credit')::boolean,
        v_hdr_fin_credit,
        false
      );
      v_orig_cost := NULLIF(v_line ->> 'original_unit_cost_micros', '')::bigint;

      INSERT INTO ledger.document_lines (
        tenant_id, document_id, line_no, transaction_type, item_id, item_family_code, description,
        trans_uom_desc, quantity_scaled4, unit_price_ex_vat_micros,
        line_discount_agorot, line_total_ex_vat_agorot,
        vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot,
        gl_account_override_id, gl_account_override_token_id,
        import_case_id, warehouse_id, to_warehouse_id, lot_id,
        is_financial_credit_only, original_unit_cost_micros
      )
      VALUES (
        c.tenant_id, v_doc_id, v_line_no,
        COALESCE(NULLIF(v_line ->> 'transaction_type', ''), '2')::char(1),
        NULLIF(v_line ->> 'item_id', '')::uuid,
        NULLIF(v_line ->> 'item_family_code', ''),
        v_line ->> 'description',
        COALESCE(NULLIF(v_line ->> 'trans_uom_desc', ''), 'יחידה'),
        v_qty, v_unit_micros, v_disc, v_line_net,
        v_vat_rule_id, v_bps, v_line_vat,
        v_gl_override_id,
        NULLIF(v_line ->> 'gl_account_override_token_id', '')::uuid,
        NULLIF(v_line ->> 'import_case_id', '')::uuid,
        NULLIF(v_line ->> 'warehouse_id', '')::uuid,
        NULLIF(v_line ->> 'to_warehouse_id', '')::uuid,
        NULLIF(v_line ->> 'lot_id', '')::uuid,
        v_fin_credit_only,
        v_orig_cost
      )
      RETURNING id INTO v_line_id;

      v_src_line_id := COALESCE(
        NULLIF(v_line ->> 'source_document_line_id', '')::uuid,
        NULLIF(v_line ->> 'source_line_id', '')::uuid
      );
      IF v_src_line_id IS NOT NULL THEN
        SELECT dl.document_id INTO v_src_doc_id
          FROM ledger.document_lines dl
         WHERE dl.tenant_id = c.tenant_id AND dl.id = v_src_line_id;
        IF v_src_doc_id IS NULL THEN
          RAISE EXCEPTION 'NOT_FOUND: source_document_line %', v_src_line_id USING ERRCODE = 'P0002';
        END IF;
        v_link_kind := COALESCE(
          NULLIF(v_line ->> 'link_kind', ''),
          CASE
            WHEN btrim(v_doc_type) IN ('330', '331', '710') THEN 'CREDIT_AGAINST'
            WHEN btrim(v_doc_type) IN ('210', '610') THEN 'RETURN_AGAINST'
            ELSE 'FULFILLMENT'
          END
        );
        v_linked_qty := NULLIF(v_line ->> 'linked_qty_scaled4', '')::bigint;
        v_linked_amt := NULLIF(v_line ->> 'linked_amount_agorot', '')::bigint;
        IF v_linked_qty IS NULL AND v_linked_amt IS NULL THEN
          v_linked_qty := abs(v_qty);
        END IF;
        INSERT INTO ledger.document_line_links (
          tenant_id, source_doc_id, source_line_id, target_doc_id, target_line_id,
          link_kind, is_primary_base_doc, linked_qty_scaled4, linked_amount_agorot
        )
        VALUES (
          c.tenant_id, v_src_doc_id, v_src_line_id, v_doc_id, v_line_id,
          v_link_kind, COALESCE((v_line ->> 'is_primary_base_doc')::boolean, false),
          v_linked_qty, v_linked_amt
        );
      END IF;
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
    'due_date', v_doc_row.due_date,
    'tax_point_date', v_doc_row.tax_point_date,
    'original_document_id', v_doc_row.original_document_id::text,
    'credit_reason', v_doc_row.credit_reason,
    'customs_declaration_no', v_doc_row.customs_declaration_no,
    'supplier_allocation_number_full', v_doc_row.supplier_allocation_number_full,
    'shipping_address_id', v_doc_row.shipping_address_id::text,
    'payment_term_id', v_doc_row.payment_term_id::text,
    'dispatch_timestamp', v_doc_row.dispatch_timestamp,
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

-- ----------------------------------------------------------------------------
-- 2. Extended ledger.gw_doc_upsert_line(uuid, jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_doc_upsert_line(p_document_id uuid, p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                 ledger.request_context;
  v_doc             ledger.documents%ROWTYPE;
  v_is_stock_doc    boolean;
  v_line_id         uuid;
  v_line_no         integer;
  v_qty             bigint;
  v_unit_micros     bigint;
  v_disc            bigint;
  v_line_net        bigint;
  v_vat_rule_id     uuid;
  v_bps             integer;
  v_line_vat        bigint;
  v_gl_override_id  uuid;
  v_fin_credit_only boolean;
  v_orig_cost       bigint;
  v_src_line_id     uuid;
  v_src_doc_id      uuid;
  v_link_kind       text;
  v_linked_qty      bigint;
  v_linked_amt      bigint;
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

  v_is_stock_doc := (btrim(v_doc.doc_type) >= '800');
  v_qty := (p_payload ->> 'quantity_scaled4')::bigint;
  v_unit_micros := (p_payload ->> 'unit_price_ex_vat_micros')::bigint;
  v_disc := COALESCE(NULLIF(p_payload ->> 'line_discount_agorot', '')::bigint, 0);
  v_vat_rule_id := NULLIF(p_payload ->> 'vat_rule_id', '')::uuid;

  IF v_is_stock_doc THEN
    IF v_vat_rule_id IS NOT NULL THEN
      RAISE EXCEPTION 'STOCK_DOCUMENT_LINE_HAS_VAT: doc_type % lines carry no VAT rule and no VAT', btrim(v_doc.doc_type)
        USING ERRCODE = '23514';
    END IF;
    v_bps := 0;
    v_line_net := ledger.round_half_up_div((v_qty::numeric * v_unit_micros::numeric), 100000000::numeric) - v_disc;
    v_line_vat := 0;
  ELSE
    IF v_vat_rule_id IS NULL THEN
      RAISE EXCEPTION 'DOCUMENT_LINE_VAT_RULE_REQUIRED: doc_type % line needs vat_rule_id', btrim(v_doc.doc_type)
        USING ERRCODE = '23502';
    END IF;
    SELECT vr.statutory_rate_bps INTO v_bps
      FROM ledger.vat_rules vr WHERE vr.tenant_id = c.tenant_id AND vr.id = v_vat_rule_id;
    IF v_bps IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: vat_rule %', v_vat_rule_id USING ERRCODE = 'P0002';
    END IF;
    v_line_net := ledger.round_half_up_div((v_qty::numeric * v_unit_micros::numeric), 100000000::numeric) - v_disc;
    v_line_vat := ledger.round_half_up_div((v_line_net::numeric * v_bps::numeric), 10000::numeric);
  END IF;

  v_gl_override_id := COALESCE(
    NULLIF(p_payload ->> 'gl_account_override_id', '')::uuid,
    NULLIF(p_payload ->> 'line_account_id', '')::uuid
  );
  v_fin_credit_only := COALESCE(
    (p_payload ->> 'is_financial_credit_only')::boolean,
    (p_payload ->> 'is_financial_credit')::boolean
  );
  v_orig_cost := NULLIF(p_payload ->> 'original_unit_cost_micros', '')::bigint;

  v_line_id := NULLIF(p_payload ->> 'line_id', '')::uuid;
  IF v_line_id IS NOT NULL THEN
    UPDATE ledger.document_lines
       SET transaction_type = COALESCE(NULLIF(p_payload ->> 'transaction_type', '')::char(1), transaction_type),
           item_id = COALESCE(NULLIF(p_payload ->> 'item_id', '')::uuid, item_id),
           item_family_code = COALESCE(NULLIF(p_payload ->> 'item_family_code', ''), item_family_code),
           description = p_payload ->> 'description',
           trans_uom_desc = COALESCE(NULLIF(p_payload ->> 'trans_uom_desc', ''), trans_uom_desc),
           quantity_scaled4 = v_qty,
           unit_price_ex_vat_micros = v_unit_micros,
           line_discount_agorot = v_disc,
           line_total_ex_vat_agorot = v_line_net,
           vat_rule_id = v_vat_rule_id,
           vat_rate_bps_snapshot = v_bps,
           line_vat_agorot = v_line_vat,
           gl_account_override_id = COALESCE(v_gl_override_id, gl_account_override_id),
           gl_account_override_token_id = COALESCE(NULLIF(p_payload ->> 'gl_account_override_token_id', '')::uuid, gl_account_override_token_id),
           import_case_id = COALESCE(NULLIF(p_payload ->> 'import_case_id', '')::uuid, import_case_id),
           warehouse_id = COALESCE(NULLIF(p_payload ->> 'warehouse_id', '')::uuid, warehouse_id),
           to_warehouse_id = COALESCE(NULLIF(p_payload ->> 'to_warehouse_id', '')::uuid, to_warehouse_id),
           lot_id = COALESCE(NULLIF(p_payload ->> 'lot_id', '')::uuid, lot_id),
           is_financial_credit_only = COALESCE(v_fin_credit_only, is_financial_credit_only),
           original_unit_cost_micros = COALESCE(v_orig_cost, original_unit_cost_micros)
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
      tenant_id, document_id, line_no, transaction_type, item_id, item_family_code, description,
      trans_uom_desc, quantity_scaled4, unit_price_ex_vat_micros,
      line_discount_agorot, line_total_ex_vat_agorot,
      vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot,
      gl_account_override_id, gl_account_override_token_id,
      import_case_id, warehouse_id, to_warehouse_id, lot_id,
      is_financial_credit_only, original_unit_cost_micros
    )
    VALUES (
      c.tenant_id, p_document_id, v_line_no,
      COALESCE(NULLIF(p_payload ->> 'transaction_type', ''), '2')::char(1),
      NULLIF(p_payload ->> 'item_id', '')::uuid,
      NULLIF(p_payload ->> 'item_family_code', ''),
      p_payload ->> 'description',
      COALESCE(NULLIF(p_payload ->> 'trans_uom_desc', ''), 'יחידה'),
      v_qty, v_unit_micros, v_disc, v_line_net,
      v_vat_rule_id, v_bps, v_line_vat,
      v_gl_override_id,
      NULLIF(p_payload ->> 'gl_account_override_token_id', '')::uuid,
      NULLIF(p_payload ->> 'import_case_id', '')::uuid,
      NULLIF(p_payload ->> 'warehouse_id', '')::uuid,
      NULLIF(p_payload ->> 'to_warehouse_id', '')::uuid,
      NULLIF(p_payload ->> 'lot_id', '')::uuid,
      COALESCE(v_fin_credit_only, false),
      v_orig_cost
    )
    RETURNING id INTO v_line_id;
  END IF;

  v_src_line_id := COALESCE(
    NULLIF(p_payload ->> 'source_document_line_id', '')::uuid,
    NULLIF(p_payload ->> 'source_line_id', '')::uuid
  );
  IF v_src_line_id IS NOT NULL THEN
    SELECT dl.document_id INTO v_src_doc_id
      FROM ledger.document_lines dl
     WHERE dl.tenant_id = c.tenant_id AND dl.id = v_src_line_id;
    IF v_src_doc_id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: source_document_line %', v_src_line_id USING ERRCODE = 'P0002';
    END IF;
    v_link_kind := COALESCE(
      NULLIF(p_payload ->> 'link_kind', ''),
      CASE
        WHEN btrim(v_doc.doc_type) IN ('330', '331', '710') THEN 'CREDIT_AGAINST'
        WHEN btrim(v_doc.doc_type) IN ('210', '610') THEN 'RETURN_AGAINST'
        ELSE 'FULFILLMENT'
      END
    );
    v_linked_qty := NULLIF(p_payload ->> 'linked_qty_scaled4', '')::bigint;
    v_linked_amt := NULLIF(p_payload ->> 'linked_amount_agorot', '')::bigint;
    IF v_linked_qty IS NULL AND v_linked_amt IS NULL THEN
      v_linked_qty := abs(v_qty);
    END IF;
    INSERT INTO ledger.document_line_links (
      tenant_id, source_doc_id, source_line_id, target_doc_id, target_line_id,
      link_kind, is_primary_base_doc, linked_qty_scaled4, linked_amount_agorot
    )
    VALUES (
      c.tenant_id, v_src_doc_id, v_src_line_id, p_document_id, v_line_id,
      v_link_kind, COALESCE((p_payload ->> 'is_primary_base_doc')::boolean, false),
      v_linked_qty, v_linked_amt
    );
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

ALTER FUNCTION ledger.gw_doc_upsert_line(uuid, jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_doc_upsert_line(uuid, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_doc_upsert_line(uuid, jsonb) TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 3. Extended ledger.gw_doc_get(uuid) — exposes newly persisted fields
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_doc_get(p_document_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c       ledger.request_context;
  v_doc   ledger.documents%ROWTYPE;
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
           'id', l.id::text,
           'line_no', l.line_no,
           'item_id', l.item_id::text,
           'item_family_code', l.item_family_code,
           'description', l.description,
           'quantity_scaled4', l.quantity_scaled4,
           'unit_price_ex_vat_micros', l.unit_price_ex_vat_micros,
           'line_discount_agorot', l.line_discount_agorot,
           'line_total_ex_vat_agorot', l.line_total_ex_vat_agorot,
           'vat_rule_id', l.vat_rule_id::text,
           'vat_rate_bps_snapshot', l.vat_rate_bps_snapshot,
           'line_vat_agorot', l.line_vat_agorot,
           'gl_account_override_id', l.gl_account_override_id::text,
           'import_case_id', l.import_case_id::text,
           'warehouse_id', l.warehouse_id::text,
           'to_warehouse_id', l.to_warehouse_id::text,
           'lot_id', l.lot_id::text,
           'is_financial_credit_only', l.is_financial_credit_only,
           'original_unit_cost_micros', l.original_unit_cost_micros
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
    'shipping_address_id', v_doc.shipping_address_id::text,
    'payment_term_id', v_doc.payment_term_id::text,
    'incoterms', v_doc.incoterms,
    'original_document_id', v_doc.original_document_id::text,
    'credit_reason', v_doc.credit_reason,
    'credit_return_evidence_ref', v_doc.credit_return_evidence_ref,
    'tax_point_date', v_doc.tax_point_date,
    'tax_point_override_reason', v_doc.tax_point_override_reason,
    'customs_declaration_no', v_doc.customs_declaration_no,
    'supplier_allocation_number_full', v_doc.supplier_allocation_number_full,
    'doc_date', v_doc.doc_date,
    'posting_date', v_doc.posting_date,
    'value_date', v_doc.value_date,
    'due_date', v_doc.due_date,
    'dispatch_timestamp', v_doc.dispatch_timestamp,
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

-- ----------------------------------------------------------------------------
-- 4. Dedicated N:M document line link functions: add & list
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_doc_add_line_link(p_document_id uuid, p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                ledger.request_context;
  v_doc            ledger.documents%ROWTYPE;
  v_src_doc_id     uuid;
  v_src_line_id    uuid;
  v_src_line_doc   uuid;
  v_tgt_line_id    uuid;
  v_link_kind      text;
  v_is_primary     boolean;
  v_linked_qty     bigint;
  v_linked_amt     bigint;
  v_override_tok   uuid;
  v_row            ledger.document_line_links%ROWTYPE;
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

  v_src_line_id := COALESCE(
    NULLIF(p_payload ->> 'source_line_id', '')::uuid,
    NULLIF(p_payload ->> 'source_document_line_id', '')::uuid
  );
  v_src_doc_id := NULLIF(p_payload ->> 'source_doc_id', '')::uuid;

  IF v_src_line_id IS NOT NULL THEN
    SELECT dl.document_id INTO v_src_line_doc
      FROM ledger.document_lines dl
     WHERE dl.tenant_id = c.tenant_id AND dl.id = v_src_line_id;
    IF v_src_line_doc IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: source_line %', v_src_line_id USING ERRCODE = 'P0002';
    END IF;
    IF v_src_doc_id IS NULL THEN
      v_src_doc_id := v_src_line_doc;
    ELSIF v_src_doc_id <> v_src_line_doc THEN
      RAISE EXCEPTION 'SOURCE_LINE_DOC_MISMATCH: source_line % does not belong to source_doc %', v_src_line_id, v_src_doc_id
        USING ERRCODE = 'L5400';
    END IF;
  END IF;

  IF v_src_doc_id IS NULL THEN
    RAISE EXCEPTION 'SOURCE_DOC_REQUIRED: either source_doc_id or source_line_id must be provided'
      USING ERRCODE = 'L5400';
  END IF;

  IF NOT EXISTS (SELECT 1 FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = v_src_doc_id) THEN
    RAISE EXCEPTION 'NOT_FOUND: source_doc %', v_src_doc_id USING ERRCODE = 'P0002';
  END IF;

  IF v_src_doc_id = p_document_id THEN
    RAISE EXCEPTION 'SELF_LINK_FORBIDDEN: source_doc_id cannot equal target_doc_id'
      USING ERRCODE = 'L5400';
  END IF;

  v_tgt_line_id := NULLIF(p_payload ->> 'target_line_id', '')::uuid;
  IF v_tgt_line_id IS NOT NULL THEN
    IF NOT EXISTS (
      SELECT 1 FROM ledger.document_lines dl
       WHERE dl.tenant_id = c.tenant_id AND dl.document_id = p_document_id AND dl.id = v_tgt_line_id
    ) THEN
      RAISE EXCEPTION 'NOT_FOUND: target_line % on document %', v_tgt_line_id, p_document_id USING ERRCODE = 'P0002';
    END IF;
  END IF;

  v_link_kind := NULLIF(p_payload ->> 'link_kind', '');
  IF v_link_kind IS NULL THEN
    v_link_kind := CASE
      WHEN btrim(v_doc.doc_type) IN ('330', '331', '710') THEN 'CREDIT_AGAINST'
      WHEN btrim(v_doc.doc_type) IN ('210', '610') THEN 'RETURN_AGAINST'
      ELSE 'FULFILLMENT'
    END;
  END IF;

  v_is_primary := COALESCE((p_payload ->> 'is_primary_base_doc')::boolean, false);
  v_linked_qty := NULLIF(p_payload ->> 'linked_qty_scaled4', '')::bigint;
  v_linked_amt := NULLIF(p_payload ->> 'linked_amount_agorot', '')::bigint;
  v_override_tok := NULLIF(p_payload ->> 'override_approval_token_id', '')::uuid;

  IF v_linked_qty IS NULL AND v_linked_amt IS NULL THEN
    RAISE EXCEPTION 'LINK_QUANTITY_OR_AMOUNT_REQUIRED: provide linked_qty_scaled4 or linked_amount_agorot'
      USING ERRCODE = 'L5400';
  END IF;

  INSERT INTO ledger.document_line_links (
    tenant_id, source_doc_id, source_line_id, target_doc_id, target_line_id,
    link_kind, is_primary_base_doc, linked_qty_scaled4, linked_amount_agorot,
    override_approval_token_id
  )
  VALUES (
    c.tenant_id, v_src_doc_id, v_src_line_id, p_document_id, v_tgt_line_id,
    v_link_kind, v_is_primary, v_linked_qty, v_linked_amt,
    v_override_tok
  )
  RETURNING * INTO v_row;

  RETURN jsonb_build_object(
    'id', v_row.id::text,
    'source_doc_id', v_row.source_doc_id::text,
    'source_line_id', v_row.source_line_id::text,
    'target_doc_id', v_row.target_doc_id::text,
    'target_line_id', v_row.target_line_id::text,
    'link_kind', v_row.link_kind,
    'is_primary_base_doc', v_row.is_primary_base_doc,
    'linked_qty_scaled4', v_row.linked_qty_scaled4,
    'linked_amount_agorot', v_row.linked_amount_agorot,
    'override_approval_token_id', v_row.override_approval_token_id::text
  );
END;
$function$;

ALTER FUNCTION ledger.gw_doc_add_line_link(uuid, jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_doc_add_line_link(uuid, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_doc_add_line_link(uuid, jsonb) TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

CREATE OR REPLACE FUNCTION ledger.gw_doc_list_line_links(p_document_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c          ledger.request_context;
  v_incoming jsonb;
  v_outgoing jsonb;
  v_all      jsonb;
BEGIN
  PERFORM ledger.l6_guard('docs.read',
    (SELECT l6g_d.branch_id FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id),
    NULL,
    (SELECT l6g_d.doc_type::text FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id),
    NULL,
    (SELECT COALESCE(l6g_d.customer_id, l6g_d.supplier_id) FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id));
  c := ledger.l5_ctx();

  IF NOT EXISTS (SELECT 1 FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = p_document_id) THEN
    RAISE EXCEPTION 'NOT_FOUND: document %', p_document_id USING ERRCODE = 'P0002';
  END IF;

  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'id', k.id::text,
           'source_doc_id', k.source_doc_id::text,
           'source_line_id', k.source_line_id::text,
           'target_doc_id', k.target_doc_id::text,
           'target_line_id', k.target_line_id::text,
           'link_kind', k.link_kind,
           'is_primary_base_doc', k.is_primary_base_doc,
           'linked_qty_scaled4', k.linked_qty_scaled4,
           'linked_amount_agorot', k.linked_amount_agorot,
           'override_approval_token_id', k.override_approval_token_id::text
         ) ORDER BY k.id), '[]'::jsonb)
    INTO v_incoming
    FROM ledger.document_line_links k
   WHERE k.tenant_id = c.tenant_id AND k.target_doc_id = p_document_id;

  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'id', k.id::text,
           'source_doc_id', k.source_doc_id::text,
           'source_line_id', k.source_line_id::text,
           'target_doc_id', k.target_doc_id::text,
           'target_line_id', k.target_line_id::text,
           'link_kind', k.link_kind,
           'is_primary_base_doc', k.is_primary_base_doc,
           'linked_qty_scaled4', k.linked_qty_scaled4,
           'linked_amount_agorot', k.linked_amount_agorot,
           'override_approval_token_id', k.override_approval_token_id::text
         ) ORDER BY k.id), '[]'::jsonb)
    INTO v_outgoing
    FROM ledger.document_line_links k
   WHERE k.tenant_id = c.tenant_id AND k.source_doc_id = p_document_id;

  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'id', k.id::text,
           'source_doc_id', k.source_doc_id::text,
           'source_line_id', k.source_line_id::text,
           'target_doc_id', k.target_doc_id::text,
           'target_line_id', k.target_line_id::text,
           'link_kind', k.link_kind,
           'is_primary_base_doc', k.is_primary_base_doc,
           'linked_qty_scaled4', k.linked_qty_scaled4,
           'linked_amount_agorot', k.linked_amount_agorot,
           'override_approval_token_id', k.override_approval_token_id::text
         ) ORDER BY k.id), '[]'::jsonb)
    INTO v_all
    FROM ledger.document_line_links k
   WHERE k.tenant_id = c.tenant_id AND (k.target_doc_id = p_document_id OR k.source_doc_id = p_document_id);

  RETURN jsonb_build_object(
    'document_id', p_document_id::text,
    'incoming_links', v_incoming,
    'outgoing_links', v_outgoing,
    'links', v_all
  );
END;
$function$;

ALTER FUNCTION ledger.gw_doc_list_line_links(uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_doc_list_line_links(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_doc_list_line_links(uuid) TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;
