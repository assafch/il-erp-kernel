-- ============================================================================
-- 0880 — BH-104: a console approval path for four token-gated postings.
--
-- Defect. Four kernel actions consume an approval token, but no function wrote an approval preview for their action
-- type. ledger.mint_approval_token mints a token only from a preview, and tg_l5_approval_token_insert_gate refuses every
-- other token insert from the gateway login. So no client path (REST, MCP, console, SQL on the client roles) could run:
--   SHAAM_DECISION       the allocation decision after a refusal (DECISION_CANCEL / _CONTINUE / _FURTHER_OBJECTION;
--                        ledger.record_shaam_outcome -> _r2_record_shaam_outcome_core)              C-17, C-15
--   POST_PERIODIC_CLOSE  ledger.post_periodic_closing_inventory: the year-end inventory entry of a PERIODIC tenant   C-23
--   POST_STOCK_COUNT     ledger.post_stock_count: the yearly stock count                                          C-23
--   POST_IMPORT_VAT      ledger.post_import_vat_declaration: the import VAT of a customs declaration               C-23
--
-- Fix (the pattern of 0440 preview_pack_action and 0611 reopen_period_approval_preview):
--   1. One preview function per action. Each one runs a permission guard (ledger.l6_guard, the permission of the
--      consuming function), needs a TIER3_POST key, runs the cheap checks of the action with a domain code (L5422 /
--      L5409 / P0002), and writes an approval_previews row: action type, the target id that the consuming function
--      checks, and a canonical payload of what the human approves.
--        ledger.import_vat_approval_preview(declaration, posting date)   target = the declaration
--        ledger.stock_count_approval_preview(stock count)                target = the stock count
--        ledger.periodic_close_approval_preview(fiscal year, closing)    target = the fiscal year
--        ledger.shaam_decision_approval_preview(document, outcome)       target = the document
--      ledger.mint_approval_token (unchanged) mints a token of the preview's action type in the console: DUAL, or
--      SOLO_OWNER_STEPUP for the OWNER of a solo tenant after a fresh WebAuthn step-up.
--   2. The payload is built by one function, ledger._posting_approval_payload, both for the preview and for the check
--      at consume time. Each consuming function now calls ledger._posting_token_payload_assert before it consumes the
--      token (as enable_pack calls _pack_token_payload_assert, 0440): a console token (preview_id set) of that action
--      and target must carry the sha256 of the payload the action is about to post, else APPROVAL_PAYLOAD_MISMATCH.
--      A legacy Ring 1-4 token (no preview: admin-login path) carries no approved payload and is not checked here.
--      The consuming functions keep their bodies; only that PERFORM is added:
--        post_import_vat_declaration  binds the declaration header, its lines and the posting date
--        post_stock_count             binds the count header, its verifier and its reconciliation rows
--        post_periodic_closing_inventory  binds the fiscal year and the closing inventory amount
--        record_shaam_outcome         binds the document and the decision outcome (the token checks of
--                                     _r2_record_shaam_outcome_core stay as they are: action, target, expiry, use)
--        reissue_reverse_charge_action3  also takes a SHAAM_DECISION token of the document. No preview approves that
--                                     reissue, so a console decision token is refused there (a decision approved
--                                     as cancel / continue / objection never becomes a reverse-charge reissue)
--   _r3_consume_token, mint_approval_token and tg_l5_approval_token_insert_gate are unchanged: a client role still
--   cannot insert a token.
--
-- Bodies of the five replaced functions: pg_get_functiondef on a DB migrated through 0831. Owner, grants, SECURITY
-- DEFINER, volatility and search_path are kept (CREATE OR REPLACE keeps owner and grants).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------------------- the canonical payload (one builder)
CREATE OR REPLACE FUNCTION ledger._posting_approval_payload(p_tenant_id uuid, p_action_type text, p_target_id uuid,
                                                           p_params jsonb DEFAULT NULL::jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
-- BH-104 (0880): what a human approves for a token-gated posting. NULL when the target does not exist.
-- p_params: POST_IMPORT_VAT {posting_date} (the effective date), POST_PERIODIC_CLOSE {closing_inventory_agorot} (the
-- effective amount), SHAAM_DECISION {outcome}. Dates are ISO strings, amounts integer agorot.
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
  ELSE
    RAISE EXCEPTION 'POSTING_APPROVAL_ACTION_UNKNOWN: %', p_action_type USING ERRCODE = 'L5422';
  END IF;
  RETURN v;
END;
$function$;

ALTER FUNCTION ledger._posting_approval_payload(uuid,text,uuid,jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._posting_approval_payload(uuid,text,uuid,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger._posting_approval_payload(uuid,text,uuid,jsonb) TO il_erp_guard;

-- ---------------------------------------------------------------------------- the payload check at consume time
CREATE OR REPLACE FUNCTION ledger._posting_token_payload_assert(p_tenant_id uuid, p_token_id uuid, p_action_type text,
                                                               p_target_id uuid, p_payload jsonb)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
-- BH-104 (0880): a console token (preview_id set) of this action and target carries the sha256 of the payload the
-- human approved. Any other token is left to the consuming check (_r3_consume_token, or the SHAAM_DECISION check of
-- _r2_record_shaam_outcome_core), which refuses an unknown, foreign, used or expired token with its own code.
DECLARE
  t ledger.approval_tokens;
BEGIN
  SELECT * INTO t FROM ledger.approval_tokens x WHERE x.tenant_id = p_tenant_id AND x.id = p_token_id;
  IF t.id IS NULL OR t.preview_id IS NULL OR t.action_type IS DISTINCT FROM p_action_type
     OR t.target_id IS DISTINCT FROM p_target_id THEN
    RETURN;
  END IF;
  IF p_payload IS NULL OR NOT ledger._l5_ct_equal(t.payload_sha256, ledger.jcs_sha256(p_payload)) THEN
    RAISE EXCEPTION 'APPROVAL_PAYLOAD_MISMATCH: the % differs from what the human approved', p_action_type
      USING ERRCODE = '42501';
  END IF;
END;
$function$;

ALTER FUNCTION ledger._posting_token_payload_assert(uuid,uuid,text,uuid,jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._posting_token_payload_assert(uuid,uuid,text,uuid,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger._posting_token_payload_assert(uuid,uuid,text,uuid,jsonb) TO il_erp_guard;

-- ---------------------------------------------------------------------------- the preview row (one writer, fixed list)
CREATE OR REPLACE FUNCTION ledger._posting_approval_preview_open(p_action_type text, p_target_id uuid, p_payload jsonb,
                                                                p_amount_agorot bigint, p_info jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
-- BH-104 (0880): writes the approval_previews row for the four token-gated postings only. Called by their preview
-- functions after the permission guard and the checks of the action. A newer preview of the same action and target
-- supersedes a pending one.
DECLARE
  c     ledger.request_context;
  v_sha bytea;
  v_id  uuid;
  v_exp timestamptz := now() + INTERVAL '30 minutes';
BEGIN
  IF p_action_type IS NULL
     OR p_action_type NOT IN ('POST_IMPORT_VAT', 'POST_STOCK_COUNT', 'POST_PERIODIC_CLOSE', 'SHAAM_DECISION') THEN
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

ALTER FUNCTION ledger._posting_approval_preview_open(text,uuid,jsonb,bigint,jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._posting_approval_preview_open(text,uuid,jsonb,bigint,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger._posting_approval_preview_open(text,uuid,jsonb,bigint,jsonb) TO il_erp_guard;

-- ---------------------------------------------------------------------------- POST_IMPORT_VAT
CREATE OR REPLACE FUNCTION ledger.import_vat_approval_preview(p_declaration_id uuid, p_posting_date date DEFAULT NULL::date)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
-- BH-104 (0880): preview of ledger.post_import_vat_declaration. The checks of _r4b_post_import_vat, before a human
-- approves: a DRAFT declaration of an open import case, HS lines whose totals equal the header, the 6-month VAT
-- window, an INPUT rule of PCN874 type R in force, and import VAT not above the rule's rate + 1.00 (ck_jvf_r_shape).
DECLARE
  c      ledger.request_context;
  d      ledger.customs_declarations%ROWTYPE;
  v_case text;
  vr     ledger.vat_rules%ROWTYPE;
  v_date date;
  s      record;
  v_pl   jsonb;
BEGIN
  PERFORM ledger.l6_guard('customs.post_declaration');   -- the permission of post_import_vat_declaration
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  IF NOT ledger.pack_enabled(c.tenant_id, 'PACK_IMPORT_LANDED_COST') THEN
    RAISE EXCEPTION 'PACK_NOT_ENABLED: PACK_IMPORT_LANDED_COST' USING ERRCODE = 'L5409';
  END IF;
  SELECT * INTO d FROM ledger.customs_declarations x WHERE x.tenant_id = c.tenant_id AND x.id = p_declaration_id;
  IF d.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: customs declaration %', p_declaration_id USING ERRCODE = 'P0002';
  END IF;
  IF d.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'CUSTOMS_DECL_NOT_DRAFT: declaration % is %', d.declaration_no, d.status USING ERRCODE = 'L5409';
  END IF;
  SELECT ic.status INTO v_case FROM ledger.import_cases ic WHERE ic.tenant_id = c.tenant_id AND ic.id = d.import_case_id;
  IF ledger._r4b_is_closed(v_case) THEN
    RAISE EXCEPTION 'IMPORT_CASE_CLOSED: the import case of declaration % is %', d.declaration_no, v_case USING ERRCODE = 'L5409';
  END IF;
  v_date := COALESCE(p_posting_date, d.declaration_date);
  IF v_date < d.declaration_date OR d.declaration_date < (v_date - INTERVAL '6 months')::date THEN
    RAISE EXCEPTION 'CUSTOMS_DECL_VAT_WINDOW_EXPIRED: declaration of % claimed on % is outside the 6-month window (PCN874 208)',
      d.declaration_date, v_date USING ERRCODE = 'L5422';
  END IF;
  SELECT count(*) AS n, COALESCE(sum(x.customs_value_agorot), 0) AS cv, COALESCE(sum(x.duty_agorot), 0) AS du,
         COALESCE(sum(x.purchase_tax_agorot), 0) AS pt, COALESCE(sum(x.vat_agorot), 0) AS va INTO s
    FROM ledger.customs_declaration_lines x WHERE x.tenant_id = c.tenant_id AND x.customs_declaration_id = d.id;
  IF s.n = 0 THEN
    RAISE EXCEPTION 'CUSTOMS_DECL_NO_LINES: declaration % has no HS lines', d.declaration_no USING ERRCODE = 'L5422';
  END IF;
  IF s.cv <> d.customs_taxable_base_agorot OR s.du <> d.duty_agorot OR s.pt <> d.purchase_tax_agorot
     OR s.va <> d.import_vat_agorot THEN
    RAISE EXCEPTION 'CUSTOMS_LINES_TOTAL_MISMATCH: lines (%,%,%,%) <> header (%,%,%,%)', s.cv, s.du, s.pt, s.va,
      d.customs_taxable_base_agorot, d.duty_agorot, d.purchase_tax_agorot, d.import_vat_agorot USING ERRCODE = 'L5422';
  END IF;
  IF d.import_vat_agorot > 0 THEN
    SELECT * INTO vr FROM ledger.vat_rules x WHERE x.tenant_id = c.tenant_id AND x.id = d.import_vat_rule_id;
    IF vr.direction IS DISTINCT FROM 'INPUT' OR vr.pcn874_tx_type IS DISTINCT FROM 'R'
       OR d.declaration_date < vr.effective_from OR (vr.effective_to IS NOT NULL AND d.declaration_date > vr.effective_to) THEN
      RAISE EXCEPTION 'CUSTOMS_DECL_VAT_RULE_INVALID: import VAT needs an INPUT rule of PCN874 type R in force on %',
        d.declaration_date USING ERRCODE = 'L5422';
    END IF;
    IF d.customs_taxable_base_agorot = 0
       OR d.import_vat_agorot > ledger.round_half_up_div((abs(d.customs_taxable_base_agorot) * vr.statutory_rate_bps)::numeric,
                                                        10000::numeric) + 100 THEN
      RAISE EXCEPTION 'CUSTOMS_DECL_VAT_ABOVE_RATE: import VAT % on base % is above the rate of % bps + 1.00',
        d.import_vat_agorot, d.customs_taxable_base_agorot, vr.statutory_rate_bps USING ERRCODE = 'L5422';
    END IF;
  END IF;

  v_pl := ledger._posting_approval_payload(c.tenant_id, 'POST_IMPORT_VAT', d.id, jsonb_build_object('posting_date', v_date));
  RETURN ledger._posting_approval_preview_open('POST_IMPORT_VAT', d.id, v_pl,
           d.import_vat_agorot + d.duty_agorot + d.purchase_tax_agorot,
           jsonb_build_object('declaration_no', d.declaration_no, 'posting_date', v_date,
                              'total_tax_agorot', d.import_vat_agorot + d.duty_agorot + d.purchase_tax_agorot));
END;
$function$;

ALTER FUNCTION ledger.import_vat_approval_preview(uuid,date) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.import_vat_approval_preview(uuid,date) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.import_vat_approval_preview(uuid,date) TO il_erp_guard, il_erp_preview, il_erp_tier3_post;

-- ---------------------------------------------------------------------------- POST_STOCK_COUNT
CREATE OR REPLACE FUNCTION ledger.stock_count_approval_preview(p_stock_count_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
-- BH-104 (0880): preview of ledger.post_stock_count. Its checks before a human approves: a count LOCKED_FOR_REVIEW
-- (reconciliations computed), a verifier, and a verifier other than the counter on a DUAL tenant.
DECLARE
  c    ledger.request_context;
  sc   ledger.stock_counts%ROWTYPE;
  v_pl jsonb;
BEGIN
  PERFORM ledger.l6_guard('inventory.post_stock', NULL,
    (SELECT array_agg(l6g_x.warehouse_id) FROM ledger.stock_counts l6g_x
      WHERE l6g_x.tenant_id = ledger.current_tenant_id() AND l6g_x.id = p_stock_count_id AND l6g_x.warehouse_id IS NOT NULL));
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  IF NOT ledger.pack_enabled(c.tenant_id, 'PACK_INVENTORY_COMMERCE') THEN
    RAISE EXCEPTION 'PACK_NOT_ENABLED: PACK_INVENTORY_COMMERCE' USING ERRCODE = 'L5409';
  END IF;
  SELECT * INTO sc FROM ledger.stock_counts x WHERE x.tenant_id = c.tenant_id AND x.id = p_stock_count_id;
  IF sc.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: stock count %', p_stock_count_id USING ERRCODE = 'P0002';
  END IF;
  IF sc.status <> 'LOCKED_FOR_REVIEW' THEN
    RAISE EXCEPTION 'INV_COUNT_STATE: count % is %, post needs LOCKED_FOR_REVIEW', sc.count_no, sc.status USING ERRCODE = 'L5409';
  END IF;
  IF sc.verified_by IS NULL THEN
    RAISE EXCEPTION 'INV_COUNT_VERIFIER_REQUIRED: a count is posted only after verification' USING ERRCODE = 'L5422';
  END IF;
  IF sc.verified_by = sc.counted_by
     AND NOT COALESCE((SELECT t.solo_owner_mode FROM ledger.tenants t WHERE t.id = c.tenant_id), false) THEN
    RAISE EXCEPTION 'INV_COUNT_SAME_VERIFIER: the verifier must differ from the counter' USING ERRCODE = 'L5422';
  END IF;

  v_pl := ledger._posting_approval_payload(c.tenant_id, 'POST_STOCK_COUNT', sc.id, NULL);
  RETURN ledger._posting_approval_preview_open('POST_STOCK_COUNT', sc.id, v_pl,
           abs((v_pl ->> 'variance_value_agorot')::bigint),
           jsonb_build_object('count_no', sc.count_no, 'count_date', sc.count_date,
                              'variance_value_agorot', (v_pl ->> 'variance_value_agorot')::bigint));
END;
$function$;

ALTER FUNCTION ledger.stock_count_approval_preview(uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.stock_count_approval_preview(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.stock_count_approval_preview(uuid) TO il_erp_guard, il_erp_preview, il_erp_tier3_post;

-- ---------------------------------------------------------------------------- POST_PERIODIC_CLOSE
CREATE OR REPLACE FUNCTION ledger.periodic_close_approval_preview(p_fiscal_year_id uuid,
                                                                 p_closing_inventory_agorot bigint DEFAULT NULL::bigint)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
-- BH-104 (0880): preview of ledger.post_periodic_closing_inventory. The human approves the fiscal year and the closing
-- inventory amount: the given amount, or (NULL) the value of the inventory pools at the year end, computed as the
-- posting function computes it. Its checks before a human approves: a PERIODIC tenant, no closing of that year yet,
-- no negative closing amount, no negative inventory account balance.
DECLARE
  c       ledger.request_context;
  cfg     ledger.tenant_enabled_packs%ROWTYPE;
  fy      ledger.fiscal_years%ROWTYPE;
  v_close bigint;
  v_open  bigint;
  v_pl    jsonb;
BEGIN
  PERFORM ledger.l6_guard('inventory.post_valuation');   -- the permission of post_periodic_closing_inventory
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  SELECT * INTO cfg FROM ledger.tenant_enabled_packs x
   WHERE x.tenant_id = c.tenant_id AND x.pack_code = 'PACK_INVENTORY_COMMERCE' AND x.disabled_at IS NULL;
  IF cfg.id IS NULL THEN
    RAISE EXCEPTION 'PACK_NOT_ENABLED: PACK_INVENTORY_COMMERCE' USING ERRCODE = 'L5409';
  END IF;
  IF cfg.inventory_gl_mode <> 'PERIODIC' THEN
    RAISE EXCEPTION 'INV_NOT_PERIODIC: the tenant keeps a perpetual inventory' USING ERRCODE = 'L5422';
  END IF;
  SELECT * INTO fy FROM ledger.fiscal_years x WHERE x.tenant_id = c.tenant_id AND x.id = p_fiscal_year_id;
  IF fy.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: fiscal year %', p_fiscal_year_id USING ERRCODE = 'P0002';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.periodic_inventory_closings pc
              WHERE pc.tenant_id = c.tenant_id AND pc.fiscal_year_id = fy.id AND pc.status IN ('POSTED', 'DRAFT')) THEN
    RAISE EXCEPTION 'INV_PERIODIC_ALREADY_CLOSED: fiscal year % already has a closing', fy.tax_year USING ERRCODE = 'L5409';
  END IF;
  -- the expression of post_periodic_closing_inventory (keep the two in step: the payload binds this amount)
  v_close := COALESCE(p_closing_inventory_agorot,
    (SELECT COALESCE(sum(s.value), 0) FROM (SELECT DISTINCT m.item_id, m.valuation_pool FROM ledger.inventory_movements m
                                              WHERE m.tenant_id = c.tenant_id AND m.valuation_pool IN ('NON_BONDED', 'BONDED')
                                                AND m.movement_date <= fy.end_date) k
       CROSS JOIN LATERAL ledger._r4a_pool_state_asof(c.tenant_id, k.item_id, k.valuation_pool, fy.end_date) s));
  IF v_close < 0 THEN
    RAISE EXCEPTION 'INV_PERIODIC_NEGATIVE: closing inventory % is negative', v_close USING ERRCODE = 'L5422';
  END IF;
  v_open := ledger._r4a_gl_balance(c.tenant_id, ledger._r4a_inventory_account(c.tenant_id, 'NON_BONDED'), fy.end_date);
  IF v_open < 0 THEN
    RAISE EXCEPTION 'INV_PERIODIC_NEGATIVE: the inventory account carries %', v_open USING ERRCODE = 'L5422';
  END IF;

  v_pl := ledger._posting_approval_payload(c.tenant_id, 'POST_PERIODIC_CLOSE', fy.id,
                                           jsonb_build_object('closing_inventory_agorot', v_close));
  RETURN ledger._posting_approval_preview_open('POST_PERIODIC_CLOSE', fy.id, v_pl, v_close,
           jsonb_build_object('tax_year', fy.tax_year, 'opening_inventory_agorot', v_open,
                              'closing_inventory_agorot', v_close, 'inventory_change_agorot', v_close - v_open,
                              'closing_computed', p_closing_inventory_agorot IS NULL));
END;
$function$;

ALTER FUNCTION ledger.periodic_close_approval_preview(uuid,bigint) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.periodic_close_approval_preview(uuid,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.periodic_close_approval_preview(uuid,bigint) TO il_erp_guard, il_erp_preview, il_erp_tier3_post;

-- ---------------------------------------------------------------------------- SHAAM_DECISION
CREATE OR REPLACE FUNCTION ledger.shaam_decision_approval_preview(p_document_id uuid, p_outcome text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
-- BH-104 (0880): preview of the allocation decision (ledger.record_shaam_outcome with DECISION_CANCEL,
-- DECISION_CONTINUE or DECISION_FURTHER_OBJECTION and a SHAAM_DECISION token bound to the document). The checks of
-- _r2_record_shaam_outcome_core before a human approves: a document with an allocation request, a prior refusal
-- (REFUSED_460 / REFUSED_461) for CANCEL and CONTINUE, and a status the decision applies to.
DECLARE
  c       ledger.request_context;
  d       ledger.documents%ROWTYPE;
  v_pl    jsonb;
BEGIN
  PERFORM ledger.l6_guard('docs.finalize_invoice',   -- the permission and scope of record_shaam_outcome
    (SELECT l6g_d.branch_id FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id),
    (SELECT array_agg(DISTINCT l6g_z.w ORDER BY l6g_z.w) FROM (SELECT l6g_l.warehouse_id AS w FROM ledger.document_lines l6g_l WHERE l6g_l.tenant_id = ledger.current_tenant_id() AND l6g_l.document_id = p_document_id UNION SELECT l6g_l.to_warehouse_id FROM ledger.document_lines l6g_l WHERE l6g_l.tenant_id = ledger.current_tenant_id() AND l6g_l.document_id = p_document_id) l6g_z WHERE l6g_z.w IS NOT NULL),
    (SELECT l6g_d.doc_type::text FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id),
    (SELECT l6g_d.total_inc_vat_agorot FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id),
    (SELECT COALESCE(l6g_d.customer_id, l6g_d.supplier_id) FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id));
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  IF p_outcome IS NULL OR p_outcome NOT IN ('DECISION_CANCEL', 'DECISION_CONTINUE', 'DECISION_FURTHER_OBJECTION') THEN
    RAISE EXCEPTION 'SHAAM_DECISION_OUTCOME_UNKNOWN: % (DECISION_CANCEL, DECISION_CONTINUE or DECISION_FURTHER_OBJECTION)',
      p_outcome USING ERRCODE = 'L5422';
  END IF;
  SELECT * INTO d FROM ledger.documents x WHERE x.tenant_id = c.tenant_id AND x.id = p_document_id;
  IF d.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: document %', p_document_id USING ERRCODE = 'P0002';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger.shaam_allocations a WHERE a.tenant_id = c.tenant_id AND a.document_id = d.id) THEN
    RAISE EXCEPTION 'SHAAM_DECISION_NO_ALLOCATION: document % has no allocation request', d.doc_no USING ERRCODE = 'L5409';
  END IF;
  IF p_outcome IN ('DECISION_CANCEL', 'DECISION_CONTINUE')
     AND NOT EXISTS (SELECT 1 FROM ledger.shaam_allocations a WHERE a.tenant_id = c.tenant_id AND a.document_id = d.id
                        AND a.status IN ('REFUSED_460', 'REFUSED_461')) THEN
    RAISE EXCEPTION 'SHAAM_DECISION_REQUIRES_REFUSAL: % requires a prior REFUSED_460 or REFUSED_461 refusal of document %',
      p_outcome, d.doc_no USING ERRCODE = 'L5409';
  END IF;
  IF p_outcome = 'DECISION_CANCEL'
     AND NOT (d.status = 'PENDING_SHAAM' OR (d.status = 'FINALIZED' AND d.mandatory_print_legend_code = 'OUTAGE_40B')) THEN
    RAISE EXCEPTION 'SHAAM_DECISION_CANCEL_INVALID_STATUS: cannot cancel document % in status % (legend %)', d.doc_no, d.status,
      COALESCE(d.mandatory_print_legend_code, 'NONE') USING ERRCODE = 'L5409';
  END IF;
  IF d.status NOT IN ('PENDING_SHAAM', 'FINALIZED') THEN
    RAISE EXCEPTION 'SHAAM_DECISION_INVALID_STATUS: document % is %', d.doc_no, d.status USING ERRCODE = 'L5409';
  END IF;

  v_pl := ledger._posting_approval_payload(c.tenant_id, 'SHAAM_DECISION', d.id, jsonb_build_object('outcome', p_outcome));
  RETURN ledger._posting_approval_preview_open('SHAAM_DECISION', d.id, v_pl, d.total_inc_vat_agorot,
           jsonb_build_object('doc_type', d.doc_type, 'doc_no', d.doc_no, 'outcome', p_outcome,
                              'total_inc_vat_agorot', d.total_inc_vat_agorot));
END;
$function$;

ALTER FUNCTION ledger.shaam_decision_approval_preview(uuid,text) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.shaam_decision_approval_preview(uuid,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.shaam_decision_approval_preview(uuid,text) TO il_erp_guard, il_erp_preview, il_erp_tier3_post;

-- ============================================================================ the consuming functions bind the payload
-- post_import_vat_declaration: + the payload check before the token is consumed
CREATE OR REPLACE FUNCTION ledger.post_import_vat_declaration(p_tenant_id uuid, p_declaration_id uuid, p_approval_token_id uuid, p_posting_date date DEFAULT NULL::date)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  d       RECORD;
BEGIN
  PERFORM ledger.l6_guard_irreversible('POST_IMPORT_VAT', 'customs.post_declaration');  -- L6 phase 2 (S4)
  v_actor := ledger._r3_actor(p_tenant_id);  -- L6 phase 2 (S4): moved from DECLARE so the guard runs first
  SELECT id, import_case_id, declaration_date, broker_supplier_id, status, import_vat_je_id INTO d
    FROM ledger.customs_declarations WHERE tenant_id = p_tenant_id AND id = p_declaration_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'CUSTOMS_DECL_NOT_FOUND: %', p_declaration_id USING ERRCODE = 'P0002';
  END IF;
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_IMPORT_LANDED_COST',
    ARRAY[COALESCE(p_posting_date, d.declaration_date)], ledger._r4b_accounts(p_tenant_id, ARRAY[d.broker_supplier_id]));
  PERFORM 1 FROM ledger.import_cases WHERE tenant_id = p_tenant_id AND id = d.import_case_id FOR UPDATE;          -- rank 20
  SELECT status, import_vat_je_id INTO d.status, d.import_vat_je_id
    FROM ledger.customs_declarations WHERE tenant_id = p_tenant_id AND id = p_declaration_id FOR UPDATE;           -- rank 21
  IF d.status = 'POSTED' THEN
    RETURN d.import_vat_je_id;   -- replay: idempotent, no second token
  END IF;
  -- 0880 (BH-104): a console token carries the declaration (header, lines, posting date) the human approved
  PERFORM ledger._posting_token_payload_assert(p_tenant_id, p_approval_token_id, 'POST_IMPORT_VAT', p_declaration_id,
    ledger._posting_approval_payload(p_tenant_id, 'POST_IMPORT_VAT', p_declaration_id,
      jsonb_build_object('posting_date', COALESCE(p_posting_date, d.declaration_date))));
  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'POST_IMPORT_VAT', p_declaration_id, v_actor);   -- rank 50
  RETURN ledger._r4b_post_import_vat(p_tenant_id, p_declaration_id, v_actor, p_approval_token_id, p_posting_date);
END;
$function$;

-- post_stock_count: + the payload check after the state checks (the count row is locked)
CREATE OR REPLACE FUNCTION ledger.post_stock_count(p_tenant_id uuid, p_stock_count_id uuid, p_approval_token_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  c       ledger.tenant_enabled_packs%ROWTYPE;
  sc      ledger.stock_counts%ROWTYPE;
  v_pool  TEXT;
  v_items UUID[];
  v_lots  UUID[];
  v_keys  JSONB;
  r       RECORD;
  mv      RECORD;
  v_modes TEXT[] := '{}';
  v_accs  UUID[] := '{}';
  v_amts  BIGINT[] := '{}';
  v_je    UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible(
    p_action => 'POST_STOCK_COUNT',
    p_permission_code => 'inventory.post_stock',
    p_warehouse_ids => (SELECT array_agg(l6g_x.warehouse_id) FROM ledger.stock_counts l6g_x WHERE l6g_x.tenant_id = ledger.current_tenant_id() AND l6g_x.id = p_stock_count_id AND l6g_x.warehouse_id IS NOT NULL));   -- L6 S3 (0320): IRREVERSIBLE
  v_actor := ledger._r3_actor(p_tenant_id);
  c := ledger._r4a_cfg(p_tenant_id);
  SELECT * INTO sc FROM ledger.stock_counts WHERE tenant_id = p_tenant_id AND id = p_stock_count_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'INV_COUNT_UNKNOWN: %', p_stock_count_id USING ERRCODE = '23503';
  END IF;
  SELECT valuation_pool INTO v_pool FROM ledger.warehouses WHERE tenant_id = p_tenant_id AND id = sc.warehouse_id;
  SELECT array_agg(DISTINCT r2.item_id ORDER BY r2.item_id), array_agg(DISTINCT r2.lot_id) FILTER (WHERE r2.lot_id IS NOT NULL)
    INTO v_items, v_lots
    FROM ledger.stock_count_reconciliations r2
   WHERE r2.tenant_id = p_tenant_id AND r2.stock_count_id = sc.id AND r2.ownership_kind = 'OWNED' AND r2.variance_qty_scaled4 <> 0;
  v_items := COALESCE(v_items, '{}');
  PERFORM ledger._r4a_rpc_lock(p_tenant_id, v_actor, ARRAY[sc.count_date], v_items,
                               array_fill(v_pool, ARRAY[cardinality(v_items)]), ARRAY[sc.warehouse_id], v_lots);
  SELECT * INTO sc FROM ledger.stock_counts WHERE tenant_id = p_tenant_id AND id = p_stock_count_id FOR NO KEY UPDATE;   -- 23
  IF sc.status <> 'LOCKED_FOR_REVIEW' THEN
    RAISE EXCEPTION 'INV_COUNT_STATE: count % is %, post needs LOCKED_FOR_REVIEW', sc.count_no, sc.status USING ERRCODE = '55000';
  END IF;
  IF sc.verified_by IS NULL THEN
    RAISE EXCEPTION 'INV_COUNT_VERIFIER_REQUIRED: a count is posted only after verification' USING ERRCODE = '23514';
  END IF;
  IF sc.verified_by = sc.counted_by AND NOT COALESCE((SELECT t.solo_owner_mode FROM ledger.tenants t WHERE t.id = p_tenant_id), false) THEN
    RAISE EXCEPTION 'INV_COUNT_SAME_VERIFIER: the verifier must differ from the counter' USING ERRCODE = '42501';
  END IF;
  -- 0880 (BH-104): a console token carries the count (header, verifier, reconciliation rows) the human approved
  PERFORM ledger._posting_token_payload_assert(p_tenant_id, p_approval_token_id, 'POST_STOCK_COUNT', sc.id,
    ledger._posting_approval_payload(p_tenant_id, 'POST_STOCK_COUNT', sc.id, NULL));
  SELECT COALESCE(jsonb_agg(jsonb_build_object('item_id', r2.item_id, 'warehouse_id', sc.warehouse_id, 'lot_id', r2.lot_id)), '[]')
    INTO v_keys FROM ledger.stock_count_reconciliations r2
   WHERE r2.tenant_id = p_tenant_id AND r2.stock_count_id = sc.id AND r2.ownership_kind = 'OWNED' AND r2.variance_qty_scaled4 <> 0;
  PERFORM ledger.r4_lock_stock_balances(p_tenant_id, v_keys);                                        -- 30

  FOR r IN SELECT r2.* FROM ledger.stock_count_reconciliations r2
            WHERE r2.tenant_id = p_tenant_id AND r2.stock_count_id = sc.id AND r2.ownership_kind = 'OWNED' AND r2.variance_qty_scaled4 <> 0
            ORDER BY r2.item_id, r2.lot_id NULLS FIRST LOOP
    SELECT * INTO mv FROM ledger._r4a_move(p_tenant_id, v_actor, sc.count_date, 'STOCK_COUNT_ADJ_840', r.item_id, sc.warehouse_id,
      r.lot_id, r.variance_qty_scaled4, CASE WHEN r.variance_qty_scaled4 > 0 THEN COALESCE(r.variance_value_agorot, 0) END, NULL, NULL,
      p_count => sc.id, p_reason => COALESCE(r.explanation, 'stock count ' || sc.count_no));
    IF mv.value_delta <> 0 THEN
      v_modes := v_modes || 'INVENTORY_ADJUSTMENT'::text || 'INVENTORY_ADJUSTMENT'::text;
      v_accs := v_accs || ledger._r4a_inventory_account(p_tenant_id, v_pool) || ledger._r4a_role(p_tenant_id, 'INVENTORY_SHRINKAGE_ADJ');
      v_amts := v_amts || mv.value_delta || (-mv.value_delta);
    END IF;
    IF COALESCE(mv.cogs_trueup, 0) <> 0 THEN          -- a count-in that settles a shortfall trues up its provisional COGS
      v_modes := v_modes || 'INVENTORY_ADJUSTMENT'::text || 'INVENTORY_ADJUSTMENT'::text;
      v_accs := v_accs || ledger._r4a_role(p_tenant_id, 'COGS_DEFAULT') || ledger._r4a_inventory_account(p_tenant_id, v_pool);
      v_amts := v_amts || mv.cogs_trueup || (-mv.cogs_trueup);
    END IF;
  END LOOP;

  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'POST_STOCK_COUNT', sc.id, v_actor);   -- 50
  IF c.inventory_gl_mode = 'PERPETUAL' AND cardinality(v_modes) > 0 THEN
    v_je := (ledger._r4a_post_gl(p_tenant_id, v_actor, sc.count_date, NULL, 'CNT:' || sc.id::text, 'Stock count ' || sc.count_no,
                                 v_modes, v_accs, v_amts, 'stock_counts') ->> 'INVENTORY_ADJUSTMENT')::uuid;
    UPDATE ledger.inventory_movements SET cogs_je_id = v_je
     WHERE tenant_id = p_tenant_id AND stock_count_id = sc.id AND v_je IS NOT NULL;
  END IF;
  UPDATE ledger.stock_counts SET status = 'POSTED', adjustment_je_id = v_je, approval_token_id = p_approval_token_id, signed_at = now()
   WHERE tenant_id = p_tenant_id AND id = sc.id;
  RETURN v_je;
END;
$function$;

-- post_periodic_closing_inventory: + the payload check once the closing amount is known
CREATE OR REPLACE FUNCTION ledger.post_periodic_closing_inventory(p_tenant_id uuid, p_fiscal_year_id uuid, p_closing_inventory_agorot bigint, p_approval_token_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  c       ledger.tenant_enabled_packs%ROWTYPE;
  fy      ledger.fiscal_years%ROWTYPE;
  v_next  ledger.fiscal_years%ROWTYPE;
  v_id    UUID := ledger.gen_uuid_v7();
  v_inv   UUID;
  v_open  BIGINT;
  v_close BIGINT;
  v_delta BIGINT;
  v_acr   BIGINT := 0;
  v_grni  UUID;
  l       RECORD;
  v_val   BIGINT;
  am      TEXT[] := '{}';
  aa      UUID[] := '{}';
  av      BIGINT[] := '{}';
  v_cl    UUID;
  v_ac    UUID;
  v_rv    UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible(
    p_action => 'POST_PERIODIC_CLOSING_INVENTORY',
    p_permission_code => 'inventory.post_valuation');   -- L6 S3 (0320): IRREVERSIBLE
  v_actor := ledger._r3_actor(p_tenant_id);
  c := ledger._r4a_cfg(p_tenant_id);
  IF c.inventory_gl_mode <> 'PERIODIC' THEN
    RAISE EXCEPTION 'INV_NOT_PERIODIC: the tenant keeps a perpetual inventory' USING ERRCODE = '23514';
  END IF;
  SELECT * INTO fy FROM ledger.fiscal_years WHERE tenant_id = p_tenant_id AND id = p_fiscal_year_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'INV_FY_UNKNOWN: %', p_fiscal_year_id USING ERRCODE = '23503';
  END IF;
  SELECT * INTO v_next FROM ledger.fiscal_years WHERE tenant_id = p_tenant_id AND start_date = fy.end_date + 1;
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_INVENTORY_COMMERCE',
    CASE WHEN v_next.id IS NULL THEN ARRAY[fy.end_date] ELSE ARRAY[fy.end_date, v_next.start_date] END,
    ledger._r4a_pack_accounts(p_tenant_id));                                                           -- 1-5, 17
  PERFORM pg_advisory_xact_lock(hashtextextended('INVPIC:' || p_tenant_id::text, 0));                   -- 18 (tenant-wide closing slot)
  IF EXISTS (SELECT 1 FROM ledger.periodic_inventory_closings pc
              WHERE pc.tenant_id = p_tenant_id AND pc.fiscal_year_id = fy.id AND pc.status IN ('POSTED', 'DRAFT')) THEN
    RAISE EXCEPTION 'INV_PERIODIC_ALREADY_CLOSED: fiscal year % already has a closing', fy.tax_year USING ERRCODE = '23505';
  END IF;
  v_inv := ledger._r4a_inventory_account(p_tenant_id, 'NON_BONDED');
  v_close := COALESCE(p_closing_inventory_agorot,
    (SELECT COALESCE(sum(s.value), 0) FROM (SELECT DISTINCT m.item_id, m.valuation_pool FROM ledger.inventory_movements m
                                              WHERE m.tenant_id = p_tenant_id AND m.valuation_pool IN ('NON_BONDED', 'BONDED')
                                                AND m.movement_date <= fy.end_date) k
       CROSS JOIN LATERAL ledger._r4a_pool_state_asof(p_tenant_id, k.item_id, k.valuation_pool, fy.end_date) s));
  IF v_close < 0 THEN
    RAISE EXCEPTION 'INV_PERIODIC_NEGATIVE: closing inventory % is negative', v_close USING ERRCODE = '23514';
  END IF;
  v_open := ledger._r4a_gl_balance(p_tenant_id, v_inv, fy.end_date);     -- what the books already carry
  IF v_open < 0 THEN
    RAISE EXCEPTION 'INV_PERIODIC_NEGATIVE: the inventory account carries %', v_open USING ERRCODE = '23514';
  END IF;
  v_delta := v_close - v_open;
  -- 0880 (BH-104): a console token carries the fiscal year and the closing inventory amount the human approved
  PERFORM ledger._posting_token_payload_assert(p_tenant_id, p_approval_token_id, 'POST_PERIODIC_CLOSE', fy.id,
    ledger._posting_approval_payload(p_tenant_id, 'POST_PERIODIC_CLOSE', fy.id,
      jsonb_build_object('closing_inventory_agorot', v_close)));

  -- year-end GRNI accrual: finalized 600 lines not yet invoiced by a finalized 700 of the same year
  v_grni := ledger._r4a_role(p_tenant_id, 'GRNI_CLEARING');
  FOR l IN SELECT dl.id, dl.base_qty_scaled4,
                  abs(dl.line_total_ex_vat_agorot - COALESCE(dl.line_doc_discount_alloc_agorot, 0)) AS val,
                  abs(dl.base_qty_scaled4) - COALESCE((
                    SELECT sum(COALESCE(lk.linked_qty_scaled4, abs(tl.base_qty_scaled4)))
                      FROM ledger.document_line_links lk
                      JOIN ledger.document_lines tl ON tl.tenant_id = lk.tenant_id
                       AND tl.id = CASE WHEN lk.source_line_id = dl.id THEN lk.target_line_id ELSE lk.source_line_id END
                      JOIN ledger.documents td ON td.tenant_id = tl.tenant_id AND td.id = tl.document_id
                     WHERE lk.tenant_id = p_tenant_id AND (lk.source_line_id = dl.id OR lk.target_line_id = dl.id)
                       AND lk.link_kind = 'FULFILLMENT' AND td.doc_type = '700' AND td.status = 'FINALIZED'
                       AND td.posting_date <= fy.end_date), 0) AS open_qty
             FROM ledger.document_lines dl
             JOIN ledger.documents d ON d.tenant_id = dl.tenant_id AND d.id = dl.document_id
             JOIN ledger.items i ON i.tenant_id = dl.tenant_id AND i.id = dl.item_id
            WHERE dl.tenant_id = p_tenant_id AND d.doc_type = '600' AND d.status = 'FINALIZED' AND d.posting_date <= fy.end_date
              AND i.item_kind IN ('STOCK', 'PRE_ASSEMBLED_KIT') AND dl.base_qty_scaled4 <> 0
            ORDER BY dl.id LOOP
    CONTINUE WHEN l.open_qty <= 0;
    v_val := ledger._r4a_rdiv(l.val::numeric * LEAST(l.open_qty, abs(l.base_qty_scaled4)), abs(l.base_qty_scaled4));
    CONTINUE WHEN v_val = 0;
    am := am || 'PERIODIC_INVENTORY_CLOSE'::text || 'PERIODIC_INVENTORY_CLOSE'::text;
    aa := aa || ledger._r4a_purchase_line_account(p_tenant_id, l.id) || v_grni;
    av := av || v_val || (-v_val);
    v_acr := v_acr + v_val;
  END LOOP;
  IF v_acr > 0 AND v_next.id IS NULL THEN
    RAISE EXCEPTION 'INV_NEXT_FY_MISSING: the GRNI accrual reverses on %, open that fiscal year first', fy.end_date + 1 USING ERRCODE = '23514';
  END IF;

  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'POST_PERIODIC_CLOSE', fy.id, v_actor);   -- 50
  IF v_delta <> 0 THEN
    v_cl := (ledger._r4a_post_gl(p_tenant_id, v_actor, fy.end_date, NULL, 'PIC:' || v_id::text, 'Periodic inventory close',
              ARRAY['PERIODIC_INVENTORY_CLOSE', 'PERIODIC_INVENTORY_CLOSE'],
              ARRAY[v_inv, ledger._r4a_role(p_tenant_id, 'INVENTORY_CHANGE_PERIODIC')], ARRAY[v_delta, -v_delta],
              'periodic_inventory_closings') ->> 'PERIODIC_INVENTORY_CLOSE')::uuid;
  END IF;
  IF v_acr > 0 THEN
    v_ac := (ledger._r4a_post_gl(p_tenant_id, v_actor, fy.end_date, NULL, 'PIA:' || v_id::text, 'Year-end GRNI accrual',
              am, aa, av, 'periodic_inventory_closings') ->> 'PERIODIC_INVENTORY_CLOSE')::uuid;
    v_rv := (ledger._r4a_post_gl(p_tenant_id, v_actor, v_next.start_date, NULL, 'PIR:' || v_id::text, 'GRNI accrual reversal',
              am, aa, (SELECT array_agg(-x ORDER BY o) FROM unnest(av) WITH ORDINALITY u(x, o)),
              'periodic_inventory_closings') ->> 'PERIODIC_INVENTORY_CLOSE')::uuid;
  END IF;
  -- a year whose inventory did not change has nothing to post; it is recorded DRAFT with its token (the FY gate accepts it)
  INSERT INTO ledger.periodic_inventory_closings (id, tenant_id, fiscal_year_id, fiscal_period_id, closing_date, opening_inventory_agorot,
    closing_inventory_agorot, year_end_grni_accrual_agorot, closing_je_id, grni_accrual_je_id, grni_reversal_je_id, approval_token_id,
    status, posted_by, posted_at)
  VALUES (v_id, p_tenant_id, fy.id, (ledger._r3_period(p_tenant_id, fy.end_date)).id, fy.end_date, v_open, v_close, v_acr,
    v_cl, v_ac, v_rv, p_approval_token_id, CASE WHEN v_cl IS NULL THEN 'DRAFT' ELSE 'POSTED' END,
    CASE WHEN v_cl IS NULL THEN NULL ELSE v_actor END, CASE WHEN v_cl IS NULL THEN NULL ELSE now() END);
  RETURN v_id;
END;
$function$;

-- record_shaam_outcome: + the payload check of a console SHAAM_DECISION token
CREATE OR REPLACE FUNCTION ledger.record_shaam_outcome(p_tenant_id uuid, p_doc_id uuid, p_outcome_status text, p_transport_outcome text, p_actor_user_id uuid, p_alloc_no character varying DEFAULT NULL::character varying, p_error_code character varying DEFAULT NULL::character varying, p_error_msg text DEFAULT NULL::text, p_response_payload jsonb DEFAULT NULL::jsonb, p_approval_token_id uuid DEFAULT NULL::uuid)
 RETURNS TABLE(new_doc_status text, journal_entry_no bigint, allocation_no_9 character)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
BEGIN
  PERFORM ledger.l6_guard_irreversible(
    p_action => 'RECORD_SHAAM_OUTCOME',
    p_permission_code => 'docs.finalize_invoice',
    p_branch_id => (SELECT l6g_d.branch_id FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_doc_id),
    p_warehouse_ids => (SELECT array_agg(DISTINCT l6g_z.w ORDER BY l6g_z.w) FROM (SELECT l6g_l.warehouse_id AS w FROM ledger.document_lines l6g_l WHERE l6g_l.tenant_id = ledger.current_tenant_id() AND l6g_l.document_id = p_doc_id UNION SELECT l6g_l.to_warehouse_id FROM ledger.document_lines l6g_l WHERE l6g_l.tenant_id = ledger.current_tenant_id() AND l6g_l.document_id = p_doc_id) l6g_z WHERE l6g_z.w IS NOT NULL),
    p_doc_type => (SELECT l6g_d.doc_type::text FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_doc_id),
    p_amount_agorot => (SELECT l6g_d.total_inc_vat_agorot FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_doc_id),
    p_counterparty_id => (SELECT COALESCE(l6g_d.customer_id, l6g_d.supplier_id) FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_doc_id));   -- L6 S3 (0320): IRREVERSIBLE
  IF ledger._r4a_doc_prelock(p_tenant_id, p_doc_id, p_actor_user_id) THEN
    PERFORM set_config('r4a.actor', p_actor_user_id::text, true);
  END IF;
  -- 0880 (BH-104): a console SHAAM_DECISION token carries the document and the outcome the human approved. The token
  -- checks of _r2_record_shaam_outcome_core (action, target, expiry, single use) run after this, unchanged.
  IF p_approval_token_id IS NOT NULL AND p_tenant_id = ledger.current_tenant_id() THEN
    PERFORM ledger._posting_token_payload_assert(p_tenant_id, p_approval_token_id, 'SHAAM_DECISION', p_doc_id,
      ledger._posting_approval_payload(p_tenant_id, 'SHAAM_DECISION', p_doc_id, jsonb_build_object('outcome', p_outcome_status)));
  END IF;
  RETURN QUERY SELECT * FROM ledger._r2_record_shaam_outcome_core(
    p_tenant_id, p_doc_id, p_outcome_status, p_transport_outcome, p_actor_user_id,
    p_alloc_no, p_error_code, p_error_msg, p_response_payload, p_approval_token_id);
END;
$function$;

-- reissue_reverse_charge_action3: also reads SHAAM_DECISION tokens; a console decision token is not for it
CREATE OR REPLACE FUNCTION ledger.reissue_reverse_charge_action3(p_tenant_id uuid, p_pending_doc_id uuid, p_consent_ref text, p_zero_vat_rule_id uuid, p_actor_user_id uuid, p_special_alloc_no character varying DEFAULT NULL::character varying, p_approval_token_id uuid DEFAULT NULL::uuid)
 RETURNS TABLE(new_doc_id uuid, new_doc_no character varying, new_je_no bigint)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant    UUID := ledger.current_tenant_id();
  v_orig          RECORD;
  v_orig_alloc    ledger.shaam_allocations%ROWTYPE;
  v_tok           RECORD;
  v_zero_rule     RECORD;
  v_series_305_id UUID;
  v_new_id        UUID := ledger.gen_uuid_v7();
  v_fin           RECORD;
  v_a3_payload    JSONB;
  v_next_att      INT;
BEGIN
  PERFORM ledger.l6_guard_irreversible('REISSUE_REVERSE_CHARGE_ACTION3', 'vat.reverse_charge');   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  IF p_consent_ref IS NULL OR trim(p_consent_ref) = '' THEN
    RAISE EXCEPTION 'REVERSE_CHARGE_CONSENT_REQUIRED' USING ERRCODE = '23514';
  END IF;

  -- (2) Require document-bound, single-use SHAAM_DECISION approval token!
  IF p_approval_token_id IS NULL THEN
    RAISE EXCEPTION 'SHAAM_DECISION_TOKEN_REQUIRED: Reverse-charge action=3 requires a valid document-bound SHAAM_DECISION approval token'
      USING ERRCODE = '42501';
  END IF;
  -- 0880 (BH-104): a console SHAAM_DECISION token approves one outcome of shaam_decision_approval_preview (cancel,
  -- continue, further objection). This reissue is none of them, so such a token is refused here.
  PERFORM ledger._posting_token_payload_assert(p_tenant_id, p_approval_token_id, 'SHAAM_DECISION', p_pending_doc_id,
    ledger._posting_approval_payload(p_tenant_id, 'SHAAM_DECISION', p_pending_doc_id,
      jsonb_build_object('outcome', 'REVERSE_CHARGE_ACTION3')));

  SELECT action_type, target_id, consumed_at, expires_at INTO v_tok
    FROM ledger.approval_tokens
   WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
   FOR UPDATE;

  IF NOT FOUND
     OR v_tok.action_type <> 'SHAAM_DECISION'
     OR v_tok.target_id IS NULL
     OR v_tok.target_id <> p_pending_doc_id
     OR v_tok.consumed_at IS NOT NULL
     OR v_tok.expires_at <= now() THEN
    RAISE EXCEPTION 'INVALID_SHAAM_DECISION_TOKEN: Approval token % is invalid, wrong/missing target_id, expired, or already consumed', p_approval_token_id
      USING ERRCODE = '42501';
  END IF;

  -- (3) Require p_zero_vat_rule_id to be an OUTPUT VAT rule with statutory_rate_bps = 0!
  SELECT id, direction, statutory_rate_bps INTO v_zero_rule
    FROM ledger.vat_rules
   WHERE tenant_id = p_tenant_id AND id = p_zero_vat_rule_id;

  IF NOT FOUND OR v_zero_rule.direction <> 'OUTPUT' OR v_zero_rule.statutory_rate_bps <> 0 THEN
    RAISE EXCEPTION 'SHAAM_ACTION3_REQUIRES_ZERO_OUTPUT_VAT_RULE: p_zero_vat_rule_id % must be an OUTPUT vat_rule with statutory_rate_bps = 0', p_zero_vat_rule_id
      USING ERRCODE = '23514';
  END IF;

  SELECT * INTO v_orig FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_pending_doc_id FOR UPDATE;
  IF NOT FOUND
     OR v_orig.doc_type NOT IN ('305','310')
     OR NOT (v_orig.status = 'PENDING_SHAAM' OR (v_orig.status = 'FINALIZED' AND v_orig.mandatory_print_legend_code = 'OUTAGE_40B')) THEN
    RAISE EXCEPTION 'action=3 Reverse Charge requires a PENDING_SHAAM or OUTAGE_40B FINALIZED 305/310 document (got % / %)',
      COALESCE(v_orig.doc_type, 'NULL'), COALESCE(v_orig.status, 'NULL')
      USING ERRCODE = '23514';
  END IF;

  SELECT * INTO v_orig_alloc
    FROM ledger.shaam_allocations
   WHERE tenant_id = p_tenant_id AND document_id = p_pending_doc_id
   ORDER BY attempt_no DESC
   LIMIT 1;

  -- (1) Sec 47(a2) option 3 is strictly a response to an actual SHAAM refusal (REFUSED_460 / REFUSED_461)!
  IF v_orig_alloc.id IS NULL OR v_orig_alloc.status NOT IN ('REFUSED_460', 'REFUSED_461') THEN
    RAISE EXCEPTION 'SHAAM_ACTION3_REQUIRES_REFUSAL: Reverse-charge action=3 requires prior REFUSED_460 or REFUSED_461 SHAAM refusal (latest status=%)',
      COALESCE(v_orig_alloc.status, 'NONE')
      USING ERRCODE = '23514';
  END IF;

  -- (4) Resolve active default series for doc_type '305' (fixes refused 310 consolidated invoice FK mismatch!)
  SELECT id INTO v_series_305_id
    FROM ledger.document_series
   WHERE tenant_id = p_tenant_id
     AND doc_type = '305'
     AND is_active = true
   ORDER BY is_default DESC, id ASC
   LIMIT 1;

  IF v_series_305_id IS NULL THEN
    RAISE EXCEPTION 'No active document_series found for doc_type 305' USING ERRCODE = 'P0002';
  END IF;

  -- Consume SHAAM_DECISION token
  UPDATE ledger.approval_tokens SET consumed_at = now()
   WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;

  -- Step 1: Cancel original PENDING_SHAAM document (1228=1, 0 GL), OR for FINALIZED OUTAGE_40B issue an offsetting 330 credit note!
  IF v_orig.status = 'PENDING_SHAAM' THEN
    UPDATE ledger.documents
       SET status = 'CANCELLED_BEFORE_ISSUE', is_cancelled_1228 = true
     WHERE tenant_id = p_tenant_id AND id = p_pending_doc_id;
  ELSE
    DECLARE
      v_cn_id UUID := ledger.gen_uuid_v7();
      v_s330  UUID;
    BEGIN
      SELECT id INTO v_s330
        FROM ledger.document_series
       WHERE tenant_id = p_tenant_id AND doc_type = '330' AND is_active = true
       ORDER BY is_default DESC, id ASC LIMIT 1;
      INSERT INTO ledger.documents (
        id, tenant_id, doc_type, series_id, branch_id, status,
        customer_id, shipping_address_id, payment_term_id, original_document_id, credit_reason,
        doc_date, posting_date, value_date, vat_period_id, tax_point_date,
        currency_code, fx_rate_micros, fx_rate_unit, fx_total_minor,
        amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
        amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot,
        notes, created_by
      ) VALUES (
        v_cn_id, p_tenant_id, '330', v_s330, v_orig.branch_id, 'DRAFT',
        v_orig.customer_id, v_orig.shipping_address_id, v_orig.payment_term_id, v_orig.id, 'SHAAM_OUTAGE_40B_REFUSAL_REISSUE',
        v_orig.doc_date, v_orig.posting_date, v_orig.value_date, v_orig.vat_period_id, v_orig.tax_point_date,
        v_orig.currency_code, v_orig.fx_rate_micros, v_orig.fx_rate_unit, v_orig.fx_total_minor,
        v_orig.amount_before_discount_agorot, v_orig.doc_discount_agorot, v_orig.rounding_adjustment_agorot,
        v_orig.amount_after_discount_agorot, v_orig.vat_amount_agorot, v_orig.total_inc_vat_agorot,
        left('זיכוי ביטול 40ב ' || COALESCE(v_orig.doc_no, ''), 100), p_actor_user_id
      );
      INSERT INTO ledger.document_lines (
        tenant_id, document_id, line_no, transaction_type, item_id, sku_snapshot, item_family_code,
        description, extended_description, trans_uom_desc, uom_factor_micros,
        quantity_scaled4, unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
        vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
      )
      SELECT
        p_tenant_id, v_cn_id, line_no, transaction_type, item_id, sku_snapshot, item_family_code,
        description, extended_description, trans_uom_desc, uom_factor_micros,
        quantity_scaled4, unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
        vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
        FROM ledger.document_lines
       WHERE tenant_id = p_tenant_id AND document_id = p_pending_doc_id
       ORDER BY line_no;
      PERFORM ledger.finalize_document(p_tenant_id, v_cn_id, p_actor_user_id);
    END;
  END IF;

  -- Step 2: Create NEW 305 at 0% VAT with is_reverse_charge=true & reverse_charge_consent_ref
  INSERT INTO ledger.documents (
    id, tenant_id, doc_type, series_id, branch_id, status,
    customer_id, shipping_address_id, payment_term_id,
    doc_date, posting_date, value_date, vat_period_id, tax_point_date,
    currency_code, fx_rate_micros, fx_rate_unit, fx_total_minor,
    amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
    amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot,
    is_reverse_charge, reverse_charge_consent_ref,
    mandatory_print_legend_code, supplier_allocation_number_full,
    notes, created_by
  ) VALUES (
    v_new_id, p_tenant_id, '305', v_series_305_id, v_orig.branch_id, 'DRAFT',
    v_orig.customer_id, v_orig.shipping_address_id, v_orig.payment_term_id,
    v_orig.doc_date, v_orig.posting_date, v_orig.value_date, v_orig.vat_period_id, v_orig.tax_point_date,
    v_orig.currency_code, v_orig.fx_rate_micros, v_orig.fx_rate_unit, v_orig.fx_total_minor,
    v_orig.amount_before_discount_agorot, v_orig.doc_discount_agorot, v_orig.rounding_adjustment_agorot,
    v_orig.amount_after_discount_agorot, 0, v_orig.amount_after_discount_agorot,
    true, p_consent_ref, 'REVERSE_CHARGE', p_special_alloc_no,
    left('היפוך חיוב ' || COALESCE(v_orig.doc_no, ''), 100), p_actor_user_id
  );

  INSERT INTO ledger.document_lines (
    tenant_id, document_id, line_no, transaction_type, item_id, sku_snapshot, item_family_code,
    description, extended_description, trans_uom_desc, uom_factor_micros,
    quantity_scaled4, unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
    vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
  )
  SELECT
    p_tenant_id, v_new_id, line_no, transaction_type, item_id, sku_snapshot, item_family_code,
    description, extended_description, trans_uom_desc, uom_factor_micros,
    quantity_scaled4, unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
    p_zero_vat_rule_id, 0, 0
    FROM ledger.document_lines
   WHERE tenant_id = p_tenant_id AND document_id = p_pending_doc_id
   ORDER BY line_no;

  INSERT INTO ledger.document_line_links (
    tenant_id, source_doc_id, target_doc_id, link_kind, linked_amount_agorot
  ) VALUES (
    p_tenant_id, p_pending_doc_id, v_new_id, 'REVERSE_CHARGE_REISSUE', v_orig.amount_after_discount_agorot
  );

  -- Finalize new 0% reverse-charge 305 (seller PCN874 emits S with vat=0 — NEVER M!)
  SELECT * INTO v_fin FROM ledger.finalize_document(p_tenant_id, v_new_id, p_actor_user_id);

  -- Step 3: Insert REVERSE_CHARGE_A3 outbox entry into shaam_allocations referencing original shaam_invoice_id!
  v_next_att := v_orig_alloc.attempt_no + 1;
  v_a3_payload := jsonb_build_object(
    'action', 3,
    'original_shaam_invoice_id', v_orig_alloc.shaam_invoice_id,
    'replacement_doc_id', v_new_id,
    'replacement_doc_no', v_fin.doc_no,
    'reverse_charge_consent_ref', p_consent_ref,
    'special_allocation_number', p_special_alloc_no
  );
  INSERT INTO ledger.shaam_allocations (
    tenant_id, shaam_invoice_id, attempt_no, document_id,
    request_kind, transport_outcome, status, payload_sha256,
    allocation_number_full, actor_user_id, decision_taken_by, decision_approval_token_id,
    decision_taken_at, request_payload
  ) VALUES (
    p_tenant_id, v_orig_alloc.shaam_invoice_id, v_next_att, v_new_id,
    'REVERSE_CHARGE_A3', 'NOT_SENT', 'QUEUED',
    digest(convert_to(v_a3_payload::text, 'UTF8'), 'sha256'),
    p_special_alloc_no, p_actor_user_id, p_actor_user_id, p_approval_token_id,
    now(), v_a3_payload
  );

  RETURN QUERY SELECT v_new_id, v_fin.doc_no, v_fin.journal_entry_no;
END;
$function$;
