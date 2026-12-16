-- ============================================================================
-- 0097 — Layer 5 slice 1: preview -> human approval -> commit, proven on the supplier-invoice inbox (AP pilot)
--
--   ledger.l5_ap_inbox_match(inbox, grn_600, extracted_lines)  tier2+  SECURITY INVOKER: the DRAFT 700 is created through
--                                                              the same grants / RLS / draft guards as every Ring 2 draft
--   ledger.preview_ap_inbox_booking(inbox)                     il_erp_preview  writes approval_previews only (JCS payload +
--                                                              SHA-256); allocates no doc number, sequence or audit link
--   ledger.mint_approval_token(preview, ttl_seconds)           il_erp_gateway  CONSOLE_SESSION + fresh WebAuthn only; DUAL
--                                                              control or SOLO_OWNER_STEPUP; TTL <= 15 min
--   ledger.commit_ap_inbox_booking(inbox, token)               tier3   inbox lock -> R4 prelock -> document lock ->
--                                                              recompute hash -> consume token -> finalize_document()
--   ledger.l5_ap_inbox_get / l5_ap_inbox_list / l5_grni_unbilled   reads (SECURITY INVOKER, RLS applies)
--   ledger.l5_preview_get(preview)                             read (definer, tenant-filtered): reports approval_token_id
--                                                              once a human approved the preview in the console
--   ledger.l5_put_resource_metadata(type, id, jsonb)           tier2+  16KB cap -> 413
-- No existing function is replaced. finalize_document() is called as-is; the DRAFT->* gate from 0096 accepts the
-- finalization only because the console-minted token was consumed in the same transaction.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- tier helper
CREATE FUNCTION ledger._l5_require_tier(p_ctx ledger.request_context, VARIADIC p_tiers text[])
RETURNS void
LANGUAGE plpgsql
IMMUTABLE
SET search_path = pg_catalog
AS $$
BEGIN
  IF NOT (p_ctx.effective_tier = ANY (p_tiers)) THEN
    RAISE EXCEPTION 'TIER_INSUFFICIENT: % may not call this function (needs one of %)', p_ctx.effective_tier, p_tiers
      USING ERRCODE = 'L5403';
  END IF;
END;
$$;

-- ---------------------------------------------------------------- canonical booking payload (what the human approves)
-- Integers, ASCII keys and strings only, so ledger.jcs() and src/layer5/jcs.ts print identical bytes.
-- Deliberately excludes doc_no, timestamps and anything allocated at finalize time.
CREATE FUNCTION ledger._l5_ap_booking_payload(p_tenant_id uuid, p_inbox_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  i ledger.ap_inbox_invoices;
  d ledger.documents;
BEGIN
  SELECT * INTO i FROM ledger.ap_inbox_invoices x WHERE x.tenant_id = p_tenant_id AND x.id = p_inbox_id;
  SELECT * INTO d FROM ledger.documents x WHERE x.tenant_id = p_tenant_id AND x.id = i.proposed_document_id;
  IF i.id IS NULL OR d.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: inbox invoice or its proposed document' USING ERRCODE = 'P0002';
  END IF;
  RETURN jsonb_build_object(
    'kind', 'AP_INBOX_BOOKING',
    'action_type', 'FINALIZE_DOCUMENT',
    'inbox', jsonb_build_object(
      'id', i.id::text,
      'supplier_vat_id', i.supplier_vat_id_extracted,
      'recipient_vat_id', i.recipient_vat_id_extracted,
      'supplier_doc_no', i.supplier_doc_no_extracted,
      'doc_date', i.doc_date_extracted::text,
      'net_agorot', i.net_agorot_extracted,
      'vat_agorot', i.vat_agorot_extracted,
      'total_agorot', i.total_agorot_extracted),
    'document', jsonb_build_object(
      'id', d.id::text,
      'doc_type', d.doc_type::text,
      'supplier_id', d.supplier_id::text,
      'supplier_doc_no', d.supplier_doc_no,
      'doc_date', d.doc_date::text,
      'vat_period_id', d.vat_period_id::text,
      'currency_code', d.currency_code::text,
      'net_agorot', d.amount_after_discount_agorot,
      'vat_agorot', d.vat_amount_agorot,
      'total_agorot', d.total_inc_vat_agorot),
    'lines', COALESCE((
      SELECT jsonb_agg(jsonb_build_object(
               'line_no', l.line_no,
               'item_id', l.item_id::text,
               'description', l.description,
               'quantity_scaled4', l.quantity_scaled4,
               'unit_price_ex_vat_micros', l.unit_price_ex_vat_micros,
               'line_total_ex_vat_agorot', l.line_total_ex_vat_agorot,
               'vat_rate_bps', l.vat_rate_bps_snapshot,
               'line_vat_agorot', l.line_vat_agorot,
               'warehouse_id', l.warehouse_id::text) ORDER BY l.line_no)
        FROM ledger.document_lines l WHERE l.tenant_id = d.tenant_id AND l.document_id = d.id), '[]'::jsonb),
    'links', COALESCE((
      SELECT jsonb_agg(jsonb_build_object(
               'source_doc_id', k.source_doc_id::text,
               'source_line_id', k.source_line_id::text,
               'target_line_no', tl.line_no,
               'link_kind', k.link_kind,
               'linked_qty_scaled4', k.linked_qty_scaled4) ORDER BY tl.line_no, k.source_line_id)
        FROM ledger.document_line_links k
        JOIN ledger.document_lines tl ON tl.tenant_id = k.tenant_id AND tl.id = k.target_line_id
       WHERE k.tenant_id = d.tenant_id AND k.target_doc_id = d.id), '[]'::jsonb),
    'mismatches', COALESCE(i.match_result_jsonb -> 'mismatches', '[]'::jsonb));
END;
$$;

-- ---------------------------------------------------------------- match: inbox row + finalized 600 -> DRAFT 700
CREATE FUNCTION ledger.l5_ap_inbox_match(p_inbox_id uuid, p_grn_document_id uuid, p_extracted_lines jsonb DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c          ledger.request_context;
  i          ledger.ap_inbox_invoices;
  g          ledger.documents;
  v_sup_vat  text;
  v_ten_vat  text;
  v_series   uuid;
  v_period   uuid;
  v_doc      uuid;
  v_line     uuid;
  v_mism     jsonb := '[]'::jsonb;
  v_lines    jsonb := '[]'::jsonb;
  v_net      bigint := 0;
  v_vat      bigint := 0;
  v_no       integer := 0;
  r          record;
  e          jsonb;
  v_q        bigint;
  v_amt      bigint;
  v_exp      bigint;
  v_lvat     bigint;
  v_status   text;
  v_result   jsonb;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');

  SELECT * INTO i FROM ledger.ap_inbox_invoices x WHERE x.tenant_id = c.tenant_id AND x.id = p_inbox_id FOR UPDATE;
  IF i.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: ap inbox invoice %', p_inbox_id USING ERRCODE = 'P0002';
  END IF;
  IF i.status NOT IN ('INBOX','NEEDS_REVIEW') OR i.proposed_document_id IS NOT NULL THEN
    RAISE EXCEPTION 'AP_INBOX_NOT_MATCHABLE: inbox invoice is % and %', i.status,
      CASE WHEN i.proposed_document_id IS NULL THEN 'has no draft' ELSE 'already has a proposed draft' END
      USING ERRCODE = 'L5409';
  END IF;
  IF i.doc_date_extracted IS NULL OR i.supplier_doc_no_extracted IS NULL THEN
    RAISE EXCEPTION 'AP_INBOX_FIELDS_MISSING: doc_date and supplier_doc_no must be extracted before matching'
      USING ERRCODE = 'L5422';
  END IF;
  IF p_extracted_lines IS NOT NULL AND jsonb_typeof(p_extracted_lines) <> 'array' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: extracted_lines must be an array' USING ERRCODE = 'L5422';
  END IF;

  SELECT * INTO g FROM ledger.documents x WHERE x.tenant_id = c.tenant_id AND x.id = p_grn_document_id;
  IF g.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: goods receipt %', p_grn_document_id USING ERRCODE = 'P0002';
  END IF;
  IF g.doc_type <> '600' OR g.status <> 'FINALIZED' OR g.supplier_id IS NULL THEN
    RAISE EXCEPTION 'AP_GRN_INVALID: the base document must be a FINALIZED 600 with a supplier' USING ERRCODE = 'L5422';
  END IF;

  SELECT s.vat_id INTO v_sup_vat FROM ledger.suppliers s WHERE s.tenant_id = c.tenant_id AND s.id = g.supplier_id;
  SELECT t.vat_id INTO v_ten_vat FROM ledger.tenants t WHERE t.id = c.tenant_id;
  IF i.supplier_vat_id_extracted IS DISTINCT FROM v_sup_vat THEN
    v_mism := v_mism || jsonb_build_object('code','SUPPLIER_VAT_ID','expected',v_sup_vat,'actual',i.supplier_vat_id_extracted);
  END IF;
  IF i.recipient_vat_id_extracted IS NOT NULL AND i.recipient_vat_id_extracted IS DISTINCT FROM v_ten_vat THEN
    v_mism := v_mism || jsonb_build_object('code','RECIPIENT_VAT_ID','expected',v_ten_vat,'actual',i.recipient_vat_id_extracted);
  END IF;

  -- candidate lines: what is still unbilled on the 600 (Ring 4 GRNI view), at the 600's own price
  CREATE TEMP TABLE IF NOT EXISTS _l5_match_lines (
    grn_line_id uuid, grn_line_no integer, item_id uuid, description text, qty_remaining bigint, grn_qty bigint,
    grn_total bigint, vat_rule_id uuid, bps integer, warehouse_id uuid) ON COMMIT DROP;
  DELETE FROM _l5_match_lines;
  INSERT INTO _l5_match_lines
  SELECT gl.id, gl.line_no, gl.item_id, gl.description, (u.qty_scaled4 - u.invoiced_qty_scaled4)::bigint, gl.quantity_scaled4,
         gl.line_total_ex_vat_agorot, gl.vat_rule_id, gl.vat_rate_bps_snapshot, gl.warehouse_id
    FROM ledger.v_grni_unbilled_receipts u
    JOIN ledger.document_lines gl ON gl.tenant_id = u.tenant_id AND gl.id = u.line_id
   WHERE u.tenant_id = c.tenant_id AND u.document_id = g.id AND u.qty_scaled4 - u.invoiced_qty_scaled4 > 0;

  IF p_extracted_lines IS NULL THEN
    FOR r IN SELECT * FROM _l5_match_lines ORDER BY grn_line_no LOOP
      v_lines := v_lines || jsonb_build_object('grn_line_id', r.grn_line_id::text, 'qty', r.qty_remaining,
                   'amount', round(r.grn_total::numeric * r.qty_remaining / r.grn_qty)::bigint);
    END LOOP;
  ELSE
    FOR e IN SELECT x FROM jsonb_array_elements(p_extracted_lines) x LOOP
      IF jsonb_typeof(e -> 'grn_line_no') <> 'number' OR jsonb_typeof(e -> 'quantity_scaled4') <> 'number'
         OR jsonb_typeof(e -> 'line_total_ex_vat_agorot') <> 'number' THEN
        RAISE EXCEPTION 'VALIDATION_FAILED: each extracted line needs grn_line_no, quantity_scaled4, line_total_ex_vat_agorot'
          USING ERRCODE = 'L5422';
      END IF;
      v_q   := (e ->> 'quantity_scaled4')::bigint;
      v_amt := (e ->> 'line_total_ex_vat_agorot')::bigint;
      SELECT * INTO r FROM _l5_match_lines m WHERE m.grn_line_no = (e ->> 'grn_line_no')::integer;
      IF r.grn_line_id IS NULL OR v_q <= 0 THEN
        v_mism := v_mism || jsonb_build_object('code','LINE_NOT_ON_RECEIPT','grn_line_no',(e ->> 'grn_line_no')::integer);
        CONTINUE;
      END IF;
      IF v_q > r.qty_remaining THEN
        v_mism := v_mism || jsonb_build_object('code','QTY_EXCEEDS_RECEIVED','grn_line_no',r.grn_line_no,
                                               'expected',r.qty_remaining,'actual',v_q);
      END IF;
      v_exp := round(r.grn_total::numeric * v_q / r.grn_qty)::bigint;
      IF v_amt <> v_exp THEN
        v_mism := v_mism || jsonb_build_object('code','LINE_AMOUNT','grn_line_no',r.grn_line_no,'expected',v_exp,'actual',v_amt);
      END IF;
      v_lines := v_lines || jsonb_build_object('grn_line_id', r.grn_line_id::text, 'qty', v_q, 'amount', v_amt);
    END LOOP;
  END IF;
  IF jsonb_array_length(v_lines) = 0 THEN
    RAISE EXCEPTION 'AP_NOTHING_TO_BILL: no unbilled quantity on goods receipt %', g.id USING ERRCODE = 'L5422';
  END IF;

  SELECT s.id INTO v_series FROM ledger.document_series s
   WHERE s.tenant_id = c.tenant_id AND s.doc_type = '700' AND s.is_default ORDER BY s.id LIMIT 1;
  SELECT p.id INTO v_period FROM ledger.fiscal_periods p
   WHERE p.tenant_id = c.tenant_id AND p.period_kind = 'REGULAR'
     AND i.doc_date_extracted BETWEEN p.start_date AND p.end_date ORDER BY p.start_date LIMIT 1;
  IF v_series IS NULL OR v_period IS NULL THEN
    RAISE EXCEPTION 'AP_SETUP_MISSING: no default 700 series or no fiscal period for %', i.doc_date_extracted
      USING ERRCODE = 'L5422';
  END IF;

  -- header first with zero totals (lines follow); totals are rewritten below while the draft is still a DRAFT
  INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, supplier_id, supplier_doc_no, doc_date, posting_date,
         value_date, vat_period_id, currency_code, fx_rate_unit, amount_before_discount_agorot, doc_discount_agorot,
         rounding_adjustment_agorot, amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot,
         withholding_tax_agorot, supplier_allocation_number_full, created_by, created_via_api_key_id)
  VALUES (c.tenant_id, '700', v_series, 'DRAFT', g.supplier_id, i.supplier_doc_no_extracted, i.doc_date_extracted,
          i.doc_date_extracted, i.doc_date_extracted, v_period, 'ILS', 1, 0, 0, 0, 0, 0, 0, 0,
          i.shaam_confirmation_number_full, c.actor_user_id,
          CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id END)
  RETURNING id INTO v_doc;

  FOR e IN SELECT x FROM jsonb_array_elements(v_lines) x LOOP
    SELECT * INTO r FROM _l5_match_lines m WHERE m.grn_line_id = (e ->> 'grn_line_id')::uuid;
    v_q   := (e ->> 'qty')::bigint;
    v_amt := (e ->> 'amount')::bigint;
    v_lvat := round(v_amt::numeric * r.bps / 10000)::bigint;
    v_no := v_no + 1;
    INSERT INTO ledger.document_lines (tenant_id, document_id, line_no, transaction_type, item_id, description, quantity_scaled4,
           unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot, vat_rule_id, vat_rate_bps_snapshot,
           line_vat_agorot, warehouse_id, is_financial_credit_only, line_doc_discount_alloc_agorot)
    VALUES (c.tenant_id, v_doc, v_no, '2', r.item_id, r.description, v_q, round(v_amt::numeric * 100000000 / v_q)::bigint,
            0, v_amt, r.vat_rule_id, r.bps, v_lvat, r.warehouse_id, false, 0)
    RETURNING id INTO v_line;
    INSERT INTO ledger.document_line_links (tenant_id, source_doc_id, source_line_id, target_doc_id, target_line_id, link_kind,
           is_primary_base_doc, linked_qty_scaled4)
    -- the link never claims more than is still unbilled on the receipt (Ring 4 ck_stock_link_qty); an over-billed
    -- quantity stays on the 700 line and is already flagged QTY_EXCEEDS_RECEIVED, so the invoice is NEEDS_REVIEW
    VALUES (c.tenant_id, g.id, r.grn_line_id, v_doc, v_line, 'FULFILLMENT', true, LEAST(v_q, r.qty_remaining));
    v_net := v_net + v_amt;
    v_vat := v_vat + v_lvat;
  END LOOP;

  -- totals: one UPDATE on the draft (tier roles have no UPDATE on documents, so this goes through a guard helper)
  PERFORM ledger._l5_set_draft_totals(c.tenant_id, v_doc, v_net, v_vat);

  IF i.net_agorot_extracted IS DISTINCT FROM v_net THEN
    v_mism := v_mism || jsonb_build_object('code','NET_AMOUNT','expected',v_net,'actual',i.net_agorot_extracted);
  END IF;
  IF i.vat_agorot_extracted IS DISTINCT FROM v_vat THEN
    v_mism := v_mism || jsonb_build_object('code','VAT_AMOUNT','expected',v_vat,'actual',i.vat_agorot_extracted);
  END IF;
  IF i.total_agorot_extracted IS DISTINCT FROM v_net + v_vat THEN
    v_mism := v_mism || jsonb_build_object('code','TOTAL_AMOUNT','expected',v_net + v_vat,'actual',i.total_agorot_extracted);
  END IF;
  IF i.total_agorot_extracted IS DISTINCT FROM COALESCE(i.net_agorot_extracted, 0) + COALESCE(i.vat_agorot_extracted, 0) THEN
    v_mism := v_mism || jsonb_build_object('code','TOTAL_MISMATCH','expected',
                COALESCE(i.net_agorot_extracted, 0) + COALESCE(i.vat_agorot_extracted, 0),'actual',i.total_agorot_extracted);
  END IF;

  v_status := CASE WHEN jsonb_array_length(v_mism) = 0 THEN 'READY_TO_BOOK' ELSE 'NEEDS_REVIEW' END;
  v_result := jsonb_build_object('status', v_status, 'document_id', v_doc::text, 'grn_document_id', g.id::text,
                                 'net_agorot', v_net, 'vat_agorot', v_vat, 'total_agorot', v_net + v_vat,
                                 'line_count', v_no, 'mismatches', v_mism);
  UPDATE ledger.ap_inbox_invoices x
     SET supplier_id = g.supplier_id, proposed_document_id = v_doc, extracted_lines_jsonb = p_extracted_lines,
         match_result_jsonb = v_result, status = v_status
   WHERE x.tenant_id = c.tenant_id AND x.id = i.id;
  RETURN jsonb_build_object('inbox_id', i.id::text) || v_result;
END;
$$;

-- guard helper: rewrite a DRAFT's header totals (documents has no tier UPDATE grant). DRAFT-only, own tenant only.
CREATE FUNCTION ledger._l5_set_draft_totals(p_tenant_id uuid, p_doc_id uuid, p_net bigint, p_vat bigint)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context;
  n integer;
BEGIN
  c := ledger.l5_ctx();
  IF p_tenant_id <> c.tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  UPDATE ledger.documents d
     SET amount_before_discount_agorot = p_net, amount_after_discount_agorot = p_net,
         vat_amount_agorot = p_vat, total_inc_vat_agorot = p_net + p_vat
   WHERE d.tenant_id = p_tenant_id AND d.id = p_doc_id AND d.status = 'DRAFT' AND d.created_by = c.actor_user_id;
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n <> 1 THEN
    RAISE EXCEPTION 'AP_DOCUMENT_NOT_DRAFT: % is not a draft created by this actor', p_doc_id USING ERRCODE = 'L5409';
  END IF;
END;
$$;

-- ---------------------------------------------------------------- preview (no counters, no locks beyond previews)
CREATE FUNCTION ledger.preview_ap_inbox_booking(p_inbox_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c        ledger.request_context;
  i        ledger.ap_inbox_invoices;
  d        ledger.documents;
  v_pl     jsonb;
  v_sha    bytea;
  v_id     uuid;
  v_exp    timestamptz := now() + INTERVAL '30 minutes';
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');
  SELECT * INTO i FROM ledger.ap_inbox_invoices x WHERE x.tenant_id = c.tenant_id AND x.id = p_inbox_id;
  IF i.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: ap inbox invoice %', p_inbox_id USING ERRCODE = 'P0002';
  END IF;
  IF i.status <> 'READY_TO_BOOK' OR i.proposed_document_id IS NULL THEN
    RAISE EXCEPTION 'AP_INBOX_NOT_READY: inbox invoice is % (only READY_TO_BOOK can be previewed for booking)', i.status
      USING ERRCODE = 'L5409';
  END IF;
  SELECT * INTO d FROM ledger.documents x WHERE x.tenant_id = c.tenant_id AND x.id = i.proposed_document_id;
  IF d.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'AP_DOCUMENT_NOT_DRAFT: proposed document is %', d.status USING ERRCODE = 'L5409';
  END IF;

  v_pl  := ledger._l5_ap_booking_payload(c.tenant_id, i.id);
  v_sha := ledger.jcs_sha256(v_pl);

  UPDATE ledger.approval_previews p SET status = 'SUPERSEDED'
   WHERE p.tenant_id = c.tenant_id AND p.action_type = 'FINALIZE_DOCUMENT' AND p.target_id = d.id AND p.status = 'PENDING';
  INSERT INTO ledger.approval_previews (tenant_id, environment, action_type, target_id, target_revision, payload_canonical,
         payload_sha256, requested_by, requested_via_credential_kind, requested_via_credential_id, request_id, expires_at)
  VALUES (c.tenant_id, c.environment, 'FINALIZE_DOCUMENT', d.id, d.revision, v_pl, v_sha, c.actor_user_id,
          c.credential_kind, c.credential_id, c.request_id, v_exp)
  RETURNING id INTO v_id;

  RETURN jsonb_build_object('preview_id', v_id::text, 'action_type', 'FINALIZE_DOCUMENT', 'target_id', d.id::text,
                            'target_revision', d.revision, 'payload_sha256', encode(v_sha, 'hex'), 'payload', v_pl,
                            'expires_at', v_exp, 'approval', 'a human must approve this preview in a console session');
END;
$$;

-- ---------------------------------------------------------------- mint (console session + WebAuthn only)
CREATE FUNCTION ledger.mint_approval_token(p_preview_id uuid, p_ttl_seconds integer DEFAULT 600)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c        ledger.request_context;
  s        ledger.console_sessions;
  u        ledger.users;
  p        ledger.approval_previews;
  v_rev    bigint;
  v_creat  uuid;
  v_solo   boolean;
  v_mode   text;
  v_fresh  boolean;
  v_ttl    integer := LEAST(GREATEST(COALESCE(p_ttl_seconds, 600), 60), 900);
  v_tok    uuid;
  v_exp    timestamptz;
BEGIN
  c := ledger.l5_ctx();
  IF c.credential_kind <> 'CONSOLE_SESSION' THEN
    RAISE EXCEPTION 'APPROVAL_MINT_CONSOLE_ONLY: approval tokens are minted only from a human console session (got %)',
      c.credential_kind USING ERRCODE = 'L5403';
  END IF;
  SELECT * INTO s FROM ledger.console_sessions x WHERE x.tenant_id = c.tenant_id AND x.id = c.credential_id FOR SHARE;
  v_fresh := (s.stepup_method = 'WEBAUTHN' AND s.stepup_verified_at > now() - INTERVAL '15 minutes')
          OR (s.mfa_method = 'WEBAUTHN' AND s.mfa_verified_at > now() - INTERVAL '15 minutes');
  IF NOT COALESCE(v_fresh, false) THEN
    RAISE EXCEPTION 'APPROVAL_MFA_INSUFFICIENT: minting needs a WebAuthn assertion from the last 15 minutes (TOTP is not enough)'
      USING ERRCODE = 'L5403';
  END IF;
  SELECT * INTO u FROM ledger.users x WHERE x.tenant_id = c.tenant_id AND x.id = c.actor_user_id;
  IF u.id IS NULL OR NOT u.is_active OR u.role NOT IN ('OWNER','BOOKKEEPER') THEN
    RAISE EXCEPTION 'APPROVAL_APPROVER_INVALID: only an active OWNER or BOOKKEEPER may approve' USING ERRCODE = 'L5403';
  END IF;

  SELECT * INTO p FROM ledger.approval_previews x WHERE x.tenant_id = c.tenant_id AND x.id = p_preview_id FOR UPDATE;
  IF p.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: approval preview %', p_preview_id USING ERRCODE = 'P0002';
  END IF;
  IF p.status <> 'PENDING' OR p.expires_at <= now() THEN
    RAISE EXCEPTION 'APPROVAL_PREVIEW_NOT_PENDING: preview is % (expires %)', p.status, p.expires_at USING ERRCODE = 'L5409';
  END IF;
  IF p.action_type = 'FINALIZE_DOCUMENT' THEN
    SELECT d.revision, d.created_by INTO v_rev, v_creat FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = p.target_id;
    IF v_rev IS DISTINCT FROM p.target_revision THEN
      RAISE EXCEPTION 'REVISION_CONFLICT: document changed after the preview (preview rev %, now %)', p.target_revision, v_rev
        USING ERRCODE = 'L5409';
    END IF;
  END IF;

  SELECT t.solo_owner_mode INTO v_solo FROM ledger.tenants t WHERE t.id = c.tenant_id;
  IF u.id <> p.requested_by AND u.id IS DISTINCT FROM v_creat THEN
    v_mode := 'DUAL';
  ELSIF v_solo AND u.role = 'OWNER' AND s.stepup_method = 'WEBAUTHN' AND s.stepup_verified_at > now() - INTERVAL '15 minutes' THEN
    v_mode := 'SOLO_OWNER_STEPUP';
  ELSE
    RAISE EXCEPTION 'APPROVAL_DUAL_CONTROL_VIOLATION: the approver requested or created this change' USING ERRCODE = 'L5403';
  END IF;

  v_exp := now() + make_interval(secs => v_ttl);
  INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at, preview_id,
         target_revision, requested_by, approved_via_console_session_id, approval_mode, mfa_challenge_sha256)
  VALUES (c.tenant_id, p.action_type, p.target_id, p.payload_sha256, u.id, v_exp, p.id, p.target_revision, p.requested_by,
          s.id, v_mode,
          public.digest(convert_to(c.tenant_id::text || p.id::text, 'UTF8') || p.payload_sha256 || public.gen_random_bytes(32), 'sha256'))
  RETURNING id INTO v_tok;
  UPDATE ledger.approval_previews x SET status = 'APPROVED' WHERE x.tenant_id = c.tenant_id AND x.id = p.id;

  RETURN jsonb_build_object('approval_token_id', v_tok::text, 'preview_id', p.id::text, 'action_type', p.action_type,
                            'target_id', p.target_id::text, 'approval_mode', v_mode, 'expires_at', v_exp);
END;
$$;

-- ---------------------------------------------------------------- consume (guard-internal; single use, scoped, fresh)
CREATE FUNCTION ledger._l5_consume_approval_token(p_token_id uuid, p_action_type text, p_target_id uuid,
                                                  p_revision bigint, p_payload_sha256 bytea)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context;
  t ledger.approval_tokens;
  ok boolean;
BEGIN
  c := ledger.l5_ctx();
  SELECT * INTO t FROM ledger.approval_tokens x WHERE x.tenant_id = c.tenant_id AND x.id = p_token_id FOR UPDATE;
  IF t.id IS NULL OR t.preview_id IS NULL OR t.approved_via_console_session_id IS NULL THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_INVALID: unknown token or not minted by a human console approval' USING ERRCODE = 'L5403';
  END IF;
  IF t.consumed_at IS NOT NULL THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_REPLAYED: token was already used at %', t.consumed_at USING ERRCODE = 'L5409';
  END IF;
  IF t.expires_at <= now() THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_EXPIRED: token expired at %', t.expires_at USING ERRCODE = 'L5403';
  END IF;
  IF t.action_type <> p_action_type OR t.target_id IS DISTINCT FROM p_target_id THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_SCOPE_MISMATCH: token approves % on %', t.action_type, t.target_id USING ERRCODE = 'L5403';
  END IF;
  IF t.target_revision IS DISTINCT FROM p_revision THEN
    RAISE EXCEPTION 'REVISION_CONFLICT: target changed after approval (approved rev %, now %)', t.target_revision, p_revision
      USING ERRCODE = 'L5409';
  END IF;
  IF NOT ledger._l5_ct_equal(t.payload_sha256, p_payload_sha256) THEN
    RAISE EXCEPTION 'APPROVAL_PAYLOAD_MISMATCH: what would be committed differs from what the human approved'
      USING ERRCODE = 'L5409';
  END IF;
  SELECT (u.is_active AND u.role IN ('OWNER','BOOKKEEPER') AND s.revoked_at IS NULL) INTO ok
    FROM ledger.users u JOIN ledger.console_sessions s ON s.tenant_id = u.tenant_id AND s.id = t.approved_via_console_session_id
   WHERE u.tenant_id = t.tenant_id AND u.id = t.approved_by;
  IF NOT COALESCE(ok, false) THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_INVALID: approver deactivated or approving session revoked' USING ERRCODE = 'L5403';
  END IF;
  UPDATE ledger.approval_tokens x SET consumed_at = now(), consumed_in_xid = pg_current_xact_id(), consumed_by = c.actor_user_id
   WHERE x.tenant_id = t.tenant_id AND x.id = t.id;
END;
$$;

-- ---------------------------------------------------------------- commit
CREATE FUNCTION ledger.commit_ap_inbox_booking(p_inbox_id uuid, p_approval_token_id uuid,
                                               p_expected_total_agorot bigint DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c      ledger.request_context;
  i      ledger.ap_inbox_invoices;
  d      ledger.documents;
  v_sha  bytea;
  v_appr uuid;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  IF p_approval_token_id IS NULL THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_REQUIRED: booking needs a human-approved FINALIZE_DOCUMENT token' USING ERRCODE = 'L5403';
  END IF;
  SELECT * INTO i FROM ledger.ap_inbox_invoices x WHERE x.tenant_id = c.tenant_id AND x.id = p_inbox_id FOR UPDATE;
  IF i.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: ap inbox invoice %', p_inbox_id USING ERRCODE = 'P0002';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.approval_tokens t
              WHERE t.tenant_id = c.tenant_id AND t.id = p_approval_token_id AND t.consumed_at IS NOT NULL) THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_REPLAYED: token was already used' USING ERRCODE = 'L5409';
  END IF;
  IF i.status <> 'READY_TO_BOOK' OR i.proposed_document_id IS NULL THEN
    RAISE EXCEPTION 'AP_INBOX_NOT_READY: inbox invoice is %', i.status USING ERRCODE = 'L5409';
  END IF;

  -- lock order: inbox -> Ring 4 prelock ranks (tenant, actor, periods, accounts, supplier, packs, items) -> document
  PERFORM ledger._r4a_doc_prelock(c.tenant_id, i.proposed_document_id, c.actor_user_id);
  SELECT * INTO d FROM ledger.documents x WHERE x.tenant_id = c.tenant_id AND x.id = i.proposed_document_id FOR UPDATE;
  IF d.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'AP_DOCUMENT_NOT_DRAFT: proposed document is %', d.status USING ERRCODE = 'L5409';
  END IF;
  -- UI computation firewall: a client that shows a total must send it; one agora off is refused
  IF p_expected_total_agorot IS NOT NULL AND p_expected_total_agorot <> d.total_inc_vat_agorot THEN
    RAISE EXCEPTION 'TOTAL_MISMATCH: expected_total_agorot % <> document total %', p_expected_total_agorot, d.total_inc_vat_agorot
      USING ERRCODE = 'L5422';
  END IF;

  v_sha := ledger.jcs_sha256(ledger._l5_ap_booking_payload(c.tenant_id, i.id));
  PERFORM ledger._l5_consume_approval_token(p_approval_token_id, 'FINALIZE_DOCUMENT', d.id, d.revision, v_sha);

  PERFORM ledger.finalize_document(c.tenant_id, d.id, c.actor_user_id,
                                   CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id END,
                                   p_approval_token_id, NULL);

  SELECT t.approved_by INTO v_appr FROM ledger.approval_tokens t WHERE t.tenant_id = c.tenant_id AND t.id = p_approval_token_id;
  UPDATE ledger.ap_inbox_invoices x SET status = 'BOOKED', booked_document_id = d.id, reviewed_by = v_appr
   WHERE x.tenant_id = c.tenant_id AND x.id = i.id;
  SELECT * INTO d FROM ledger.documents x WHERE x.tenant_id = c.tenant_id AND x.id = d.id;
  RETURN jsonb_build_object('inbox_id', i.id::text, 'status', 'BOOKED', 'document_id', d.id::text,
                            'document_status', d.status, 'doc_no', d.doc_no, 'approval_token_id', p_approval_token_id::text,
                            'approved_by', v_appr::text);
END;
$$;

-- ---------------------------------------------------------------- reads (SECURITY INVOKER: grants + RLS of the tier role apply)
CREATE FUNCTION ledger.l5_ap_inbox_get(p_inbox_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context;
  r jsonb;
BEGIN
  c := ledger.l5_ctx();
  SELECT jsonb_build_object(
           'id', i.id::text, 'status', i.status, 'source_channel', i.source_channel,
           'supplier_id', i.supplier_id::text, 'supplier_vat_id', i.supplier_vat_id_extracted,
           'recipient_vat_id', i.recipient_vat_id_extracted, 'supplier_doc_no', i.supplier_doc_no_extracted,
           'doc_date', i.doc_date_extracted, 'net_agorot', i.net_agorot_extracted, 'vat_agorot', i.vat_agorot_extracted,
           'total_agorot', i.total_agorot_extracted, 'shaam_verify_status', i.shaam_verify_status,
           'proposed_document_id', i.proposed_document_id::text, 'booked_document_id', i.booked_document_id::text,
           'match_result', i.match_result_jsonb, 'created_at', i.created_at)
    INTO r
    FROM ledger.ap_inbox_invoices i WHERE i.tenant_id = c.tenant_id AND i.id = p_inbox_id;
  IF r IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: ap inbox invoice %', p_inbox_id USING ERRCODE = 'P0002';
  END IF;
  RETURN r;
END;
$$;

CREATE FUNCTION ledger.l5_ap_inbox_list(p_status text DEFAULT NULL, p_limit integer DEFAULT 50)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context;
BEGIN
  c := ledger.l5_ctx();
  RETURN COALESCE((
    SELECT jsonb_agg(x ORDER BY x ->> 'created_at' DESC, x ->> 'id')
      FROM (SELECT jsonb_build_object('id', i.id::text, 'status', i.status, 'supplier_vat_id', i.supplier_vat_id_extracted,
                     'supplier_doc_no', i.supplier_doc_no_extracted, 'doc_date', i.doc_date_extracted,
                     'total_agorot', i.total_agorot_extracted, 'created_at', i.created_at) AS x
              FROM ledger.ap_inbox_invoices i
             WHERE i.tenant_id = c.tenant_id AND (p_status IS NULL OR i.status = p_status)
             ORDER BY i.created_at DESC, i.id
             LIMIT LEAST(GREATEST(COALESCE(p_limit, 50), 1), 200)) q), '[]'::jsonb);
END;
$$;

CREATE FUNCTION ledger.l5_grni_unbilled(p_supplier_id uuid DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context;
BEGIN
  c := ledger.l5_ctx();
  RETURN COALESCE((
    SELECT jsonb_agg(jsonb_build_object('document_id', u.document_id::text, 'doc_no', u.doc_no, 'doc_date', u.doc_date,
                       'supplier_id', u.supplier_id::text, 'line_id', u.line_id::text, 'line_no', u.line_no,
                       'item_id', u.item_id::text, 'qty_scaled4', u.qty_scaled4,
                       'invoiced_qty_scaled4', u.invoiced_qty_scaled4, 'unbilled_value_agorot', u.unbilled_value_agorot)
                     ORDER BY u.doc_date, u.doc_no, u.line_no)
      FROM ledger.v_grni_unbilled_receipts u
     WHERE u.tenant_id = c.tenant_id AND u.doc_type = '600' AND u.qty_scaled4 - u.invoiced_qty_scaled4 > 0
       AND (p_supplier_id IS NULL OR u.supplier_id = p_supplier_id)), '[]'::jsonb);
END;
$$;

CREATE FUNCTION ledger.l5_preview_get(p_preview_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
-- Definer so it can report the console-minted token without granting approval_tokens to tier roles; every row is
-- filtered by the request's own tenant (no RLS here, so that filter is the tenant barrier; #5 tests it). This is how
-- the agent learns the token id: it polls the preview it created until a human approves it in the console; any other
-- actor of the tenant sees the preview status but approval_token_id = null. The id alone is useless outside a TIER3 request of the same tenant, and the
-- commit still re-checks action, target, revision, payload hash, expiry and single use.
DECLARE
  c ledger.request_context;
  r jsonb;
BEGIN
  c := ledger.l5_ctx();
  SELECT jsonb_build_object('preview_id', p.id::text, 'action_type', p.action_type, 'target_id', p.target_id::text,
                            'target_revision', p.target_revision, 'status', p.status, 'expires_at', p.expires_at,
                            'payload_sha256', encode(p.payload_sha256, 'hex'), 'payload', p.payload_canonical,
                            'approval_token_id', t.id::text, 'approval_token_expires_at', t.expires_at)
    INTO r
    FROM ledger.approval_previews p
    LEFT JOIN LATERAL (
      SELECT tk.id, tk.expires_at FROM ledger.approval_tokens tk
       WHERE tk.tenant_id = p.tenant_id AND tk.preview_id = p.id AND tk.approved_via_console_session_id IS NOT NULL
         AND tk.consumed_at IS NULL AND tk.expires_at > now() AND p.status = 'APPROVED'
         AND p.requested_by = c.actor_user_id                  -- only the requester of the preview sees the token id
       ORDER BY tk.created_at DESC LIMIT 1) t ON true
   WHERE p.tenant_id = c.tenant_id AND p.id = p_preview_id;
  IF r IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: approval preview %', p_preview_id USING ERRCODE = 'P0002';
  END IF;
  RETURN r;
END;
$$;

-- ---------------------------------------------------------------- resource metadata (16KB cap -> 413)
CREATE FUNCTION ledger.l5_put_resource_metadata(p_resource_type text, p_resource_id uuid, p_metadata jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context;
  v_ok boolean;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');
  IF p_metadata IS NULL OR jsonb_typeof(p_metadata) <> 'object' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: metadata must be a JSON object' USING ERRCODE = 'L5422';
  END IF;
  IF octet_length(p_metadata::text) > 16384 THEN
    RAISE EXCEPTION 'PAYLOAD_TOO_LARGE: resource metadata is capped at 16KB' USING ERRCODE = 'L5413';
  END IF;
  v_ok := CASE p_resource_type
            WHEN 'document' THEN EXISTS (SELECT 1 FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = p_resource_id)
            WHEN 'ap_inbox_invoice' THEN EXISTS (SELECT 1 FROM ledger.ap_inbox_invoices i
                                                  WHERE i.tenant_id = c.tenant_id AND i.id = p_resource_id)
            ELSE NULL END;
  IF v_ok IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: unsupported resource type %', p_resource_type USING ERRCODE = 'L5422';
  END IF;
  IF NOT v_ok THEN
    RAISE EXCEPTION 'NOT_FOUND: % %', p_resource_type, p_resource_id USING ERRCODE = 'P0002';
  END IF;
  INSERT INTO ledger.resource_metadata AS m (tenant_id, resource_type, resource_id, metadata_jsonb, updated_by)
  VALUES (c.tenant_id, p_resource_type, p_resource_id, p_metadata, c.actor_user_id)
  ON CONFLICT (tenant_id, resource_type, resource_id)
  DO UPDATE SET metadata_jsonb = EXCLUDED.metadata_jsonb, updated_by = EXCLUDED.updated_by, updated_at = now();
  RETURN jsonb_build_object('resource_type', p_resource_type, 'resource_id', p_resource_id::text,
                            'bytes', octet_length(p_metadata::text));
END;
$$;

-- ---------------------------------------------------------------- ownership + ACLs
DO $$
DECLARE
  f text;
BEGIN
  FOREACH f IN ARRAY ARRAY[
    'ledger._l5_require_tier(ledger.request_context,text[])',
    'ledger._l5_ap_booking_payload(uuid,uuid)',
    'ledger.l5_ap_inbox_match(uuid,uuid,jsonb)',
    'ledger._l5_set_draft_totals(uuid,uuid,bigint,bigint)',
    'ledger.preview_ap_inbox_booking(uuid)',
    'ledger.mint_approval_token(uuid,integer)',
    'ledger._l5_consume_approval_token(uuid,text,uuid,bigint,bytea)',
    'ledger.commit_ap_inbox_booking(uuid,uuid,bigint)',
    'ledger.l5_ap_inbox_get(uuid)', 'ledger.l5_ap_inbox_list(text,integer)', 'ledger.l5_grni_unbilled(uuid)',
    'ledger.l5_preview_get(uuid)', 'ledger.l5_put_resource_metadata(text,uuid,jsonb)'
  ] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END
$$;
-- tier-gated entry points (the gateway SET LOCAL ROLEs into these after begin_request)
GRANT EXECUTE ON FUNCTION ledger._l5_require_tier(ledger.request_context,text[]),
                          ledger._l5_set_draft_totals(uuid,uuid,bigint,bigint)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;
GRANT EXECUTE ON FUNCTION ledger.l5_ap_inbox_match(uuid,uuid,jsonb),
                          ledger.l5_put_resource_metadata(text,uuid,jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;
GRANT EXECUTE ON FUNCTION ledger.commit_ap_inbox_booking(uuid,uuid,bigint) TO il_erp_tier3_post;
GRANT EXECUTE ON FUNCTION ledger.l5_ap_inbox_get(uuid), ledger.l5_ap_inbox_list(text,integer),
                          ledger.l5_grni_unbilled(uuid), ledger.l5_preview_get(uuid)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;
-- previews run under il_erp_preview (no table privileges of its own; the definer writes approval_previews only)
GRANT EXECUTE ON FUNCTION ledger.preview_ap_inbox_booking(uuid) TO il_erp_preview;
-- minting: gateway-only, and the body refuses anything but a CONSOLE_SESSION request
GRANT EXECUTE ON FUNCTION ledger.mint_approval_token(uuid,integer) TO il_erp_gateway;
