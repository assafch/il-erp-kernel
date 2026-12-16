-- ============================================================================
-- 0342 — Layer 6 phase 2, lane S5: lane B's OWNER marking for the legacy Layer 5 previews.
--
-- preview_ap_inbox_booking (FINALIZE_DOCUMENT), preview_ar_payment_match (MATCH_AR_PAYMENT) and loan_drawdown_preview
-- (POST_LOAN_DRAWDOWN) insert into approval_previews themselves, not through approval_preview_open, so a requester over
-- its own amount limit never got required_approver_role = 'OWNER'. They now call one new guard-only helper that
-- mirrors the OWNER block of approval_preview_open (0240), with the amount the preview knows (document / receipt total;
-- the loan principal in agorot). Nothing else in the three bodies changes (no permission guard: they are in no
-- manifest lane; see INTEGRATION NEEDED in tests/layer6-s5/SWEEP.md).
--
-- Bodies: pg_get_functiondef() from a fresh full migrate of main, edited by script. CREATE OR REPLACE keeps owner, ACL,
-- SECURITY, volatility and search_path. New function name: _approvals_* (no l5_/preview_/commit_/mint_ prefix).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE FUNCTION ledger._approvals_mark_legacy_preview_owner(p_preview_id uuid, p_action_type text, p_amount_agorot bigint)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
-- The OWNER block of approval_preview_open (0240), for the legacy previews that write approval_previews themselves.
-- OWNER-only registry type, or the requester's own evaluation of a permission that approves this type answers
-- OWNER_APPROVAL_REQUIRED for this amount (limit escalation, 06-iam §1.1 item 24) -> required_approver_role = 'OWNER'.
DECLARE
  c       ledger.request_context;
  v_owner boolean;
BEGIN
  c := ledger.l5_ctx();
  v_owner := EXISTS (SELECT 1 FROM ledger.approval_action_registry r
                      WHERE r.action_type = p_action_type AND r.allowed_approver_roles = ARRAY['OWNER']::text[]);
  IF NOT v_owner AND c.actor_user_id IS NOT NULL THEN
    v_owner := EXISTS (SELECT 1 FROM ledger.permission_catalog pc
                        WHERE p_action_type = ANY (pc.approves_action_types)
                          AND ledger.iam_evaluate_access(c.tenant_id, c.actor_user_id, pc.permission_code, NULL, NULL, NULL,
                                                         p_amount_agorot) ->> 'code' = 'OWNER_APPROVAL_REQUIRED');
  END IF;
  IF v_owner THEN
    PERFORM ledger.iam_mark_preview_owner_required(p_preview_id);
  END IF;
  RETURN v_owner;
END;
$$;
ALTER FUNCTION ledger._approvals_mark_legacy_preview_owner(uuid, text, bigint) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._approvals_mark_legacy_preview_owner(uuid, text, bigint) FROM PUBLIC;
COMMENT ON FUNCTION ledger._approvals_mark_legacy_preview_owner(uuid, text, bigint) IS
  'L6 phase 2 S5 (0342): lane B OWNER marking for the legacy Layer 5 previews (guard-only; callers are il_erp_guard definers).';

CREATE OR REPLACE FUNCTION ledger.preview_ap_inbox_booking(p_inbox_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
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
  -- 0342: lane B OWNER marking (the requester over its own limit locks the preview to an OWNER approver)
  PERFORM ledger._approvals_mark_legacy_preview_owner(v_id, 'FINALIZE_DOCUMENT', d.total_inc_vat_agorot);

  RETURN jsonb_build_object('preview_id', v_id::text, 'action_type', 'FINALIZE_DOCUMENT', 'target_id', d.id::text,
                            'target_revision', d.revision, 'payload_sha256', encode(v_sha, 'hex'), 'payload', v_pl,
                            'expires_at', v_exp, 'approval', 'a human must approve this preview in a console session');
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.preview_ar_payment_match(p_match_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c        ledger.request_context;
  m        ledger.ar_payment_matches;
  d        ledger.documents;
  v_pl     jsonb;
  v_sha    bytea;
  v_id     uuid;
  v_exp    timestamptz := now() + INTERVAL '30 minutes';
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');
  SELECT * INTO m FROM ledger.ar_payment_matches x WHERE x.tenant_id = c.tenant_id AND x.id = p_match_id;
  IF m.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: payment match %', p_match_id USING ERRCODE = 'P0002';
  END IF;
  IF m.status <> 'READY_TO_COMMIT' OR m.proposed_document_id IS NULL THEN
    RAISE EXCEPTION 'AR_MATCH_NOT_READY: payment match is % (only READY_TO_COMMIT can be previewed)', m.status
      USING ERRCODE = 'L5409';
  END IF;
  SELECT * INTO d FROM ledger.documents x WHERE x.tenant_id = c.tenant_id AND x.id = m.proposed_document_id;
  IF d.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'AR_RECEIPT_NOT_DRAFT: proposed receipt is %', d.status USING ERRCODE = 'L5409';
  END IF;

  v_pl  := ledger._l5_ar_payment_payload(c.tenant_id, m.id);
  v_sha := ledger.jcs_sha256(v_pl);

  -- 0172: one bundle preview; older per-object previews of the same receipt / fee entry are superseded too
  UPDATE ledger.approval_previews p SET status = 'SUPERSEDED'
   WHERE p.tenant_id = c.tenant_id AND p.status = 'PENDING'
     AND ((p.action_type = 'MATCH_AR_PAYMENT' AND p.target_id = m.id)
          OR (p.action_type = 'FINALIZE_DOCUMENT' AND p.target_id = d.id)
          OR (p.action_type = 'POST_ENTRY' AND p.target_id = m.fee_journal_entry_id));
  INSERT INTO ledger.approval_previews (tenant_id, environment, action_type, target_id, target_revision, payload_canonical,
         payload_sha256, requested_by, requested_via_credential_kind, requested_via_credential_id, request_id, expires_at)
  VALUES (c.tenant_id, c.environment, 'MATCH_AR_PAYMENT', m.id, d.revision, v_pl, v_sha, c.actor_user_id,
          c.credential_kind, c.credential_id, c.request_id, v_exp)
  RETURNING id INTO v_id;
  -- 0342: lane B OWNER marking (the requester over its own limit locks the preview to an OWNER approver)
  PERFORM ledger._approvals_mark_legacy_preview_owner(v_id, 'MATCH_AR_PAYMENT', d.total_inc_vat_agorot);

  RETURN jsonb_build_object('preview_id', v_id::text, 'action_type', 'MATCH_AR_PAYMENT', 'target_id', m.id::text,
                            'target_revision', d.revision, 'document_id', d.id::text,
                            'fee_journal_entry_id', m.fee_journal_entry_id::text,
                            'payload_sha256', encode(v_sha, 'hex'), 'payload', v_pl, 'expires_at', v_exp,
                            'approval', CASE WHEN m.fee_journal_entry_id IS NULL
                                             THEN 'a human must approve this preview (the receipt) in a console session'
                                             ELSE 'a human must approve this one preview (the receipt and the bank fee entry) in a console session' END);
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.loan_drawdown_preview(p_loan_id uuid, p_value_date date, p_amount_minor bigint, p_fee_minor bigint, p_fx_rate_micros bigint DEFAULT NULL::bigint, p_fx_rate_unit integer DEFAULT NULL::integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c     ledger.request_context;
  l     ledger.loans;
  v_pl  jsonb;
  v_sha bytea;
  v_id  uuid;
  v_exp timestamptz := now() + INTERVAL '30 minutes';
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_FINANCE_OPS');
  SELECT * INTO l FROM ledger.loans x WHERE x.tenant_id = c.tenant_id AND x.id = p_loan_id;
  IF l.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: loan %', p_loan_id USING ERRCODE = 'P0002';
  END IF;
  IF l.status <> 'ACTIVE' OR l.origination_je_id IS NOT NULL OR l.opening_remaining_principal_minor IS NOT NULL THEN
    RAISE EXCEPTION 'R4D_DRAWDOWN_NOT_PREVIEWABLE: loan % is %, drawn by %, cutover opening %', l.loan_no, l.status,
      l.origination_je_id, l.opening_remaining_principal_minor USING ERRCODE = 'L5409';
  END IF;
  IF p_value_date IS NULL OR p_amount_minor IS NULL OR p_fee_minor IS NULL THEN
    RAISE EXCEPTION 'R4D_DRAWDOWN_ARGS: value date, amount and fee are required' USING ERRCODE = '22023';
  END IF;

  v_pl  := ledger._r4d_drawdown_payload(c.tenant_id, l.id, p_value_date, p_amount_minor, p_fee_minor, p_fx_rate_micros, p_fx_rate_unit);
  v_sha := ledger.jcs_sha256(v_pl);

  UPDATE ledger.approval_previews p SET status = 'SUPERSEDED'
   WHERE p.tenant_id = c.tenant_id AND p.status = 'PENDING' AND p.action_type = 'POST_LOAN_DRAWDOWN' AND p.target_id = l.id;
  INSERT INTO ledger.approval_previews (tenant_id, environment, action_type, target_id, target_revision, payload_canonical,
         payload_sha256, requested_by, requested_via_credential_kind, requested_via_credential_id, request_id, expires_at)
  VALUES (c.tenant_id, c.environment, 'POST_LOAN_DRAWDOWN', l.id, l.revision, v_pl, v_sha, c.actor_user_id,
          c.credential_kind, c.credential_id, c.request_id, v_exp)
  RETURNING id INTO v_id;
  -- 0342: lane B OWNER marking (the requester over its own limit locks the preview to an OWNER approver)
  -- the principal in agorot, converted exactly as post_loan_drawdown converts it (no valid rate: no amount)
  PERFORM ledger._approvals_mark_legacy_preview_owner(v_id, 'POST_LOAN_DRAWDOWN',
    CASE WHEN l.currency_code = 'ILS' THEN p_amount_minor
         WHEN p_fx_rate_micros > 0 AND p_fx_rate_unit IN (1, 100, 1000) AND p_amount_minor > 0 THEN
           ledger.convert_fx_to_base(p_amount_minor, p_fx_rate_micros, p_fx_rate_unit,
             (SELECT cu.minor_units FROM ledger.currencies cu WHERE cu.code = l.currency_code), 2::smallint)
    END);

  RETURN jsonb_build_object('preview_id', v_id::text, 'action_type', 'POST_LOAN_DRAWDOWN', 'target_id', l.id::text,
                            'target_revision', l.revision, 'payload_sha256', encode(v_sha, 'hex'), 'payload', v_pl,
                            'expires_at', v_exp,
                            'approval', 'a human other than the loan author must approve this preview in a console session');
END;
$function$;
