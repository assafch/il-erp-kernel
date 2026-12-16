-- ============================================================================
-- 0171 — fix3: a loan drawdown posts only with a human console approval (POST_LOAN_DRAWDOWN).
--
--   _r4d_drawdown_payload (new)          canonical payload: loan card, accounts, drawdown args, net, full schedule
--   loan_drawdown_preview (new)          gateway preview (il_erp_preview): one PENDING POST_LOAN_DRAWDOWN preview per loan,
--                                        target = loan, target_revision = loan.revision
--   _l5_consume_console_token (new)      consumes a console-minted token with or without a Layer 5 request context
--                                        (the drawdown is called from Ring 3 sessions too); same checks and order as
--                                        0097 _l5_consume_approval_token: replay, expiry, scope, revision, payload hash,
--                                        approver still active and approving session not revoked
--   post_loan_drawdown(…, uuid) (new)    the 0160 body (from pg_get_functiondef) plus: token required (NULL → refused),
--                                        consumed after every state check and before the entry posts.
--                                        The maker-checker rule of 0160 stays as an extra check.
--   post_loan_drawdown(7 args)           replaced (same signature, owner, grants, SECURITY DEFINER, volatility): it now
--                                        forwards a NULL token, so every caller without an approval is refused.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- payload
CREATE FUNCTION ledger._r4d_drawdown_payload(p_tenant_id uuid, p_loan_id uuid, p_value_date date, p_amount_minor bigint,
                                             p_fee_minor bigint, p_fx_rate_micros bigint, p_fx_rate_unit integer)
RETURNS jsonb
LANGUAGE sql
STABLE
SET search_path = pg_catalog, ledger
AS $$
  SELECT jsonb_build_object(
    'kind', 'LOAN_DRAWDOWN',
    'action_type', 'POST_LOAN_DRAWDOWN',
    'loan', jsonb_build_object(
      'id', l.id, 'loan_no', l.loan_no, 'loan_kind', l.loan_kind, 'loan_name', l.loan_name, 'lender_name', l.lender_name,
      'currency_code', l.currency_code, 'principal_original_minor', l.principal_original_minor,
      'bank_account_id', l.bank_account_id, 'bank_gl_account_id', b.gl_account_id,
      'principal_gl_account_id', l.principal_gl_account_id,
      'fee_gl_account_id', COALESCE(l.fee_gl_account_id, l.interest_expense_gl_account_id),
      'linkage_type', l.linkage_type, 'start_date', l.start_date, 'maturity_date', l.maturity_date,
      'status', l.status, 'revision', l.revision, 'created_by', l.created_by),
    'drawdown', jsonb_build_object(
      'value_date', p_value_date, 'amount_minor', p_amount_minor, 'fee_minor', p_fee_minor,
      'net_to_bank_minor', p_amount_minor - p_fee_minor,
      'fx_rate_micros', p_fx_rate_micros, 'fx_rate_unit', p_fx_rate_unit),
    'schedule', COALESCE((
      SELECT jsonb_agg(jsonb_build_object('installment_no', a.installment_no, 'due_date', a.due_date,
                                          'principal_minor', a.principal_minor, 'interest_minor', a.interest_minor,
                                          'linkage_diff_minor', a.linkage_diff_minor, 'fee_minor', a.fee_minor,
                                          'status', a.status)
                       ORDER BY a.installment_no)
        FROM ledger.loan_amortization_lines a
       WHERE a.tenant_id = l.tenant_id AND a.loan_id = l.id), '[]'::jsonb))
  FROM ledger.loans l
  LEFT JOIN ledger.bank_accounts b ON b.tenant_id = l.tenant_id AND b.id = l.bank_account_id
  WHERE l.tenant_id = p_tenant_id AND l.id = p_loan_id
$$;

-- ---------------------------------------------------------------- preview (gateway, il_erp_preview)
CREATE FUNCTION ledger.loan_drawdown_preview(p_loan_id uuid, p_value_date date, p_amount_minor bigint, p_fee_minor bigint,
                                             p_fx_rate_micros bigint DEFAULT NULL, p_fx_rate_unit integer DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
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

  RETURN jsonb_build_object('preview_id', v_id::text, 'action_type', 'POST_LOAN_DRAWDOWN', 'target_id', l.id::text,
                            'target_revision', l.revision, 'payload_sha256', encode(v_sha, 'hex'), 'payload', v_pl,
                            'expires_at', v_exp,
                            'approval', 'a human other than the loan author must approve this preview in a console session');
END;
$$;

-- ---------------------------------------------------------------- consume a console-minted token (context optional)
CREATE FUNCTION ledger._l5_consume_console_token(p_tenant_id uuid, p_token_id uuid, p_action_type text, p_target_id uuid,
                                                 p_revision bigint, p_payload_sha256 bytea, p_actor uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c  ledger.request_context;
  t  ledger.approval_tokens;
  ok boolean;
BEGIN
  IF p_token_id IS NULL THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_REQUIRED: % on % needs a human-approved console token', p_action_type, p_target_id
      USING ERRCODE = 'L5403';
  END IF;
  c := ledger.l5_current_context();
  IF c.xid IS NOT NULL AND c.tenant_id IS DISTINCT FROM p_tenant_id THEN
    RAISE EXCEPTION 'ACTOR_CONTEXT_MISMATCH: request context tenant % is not %', c.tenant_id, p_tenant_id USING ERRCODE = 'L5403';
  END IF;
  SELECT * INTO t FROM ledger.approval_tokens x WHERE x.tenant_id = p_tenant_id AND x.id = p_token_id FOR UPDATE;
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
  UPDATE ledger.approval_tokens x SET consumed_at = now(), consumed_in_xid = pg_current_xact_id(),
         consumed_by = COALESCE(c.actor_user_id, p_actor)
   WHERE x.tenant_id = t.tenant_id AND x.id = t.id;
END;
$$;

-- ---------------------------------------------------------------- post_loan_drawdown with approval (0160 body + token)
CREATE FUNCTION ledger.post_loan_drawdown(p_tenant_id uuid, p_loan_id uuid, p_value_date date, p_amount_minor bigint,
                                          p_fee_minor bigint, p_fx_rate_micros bigint, p_fx_rate_unit integer,
                                          p_approval_token_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor   UUID;
  v_loan    ledger.loans%ROWTYPE;
  v_bank_gl UUID;
  v_emp     BOOLEAN;
  v_fx      BOOLEAN;
  v_mu      SMALLINT;
  v_solo    BOOLEAN;
  v_sched   BIGINT;
  v_net     BIGINT;
  v_prn_b   BIGINT;
  v_bank_b  BIGINT;
  v_fee_b   BIGINT;
  v_fee_acc UUID;
  v_lines   JSONB := '[]'::jsonb;
  v_je      UUID;
BEGIN
  -- 0171: no caller (agent, API key or person) posts a drawdown without a human console approval
  IF p_approval_token_id IS NULL THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_REQUIRED: a loan drawdown needs a human-approved POST_LOAN_DRAWDOWN token for loan %', p_loan_id
      USING ERRCODE = 'L5403';
  END IF;
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FINANCE_OPS');
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_loan FROM ledger.loans WHERE tenant_id = p_tenant_id AND id = p_loan_id;
  IF v_loan.id IS NULL THEN
    RAISE EXCEPTION 'R4D_LOAN_NOT_FOUND: %', p_loan_id USING ERRCODE = 'P0002';
  END IF;
  SELECT gl_account_id INTO v_bank_gl FROM ledger.bank_accounts WHERE tenant_id = p_tenant_id AND id = v_loan.bank_account_id;
  IF v_bank_gl IS NULL THEN
    RAISE EXCEPTION 'R4D_LOAN_NO_BANK: loan % has no bank account to receive the drawdown', v_loan.loan_no USING ERRCODE = '22023';
  END IF;
  v_emp := v_loan.loan_kind = 'EMPLOYEE_LOAN_3T';
  v_fx  := v_loan.currency_code <> 'ILS';
  IF p_value_date IS NULL OR p_amount_minor IS NULL OR p_fee_minor IS NULL OR p_amount_minor <= 0 OR p_fee_minor < 0
     OR p_fee_minor >= p_amount_minor THEN
    RAISE EXCEPTION 'R4D_DRAWDOWN_ARGS: value date, amount > 0 and 0 <= fee < amount are required' USING ERRCODE = '22023';
  END IF;
  IF v_emp AND p_fee_minor <> 0 THEN
    RAISE EXCEPTION 'R4D_DRAWDOWN_ARGS: an employee loan (3(ט)) carries no lender fee' USING ERRCODE = '22023';
  END IF;
  IF v_fx AND (p_fx_rate_micros IS NULL OR p_fx_rate_unit IS NULL OR p_fx_rate_micros <= 0 OR p_fx_rate_unit NOT IN (1, 100, 1000)) THEN
    RAISE EXCEPTION 'R4D_LOAN_FX_RATE_REQUIRED: a % drawdown needs the value-date rate and its unit (1/100/1000)', v_loan.currency_code
      USING ERRCODE = '22023';
  END IF;
  IF NOT v_fx AND (p_fx_rate_micros IS NOT NULL OR p_fx_rate_unit IS NOT NULL) THEN
    RAISE EXCEPTION 'R4D_LOAN_FX_RATE_UNEXPECTED: an ILS drawdown takes no rate' USING ERRCODE = '22023';
  END IF;
  v_fee_acc := COALESCE(v_loan.fee_gl_account_id, v_loan.interest_expense_gl_account_id);

  -- lock order: ranks 1-5 + 17 (r4_prelock), then the loan (rank 34), then its schedule, then the token (rank 50), then the JE
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_FINANCE_OPS', ARRAY[p_value_date],
    ARRAY(SELECT x FROM unnest(ARRAY[v_loan.principal_gl_account_id, v_bank_gl,
                                     CASE WHEN p_fee_minor > 0 THEN v_fee_acc END]) x WHERE x IS NOT NULL));
  SELECT * INTO v_loan FROM ledger.loans WHERE tenant_id = p_tenant_id AND id = p_loan_id FOR NO KEY UPDATE;
  IF v_loan.status <> 'ACTIVE' THEN
    RAISE EXCEPTION 'R4D_LOAN_NOT_ACTIVE: loan % is %', v_loan.loan_no, v_loan.status USING ERRCODE = '55000';
  END IF;
  IF v_loan.origination_je_id IS NOT NULL THEN
    RAISE EXCEPTION 'R4D_LOAN_ALREADY_DRAWN: loan % was drawn by entry %; a further tranche is a new loan card',
      v_loan.loan_no, v_loan.origination_je_id USING ERRCODE = '55000';
  END IF;
  IF v_loan.opening_remaining_principal_minor IS NOT NULL THEN
    RAISE EXCEPTION 'R4D_LOAN_CUTOVER_NO_DRAWDOWN: loan % was loaded at cutover (opening balance); it was drawn before the books opened',
      v_loan.loan_no USING ERRCODE = '55000';
  END IF;
  IF p_amount_minor <> v_loan.principal_original_minor THEN
    RAISE EXCEPTION 'R4D_DRAWDOWN_AMOUNT: loan % is % %, the drawdown says %', v_loan.loan_no, v_loan.principal_original_minor,
      v_loan.currency_code, p_amount_minor USING ERRCODE = '23514';
  END IF;
  IF p_value_date < v_loan.start_date OR p_value_date >= v_loan.maturity_date THEN
    RAISE EXCEPTION 'R4D_DRAWDOWN_DATE: % is outside the loan term % .. %', p_value_date, v_loan.start_date, v_loan.maturity_date
      USING ERRCODE = '23514';
  END IF;
  SELECT solo_owner_mode INTO v_solo FROM ledger.tenants WHERE id = p_tenant_id;
  IF NOT COALESCE(v_solo, false) AND v_actor = v_loan.created_by THEN
    RAISE EXCEPTION 'R4D_DRAWDOWN_SELF_APPROVAL: the author of loan % may not post its drawdown', v_loan.loan_no USING ERRCODE = '42501';
  END IF;
  -- the repayment schedule must exist and repay exactly what is drawn, every instalment after the value date
  PERFORM 1 FROM ledger.loan_amortization_lines
   WHERE tenant_id = p_tenant_id AND loan_id = p_loan_id ORDER BY installment_no FOR UPDATE;
  IF EXISTS (SELECT 1 FROM ledger.loan_amortization_lines
              WHERE tenant_id = p_tenant_id AND loan_id = p_loan_id AND status IN ('POSTED','RECONCILED')) THEN
    RAISE EXCEPTION 'R4D_DRAWDOWN_AFTER_REPAYMENT: loan % already has posted instalments', v_loan.loan_no USING ERRCODE = '55000';
  END IF;
  SELECT COALESCE(sum(principal_minor), 0) INTO v_sched FROM ledger.loan_amortization_lines
   WHERE tenant_id = p_tenant_id AND loan_id = p_loan_id AND status = 'PLANNED';
  IF v_sched <> p_amount_minor THEN
    RAISE EXCEPTION 'R4D_DRAWDOWN_SCHEDULE_INCOMPLETE: the schedule of % repays % of the % drawn', v_loan.loan_no, v_sched, p_amount_minor
      USING ERRCODE = '23514';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.loan_amortization_lines
              WHERE tenant_id = p_tenant_id AND loan_id = p_loan_id AND status = 'PLANNED' AND due_date <= p_value_date) THEN
    RAISE EXCEPTION 'R4D_DRAWDOWN_SCHEDULE_DATE: an instalment of % falls due on or before the drawdown date %', v_loan.loan_no, p_value_date
      USING ERRCODE = '23514';
  END IF;

  -- 0171: the human approved exactly this loan, at this revision, with this card, these arguments and this schedule
  PERFORM ledger._l5_consume_console_token(p_tenant_id, p_approval_token_id, 'POST_LOAN_DRAWDOWN', p_loan_id, v_loan.revision,
    ledger.jcs_sha256(ledger._r4d_drawdown_payload(p_tenant_id, p_loan_id, p_value_date, p_amount_minor, p_fee_minor,
                                                    p_fx_rate_micros, p_fx_rate_unit)),
    v_actor);

  v_net := p_amount_minor - p_fee_minor;
  IF v_fx THEN
    SELECT minor_units INTO v_mu FROM ledger.currencies WHERE code = v_loan.currency_code;
    v_prn_b  := ledger.convert_fx_to_base(p_amount_minor, p_fx_rate_micros, p_fx_rate_unit, v_mu, 2::smallint);
    v_bank_b := ledger.convert_fx_to_base(v_net, p_fx_rate_micros, p_fx_rate_unit, v_mu, 2::smallint);
  ELSE
    v_prn_b := p_amount_minor; v_bank_b := v_net;
  END IF;
  v_fee_b := v_prn_b - v_bank_b;                -- the fee line absorbs the conversion agora
  IF v_prn_b <= 0 OR v_bank_b <= 0 THEN
    RAISE EXCEPTION 'R4D_DRAWDOWN_ARGS: the drawdown converts to % agorot', v_prn_b USING ERRCODE = '22023';
  END IF;

  v_lines := v_lines || jsonb_strip_nulls(jsonb_build_object('account_id', v_bank_gl,
    'side', CASE WHEN v_emp THEN 'CREDIT' ELSE 'DEBIT' END, 'amount', v_bank_b,
    'memo', CASE WHEN v_emp THEN 'הלוואת עובד ' ELSE 'משיכת הלוואה ' END || v_loan.loan_no,
    'fx_currency_code', CASE WHEN v_fx THEN v_loan.currency_code END,
    'fx_amount_minor', CASE WHEN v_fx THEN v_net END,
    'fx_rate_micros', CASE WHEN v_fx THEN p_fx_rate_micros END));
  IF v_fee_b > 0 THEN
    v_lines := v_lines || jsonb_build_object('account_id', v_fee_acc, 'side', 'DEBIT', 'amount', v_fee_b,
      'memo', 'עמלת העמדה ' || v_loan.loan_no);
  END IF;
  v_lines := v_lines || jsonb_strip_nulls(jsonb_build_object('account_id', v_loan.principal_gl_account_id,
    'side', CASE WHEN v_emp THEN 'DEBIT' ELSE 'CREDIT' END, 'amount', v_prn_b,
    'memo', 'קרן ' || v_loan.loan_no,
    'fx_currency_code', CASE WHEN v_fx THEN v_loan.currency_code END,
    'fx_amount_minor', CASE WHEN v_fx THEN p_amount_minor END,
    'fx_rate_micros', CASE WHEN v_fx THEN p_fx_rate_micros END));

  v_je := ledger.post_entry_from_pack(p_tenant_id,
    jsonb_build_object('entry_mode', 'GENERAL', 'posting_date', p_value_date, 'actor_user_id', v_actor,
                       'description', 'משיכת הלוואה ' || v_loan.loan_no, 'lines', v_lines),
    'PACK_FINANCE_OPS', 'loans', 'LOANDRAW:' || p_loan_id::text);
  UPDATE ledger.loans SET origination_je_id = v_je, revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_loan_id;
  RETURN v_je;
END;
$function$;

-- ---------------------------------------------------------------- the 0160 signature: no approval, no drawdown
-- Same signature, owner, grants, SECURITY DEFINER and volatility as 0160. The body only forwards a NULL token, so the
-- 8-argument function refuses with APPROVAL_TOKEN_REQUIRED before it reads or locks anything.
CREATE OR REPLACE FUNCTION ledger.post_loan_drawdown(p_tenant_id uuid, p_loan_id uuid, p_value_date date, p_amount_minor bigint,
                                                     p_fee_minor bigint, p_fx_rate_micros bigint, p_fx_rate_unit integer)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
BEGIN
  RETURN ledger.post_loan_drawdown(p_tenant_id, p_loan_id, p_value_date, p_amount_minor, p_fee_minor, p_fx_rate_micros,
                                   p_fx_rate_unit, NULL::uuid);
END;
$function$;

-- ---------------------------------------------------------------- ownership + ACLs
DO $$
DECLARE
  f REGPROCEDURE;
BEGIN
  FOREACH f IN ARRAY ARRAY[
      'ledger._r4d_drawdown_payload(uuid,uuid,date,bigint,bigint,bigint,integer)'::regprocedure,
      'ledger.loan_drawdown_preview(uuid,date,bigint,bigint,bigint,integer)'::regprocedure,
      'ledger._l5_consume_console_token(uuid,uuid,text,uuid,bigint,bytea,uuid)'::regprocedure,
      'ledger.post_loan_drawdown(uuid,uuid,date,bigint,bigint,bigint,integer,uuid)'::regprocedure] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END $$;
GRANT EXECUTE ON FUNCTION ledger.loan_drawdown_preview(uuid,date,bigint,bigint,bigint,integer) TO il_erp_preview;
GRANT EXECUTE ON FUNCTION ledger.post_loan_drawdown(uuid,uuid,date,bigint,bigint,bigint,integer,uuid) TO il_erp_tier3_post;
