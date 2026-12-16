-- 0301  Layer 6 phase 2, lane S1: permission guards on Ring 1 ledger: journal entries, periods, reconciliation, migration import, write-offs.
--
-- Each body is pg_get_functiondef() of a fresh full migrate of main (0001-0299) with ONE added line, the first statement:
--   READ / WRITE:   PERFORM ledger.l6_guard(code, scope...)
--   IRREVERSIBLE:   PERFORM ledger.l6_guard_irreversible(action, code, scope...)   (also refused in a break-glass session)
-- (LANGUAGE sql bodies get the same call as a leading SELECT.) CREATE OR REPLACE keeps the owner, the grants, SECURITY
-- DEFINER / INVOKER, the volatility and the search_path. Classification: tests/layer6-s1/SWEEP.md.

CREATE OR REPLACE FUNCTION ledger.bounce_check(p_tenant_id uuid, p_check_id uuid, p_bounce_date date, p_fiscal_period_id uuid, p_reason text, p_actor_user_id uuid, p_approval_token_id uuid DEFAULT NULL::uuid)
 RETURNS TABLE(reversal_je_id uuid, reversal_entry_no bigint)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant    UUID := ledger.current_tenant_id();
  v_chk           RECORD;
  v_fp            RECORD;
  v_cust          RECORD;
  v_custody_acct  UUID;
  v_je_id         UUID := ledger.gen_uuid_v7();
  v_entry_no      BIGINT;
  v_next_seq      INT;
BEGIN
  PERFORM ledger.l6_guard_irreversible('BOUNCE_CHECK', 'ledger.bounce_check');   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  -- Canonical Lock Order: Rank 1 (tenants FOR KEY SHARE) -> Rank 4 (fiscal_periods) -> Rank 11 (customers credit_group) -> Rank 28 (checks) -> Rank 51..54 (GL)!
  PERFORM 1 FROM ledger.tenants WHERE id = p_tenant_id FOR KEY SHARE;

  SELECT * INTO v_fp FROM ledger.fiscal_periods
   WHERE tenant_id = p_tenant_id AND id = p_fiscal_period_id FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'fiscal_period not found' USING ERRCODE = 'P0002'; END IF;

  SELECT customer_id INTO v_chk FROM ledger.checks WHERE tenant_id = p_tenant_id AND id = p_check_id;
  IF NOT FOUND THEN RAISE EXCEPTION 'Check % not found', p_check_id USING ERRCODE = 'P0002'; END IF;

  IF v_chk.customer_id IS NOT NULL THEN
    SELECT * INTO v_cust FROM ledger.customers WHERE tenant_id = p_tenant_id AND id = v_chk.customer_id;
    PERFORM 1 FROM ledger.customers
     WHERE tenant_id = p_tenant_id AND id = COALESCE(v_cust.billing_customer_id, v_cust.id)
     FOR UPDATE;
  END IF;

  SELECT * INTO v_chk FROM ledger.checks WHERE tenant_id = p_tenant_id AND id = p_check_id FOR UPDATE;
  IF v_chk.status <> 'DEPOSITED_CUSTODY' THEN
    RAISE EXCEPTION 'Only DEPOSITED_CUSTODY check can bounce (current status=%)', v_chk.status USING ERRCODE = '23514';
  END IF;

  v_custody_acct := ledger._resolve_gl_rule(p_tenant_id, '420', 'INTERNAL', NULL, 'BANK_CUSTODY', p_bounce_date);

  -- Post RECEIPT_REVERSAL JE in Ring 1 (DR Customer AR, CR Bank Custody — NOT a fake 410!)
  INSERT INTO ledger.journal_entries (
    id, tenant_id, fiscal_year_id, fiscal_period_id,
    status, sign_mode, entry_mode, entry_type_label,
    posting_date, doc_date, value_date,
    ref_1, description, created_by
  ) VALUES (
    v_je_id, p_tenant_id, v_fp.fiscal_year_id, p_fiscal_period_id,
    'DRAFT', 'POSITIVE', 'RECEIPT_REVERSAL', 'שיק חוזר',
    p_bounce_date, p_bounce_date, p_bounce_date,
    v_chk.check_no_norm, left('החזרת שיק ' || v_chk.check_no_norm || ' - ' || COALESCE(p_reason, ''), 50),
    p_actor_user_id
  );

  INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot) VALUES
    (p_tenant_id, v_je_id, 1, v_cust.gl_account_id, 'DEBIT',  v_chk.base_agorot),
    (p_tenant_id, v_je_id, 2, v_custody_acct,       'CREDIT', v_chk.base_agorot);

  v_entry_no := ledger._post_entry_internal(p_tenant_id, v_je_id, p_actor_user_id, NULL, NULL, true, NULL);

  UPDATE ledger.checks SET status = 'BOUNCED' WHERE tenant_id = p_tenant_id AND id = p_check_id;

  SELECT COALESCE(MAX(event_seq), 0) + 1 INTO v_next_seq
    FROM ledger.check_lifecycle_events
   WHERE tenant_id = p_tenant_id AND check_id = p_check_id;

  INSERT INTO ledger.check_lifecycle_events (
    tenant_id, check_id, event_seq, event_kind, journal_entry_id, event_date, reason, recorded_by
  ) VALUES (
    p_tenant_id, p_check_id, v_next_seq, 'BOUNCED', v_je_id, p_bounce_date, p_reason, p_actor_user_id
  );

  RETURN QUERY SELECT v_je_id, v_entry_no;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.bulk_writeoff_small_balances(p_tenant_id uuid, p_fiscal_period_id uuid, p_posting_date date, p_account_ids uuid[], p_max_abs_agorot bigint, p_contra_gl_account_id uuid, p_reason character varying, p_actor_user_id uuid, p_api_key_id uuid DEFAULT NULL::uuid, p_approval_token_id uuid DEFAULT NULL::uuid)
 RETURNS TABLE(writeoff_je_id uuid, writeoff_entry_no bigint, accounts_cleared_count integer, net_writeoff_agorot bigint)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant    UUID := ledger.current_tenant_id();
  v_fp            RECORD;
  v_contra        RECORD;
  v_tok           RECORD;
  v_acct_id       UUID;
  v_open_sum      BIGINT;
  v_je_id         UUID := ledger.gen_uuid_v7();
  v_entry_no      BIGINT;
  v_line_no       INT := 0;
  v_new_jl_id     UUID;
  v_net_contra    BIGINT := 0; -- signed sum of offset lines written to party accounts; contra needs -v_net_contra
  v_cleared_cnt   INT := 0;
  v_recon_plans   JSONB := '[]'::jsonb;
  v_open_allocs   JSONB;
  v_plan          RECORD;
BEGIN
  PERFORM ledger.l6_guard_irreversible('BULK_WRITEOFF_SMALL_BALANCES', 'ledger.writeoff');   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  IF p_max_abs_agorot IS NULL OR p_max_abs_agorot <= 0 THEN
    RAISE EXCEPTION 'p_max_abs_agorot must be positive' USING ERRCODE = '23514';
  END IF;
  IF p_account_ids IS NULL OR cardinality(p_account_ids) = 0 THEN
    RAISE EXCEPTION 'p_account_ids cannot be empty' USING ERRCODE = '23514';
  END IF;

  -- Rank 1 -> 2 -> 4 -> 5
  PERFORM 1 FROM ledger.tenants WHERE id = p_tenant_id AND lifecycle_status = 'ACTIVE' FOR NO KEY UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'TENANT_NOT_ACTIVE' USING ERRCODE = '42501'; END IF;

  PERFORM 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Actor user % missing or inactive', p_actor_user_id USING ERRCODE = '42501'; END IF;

  SELECT id, fiscal_year_id INTO v_fp
    FROM ledger.fiscal_periods
   WHERE tenant_id = p_tenant_id AND id = p_fiscal_period_id
   FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'fiscal_period % not found', p_fiscal_period_id USING ERRCODE = 'P0002'; END IF;

  SELECT id, account_class INTO v_contra
    FROM ledger.gl_accounts
   WHERE tenant_id = p_tenant_id AND id = p_contra_gl_account_id AND is_active = true
   FOR SHARE;
  IF NOT FOUND OR v_contra.account_class NOT IN ('REVENUE', 'COGS', 'EXPENSE') THEN
    RAISE EXCEPTION 'Contra GL account for small-balance write-off must be active REVENUE/COGS/EXPENSE'
      USING ERRCODE = '23514';
  END IF;

  IF p_approval_token_id IS NOT NULL THEN
    SELECT action_type, consumed_at, expires_at INTO v_tok
      FROM ledger.approval_tokens
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
     FOR UPDATE;
    IF NOT FOUND OR v_tok.action_type <> 'BULK_SMALL_BALANCE_WRITEOFF' OR v_tok.consumed_at IS NOT NULL OR v_tok.expires_at <= now() THEN
      RAISE EXCEPTION 'Invalid BULK_SMALL_BALANCE_WRITEOFF approval token' USING ERRCODE = '42501';
    END IF;
    UPDATE ledger.approval_tokens SET consumed_at = now()
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;
  END IF;

  -- Create DRAFT RECON_ADJ journal entry
  INSERT INTO ledger.journal_entries (
    id, tenant_id, fiscal_year_id, fiscal_period_id,
    status, sign_mode, entry_mode, entry_type_label,
    posting_date, doc_date, value_date,
    description, created_by, created_via_api_key_id
  ) VALUES (
    v_je_id, p_tenant_id, v_fp.fiscal_year_id, v_fp.id,
    'DRAFT', 'POSITIVE', 'RECON_ADJ', 'ביטול יתרות',
    p_posting_date, p_posting_date, p_posting_date,
    left(COALESCE(NULLIF(btrim(p_reason), ''), 'ביטול יתרות זניחות מרוכז'), 50),
    p_actor_user_id, p_api_key_id
  );

  -- Process each distinct account deterministically ORDER BY account_id
  FOR v_acct_id IN
    SELECT DISTINCT a_id FROM unnest(p_account_ids) AS a_id ORDER BY a_id
  LOOP
    SELECT COALESCE(SUM(open_signed_agorot), 0)::BIGINT,
           COALESCE(jsonb_agg(
             jsonb_build_object('journal_line_id', journal_line_id, 'allocated_signed_agorot', open_signed_agorot)
             ORDER BY journal_line_id
           ), '[]'::jsonb)
      INTO v_open_sum, v_open_allocs
      FROM ledger.v_open_items
     WHERE tenant_id = p_tenant_id
       AND account_id = v_acct_id
       AND open_signed_agorot <> 0;

    IF v_open_sum = 0 THEN
      RAISE EXCEPTION 'SMALL_BALANCE_ZERO: Account % has zero open balance', v_acct_id USING ERRCODE = '23514';
    END IF;
    IF ABS(v_open_sum) > p_max_abs_agorot THEN
      RAISE EXCEPTION 'SMALL_BALANCE_EXCEEDS_CAP: Account % open balance % exceeds cap %',
        v_acct_id, ABS(v_open_sum), p_max_abs_agorot
        USING ERRCODE = '23514';
    END IF;

    -- To zero out v_open_sum, post -v_open_sum (if open > 0 DR -> post CREDIT; if open < 0 CR -> post DEBIT)
    v_line_no := v_line_no + 1;
    v_new_jl_id := ledger.gen_uuid_v7();
    INSERT INTO ledger.journal_lines (
      id, tenant_id, journal_entry_id, line_no, account_id, counter_account_id, side, base_amount_agorot
    ) VALUES (
      v_new_jl_id, p_tenant_id, v_je_id, v_line_no, v_acct_id, p_contra_gl_account_id,
      CASE WHEN v_open_sum > 0 THEN 'CREDIT' ELSE 'DEBIT' END,
      ABS(v_open_sum)
    );

    -- Signed contribution of this offsetting line is (-v_open_sum)
    v_net_contra := v_net_contra + (-v_open_sum);
    v_cleared_cnt := v_cleared_cnt + 1;

    v_recon_plans := v_recon_plans || jsonb_build_array(
      jsonb_build_object(
        'account_id', v_acct_id,
        'lines', v_open_allocs || jsonb_build_array(
          jsonb_build_object('journal_line_id', v_new_jl_id, 'allocated_signed_agorot', -v_open_sum)
        )
      )
    );
  END LOOP;

  -- Balancing contra P&L line (if sum across accounts is non-zero)
  IF v_net_contra <> 0 THEN
    v_line_no := v_line_no + 1;
    INSERT INTO ledger.journal_lines (
      tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot
    ) VALUES (
      p_tenant_id, v_je_id, v_line_no, p_contra_gl_account_id,
      CASE WHEN v_net_contra < 0 THEN 'DEBIT' ELSE 'CREDIT' END,
      ABS(v_net_contra)
    );
  END IF;

  v_entry_no := ledger._post_entry_internal(
    p_tenant_id, v_je_id, p_actor_user_id, p_api_key_id, NULL, true, NULL
  );

  -- Reconcile every cleared account to 0.00 ILS atomically
  FOR v_plan IN
    SELECT (elem->>'account_id')::uuid AS account_id, (elem->'lines') AS lines
      FROM jsonb_array_elements(v_recon_plans) AS elem
  LOOP
    PERFORM ledger.create_reconciliation(
      p_tenant_id, v_plan.account_id, p_posting_date, v_plan.lines, p_actor_user_id, NULL, p_api_key_id
    );
  END LOOP;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'BULK_SMALL_BALANCE_WRITEOFF', 'journal_entries', v_je_id, p_actor_user_id, NULL, p_api_key_id,
    jsonb_build_object(
      'entry_no', v_entry_no,
      'accounts_cleared_count', v_cleared_cnt,
      'max_abs_agorot', p_max_abs_agorot,
      'net_writeoff_agorot', -v_net_contra,
      'reason', p_reason
    )
  );

  RETURN QUERY SELECT v_je_id, v_entry_no, v_cleared_cnt, (-v_net_contra)::BIGINT;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.cancel_reconciliation(p_tenant_id uuid, p_recon_id uuid, p_actor_user_id uuid, p_reversal_period_id uuid DEFAULT NULL::uuid, p_reversal_date date DEFAULT NULL::date, p_api_key_id uuid DEFAULT NULL::uuid, p_approval_token_id uuid DEFAULT NULL::uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant   UUID := ledger.current_tenant_id();
  v_recon        RECORD;
  v_token        RECORD;
  v_rev_je_id    UUID := NULL;
  v_rev_entry_no BIGINT;
BEGIN
  PERFORM ledger.l6_guard_irreversible('CANCEL_RECONCILIATION', 'ledger.reconcile');   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  PERFORM 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Actor user % missing or inactive', p_actor_user_id USING ERRCODE = '42501';
  END IF;

  -- Rank 38: reconciliations FOR UPDATE
  SELECT * INTO v_recon
    FROM ledger.reconciliations
   WHERE tenant_id = p_tenant_id AND id = p_recon_id
   FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Reconciliation % not found', p_recon_id USING ERRCODE = 'P0002';
  END IF;

  IF v_recon.status <> 'ACTIVE' THEN
    RAISE EXCEPTION 'Reconciliation % is already CANCELLED', p_recon_id USING ERRCODE = '23514';
  END IF;

  -- Rank 50: approval_tokens
  IF p_approval_token_id IS NOT NULL THEN
    SELECT * INTO v_token
      FROM ledger.approval_tokens
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
     FOR UPDATE;

    IF NOT FOUND OR v_token.action_type <> 'CANCEL_RECON' OR v_token.target_id <> p_recon_id
       OR v_token.consumed_at IS NOT NULL OR v_token.expires_at <= now() THEN
      RAISE EXCEPTION 'Invalid/expired/consumed approval_token for CANCEL_RECON' USING ERRCODE = '42501';
    END IF;

    UPDATE ledger.approval_tokens SET consumed_at = now()
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;
  END IF;

  IF v_recon.contra_entry_id IS NOT NULL THEN
    IF p_reversal_period_id IS NULL OR p_reversal_date IS NULL THEN
      RAISE EXCEPTION 'CONTRA_REVERSAL_REQUIRED: Cannot cancel reconciliation % with contra_entry_id without reversal period and date', p_recon_id
        USING ERRCODE = '23514';
    END IF;

    PERFORM 1
      FROM ledger.reconciliation_lines rl
      JOIN ledger.reconciliations r
        ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
      JOIN ledger.journal_lines jl
        ON jl.tenant_id = rl.tenant_id AND jl.id = rl.journal_line_id
     WHERE rl.tenant_id = p_tenant_id
       AND jl.journal_entry_id = v_recon.contra_entry_id
       AND r.status = 'ACTIVE'
       AND r.id <> p_recon_id;

    IF FOUND THEN
      RAISE EXCEPTION 'contra_entry_id % is still referenced by another ACTIVE reconciliation', v_recon.contra_entry_id
        USING ERRCODE = '23514';
    END IF;

    SELECT s.storno_je_id, s.storno_entry_no
      INTO v_rev_je_id, v_rev_entry_no
      FROM ledger._reverse_journal_entry_internal(
        p_tenant_id, v_recon.contra_entry_id, p_reversal_period_id,
        p_reversal_date, p_actor_user_id, p_api_key_id, true, p_recon_id
      ) s;
  END IF;

  UPDATE ledger.reconciliations
     SET status                   = 'CANCELLED',
         contra_reversal_entry_id = v_rev_je_id,
         cancelled_by             = p_actor_user_id,
         cancelled_at             = now()
   WHERE tenant_id = p_tenant_id AND id = p_recon_id;

  PERFORM ledger.append_audit_event(
    p_tenant_id,
    'RECON_CANCELLED',
    'reconciliations',
    p_recon_id,
    p_actor_user_id,
    NULL,
    p_api_key_id,
    jsonb_build_object('contra_reversal_entry_id', v_rev_je_id)
  );

  RETURN v_rev_je_id;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.close_fiscal_year(p_tenant_id uuid, p_fiscal_year_id uuid, p_actor_user_id uuid, p_api_key_id uuid DEFAULT NULL::uuid, p_approval_token_id uuid DEFAULT NULL::uuid)
 RETURNS TABLE(closing_je_id uuid, closing_entry_no bigint)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant     UUID := ledger.current_tenant_id();
  v_fy             RECORD;
  v_closing_fp     RECORD;
  v_re_acct_id     UUID;
  v_token          RECORD;
  v_prev_close_id  UUID;
  v_storno_res     RECORD;
  v_new_close_id   UUID := ledger.gen_uuid_v7();
  v_new_entry_no   BIGINT;
  v_pnl            RECORD;
  v_line_no        INT := 0;
  v_net_pnl_signed BIGINT := 0;
BEGIN
  PERFORM ledger.l6_guard_irreversible('CLOSE_FISCAL_YEAR', 'ledger.close_fiscal_year');   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  -- Rank 2 -> 3 -> 4 -> 5 -> 50
  PERFORM 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Actor user % missing or inactive', p_actor_user_id USING ERRCODE = '42501';
  END IF;

  SELECT * INTO v_fy
    FROM ledger.fiscal_years
   WHERE tenant_id = p_tenant_id AND id = p_fiscal_year_id
   FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'fiscal_year % not found', p_fiscal_year_id USING ERRCODE = 'P0002';
  END IF;

  SELECT * INTO v_closing_fp
    FROM ledger.fiscal_periods
   WHERE tenant_id = p_tenant_id
     AND fiscal_year_id = p_fiscal_year_id
     AND period_seq = 14
     AND period_kind = 'CLOSING'
   FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'CLOSING period (period_seq=14) missing for fiscal_year %', v_fy.tax_year
      USING ERRCODE = 'P0002';
  END IF;

  SELECT id INTO v_re_acct_id
    FROM ledger.gl_accounts
   WHERE tenant_id = p_tenant_id AND system_role = 'RETAINED_EARNINGS' AND is_active = true
   FOR SHARE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Active GL account with system_role = RETAINED_EARNINGS is required to close fiscal year'
      USING ERRCODE = 'P0002';
  END IF;

  IF p_approval_token_id IS NOT NULL THEN
    SELECT * INTO v_token
      FROM ledger.approval_tokens
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
     FOR UPDATE;

    IF NOT FOUND OR v_token.action_type <> 'CLOSE_YEAR' OR v_token.target_id <> p_fiscal_year_id
       OR v_token.consumed_at IS NOT NULL OR v_token.expires_at <= now() THEN
      RAISE EXCEPTION 'Invalid/expired/consumed approval_token for CLOSE_YEAR' USING ERRCODE = '42501';
    END IF;

    UPDATE ledger.approval_tokens SET consumed_at = now()
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;
  END IF;

  IF v_closing_fp.gl_status = 'CLOSED' THEN
    UPDATE ledger.fiscal_periods SET gl_status = 'SOFT_CLOSED'
     WHERE tenant_id = p_tenant_id AND id = v_closing_fp.id;
  END IF;

  -- If an unreversed YEAR_END_CLOSE entry already exists in period 14, reverse it first (re-closing after Period 13!)
  SELECT je.id INTO v_prev_close_id
    FROM ledger.journal_entries je
   WHERE je.tenant_id = p_tenant_id
     AND je.fiscal_year_id = p_fiscal_year_id
     AND je.fiscal_period_id = v_closing_fp.id
     AND je.entry_mode = 'YEAR_END_CLOSE'
     AND je.status = 'POSTED'
     AND NOT EXISTS (
       SELECT 1 FROM ledger.journal_entries rev
        WHERE rev.tenant_id = p_tenant_id
          AND rev.reverses_entry_id = je.id
          AND rev.status = 'POSTED'
     )
   LIMIT 1;

  IF v_prev_close_id IS NOT NULL THEN
    SELECT * INTO v_storno_res
      FROM ledger._reverse_journal_entry_internal(
        p_tenant_id, v_prev_close_id, v_closing_fp.id, v_fy.end_date, p_actor_user_id, p_api_key_id, true, NULL
      );
  END IF;

  INSERT INTO ledger.journal_entries (
    id, tenant_id, fiscal_year_id, fiscal_period_id,
    status, sign_mode, entry_mode, entry_type_label,
    posting_date, doc_date, value_date,
    description, created_by, created_via_api_key_id
  ) VALUES (
    v_new_close_id, p_tenant_id, p_fiscal_year_id, v_closing_fp.id,
    'DRAFT', 'POSITIVE', 'YEAR_END_CLOSE', 'סגירת שנה',
    v_fy.end_date, v_fy.end_date, v_fy.end_date,
    left('סגירת תוצאות לשנת מס ' || v_fy.tax_year::text, 50),
    p_actor_user_id, p_api_key_id
  );

  FOR v_pnl IN
    SELECT
      ga.id AS account_id,
      SUM(CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END) AS net_signed
      FROM ledger.journal_lines jl
      JOIN ledger.journal_entries je
        ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
      JOIN ledger.gl_accounts ga
        ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
     WHERE jl.tenant_id = p_tenant_id
       AND je.status = 'POSTED'
       AND je.posting_date BETWEEN v_fy.start_date AND v_fy.end_date
       AND ga.account_class IN ('REVENUE', 'COGS', 'EXPENSE')
     GROUP BY ga.id
    HAVING SUM(CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END) <> 0
     ORDER BY ga.id
  LOOP
    v_line_no := v_line_no + 1;
    v_net_pnl_signed := v_net_pnl_signed + v_pnl.net_signed;

    INSERT INTO ledger.journal_lines (
      tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot
    ) VALUES (
      p_tenant_id, v_new_close_id, v_line_no, v_pnl.account_id,
      CASE WHEN v_pnl.net_signed > 0 THEN 'CREDIT' ELSE 'DEBIT' END,
      ABS(v_pnl.net_signed)
    );
  END LOOP;

  IF v_line_no = 0 THEN
    DELETE FROM ledger.journal_entries WHERE tenant_id = p_tenant_id AND id = v_new_close_id;
    v_new_close_id := NULL;
    v_new_entry_no := NULL;
  ELSE
    IF v_net_pnl_signed <> 0 THEN
      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (
        tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot
      ) VALUES (
        p_tenant_id, v_new_close_id, v_line_no, v_re_acct_id,
        CASE WHEN v_net_pnl_signed > 0 THEN 'DEBIT' ELSE 'CREDIT' END,
        ABS(v_net_pnl_signed)
      );
    END IF;

    v_new_entry_no := ledger._post_entry_internal(
      p_tenant_id, v_new_close_id, p_actor_user_id, p_api_key_id, NULL, true, NULL
    );
  END IF;

  UPDATE ledger.fiscal_periods
     SET gl_status = 'CLOSED'
   WHERE tenant_id = p_tenant_id AND id = v_closing_fp.id;

  UPDATE ledger.fiscal_years
     SET status = 'CLOSED', closed_by = p_actor_user_id, closed_at = now()
   WHERE tenant_id = p_tenant_id AND id = p_fiscal_year_id;

  PERFORM ledger.append_audit_event(
    p_tenant_id,
    'FISCAL_YEAR_CLOSED',
    'fiscal_years',
    p_fiscal_year_id,
    p_actor_user_id,
    NULL,
    p_api_key_id,
    jsonb_build_object(
      'tax_year', v_fy.tax_year,
      'reclosed', (v_prev_close_id IS NOT NULL),
      'closing_je_id', v_new_close_id,
      'closing_entry_no', v_new_entry_no
    )
  );

  RETURN QUERY SELECT v_new_close_id, v_new_entry_no;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.close_period(p_tenant_id uuid, p_fiscal_period_id uuid, p_target_status text, p_actor_user_id uuid, p_api_key_id uuid DEFAULT NULL::uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_old_status TEXT;
BEGIN
  PERFORM ledger.l6_guard_irreversible('CLOSE_PERIOD', 'ledger.close_period');   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  IF p_target_status NOT IN ('SOFT_CLOSED', 'CLOSED') THEN
    RAISE EXCEPTION 'target_status must be SOFT_CLOSED or CLOSED' USING ERRCODE = '22023';
  END IF;

  PERFORM 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Actor user % missing or inactive', p_actor_user_id USING ERRCODE = '42501';
  END IF;

  SELECT gl_status INTO v_old_status
    FROM ledger.fiscal_periods
   WHERE tenant_id = p_tenant_id AND id = p_fiscal_period_id
   FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'fiscal_period % not found', p_fiscal_period_id USING ERRCODE = 'P0002';
  END IF;

  UPDATE ledger.fiscal_periods
     SET gl_status = p_target_status
   WHERE tenant_id = p_tenant_id AND id = p_fiscal_period_id;

  PERFORM ledger.append_audit_event(
    p_tenant_id,
    'PERIOD_CLOSED',
    'fiscal_periods',
    p_fiscal_period_id,
    p_actor_user_id,
    NULL,
    p_api_key_id,
    jsonb_build_object('from_status', v_old_status, 'to_status', p_target_status)
  );
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.create_reconciliation(p_tenant_id uuid, p_account_id uuid, p_recon_date date, p_lines jsonb, p_actor_user_id uuid, p_contra_entry_id uuid DEFAULT NULL::uuid, p_api_key_id uuid DEFAULT NULL::uuid)
 RETURNS TABLE(reconciliation_id uuid, recon_no bigint)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant  UUID := ledger.current_tenant_id();
  v_recon_id    UUID := ledger.gen_uuid_v7();
  v_recon_no    BIGINT;
  v_item        RECORD;
  v_jl          RECORD;
  v_line_signed BIGINT;
  v_existing    BIGINT;
  v_total_sum   BIGINT := 0;
  v_cnt         INT := 0;
  v_line_ids    UUID[];
  v_je_ids      UUID[];
BEGIN
  PERFORM ledger.l6_guard('ledger.reconcile');   -- L6 phase 2 (S1): WRITE
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  IF p_lines IS NULL OR jsonb_typeof(p_lines) <> 'array' OR jsonb_array_length(p_lines) < 2 THEN
    RAISE EXCEPTION 'create_reconciliation requires at least 2 allocation lines'
      USING ERRCODE = '23514';
  END IF;

  SELECT array_agg(DISTINCT (elem->>'journal_line_id')::uuid ORDER BY (elem->>'journal_line_id')::uuid)
    INTO v_line_ids
    FROM jsonb_array_elements(p_lines) AS elem;

  IF array_length(v_line_ids, 1) <> jsonb_array_length(p_lines) THEN
    RAISE EXCEPTION 'Duplicate journal_line_id in reconciliation payload'
      USING ERRCODE = '23505';
  END IF;

  -- Rank 1 -> 2 -> 5 -> 51 -> 52 -> 53 -> 54
  PERFORM 1 FROM ledger.tenants WHERE id = p_tenant_id FOR SHARE;
  PERFORM 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Actor user % missing or inactive', p_actor_user_id USING ERRCODE = '42501';
  END IF;
  PERFORM 1 FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND id = p_account_id FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'GL account % not found', p_account_id USING ERRCODE = 'P0002';
  END IF;

  SELECT array_agg(DISTINCT x.je_id ORDER BY x.je_id)
    INTO v_je_ids
    FROM (
      SELECT jl.journal_entry_id AS je_id
        FROM ledger.journal_lines jl
       WHERE jl.tenant_id = p_tenant_id AND jl.id = ANY(v_line_ids)
      UNION
      SELECT p_contra_entry_id WHERE p_contra_entry_id IS NOT NULL
    ) x;

  PERFORM 1
    FROM ledger.journal_entries
   WHERE tenant_id = p_tenant_id AND id = ANY(v_je_ids)
   ORDER BY id
   FOR SHARE;

  IF p_contra_entry_id IS NOT NULL THEN
    PERFORM 1 FROM ledger.journal_entries
     WHERE tenant_id = p_tenant_id AND id = p_contra_entry_id AND status = 'POSTED';
    IF NOT FOUND THEN
      RAISE EXCEPTION 'contra_entry_id % must be a POSTED journal_entry', p_contra_entry_id
        USING ERRCODE = '23514';
    END IF;
  END IF;

  -- Rank 52: Lock ALL target journal_lines FOR UPDATE in sorted UUID order (Test #14 race guard!)
  PERFORM 1
    FROM ledger.journal_lines
   WHERE tenant_id = p_tenant_id AND id = ANY(v_line_ids)
   ORDER BY id
   FOR UPDATE;

  FOR v_item IN
    SELECT
      (elem->>'journal_line_id')::uuid                       AS journal_line_id,
      (elem->>'allocated_signed_agorot')::bigint             AS alloc_agorot,
      NULLIF(elem->>'allocated_fx_signed_minor', '')::bigint AS alloc_fx
    FROM jsonb_array_elements(p_lines) AS elem
    ORDER BY (elem->>'journal_line_id')::uuid
  LOOP
    SELECT jl.id, jl.account_id, jl.side, jl.base_amount_agorot,
           jl.fx_currency_code, jl.fx_amount_minor, je.status AS je_status
      INTO v_jl
      FROM ledger.journal_lines jl
      JOIN ledger.journal_entries je
        ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
     WHERE jl.tenant_id = p_tenant_id AND jl.id = v_item.journal_line_id;

    IF NOT FOUND THEN
      RAISE EXCEPTION 'journal_line % not found in tenant', v_item.journal_line_id
        USING ERRCODE = 'P0002';
    END IF;

    IF v_jl.je_status <> 'POSTED' THEN
      RAISE EXCEPTION 'Cannot reconcile DRAFT journal_line %', v_item.journal_line_id
        USING ERRCODE = '23514';
    END IF;

    IF v_jl.account_id <> p_account_id THEN
      RAISE EXCEPTION 'journal_line % belongs to account %, expected %',
        v_item.journal_line_id, v_jl.account_id, p_account_id
        USING ERRCODE = '23514';
    END IF;

    IF v_item.alloc_agorot IS NULL OR v_item.alloc_agorot = 0 THEN
      RAISE EXCEPTION 'allocated_signed_agorot must be non-zero'
        USING ERRCODE = '23514';
    END IF;

    v_line_signed := CASE v_jl.side WHEN 'DEBIT' THEN v_jl.base_amount_agorot ELSE -v_jl.base_amount_agorot END;

    IF SIGN(v_item.alloc_agorot) <> SIGN(v_line_signed) THEN
      RAISE EXCEPTION 'Allocation sign (%) does not match journal_line signed amount (%) on line %',
        v_item.alloc_agorot, v_line_signed, v_item.journal_line_id
        USING ERRCODE = '23514';
    END IF;

    SELECT COALESCE(SUM(rl.allocated_signed_agorot), 0)
      INTO v_existing
      FROM ledger.reconciliation_lines rl
      JOIN ledger.reconciliations r
        ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
     WHERE rl.tenant_id = p_tenant_id
       AND rl.journal_line_id = v_item.journal_line_id
       AND r.status = 'ACTIVE'
       AND r.recon_layer = 'INTERNAL';  -- R3-ADJ-05: INTERNAL capacity only

    IF ABS(v_existing + v_item.alloc_agorot) > ABS(v_line_signed) THEN
      RAISE EXCEPTION 'OVER_ALLOCATION: line % has signed %, existing active alloc %, requested %',
        v_item.journal_line_id, v_line_signed, v_existing, v_item.alloc_agorot
        USING ERRCODE = '23514';
    END IF;

    IF v_jl.fx_currency_code IS NULL AND v_item.alloc_fx IS NOT NULL THEN
      RAISE EXCEPTION 'allocated_fx_signed_minor must be NULL for non-FX line %', v_item.journal_line_id
        USING ERRCODE = '23514';
    END IF;

    v_total_sum := v_total_sum + v_item.alloc_agorot;
    v_cnt := v_cnt + 1;
  END LOOP;

  IF v_cnt < 2 OR v_total_sum <> 0 THEN
    RAISE EXCEPTION 'RECON_UNBALANCED: total allocated_signed_agorot must equal 0 (got %)', v_total_sum
      USING ERRCODE = '23514';
  END IF;

  -- Rank 53: Allocate gap-free recon_no
  UPDATE ledger.sequence_counters
     SET last_value = last_value + 1
   WHERE tenant_id = p_tenant_id AND scope_key = 'RECON_INTERNAL'
   RETURNING last_value INTO v_recon_no;

  INSERT INTO ledger.reconciliations (
    id, tenant_id, recon_scope, recon_no, account_id, recon_date,
    contra_entry_id, status, created_by
  ) VALUES (
    v_recon_id, p_tenant_id, 'INTERNAL', v_recon_no, p_account_id, p_recon_date,
    p_contra_entry_id, 'ACTIVE', p_actor_user_id
  );

  INSERT INTO ledger.reconciliation_lines (
    tenant_id, reconciliation_id, journal_line_id,
    allocated_signed_agorot, allocated_fx_signed_minor
  )
  SELECT
    p_tenant_id,
    v_recon_id,
    (elem->>'journal_line_id')::uuid,
    (elem->>'allocated_signed_agorot')::bigint,
    NULLIF(elem->>'allocated_fx_signed_minor', '')::bigint
  FROM jsonb_array_elements(p_lines) AS elem;

  -- Rank 54: Audit log
  PERFORM ledger.append_audit_event(
    p_tenant_id,
    'RECON_CREATED',
    'reconciliations',
    v_recon_id,
    p_actor_user_id,
    NULL,
    p_api_key_id,
    jsonb_build_object('recon_no', v_recon_no, 'account_id', p_account_id, 'line_count', v_cnt)
  );

  RETURN QUERY SELECT v_recon_id, v_recon_no;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.import_document(p_tenant_id uuid, p_import_batch_id uuid, p_doc jsonb, p_lines jsonb, p_payments jsonb, p_actor_user_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant   UUID := ledger.current_tenant_id();
  v_sealed       TIMESTAMPTZ;
  v_doc_id       UUID := ledger.gen_uuid_v7();
  v_status       TEXT;
  v_is_canc      BOOLEAN;
  v_doc_type     CHAR(3);
  v_doc_no       VARCHAR(20);
  v_doc_num      BIGINT;
  v_series_id    UUID;
  v_issue_ts     TIMESTAMPTZ;
BEGIN
  PERFORM ledger.l6_guard_irreversible('IMPORT_DOCUMENT', 'ledger.migration_import');   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT migration_sealed_at INTO v_sealed FROM ledger.tenants WHERE id = p_tenant_id FOR SHARE;
  IF v_sealed IS NOT NULL THEN
    RAISE EXCEPTION 'MIGRATION_WINDOW_SEALED: import_document forbidden after %', v_sealed
      USING ERRCODE = '42501';
  END IF;

  PERFORM 1 FROM ledger.import_batches WHERE tenant_id = p_tenant_id AND id = p_import_batch_id;
  IF NOT FOUND THEN RAISE EXCEPTION 'import_batch % not found', p_import_batch_id USING ERRCODE = 'P0002'; END IF;

  v_doc_type  := (p_doc->>'doc_type')::char(3);
  v_doc_no    := left(p_doc->>'doc_no', 20);
  v_is_canc   := COALESCE((p_doc->>'is_cancelled_1228')::boolean, false);
  v_status    := CASE WHEN v_is_canc THEN 'CANCELLED_BEFORE_ISSUE' ELSE 'FINALIZED' END;
  v_series_id := NULLIF(p_doc->>'series_id', '')::uuid;
  v_doc_num   := NULLIF(regexp_replace(v_doc_no, '\D', '', 'g'), '')::bigint;
  v_issue_ts  := COALESCE(NULLIF(p_doc->>'issue_timestamp', '')::timestamptz, ((p_doc->>'doc_date')::date)::timestamptz);

  INSERT INTO ledger.documents (
    id, tenant_id, doc_type, series_id, branch_id, status, doc_no, doc_no_numeric,
    supplier_doc_no, customer_id, supplier_id,
    snapshot_name, snapshot_vat_id, snapshot_account_key,
    snapshot_street, snapshot_house_no, snapshot_city, snapshot_zip,
    snapshot_country, snapshot_country_code, snapshot_phone,
    doc_date, posting_date, value_date, issue_timestamp, dispatch_timestamp,
    currency_code, fx_rate_micros, fx_total_minor,
    amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
    amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot,
    is_cancelled_1228, legacy_recon_field, import_batch_id, legacy_doc_no,
    created_by, finalized_by
  ) VALUES (
    v_doc_id, p_tenant_id, v_doc_type, v_series_id, NULLIF(p_doc->>'branch_id', '')::uuid,
    v_status, v_doc_no, v_doc_num,
    NULLIF(left(p_doc->>'supplier_doc_no', 20), ''),
    NULLIF(p_doc->>'customer_id', '')::uuid,
    NULLIF(p_doc->>'supplier_id', '')::uuid,
    left(COALESCE(NULLIF(p_doc->>'snapshot_name', ''), 'היסטורי'), 50),
    NULLIF(left(p_doc->>'snapshot_vat_id', 9), ''),
    left(COALESCE(NULLIF(p_doc->>'snapshot_account_key', ''), 'LEGACY'), 15),
    NULLIF(left(p_doc->>'snapshot_street', 50), ''),
    NULLIF(left(p_doc->>'snapshot_house_no', 10), ''),
    NULLIF(left(p_doc->>'snapshot_city', 30), ''),
    NULLIF(left(p_doc->>'snapshot_zip', 8), ''),
    NULLIF(left(p_doc->>'snapshot_country', 30), ''),
    NULLIF(left(p_doc->>'snapshot_country_code', 2), ''),
    NULLIF(left(p_doc->>'snapshot_phone', 15), ''),
    (p_doc->>'doc_date')::date,
    COALESCE(NULLIF(p_doc->>'posting_date', '')::date, (p_doc->>'doc_date')::date),
    COALESCE(NULLIF(p_doc->>'value_date', '')::date, (p_doc->>'doc_date')::date),
    v_issue_ts,
    CASE WHEN v_doc_type IN ('200','205') THEN v_issue_ts ELSE NULL END,
    COALESCE(NULLIF(p_doc->>'currency_code', ''), 'ILS'),
    CASE WHEN COALESCE(NULLIF(p_doc->>'currency_code', ''), 'ILS') <> 'ILS' THEN COALESCE(NULLIF(p_doc->>'fx_rate_micros', '')::bigint, 1000000) ELSE NULL END,
    CASE WHEN COALESCE(NULLIF(p_doc->>'currency_code', ''), 'ILS') <> 'ILS' THEN COALESCE(NULLIF(p_doc->>'fx_total_minor', '')::bigint, 0) ELSE NULL END,
    (p_doc->>'amount_before_discount_agorot')::bigint,
    (p_doc->>'doc_discount_agorot')::bigint,
    COALESCE((p_doc->>'rounding_adjustment_agorot')::bigint, 0),
    (p_doc->>'amount_after_discount_agorot')::bigint,
    (p_doc->>'vat_amount_agorot')::bigint,
    (p_doc->>'total_inc_vat_agorot')::bigint,
    COALESCE((p_doc->>'withholding_tax_agorot')::bigint, 0),
    v_is_canc,
    NULLIF(left(p_doc->>'legacy_recon_field', 10), ''),
    p_import_batch_id,
    left(COALESCE(p_doc->>'legacy_doc_no', v_doc_no), 20),
    COALESCE(NULLIF(p_doc->>'finalized_by', '')::uuid, p_actor_user_id),
    COALESCE(NULLIF(p_doc->>'finalized_by', '')::uuid, p_actor_user_id)
  );

  IF v_series_id IS NOT NULL AND v_doc_num IS NOT NULL THEN
    UPDATE ledger.document_series
       SET last_number = GREATEST(last_number, v_doc_num)
     WHERE tenant_id = p_tenant_id AND id = v_series_id;
  END IF;

  IF p_lines IS NOT NULL AND jsonb_typeof(p_lines) = 'array' AND jsonb_array_length(p_lines) > 0 THEN
    INSERT INTO ledger.document_lines (
      tenant_id, document_id, line_no, transaction_type, sku_snapshot,
      description, manufacturer_name, serial_number, trans_uom_desc,
      quantity_scaled4, unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
      vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
    )
    SELECT
      p_tenant_id, v_doc_id,
      (e->>'line_no')::int,
      COALESCE(NULLIF(e->>'transaction_type', ''), '2'),
      NULLIF(left(e->>'sku_snapshot', 20), ''),
      left(COALESCE(NULLIF(e->>'description', ''), 'פריט'), 30),
      NULLIF(left(e->>'manufacturer_name', 50), ''),
      NULLIF(left(e->>'serial_number', 30), ''),
      left(COALESCE(NULLIF(e->>'trans_uom_desc', ''), 'יחידה'), 20),
      (e->>'quantity_scaled4')::bigint,
      (e->>'unit_price_ex_vat_micros')::bigint,
      GREATEST(0, COALESCE((e->>'line_discount_agorot')::bigint, 0)),
      (e->>'line_total_ex_vat_agorot')::bigint,
      (e->>'vat_rule_id')::uuid,
      LEAST(9999, GREATEST(0, COALESCE((e->>'vat_rate_bps_snapshot')::int, 0))),
      COALESCE((e->>'line_vat_agorot')::bigint, 0)
    FROM jsonb_array_elements(p_lines) e;
  END IF;

  IF p_payments IS NOT NULL AND jsonb_typeof(p_payments) = 'array' AND jsonb_array_length(p_payments) > 0 THEN
    INSERT INTO ledger.document_payments (
      tenant_id, document_id, payment_line_no, payment_method,
      bank_code, bank_branch, bank_account_norm, check_no_norm,
      due_date, amount_agorot, acquirer_code, card_brand_name, credit_tx_type
    )
    SELECT
      p_tenant_id, v_doc_id,
      (e->>'payment_line_no')::int,
      e->>'payment_method',
      NULLIF(e->>'bank_code', '')::int,
      NULLIF(e->>'bank_branch', '')::int,
      NULLIF(e->>'bank_account_norm', ''),
      NULLIF(e->>'check_no_norm', ''),
      NULLIF(e->>'due_date', '')::date,
      (e->>'amount_agorot')::bigint,
      CASE WHEN (e->>'acquirer_code') IN ('1','2','3','4','6') THEN e->>'acquirer_code' ELSE NULL END,
      NULLIF(left(e->>'card_brand_name', 20), ''),
      CASE WHEN (e->>'credit_tx_type') IN ('1','2','3','4','5') THEN e->>'credit_tx_type' ELSE NULL END
    FROM jsonb_array_elements(p_payments) e;
  END IF;

  RETURN v_doc_id;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.import_journal_entry(p_tenant_id uuid, p_import_batch_id uuid, p_fiscal_year_id uuid, p_fiscal_period_id uuid, p_entry jsonb, p_lines jsonb, p_actor_user_id uuid)
 RETURNS TABLE(je_id uuid, entry_no bigint)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_sealed     TIMESTAMPTZ;
  v_je_id      UUID := ledger.gen_uuid_v7();
  v_entry_no   BIGINT;
  v_legacy_no  BIGINT;
  v_sign_mode  TEXT;
  v_sum        BIGINT;
  v_cnt        INT;
  v_neg_cnt    INT;
  v_pos_cnt    INT;
  v_posted_by  UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible('IMPORT_JOURNAL_ENTRY', 'ledger.migration_import');   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT migration_sealed_at INTO v_sealed
    FROM ledger.tenants
   WHERE id = p_tenant_id
   FOR SHARE;

  IF v_sealed IS NOT NULL THEN
    RAISE EXCEPTION 'MIGRATION_WINDOW_SEALED: import_journal_entry forbidden after %', v_sealed
      USING ERRCODE = '42501';
  END IF;

  PERFORM 1 FROM ledger.import_batches
   WHERE tenant_id = p_tenant_id AND id = p_import_batch_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'import_batch % not found', p_import_batch_id USING ERRCODE = 'P0002';
  END IF;

  IF p_lines IS NULL OR jsonb_typeof(p_lines) <> 'array' OR jsonb_array_length(p_lines) < 2 THEN
    RAISE EXCEPTION 'Imported JE requires >= 2 lines' USING ERRCODE = '23514';
  END IF;

  v_sign_mode := COALESCE(p_entry->>'sign_mode', 'POSITIVE');
  v_posted_by := COALESCE(NULLIF(p_entry->>'posted_by', '')::uuid, p_actor_user_id);

  SELECT
    COUNT(*),
    COALESCE(SUM(CASE (e->>'side') WHEN 'DEBIT' THEN (e->>'base_amount_agorot')::bigint ELSE -(e->>'base_amount_agorot')::bigint END), 0),
    COUNT(*) FILTER (WHERE (e->>'base_amount_agorot')::bigint < 0),
    COUNT(*) FILTER (WHERE (e->>'base_amount_agorot')::bigint > 0)
    INTO v_cnt, v_sum, v_neg_cnt, v_pos_cnt
    FROM jsonb_array_elements(p_lines) e;

  IF v_cnt < 2 OR v_sum <> 0 THEN
    RAISE EXCEPTION 'Imported JE unbalanced: cnt=%, sum=%', v_cnt, v_sum USING ERRCODE = '23514';
  END IF;
  IF (v_sign_mode = 'POSITIVE' AND v_neg_cnt > 0) OR (v_sign_mode = 'NEGATIVE' AND v_pos_cnt > 0) THEN
    RAISE EXCEPTION 'Imported JE sign_mode % violated', v_sign_mode USING ERRCODE = '23514';
  END IF;

  v_legacy_no := NULLIF(p_entry->>'legacy_entry_no', '')::bigint;
  IF v_legacy_no IS NOT NULL AND v_legacy_no BETWEEN 1 AND 9999999999 THEN
    v_entry_no := v_legacy_no;
    UPDATE ledger.sequence_counters
       SET last_value = GREATEST(last_value, v_entry_no)
     WHERE tenant_id = p_tenant_id AND scope_key = 'JE';
  ELSE
    UPDATE ledger.sequence_counters
       SET last_value = last_value + 1
     WHERE tenant_id = p_tenant_id AND scope_key = 'JE'
     RETURNING last_value INTO v_entry_no;
  END IF;

  INSERT INTO ledger.journal_entries (
    id, tenant_id, fiscal_year_id, fiscal_period_id, branch_id,
    entry_no, batch_no, status, sign_mode, entry_mode, entry_type_label,
    posting_date, doc_date, value_date, legacy_created_on,
    ref_1, ref_1_doc_type, ref_2, ref_2_doc_type, description,
    source_system, external_ref, import_batch_id, legacy_entry_no,
    created_by, posted_by, posted_at
  ) VALUES (
    v_je_id, p_tenant_id, p_fiscal_year_id, p_fiscal_period_id,
    NULLIF(p_entry->>'branch_id', '')::uuid,
    v_entry_no,
    NULLIF(p_entry->>'batch_no', '')::int,
    'POSTED',
    v_sign_mode,
    COALESCE(p_entry->>'entry_mode', 'GENERAL'),
    left(COALESCE(p_entry->>'entry_type_label', 'כללי'), 15),
    (p_entry->>'posting_date')::date,
    COALESCE(NULLIF(p_entry->>'doc_date', '')::date, (p_entry->>'posting_date')::date),
    COALESCE(NULLIF(p_entry->>'value_date', '')::date, (p_entry->>'posting_date')::date),
    NULLIF(p_entry->>'legacy_created_on', '')::date,
    NULLIF(left(p_entry->>'ref_1', 20), ''),
    NULLIF(left(p_entry->>'ref_1_doc_type', 3), ''),
    NULLIF(left(p_entry->>'ref_2', 20), ''),
    NULLIF(left(p_entry->>'ref_2_doc_type', 3), ''),
    NULLIF(left(p_entry->>'description', 50), ''),
    NULLIF(p_entry->>'source_system', ''),
    NULLIF(p_entry->>'external_ref', ''),
    p_import_batch_id,
    v_legacy_no,
    v_posted_by,
    v_posted_by,
    now()
  );

  INSERT INTO ledger.journal_lines (
    tenant_id, journal_entry_id, line_no, account_id, counter_account_id,
    side, base_amount_agorot, fx_currency_code, fx_amount_minor, fx_rate_micros,
    quantity_scaled, line_value_date, line_ref_1, line_ref_2, line_memo,
    legacy_recon1, legacy_recon2
  )
  SELECT
    p_tenant_id,
    v_je_id,
    (e->>'line_no')::int,
    (e->>'account_id')::uuid,
    NULLIF(e->>'counter_account_id', '')::uuid,
    e->>'side',
    (e->>'base_amount_agorot')::bigint,
    NULLIF(e->>'fx_currency_code', ''),
    NULLIF(e->>'fx_amount_minor', '')::bigint,
    NULLIF(e->>'fx_rate_micros', '')::bigint,
    COALESCE(NULLIF(e->>'quantity_scaled', '')::bigint, 0),
    NULLIF(e->>'line_value_date', '')::date,
    NULLIF(left(e->>'line_ref_1', 20), ''),
    NULLIF(left(e->>'line_ref_2', 20), ''),
    NULLIF(left(e->>'line_memo', 50), ''),
    NULLIF(left(e->>'legacy_recon1', 10), ''),
    NULLIF(left(e->>'legacy_recon2', 10), '')
  FROM jsonb_array_elements(p_lines) e;

  RETURN QUERY SELECT v_je_id, v_entry_no;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.net_customer_supplier_balances(p_tenant_id uuid, p_supplier_id uuid, p_fiscal_period_id uuid, p_posting_date date, p_net_amount_agorot bigint, p_customer_allocs jsonb DEFAULT NULL::jsonb, p_supplier_allocs jsonb DEFAULT NULL::jsonb, p_actor_user_id uuid DEFAULT NULL::uuid, p_api_key_id uuid DEFAULT NULL::uuid, p_approval_token_id uuid DEFAULT NULL::uuid)
 RETURNS TABLE(netting_je_id uuid, netting_entry_no bigint, customer_recon_id uuid, supplier_recon_id uuid)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant      UUID := ledger.current_tenant_id();
  v_sup             ledger.suppliers%ROWTYPE;
  v_cust            ledger.customers%ROWTYPE;
  v_fp              RECORD;
  v_tok             RECORD;
  v_je_id           UUID := ledger.gen_uuid_v7();
  v_entry_no        BIGINT;
  v_dr_line_id      UUID := ledger.gen_uuid_v7();
  v_cr_line_id      UUID := ledger.gen_uuid_v7();
  v_cust_recon_id   UUID := NULL;
  v_sup_recon_id    UUID := NULL;
  v_cust_recon_no   BIGINT;
  v_sup_recon_no    BIGINT;
  v_cust_lines_full JSONB;
  v_sup_lines_full  JSONB;
BEGIN
  PERFORM ledger.l6_guard_irreversible('NET_CUSTOMER_SUPPLIER_BALANCES', 'ledger.net_balances', NULL, NULL, 'JE', p_net_amount_agorot, p_supplier_id);   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  IF p_net_amount_agorot IS NULL OR p_net_amount_agorot <= 0 THEN
    RAISE EXCEPTION 'p_net_amount_agorot must be positive' USING ERRCODE = '23514';
  END IF;

  -- Pre-read supplier -> customer link to obey Canonical Lock Order (1 -> 2 -> 4 -> 5 -> 11.customers -> 13.suppliers!)
  SELECT * INTO v_sup FROM ledger.suppliers WHERE tenant_id = p_tenant_id AND id = p_supplier_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Supplier % not found', p_supplier_id USING ERRCODE = 'P0002';
  END IF;
  IF v_sup.linked_customer_id IS NULL THEN
    RAISE EXCEPTION 'SUPPLIER_NOT_LINKED_TO_CUSTOMER: Set suppliers.linked_customer_id before netting'
      USING ERRCODE = '23514';
  END IF;

  -- Rank 1: tenants (FOR NO KEY UPDATE — matches _post_entry_internal, zero lock upgrade!)
  PERFORM 1 FROM ledger.tenants WHERE id = p_tenant_id AND lifecycle_status = 'ACTIVE' FOR NO KEY UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'TENANT_NOT_ACTIVE' USING ERRCODE = '42501'; END IF;

  -- Rank 2: users
  PERFORM 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Actor user % missing or inactive', p_actor_user_id USING ERRCODE = '42501'; END IF;

  -- Rank 4: fiscal_periods
  SELECT id, fiscal_year_id INTO v_fp
    FROM ledger.fiscal_periods
   WHERE tenant_id = p_tenant_id AND id = p_fiscal_period_id
   FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'fiscal_period % not found', p_fiscal_period_id USING ERRCODE = 'P0002'; END IF;

  -- Rank 11: customers BEFORE Rank 13: suppliers!
  SELECT * INTO v_cust FROM ledger.customers WHERE tenant_id = p_tenant_id AND id = v_sup.linked_customer_id FOR UPDATE;
  SELECT * INTO v_sup  FROM ledger.suppliers WHERE tenant_id = p_tenant_id AND id = p_supplier_id FOR UPDATE;

  -- Rank 50: approval_token (optional)
  IF p_approval_token_id IS NOT NULL THEN
    SELECT action_type, consumed_at, expires_at INTO v_tok
      FROM ledger.approval_tokens
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
     FOR UPDATE;
    IF NOT FOUND OR v_tok.action_type <> 'NET_CUSTOMER_SUPPLIER' OR v_tok.consumed_at IS NOT NULL OR v_tok.expires_at <= now() THEN
      RAISE EXCEPTION 'Invalid NET_CUSTOMER_SUPPLIER approval token' USING ERRCODE = '42501';
    END IF;
    UPDATE ledger.approval_tokens SET consumed_at = now()
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;
  END IF;

  -- Create & post balanced PARTY_NETTING JE (DR Supplier AP / CR Customer AR)
  INSERT INTO ledger.journal_entries (
    id, tenant_id, fiscal_year_id, fiscal_period_id,
    status, sign_mode, entry_mode, entry_type_label,
    posting_date, doc_date, value_date,
    ref_1, ref_2, description, created_by, created_via_api_key_id
  ) VALUES (
    v_je_id, p_tenant_id, v_fp.fiscal_year_id, v_fp.id,
    'DRAFT', 'POSITIVE', 'PARTY_NETTING', 'קיזוז לקוח-ספק',
    p_posting_date, p_posting_date, p_posting_date,
    left(v_cust.customer_no, 20), left(v_sup.supplier_no, 20),
    left('קיזוז ' || v_cust.customer_no || ' <-> ' || v_sup.supplier_no, 50),
    p_actor_user_id, p_api_key_id
  );

  INSERT INTO ledger.journal_lines (
    id, tenant_id, journal_entry_id, line_no, account_id, counter_account_id, side, base_amount_agorot
  ) VALUES
    (v_dr_line_id, p_tenant_id, v_je_id, 1, v_sup.gl_account_id,  v_cust.gl_account_id, 'DEBIT',  p_net_amount_agorot),
    (v_cr_line_id, p_tenant_id, v_je_id, 2, v_cust.gl_account_id, v_sup.gl_account_id,  'CREDIT', p_net_amount_agorot);

  v_entry_no := ledger._post_entry_internal(
    p_tenant_id, v_je_id, p_actor_user_id, p_api_key_id, NULL, true, NULL
  );

  -- Optional atomic INTERNAL reconciliation on Customer AR (pairs open AR DR lines with new CR -net_amount!)
  IF p_customer_allocs IS NOT NULL AND jsonb_array_length(p_customer_allocs) > 0 THEN
    v_cust_lines_full := p_customer_allocs || jsonb_build_array(
      jsonb_build_object('journal_line_id', v_cr_line_id, 'allocated_signed_agorot', -p_net_amount_agorot)
    );
    SELECT r.reconciliation_id, r.recon_no INTO v_cust_recon_id, v_cust_recon_no
      FROM ledger.create_reconciliation(
        p_tenant_id, v_cust.gl_account_id, p_posting_date, v_cust_lines_full, p_actor_user_id, NULL, p_api_key_id
      ) r;
  END IF;

  -- Optional atomic INTERNAL reconciliation on Supplier AP (pairs open AP CR lines with new DR +net_amount!)
  IF p_supplier_allocs IS NOT NULL AND jsonb_array_length(p_supplier_allocs) > 0 THEN
    v_sup_lines_full := p_supplier_allocs || jsonb_build_array(
      jsonb_build_object('journal_line_id', v_dr_line_id, 'allocated_signed_agorot', p_net_amount_agorot)
    );
    SELECT r.reconciliation_id, r.recon_no INTO v_sup_recon_id, v_sup_recon_no
      FROM ledger.create_reconciliation(
        p_tenant_id, v_sup.gl_account_id, p_posting_date, v_sup_lines_full, p_actor_user_id, NULL, p_api_key_id
      ) r;
  END IF;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'CUSTOMER_SUPPLIER_NETTED', 'journal_entries', v_je_id, p_actor_user_id, NULL, p_api_key_id,
    jsonb_build_object(
      'customer_id', v_cust.id,
      'supplier_id', v_sup.id,
      'net_amount_agorot', p_net_amount_agorot,
      'entry_no', v_entry_no,
      'customer_recon_id', v_cust_recon_id,
      'supplier_recon_id', v_sup_recon_id
    )
  );

  RETURN QUERY SELECT v_je_id, v_entry_no, v_cust_recon_id, v_sup_recon_id;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.post_entry(p_tenant_id uuid, p_je_id uuid, p_actor_user_id uuid, p_api_key_id uuid DEFAULT NULL::uuid, p_approval_token_id uuid DEFAULT NULL::uuid)
 RETURNS bigint
 LANGUAGE sql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
  SELECT ledger.l6_guard_irreversible('POST_JE', 'ledger.post_je', NULL, NULL, 'JE', (SELECT sum(jl.base_amount_agorot) FROM ledger.journal_lines jl WHERE jl.tenant_id = ledger.current_tenant_id() AND jl.journal_entry_id = p_je_id AND jl.side = 'DEBIT')::bigint);   -- L6 phase 2 (S1): IRR
  SELECT ledger._post_entry_internal(
    p_tenant_id, p_je_id, p_actor_user_id, p_api_key_id, p_approval_token_id, false, NULL
  );
$function$;

CREATE OR REPLACE FUNCTION ledger.record_withholding_tax_entry(p_tenant_id uuid, p_supplier_id uuid, p_payment_date date, p_deduction_type_code character, p_system1000_section_no smallint, p_net_payment_ex_vat_agorot bigint, p_vat_paid_to_supplier_agorot bigint, p_gross_payment_inc_vat_agorot bigint, p_tax_withheld_agorot bigint, p_withholding_rate_pct_applied smallint, p_journal_entry_id uuid, p_actor_user_id uuid, p_surtax_all_sources_agorot bigint DEFAULT 0, p_surtax_capital_agorot bigint DEFAULT 0, p_bank_withheld_tax_agorot bigint DEFAULT 0, p_override_approval_token_id uuid DEFAULT NULL::uuid, p_reverses_ledger_id uuid DEFAULT NULL::uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_id         UUID := ledger.gen_uuid_v7();
BEGIN
  PERFORM ledger.l6_guard_irreversible('RECORD_WITHHOLDING_TAX_ENTRY', 'ledger.withholding_tax', NULL, NULL, NULL, NULL, p_supplier_id);   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  INSERT INTO ledger.withholding_tax_ledger (
    id, tenant_id, supplier_id, payment_date, deduction_type_code, system1000_section_no,
    net_payment_ex_vat_agorot, vat_paid_to_supplier_agorot, gross_payment_inc_vat_agorot,
    tax_withheld_agorot, surtax_all_sources_agorot, surtax_capital_agorot, bank_withheld_tax_agorot,
    withholding_rate_pct_applied, override_approval_token_id, journal_entry_id, reverses_ledger_id, created_by
  ) VALUES (
    v_id, p_tenant_id, p_supplier_id, p_payment_date, p_deduction_type_code, p_system1000_section_no,
    p_net_payment_ex_vat_agorot, p_vat_paid_to_supplier_agorot, p_gross_payment_inc_vat_agorot,
    p_tax_withheld_agorot, COALESCE(p_surtax_all_sources_agorot, 0), COALESCE(p_surtax_capital_agorot, 0),
    COALESCE(p_bank_withheld_tax_agorot, 0), p_withholding_rate_pct_applied, p_override_approval_token_id,
    p_journal_entry_id, p_reverses_ledger_id, p_actor_user_id
  );
  RETURN v_id;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.reopen_period(p_tenant_id uuid, p_fiscal_period_id uuid, p_actor_user_id uuid, p_approval_token_id uuid, p_api_key_id uuid DEFAULT NULL::uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_fp         RECORD;
  v_fy_status  TEXT;
  v_token      RECORD;
BEGIN
  PERFORM ledger.l6_guard_irreversible('REOPEN_PERIOD', 'ledger.reopen_period');   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  PERFORM 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Actor user % missing or inactive', p_actor_user_id USING ERRCODE = '42501';
  END IF;

  SELECT fiscal_year_id, gl_status, period_kind
    INTO v_fp
    FROM ledger.fiscal_periods
   WHERE tenant_id = p_tenant_id AND id = p_fiscal_period_id;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'fiscal_period % not found', p_fiscal_period_id USING ERRCODE = 'P0002';
  END IF;

  SELECT status INTO v_fy_status
    FROM ledger.fiscal_years
   WHERE tenant_id = p_tenant_id AND id = v_fp.fiscal_year_id
   FOR SHARE;

  IF v_fy_status = 'CLOSED' AND v_fp.period_kind <> 'ADJUSTMENT' THEN
    RAISE EXCEPTION 'Cannot reopen non-adjustment period of a CLOSED fiscal year'
      USING ERRCODE = '42501';
  END IF;

  PERFORM 1 FROM ledger.fiscal_periods
   WHERE tenant_id = p_tenant_id AND id = p_fiscal_period_id
   FOR UPDATE;

  SELECT * INTO v_token
    FROM ledger.approval_tokens
   WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
   FOR UPDATE;

  IF NOT FOUND OR v_token.action_type <> 'REOPEN_PERIOD' OR v_token.target_id <> p_fiscal_period_id
     OR v_token.consumed_at IS NOT NULL OR v_token.expires_at <= now() THEN
    RAISE EXCEPTION 'Invalid/expired/consumed approval_token for REOPEN_PERIOD'
      USING ERRCODE = '42501';
  END IF;

  UPDATE ledger.approval_tokens SET consumed_at = now()
   WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;

  UPDATE ledger.fiscal_periods
     SET gl_status = 'OPEN'
   WHERE tenant_id = p_tenant_id AND id = p_fiscal_period_id;

  PERFORM ledger.append_audit_event(
    p_tenant_id,
    'PERIOD_REOPENED',
    'fiscal_periods',
    p_fiscal_period_id,
    p_actor_user_id,
    NULL,
    p_api_key_id,
    jsonb_build_object('from_status', v_fp.gl_status, 'to_status', 'OPEN')
  );
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.reverse_journal_entry(p_tenant_id uuid, p_orig_je_id uuid, p_fiscal_period_id uuid, p_posting_date date, p_actor_user_id uuid, p_api_key_id uuid DEFAULT NULL::uuid)
 RETURNS TABLE(storno_je_id uuid, storno_entry_no bigint)
 LANGUAGE sql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
  SELECT ledger.l6_guard_irreversible('REVERSE_JOURNAL_ENTRY', 'ledger.post_je', NULL, NULL, 'JE', (SELECT sum(jl.base_amount_agorot) FROM ledger.journal_lines jl WHERE jl.tenant_id = ledger.current_tenant_id() AND jl.journal_entry_id = p_orig_je_id AND jl.side = 'DEBIT')::bigint);   -- L6 phase 2 (S1): IRR
  SELECT * FROM ledger._reverse_journal_entry_internal(
    p_tenant_id, p_orig_je_id, p_fiscal_period_id, p_posting_date, p_actor_user_id, p_api_key_id, false, NULL
  );
$function$;

CREATE OR REPLACE FUNCTION ledger.seal_migration(p_tenant_id uuid, p_actor_user_id uuid, p_api_key_id uuid DEFAULT NULL::uuid)
 RETURNS timestamp with time zone
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_sealed_at  TIMESTAMPTZ;
BEGIN
  PERFORM ledger.l6_guard_irreversible('SEAL_MIGRATION', 'ledger.migration_seal');   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT migration_sealed_at INTO v_sealed_at
    FROM ledger.tenants
   WHERE id = p_tenant_id
   FOR UPDATE;

  IF v_sealed_at IS NULL THEN
    v_sealed_at := now();
    UPDATE ledger.tenants
       SET migration_sealed_at = v_sealed_at
     WHERE id = p_tenant_id;

    PERFORM ledger.append_audit_event(
      p_tenant_id,
      'MIGRATION_SEALED',
      'tenants',
      p_tenant_id,
      p_actor_user_id,
      NULL,
      p_api_key_id,
      jsonb_build_object('sealed_at', v_sealed_at)
    );
  END IF;

  RETURN v_sealed_at;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.v_gl_export_b100(p_from date, p_to date)
 RETURNS TABLE(tenant_id uuid, entry_no bigint, line_no integer, batch_no integer, entry_type_label character varying, ref_1 character varying, ref_1_doc_type character, ref_2 character varying, ref_2_doc_type character, description character varying, posting_date date, value_date date, account_no character varying, counter_account_no character varying, dc_indicator character, fx_currency_code character, fx_minor_units smallint, base_amount_agorot bigint, fx_amount_minor bigint, quantity_scaled bigint, reconciliation_1 character varying, reconciliation_2 character varying, branch_code character varying, entry_creation_date date, operator_username character varying)
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
  SELECT ledger.l6_guard('ledger.read');   -- L6 phase 2 (S1): READ
  SELECT
    je.tenant_id,
    je.entry_no,
    jl.line_no,
    COALESCE(je.batch_no, 0)::INTEGER AS batch_no,
    je.entry_type_label,
    COALESCE(NULLIF(jl.line_ref_1, ''), je.ref_1) AS ref_1,
    je.ref_1_doc_type,
    COALESCE(NULLIF(jl.line_ref_2, ''), je.ref_2) AS ref_2,
    je.ref_2_doc_type,
    COALESCE(NULLIF(jl.line_memo, ''), je.description) AS description,
    je.posting_date,
    COALESCE(jl.line_value_date, je.value_date) AS value_date,
    ga.account_no,
    ca.account_no AS counter_account_no,
    (CASE jl.side WHEN 'DEBIT' THEN '1' ELSE '2' END)::CHAR(1) AS dc_indicator,
    jl.fx_currency_code,
    cur.minor_units AS fx_minor_units,
    jl.base_amount_agorot,
    jl.fx_amount_minor,
    jl.quantity_scaled,
    COALESCE(
      (
        SELECT MAX(r.recon_no)::text
          FROM ledger.reconciliation_lines rl
          JOIN ledger.reconciliations r
            ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
         WHERE rl.tenant_id = jl.tenant_id
           AND rl.journal_line_id = jl.id
           AND r.recon_scope = 'INTERNAL'
           AND r.status = 'ACTIVE'
           AND r.recon_date <= p_to
      ),
      jl.legacy_recon1
    )::VARCHAR(10) AS reconciliation_1,
    COALESCE(
      (
        SELECT MAX(r.recon_no)::text
          FROM ledger.reconciliation_lines rl
          JOIN ledger.reconciliations r
            ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
         WHERE rl.tenant_id = jl.tenant_id
           AND rl.journal_line_id = jl.id
           AND r.recon_layer = 'EXTERNAL'
           AND r.status = 'ACTIVE'
           AND r.recon_date <= p_to
      ),
      jl.legacy_recon2
    )::VARCHAR(10) AS reconciliation_2,  -- R3-ADJ-05: B100 field 1372 = EXTERNAL layer
    b.branch_code,
    COALESCE(je.legacy_created_on, (je.system_created_at AT TIME ZONE 'Asia/Jerusalem')::date) AS entry_creation_date,
    u.username AS operator_username
  FROM ledger.journal_lines jl
  JOIN ledger.journal_entries je
    ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
  JOIN ledger.fiscal_periods fp
    ON fp.tenant_id = je.tenant_id AND fp.id = je.fiscal_period_id
  JOIN ledger.gl_accounts ga
    ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
  LEFT JOIN ledger.gl_accounts ca
    ON ca.tenant_id = jl.tenant_id AND ca.id = jl.counter_account_id
  LEFT JOIN ledger.currencies cur
    ON cur.code = jl.fx_currency_code
  LEFT JOIN ledger.branches b
    ON b.tenant_id = je.tenant_id AND b.id = je.branch_id
  JOIN ledger.users u
    ON u.tenant_id = je.tenant_id AND u.id = je.posted_by
  WHERE je.status = 'POSTED'
    AND je.posting_date BETWEEN p_from AND p_to
    AND NOT (je.posting_date = p_from AND fp.period_kind = 'OPENING')
    AND fp.period_kind <> 'CLOSING'
  ORDER BY je.entry_no, jl.line_no;
$function$;

CREATE OR REPLACE FUNCTION ledger.v_gl_export_b110(p_from date, p_to date)
 RETURNS TABLE(tenant_id uuid, account_no character varying, account_name character varying, trial_balance_code character varying, trial_balance_desc character varying, street character varying, house_no character varying, city character varying, zip character varying, country character varying, country_code character, parent_account_no character varying, opening_balance_agorot bigint, total_debit_agorot bigint, total_credit_agorot bigint, form_6111_code character, counterparty_vat_id character, branch_code character varying, opening_balance_fx bigint, opening_fx_currency character, opening_fx_minor_units smallint)
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
  SELECT ledger.l6_guard('ledger.read');   -- L6 phase 2 (S1): READ
  WITH tb AS (
    SELECT * FROM ledger.v_trial_balance(p_from, p_to, false)
  ),
  fx_open AS (
    SELECT
      jl.tenant_id,
      jl.account_id,
      SUM(CASE jl.side WHEN 'DEBIT' THEN jl.fx_amount_minor ELSE -jl.fx_amount_minor END)::BIGINT AS fx_open_minor,
      MIN(jl.fx_currency_code)::CHAR(3) AS fx_ccy
    FROM ledger.journal_lines jl
    JOIN ledger.journal_entries je
      ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
    JOIN ledger.fiscal_periods fp
      ON fp.tenant_id = je.tenant_id AND fp.id = je.fiscal_period_id
    WHERE je.status = 'POSTED'
      AND jl.fx_currency_code IS NOT NULL
      AND (je.posting_date < p_from OR (je.posting_date = p_from AND fp.period_kind = 'OPENING'))
    GROUP BY jl.tenant_id, jl.account_id
    HAVING COUNT(DISTINCT jl.fx_currency_code) = 1
  )
  SELECT
    ga.tenant_id,
    ga.account_no,
    ga.account_name,
    ga.trial_balance_code,
    ga.trial_balance_desc,
    ga.street,
    ga.house_no,
    ga.city,
    ga.zip,
    ga.country,
    ga.country_code,
    pa.account_no AS parent_account_no,
    tb.opening_balance_agorot,
    tb.period_debit_agorot  AS total_debit_agorot,
    tb.period_credit_agorot AS total_credit_agorot,
    CASE
      WHEN tb.closing_balance_agorot < 0 AND ga.form_6111_code_credit IS NOT NULL THEN ga.form_6111_code_credit
      WHEN tb.closing_balance_agorot > 0 AND ga.form_6111_code_debit  IS NOT NULL THEN ga.form_6111_code_debit
      ELSE ga.form_6111_code
    END AS form_6111_code,
    ga.counterparty_vat_id,
    b.branch_code,
    CASE WHEN ga.is_single_fx_currency THEN COALESCE(fxo.fx_open_minor, 0) ELSE NULL END AS opening_balance_fx,
    CASE WHEN ga.is_single_fx_currency THEN COALESCE(fxo.fx_ccy, CASE WHEN ga.default_currency <> 'ILS' THEN ga.default_currency ELSE NULL END) ELSE NULL END AS opening_fx_currency,
    cur.minor_units AS opening_fx_minor_units
  FROM ledger.gl_accounts ga
  JOIN tb
    ON tb.tenant_id = ga.tenant_id AND tb.account_id = ga.id
  LEFT JOIN ledger.gl_accounts pa
    ON pa.tenant_id = ga.tenant_id AND pa.id = ga.parent_account_id
  LEFT JOIN ledger.branches b
    ON b.tenant_id = ga.tenant_id AND b.id = ga.branch_id
  LEFT JOIN fx_open fxo
    ON fxo.tenant_id = ga.tenant_id AND fxo.account_id = ga.id
  LEFT JOIN ledger.currencies cur
    ON cur.code = COALESCE(fxo.fx_ccy, ga.default_currency)
  ORDER BY ga.account_no;
$function$;

CREATE OR REPLACE FUNCTION ledger.v_trial_balance(p_from date, p_to date, p_include_closing boolean DEFAULT false)
 RETURNS TABLE(tenant_id uuid, account_id uuid, account_no character varying, account_name character varying, account_class text, normal_side text, subledger_kind text, trial_balance_code character varying, trial_balance_desc character varying, form_6111_code character, form_6111_code_credit character, form_6111_code_debit character, opening_balance_agorot bigint, period_debit_agorot bigint, period_credit_agorot bigint, closing_balance_agorot bigint)
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
  SELECT ledger.l6_guard('ledger.read');   -- L6 phase 2 (S1): READ
  WITH posted_lines AS (
    SELECT
      jl.tenant_id,
      jl.account_id,
      jl.side,
      jl.base_amount_agorot,
      je.posting_date,
      fp.period_kind
    FROM ledger.journal_lines jl
    JOIN ledger.journal_entries je
      ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
    JOIN ledger.fiscal_periods fp
      ON fp.tenant_id = je.tenant_id AND fp.id = je.fiscal_period_id
    WHERE je.status = 'POSTED'
      AND je.posting_date <= p_to
  ),
  agg AS (
    SELECT
      pl.tenant_id,
      pl.account_id,
      COALESCE(SUM(
        CASE WHEN pl.side = 'DEBIT' THEN pl.base_amount_agorot ELSE -pl.base_amount_agorot END
      ) FILTER (
        WHERE pl.posting_date < p_from
           OR (pl.posting_date = p_from AND pl.period_kind = 'OPENING')
      ), 0)::BIGINT AS opening_balance_agorot,
      COALESCE(SUM(pl.base_amount_agorot) FILTER (
        WHERE pl.side = 'DEBIT'
          AND pl.posting_date BETWEEN p_from AND p_to
          AND NOT (pl.posting_date = p_from AND pl.period_kind = 'OPENING')
          AND (p_include_closing OR pl.period_kind <> 'CLOSING')
      ), 0)::BIGINT AS period_debit_agorot,
      COALESCE(SUM(pl.base_amount_agorot) FILTER (
        WHERE pl.side = 'CREDIT'
          AND pl.posting_date BETWEEN p_from AND p_to
          AND NOT (pl.posting_date = p_from AND pl.period_kind = 'OPENING')
          AND (p_include_closing OR pl.period_kind <> 'CLOSING')
      ), 0)::BIGINT AS period_credit_agorot
    FROM posted_lines pl
    GROUP BY pl.tenant_id, pl.account_id
  )
  SELECT
    ga.tenant_id,
    ga.id AS account_id,
    ga.account_no,
    ga.account_name,
    ga.account_class,
    ga.normal_side,
    ga.subledger_kind,
    ga.trial_balance_code,
    ga.trial_balance_desc,
    ga.form_6111_code,
    ga.form_6111_code_credit,
    ga.form_6111_code_debit,
    COALESCE(a.opening_balance_agorot, 0)::BIGINT AS opening_balance_agorot,
    COALESCE(a.period_debit_agorot, 0)::BIGINT    AS period_debit_agorot,
    COALESCE(a.period_credit_agorot, 0)::BIGINT   AS period_credit_agorot,
    (COALESCE(a.opening_balance_agorot, 0) + COALESCE(a.period_debit_agorot, 0) - COALESCE(a.period_credit_agorot, 0))::BIGINT AS closing_balance_agorot
  FROM ledger.gl_accounts ga
  LEFT JOIN agg a
    ON a.tenant_id = ga.tenant_id AND a.account_id = ga.id
  ORDER BY ga.account_no;
$function$;

CREATE OR REPLACE FUNCTION ledger.v_trial_balance_dynamic(p_from date, p_to date, p_include_closing boolean DEFAULT false)
 RETURNS TABLE(tenant_id uuid, account_id uuid, account_no character varying, account_name character varying, account_class text, normal_side text, subledger_kind text, trial_balance_code character varying, trial_balance_desc character varying, form_6111_code character, form_6111_code_credit character, form_6111_code_debit character, opening_balance_agorot bigint, period_debit_agorot bigint, period_credit_agorot bigint, closing_balance_agorot bigint)
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
  SELECT ledger.l6_guard('ledger.read');   -- L6 phase 2 (S1): READ
  WITH target_fy AS (
    SELECT
      fy.tenant_id,
      fy.start_date AS fy_start_date
    FROM ledger.fiscal_years fy
    WHERE p_from BETWEEN fy.start_date AND fy.end_date
  ),
  posted_lines AS (
    SELECT
      jl.tenant_id,
      jl.account_id,
      ga.account_class,
      jl.side,
      jl.base_amount_agorot,
      je.posting_date,
      fp.period_kind,
      COALESCE(tf.fy_start_date, date_trunc('year', p_from)::date) AS fy_start_date
    FROM ledger.journal_lines jl
    JOIN ledger.journal_entries je
      ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
    JOIN ledger.fiscal_periods fp
      ON fp.tenant_id = je.tenant_id AND fp.id = je.fiscal_period_id
    JOIN ledger.gl_accounts ga
      ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
    LEFT JOIN target_fy tf
      ON tf.tenant_id = jl.tenant_id
    WHERE je.status = 'POSTED'
      AND je.posting_date <= p_to
  ),
  prior_unclosed_pnl AS (
    SELECT
      pl.tenant_id,
      COALESCE(SUM(
        CASE WHEN pl.side = 'DEBIT' THEN pl.base_amount_agorot ELSE -pl.base_amount_agorot END
      ), 0)::BIGINT AS unclosed_pnl_signed_agorot
    FROM posted_lines pl
    WHERE pl.account_class IN ('REVENUE', 'COGS', 'EXPENSE')
      AND pl.posting_date < pl.fy_start_date
    GROUP BY pl.tenant_id
  ),
  agg AS (
    SELECT
      pl.tenant_id,
      pl.account_id,
      COALESCE(SUM(
        CASE WHEN pl.side = 'DEBIT' THEN pl.base_amount_agorot ELSE -pl.base_amount_agorot END
      ) FILTER (
        WHERE (
          (pl.account_class NOT IN ('REVENUE', 'COGS', 'EXPENSE')
            AND (pl.posting_date < p_from OR (pl.posting_date = p_from AND pl.period_kind = 'OPENING')))
          OR
          (pl.account_class IN ('REVENUE', 'COGS', 'EXPENSE')
            AND pl.posting_date >= pl.fy_start_date
            AND pl.posting_date < p_from)
        )
      ), 0)::BIGINT AS raw_opening_agorot,
      COALESCE(SUM(pl.base_amount_agorot) FILTER (
        WHERE pl.side = 'DEBIT'
          AND pl.posting_date BETWEEN p_from AND p_to
          AND NOT (pl.posting_date = p_from AND pl.period_kind = 'OPENING')
          AND (p_include_closing OR pl.period_kind <> 'CLOSING')
      ), 0)::BIGINT AS period_debit_agorot,
      COALESCE(SUM(pl.base_amount_agorot) FILTER (
        WHERE pl.side = 'CREDIT'
          AND pl.posting_date BETWEEN p_from AND p_to
          AND NOT (pl.posting_date = p_from AND pl.period_kind = 'OPENING')
          AND (p_include_closing OR pl.period_kind <> 'CLOSING')
      ), 0)::BIGINT AS period_credit_agorot
    FROM posted_lines pl
    GROUP BY pl.tenant_id, pl.account_id
  )
  SELECT
    ga.tenant_id,
    ga.id AS account_id,
    ga.account_no,
    ga.account_name,
    ga.account_class,
    ga.normal_side,
    ga.subledger_kind,
    ga.trial_balance_code,
    ga.trial_balance_desc,
    ga.form_6111_code,
    ga.form_6111_code_credit,
    ga.form_6111_code_debit,
    (
      COALESCE(a.raw_opening_agorot, 0)
      + CASE WHEN ga.system_role = 'RETAINED_EARNINGS' THEN COALESCE(pup.unclosed_pnl_signed_agorot, 0) ELSE 0 END
    )::BIGINT AS opening_balance_agorot,
    COALESCE(a.period_debit_agorot, 0)::BIGINT  AS period_debit_agorot,
    COALESCE(a.period_credit_agorot, 0)::BIGINT AS period_credit_agorot,
    (
      COALESCE(a.raw_opening_agorot, 0)
      + CASE WHEN ga.system_role = 'RETAINED_EARNINGS' THEN COALESCE(pup.unclosed_pnl_signed_agorot, 0) ELSE 0 END
      + COALESCE(a.period_debit_agorot, 0)
      - COALESCE(a.period_credit_agorot, 0)
    )::BIGINT AS closing_balance_agorot
  FROM ledger.gl_accounts ga
  LEFT JOIN agg a
    ON a.tenant_id = ga.tenant_id AND a.account_id = ga.id
  LEFT JOIN prior_unclosed_pnl pup
    ON pup.tenant_id = ga.tenant_id
  ORDER BY ga.account_no;
$function$;
