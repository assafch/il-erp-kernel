-- ============================================================================
-- 0311 — Layer 6 phase 2, lane S2 (Ring 3: banking, treasury, payments): permission guards on the manifest S2 functions.
--
-- Each body below is pg_get_functiondef from a fresh full migrate of main (0001-0299), with ONE added line: the first
-- statement after BEGIN is PERFORM ledger.l6_guard(...) (READ / WRITE) or ledger.l6_guard_irreversible(...)
-- (IRREVERSIBLE). Nothing else changes. CREATE OR REPLACE keeps owner, SECURITY DEFINER, search_path, volatility and ACL.
--
-- Scope passed to the guard (lane B limits apply):
--   payment runs: doc_type PAYMENT_RUN; counterparty = the run's supplier when the run has exactly one supplier, else NULL
--   (a counterparty-scoped user is then refused: fail closed). approve_payment_run alone passes the amount (sum of
--   net_payable_agorot, ILS agorot), so MAX_PAYMENT_RUN_AGOROT, the 24 h velocity cap and the usage row apply once,
--   at the approval decision. Dispatch, settlement and returns pass no amount (no second usage row).
--   supplier bank change: counterparty = the supplier. Checks: counterparty = the check's customer. Mandate activation:
--   counterparty = the mandate's customer.
-- The scope subqueries filter on ledger.current_tenant_id(), never on p_tenant_id: the guard runs before
-- r3_require_tenant and il_erp_guard bypasses RLS, so a foreign p_tenant_id must never feed another tenant's run total
-- (or supplier / customer) into the check or its error message.
-- Worker-callable jobs (generate_recon_suggestions, verify_feed_batch_continuity, run_consent_expiry_alerts are
-- granted to il_erp_treasury_worker) use the existing system.worker_jobs code: it is the only fitting code that the
-- SYSTEM_WORKER role holds (l6_guard rule 2).
-- Classification table: tests/layer6-s2/SWEEP.md. Catalog rows: 0310.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- accept_recon_suggestion: IRREVERSIBLE / recon.match
CREATE OR REPLACE FUNCTION ledger.accept_recon_suggestion(p_tenant_id uuid, p_suggestion_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_s     ledger.recon_suggestions%ROWTYPE;
  v_tx    ledger.bank_feed_transactions%ROWTYPE;
  v_rule  ledger.recon_rules%ROWTYPE;
  v_bank  RECORD;
  v_date  DATE;
  v_je    UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible('ACCEPT_RECON_SUGGESTION', 'recon.match');   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_s FROM ledger.recon_suggestions WHERE tenant_id = p_tenant_id AND id = p_suggestion_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R3_SUGGESTION_NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;
  IF v_s.status <> 'PENDING' THEN
    RAISE EXCEPTION 'R3_SUGGESTION_NOT_PENDING: suggestion is %', v_s.status USING ERRCODE = '55000';
  END IF;
  SELECT * INTO v_tx FROM ledger.bank_feed_transactions WHERE tenant_id = p_tenant_id AND id = v_s.feed_tx_id;
  v_date := COALESCE(v_tx.booking_date, v_tx.tx_date);

  IF v_s.suggestion_kind = 'MATCH_PAYMENT_RUN' THEN
    v_je := ledger.settle_payment_run(p_tenant_id, v_s.suggested_target_id, v_s.feed_tx_id);  -- all run checks + locks
  ELSIF v_s.suggestion_kind = 'CREATE_BANK_FEE' THEN
    SELECT b.gl_account_id, b.currency_code INTO v_bank FROM ledger.bank_accounts b
     WHERE b.tenant_id = p_tenant_id AND b.id = v_tx.bank_account_id;
    SELECT * INTO v_rule FROM ledger.recon_rules WHERE tenant_id = p_tenant_id AND id = v_s.suggested_rule_id;
    PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[v_date], ARRAY[v_rule.target_gl_account_id, v_bank.gl_account_id]);
    SELECT * INTO v_rule FROM ledger.recon_rules WHERE tenant_id = p_tenant_id AND id = v_s.suggested_rule_id FOR SHARE;
    IF v_rule.status <> 'ACTIVE' THEN
      RAISE EXCEPTION 'R3_SUGGESTION_RULE_INACTIVE: rule % is %', v_rule.rule_name, v_rule.status USING ERRCODE = '55000';
    END IF;
    SELECT * INTO v_tx FROM ledger.bank_feed_transactions WHERE tenant_id = p_tenant_id AND id = v_s.feed_tx_id FOR UPDATE;  -- 35
    IF NOT ledger._r3_rule_matches(v_rule, v_tx) THEN
      RAISE EXCEPTION 'R3_SUGGESTION_RULE_NO_LONGER_MATCHES: rule % does not match the line', v_rule.rule_name USING ERRCODE = '55000';
    END IF;
    IF v_rule.requires_tax_invoice THEN
      RAISE EXCEPTION 'R3_SUGGESTION_NEEDS_TAX_INVOICE: rule % needs a supplier tax invoice (700); book it in Ring 2', v_rule.rule_name
        USING ERRCODE = '55000';
    END IF;
    IF v_tx.currency_code <> 'ILS' OR v_bank.currency_code <> 'ILS' THEN
      RAISE EXCEPTION 'R3_SUGGESTION_FEE_FX: an automatic bank fee is ILS only' USING ERRCODE = '0A000';
    END IF;
    v_je := ledger._r3_post_je(p_tenant_id, v_actor, 'BANK_FEE_INTEREST', v_date, 'Bank fee: ' || v_rule.rule_name,
              'TREASURY:BANK_FEE', 'FEE:' || v_tx.id,
              jsonb_build_array(jsonb_build_object('account_id', v_rule.target_gl_account_id, 'side', 'DEBIT', 'amount', v_tx.amount_minor, 'memo', 'fee'),
                                jsonb_build_object('account_id', v_bank.gl_account_id, 'side', 'CREDIT', 'amount', v_tx.amount_minor, 'memo', 'bank')), NULL);
    INSERT INTO ledger.bank_feed_tx_claims (tenant_id, bank_feed_tx_id, claim_kind, journal_entry_id, claimed_signed_minor, claimed_signed_base_agorot)
    VALUES (p_tenant_id, v_tx.id, 'BANK_FEE', v_je, -v_tx.amount_minor, -v_tx.amount_minor);
  ELSE
    RAISE EXCEPTION 'R3_SUGGESTION_KIND_UNSUPPORTED: %', v_s.suggestion_kind USING ERRCODE = '0A000';
  END IF;

  UPDATE ledger.recon_suggestions SET status = 'ACCEPTED', decided_by = v_actor, decided_at = now()
   WHERE tenant_id = p_tenant_id AND id = p_suggestion_id AND status = 'PENDING';
  IF NOT FOUND THEN  -- decided concurrently: undo everything above
    RAISE EXCEPTION 'R3_SUGGESTION_NOT_PENDING: decided concurrently' USING ERRCODE = '40001';
  END IF;
  RETURN v_je;
END;
$function$;

-- activate_masav_mandate: IRREVERSIBLE / payments.debit_approve
CREATE OR REPLACE FUNCTION ledger.activate_masav_mandate(p_tenant_id uuid, p_mandate_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_m     ledger.customer_masav_mandates%ROWTYPE;
BEGIN
  PERFORM ledger.l6_guard_irreversible('ACTIVATE_MASAV_MANDATE', 'payments.debit_approve', NULL, NULL, NULL, NULL, (SELECT m.customer_id FROM ledger.customer_masav_mandates m WHERE m.tenant_id = ledger.current_tenant_id() AND m.id = p_mandate_id));   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  PERFORM 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = v_actor FOR SHARE;                -- 2
  SELECT * INTO v_m FROM ledger.customer_masav_mandates WHERE tenant_id = p_tenant_id AND id = p_mandate_id FOR UPDATE;  -- 24
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R3_MANDATE_NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;
  IF v_m.status <> 'PENDING_BANK' THEN
    RAISE EXCEPTION 'R3_MANDATE_NOT_PENDING: mandate % is %', v_m.mandate_ref, v_m.status USING ERRCODE = '55000';
  END IF;
  IF v_m.created_by = v_actor THEN
    RAISE EXCEPTION 'R3_SELF_APPROVAL: the user who filed mandate % cannot activate it', v_m.mandate_ref USING ERRCODE = '42501';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = v_actor
                   AND is_active AND NOT is_system AND role IN ('OWNER','BOOKKEEPER')) THEN
    RAISE EXCEPTION 'R3_APPROVER_INVALID: only an active OWNER/BOOKKEEPER activates a mandate' USING ERRCODE = '42501';
  END IF;
  UPDATE ledger.customer_masav_mandates SET status = 'ACTIVE', approved_by = v_actor, approved_at = now()
   WHERE tenant_id = p_tenant_id AND id = p_mandate_id;
END;
$function$;

-- approve_masav_debit_run: IRREVERSIBLE / payments.debit_approve
CREATE OR REPLACE FUNCTION ledger.approve_masav_debit_run(p_tenant_id uuid, p_run_id uuid, p_token_id uuid)
 RETURNS bytea
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor    UUID;
  v_run      ledger.masav_debit_runs%ROWTYPE;
  v_approver UUID;
  v_n        INTEGER;
  v_sum      BIGINT;
  v_sha      BYTEA;
BEGIN
  PERFORM ledger.l6_guard_irreversible('APPROVE_MASAV_DEBIT_RUN', 'payments.debit_approve');   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  PERFORM 1 FROM ledger.customer_masav_mandates m                                                     -- 24 mandates
   WHERE m.tenant_id = p_tenant_id
     AND m.id IN (SELECT i.mandate_id FROM ledger.masav_debit_run_items i WHERE i.tenant_id = p_tenant_id AND i.masav_debit_run_id = p_run_id)
   ORDER BY m.id FOR SHARE;
  SELECT * INTO v_run FROM ledger.masav_debit_runs WHERE tenant_id = p_tenant_id AND id = p_run_id FOR UPDATE;  -- 24 runs
  IF NOT FOUND OR v_run.status <> 'SUBMITTED' THEN
    RAISE EXCEPTION 'R3_DEBIT_RUN_NOT_SUBMITTED: debit run is %', COALESCE(v_run.status, 'missing') USING ERRCODE = '55000';
  END IF;
  PERFORM 1 FROM ledger.masav_debit_run_items WHERE tenant_id = p_tenant_id AND masav_debit_run_id = p_run_id ORDER BY id FOR UPDATE;
  SELECT count(*), COALESCE(sum(debit_agorot), 0) INTO v_n, v_sum
    FROM ledger.masav_debit_run_items WHERE tenant_id = p_tenant_id AND masav_debit_run_id = p_run_id;
  IF v_n <> v_run.item_count OR v_sum <> v_run.total_debit_agorot THEN
    RAISE EXCEPTION 'R3_MASAV_CONTROL_MISMATCH: run says %/%, items are %/%', v_run.item_count, v_run.total_debit_agorot, v_n, v_sum
      USING ERRCODE = '23514';
  END IF;
  PERFORM ledger._r3_debit_items_check(p_tenant_id, p_run_id);
  -- maker-checker: the approver differs from the user who built the run
  v_approver := ledger._r3_consume_token(p_tenant_id, p_token_id, 'APPROVE_MASAV_DEBIT_RUN', p_run_id, v_run.created_by);  -- 50
  v_sha := ledger._r3_debit_payload_sha256(p_tenant_id, p_run_id, false);
  UPDATE ledger.masav_debit_runs
     SET status = 'APPROVED', approved_by = v_approver, approved_at = now(), approval_token_id = p_token_id,
         approved_payload_sha256 = v_sha, revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_run_id;
  RETURN v_sha;
END;
$function$;

-- approve_payment_run: IRREVERSIBLE / payments.approve_masav
CREATE OR REPLACE FUNCTION ledger.approve_payment_run(p_tenant_id uuid, p_run_id uuid, p_token_id uuid)
 RETURNS bigint
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor    UUID;
  v_run      ledger.payment_runs%ROWTYPE;
  v_approver UUID;
  v_no       BIGINT;
BEGIN
  PERFORM ledger.l6_guard_irreversible('APPROVE_PAYMENT_RUN', 'payments.approve_masav', NULL, NULL, 'PAYMENT_RUN', (SELECT COALESCE(sum(i.net_payable_agorot), 0)::bigint FROM ledger.payment_run_items i WHERE i.tenant_id = ledger.current_tenant_id() AND i.payment_run_id = p_run_id), (SELECT CASE WHEN count(DISTINCT i.supplier_id) = 1 THEN (array_agg(i.supplier_id))[1] END FROM ledger.payment_run_items i WHERE i.tenant_id = ledger.current_tenant_id() AND i.payment_run_id = p_run_id));   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_run FROM ledger.payment_runs WHERE tenant_id = p_tenant_id AND id = p_run_id FOR UPDATE;
  IF NOT FOUND OR v_run.status <> 'PENDING_APPROVAL' THEN
    RAISE EXCEPTION 'R3_RUN_NOT_PENDING' USING ERRCODE = '55000';
  END IF;
  -- bank details must not have moved since the items were stamped
  IF ledger._r3_run_payload_sha256(p_tenant_id, p_run_id, true) <> ledger._r3_run_payload_sha256(p_tenant_id, p_run_id, false) THEN
    RAISE EXCEPTION 'R3_RUN_SNAPSHOT_STALE: a supplier bank changed after the run was built; rebuild the run' USING ERRCODE = '40001';
  END IF;
  PERFORM ledger._r3_wht_cert_gate(p_tenant_id, p_run_id);
  -- DUAL: the token approver must differ from the run creator (ck_payment_runs_dual as well)
  v_approver := ledger._r3_consume_token(p_tenant_id, p_token_id, 'APPROVE_PAYMENT_RUN', p_run_id, v_run.created_by);
  UPDATE ledger.sequence_counters SET last_value = last_value + 1
   WHERE tenant_id = p_tenant_id AND scope_key = 'PAYMENT_RUN' RETURNING last_value INTO v_no;
  IF v_no IS NULL THEN
    INSERT INTO ledger.sequence_counters (tenant_id, scope_key, last_value) VALUES (p_tenant_id, 'PAYMENT_RUN', 1)
    ON CONFLICT (tenant_id, scope_key) DO UPDATE SET last_value = ledger.sequence_counters.last_value + 1
    RETURNING last_value INTO v_no;
  END IF;
  UPDATE ledger.payment_runs
     SET status = 'APPROVED', run_no = v_no, approved_by = v_approver, approval_token_id = p_token_id, approved_at = now(),
         approved_payload_sha256 = ledger._r3_run_payload_sha256(p_tenant_id, p_run_id, false), revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_run_id;
  RETURN v_no;
END;
$function$;

-- approve_recon_rule: IRREVERSIBLE / recon.approve
CREATE OR REPLACE FUNCTION ledger.approve_recon_rule(p_tenant_id uuid, p_rule_id uuid, p_token_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor    UUID;
  v_rule     ledger.recon_rules%ROWTYPE;
  v_approver UUID;
  v_solo     BOOLEAN;
BEGIN
  PERFORM ledger.l6_guard_irreversible('APPROVE_RECON_RULE', 'recon.approve');   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_rule FROM ledger.recon_rules WHERE tenant_id = p_tenant_id AND id = p_rule_id FOR UPDATE;
  IF NOT FOUND OR v_rule.status <> 'PENDING_APPROVAL' THEN
    RAISE EXCEPTION 'R3_RECON_RULE_NOT_PENDING' USING ERRCODE = '55000';
  END IF;
  SELECT solo_owner_mode INTO v_solo FROM ledger.tenants WHERE id = p_tenant_id;
  IF NOT v_solo AND v_actor = v_rule.created_by THEN
    RAISE EXCEPTION 'R3_SELF_APPROVAL: the rule author cannot activate it' USING ERRCODE = '42501';
  END IF;
  v_approver := ledger._r3_consume_token(p_tenant_id, p_token_id, 'APPROVE_RECON_RULE', p_rule_id, v_rule.created_by);
  UPDATE ledger.recon_rules
     SET status = 'ACTIVE', approved_by = v_approver, approval_token_id = p_token_id, approved_at = now(),
         revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_rule_id;
END;
$function$;

-- approve_supplier_bank_change: IRREVERSIBLE / treasury.supplier_bank_change
CREATE OR REPLACE FUNCTION ledger.approve_supplier_bank_change(p_tenant_id uuid, p_request_id uuid, p_token_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor    UUID;
  v_req      ledger.supplier_bank_change_requests%ROWTYPE;
  v_approver UUID;
  v_solo     BOOLEAN;
BEGIN
  PERFORM ledger.l6_guard_irreversible('APPROVE_SUPPLIER_BANK_CHANGE', 'treasury.supplier_bank_change', NULL, NULL, NULL, NULL, (SELECT r.supplier_id FROM ledger.supplier_bank_change_requests r WHERE r.tenant_id = ledger.current_tenant_id() AND r.id = p_request_id));   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  PERFORM ledger.l6a_money_gate(p_tenant_id, ARRAY[v_actor]);  -- L6 lane A money gate (#9), rank 1 before the rank-15 lock
  SELECT * INTO v_req FROM ledger.supplier_bank_change_requests
   WHERE tenant_id = p_tenant_id AND id = p_request_id FOR UPDATE;
  IF NOT FOUND OR v_req.status <> 'PENDING_APPROVAL' THEN
    RAISE EXCEPTION 'R3_SBCR_NOT_PENDING' USING ERRCODE = '55000';
  END IF;
  PERFORM ledger.l6a_money_actors_active(p_tenant_id, ARRAY[v_req.requested_by]);  -- L6 lane A (#7)
  SELECT solo_owner_mode INTO v_solo FROM ledger.tenants WHERE id = p_tenant_id;
  IF NOT v_solo AND v_actor = v_req.requested_by THEN
    RAISE EXCEPTION 'R3_SELF_APPROVAL: the requester cannot approve its own bank change' USING ERRCODE = '42501';
  END IF;
  v_approver := ledger._r3_consume_token(p_tenant_id, p_token_id, 'APPROVE_SUPPLIER_BANK_CHANGE', p_request_id, v_req.requested_by);
  PERFORM 1 FROM ledger.suppliers WHERE tenant_id = p_tenant_id AND id = v_req.supplier_id FOR UPDATE;
  UPDATE ledger.suppliers
     SET bank_code = v_req.new_bank_code, bank_branch = v_req.new_bank_branch, bank_account = v_req.new_bank_account,
         iban = v_req.new_iban, bic_swift = v_req.new_bic_swift
   WHERE tenant_id = p_tenant_id AND id = v_req.supplier_id;
  UPDATE ledger.supplier_bank_change_requests
     SET status = 'APPROVED', approved_by = v_approver, approval_token_id = p_token_id, decided_at = now(),
         revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_request_id;
END;
$function$;

-- bounce_cleared_check: IRREVERSIBLE / bank.checks
CREATE OR REPLACE FUNCTION ledger.bounce_cleared_check(p_tenant_id uuid, p_check_id uuid, p_feed_tx_id uuid, p_reason text)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_chk   ledger.checks%ROWTYPE;
  v_cmp   ledger.check_maturity_postings%ROWTYPE;
  v_tx    ledger.bank_feed_transactions%ROWTYPE;
  v_cust  RECORD;
  v_bank  UUID;
  v_date  DATE;
  v_je    UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible('BOUNCE_CLEARED_CHECK', 'bank.checks', NULL, NULL, NULL, NULL, (SELECT k.customer_id FROM ledger.checks k WHERE k.tenant_id = ledger.current_tenant_id() AND k.id = p_check_id));   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_chk FROM ledger.checks WHERE tenant_id = p_tenant_id AND id = p_check_id;
  SELECT * INTO v_tx FROM ledger.bank_feed_transactions WHERE tenant_id = p_tenant_id AND id = p_feed_tx_id;
  IF v_chk.id IS NULL OR v_tx.id IS NULL THEN
    RAISE EXCEPTION 'R3_CHECK_NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;
  SELECT c.id, c.gl_account_id, c.billing_customer_id INTO v_cust FROM ledger.customers c
   WHERE c.tenant_id = p_tenant_id AND c.id = v_chk.customer_id;
  SELECT * INTO v_cmp FROM ledger.check_maturity_postings
   WHERE tenant_id = p_tenant_id AND check_id = p_check_id AND reversal_je_id IS NULL;
  SELECT gl_account_id INTO v_bank FROM ledger.bank_accounts WHERE tenant_id = p_tenant_id AND id = v_cmp.bank_account_id;
  v_date := v_tx.booking_date;
  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[v_date], ARRAY[v_bank, v_cust.gl_account_id]);
  PERFORM 1 FROM ledger.customers WHERE tenant_id = p_tenant_id AND id = COALESCE(v_cust.billing_customer_id, v_cust.id)
   FOR UPDATE;                                                                                                    -- 11 (as bounce_check)
  SELECT * INTO v_chk FROM ledger.checks WHERE tenant_id = p_tenant_id AND id = p_check_id FOR UPDATE;          -- 28
  IF v_chk.status <> 'CLEARED' OR v_cmp.id IS NULL THEN
    RAISE EXCEPTION 'R3_CHECK_NOT_CLEARED: check % is % (a check still in custody bounces via bounce_check)', v_chk.check_no_norm, v_chk.status
      USING ERRCODE = '55000';
  END IF;
  IF v_tx.bank_account_id IS DISTINCT FROM v_cmp.bank_account_id OR v_tx.direction <> 'OUTFLOW'
     OR v_tx.amount_minor <> v_chk.base_agorot OR v_date < v_chk.cleared_at THEN
    RAISE EXCEPTION 'R3_CHECK_BOUNCE_LINE: the return is an outflow of % on the bank that cleared the check, on or after clearing',
      v_chk.base_agorot USING ERRCODE = '23514';
  END IF;
  INSERT INTO ledger.bank_feed_tx_claims (tenant_id, bank_feed_tx_id, claim_kind, check_id, claimed_signed_minor, claimed_signed_base_agorot)
  VALUES (p_tenant_id, p_feed_tx_id, 'CHECK_BOUNCE', p_check_id, -v_chk.base_agorot, -v_chk.base_agorot);         -- 35
  -- the bank already paid the check out of custody into the account: the return comes out of the BANK, custody stays 0
  v_je := ledger._r3_post_je(p_tenant_id, v_actor, 'RECEIPT_REVERSAL', v_date, left('Check ' || v_chk.check_no_norm || ' returned: ' || COALESCE(p_reason, ''), 100),
            'TREASURY:CHECK_BOUNCE', 'CHKBOUNCE:' || p_check_id || ':' || p_feed_tx_id,
            jsonb_build_array(
              jsonb_build_object('account_id', v_cust.gl_account_id, 'side', 'DEBIT', 'amount', v_chk.base_agorot, 'memo', 'customer'),
              jsonb_build_object('account_id', v_bank, 'side', 'CREDIT', 'amount', v_chk.base_agorot, 'memo', 'bank')), NULL);
  UPDATE ledger.checks SET status = 'BOUNCED' WHERE tenant_id = p_tenant_id AND id = p_check_id;
  PERFORM ledger._r3_check_event(p_tenant_id, p_check_id, 'BOUNCED', NULL, v_je, v_date, p_reason, v_cmp.bank_account_id, v_actor);
  RETURN v_je;
END;
$function$;

-- cancel_treasury_transfer: IRREVERSIBLE / treasury.transfers
CREATE OR REPLACE FUNCTION ledger.cancel_treasury_transfer(p_tenant_id uuid, p_transfer_id uuid, p_cancel_date date, p_reason text)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_tt    ledger.treasury_transfers%ROWTYPE;
  v_src   UUID;
  v_cit   UUID;
  v_je    UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible('CANCEL_TREASURY_TRANSFER', 'treasury.transfers');   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  IF p_reason IS NULL OR length(btrim(p_reason)) = 0 THEN
    RAISE EXCEPTION 'R3_TT_CANCEL_REASON_REQUIRED' USING ERRCODE = '23514';
  END IF;
  SELECT * INTO v_tt FROM ledger.treasury_transfers WHERE tenant_id = p_tenant_id AND id = p_transfer_id;
  IF v_tt.id IS NULL THEN
    RAISE EXCEPTION 'R3_TT_NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;
  v_src := ledger._r3_tt_side_account(p_tenant_id, v_tt.source_bank_account_id, v_tt.source_cashbox_id);
  v_cit := ledger._r3_role_account(p_tenant_id, 'CASH_IN_TRANSIT');
  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[p_cancel_date], ARRAY[v_src, v_cit]);
  SELECT * INTO v_tt FROM ledger.treasury_transfers WHERE tenant_id = p_tenant_id AND id = p_transfer_id FOR UPDATE;  -- 35
  IF v_tt.status IN ('SETTLED','CANCELLED') THEN
    RAISE EXCEPTION 'R3_TT_FINAL: transfer is %', v_tt.status USING ERRCODE = '55000';
  END IF;
  IF v_tt.status = 'INITIATED' THEN
    UPDATE ledger.treasury_transfers SET status = 'CANCELLED', revision = revision + 1
     WHERE tenant_id = p_tenant_id AND id = p_transfer_id;
    RETURN NULL;
  END IF;
  PERFORM 1 FROM ledger.bank_feed_tx_claims                                                                       -- 35
   WHERE tenant_id = p_tenant_id AND treasury_transfer_id = p_transfer_id AND status = 'ACTIVE' ORDER BY id FOR UPDATE;
  v_je := ledger._r3_post_je(p_tenant_id, v_actor, 'INTER_BANK_TRANSFER', p_cancel_date,
            left('Treasury transfer cancelled: ' || p_reason, 100), 'TREASURY:TRANSFER', 'TT1R:' || p_transfer_id,
            jsonb_build_array(
              jsonb_build_object('account_id', v_src, 'side', 'DEBIT', 'amount', v_tt.source_base_agorot,
                                 'fx_currency_code', CASE WHEN v_tt.source_currency_code <> 'ILS' THEN v_tt.source_currency_code END,
                                 'fx_amount_minor', CASE WHEN v_tt.source_currency_code <> 'ILS' THEN v_tt.source_amount_minor END,
                                 'fx_rate_micros', CASE WHEN v_tt.source_currency_code <> 'ILS'
                                   THEN ledger.round_half_up_div(v_tt.source_base_agorot::numeric * 1000000, v_tt.source_amount_minor) END,
                                 'memo', 'source back'),
              jsonb_build_object('account_id', v_cit, 'side', 'CREDIT', 'amount', v_tt.source_base_agorot, 'memo', 'cash in transit')), NULL);
  UPDATE ledger.bank_feed_tx_claims SET status = 'RELEASED', release_je_id = v_je
   WHERE tenant_id = p_tenant_id AND treasury_transfer_id = p_transfer_id AND status = 'ACTIVE';
  UPDATE ledger.treasury_transfers SET status = 'CANCELLED', leg1_reversal_je_id = v_je, revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_transfer_id;
  RETURN v_je;
END;
$function$;

-- clear_deposited_checks: IRREVERSIBLE / bank.checks
CREATE OR REPLACE FUNCTION ledger.clear_deposited_checks(p_tenant_id uuid, p_deposit_doc_id uuid, p_check_ids uuid[], p_feed_tx_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor   UUID;
  v_doc     RECORD;
  v_tx      ledger.bank_feed_transactions%ROWTYPE;
  v_bank    UUID;
  v_custody UUID;
  v_date    DATE;
  v_chk     RECORD;
  v_n       INTEGER := 0;
  v_total   BIGINT := 0;
  v_lines   JSONB;
  v_je      UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible('CLEAR_DEPOSITED_CHECKS', 'bank.checks');   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  IF p_check_ids IS NULL OR cardinality(p_check_ids) = 0
     OR cardinality(p_check_ids) <> (SELECT count(DISTINCT x) FROM unnest(p_check_ids) x) THEN
    RAISE EXCEPTION 'R3_CHECK_LIST_INVALID: empty or repeated check ids' USING ERRCODE = '22023';
  END IF;
  SELECT id, doc_type, status, deposited_bank_account_id INTO v_doc FROM ledger.documents
   WHERE tenant_id = p_tenant_id AND id = p_deposit_doc_id;
  IF v_doc.doc_type IS DISTINCT FROM '420' OR v_doc.status <> 'FINALIZED' OR v_doc.deposited_bank_account_id IS NULL THEN
    RAISE EXCEPTION 'R3_DEPOSIT_NOT_FINAL: maturity needs a FINALIZED 420 with its deposit bank account' USING ERRCODE = '23514';
  END IF;
  SELECT * INTO v_tx FROM ledger.bank_feed_transactions WHERE tenant_id = p_tenant_id AND id = p_feed_tx_id;
  IF v_tx.id IS NULL OR v_tx.bank_account_id IS DISTINCT FROM v_doc.deposited_bank_account_id THEN
    RAISE EXCEPTION 'R3_CHECK_WRONG_BANK: the 420 was deposited to another bank account' USING ERRCODE = '23514';
  END IF;
  IF v_tx.direction <> 'INFLOW' OR v_tx.currency_code <> 'ILS' THEN
    RAISE EXCEPTION 'R3_CHECK_MATURITY_LINE: maturity is an ILS inflow' USING ERRCODE = '23514';
  END IF;
  v_date := v_tx.booking_date;
  SELECT gl_account_id INTO v_bank FROM ledger.bank_accounts WHERE tenant_id = p_tenant_id AND id = v_doc.deposited_bank_account_id;
  v_custody := ledger._resolve_gl_rule(p_tenant_id, '420', 'INTERNAL', NULL, 'BANK_CUSTODY', v_date);
  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[v_date], ARRAY[v_bank, v_custody]);
  PERFORM 1 FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_deposit_doc_id FOR SHARE;           -- 26
  v_lines := jsonb_build_array();
  FOR v_chk IN SELECT c.* FROM ledger.checks c                                                                 -- 28
                WHERE c.tenant_id = p_tenant_id AND c.id = ANY (p_check_ids) ORDER BY c.id FOR UPDATE
  LOOP
    IF v_chk.direction <> 'INCOMING' OR v_chk.status <> 'DEPOSITED_CUSTODY' OR v_chk.currency_code <> 'ILS'
       OR NOT EXISTS (SELECT 1 FROM ledger.document_payments dp
                       WHERE dp.tenant_id = p_tenant_id AND dp.document_id = p_deposit_doc_id AND dp.check_id = v_chk.id) THEN
      RAISE EXCEPTION 'R3_CHECK_NOT_IN_CUSTODY: check % is % and must sit in custody under this 420', v_chk.check_no_norm, v_chk.status
        USING ERRCODE = '55000';
    END IF;
    v_n := v_n + 1;
    v_total := v_total + v_chk.base_agorot;
    v_lines := v_lines || jsonb_build_object('account_id', v_custody, 'side', 'CREDIT', 'amount', v_chk.base_agorot,
                                             'memo', 'check ' || v_chk.check_no_norm);
  END LOOP;
  IF v_n <> cardinality(p_check_ids) THEN
    RAISE EXCEPTION 'R3_CHECK_NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;
  IF v_total <> v_tx.amount_minor THEN
    RAISE EXCEPTION 'R3_CHECK_MATURITY_AMOUNT_MISMATCH: checks % vs bank line %', v_total, v_tx.amount_minor USING ERRCODE = '23514';
  END IF;
  FOR v_chk IN SELECT c.* FROM ledger.checks c WHERE c.tenant_id = p_tenant_id AND c.id = ANY (p_check_ids) ORDER BY c.id LOOP
    INSERT INTO ledger.bank_feed_tx_claims (tenant_id, bank_feed_tx_id, claim_kind, check_id, claimed_signed_minor, claimed_signed_base_agorot)
    VALUES (p_tenant_id, p_feed_tx_id, 'CHECK_MATURITY', v_chk.id, v_chk.base_agorot, v_chk.base_agorot);     -- 35
  END LOOP;
  v_je := ledger._r3_post_je(p_tenant_id, v_actor, 'CHECK_MATURITY', v_date, 'Deposited checks matured (' || v_n || ')',
            'TREASURY:CHECK_MATURITY', 'CHKMAT:' || p_feed_tx_id,
            jsonb_build_array(jsonb_build_object('account_id', v_bank, 'side', 'DEBIT', 'amount', v_total, 'memo', 'bank')) || v_lines,
            p_deposit_doc_id);
  FOR v_chk IN SELECT c.* FROM ledger.checks c WHERE c.tenant_id = p_tenant_id AND c.id = ANY (p_check_ids) ORDER BY c.id LOOP
    INSERT INTO ledger.check_maturity_postings (tenant_id, check_id, bank_account_id, maturity_je_id)
    VALUES (p_tenant_id, v_chk.id, v_doc.deposited_bank_account_id, v_je);
    UPDATE ledger.checks SET status = 'CLEARED', cleared_at = v_date WHERE tenant_id = p_tenant_id AND id = v_chk.id;
    PERFORM ledger._r3_check_event(p_tenant_id, v_chk.id, 'CLEARED', p_deposit_doc_id, v_je, v_date, NULL,
                                   v_doc.deposited_bank_account_id, v_actor);
  END LOOP;
  RETURN v_je;
END;
$function$;

-- close_card_cycle: IRREVERSIBLE / cards.cycles
CREATE OR REPLACE FUNCTION ledger.close_card_cycle(p_tenant_id uuid, p_cycle_id uuid, p_bank_feed_tx_id uuid DEFAULT NULL::uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor   UUID;
  v_cy      ledger.card_billing_cycles%ROWTYPE;
  v_card    ledger.corporate_cards%ROWTYPE;
  v_tx      ledger.bank_feed_transactions%ROWTYPE;
  v_bank    UUID;
  v_date    DATE;
  v_lines   BIGINT;
  v_refunds BIGINT;
  v_markup  BIGINT;
  v_unclean INTEGER;
  v_je      UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible('CLOSE_CARD_CYCLE', 'cards.cycles');   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_cy FROM ledger.card_billing_cycles WHERE tenant_id = p_tenant_id AND id = p_cycle_id;
  IF v_cy.id IS NULL THEN
    RAISE EXCEPTION 'R3_CARD_CYCLE_NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;
  SELECT * INTO v_card FROM ledger.corporate_cards WHERE tenant_id = p_tenant_id AND id = v_cy.corporate_card_id;
  IF v_card.currency_code <> 'ILS' THEN
    RAISE EXCEPTION 'R3_CARD_FX_CYCLE_OPEN: closing a % billed card is not built (fail-closed)', v_card.currency_code
      USING ERRCODE = '0A000';
  END IF;
  SELECT gl_account_id INTO v_bank FROM ledger.bank_accounts WHERE tenant_id = p_tenant_id AND id = v_card.settlement_bank_account_id;
  IF p_bank_feed_tx_id IS NOT NULL THEN
    SELECT * INTO v_tx FROM ledger.bank_feed_transactions WHERE tenant_id = p_tenant_id AND id = p_bank_feed_tx_id;
  END IF;
  v_date := COALESCE(v_tx.booking_date, v_cy.billing_date);
  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[v_date], ARRAY[v_card.liability_gl_account_id, v_bank]);
  SELECT * INTO v_cy FROM ledger.card_billing_cycles WHERE tenant_id = p_tenant_id AND id = p_cycle_id FOR UPDATE;  -- 35
  IF v_cy.status <> 'OPEN' THEN
    RAISE EXCEPTION 'R3_CARD_CYCLE_NOT_OPEN: cycle %-% is %', v_cy.cycle_year, v_cy.cycle_month, v_cy.status USING ERRCODE = '55000';
  END IF;
  -- the statement is the sum of the cycle's clean card lines (purchases and fees out, refunds in)
  SELECT COALESCE(-sum(t.signed_base_agorot), 0),
         COALESCE(sum(t.base_agorot) FILTER (WHERE t.direction = 'INFLOW'), 0),
         COALESCE(sum(t.provider_markup_fee_agorot), 0)
    INTO v_lines, v_refunds, v_markup
    FROM ledger.bank_feed_transactions t
   WHERE t.tenant_id = p_tenant_id AND t.corporate_card_id = v_cy.corporate_card_id
     AND t.billing_cycle_date = v_cy.billing_date AND t.tx_status = 'BOOKED' AND NOT t.quarantined
     AND t.overlap_status IN ('UNIQUE_OK','CONFIRMED_DISTINCT');
  SELECT count(*) INTO v_unclean FROM ledger.bank_feed_transactions t
   WHERE t.tenant_id = p_tenant_id AND t.corporate_card_id = v_cy.corporate_card_id
     AND t.billing_cycle_date = v_cy.billing_date AND t.tx_status <> 'DROPPED'
     AND (t.tx_status = 'PENDING' OR t.quarantined OR t.overlap_status = 'SUSPECTED_OVERLAP');
  IF v_unclean > 0 THEN
    RAISE EXCEPTION 'R3_CARD_CYCLE_UNCLEAN_LINES: % card lines of the cycle are pending, quarantined or suspected duplicates', v_unclean
      USING ERRCODE = '23514';
  END IF;
  IF v_lines <> v_cy.statement_total_agorot OR v_refunds <> v_cy.refunds_agorot OR v_markup <> v_cy.markup_fees_agorot THEN
    RAISE EXCEPTION 'R3_CARD_CYCLE_VARIANCE: statement % (refunds %, markup %), card lines % (refunds %, markup %)',
      v_cy.statement_total_agorot, v_cy.refunds_agorot, v_cy.markup_fees_agorot, v_lines, v_refunds, v_markup USING ERRCODE = '23514';
  END IF;
  IF v_cy.statement_total_agorot <> 0 THEN
    IF v_tx.id IS NULL OR v_tx.bank_account_id IS DISTINCT FROM v_card.settlement_bank_account_id
       OR v_tx.direction <> (CASE WHEN v_cy.statement_total_agorot > 0 THEN 'OUTFLOW' ELSE 'INFLOW' END) THEN
      RAISE EXCEPTION 'R3_CARD_CYCLE_BANK_LINE: the card is settled from its own bank account in the statement direction'
        USING ERRCODE = '23514';
    END IF;
    -- several cards may share one bank charge: the claim ceiling (tg_r3_claims_validate) stops over-use
    INSERT INTO ledger.bank_feed_tx_claims (tenant_id, bank_feed_tx_id, claim_kind, card_billing_cycle_id, claimed_signed_minor, claimed_signed_base_agorot)
    VALUES (p_tenant_id, p_bank_feed_tx_id, 'CARD_CYCLE', p_cycle_id, -v_cy.statement_total_agorot, -v_cy.statement_total_agorot);
  ELSIF p_bank_feed_tx_id IS NOT NULL THEN
    RAISE EXCEPTION 'R3_CARD_CYCLE_BANK_LINE: a zero statement has no bank charge' USING ERRCODE = '23514';
  END IF;
  v_je := ledger._r3_post_je(p_tenant_id, v_actor, 'CARD_SETTLEMENT', v_date,
            'Card ' || v_card.card_code || ' cycle ' || v_cy.cycle_year || '-' || v_cy.cycle_month,
            'TREASURY:CARD_CYCLE', 'CARDCYCLE:' || p_cycle_id,
            jsonb_build_array(
              jsonb_build_object('account_id', v_card.liability_gl_account_id, 'side', 'DEBIT', 'amount', v_cy.statement_total_agorot, 'memo', 'card'),
              jsonb_build_object('account_id', v_bank, 'side', 'CREDIT', 'amount', v_cy.statement_total_agorot, 'memo', 'bank')), NULL);
  UPDATE ledger.card_billing_cycles
     SET status = 'CLOSED_MATCHED', settlement_je_id = v_je, closed_by = v_actor, closed_at = now()
   WHERE tenant_id = p_tenant_id AND id = p_cycle_id;
  RETURN v_je;
END;
$function$;

-- close_vat_period_with_settlement: IRREVERSIBLE / treasury.statutory
CREATE OR REPLACE FUNCTION ledger.close_vat_period_with_settlement(p_tenant_id uuid, p_report_code character)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor   UUID;
  v_fps     UUID[];
  v_last    ledger.fiscal_periods%ROWTYPE;
  v_clear   UUID;
  v_round   UUID;
  v_net     BIGINT;
  v_due     BIGINT;
  v_count   INTEGER;
  v_stray   INTEGER;
  v_lines   JSONB;
  v_accts   UUID[];
  v_je      UUID;
  v_id      UUID := ledger.gen_uuid_v7();
BEGIN
  PERFORM ledger.l6_guard_irreversible('CLOSE_VAT_PERIOD_WITH_SETTLEMENT', 'treasury.statutory');   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  v_fps := ledger._r3_report_periods(p_tenant_id, p_report_code);
  SELECT * INTO v_last FROM ledger.fiscal_periods WHERE tenant_id = p_tenant_id AND id = v_fps[array_length(v_fps, 1)];
  v_clear := ledger._r3_role_account(p_tenant_id, 'VAT_CLEARING');
  v_round := ledger._r3_role_account(p_tenant_id, 'VAT_ROUNDING');

  -- 0163 (#14): a foreign digital service paid by corporate card (needs_reg6d_self_invoice) is settled only after
  -- its reg. 6d SELF_INVOICE (M output + C input facts) is linked through link_card_reg6d_self_invoice()
  SELECT count(*) INTO v_stray
    FROM ledger.bank_feed_transactions t
   WHERE t.tenant_id = p_tenant_id AND t.needs_reg6d_self_invoice AND t.tx_status = 'BOOKED' AND NOT t.quarantined
     AND t.overlap_status IN ('UNIQUE_OK','CONFIRMED_DISTINCT')
     AND t.tx_date BETWEEN (SELECT min(fp.start_date) FROM ledger.fiscal_periods fp WHERE fp.tenant_id = p_tenant_id AND fp.id = ANY (v_fps))
                       AND v_last.end_date
     AND NOT EXISTS (SELECT 1 FROM ledger.card_reg6d_self_invoices s WHERE s.tenant_id = t.tenant_id AND s.bank_feed_tx_id = t.id);
  IF v_stray > 0 THEN
    RAISE EXCEPTION 'R3_REG6D_SELF_INVOICE_MISSING: % card line(s) in report % need a reg. 6d self invoice (M + C) before VAT is settled',
      v_stray, p_report_code USING ERRCODE = '23514';
  END IF;

  -- signed payable per fact: OUTPUT facts owe their VAT, INPUT facts recover their deductible part.
  -- PCN874 carries whole shekels per record, so each fact is rounded on its own (half up, sign kept)
  -- and the sum of those differences goes to VAT_ROUNDING (bounded by 50 agorot x fact count).
  SELECT count(*)::int,
         COALESCE(sum(CASE WHEN jvf.pcn874_tx_type IN ('S','L','M','Y','I') THEN jvf.vat_total_agorot ELSE -jvf.vat_deductible_agorot END), 0),
         COALESCE(sum(CASE WHEN jvf.pcn874_tx_type IN ('S','L','M','Y','I') THEN ledger.round_half_up_div(jvf.vat_total_agorot, 100)
                           ELSE -ledger.round_half_up_div(jvf.vat_deductible_agorot, 100) END), 0) * 100
    INTO v_count, v_net, v_due
    FROM ledger.journal_vat_facts jvf
    JOIN ledger.journal_entries je ON je.tenant_id = jvf.tenant_id AND je.id = jvf.journal_entry_id AND je.status = 'POSTED'
   WHERE jvf.tenant_id = p_tenant_id AND jvf.vat_period_id = ANY (v_fps);
  IF EXISTS (SELECT 1 FROM ledger.journal_vat_facts jvf
               JOIN ledger.journal_entries je ON je.tenant_id = jvf.tenant_id AND je.id = jvf.journal_entry_id AND je.status = 'POSTED'
              WHERE jvf.tenant_id = p_tenant_id AND jvf.vat_period_id = ANY (v_fps)
                AND jvf.vat_line_id IS NULL AND (jvf.vat_total_agorot <> 0)) THEN
    RAISE EXCEPTION 'R3_VAT_FACT_NO_LINE: a VAT fact with tax has no GL line' USING ERRCODE = '23514';
  END IF;
  -- each VAT line equals the facts written on it (a hand-made or edited fact cannot move the payable) ...
  SELECT count(*) INTO v_stray
    FROM (SELECT jl.id,
                 max(CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END) AS line_dr,
                 sum(CASE WHEN jvf.pcn874_tx_type IN ('S','L','M','Y','I') THEN -jvf.vat_total_agorot ELSE jvf.vat_deductible_agorot END) AS fact_dr
            FROM ledger.journal_vat_facts jvf
            JOIN ledger.journal_entries je ON je.tenant_id = jvf.tenant_id AND je.id = jvf.journal_entry_id AND je.status = 'POSTED'
            JOIN ledger.journal_lines jl ON jl.tenant_id = jvf.tenant_id AND jl.id = jvf.vat_line_id
           WHERE jvf.tenant_id = p_tenant_id AND jvf.vat_period_id = ANY (v_fps)
           GROUP BY jl.id) x
   WHERE x.line_dr <> x.fact_dr;
  IF v_stray > 0 THEN
    RAISE EXCEPTION 'R3_VAT_GL_FACTS_MISMATCH: % VAT line(s) in report % differ from their journal_vat_facts', v_stray, p_report_code
      USING ERRCODE = '23514';
  END IF;
  -- ... and no VAT-account line in these periods lacks facts (manual VAT postings); only this kernel's own
  -- earlier settlements (the JE a statutory_tax_payments row records) are exempt
  SELECT count(*) INTO v_stray
    FROM ledger.journal_lines jl
    JOIN ledger.journal_entries je ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id AND je.status = 'POSTED'
    JOIN ledger.gl_accounts ga ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
   WHERE jl.tenant_id = p_tenant_id AND je.fiscal_period_id = ANY (v_fps)
     AND ga.system_role IN ('VAT_OUTPUT','VAT_INPUT_OTHER','VAT_INPUT_EQUIPMENT','VAT_INPUT_IMPORT_OTHER','VAT_INPUT_IMPORT_EQUIPMENT')
     AND NOT EXISTS (SELECT 1 FROM ledger.journal_vat_facts jvf WHERE jvf.tenant_id = jl.tenant_id AND jvf.vat_line_id = jl.id)
     AND NOT EXISTS (SELECT 1 FROM ledger.statutory_tax_payments sp
                      WHERE sp.tenant_id = je.tenant_id AND sp.tax_kind = 'VAT_PERIODIC' AND sp.accrual_je_id = je.id);
  IF v_stray > 0 THEN
    RAISE EXCEPTION 'R3_VAT_GL_FACTS_MISMATCH: % VAT-account line(s) in report % carry no journal_vat_facts', v_stray, p_report_code
      USING ERRCODE = '23514';
  END IF;

  -- closing lines: each VAT account back to zero, payable (or refund) to VAT_CLEARING, rounding to VAT_ROUNDING
  SELECT COALESCE(jsonb_agg(jsonb_build_object('account_id', a.account_id, 'side', 'CREDIT', 'amount', a.dr) ORDER BY a.account_id), '[]'::jsonb),
         COALESCE(array_agg(a.account_id), '{}')
    INTO v_lines, v_accts
    FROM (SELECT jl.account_id,
                 sum(CASE WHEN jvf.pcn874_tx_type IN ('S','L','M','Y','I') THEN -jvf.vat_total_agorot ELSE jvf.vat_deductible_agorot END) AS dr
            FROM ledger.journal_vat_facts jvf
            JOIN ledger.journal_entries je ON je.tenant_id = jvf.tenant_id AND je.id = jvf.journal_entry_id AND je.status = 'POSTED'
            JOIN ledger.journal_lines jl ON jl.tenant_id = jvf.tenant_id AND jl.id = jvf.vat_line_id
           WHERE jvf.tenant_id = p_tenant_id AND jvf.vat_period_id = ANY (v_fps)
           GROUP BY jl.account_id) a;
  v_lines := v_lines
    || jsonb_build_array(jsonb_build_object('account_id', v_clear, 'side', 'CREDIT', 'amount', v_due, 'memo', 'VAT ' || p_report_code))
    || jsonb_build_array(jsonb_build_object('account_id', v_round, 'side', 'DEBIT', 'amount', v_due - v_net, 'memo', 'VAT rounding'));

  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[v_last.end_date], v_accts || v_clear || v_round);
  PERFORM 1 FROM ledger.statutory_tax_payments                                                      -- 36
   WHERE tenant_id = p_tenant_id AND tax_kind = 'VAT_PERIODIC' AND report_period_code = p_report_code FOR UPDATE;
  IF FOUND THEN
    RAISE EXCEPTION 'R3_STATUTORY_EXISTS: VAT for % is already settled', p_report_code USING ERRCODE = '23505';
  END IF;
  IF EXISTS (SELECT 1 FROM jsonb_array_elements(v_lines) e WHERE (e->>'amount')::bigint <> 0) THEN
    v_je := ledger._r3_post_je(p_tenant_id, v_actor, 'VAT_SETTLEMENT', v_last.end_date, 'VAT settlement ' || p_report_code,
      'TREASURY:VAT', 'VAT:' || p_report_code, v_lines, NULL);
  END IF;
  INSERT INTO ledger.statutory_tax_payments (id, tenant_id, tax_kind, report_period_code, fiscal_period_id, due_day_rule, due_date,
    vat_fact_count, vat_rounding_diff_agorot, amount_due_agorot, accrual_je_id, status, created_by)
  VALUES (v_id, p_tenant_id, 'VAT_PERIODIC', p_report_code, v_last.id, 23, ledger._r3_tax_due_date(p_tenant_id, p_report_code, 23::smallint),
    v_count, v_due - v_net, v_due, v_je, 'ACCRUED', v_actor);
  RETURN v_id;
END;
$function$;

-- create_external_reconciliation: IRREVERSIBLE / recon.match
CREATE OR REPLACE FUNCTION ledger.create_external_reconciliation(p_tenant_id uuid, p_scope text, p_account_id uuid, p_recon_date date, p_gl_lines jsonb, p_bank_lines jsonb, p_override_token uuid DEFAULT NULL::uuid)
 RETURNS TABLE(reconciliation_id uuid, recon_no bigint)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor    UUID;
  v_id       UUID := ledger.gen_uuid_v7();
  v_no       BIGINT;
  v_item     RECORD;
  v_jl       RECORD;
  v_signed   BIGINT;
  v_alloc    BIGINT;
  v_alloc_fx BIGINT;
  v_existing BIGINT;
  v_first_tx UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible('CREATE_EXTERNAL_RECONCILIATION', 'recon.match');   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  IF p_scope NOT IN ('EXTERNAL_BANK','EXTERNAL_CARD','EXTERNAL_BANK_ONESIDED','EXTERNAL_CARD_ONESIDED') THEN
    RAISE EXCEPTION 'R3_EXT_RECON_SCOPE: % is not an external scope', p_scope USING ERRCODE = '22023';
  END IF;
  IF p_bank_lines IS NULL OR jsonb_typeof(p_bank_lines) <> 'array' OR jsonb_array_length(p_bank_lines) = 0 THEN
    RAISE EXCEPTION 'R3_EXT_RECON_SHAPE: bank lines are required' USING ERRCODE = '23514';
  END IF;
  IF p_gl_lines IS NOT NULL AND jsonb_typeof(p_gl_lines) <> 'array' THEN
    RAISE EXCEPTION 'R3_EXT_RECON_SHAPE: GL lines must be an array' USING ERRCODE = '23514';
  END IF;
  PERFORM 1 FROM ledger.tenants WHERE id = p_tenant_id FOR SHARE;
  -- rank 2: the actor and the override approver (pre-read, unlocked) before any rank-35 lock
  PERFORM 1 FROM ledger.users u
   WHERE u.tenant_id = p_tenant_id
     AND u.id IN (v_actor, (SELECT k.approved_by FROM ledger.approval_tokens k WHERE k.tenant_id = p_tenant_id AND k.id = p_override_token))
   ORDER BY u.id FOR SHARE;
  PERFORM 1 FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND id = p_account_id FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'GL account % not found', p_account_id USING ERRCODE = 'P0002';
  END IF;
  -- rank 35: every feed line, in id order, before any capacity read
  PERFORM 1 FROM ledger.bank_feed_transactions
   WHERE tenant_id = p_tenant_id
     AND id IN (SELECT (e->>'bank_feed_tx_id')::uuid FROM jsonb_array_elements(p_bank_lines) e)
   ORDER BY id FOR UPDATE;
  -- rank 50: approval token (consumed before any journal-entry lock)
  SELECT min((e->>'bank_feed_tx_id')::text)::uuid INTO v_first_tx FROM jsonb_array_elements(p_bank_lines) e;
  IF p_override_token IS NOT NULL THEN
    IF p_scope NOT LIKE '%ONESIDED' THEN
      RAISE EXCEPTION 'R3_EXT_RECON_SCOPE: an override token applies to one-sided matches only' USING ERRCODE = '22023';
    END IF;
    -- the approver must differ from the actor who builds the match (consume enforces SELF_APPROVAL)
    PERFORM ledger._r3_consume_token(p_tenant_id, p_override_token, 'MANUAL_BANK_MATCH_OVERRIDE', v_first_tx, v_actor);
  END IF;

  -- rank 51: journal entries of the GL lines, in id order (serialises EXTERNAL capacity per line)
  PERFORM 1 FROM ledger.journal_entries je
   WHERE je.tenant_id = p_tenant_id
     AND je.id IN (SELECT jl.journal_entry_id FROM ledger.journal_lines jl
                    WHERE jl.tenant_id = p_tenant_id
                      AND jl.id IN (SELECT (e->>'journal_line_id')::uuid FROM jsonb_array_elements(COALESCE(p_gl_lines, '[]')) e))
   ORDER BY je.id FOR UPDATE;

  UPDATE ledger.sequence_counters SET last_value = last_value + 1
   WHERE tenant_id = p_tenant_id AND scope_key = 'RECON_EXTERNAL' RETURNING last_value INTO v_no;
  IF v_no IS NULL THEN
    INSERT INTO ledger.sequence_counters (tenant_id, scope_key, last_value) VALUES (p_tenant_id, 'RECON_EXTERNAL', 1)
    ON CONFLICT (tenant_id, scope_key) DO UPDATE SET last_value = ledger.sequence_counters.last_value + 1
    RETURNING last_value INTO v_no;
  END IF;

  INSERT INTO ledger.reconciliations (id, tenant_id, recon_scope, recon_no, account_id, recon_date, created_by, approval_token_id)
  VALUES (v_id, p_tenant_id, p_scope, v_no, p_account_id, p_recon_date, v_actor, p_override_token);

  FOR v_item IN SELECT (e->>'journal_line_id')::uuid AS jl_id,
                       (e->>'allocated_signed_agorot')::bigint AS alloc,
                       (e->>'allocated_fx_signed_minor')::bigint AS alloc_fx
                  FROM jsonb_array_elements(COALESCE(p_gl_lines, '[]')) e
                 ORDER BY 1
  LOOP
    SELECT jl.*, je.status AS je_status, je.entry_mode INTO v_jl
      FROM ledger.journal_lines jl JOIN ledger.journal_entries je ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
     WHERE jl.tenant_id = p_tenant_id AND jl.id = v_item.jl_id;
    IF NOT FOUND OR v_jl.account_id <> p_account_id OR v_jl.je_status <> 'POSTED' THEN
      RAISE EXCEPTION 'R3_EXT_RECON_GL_LINE: line % is not a POSTED line of GL %', v_item.jl_id, p_account_id USING ERRCODE = '23514';
    END IF;
    IF v_jl.entry_mode = 'FX_REVAL' THEN
      RAISE EXCEPTION 'R3_EXT_RECON_GL_LINE: FX_REVAL lines are never matched to the bank (R3-ADJ-06)' USING ERRCODE = '23514';
    END IF;
    v_signed := CASE v_jl.side WHEN 'DEBIT' THEN v_jl.base_amount_agorot ELSE -v_jl.base_amount_agorot END;
    IF v_jl.fx_currency_code IS NULL THEN
      v_alloc := v_item.alloc; v_alloc_fx := NULL;
      IF v_alloc IS NULL OR v_item.alloc_fx IS NOT NULL THEN
        RAISE EXCEPTION 'R3_EXT_RECON_ILS_SHAPE: ILS GL line % allocates agorot only', v_item.jl_id USING ERRCODE = '23514';
      END IF;
    ELSE
      v_alloc_fx := v_item.alloc_fx;
      IF v_alloc_fx IS NULL OR sign(v_alloc_fx) <> sign(v_signed) OR abs(v_alloc_fx) > v_jl.fx_amount_minor THEN
        RAISE EXCEPTION 'R3_EXT_RECON_FX_SHAPE: FX GL line % needs a signed fx allocation within %', v_item.jl_id, v_jl.fx_amount_minor
          USING ERRCODE = '23514';
      END IF;
      -- base share is derived, never client-supplied: pro rata on the booked line
      v_alloc := CASE WHEN abs(v_alloc_fx) = v_jl.fx_amount_minor THEN v_signed
                      ELSE round(v_signed::numeric * abs(v_alloc_fx) / v_jl.fx_amount_minor)::bigint END;
    END IF;
    IF v_alloc = 0 OR sign(v_alloc) <> sign(v_signed) THEN
      RAISE EXCEPTION 'R3_EXT_RECON_SIGN: GL allocation sign differs from line %', v_item.jl_id USING ERRCODE = '23514';
    END IF;
    SELECT COALESCE(sum(rl.allocated_signed_agorot), 0) INTO v_existing
      FROM ledger.reconciliation_lines rl JOIN ledger.reconciliations r ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
     WHERE rl.tenant_id = p_tenant_id AND rl.journal_line_id = v_item.jl_id AND r.status = 'ACTIVE' AND r.recon_layer = 'EXTERNAL';
    IF abs(v_existing + v_alloc) > abs(v_signed) THEN
      RAISE EXCEPTION 'R3_EXT_RECON_OVER_ALLOCATION: GL line % signed %, external already %, requested %',
        v_item.jl_id, v_signed, v_existing, v_alloc USING ERRCODE = '23514';
    END IF;
    INSERT INTO ledger.reconciliation_lines (tenant_id, reconciliation_id, journal_line_id, allocated_signed_agorot, allocated_fx_signed_minor)
    VALUES (p_tenant_id, v_id, v_item.jl_id, v_alloc, v_alloc_fx);
  END LOOP;

  FOR v_item IN SELECT (e->>'bank_feed_tx_id')::uuid AS tx_id,
                       (e->>'allocated_signed_agorot')::bigint AS alloc,
                       (e->>'allocated_fx_signed_minor')::bigint AS alloc_fx
                  FROM jsonb_array_elements(p_bank_lines) e
                 ORDER BY 1
  LOOP
    INSERT INTO ledger.external_recon_bank_lines (tenant_id, reconciliation_id, bank_feed_tx_id, allocated_signed_agorot, allocated_fx_signed_minor)
    VALUES (p_tenant_id, v_id, v_item.tx_id, v_item.alloc, v_item.alloc_fx);
  END LOOP;

  -- R3 weakness (c): balance / one-sided shape enforced inline, not only at COMMIT
  PERFORM ledger._r3_check_external_shape(p_tenant_id, v_id);
  PERFORM ledger._r3_refresh_triage(p_tenant_id, v_id);
  RETURN QUERY SELECT v_id, v_no;
END;
$function$;

-- decide_feed_overlap: IRREVERSIBLE / bank.feed_review
CREATE OR REPLACE FUNCTION ledger.decide_feed_overlap(p_tenant_id uuid, p_feed_tx_id uuid, p_is_duplicate boolean, p_duplicate_of uuid, p_token_id uuid DEFAULT NULL::uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor    UUID;
  v_tx       ledger.bank_feed_transactions%ROWTYPE;
  v_importer UUID;
  v_solo     BOOLEAN;
BEGIN
  PERFORM ledger.l6_guard_irreversible('DECIDE_FEED_OVERLAP', 'bank.feed_review');   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_tx FROM ledger.bank_feed_transactions WHERE tenant_id = p_tenant_id AND id = p_feed_tx_id FOR UPDATE;
  IF NOT FOUND OR v_tx.overlap_status <> 'SUSPECTED_OVERLAP' THEN
    RAISE EXCEPTION 'R3_FEED_NOT_SUSPECTED' USING ERRCODE = '55000';
  END IF;
  SELECT imported_by INTO v_importer FROM ledger.bank_feed_batches WHERE tenant_id = p_tenant_id AND id = v_tx.batch_id;
  SELECT solo_owner_mode INTO v_solo FROM ledger.tenants WHERE id = p_tenant_id;
  IF v_solo OR p_token_id IS NOT NULL THEN
    PERFORM ledger._r3_consume_token(p_tenant_id, p_token_id, 'DECIDE_FEED_OVERLAP', p_feed_tx_id, v_actor);
  ELSIF v_importer IS NOT NULL AND v_importer = v_actor THEN
    RAISE EXCEPTION 'R3_SELF_APPROVAL: the importer cannot classify its own overlap' USING ERRCODE = '42501';
  END IF;
  UPDATE ledger.bank_feed_transactions
     SET overlap_status = CASE WHEN p_is_duplicate THEN 'CONFIRMED_DUPLICATE' ELSE 'CONFIRMED_DISTINCT' END,
         duplicate_of_tx_id = CASE WHEN p_is_duplicate THEN p_duplicate_of END,
         triage_status = CASE WHEN p_is_duplicate THEN 'IGNORED_DUPLICATE' ELSE triage_status END,
         overlap_decided_by = v_actor, overlap_decided_at = now()
   WHERE tenant_id = p_tenant_id AND id = p_feed_tx_id;
END;
$function$;

-- dismiss_recon_suggestion: WRITE / recon.match
CREATE OR REPLACE FUNCTION ledger.dismiss_recon_suggestion(p_tenant_id uuid, p_suggestion_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
BEGIN
  PERFORM ledger.l6_guard('recon.match');   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  UPDATE ledger.recon_suggestions SET status = 'DISMISSED', decided_by = v_actor, decided_at = now()
   WHERE tenant_id = p_tenant_id AND id = p_suggestion_id AND status = 'PENDING';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R3_SUGGESTION_NOT_PENDING' USING ERRCODE = '55000';
  END IF;
END;
$function$;

-- dispatch_masav_debit_run: IRREVERSIBLE / payments.debit_approve
CREATE OR REPLACE FUNCTION ledger.dispatch_masav_debit_run(p_tenant_id uuid, p_run_id uuid, p_file_sha256 bytea, p_storage_uri text)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_run   ledger.masav_debit_runs%ROWTYPE;
  v_clear UUID;
  v_lines JSONB;
  v_je    UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible('DISPATCH_MASAV_DEBIT_RUN', 'payments.debit_approve');   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_run FROM ledger.masav_debit_runs WHERE tenant_id = p_tenant_id AND id = p_run_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R3_DEBIT_RUN_NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;
  IF p_file_sha256 IS NULL OR octet_length(p_file_sha256) <> 32 OR p_storage_uri IS NULL OR btrim(p_storage_uri) = '' THEN
    RAISE EXCEPTION 'R3_DEBIT_RUN_NO_FILE: a debit run is dispatched only with its generated file' USING ERRCODE = '55000';
  END IF;
  v_clear := ledger._r3_role_account(p_tenant_id, 'MASAV_DEBIT_CLEARING');
  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[v_run.debit_value_date],
    v_clear || ARRAY(SELECT c.gl_account_id FROM ledger.masav_debit_run_items i
                       JOIN ledger.customers c ON c.tenant_id = i.tenant_id AND c.id = i.customer_id
                      WHERE i.tenant_id = p_tenant_id AND i.masav_debit_run_id = p_run_id));
  PERFORM 1 FROM ledger.customer_masav_mandates m                                                     -- 24 mandates
   WHERE m.tenant_id = p_tenant_id
     AND m.id IN (SELECT i.mandate_id FROM ledger.masav_debit_run_items i WHERE i.tenant_id = p_tenant_id AND i.masav_debit_run_id = p_run_id)
   ORDER BY m.id FOR SHARE;
  SELECT * INTO v_run FROM ledger.masav_debit_runs WHERE tenant_id = p_tenant_id AND id = p_run_id FOR UPDATE;  -- 24 runs
  IF v_run.status <> 'APPROVED' THEN
    RAISE EXCEPTION 'R3_DEBIT_RUN_NOT_APPROVED: debit run is %', v_run.status USING ERRCODE = '55000';
  END IF;
  PERFORM 1 FROM ledger.masav_debit_run_items WHERE tenant_id = p_tenant_id AND masav_debit_run_id = p_run_id ORDER BY id FOR UPDATE;
  IF ledger._r3_debit_payload_sha256(p_tenant_id, p_run_id, false) <> v_run.approved_payload_sha256 THEN
    RAISE EXCEPTION 'R3_DEBIT_RUN_TAMPERED: the run differs from what was approved' USING ERRCODE = '40001';
  END IF;
  PERFORM ledger._r3_debit_items_check(p_tenant_id, p_run_id);   -- mandate revoked / bank changed since approval
  IF ledger._r3_debit_payload_sha256(p_tenant_id, p_run_id, true) <> v_run.approved_payload_sha256 THEN
    RAISE EXCEPTION 'R3_DEBIT_SNAPSHOT_STALE: a mandate changed after approval' USING ERRCODE = '40001';
  END IF;
  SELECT jsonb_build_array(jsonb_build_object('account_id', v_clear, 'side', 'DEBIT', 'amount', v_run.total_debit_agorot,
                                              'memo', 'Masav debit clearing'))
         || COALESCE(jsonb_agg(jsonb_build_object('account_id', x.acct, 'side', 'CREDIT', 'amount', x.amt, 'memo', 'Masav debit') ORDER BY x.acct), '[]')
    INTO v_lines
    FROM (SELECT c.gl_account_id acct, sum(i.debit_agorot) amt
            FROM ledger.masav_debit_run_items i JOIN ledger.customers c ON c.tenant_id = i.tenant_id AND c.id = i.customer_id
           WHERE i.tenant_id = p_tenant_id AND i.masav_debit_run_id = p_run_id GROUP BY c.gl_account_id) x;
  v_je := ledger._r3_post_je(p_tenant_id, v_actor, 'MASAV_SETTLEMENT', v_run.debit_value_date,
            'Masav debit run ' || v_run.run_no || ' sent', 'TREASURY:MASAV_DEBIT', 'DEBITRUN:' || p_run_id, v_lines, NULL);
  UPDATE ledger.masav_debit_run_items SET item_status = 'DISPATCHED'
   WHERE tenant_id = p_tenant_id AND masav_debit_run_id = p_run_id AND item_status = 'INCLUDED';
  UPDATE ledger.masav_debit_runs
     SET status = 'DISPATCHED', dispatched_at = now(), file_sha256 = p_file_sha256, storage_uri = p_storage_uri, revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_run_id;
  RETURN v_je;
END;
$function$;

-- dispatch_payment_run: IRREVERSIBLE / payments.approve_masav
CREATE OR REPLACE FUNCTION ledger.dispatch_payment_run(p_tenant_id uuid, p_run_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor    UUID;
  v_run      ledger.payment_runs%ROWTYPE;
  v_item     RECORD;
  v_credit   UUID;
  v_wht_acct UUID;
  v_fx_acct  UUID;
  v_gu_acct  UUID;
  v_ap       UUID;
  v_alloc    BIGINT;
  v_je       UUID;
  v_ap_line  UUID;
  v_lines    JSONB;
  v_rl       JSONB;
  v_a        RECORD;
  v_l        RECORD;
  v_need     BIGINT;
  v_take     BIGINT;
  v_recon    UUID;
  v_wdate    DATE;
  v_dates    DATE[];
  v_accts    UUID[];
BEGIN
  PERFORM ledger.l6_guard_irreversible('DISPATCH_PAYMENT_RUN', 'payments.approve_masav', NULL, NULL, 'PAYMENT_RUN', NULL, (SELECT CASE WHEN count(DISTINCT i.supplier_id) = 1 THEN (array_agg(i.supplier_id))[1] END FROM ledger.payment_run_items i WHERE i.tenant_id = ledger.current_tenant_id() AND i.payment_run_id = p_run_id));   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_run FROM ledger.payment_runs WHERE tenant_id = p_tenant_id AND id = p_run_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R3_RUN_NOT_APPROVED' USING ERRCODE = '55000';
  END IF;
  IF v_run.status IN ('DISPATCHED','SETTLED','PARTIALLY_REJECTED','FULLY_REJECTED') THEN
    RETURN;  -- a repeated dispatch is a no-op: no second entry, no second WHT row (#25)
  END IF;
  -- ranks 1-5 first (tenant, actor, FY, periods, every GL account this dispatch will touch)
  v_credit := ledger._r3_rail_credit_account(p_tenant_id, p_run_id);
  v_wht_acct := ledger._r3_role_account(p_tenant_id, 'WHT_PAYABLE');
  SELECT id INTO v_fx_acct FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND system_role = 'FX_DIFF' AND is_active;
  SELECT id INTO v_gu_acct FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND system_role = 'WHT_GROSS_UP_EXPENSE' AND is_active;
  SELECT array_agg(DISTINCT ledger._r3_item_wht_date(p_tenant_id, i.id)) || v_run.payment_date INTO v_dates
    FROM ledger.payment_run_items i WHERE i.tenant_id = p_tenant_id AND i.payment_run_id = p_run_id;
  SELECT array_agg(DISTINCT s.gl_account_id) || ARRAY[v_credit, v_wht_acct, v_fx_acct, v_gu_acct] INTO v_accts
    FROM ledger.payment_run_items i JOIN ledger.suppliers s ON s.tenant_id = i.tenant_id AND s.id = i.supplier_id
   WHERE i.tenant_id = p_tenant_id AND i.payment_run_id = p_run_id;
  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, v_dates, v_accts);
  PERFORM ledger.l6a_money_gate(p_tenant_id, ARRAY[v_actor, v_run.created_by, v_run.approved_by]);  -- L6 lane A money gate (#8 #9)

  SELECT * INTO v_run FROM ledger.payment_runs WHERE tenant_id = p_tenant_id AND id = p_run_id FOR UPDATE;   -- rank 24
  IF v_run.status IN ('DISPATCHED','SETTLED','PARTIALLY_REJECTED','FULLY_REJECTED') THEN
    RETURN;
  END IF;
  IF v_run.status <> 'APPROVED' THEN
    RAISE EXCEPTION 'R3_RUN_NOT_APPROVED' USING ERRCODE = '55000';
  END IF;
  -- lock the payees so a bank change cannot land between the check and the status flip
  PERFORM 1 FROM ledger.suppliers s
   WHERE s.tenant_id = p_tenant_id
     AND s.id IN (SELECT supplier_id FROM ledger.payment_run_items WHERE tenant_id = p_tenant_id AND payment_run_id = p_run_id)
   ORDER BY s.id FOR SHARE;
  IF ledger._r3_run_payload_sha256(p_tenant_id, p_run_id, true) <> v_run.approved_payload_sha256 THEN
    RAISE EXCEPTION 'R3_RUN_PAYLOAD_MISMATCH: run % changed (payee bank or items) after approval; re-approve', v_run.run_no
      USING ERRCODE = '40001';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.supplier_bank_change_requests q
              WHERE q.tenant_id = p_tenant_id AND q.status = 'PENDING_APPROVAL'
                AND q.supplier_id IN (SELECT supplier_id FROM ledger.payment_run_items WHERE tenant_id = p_tenant_id AND payment_run_id = p_run_id)) THEN
    RAISE EXCEPTION 'R3_RUN_PENDING_BANK_CHANGE: a payee has a pending bank change' USING ERRCODE = '55000';
  END IF;
  -- the run is DISPATCHED only when its rail really carries it
  IF v_run.rail = 'MASAV_IL' THEN
    PERFORM 1 FROM ledger.masav_batches m
     WHERE m.tenant_id = p_tenant_id AND m.payment_run_id = p_run_id AND m.batch_status = 'ACTIVE';
    IF NOT FOUND THEN
      RAISE EXCEPTION 'R3_RUN_NO_MASAV_FILE: run % has no ACTIVE Masav file', v_run.run_no USING ERRCODE = '55000';
    END IF;
  ELSIF v_run.rail = 'OPEN_BANKING_PISP' THEN
    PERFORM 1 FROM ledger.open_banking_pisp_initiations i
     WHERE i.tenant_id = p_tenant_id AND i.payment_run_id = p_run_id AND i.lifecycle_status IN ('AUTHORIZED','EXECUTED');
    IF NOT FOUND THEN
      RAISE EXCEPTION 'R3_RUN_PISP_NOT_AUTHORIZED: run % has no SCA-authorised PISP initiation', v_run.run_no USING ERRCODE = '55000';
    END IF;
  ELSIF v_run.rail = 'OUTGOING_CHECK' THEN
    IF EXISTS (SELECT 1 FROM ledger.payment_run_items i
                LEFT JOIN ledger.checks c ON c.tenant_id = i.tenant_id AND c.id = i.outgoing_check_id
               WHERE i.tenant_id = p_tenant_id AND i.payment_run_id = p_run_id
                 AND (c.id IS NULL OR c.direction <> 'OUTGOING' OR c.supplier_id IS DISTINCT FROM i.supplier_id
                      OR c.base_agorot <> i.net_payable_agorot OR c.status NOT IN ('IN_DRAWER','ISSUED'))) THEN
      RAISE EXCEPTION 'R3_RUN_CHECK_MISMATCH: every outgoing-check item needs its own OUTGOING check for the payee and the net amount'
        USING ERRCODE = '23514';
    END IF;
  ELSIF v_run.rail = 'FX_BROKER' THEN
    RAISE EXCEPTION 'R3_RUN_RAIL_NOT_AVAILABLE: rail FX_BROKER has no builder in this build (fail-closed)' USING ERRCODE = '0A000';
  END IF;  -- DOMESTIC_WIRE / SWIFT_FX: executed in the bank portal against the dual-approved payload hash

  -- rank 26: the paid 700s. The allocation trigger reads AP-open and pending runs under this lock, so a
  -- concurrent allocation waits for this dispatch to commit and then sees the 700 as paid.
  PERFORM 1 FROM ledger.documents d
   WHERE d.tenant_id = p_tenant_id
     AND d.id IN (SELECT a.supplier_document_id FROM ledger.payment_run_item_allocations a
                   JOIN ledger.payment_run_items i ON i.tenant_id = a.tenant_id AND i.id = a.payment_run_item_id
                  WHERE a.tenant_id = p_tenant_id AND i.payment_run_id = p_run_id)
   ORDER BY d.id FOR UPDATE;

  -- Form 102 months (rank 29) before any WHT row: serialises with lock_form102_filing() (#27)
  FOR v_wdate IN SELECT DISTINCT ledger._r3_item_wht_date(p_tenant_id, i.id) AS d
                   FROM ledger.payment_run_items i
                  WHERE i.tenant_id = p_tenant_id AND i.payment_run_id = p_run_id
                    AND (i.wht_withheld_by = 'PAYER' OR i.wht_deduction_type_code = '08')
                  ORDER BY 1
  LOOP
    PERFORM ledger._r3_lock_form102_month(p_tenant_id, v_wdate);
  END LOOP;

  -- ranks 51/52 for every PRE-EXISTING row the reconciliations will touch, before the first post takes
  -- the JE counter (53): the 700 entries FOR SHARE, their AP lines FOR UPDATE, id order (as Ring 1)
  PERFORM 1 FROM ledger.journal_entries je
   WHERE je.tenant_id = p_tenant_id AND je.status = 'POSTED' AND je.entry_mode = 'SUPPLIER_INVOICE'
     AND je.source_doc_id IN (SELECT a.supplier_document_id FROM ledger.payment_run_item_allocations a
                               JOIN ledger.payment_run_items i ON i.tenant_id = a.tenant_id AND i.id = a.payment_run_item_id
                              WHERE a.tenant_id = p_tenant_id AND i.payment_run_id = p_run_id)
   ORDER BY je.id FOR SHARE;
  PERFORM 1 FROM ledger.journal_lines jl
   WHERE jl.tenant_id = p_tenant_id
     AND jl.id IN (SELECT x.journal_line_id FROM ledger.payment_run_item_allocations a
                    JOIN ledger.payment_run_items i ON i.tenant_id = a.tenant_id AND i.id = a.payment_run_item_id
                    CROSS JOIN LATERAL ledger._r3_doc_ap_lines(p_tenant_id, a.supplier_document_id) x
                   WHERE a.tenant_id = p_tenant_id AND i.payment_run_id = p_run_id)
   ORDER BY jl.id FOR UPDATE;

  FOR v_item IN SELECT i.*, s.gl_account_id AS ap_acct
                  FROM ledger.payment_run_items i JOIN ledger.suppliers s ON s.tenant_id = i.tenant_id AND s.id = i.supplier_id
                 WHERE i.tenant_id = p_tenant_id AND i.payment_run_id = p_run_id
                 ORDER BY i.item_seq
  LOOP
    SELECT COALESCE(sum(allocated_gross_agorot), 0) INTO v_alloc FROM ledger.payment_run_item_allocations
     WHERE tenant_id = p_tenant_id AND payment_run_item_id = v_item.id;
    IF v_item.fx_currency_code IS NULL AND v_alloc <> v_item.gross_agorot THEN
      RAISE EXCEPTION 'R3_RUN_ITEM_ALLOCATION_MISMATCH: item % gross % vs allocations %', v_item.item_seq, v_item.gross_agorot, v_alloc
        USING ERRCODE = '23514';
    END IF;
    IF v_item.gross_agorot <> v_alloc AND v_fx_acct IS NULL THEN
      RAISE EXCEPTION 'R3_SYSTEM_ACCOUNT_MISSING: no active GL account carries system_role FX_DIFF' USING ERRCODE = 'P0002';
    END IF;
    IF v_item.wht_basis = 'GROSS_UP' AND v_item.wht_agorot > 0 AND v_gu_acct IS NULL THEN
      RAISE EXCEPTION 'R3_SYSTEM_ACCOUNT_MISSING: no active GL account carries system_role WHT_GROSS_UP_EXPENSE' USING ERRCODE = 'P0002';
    END IF;
    v_lines := jsonb_build_array(
      jsonb_build_object('account_id', v_item.ap_acct, 'side', 'DEBIT', 'amount', v_alloc, 'memo', 'run item ' || v_item.item_seq),
      jsonb_build_object('account_id', v_fx_acct, 'side', 'DEBIT', 'amount', v_item.gross_agorot - v_alloc, 'memo', 'FX diff'),
      jsonb_build_object('account_id', v_gu_acct, 'side', 'DEBIT',
                         'amount', CASE WHEN v_item.wht_basis = 'GROSS_UP' THEN v_item.wht_agorot ELSE 0 END, 'memo', 'WHT gross-up'),
      jsonb_build_object('account_id', v_wht_acct, 'side', 'CREDIT', 'amount', v_item.wht_agorot, 'memo', 'WHT payable'),
      CASE WHEN v_run.rail = 'SWIFT_FX' THEN
        jsonb_build_object('account_id', v_credit, 'side', 'CREDIT', 'amount', v_item.net_payable_agorot,
                           'fx_currency_code', v_item.fx_currency_code, 'fx_amount_minor', v_item.fx_net_minor,
                           'fx_rate_micros', v_item.fx_rate_micros, 'memo', 'SWIFT payment')
      ELSE
        jsonb_build_object('account_id', v_credit, 'side', 'CREDIT', 'amount', v_item.net_payable_agorot, 'memo', v_run.rail)
      END);
    v_je := ledger._r3_post_je(p_tenant_id, v_actor, 'CASH_DISBURSEMENT', v_run.payment_date,
              'Payment run ' || v_run.run_no || ' item ' || v_item.item_seq, 'TREASURY:PAYMENT_RUN', 'ITEM:' || v_item.id, v_lines, NULL);
    v_ap_line := ledger._r3_je_line(p_tenant_id, v_je, v_item.ap_acct, 'DEBIT');

    -- INTERNAL AP reconciliation: the item's AP debit against the 700 AP credit line(s)
    v_rl := jsonb_build_array(jsonb_build_object('journal_line_id', v_ap_line, 'allocated_signed_agorot', v_alloc));
    FOR v_a IN SELECT supplier_document_id, sum(allocated_gross_agorot) AS amt FROM ledger.payment_run_item_allocations
                WHERE tenant_id = p_tenant_id AND payment_run_item_id = v_item.id AND allocation_target_kind = 'SUPPLIER_DOC_700'
                GROUP BY supplier_document_id ORDER BY supplier_document_id
    LOOP
      v_need := v_a.amt;
      FOR v_l IN SELECT * FROM ledger._r3_doc_ap_lines(p_tenant_id, v_a.supplier_document_id) WHERE open_agorot > 0 LOOP
        EXIT WHEN v_need = 0;
        v_take := LEAST(v_need, v_l.open_agorot);
        v_rl := v_rl || jsonb_build_object('journal_line_id', v_l.journal_line_id, 'allocated_signed_agorot', -v_take);
        v_need := v_need - v_take;
      END LOOP;
      IF v_need <> 0 THEN
        RAISE EXCEPTION 'R3_ALLOCATION_EXCEEDS_OPEN_BALANCE: 700 % has % less open AP than run item % allocates (paid outside this run?)',
          v_a.supplier_document_id, v_need, v_item.item_seq USING ERRCODE = '23514';
      END IF;
    END LOOP;
    IF jsonb_array_length(v_rl) > 1 THEN
      v_recon := ledger._r3_system_recon(p_tenant_id, v_item.ap_acct, v_run.payment_date, 'PAYMENT_RUN', p_run_id, v_actor, v_rl);
    ELSE
      v_recon := NULL;
    END IF;

    -- withholding ledger (payer-withheld feeds Form 102; section 170 bank-withheld is reported in 856 only)
    IF v_item.wht_withheld_by = 'PAYER' OR v_item.wht_deduction_type_code = '08' THEN
      INSERT INTO ledger.withholding_tax_ledger (tenant_id, supplier_id, payment_date, deduction_type_code, system1000_section_no,
        net_payment_ex_vat_agorot, vat_paid_to_supplier_agorot, expense_reimbursement_agorot, gross_payment_inc_vat_agorot,
        tax_withheld_agorot, bank_withheld_tax_agorot, surtax_all_sources_agorot, surtax_capital_agorot, vat_reg6a_agorot,
        withholding_rate_pct_applied, cert_id_snapshot, override_approval_token_id, journal_entry_id, check_id,
        source_payment_run_item_id, created_by)
      VALUES (p_tenant_id, v_item.supplier_id, ledger._r3_item_wht_date(p_tenant_id, v_item.id), v_item.wht_deduction_type_code,
        v_item.wht_system1000_section_no, v_item.net_ex_vat_agorot, v_item.vat_agorot, v_item.expense_reimbursement_agorot,
        v_item.gross_agorot, v_item.wht_agorot, v_item.bank_withheld_tax_agorot, v_item.surtax_all_sources_agorot,
        v_item.surtax_capital_agorot, v_item.vat_reg6a_agorot, v_item.wht_rate_pct_applied, v_item.wht_cert_id_snapshot,
        v_item.wht_override_token_id, v_je, v_item.outgoing_check_id, v_item.id, v_actor);
    END IF;

    UPDATE ledger.payment_run_items SET item_status = 'DISPATCHED', internal_recon_id = v_recon
     WHERE tenant_id = p_tenant_id AND id = v_item.id;
    IF v_run.rail = 'OUTGOING_CHECK' THEN
      UPDATE ledger.checks SET status = 'ISSUED' WHERE tenant_id = p_tenant_id AND id = v_item.outgoing_check_id AND status = 'IN_DRAWER';
    END IF;
  END LOOP;
  UPDATE ledger.payment_runs SET status = 'DISPATCHED', dispatched_at = now(), revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_run_id;
END;
$function$;

-- exclude_external_account: IRREVERSIBLE / bank.accounts_link
CREATE OR REPLACE FUNCTION ledger.exclude_external_account(p_tenant_id uuid, p_external_account_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
BEGIN
  PERFORM ledger.l6_guard_irreversible('EXCLUDE_EXTERNAL_ACCOUNT', 'bank.accounts_link');   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  PERFORM ledger._r3_actor(p_tenant_id);
  UPDATE ledger.open_banking_external_accounts
     SET binding_status = 'EXCLUDED_PRIVATE', bank_account_id = NULL, corporate_card_id = NULL,
         approved_by = NULL, approved_at = NULL, revision = revision + 1, updated_at = now()
   WHERE tenant_id = p_tenant_id AND id = p_external_account_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R3_OBEA_NOT_FOUND' USING ERRCODE = '23503';
  END IF;
END;
$function$;

-- generate_recon_suggestions: WRITE / system.worker_jobs
CREATE OR REPLACE FUNCTION ledger.generate_recon_suggestions(p_tenant_id uuid, p_bank_account_id uuid, p_from date, p_to date)
 RETURNS integer
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_tx    ledger.bank_feed_transactions%ROWTYPE;
  v_rule  ledger.recon_rules%ROWTYPE;
  v_runs  UUID[];
  v_run   RECORD;
  v_n     INTEGER := 0;
  v_k     INTEGER;
BEGIN
  PERFORM ledger.l6_guard('system.worker_jobs');   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  IF p_from IS NULL OR p_to IS NULL OR p_to < p_from OR p_to - p_from > 366 THEN
    RAISE EXCEPTION 'R3_SUGGEST_WINDOW: % .. % (at most 366 days)', p_from, p_to USING ERRCODE = '22023';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger.bank_accounts WHERE tenant_id = p_tenant_id AND id = p_bank_account_id) THEN
    RAISE EXCEPTION 'R3_BANK_ACCOUNT_NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;

  UPDATE ledger.recon_suggestions s SET status = 'SUPERSEDED'
   WHERE s.tenant_id = p_tenant_id AND s.status = 'PENDING'
     AND s.feed_tx_id IN (SELECT t.id FROM ledger.bank_feed_transactions t
                           WHERE t.tenant_id = p_tenant_id AND t.bank_account_id = p_bank_account_id)
     AND (EXISTS (SELECT 1 FROM ledger.bank_feed_tx_claims k
                   WHERE k.tenant_id = p_tenant_id AND k.bank_feed_tx_id = s.feed_tx_id AND k.status = 'ACTIVE')
          OR (s.suggested_rule_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM ledger.recon_rules r WHERE r.tenant_id = p_tenant_id AND r.id = s.suggested_rule_id AND r.status = 'ACTIVE')));

  FOR v_tx IN
    SELECT t.* FROM ledger.bank_feed_transactions t
     WHERE t.tenant_id = p_tenant_id AND t.bank_account_id = p_bank_account_id
       AND t.tx_status = 'BOOKED' AND NOT t.quarantined AND t.overlap_status IN ('UNIQUE_OK','CONFIRMED_DISTINCT')
       AND COALESCE(t.booking_date, t.tx_date) BETWEEN p_from AND p_to
       AND NOT EXISTS (SELECT 1 FROM ledger.bank_feed_tx_claims k
                        WHERE k.tenant_id = p_tenant_id AND k.bank_feed_tx_id = t.id AND k.status = 'ACTIVE')
       AND NOT EXISTS (SELECT 1 FROM ledger.recon_suggestions s
                        WHERE s.tenant_id = p_tenant_id AND s.feed_tx_id = t.id AND s.status = 'PENDING')
     ORDER BY COALESCE(t.booking_date, t.tx_date), t.id
  LOOP
    -- 1. a dispatched payment run paying exactly this line
    v_runs := NULL;
    IF v_tx.direction = 'OUTFLOW' THEN
      SELECT array_agg(r.id ORDER BY r.id) INTO v_runs
        FROM ledger.payment_runs r
       WHERE r.tenant_id = p_tenant_id AND r.source_bank_account_id = p_bank_account_id
         AND r.status = 'DISPATCHED' AND r.settlement_je_id IS NULL AND r.rail <> 'OUTGOING_CHECK'
         AND r.currency_code = v_tx.currency_code
         AND COALESCE(v_tx.booking_date, v_tx.tx_date) BETWEEN r.payment_date - 3 AND r.payment_date + 7
         AND v_tx.amount_minor = (SELECT CASE WHEN r.rail = 'SWIFT_FX' THEN COALESCE(sum(i.fx_net_minor), 0)
                                              ELSE COALESCE(sum(i.net_payable_agorot), 0) END
                                    FROM ledger.payment_run_items i
                                   WHERE i.tenant_id = p_tenant_id AND i.payment_run_id = r.id AND i.item_status = 'DISPATCHED');
    END IF;
    IF cardinality(v_runs) = 1 THEN
      SELECT r.run_no, r.payment_date INTO v_run FROM ledger.payment_runs r WHERE r.tenant_id = p_tenant_id AND r.id = v_runs[1];
      INSERT INTO ledger.recon_suggestions (tenant_id, feed_tx_id, suggestion_kind, suggested_target_id, confidence_bps, rationale_jsonb)
      SELECT p_tenant_id, v_tx.id, 'MATCH_PAYMENT_RUN', v_runs[1], 9500,
             jsonb_build_object('run_no', v_run.run_no, 'payment_date', v_run.payment_date, 'amount_minor', v_tx.amount_minor)
       WHERE NOT EXISTS (SELECT 1 FROM ledger.recon_suggestions d   -- a human already said no to this exact suggestion
                          WHERE d.tenant_id = p_tenant_id AND d.feed_tx_id = v_tx.id AND d.status = 'DISMISSED'
                            AND d.suggestion_kind = 'MATCH_PAYMENT_RUN' AND d.suggested_target_id = v_runs[1])
      ON CONFLICT (tenant_id, feed_tx_id) WHERE status = 'PENDING' DO NOTHING;
      GET DIAGNOSTICS v_k = ROW_COUNT;
      v_n := v_n + v_k;
      CONTINUE;
    ELSIF cardinality(v_runs) > 1 THEN
      CONTINUE;  -- ambiguous: a human decides
    END IF;
    -- 2. a maker-checked bank-fee rule
    SELECT r.* INTO v_rule FROM ledger.recon_rules r
     WHERE r.tenant_id = p_tenant_id AND r.status = 'ACTIVE' AND r.target_action = 'IDENTIFY_BANK_FEE'
       AND ledger._r3_rule_matches(r, v_tx)
     ORDER BY r.priority, r.id LIMIT 1;
    IF FOUND THEN
      INSERT INTO ledger.recon_suggestions (tenant_id, feed_tx_id, suggestion_kind, suggested_rule_id, suggested_gl_account_id,
                                            confidence_bps, rationale_jsonb)
      SELECT p_tenant_id, v_tx.id, 'CREATE_BANK_FEE', v_rule.id, v_rule.target_gl_account_id, 9000,
             jsonb_build_object('rule_name', v_rule.rule_name, 'match_pattern', v_rule.match_pattern,
                                'max_amount_agorot', v_rule.max_amount_agorot, 'amount_minor', v_tx.amount_minor)
       WHERE NOT EXISTS (SELECT 1 FROM ledger.recon_suggestions d
                          WHERE d.tenant_id = p_tenant_id AND d.feed_tx_id = v_tx.id AND d.status = 'DISMISSED'
                            AND d.suggestion_kind = 'CREATE_BANK_FEE' AND d.suggested_rule_id = v_rule.id)
      ON CONFLICT (tenant_id, feed_tx_id) WHERE status = 'PENDING' DO NOTHING;
      GET DIAGNOSTICS v_k = ROW_COUNT;
      v_n := v_n + v_k;
    END IF;
  END LOOP;
  RETURN v_n;
END;
$function$;

-- ingest_masav_return_file: IRREVERSIBLE / payments.settle
CREATE OR REPLACE FUNCTION ledger.ingest_masav_return_file(p_tenant_id uuid, p_return_kind text, p_file_sha256 bytea, p_storage_uri text, p_institution_code text, p_return_date date, p_trailer_count integer, p_trailer_total_agorot bigint, p_items jsonb)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor     UUID;
  v_file      UUID;
  v_it        JSONB;
  v_line      INTEGER := 0;
  v_code      TEXT;
  v_item      UUID;
  v_match     UUID[] := '{}';
  v_feed      UUID[] := '{}';
  v_tx        UUID;
  v_unmatched INTEGER := 0;
  v_accts     UUID[];
  v_cands     UUID[];
BEGIN
  PERFORM ledger.l6_guard_irreversible('INGEST_MASAV_RETURN_FILE', 'payments.settle');   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  IF p_return_kind IS NULL OR p_return_kind NOT IN ('CREDIT_RETURN','DEBIT_RETURN') THEN
    RAISE EXCEPTION 'MASAV_RETURN_KIND: % is not CREDIT_RETURN or DEBIT_RETURN', p_return_kind USING ERRCODE = '22023';
  END IF;
  IF jsonb_typeof(p_items) <> 'array' THEN
    RAISE EXCEPTION 'MASAV_RETURN_ITEMS_NOT_ARRAY' USING ERRCODE = '22023';
  END IF;
  IF jsonb_array_length(p_items) <> p_trailer_count
     OR (SELECT COALESCE(sum((x->>'amount_agorot')::bigint), 0) FROM jsonb_array_elements(p_items) x) <> p_trailer_total_agorot THEN
    RAISE EXCEPTION 'MASAV_TRAILER_TOTAL_MISMATCH: trailer %/% vs % lines', p_trailer_count, p_trailer_total_agorot, jsonb_array_length(p_items)
      USING ERRCODE = '23514';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.masav_return_files WHERE tenant_id = p_tenant_id AND file_sha256 = p_file_sha256) THEN
    RAISE EXCEPTION 'MASAV_RETURN_DUPLICATE_FILE: this return file was already ingested' USING ERRCODE = '23505';
  END IF;
  -- pass 1: code list + 1:1 match on value date + account + amount + reference (no locks yet; every reject re-checks the item status under lock)
  FOR v_it IN SELECT * FROM jsonb_array_elements(p_items) LOOP
    v_line := v_line + 1;
    v_code := v_it->>'return_code';
    IF v_code IS NULL OR v_code !~ '^[0-9]{2}$'
       OR v_code NOT IN ('00','01','02','03','04','05','06','07','08','09','10','11','12','13','14','15','99') THEN
      RAISE EXCEPTION 'MASAV_UNKNOWN_RETURN_CODE: line % has code %', v_line, COALESCE(v_code, 'NULL') USING ERRCODE = '23514';
    END IF;
    IF p_return_kind = 'CREDIT_RETURN' THEN
      SELECT array_agg(i.id ORDER BY i.id) INTO v_cands
        FROM ledger.payment_run_items i JOIN ledger.payment_runs r ON r.tenant_id = i.tenant_id AND r.id = i.payment_run_id
       WHERE i.tenant_id = p_tenant_id AND r.rail = 'MASAV_IL' AND i.item_status IN ('DISPATCHED','SETTLED')
         AND r.payment_date = (v_it->>'value_date')::date
         AND ledger.masav_ref20(i.payee_reference_20) = ledger.masav_ref20(v_it->>'payee_reference_20')
         AND i.net_payable_agorot = (v_it->>'amount_agorot')::bigint
         AND i.snapshot_bank_code::int = (v_it->>'bank_code')::int AND i.snapshot_bank_branch::int = (v_it->>'branch_no')::int
         AND ltrim(i.snapshot_bank_account, '0') = ltrim(v_it->>'account_no_norm', '0')
         AND NOT (i.id = ANY (array_remove(v_match, NULL)));
    ELSE
      SELECT array_agg(i.id ORDER BY i.id) INTO v_cands
        FROM ledger.masav_debit_run_items i JOIN ledger.masav_debit_runs r ON r.tenant_id = i.tenant_id AND r.id = i.masav_debit_run_id
       WHERE i.tenant_id = p_tenant_id AND r.masav_institution_code = p_institution_code AND i.item_status IN ('DISPATCHED','SETTLED')
         AND r.debit_value_date = (v_it->>'value_date')::date
         AND ledger.masav_ref20(i.payee_reference_20) = ledger.masav_ref20(v_it->>'payee_reference_20')
         AND i.debit_agorot = (v_it->>'amount_agorot')::bigint
         AND i.snapshot_bank_code::int = (v_it->>'bank_code')::int AND i.snapshot_bank_branch::int = (v_it->>'branch_no')::int
         AND ltrim(i.snapshot_bank_account, '0') = ltrim(v_it->>'account_no_norm', '0')
         AND NOT (i.id = ANY (array_remove(v_match, NULL)));
    END IF;
    -- exactly one candidate (same value date, account, amount, reference) or the line stays UNMATCHED
    v_item := CASE WHEN cardinality(v_cands) = 1 THEN v_cands[1] END;
    v_match := v_match || v_item;                       -- NULL keeps the line position (unmatched)
    v_feed  := v_feed || NULLIF(v_it->>'bank_feed_tx_id', '')::uuid;
    v_item  := NULL;
  END LOOP;
  -- pass 2: lock everything the rejects will touch, in rank order, before the first posting
  IF p_return_kind = 'CREDIT_RETURN' THEN
    v_accts := ARRAY(SELECT s.gl_account_id FROM ledger.payment_run_items i JOIN ledger.suppliers s ON s.tenant_id = i.tenant_id AND s.id = i.supplier_id
                      WHERE i.tenant_id = p_tenant_id AND i.id = ANY (v_match)
                     UNION SELECT b.gl_account_id FROM ledger.payment_run_items i
                       JOIN ledger.payment_runs r ON r.tenant_id = i.tenant_id AND r.id = i.payment_run_id
                       JOIN ledger.bank_accounts b ON b.tenant_id = r.tenant_id AND b.id = r.source_bank_account_id
                      WHERE i.tenant_id = p_tenant_id AND i.id = ANY (v_match)
                     UNION SELECT a.id FROM ledger.gl_accounts a
                      WHERE a.tenant_id = p_tenant_id AND a.is_active
                        AND a.system_role IN ('WHT_PAYABLE','FX_DIFF','WHT_GROSS_UP_EXPENSE','MASAV_CLEARING'));
  ELSE
    v_accts := ARRAY(SELECT c.gl_account_id FROM ledger.masav_debit_run_items i JOIN ledger.customers c ON c.tenant_id = i.tenant_id AND c.id = i.customer_id
                      WHERE i.tenant_id = p_tenant_id AND i.id = ANY (v_match)
                     UNION SELECT b.gl_account_id FROM ledger.masav_debit_run_items i
                       JOIN ledger.masav_debit_runs r ON r.tenant_id = i.tenant_id AND r.id = i.masav_debit_run_id
                       JOIN ledger.bank_accounts b ON b.tenant_id = r.tenant_id AND b.id = r.bank_account_id
                      WHERE i.tenant_id = p_tenant_id AND i.id = ANY (v_match)
                     UNION SELECT a.id FROM ledger.gl_accounts a
                      WHERE a.tenant_id = p_tenant_id AND a.is_active AND a.system_role = 'MASAV_DEBIT_CLEARING');
  END IF;
  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[p_return_date], v_accts);                     -- 1..5
  IF p_return_kind = 'CREDIT_RETURN' THEN
    PERFORM 1 FROM ledger.payment_runs r                                                               -- 24
     WHERE r.tenant_id = p_tenant_id
       AND r.id IN (SELECT i.payment_run_id FROM ledger.payment_run_items i WHERE i.tenant_id = p_tenant_id AND i.id = ANY (v_match))
     ORDER BY r.id FOR UPDATE;
    PERFORM 1 FROM ledger.payment_run_items i WHERE i.tenant_id = p_tenant_id AND i.id = ANY (v_match) ORDER BY i.id FOR UPDATE;
    PERFORM 1 FROM ledger.documents d                                                                  -- 26
     WHERE d.tenant_id = p_tenant_id
       AND d.id IN (SELECT a.supplier_document_id FROM ledger.payment_run_item_allocations a
                     WHERE a.tenant_id = p_tenant_id AND a.payment_run_item_id = ANY (v_match))
     ORDER BY d.id FOR UPDATE;
    IF EXISTS (SELECT 1 FROM ledger.withholding_tax_ledger w
                WHERE w.tenant_id = p_tenant_id AND w.source_payment_run_item_id = ANY (v_match) AND w.reverses_ledger_id IS NULL) THEN
      PERFORM ledger._r3_lock_form102_month(p_tenant_id, p_return_date);                               -- 29
    END IF;
  ELSE
    PERFORM 1 FROM ledger.customer_masav_mandates m                                                    -- 24
     WHERE m.tenant_id = p_tenant_id
       AND m.id IN (SELECT i.mandate_id FROM ledger.masav_debit_run_items i WHERE i.tenant_id = p_tenant_id AND i.id = ANY (v_match))
     ORDER BY m.id FOR UPDATE;
    PERFORM 1 FROM ledger.masav_debit_runs r
     WHERE r.tenant_id = p_tenant_id
       AND r.id IN (SELECT i.masav_debit_run_id FROM ledger.masav_debit_run_items i WHERE i.tenant_id = p_tenant_id AND i.id = ANY (v_match))
     ORDER BY r.id FOR UPDATE;
    PERFORM 1 FROM ledger.masav_debit_run_items i WHERE i.tenant_id = p_tenant_id AND i.id = ANY (v_match) ORDER BY i.id FOR UPDATE;
  END IF;
  PERFORM 1 FROM ledger.bank_feed_transactions t                                                       -- 35
   WHERE t.tenant_id = p_tenant_id AND t.id = ANY (v_feed) ORDER BY t.id FOR UPDATE;
  IF p_return_kind = 'CREDIT_RETURN' THEN                                                              -- 38
    PERFORM 1 FROM ledger.reconciliations c
     WHERE c.tenant_id = p_tenant_id
       AND c.id IN (SELECT i.internal_recon_id FROM ledger.payment_run_items i WHERE i.tenant_id = p_tenant_id AND i.id = ANY (v_match))
     ORDER BY c.id FOR UPDATE;
  END IF;
  INSERT INTO ledger.masav_return_files (tenant_id, return_kind, file_sha256, storage_uri, masav_institution_code, return_date,
                                         record_count, status, imported_by)
  VALUES (p_tenant_id, p_return_kind, p_file_sha256, p_storage_uri, p_institution_code, p_return_date, p_trailer_count, 'RECEIVED', v_actor)
  RETURNING id INTO v_file;
  -- pass 3: post each matched return, then record the line
  v_line := 0;
  FOR v_it IN SELECT * FROM jsonb_array_elements(p_items) LOOP
    v_line := v_line + 1;
    v_code := v_it->>'return_code';
    v_item := v_match[v_line];
    v_tx   := v_feed[v_line];
    IF v_item IS NOT NULL THEN
      IF p_return_kind = 'CREDIT_RETURN' THEN
        -- a cross-year WHT reversal needs a token: the whole file fails closed (reject that item by hand first)
        PERFORM ledger._r3_reject_payment_item(p_tenant_id, v_item, p_return_date,
                  'MASAV ' || v_code || ': ' || COALESCE(v_it->>'reason_he', ''), NULL, v_actor, v_tx);
      ELSE
        PERFORM ledger._r3_reject_debit_item(p_tenant_id, v_item, p_return_date, COALESCE(v_it->>'reason_he', 'Masav return'),
                  v_code, v_actor, v_tx);
      END IF;
    ELSE
      v_unmatched := v_unmatched + 1;
    END IF;
    INSERT INTO ledger.masav_return_items (tenant_id, return_file_id, line_no, masav_institution_code, value_date, bank_code, branch_no,
        account_no_norm, payee_reference_20, masav_seq, amount_agorot, masav_return_code, return_reason_he,
        payment_run_item_id, masav_debit_run_item_id, match_status, processed_at)
    VALUES (p_tenant_id, v_file, v_line, p_institution_code, (v_it->>'value_date')::date, (v_it->>'bank_code')::smallint,
        (v_it->>'branch_no')::smallint, v_it->>'account_no_norm', v_it->>'payee_reference_20', (v_it->>'masav_seq')::int,
        (v_it->>'amount_agorot')::bigint, v_code::ledger.masav_return_code_t, v_it->>'reason_he',
        CASE WHEN p_return_kind = 'CREDIT_RETURN' THEN v_item END, CASE WHEN p_return_kind = 'DEBIT_RETURN' THEN v_item END,
        CASE WHEN v_item IS NULL THEN 'UNMATCHED' ELSE 'MATCHED' END, CASE WHEN v_item IS NOT NULL THEN now() END);
  END LOOP;
  UPDATE ledger.masav_return_files SET status = CASE WHEN v_unmatched = 0 THEN 'PROCESSED' ELSE 'PARTIAL_UNMATCHED' END, processed_at = now()
   WHERE tenant_id = p_tenant_id AND id = v_file;
  PERFORM ledger.append_audit_event(p_tenant_id, 'MASAV_RETURN_INGESTED', 'masav_return_files', v_file, v_actor, NULL, NULL,
    jsonb_build_object('return_kind', p_return_kind, 'lines', p_trailer_count, 'total_agorot', p_trailer_total_agorot,
                       'matched', p_trailer_count - v_unmatched, 'unmatched', v_unmatched));
  RETURN v_file;
END;
$function$;

-- link_card_reg6d_self_invoice: IRREVERSIBLE / cards.cycles
CREATE OR REPLACE FUNCTION ledger.link_card_reg6d_self_invoice(p_tenant_id uuid, p_bank_feed_tx_id uuid, p_journal_entry_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_tx    ledger.bank_feed_transactions%ROWTYPE;
  v_je    ledger.journal_entries%ROWTYPE;
  v_fp    UUID;
  v_m     RECORD;
  v_c     RECORD;
  v_id    UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible('LINK_CARD_REG6D_SELF_INVOICE', 'cards.cycles');   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_tx FROM ledger.bank_feed_transactions WHERE tenant_id = p_tenant_id AND id = p_bank_feed_tx_id FOR SHARE;   -- 35
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R3_REG6D_LINE_NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;
  IF v_tx.corporate_card_id IS NULL OR NOT v_tx.needs_reg6d_self_invoice OR v_tx.tx_status <> 'BOOKED' OR v_tx.quarantined
     OR v_tx.direction <> 'OUTFLOW' THEN
    RAISE EXCEPTION 'R3_REG6D_NOT_APPLICABLE: only a BOOKED, unquarantined corporate-card purchase flagged needs_reg6d_self_invoice takes a reg. 6d self invoice'
      USING ERRCODE = '22023';
  END IF;
  SELECT * INTO v_je FROM ledger.journal_entries WHERE tenant_id = p_tenant_id AND id = p_journal_entry_id FOR SHARE;          -- 51
  IF NOT FOUND OR v_je.status <> 'POSTED' THEN
    RAISE EXCEPTION 'R3_REG6D_ENTRY_NOT_POSTED: the self invoice entry must be POSTED' USING ERRCODE = '55000';
  END IF;
  SELECT fp.id INTO v_fp FROM ledger.fiscal_periods fp
   WHERE fp.tenant_id = p_tenant_id AND v_tx.tx_date BETWEEN fp.start_date AND fp.end_date
   ORDER BY fp.period_seq LIMIT 1;
  SELECT count(*) AS n, COALESCE(sum(base_agorot), 0) AS base, COALESCE(sum(vat_total_agorot), 0) AS vat,
         count(*) FILTER (WHERE vat_period_id IS DISTINCT FROM v_fp) AS off_period
    INTO v_m FROM ledger.journal_vat_facts
   WHERE tenant_id = p_tenant_id AND journal_entry_id = p_journal_entry_id AND pcn874_tx_type = 'M' AND storno_reason IS NULL;
  SELECT count(*) AS n, COALESCE(sum(base_agorot), 0) AS base, COALESCE(sum(vat_deductible_agorot), 0) AS vat,
         count(*) FILTER (WHERE vat_period_id IS DISTINCT FROM v_fp) AS off_period
    INTO v_c FROM ledger.journal_vat_facts
   WHERE tenant_id = p_tenant_id AND journal_entry_id = p_journal_entry_id AND pcn874_tx_type = 'C' AND storno_reason IS NULL;
  IF v_m.n = 0 OR v_c.n = 0 OR v_m.vat <= 0 THEN
    RAISE EXCEPTION 'R3_REG6D_SELF_INVOICE_MISMATCH: the entry carries % M and % C fact(s); a self invoice needs both with VAT', v_m.n, v_c.n
      USING ERRCODE = '23514';
  END IF;
  IF v_m.base <> v_tx.base_agorot OR v_c.base <> v_tx.base_agorot OR v_c.vat > v_m.vat THEN
    RAISE EXCEPTION 'R3_REG6D_SELF_INVOICE_MISMATCH: card line base %, M base % VAT %, C base % deductible %',
      v_tx.base_agorot, v_m.base, v_m.vat, v_c.base, v_c.vat USING ERRCODE = '23514';
  END IF;
  IF v_fp IS NULL OR v_m.off_period > 0 OR v_c.off_period > 0 THEN
    RAISE EXCEPTION 'R3_REG6D_PERIOD_MISMATCH: the M and C facts must sit in the VAT period of the card line (%)', v_tx.tx_date
      USING ERRCODE = '23514';
  END IF;
  INSERT INTO ledger.card_reg6d_self_invoices (tenant_id, bank_feed_tx_id, journal_entry_id, linked_by)
  VALUES (p_tenant_id, p_bank_feed_tx_id, p_journal_entry_id, v_actor)
  RETURNING id INTO v_id;
  RETURN v_id;
END;
$function$;

-- link_external_account: IRREVERSIBLE / bank.accounts_link
CREATE OR REPLACE FUNCTION ledger.link_external_account(p_tenant_id uuid, p_external_account_id uuid, p_bank_account_id uuid, p_corporate_card_id uuid, p_token_id uuid DEFAULT NULL::uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor  UUID;
  v_ext    ledger.open_banking_external_accounts%ROWTYPE;
  v_vat    TEXT;
  v_ccy    TEXT;
BEGIN
  PERFORM ledger.l6_guard_irreversible('LINK_EXTERNAL_ACCOUNT', 'bank.accounts_link');   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_ext FROM ledger.open_banking_external_accounts
   WHERE tenant_id = p_tenant_id AND id = p_external_account_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R3_OBEA_NOT_FOUND' USING ERRCODE = '23503';
  END IF;
  IF v_ext.binding_status = 'EXCLUDED_PRIVATE' THEN
    RAISE EXCEPTION 'R3_EXCLUDED_PRIVATE_IRREVERSIBLE: external account % is permanently excluded', v_ext.id
      USING ERRCODE = '42501';
  END IF;
  IF num_nonnulls(p_bank_account_id, p_corporate_card_id) <> 1 THEN
    RAISE EXCEPTION 'R3_OBEA_LINK_TARGET: exactly one of bank account / corporate card' USING ERRCODE = '22023';
  END IF;
  IF p_bank_account_id IS NOT NULL THEN
    IF v_ext.provider_account_kind NOT IN ('CHECKING','FX_CHECKING') THEN
      RAISE EXCEPTION 'R3_OBEA_KIND_MISMATCH: % cannot link to a bank account', v_ext.provider_account_kind USING ERRCODE = '22023';
    END IF;
    SELECT currency_code INTO v_ccy FROM ledger.bank_accounts WHERE tenant_id = p_tenant_id AND id = p_bank_account_id;
  ELSE
    IF v_ext.provider_account_kind <> 'CREDIT_CARD' THEN
      RAISE EXCEPTION 'R3_OBEA_KIND_MISMATCH: % cannot link to a corporate card', v_ext.provider_account_kind USING ERRCODE = '22023';
    END IF;
    SELECT currency_code INTO v_ccy FROM ledger.corporate_cards WHERE tenant_id = p_tenant_id AND id = p_corporate_card_id;
  END IF;
  IF v_ccy IS DISTINCT FROM v_ext.currency_code THEN
    RAISE EXCEPTION 'R3_OBEA_CURRENCY_MISMATCH: external % vs target %', v_ext.currency_code, v_ccy USING ERRCODE = '22023';
  END IF;
  SELECT vat_id INTO v_vat FROM ledger.tenants WHERE id = p_tenant_id;
  IF NOT (v_ext.allow_business_flag AND v_ext.account_holder_vat_id IS NOT DISTINCT FROM v_vat) THEN
    PERFORM ledger._r3_consume_token(p_tenant_id, p_token_id, 'LINK_NON_BUSINESS_BANK_ACCOUNT', p_external_account_id, v_actor);
  END IF;
  UPDATE ledger.open_banking_external_accounts
     SET binding_status = CASE WHEN p_bank_account_id IS NOT NULL THEN 'LINKED_BANK' ELSE 'LINKED_CORPORATE_CARD' END,
         bank_account_id = p_bank_account_id, corporate_card_id = p_corporate_card_id,
         override_approval_token_id = p_token_id, approved_by = v_actor, approved_at = now(),
         revision = revision + 1, updated_at = now()
   WHERE tenant_id = p_tenant_id AND id = p_external_account_id;
END;
$function$;

-- post_fx_revaluation: IRREVERSIBLE / fx.revalue
CREATE OR REPLACE FUNCTION ledger.post_fx_revaluation(p_tenant_id uuid, p_period_id uuid, p_source text DEFAULT 'BOI_OFFICIAL'::text, p_token_id uuid DEFAULT NULL::uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor  UUID;
  v_fp     ledger.fiscal_periods%ROWTYPE;
  v_next   ledger.fiscal_periods%ROWTYPE;
  v_fxd    UUID;
  v_rows   JSONB;
  v_total  BIGINT;
  v_lines  JSONB;
  v_rlines JSONB;
  v_accts  UUID[];
  v_tok    UUID;
  v_je     UUID;
  v_rje    UUID;
  v_r      RECORD;
  v_id     UUID := ledger.gen_uuid_v7();
BEGIN
  PERFORM ledger.l6_guard_irreversible('POST_FX_REVALUATION', 'fx.revalue');   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  IF p_source NOT IN ('BOI_OFFICIAL','MANUAL_OVERRIDE') THEN
    RAISE EXCEPTION 'R3_FX_SOURCE_INVALID: %', p_source USING ERRCODE = '22023';
  END IF;
  SELECT * INTO v_fp FROM ledger.fiscal_periods WHERE tenant_id = p_tenant_id AND id = p_period_id AND period_kind = 'REGULAR';
  IF v_fp.id IS NULL THEN
    RAISE EXCEPTION 'R3_FX_REVAL_PERIOD: % is not a REGULAR period', p_period_id USING ERRCODE = 'P0002';
  END IF;
  SELECT * INTO v_next FROM ledger.fiscal_periods
   WHERE tenant_id = p_tenant_id AND period_kind = 'REGULAR' AND (v_fp.end_date + 1) BETWEEN start_date AND end_date;
  IF v_next.id IS NULL OR v_next.gl_status <> 'OPEN' THEN
    RAISE EXCEPTION 'R3_FX_REVAL_NEXT_PERIOD_CLOSED: the reversal day % must be in an OPEN period', v_fp.end_date + 1
      USING ERRCODE = '55000';
  END IF;
  v_fxd := ledger._r3_role_account(p_tenant_id, 'FX_DIFF');

  -- per (account, currency): FX balance, base balance, latest rate of the source within 10 days of the period end.
  -- Bank / cashbox / other balance-sheet accounts: their FX journal lines. Supplier AP: the open part of each
  -- foreign-currency 700 at the period end (Ring 2 posts the 700's AP line in base only), so the NIS
  -- documents of a multi-currency supplier are never touched.
  -- 0164: customer AR (sales invoices and credit notes) and supplier credit notes (710) the same way (open_docs).
  WITH gl AS (
    SELECT jl.account_id, jl.fx_currency_code AS ccy,
           CASE jl.side WHEN 'DEBIT' THEN COALESCE(jl.fx_amount_minor, 0) ELSE -COALESCE(jl.fx_amount_minor, 0) END AS fx_amt,
           CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END AS base_amt
      FROM ledger.journal_lines jl
      JOIN ledger.journal_entries je ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id AND je.status = 'POSTED'
      JOIN ledger.gl_accounts ga ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id AND ga.account_class IN ('ASSET','LIABILITY')
                                AND ga.subledger_kind NOT IN ('CUSTOMER','SUPPLIER')
     WHERE jl.tenant_id = p_tenant_id AND jl.fx_currency_code IS NOT NULL AND jl.fx_currency_code <> 'ILS'
       AND je.posting_date <= v_fp.end_date
  ), ap_docs AS (
    SELECT s.gl_account_id AS account_id, d.currency_code AS ccy, d.fx_total_minor, d.total_inc_vat_agorot,
           (SELECT COALESCE(sum(jl.base_amount_agorot + COALESCE((
                     SELECT sum(rl.allocated_signed_agorot) FROM ledger.reconciliation_lines rl
                       JOIN ledger.reconciliations r ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
                      WHERE rl.tenant_id = jl.tenant_id AND rl.journal_line_id = jl.id AND r.status = 'ACTIVE'
                        AND r.recon_layer = 'INTERNAL' AND r.recon_date <= v_fp.end_date), 0)), 0)
              FROM ledger.journal_entries je
              JOIN ledger.journal_lines jl ON jl.tenant_id = je.tenant_id AND jl.journal_entry_id = je.id
                                          AND jl.account_id = s.gl_account_id AND jl.side = 'CREDIT'
             WHERE je.tenant_id = d.tenant_id AND je.source_doc_id = d.id AND je.status = 'POSTED'
               AND je.entry_mode = 'SUPPLIER_INVOICE' AND je.posting_date <= v_fp.end_date) AS open_base
      FROM ledger.documents d
      JOIN ledger.suppliers s ON s.tenant_id = d.tenant_id AND s.id = d.supplier_id
     WHERE d.tenant_id = p_tenant_id AND d.doc_type = '700' AND d.currency_code <> 'ILS' AND d.doc_date <= v_fp.end_date
  ), open_docs AS (
    -- 0164 (#30): customer invoices / credit notes (305 310 330 331 340 345) and supplier credit notes (710) in a
    -- foreign currency: the open part of the document's counterparty line at the period end (DEBIT-positive), less
    -- its ACTIVE INTERNAL matches up to that day; the FX open part is the same share of the document's FX total.
    -- Ring 2 posts these counterparty lines in base only, so the gl CTE above never sees them (no double count).
    SELECT x.account_id, x.ccy, x.fx_total_minor, x.line_signed,
           x.line_signed + COALESCE((
             SELECT sum(rl.allocated_signed_agorot) FROM ledger.reconciliation_lines rl
               JOIN ledger.reconciliations r ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
              WHERE rl.tenant_id = p_tenant_id AND rl.journal_line_id = ANY (x.line_ids) AND r.status = 'ACTIVE'
                AND r.recon_layer = 'INTERNAL' AND r.recon_date <= v_fp.end_date), 0) AS open_signed
      FROM (SELECT cp.gl_account_id AS account_id, d.currency_code AS ccy, abs(d.fx_total_minor) AS fx_total_minor,
                   sum(CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END) AS line_signed,
                   array_agg(jl.id) AS line_ids
              FROM ledger.documents d
              JOIN LATERAL (SELECT c.gl_account_id FROM ledger.customers c
                             WHERE c.tenant_id = d.tenant_id AND c.id = d.customer_id AND d.doc_type <> '710'
                            UNION ALL
                            SELECT s.gl_account_id FROM ledger.suppliers s
                             WHERE s.tenant_id = d.tenant_id AND s.id = d.supplier_id AND d.doc_type = '710') cp ON true
              JOIN ledger.journal_entries je ON je.tenant_id = d.tenant_id AND je.source_doc_id = d.id AND je.status = 'POSTED'
                                            AND je.entry_mode IN ('SALES_INVOICE','SALES_CREDIT','SUPPLIER_CREDIT')
                                            AND je.posting_date <= v_fp.end_date
              JOIN ledger.journal_lines jl ON jl.tenant_id = je.tenant_id AND jl.journal_entry_id = je.id AND jl.account_id = cp.gl_account_id
             WHERE d.tenant_id = p_tenant_id AND d.doc_type IN ('305','310','330','331','340','345','710')
               AND d.currency_code <> 'ILS' AND d.fx_total_minor IS NOT NULL AND d.doc_date <= v_fp.end_date
             GROUP BY cp.gl_account_id, d.id, d.currency_code, d.fx_total_minor) x
  ), bal AS (
    SELECT account_id, ccy, sum(fx_amt) AS fx_bal, sum(base_amt) AS base_bal
      FROM (SELECT account_id, ccy, fx_amt, base_amt FROM gl
            UNION ALL
            SELECT account_id, ccy, -ledger.round_half_up_div(fx_total_minor::numeric * open_base, total_inc_vat_agorot), -open_base
              FROM ap_docs WHERE open_base <> 0 AND total_inc_vat_agorot > 0
            UNION ALL
            SELECT account_id, ccy, ledger.round_half_up_div(fx_total_minor::numeric * open_signed, abs(line_signed)), open_signed
              FROM open_docs WHERE open_signed <> 0 AND line_signed <> 0) u
     GROUP BY account_id, ccy
  ), rated AS (
    SELECT b.*, r.rate_micros, r.rate_unit, r.rate_date
      FROM bal b
      LEFT JOIN LATERAL (SELECT x.rate_micros, x.rate_unit, x.rate_date FROM ledger.fx_rates x
                          WHERE x.tenant_id = p_tenant_id AND x.from_currency = b.ccy AND x.to_currency = 'ILS'
                            AND x.source = p_source AND x.rate_date <= v_fp.end_date AND x.rate_date >= v_fp.end_date - 10
                          ORDER BY x.rate_date DESC LIMIT 1) r ON true
     WHERE b.fx_bal <> 0 OR b.base_bal <> 0
  )
  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'account_id', account_id, 'fx_currency_code', ccy, 'fx_balance_minor', fx_bal, 'base_before_agorot', base_bal,
           'rate_micros', rate_micros, 'rate_unit', rate_unit, 'rate_date', rate_date,
           'base_after_agorot', CASE WHEN rate_micros IS NULL THEN NULL
                                     ELSE ledger.convert_fx_to_base(fx_bal::bigint, rate_micros, rate_unit,
                                       (SELECT cu.minor_units FROM ledger.currencies cu WHERE cu.code = ccy), 2::smallint) END)
           ORDER BY account_id, ccy), '[]'::jsonb)
    INTO v_rows FROM rated;
  IF EXISTS (SELECT 1 FROM jsonb_array_elements(v_rows) e WHERE e->'rate_micros' = 'null'::jsonb) THEN
    RAISE EXCEPTION 'R3_FX_RATE_MISSING: no % rate within 10 days before % for %', p_source, v_fp.end_date,
      (SELECT string_agg(DISTINCT e->>'fx_currency_code', ',') FROM jsonb_array_elements(v_rows) e WHERE e->'rate_micros' = 'null'::jsonb)
      USING ERRCODE = 'P0002';
  END IF;
  SELECT jsonb_agg(e || jsonb_build_object('diff_agorot', (e->>'base_after_agorot')::bigint - (e->>'base_before_agorot')::bigint))
    INTO v_rows FROM jsonb_array_elements(v_rows) e;
  SELECT COALESCE(sum((e->>'diff_agorot')::bigint), 0) INTO v_total FROM jsonb_array_elements(COALESCE(v_rows, '[]')) e;
  IF NOT EXISTS (SELECT 1 FROM jsonb_array_elements(COALESCE(v_rows, '[]')) e WHERE (e->>'diff_agorot')::bigint <> 0) THEN
    RAISE EXCEPTION 'R3_FX_REVAL_NOTHING: no foreign-currency balance moved in %', v_fp.period_code USING ERRCODE = 'P0002';
  END IF;
  SELECT jsonb_agg(jsonb_build_object('account_id', e->>'account_id', 'side', 'DEBIT', 'amount', (e->>'diff_agorot')::bigint,
                     'fx_currency_code', e->>'fx_currency_code', 'fx_amount_minor', 0, 'memo', 'FX reval ' || (e->>'fx_currency_code'))),
         jsonb_agg(jsonb_build_object('account_id', e->>'account_id', 'side', 'CREDIT', 'amount', (e->>'diff_agorot')::bigint,
                     'fx_currency_code', e->>'fx_currency_code', 'fx_amount_minor', 0, 'memo', 'FX reval reversal')),
         array_agg((e->>'account_id')::uuid)
    INTO v_lines, v_rlines, v_accts
    FROM jsonb_array_elements(v_rows) e WHERE (e->>'diff_agorot')::bigint <> 0;
  v_lines  := v_lines  || jsonb_build_array(jsonb_build_object('account_id', v_fxd, 'side', 'CREDIT', 'amount', v_total));
  v_rlines := v_rlines || jsonb_build_array(jsonb_build_object('account_id', v_fxd, 'side', 'DEBIT', 'amount', v_total));

  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[v_fp.end_date, v_fp.end_date + 1], v_accts || v_fxd);
  PERFORM 1 FROM ledger.fx_revaluation_runs                                                         -- 36
   WHERE tenant_id = p_tenant_id AND fiscal_period_id = p_period_id AND status IN ('POSTED','AUTO_REVERSED_NEXT_PERIOD') FOR UPDATE;
  IF FOUND THEN
    RAISE EXCEPTION 'R3_FX_REVAL_EXISTS: % is already revalued', v_fp.period_code USING ERRCODE = '23505';
  END IF;
  IF p_source = 'MANUAL_OVERRIDE' THEN
    v_tok := p_token_id;
    PERFORM ledger._r3_consume_token(p_tenant_id, p_token_id, 'APPROVE_FX_REVAL', p_period_id, v_actor);   -- 50
  END IF;
  v_je  := ledger._r3_post_je(p_tenant_id, v_actor, 'FX_REVAL', v_fp.end_date, 'FX revaluation ' || v_fp.period_code,
             'TREASURY:FXREVAL', 'FXREVAL:' || v_id, v_lines, NULL);
  v_rje := ledger._r3_post_je(p_tenant_id, v_actor, 'FX_REVAL', v_fp.end_date + 1, 'FX revaluation reversal ' || v_fp.period_code,
             'TREASURY:FXREVAL', 'FXREVALREV:' || v_id, v_rlines, NULL);
  INSERT INTO ledger.fx_revaluation_runs (id, tenant_id, fiscal_period_id, as_of_date, fx_rate_source, status,
    total_unrealized_gain_loss_agorot, reval_je_id, auto_reverse_on_date, auto_reverse_je_id, account_breakdown,
    approval_token_id, posted_by, posted_at)
  VALUES (v_id, p_tenant_id, p_period_id, v_fp.end_date, p_source, 'POSTED', v_total, v_je, v_fp.end_date + 1, v_rje, v_rows,
    v_tok, v_actor, now());
  -- each revalued account: the reval line and its reversal are matched INTERNAL on day 1 (never left for the bank)
  FOR v_r IN SELECT a.account_id, a.id AS l1, b.id AS l2, a.side AS s1, a.base_amount_agorot AS amt
               FROM ledger.journal_lines a
               JOIN ledger.journal_lines b ON b.tenant_id = a.tenant_id AND b.journal_entry_id = v_rje AND b.account_id = a.account_id
                AND b.fx_currency_code = a.fx_currency_code
              WHERE a.tenant_id = p_tenant_id AND a.journal_entry_id = v_je AND a.account_id <> v_fxd
              ORDER BY a.account_id, a.fx_currency_code
  LOOP
    PERFORM ledger._r3_system_recon(p_tenant_id, v_r.account_id, v_fp.end_date + 1, 'FX_REVAL', v_id, v_actor,
      jsonb_build_array(
        jsonb_build_object('journal_line_id', v_r.l1, 'allocated_signed_agorot', CASE v_r.s1 WHEN 'DEBIT' THEN v_r.amt ELSE -v_r.amt END),
        jsonb_build_object('journal_line_id', v_r.l2, 'allocated_signed_agorot', CASE v_r.s1 WHEN 'DEBIT' THEN -v_r.amt ELSE v_r.amt END)));
  END LOOP;
  RETURN v_id;
END;
$function$;

-- read_cashflow_actuals: READ / treasury.read
CREATE OR REPLACE FUNCTION ledger.read_cashflow_actuals(p_tenant_id uuid, p_from date, p_to date)
 RETURNS TABLE(cash_date date, currency_code character, cashflow_category_id uuid, tx_count bigint, net_minor bigint, net_base_agorot bigint)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
BEGIN
  PERFORM ledger.l6_guard('treasury.read');   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  RETURN QUERY
  SELECT v.cash_date, v.currency_code, v.cashflow_category_id, v.tx_count, v.net_minor, v.net_base_agorot
    FROM ledger.v_cashflow_actuals v
   WHERE v.tenant_id = p_tenant_id AND v.cash_date BETWEEN p_from AND p_to
   ORDER BY v.cash_date, v.currency_code, v.cashflow_category_id;
END;
$function$;

-- read_cashflow_forecast_by_currency: READ / treasury.read
CREATE OR REPLACE FUNCTION ledger.read_cashflow_forecast_by_currency(p_tenant_id uuid, p_from date, p_to date, p_scenario_id uuid DEFAULT NULL::uuid)
 RETURNS TABLE(cash_date date, currency_code character, inflow_minor bigint, outflow_minor bigint, net_minor bigint)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
BEGIN
  PERFORM ledger.l6_guard('treasury.read');   -- L6 phase 2 (S2): permission guard, first statement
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
$function$;

-- read_cashflow_forecast_consolidated_ils: READ / treasury.read
CREATE OR REPLACE FUNCTION ledger.read_cashflow_forecast_consolidated_ils(p_tenant_id uuid, p_from date, p_to date, p_as_of date, p_scenario_id uuid DEFAULT NULL::uuid, p_source text DEFAULT 'BOI_OFFICIAL'::text)
 RETURNS TABLE(cash_date date, net_ils_agorot bigint)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_missing TEXT;
BEGIN
  PERFORM ledger.l6_guard('treasury.read');   -- L6 phase 2 (S2): permission guard, first statement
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
$function$;

-- read_cashflow_forecast_lines: READ / treasury.read
CREATE OR REPLACE FUNCTION ledger.read_cashflow_forecast_lines(p_tenant_id uuid, p_from date, p_to date, p_scenario_id uuid DEFAULT NULL::uuid)
 RETURNS TABLE(source_kind text, source_id uuid, cash_date date, currency_code character, signed_minor bigint)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
BEGIN
  PERFORM ledger.l6_guard('treasury.read');   -- L6 phase 2 (S2): permission guard, first statement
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
$function$;

-- read_masav_credit_file_input: READ / payments.bank_file
CREATE OR REPLACE FUNCTION ledger.read_masav_credit_file_input(p_tenant_id uuid, p_run_id uuid, p_creation_date date)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
DECLARE
  v_run    RECORD;
  v_tenant RECORD;
  v_serial INTEGER;
  v_bad    RECORD;
  v_txs    JSONB;
  v_certs  JSONB;
BEGIN
  PERFORM ledger.l6_guard('payments.bank_file', NULL, NULL, 'PAYMENT_RUN', NULL, (SELECT CASE WHEN count(DISTINCT i.supplier_id) = 1 THEN (array_agg(i.supplier_id))[1] END FROM ledger.payment_run_items i WHERE i.tenant_id = ledger.current_tenant_id() AND i.payment_run_id = p_run_id));   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  SELECT r.id, r.run_no, r.rail, r.status, r.payment_date, r.approved_payload_sha256
    INTO v_run FROM ledger.payment_runs r WHERE r.tenant_id = p_tenant_id AND r.id = p_run_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R3_RUN_NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;
  IF v_run.rail <> 'MASAV_IL' THEN
    RAISE EXCEPTION 'R3_RUN_NOT_MASAV: run % rail is %', v_run.run_no, v_run.rail USING ERRCODE = '22023';
  END IF;
  IF v_run.status <> 'APPROVED' THEN
    RAISE EXCEPTION 'R3_RUN_NOT_APPROVED: run % is %', v_run.run_no, v_run.status USING ERRCODE = '55000';
  END IF;
  IF ledger._r3_run_payload_sha256(p_tenant_id, p_run_id, true) <> v_run.approved_payload_sha256 THEN
    RAISE EXCEPTION 'R3_RUN_PAYLOAD_MISMATCH: run % changed (payee bank or items) after approval; re-approve', v_run.run_no
      USING ERRCODE = '40001';
  END IF;
  IF p_creation_date IS NULL OR p_creation_date > v_run.payment_date THEN
    RAISE EXCEPTION 'R3_MASAV_CREATION_AFTER_VALUE_DATE: creation % is after value date %', p_creation_date, v_run.payment_date
      USING ERRCODE = '22023';
  END IF;
  SELECT t.masav_institution_code, t.masav_sender_code, t.legal_name INTO v_tenant
    FROM ledger.tenants t WHERE t.id = p_tenant_id;
  IF v_tenant.masav_institution_code IS NULL OR v_tenant.masav_sender_code IS NULL THEN
    RAISE EXCEPTION 'R3_MASAV_TENANT_CODES_MISSING: tenant has no Masav institution/sender code' USING ERRCODE = '55000';
  END IF;

  -- per-item fail-closed checks (first offending item wins, by item_seq)
  SELECT i.item_seq, i.snapshot_bank_account acct, s.vat_id, i.payee_reference_20 ref INTO v_bad
    FROM ledger.payment_run_items i
    JOIN ledger.suppliers s ON s.tenant_id = i.tenant_id AND s.id = i.supplier_id
   WHERE i.tenant_id = p_tenant_id AND i.payment_run_id = p_run_id
     AND (i.snapshot_bank_account IS NULL OR i.snapshot_bank_account !~ '^[0-9]{1,9}$'
          OR i.snapshot_bank_code IS NULL OR i.snapshot_bank_code !~ '^[0-9]{1,2}$'
          OR i.snapshot_bank_branch IS NULL OR i.snapshot_bank_branch !~ '^[0-9]{1,3}$'
          OR s.vat_id IS NULL
          OR ledger.masav_ref20(i.payee_reference_20) IS NULL)
   ORDER BY i.item_seq LIMIT 1;
  IF FOUND THEN
    IF v_bad.vat_id IS NULL THEN
      RAISE EXCEPTION 'R3_MASAV_PAYEE_ID_MISSING: item % payee has no Israeli id', v_bad.item_seq USING ERRCODE = '23514';
    ELSIF ledger.masav_ref20(v_bad.ref) IS NULL THEN
      RAISE EXCEPTION 'R3_MASAV_REFERENCE_INVALID: item % reference % is neither numeric nor an EE secondary id (never rewritten)',
        v_bad.item_seq, COALESCE(v_bad.ref, 'NULL') USING ERRCODE = '23514';
    END IF;
    RAISE EXCEPTION 'R3_MASAV_ACCOUNT_TOO_LONG: item % account does not fit the 9-digit Masav field (never truncated)', v_bad.item_seq
      USING ERRCODE = '23514';
  END IF;

  SELECT COALESCE(max(b.masav_serial_no), 0) + 1 INTO v_serial FROM ledger.masav_batches b
   WHERE b.tenant_id = p_tenant_id AND b.masav_institution_code = v_tenant.masav_institution_code
     AND b.masav_value_date = v_run.payment_date AND b.file_format = 'MASAV_128_IL';
  IF v_serial > 999 THEN
    RAISE EXCEPTION 'R3_MASAV_SERIAL_EXHAUSTED: 999 files already on %', v_run.payment_date USING ERRCODE = '54000';
  END IF;

  SELECT jsonb_agg(jsonb_build_object(
           'itemSeq', i.item_seq,
           'bankCode', i.snapshot_bank_code::int,
           'branchNo', i.snapshot_bank_branch::int,
           'accountNo', i.snapshot_bank_account,
           'payeeVatOrId', s.vat_id,
           'payeeNameHe', left(s.legal_name, 16),
           'amountAgorot', i.net_payable_agorot::text,
           'reference20', ledger.masav_ref20(i.payee_reference_20))
         ORDER BY i.item_seq)
    INTO v_txs
    FROM ledger.payment_run_items i
    JOIN ledger.suppliers s ON s.tenant_id = i.tenant_id AND s.id = i.supplier_id
   WHERE i.tenant_id = p_tenant_id AND i.payment_run_id = p_run_id AND i.item_status = 'INCLUDED';
  IF v_txs IS NULL THEN
    RAISE EXCEPTION 'R3_RUN_EMPTY: run % has no INCLUDED items', v_run.run_no USING ERRCODE = '22023';
  END IF;

  -- REG-12: one check per payee; the cert valid on the value date (latest wins); none -> fail-closed downstream
  SELECT jsonb_agg(jsonb_build_object(
           'payeeTaxId', p.vat_id,
           'certValidUntil', c.wht_valid_to::text,
           'hasBookkeepingCert', COALESCE(c.has_valid_bookkeeping_cert
                                          AND (c.bookkeeping_valid_to IS NULL OR c.bookkeeping_valid_to >= v_run.payment_date), false))
         ORDER BY p.vat_id)
    INTO v_certs
    FROM (SELECT DISTINCT s.id, s.vat_id FROM ledger.payment_run_items i
            JOIN ledger.suppliers s ON s.tenant_id = i.tenant_id AND s.id = i.supplier_id
           WHERE i.tenant_id = p_tenant_id AND i.payment_run_id = p_run_id AND i.item_status = 'INCLUDED') p
    LEFT JOIN LATERAL (
      SELECT w.wht_valid_to, w.has_valid_bookkeeping_cert, w.bookkeeping_valid_to
        FROM ledger.supplier_withholding_certs w
       WHERE w.tenant_id = p_tenant_id AND w.supplier_id = p.id
         AND v_run.payment_date BETWEEN w.wht_valid_from AND w.wht_valid_to
       ORDER BY w.verified_at DESC, w.id DESC LIMIT 1) c ON true;

  RETURN jsonb_build_object(
    'header', jsonb_build_object(
       'kind', 'CREDITS',
       'institutionCode', v_tenant.masav_institution_code,
       'paymentDateYymmdd', to_char(v_run.payment_date, 'YYMMDD'),
       'serialNo', lpad(v_serial::text, 3, '0'),
       'creationDateYymmdd', to_char(p_creation_date, 'YYMMDD'),
       'senderCode', v_tenant.masav_sender_code,
       'institutionNameHe', left(v_tenant.legal_name, 30)),
    'txs', v_txs,
    'supplierWhtCertChecks', COALESCE(v_certs, '[]'::jsonb),
    'controlCount', jsonb_array_length(v_txs),
    'controlSumAgorot', (SELECT sum(i.net_payable_agorot) FROM ledger.payment_run_items i
                          WHERE i.tenant_id = p_tenant_id AND i.payment_run_id = p_run_id AND i.item_status = 'INCLUDED')::text);
END;
$function$;

-- read_masav_debit_file_input: READ / payments.bank_file
CREATE OR REPLACE FUNCTION ledger.read_masav_debit_file_input(p_tenant_id uuid, p_run_id uuid, p_creation_date date)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
DECLARE
  v_run    RECORD;
  v_tenant RECORD;
  v_bad    RECORD;
  v_txs    JSONB;
  v_sum    BIGINT;
BEGIN
  PERFORM ledger.l6_guard('payments.bank_file');   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  SELECT r.id, r.run_no, r.status, r.debit_value_date, r.masav_institution_code, r.masav_sender_code, r.masav_serial_no,
         r.item_count, r.total_debit_agorot, r.approved_payload_sha256
    INTO v_run FROM ledger.masav_debit_runs r WHERE r.tenant_id = p_tenant_id AND r.id = p_run_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R3_DEBIT_RUN_NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;
  IF v_run.status <> 'APPROVED' THEN
    RAISE EXCEPTION 'R3_DEBIT_RUN_NOT_APPROVED: debit run % is %', v_run.run_no, v_run.status USING ERRCODE = '55000';
  END IF;
  IF ledger._r3_debit_payload_sha256(p_tenant_id, p_run_id, true) IS DISTINCT FROM v_run.approved_payload_sha256 THEN
    RAISE EXCEPTION 'R3_DEBIT_SNAPSHOT_STALE: debit run % or a mandate changed after approval; re-approve', v_run.run_no
      USING ERRCODE = '40001';
  END IF;
  PERFORM ledger._r3_debit_items_check(p_tenant_id, p_run_id);
  IF p_creation_date IS NULL OR p_creation_date > v_run.debit_value_date THEN
    RAISE EXCEPTION 'R3_MASAV_CREATION_AFTER_VALUE_DATE: creation % is after value date %', p_creation_date, v_run.debit_value_date
      USING ERRCODE = '22023';
  END IF;
  SELECT t.masav_institution_code, t.masav_sender_code, t.legal_name INTO v_tenant
    FROM ledger.tenants t WHERE t.id = p_tenant_id;
  IF v_tenant.masav_institution_code IS NULL OR v_tenant.masav_sender_code IS NULL THEN
    RAISE EXCEPTION 'R3_MASAV_TENANT_CODES_MISSING: tenant has no Masav institution/sender code' USING ERRCODE = '55000';
  END IF;
  IF v_run.masav_institution_code IS DISTINCT FROM v_tenant.masav_institution_code
     OR v_run.masav_sender_code IS DISTINCT FROM v_tenant.masav_sender_code THEN
    RAISE EXCEPTION 'R3_MASAV_DEBIT_CODES_MISMATCH: debit run % codes %/% are not the tenant''s %/%', v_run.run_no,
      v_run.masav_institution_code, v_run.masav_sender_code, v_tenant.masav_institution_code, v_tenant.masav_sender_code
      USING ERRCODE = '23514';
  END IF;
  IF v_run.masav_serial_no IS NULL OR v_run.masav_serial_no NOT BETWEEN 1 AND 999 THEN
    RAISE EXCEPTION 'R3_MASAV_SERIAL_INVALID: debit run % serial %', v_run.run_no, v_run.masav_serial_no USING ERRCODE = '55000';
  END IF;

  -- per-item fail-closed checks (first offending item wins, by item_seq)
  SELECT i.item_seq, COALESCE(m.account_holder_id, c.vat_id) AS payer_id, i.payee_reference_20 AS ref INTO v_bad
    FROM ledger.masav_debit_run_items i
    JOIN ledger.customers c ON c.tenant_id = i.tenant_id AND c.id = i.customer_id
    JOIN ledger.customer_masav_mandates m ON m.tenant_id = i.tenant_id AND m.id = i.mandate_id
   WHERE i.tenant_id = p_tenant_id AND i.masav_debit_run_id = p_run_id AND i.item_status = 'INCLUDED'
     AND (i.snapshot_bank_account IS NULL OR i.snapshot_bank_account !~ '^[0-9]{1,9}$'
          OR i.snapshot_bank_code IS NULL OR i.snapshot_bank_code !~ '^[0-9]{1,2}$'
          OR i.snapshot_bank_branch IS NULL OR i.snapshot_bank_branch !~ '^[0-9]{1,3}$'
          OR COALESCE(m.account_holder_id, c.vat_id) IS NULL
          OR ledger.masav_ref20(i.payee_reference_20) IS NULL)
   ORDER BY i.item_seq LIMIT 1;
  IF FOUND THEN
    IF v_bad.payer_id IS NULL THEN
      RAISE EXCEPTION 'R3_MASAV_PAYEE_ID_MISSING: item % payer has no Israeli id', v_bad.item_seq USING ERRCODE = '23514';
    ELSIF ledger.masav_ref20(v_bad.ref) IS NULL THEN
      RAISE EXCEPTION 'R3_MASAV_REFERENCE_INVALID: item % reference % is neither numeric nor an EE secondary id (never rewritten)',
        v_bad.item_seq, COALESCE(v_bad.ref, 'NULL') USING ERRCODE = '23514';
    END IF;
    RAISE EXCEPTION 'R3_MASAV_ACCOUNT_TOO_LONG: item % account does not fit the 9-digit Masav field (never truncated)', v_bad.item_seq
      USING ERRCODE = '23514';
  END IF;

  SELECT jsonb_agg(jsonb_build_object(
           'itemSeq', i.item_seq,
           'bankCode', i.snapshot_bank_code::int,
           'branchNo', i.snapshot_bank_branch::int,
           'accountNo', i.snapshot_bank_account,
           'payeeVatOrId', COALESCE(m.account_holder_id, c.vat_id),
           'payeeNameHe', left(c.legal_name, 16),
           'amountAgorot', i.debit_agorot::text,
           'reference20', ledger.masav_ref20(i.payee_reference_20))
         ORDER BY i.item_seq),
         sum(i.debit_agorot)
    INTO v_txs, v_sum
    FROM ledger.masav_debit_run_items i
    JOIN ledger.customers c ON c.tenant_id = i.tenant_id AND c.id = i.customer_id
    JOIN ledger.customer_masav_mandates m ON m.tenant_id = i.tenant_id AND m.id = i.mandate_id
   WHERE i.tenant_id = p_tenant_id AND i.masav_debit_run_id = p_run_id AND i.item_status = 'INCLUDED';
  IF v_txs IS NULL THEN
    RAISE EXCEPTION 'R3_DEBIT_RUN_EMPTY: debit run % has no INCLUDED items', v_run.run_no USING ERRCODE = '22023';
  END IF;
  IF jsonb_array_length(v_txs) <> v_run.item_count OR v_sum <> v_run.total_debit_agorot THEN
    RAISE EXCEPTION 'R3_MASAV_CONTROL_MISMATCH: run says %/%, items are %/%', v_run.item_count, v_run.total_debit_agorot,
      jsonb_array_length(v_txs), v_sum USING ERRCODE = '23514';
  END IF;

  RETURN jsonb_build_object(
    'header', jsonb_build_object(
       'kind', 'DEBITS',
       'institutionCode', v_tenant.masav_institution_code,
       'paymentDateYymmdd', to_char(v_run.debit_value_date, 'YYMMDD'),
       'serialNo', lpad(v_run.masav_serial_no::text, 3, '0'),
       'creationDateYymmdd', to_char(p_creation_date, 'YYMMDD'),
       'senderCode', v_tenant.masav_sender_code,
       'institutionNameHe', left(v_tenant.legal_name, 30)),
    'txs', v_txs,
    'controlCount', jsonb_array_length(v_txs),
    'controlSumAgorot', v_sum::text);
END;
$function$;

-- record_statutory_tax_payment: IRREVERSIBLE / treasury.statutory
CREATE OR REPLACE FUNCTION ledger.record_statutory_tax_payment(p_tenant_id uuid, p_statutory_id uuid, p_feed_tx_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_sp    ledger.statutory_tax_payments%ROWTYPE;
  v_tx    ledger.bank_feed_transactions%ROWTYPE;
  v_bank  UUID;
  v_liab  UUID;
  v_je    UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible('RECORD_STATUTORY_TAX_PAYMENT', 'treasury.statutory');   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_sp FROM ledger.statutory_tax_payments WHERE tenant_id = p_tenant_id AND id = p_statutory_id;
  IF v_sp.id IS NULL THEN
    RAISE EXCEPTION 'R3_STATUTORY_NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;
  SELECT * INTO v_tx FROM ledger.bank_feed_transactions WHERE tenant_id = p_tenant_id AND id = p_feed_tx_id;
  SELECT gl_account_id INTO v_bank FROM ledger.bank_accounts WHERE tenant_id = p_tenant_id AND id = v_tx.bank_account_id;
  IF v_tx.id IS NULL OR v_bank IS NULL OR v_tx.currency_code <> 'ILS' OR v_tx.tx_status <> 'BOOKED' OR v_tx.quarantined
     OR v_tx.overlap_status NOT IN ('UNIQUE_OK','CONFIRMED_DISTINCT') THEN
    RAISE EXCEPTION 'R3_STATUTORY_BANK_LINE: a statutory payment needs a clean booked ILS bank line' USING ERRCODE = '23514';
  END IF;
  v_liab := ledger._r3_role_account(p_tenant_id,
              CASE v_sp.tax_kind WHEN 'VAT_PERIODIC' THEN 'VAT_CLEARING'
                                 WHEN 'INCOME_TAX_ADVANCE' THEN 'INCOME_TAX_ADVANCES_PAYABLE'
                                 ELSE 'UNSUPPORTED_' || v_sp.tax_kind END);
  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[v_tx.booking_date], ARRAY[v_liab, v_bank]);
  PERFORM 1 FROM ledger.bank_feed_transactions WHERE tenant_id = p_tenant_id AND id = p_feed_tx_id FOR SHARE;   -- 35
  SELECT * INTO v_sp FROM ledger.statutory_tax_payments WHERE tenant_id = p_tenant_id AND id = p_statutory_id FOR UPDATE;  -- 36
  IF v_sp.status <> 'ACCRUED' OR v_sp.amount_due_agorot = 0 THEN
    RAISE EXCEPTION 'R3_STATUTORY_NOT_ACCRUED: % % is %', v_sp.tax_kind, v_sp.report_period_code, v_sp.status USING ERRCODE = '55000';
  END IF;
  IF v_tx.direction <> (CASE WHEN v_sp.amount_due_agorot > 0 THEN 'OUTFLOW' ELSE 'INFLOW' END)
     OR v_tx.amount_minor <> abs(v_sp.amount_due_agorot) THEN
    RAISE EXCEPTION 'R3_STATUTORY_AMOUNT_MISMATCH: % due %, bank line % %', v_sp.tax_kind, v_sp.amount_due_agorot, v_tx.direction, v_tx.amount_minor
      USING ERRCODE = '23514';
  END IF;
  INSERT INTO ledger.bank_feed_tx_claims (tenant_id, bank_feed_tx_id, claim_kind, statutory_payment_id, claimed_signed_minor, claimed_signed_base_agorot)
  VALUES (p_tenant_id, p_feed_tx_id, 'STATUTORY_PAYMENT', p_statutory_id, -v_sp.amount_due_agorot, -v_sp.amount_due_agorot);
  v_je := ledger._r3_post_je(p_tenant_id, v_actor, 'TAX_PAYMENT', v_tx.booking_date,
    v_sp.tax_kind || ' ' || v_sp.report_period_code, 'TREASURY:TAX', 'STATPAY:' || p_statutory_id,
    jsonb_build_array(
      jsonb_build_object('account_id', v_liab, 'side', 'DEBIT', 'amount', v_sp.amount_due_agorot),
      jsonb_build_object('account_id', v_bank, 'side', 'CREDIT', 'amount', v_sp.amount_due_agorot)), NULL);
  UPDATE ledger.statutory_tax_payments SET status = 'PAID_RECONCILED', payment_je_id = v_je, revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_statutory_id;
  RETURN v_je;
END;
$function$;

-- record_vat_filing: IRREVERSIBLE / treasury.statutory
CREATE OR REPLACE FUNCTION ledger.record_vat_filing(p_tenant_id uuid, p_report_code character, p_export_id uuid, p_portal_receipt_ref text)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_fps   UUID[];
  v_from  DATE;
  v_to    DATE;
  v_exp   ledger.statutory_exports%ROWTYPE;
  v_sp    ledger.statutory_tax_payments%ROWTYPE;
  v_seq   SMALLINT;
  v_prev  UUID;
  v_id    UUID := ledger.gen_uuid_v7();
BEGIN
  PERFORM ledger.l6_guard_irreversible('RECORD_VAT_FILING', 'treasury.statutory');   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  IF COALESCE(btrim(p_portal_receipt_ref), '') = '' THEN
    RAISE EXCEPTION 'R3_VAT_FILING_RECEIPT_REQUIRED: a filing records the portal receipt' USING ERRCODE = '22023';
  END IF;
  v_fps := ledger._r3_report_periods(p_tenant_id, p_report_code);
  SELECT min(start_date), max(end_date) INTO v_from, v_to FROM ledger.fiscal_periods WHERE tenant_id = p_tenant_id AND id = ANY (v_fps);
  SELECT * INTO v_exp FROM ledger.statutory_exports WHERE tenant_id = p_tenant_id AND id = p_export_id;
  IF v_exp.id IS NULL OR v_exp.export_type <> 'PCN874' OR v_exp.period_from <> v_from OR v_exp.period_to <> v_to THEN
    RAISE EXCEPTION 'R3_VAT_FILING_EXPORT: the filing needs a PCN874 export of exactly % .. %', v_from, v_to USING ERRCODE = '23514';
  END IF;
  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[v_to], '{}');
  SELECT * INTO v_sp FROM ledger.statutory_tax_payments                                             -- 36
   WHERE tenant_id = p_tenant_id AND tax_kind = 'VAT_PERIODIC' AND report_period_code = p_report_code FOR SHARE;
  IF v_sp.id IS NULL THEN
    RAISE EXCEPTION 'R3_VAT_NOT_SETTLED: settle VAT % before filing it', p_report_code USING ERRCODE = '55000';
  END IF;
  PERFORM 1 FROM ledger.vat_filings WHERE tenant_id = p_tenant_id AND report_period_code = p_report_code
   ORDER BY filing_seq FOR UPDATE;                                                                  -- 36
  IF EXISTS (SELECT 1 FROM ledger.vat_filings WHERE tenant_id = p_tenant_id AND report_period_code = p_report_code
               AND statutory_export_id = p_export_id) THEN
    RAISE EXCEPTION 'R3_VAT_AMENDMENT_SAME_EXPORT: an amendment needs a new PCN874 export' USING ERRCODE = '23505';
  END IF;
  SELECT COALESCE(max(filing_seq), 0) + 1 INTO v_seq FROM ledger.vat_filings
   WHERE tenant_id = p_tenant_id AND report_period_code = p_report_code;
  SELECT id INTO v_prev FROM ledger.vat_filings
   WHERE tenant_id = p_tenant_id AND report_period_code = p_report_code AND status <> 'SUPERSEDED_BY_AMENDMENT';
  IF v_prev IS NOT NULL THEN
    UPDATE ledger.vat_filings SET status = 'SUPERSEDED_BY_AMENDMENT' WHERE tenant_id = p_tenant_id AND id = v_prev;
  END IF;
  INSERT INTO ledger.vat_filings (id, tenant_id, report_period_code, filing_seq, filing_kind, fiscal_period_id, statutory_export_id,
    statutory_tax_payment_id, settlement_je_id, net_vat_payable_agorot, carry_forward_credit_agorot,
    portal_receipt_ref, filed_at, filed_by, status)
  VALUES (v_id, p_tenant_id, p_report_code, v_seq, CASE WHEN v_seq = 1 THEN 'ORIGINAL' ELSE 'AMENDMENT' END,
    v_sp.fiscal_period_id, p_export_id, v_sp.id, v_sp.accrual_je_id, v_sp.amount_due_agorot, GREATEST(-v_sp.amount_due_agorot, 0),
    left(p_portal_receipt_ref, 60), now(), v_actor, 'FILED');
  RETURN v_id;
END;
$function$;

-- reject_masav_debit_item: IRREVERSIBLE / payments.settle
CREATE OR REPLACE FUNCTION ledger.reject_masav_debit_item(p_tenant_id uuid, p_item_id uuid, p_return_date date, p_reason text, p_return_code text DEFAULT NULL::text, p_return_feed_tx_id uuid DEFAULT NULL::uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible('REJECT_MASAV_DEBIT_ITEM', 'payments.settle');   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  RETURN ledger._r3_reject_debit_item(p_tenant_id, p_item_id, p_return_date, p_reason, p_return_code, v_actor, p_return_feed_tx_id);
END;
$function$;

-- reject_payment_run_item: IRREVERSIBLE / payments.settle
CREATE OR REPLACE FUNCTION ledger.reject_payment_run_item(p_tenant_id uuid, p_item_id uuid, p_return_date date, p_reason text, p_cross_year_token uuid DEFAULT NULL::uuid, p_return_feed_tx_id uuid DEFAULT NULL::uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible('REJECT_PAYMENT_RUN_ITEM', 'payments.settle', NULL, NULL, 'PAYMENT_RUN', NULL, (SELECT i.supplier_id FROM ledger.payment_run_items i WHERE i.tenant_id = ledger.current_tenant_id() AND i.id = p_item_id));   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  RETURN ledger._r3_reject_payment_item(p_tenant_id, p_item_id, p_return_date, p_reason, p_cross_year_token, v_actor, p_return_feed_tx_id);
END;
$function$;

-- reject_supplier_bank_change: WRITE / treasury.supplier_bank_change
CREATE OR REPLACE FUNCTION ledger.reject_supplier_bank_change(p_tenant_id uuid, p_request_id uuid, p_note text)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
BEGIN
  PERFORM ledger.l6_guard('treasury.supplier_bank_change', NULL, NULL, NULL, NULL, (SELECT r.supplier_id FROM ledger.supplier_bank_change_requests r WHERE r.tenant_id = ledger.current_tenant_id() AND r.id = p_request_id));   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  UPDATE ledger.supplier_bank_change_requests
     SET status = 'REJECTED', decided_at = now(), decision_note = p_note, revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_request_id AND status = 'PENDING_APPROVAL';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R3_SBCR_NOT_PENDING' USING ERRCODE = '55000';
  END IF;
END;
$function$;

-- request_supplier_bank_change: WRITE / treasury.supplier_bank_change
CREATE OR REPLACE FUNCTION ledger.request_supplier_bank_change(p_tenant_id uuid, p_supplier_id uuid, p_new_bank_code text, p_new_bank_branch text, p_new_bank_account text, p_new_iban text, p_new_bic_swift text, p_evidence_ref text)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_sup   ledger.suppliers%ROWTYPE;
  v_id    UUID;
BEGIN
  PERFORM ledger.l6_guard('treasury.supplier_bank_change', NULL, NULL, NULL, NULL, p_supplier_id);   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_sup FROM ledger.suppliers WHERE tenant_id = p_tenant_id AND id = p_supplier_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R3_SUPPLIER_NOT_FOUND' USING ERRCODE = '23503';
  END IF;
  INSERT INTO ledger.supplier_bank_change_requests (
    tenant_id, supplier_id, old_bank_snapshot, new_bank_code, new_bank_branch, new_bank_account,
    new_iban, new_bic_swift, verification_evidence_ref, requested_by)
  VALUES (p_tenant_id, p_supplier_id,
    jsonb_build_object('bank_code', v_sup.bank_code, 'bank_branch', v_sup.bank_branch, 'bank_account', v_sup.bank_account,
                       'iban', v_sup.iban, 'bic_swift', v_sup.bic_swift),
    p_new_bank_code, p_new_bank_branch, p_new_bank_account, p_new_iban, p_new_bic_swift, p_evidence_ref, v_actor)
  RETURNING id INTO v_id;
  RETURN v_id;
END;
$function$;

-- reverse_check_maturity: IRREVERSIBLE / bank.checks
CREATE OR REPLACE FUNCTION ledger.reverse_check_maturity(p_tenant_id uuid, p_check_id uuid, p_date date, p_reason text)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor   UUID;
  v_chk     ledger.checks%ROWTYPE;
  v_cmp     ledger.check_maturity_postings%ROWTYPE;
  v_bank    UUID;
  v_custody UUID;
  v_doc     UUID;
  v_je      UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible('REVERSE_CHECK_MATURITY', 'bank.checks', NULL, NULL, NULL, NULL, (SELECT k.customer_id FROM ledger.checks k WHERE k.tenant_id = ledger.current_tenant_id() AND k.id = p_check_id));   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  IF p_reason IS NULL OR length(btrim(p_reason)) = 0 THEN
    RAISE EXCEPTION 'R3_CHECK_REVERSAL_REASON_REQUIRED' USING ERRCODE = '23514';
  END IF;
  SELECT * INTO v_cmp FROM ledger.check_maturity_postings
   WHERE tenant_id = p_tenant_id AND check_id = p_check_id AND reversal_je_id IS NULL;
  SELECT gl_account_id INTO v_bank FROM ledger.bank_accounts WHERE tenant_id = p_tenant_id AND id = v_cmp.bank_account_id;
  v_custody := ledger._resolve_gl_rule(p_tenant_id, '420', 'INTERNAL', NULL, 'BANK_CUSTODY', p_date);
  SELECT je.source_doc_id INTO v_doc FROM ledger.journal_entries je WHERE je.tenant_id = p_tenant_id AND je.id = v_cmp.maturity_je_id;
  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[p_date], ARRAY[v_bank, v_custody]);
  SELECT * INTO v_chk FROM ledger.checks WHERE tenant_id = p_tenant_id AND id = p_check_id FOR UPDATE;          -- 28
  IF v_chk.status IS DISTINCT FROM 'CLEARED' OR v_cmp.id IS NULL THEN
    RAISE EXCEPTION 'R3_CHECK_NOT_CLEARED: only a CLEARED check has a maturity to reverse (status %)', v_chk.status
      USING ERRCODE = '55000';
  END IF;
  PERFORM 1 FROM ledger.bank_feed_tx_claims                                                                       -- 35
   WHERE tenant_id = p_tenant_id AND check_id = p_check_id AND claim_kind = 'CHECK_MATURITY' AND status = 'ACTIVE' FOR UPDATE;
  v_je := ledger._r3_post_je(p_tenant_id, v_actor, 'CHECK_MATURITY_REVERSAL', p_date,
            left('Check ' || v_chk.check_no_norm || ' maturity reversed: ' || p_reason, 100),
            'TREASURY:CHECK_MATURITY', 'CHKMATREV:' || v_cmp.id,
            jsonb_build_array(
              jsonb_build_object('account_id', v_custody, 'side', 'DEBIT', 'amount', v_chk.base_agorot, 'memo', 'custody'),
              jsonb_build_object('account_id', v_bank, 'side', 'CREDIT', 'amount', v_chk.base_agorot, 'memo', 'bank')), v_doc);
  UPDATE ledger.check_maturity_postings SET reversal_je_id = v_je WHERE tenant_id = p_tenant_id AND id = v_cmp.id;
  UPDATE ledger.bank_feed_tx_claims SET status = 'RELEASED', release_je_id = v_je
   WHERE tenant_id = p_tenant_id AND check_id = p_check_id AND claim_kind = 'CHECK_MATURITY' AND status = 'ACTIVE';
  UPDATE ledger.checks SET status = 'DEPOSITED_CUSTODY', cleared_at = NULL WHERE tenant_id = p_tenant_id AND id = p_check_id;
  PERFORM ledger._r3_check_event(p_tenant_id, p_check_id, 'DEPOSITED', v_doc, v_je, p_date, p_reason, v_cmp.bank_account_id, v_actor);
  RETURN v_je;
END;
$function$;

-- run_consent_expiry_alerts: WRITE / system.worker_jobs
CREATE OR REPLACE FUNCTION ledger.run_consent_expiry_alerts(p_tenant_id uuid)
 RETURNS TABLE(connection_id uuid, alert_days smallint, consent_valid_until timestamp with time zone)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_c    RECORD;
  v_band SMALLINT;
  v_left INTERVAL;
  v_actor UUID;
BEGIN
  PERFORM ledger.l6_guard('system.worker_jobs');   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);  -- the worker's bound key owner signs the audit events
  FOR v_c IN
    SELECT c.id, c.consent_valid_until cvu, c.institution_code,
           c.consent_alert_30d_sent_at a30, c.consent_alert_14d_sent_at a14, c.consent_alert_7d_sent_at a7
      FROM ledger.open_banking_connections c
     WHERE c.tenant_id = p_tenant_id AND c.connection_status <> 'DISCONNECTED'
       AND c.consent_valid_until IS NOT NULL
       AND c.consent_valid_until > now() AND c.consent_valid_until <= now() + interval '30 days'
     ORDER BY c.id
       FOR UPDATE
  LOOP
    v_left := v_c.cvu - now();
    v_band := CASE WHEN v_left <= interval '7 days' THEN 7 WHEN v_left <= interval '14 days' THEN 14 ELSE 30 END;
    CONTINUE WHEN (v_band = 7 AND v_c.a7 IS NOT NULL) OR (v_band = 14 AND v_c.a14 IS NOT NULL) OR (v_band = 30 AND v_c.a30 IS NOT NULL);
    UPDATE ledger.open_banking_connections c
       SET consent_alert_30d_sent_at = CASE WHEN v_band = 30 THEN now() ELSE c.consent_alert_30d_sent_at END,
           consent_alert_14d_sent_at = CASE WHEN v_band = 14 THEN now() ELSE c.consent_alert_14d_sent_at END,
           consent_alert_7d_sent_at  = CASE WHEN v_band = 7  THEN now() ELSE c.consent_alert_7d_sent_at  END,
           updated_at = now()
     WHERE c.tenant_id = p_tenant_id AND c.id = v_c.id;
    PERFORM ledger.append_audit_event(p_tenant_id, 'OPEN_BANKING_CONSENT_EXPIRING', 'open_banking_connections', v_c.id, v_actor, NULL, NULL,
      jsonb_build_object('alert_days', v_band, 'consent_valid_until', v_c.cvu, 'institution_code', v_c.institution_code));
    connection_id := v_c.id; alert_days := v_band; consent_valid_until := v_c.cvu;
    RETURN NEXT;
  END LOOP;
END;
$function$;

-- settle_masav_debit_run: IRREVERSIBLE / payments.settle
CREATE OR REPLACE FUNCTION ledger.settle_masav_debit_run(p_tenant_id uuid, p_run_id uuid, p_feed_tx_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_run   ledger.masav_debit_runs%ROWTYPE;
  v_tx    RECORD;
  v_bank  UUID;
  v_clear UUID;
  v_total BIGINT;
  v_date  DATE;
  v_je    UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible('SETTLE_MASAV_DEBIT_RUN', 'payments.settle');   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_run FROM ledger.masav_debit_runs WHERE tenant_id = p_tenant_id AND id = p_run_id;
  SELECT * INTO v_tx FROM ledger.bank_feed_transactions WHERE tenant_id = p_tenant_id AND id = p_feed_tx_id;
  IF v_run.id IS NULL OR v_tx.id IS NULL THEN
    RAISE EXCEPTION 'R3_SETTLE_NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;
  v_date := COALESCE(v_tx.booking_date, v_tx.tx_date);
  SELECT gl_account_id INTO v_bank FROM ledger.bank_accounts WHERE tenant_id = p_tenant_id AND id = v_run.bank_account_id;
  v_clear := ledger._r3_role_account(p_tenant_id, 'MASAV_DEBIT_CLEARING');
  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[v_date], ARRAY[v_bank, v_clear]);
  SELECT * INTO v_run FROM ledger.masav_debit_runs WHERE tenant_id = p_tenant_id AND id = p_run_id FOR UPDATE;  -- 24
  IF v_run.status <> 'DISPATCHED' THEN
    RAISE EXCEPTION 'R3_DEBIT_RUN_NOT_DISPATCHED: debit run % is %', v_run.run_no, v_run.status USING ERRCODE = '55000';
  END IF;
  PERFORM 1 FROM ledger.masav_debit_run_items WHERE tenant_id = p_tenant_id AND masav_debit_run_id = p_run_id ORDER BY id FOR UPDATE;
  SELECT COALESCE(sum(debit_agorot), 0) INTO v_total FROM ledger.masav_debit_run_items
   WHERE tenant_id = p_tenant_id AND masav_debit_run_id = p_run_id AND item_status = 'DISPATCHED';
  IF v_total = 0 THEN
    RAISE EXCEPTION 'R3_DEBIT_RUN_NOTHING_TO_SETTLE: every debit of run % was returned', v_run.run_no USING ERRCODE = '55000';
  END IF;
  IF v_tx.bank_account_id IS DISTINCT FROM v_run.bank_account_id OR v_tx.direction <> 'INFLOW' OR v_tx.currency_code <> 'ILS'
     OR v_tx.amount_minor <> v_total THEN
    RAISE EXCEPTION 'R3_SETTLE_AMOUNT_MISMATCH: debit run % collects % ILS, the bank line is % % % on another account or direction',
      v_run.run_no, v_total, v_tx.direction, v_tx.amount_minor, v_tx.currency_code USING ERRCODE = '23514';
  END IF;
  INSERT INTO ledger.bank_feed_tx_claims (tenant_id, bank_feed_tx_id, claim_kind, masav_debit_run_id,         -- 35
                                          claimed_signed_minor, claimed_signed_base_agorot)
  VALUES (p_tenant_id, p_feed_tx_id, 'MASAV_DEBIT_RUN_SETTLEMENT', p_run_id, v_total, v_total);
  v_je := ledger._r3_post_je(p_tenant_id, v_actor, 'MASAV_SETTLEMENT', v_date, 'Masav debit run ' || v_run.run_no || ' collected',
            'TREASURY:MASAV_DEBIT', 'DEBITSETTLE:' || p_run_id,
            jsonb_build_array(jsonb_build_object('account_id', v_bank, 'side', 'DEBIT', 'amount', v_total, 'memo', 'bank'),
                              jsonb_build_object('account_id', v_clear, 'side', 'CREDIT', 'amount', v_total, 'memo', 'clearing')), NULL);
  UPDATE ledger.masav_debit_run_items SET item_status = 'SETTLED'
   WHERE tenant_id = p_tenant_id AND masav_debit_run_id = p_run_id AND item_status = 'DISPATCHED';
  UPDATE ledger.masav_debit_runs SET status = 'SETTLED', revision = revision + 1 WHERE tenant_id = p_tenant_id AND id = p_run_id;
  RETURN v_je;
END;
$function$;

-- settle_payment_run: IRREVERSIBLE / payments.settle
CREATE OR REPLACE FUNCTION ledger.settle_payment_run(p_tenant_id uuid, p_run_id uuid, p_feed_tx_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor  UUID;
  v_run    ledger.payment_runs%ROWTYPE;
  v_tx     RECORD;
  v_bank   UUID;
  v_clear  UUID;
  v_total  BIGINT;
  v_fx     BIGINT;
  v_je     UUID;
  v_date   DATE;
BEGIN
  PERFORM ledger.l6_guard_irreversible('SETTLE_PAYMENT_RUN', 'payments.settle', NULL, NULL, 'PAYMENT_RUN', NULL, (SELECT CASE WHEN count(DISTINCT i.supplier_id) = 1 THEN (array_agg(i.supplier_id))[1] END FROM ledger.payment_run_items i WHERE i.tenant_id = ledger.current_tenant_id() AND i.payment_run_id = p_run_id));   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_run FROM ledger.payment_runs WHERE tenant_id = p_tenant_id AND id = p_run_id;
  SELECT * INTO v_tx FROM ledger.bank_feed_transactions WHERE tenant_id = p_tenant_id AND id = p_feed_tx_id;
  IF v_run.id IS NULL OR v_tx.id IS NULL THEN
    RAISE EXCEPTION 'R3_SETTLE_NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;
  IF v_run.rail = 'OUTGOING_CHECK' THEN
    RAISE EXCEPTION 'R3_SETTLE_PER_CHECK: outgoing checks settle one by one via settle_payment_run_item()' USING ERRCODE = '55000';
  END IF;
  v_date := COALESCE(v_tx.booking_date, v_tx.tx_date);
  SELECT gl_account_id INTO v_bank FROM ledger.bank_accounts WHERE tenant_id = p_tenant_id AND id = v_run.source_bank_account_id;
  v_clear := ledger._r3_rail_credit_account(p_tenant_id, p_run_id);
  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[v_date], ARRAY[v_bank, v_clear]);
  SELECT * INTO v_run FROM ledger.payment_runs WHERE tenant_id = p_tenant_id AND id = p_run_id FOR UPDATE;
  IF v_run.status NOT IN ('DISPATCHED','PARTIALLY_REJECTED') OR v_run.settlement_je_id IS NOT NULL THEN
    RAISE EXCEPTION 'R3_RUN_NOT_DISPATCHED: run % is %', v_run.run_no, v_run.status USING ERRCODE = '55000';
  END IF;
  PERFORM 1 FROM ledger.payment_run_items WHERE tenant_id = p_tenant_id AND payment_run_id = p_run_id ORDER BY id FOR UPDATE;
  SELECT COALESCE(sum(net_payable_agorot), 0), COALESCE(sum(fx_net_minor), 0) INTO v_total, v_fx
    FROM ledger.payment_run_items WHERE tenant_id = p_tenant_id AND payment_run_id = p_run_id AND item_status = 'DISPATCHED';
  IF v_tx.bank_account_id IS DISTINCT FROM v_run.source_bank_account_id OR v_tx.direction <> 'OUTFLOW'
     OR v_tx.amount_minor <> (CASE WHEN v_run.rail = 'SWIFT_FX' THEN v_fx ELSE v_total END) THEN
    RAISE EXCEPTION 'R3_SETTLE_AMOUNT_MISMATCH: run % pays % (%), the bank line is % % on another account or direction',
      v_run.run_no, CASE WHEN v_run.rail = 'SWIFT_FX' THEN v_fx ELSE v_total END, v_run.currency_code, v_tx.direction, v_tx.amount_minor
      USING ERRCODE = '23514';
  END IF;
  INSERT INTO ledger.bank_feed_tx_claims (tenant_id, bank_feed_tx_id, claim_kind, payment_run_id, claimed_signed_minor, claimed_signed_base_agorot)
  VALUES (p_tenant_id, p_feed_tx_id, 'PAYMENT_RUN_SETTLEMENT', p_run_id, -v_tx.amount_minor, -v_total);
  IF v_run.rail <> 'SWIFT_FX' THEN  -- SWIFT already credited the bank at dispatch
    v_je := ledger._r3_post_je(p_tenant_id, v_actor, 'MASAV_SETTLEMENT', v_date, 'Payment run ' || v_run.run_no || ' settled',
              'TREASURY:PAYMENT_RUN', 'SETTLE:' || p_run_id,
              jsonb_build_array(jsonb_build_object('account_id', v_clear, 'side', 'DEBIT', 'amount', v_total, 'memo', 'clearing'),
                                jsonb_build_object('account_id', v_bank, 'side', 'CREDIT', 'amount', v_total, 'memo', 'bank')), NULL);
  END IF;
  UPDATE ledger.payment_run_items SET item_status = 'SETTLED', item_settlement_je_id = v_je
   WHERE tenant_id = p_tenant_id AND payment_run_id = p_run_id AND item_status = 'DISPATCHED';
  UPDATE ledger.payment_runs
     SET status = CASE WHEN status = 'PARTIALLY_REJECTED' THEN 'PARTIALLY_REJECTED' ELSE 'SETTLED' END,
         settlement_je_id = v_je, revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_run_id;
  RETURN v_je;
END;
$function$;

-- settle_payment_run_item: IRREVERSIBLE / payments.settle
CREATE OR REPLACE FUNCTION ledger.settle_payment_run_item(p_tenant_id uuid, p_item_id uuid, p_feed_tx_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor  UUID;
  v_item   ledger.payment_run_items%ROWTYPE;
  v_run    ledger.payment_runs%ROWTYPE;
  v_tx     RECORD;
  v_bank   UUID;
  v_pdc    UUID;
  v_je     UUID;
  v_date   DATE;
BEGIN
  PERFORM ledger.l6_guard_irreversible('SETTLE_PAYMENT_RUN_ITEM', 'payments.settle', NULL, NULL, 'PAYMENT_RUN', NULL, (SELECT i.supplier_id FROM ledger.payment_run_items i WHERE i.tenant_id = ledger.current_tenant_id() AND i.id = p_item_id));   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_item FROM ledger.payment_run_items WHERE tenant_id = p_tenant_id AND id = p_item_id;
  SELECT * INTO v_run FROM ledger.payment_runs WHERE tenant_id = p_tenant_id AND id = v_item.payment_run_id;
  SELECT * INTO v_tx FROM ledger.bank_feed_transactions WHERE tenant_id = p_tenant_id AND id = p_feed_tx_id;
  IF v_item.id IS NULL OR v_tx.id IS NULL OR v_run.rail <> 'OUTGOING_CHECK' THEN
    RAISE EXCEPTION 'R3_SETTLE_ITEM_NOT_CHECK: only outgoing-check items settle one by one' USING ERRCODE = '55000';
  END IF;
  v_date := COALESCE(v_tx.booking_date, v_tx.tx_date);
  SELECT gl_account_id INTO v_bank FROM ledger.bank_accounts WHERE tenant_id = p_tenant_id AND id = v_run.source_bank_account_id;
  v_pdc := ledger._r3_role_account(p_tenant_id, 'POSTDATED_CHECKS_PAYABLE');
  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[v_date], ARRAY[v_bank, v_pdc]);
  SELECT * INTO v_run FROM ledger.payment_runs WHERE tenant_id = p_tenant_id AND id = v_item.payment_run_id FOR UPDATE;
  SELECT * INTO v_item FROM ledger.payment_run_items WHERE tenant_id = p_tenant_id AND id = p_item_id FOR UPDATE;
  IF v_item.item_status <> 'DISPATCHED' THEN
    RAISE EXCEPTION 'R3_ITEM_NOT_DISPATCHED: item % is %', v_item.item_seq, v_item.item_status USING ERRCODE = '55000';
  END IF;
  IF v_tx.bank_account_id IS DISTINCT FROM v_run.source_bank_account_id OR v_tx.direction <> 'OUTFLOW'
     OR v_tx.amount_minor <> v_item.net_payable_agorot THEN
    RAISE EXCEPTION 'R3_SETTLE_AMOUNT_MISMATCH: check pays %, the bank line is % % on another account or direction',
      v_item.net_payable_agorot, v_tx.direction, v_tx.amount_minor USING ERRCODE = '23514';
  END IF;
  INSERT INTO ledger.bank_feed_tx_claims (tenant_id, bank_feed_tx_id, claim_kind, payment_run_item_id, claimed_signed_minor, claimed_signed_base_agorot)
  VALUES (p_tenant_id, p_feed_tx_id, 'PAYMENT_ITEM_SETTLEMENT', p_item_id, -v_item.net_payable_agorot, -v_item.net_payable_agorot);
  v_je := ledger._r3_post_je(p_tenant_id, v_actor, 'MASAV_SETTLEMENT', v_date, 'Outgoing check cleared',
            'TREASURY:PAYMENT_RUN', 'CHECKSET:' || p_item_id,
            jsonb_build_array(jsonb_build_object('account_id', v_pdc, 'side', 'DEBIT', 'amount', v_item.net_payable_agorot, 'memo', 'PDC payable'),
                              jsonb_build_object('account_id', v_bank, 'side', 'CREDIT', 'amount', v_item.net_payable_agorot, 'memo', 'bank')), NULL);
  UPDATE ledger.payment_run_items SET item_status = 'SETTLED', item_settlement_je_id = v_je WHERE tenant_id = p_tenant_id AND id = p_item_id;
  UPDATE ledger.checks SET status = 'CLEARED', cleared_at = v_date WHERE tenant_id = p_tenant_id AND id = v_item.outgoing_check_id;
  IF NOT EXISTS (SELECT 1 FROM ledger.payment_run_items WHERE tenant_id = p_tenant_id AND payment_run_id = v_run.id AND item_status = 'DISPATCHED') THEN
    UPDATE ledger.payment_runs SET status = CASE WHEN status = 'PARTIALLY_REJECTED' THEN status ELSE 'SETTLED' END, revision = revision + 1
     WHERE tenant_id = p_tenant_id AND id = v_run.id;
  END IF;
  RETURN v_je;
END;
$function$;

-- settle_treasury_transfer: IRREVERSIBLE / treasury.transfers
CREATE OR REPLACE FUNCTION ledger.settle_treasury_transfer(p_tenant_id uuid, p_transfer_id uuid, p_dst_feed_tx_id uuid DEFAULT NULL::uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_tt    ledger.treasury_transfers%ROWTYPE;
  v_tx    ledger.bank_feed_transactions%ROWTYPE;
  v_dst   UUID;
  v_cit   UUID;
  v_fee   UUID;
  v_fxd   UUID;
  v_diff  BIGINT;
  v_date  DATE;
  v_je    UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible('SETTLE_TREASURY_TRANSFER', 'treasury.transfers');   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_tt FROM ledger.treasury_transfers WHERE tenant_id = p_tenant_id AND id = p_transfer_id;
  IF v_tt.id IS NULL THEN
    RAISE EXCEPTION 'R3_TT_NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;
  v_tx := ledger._r3_tt_check_line(p_tenant_id, p_dst_feed_tx_id, v_tt.dest_bank_account_id, 'INFLOW',
                                   v_tt.dest_currency_code, v_tt.dest_amount_minor, 'destination');
  v_date := COALESCE(v_tx.booking_date, v_tt.transfer_date);
  v_dst := ledger._r3_tt_side_account(p_tenant_id, v_tt.dest_bank_account_id, v_tt.dest_cashbox_id);
  v_cit := ledger._r3_role_account(p_tenant_id, 'CASH_IN_TRANSIT');
  v_fee := ledger._r3_role_account(p_tenant_id, 'BANK_FEE_EXPENSE');
  v_fxd := ledger._r3_role_account(p_tenant_id, 'FX_DIFF');
  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[v_date], ARRAY[v_dst, v_cit, v_fee, v_fxd]);
  SELECT * INTO v_tt FROM ledger.treasury_transfers WHERE tenant_id = p_tenant_id AND id = p_transfer_id FOR UPDATE;  -- 35
  IF v_tt.status <> 'IN_TRANSIT' THEN
    RAISE EXCEPTION 'R3_TT_NOT_IN_TRANSIT: transfer is %', v_tt.status USING ERRCODE = '55000';
  END IF;
  IF v_date < (SELECT je.posting_date FROM ledger.journal_entries je WHERE je.tenant_id = p_tenant_id AND je.id = v_tt.leg1_je_id) THEN
    RAISE EXCEPTION 'R3_TT_DEST_BEFORE_SOURCE: the money cannot arrive before it left' USING ERRCODE = '23514';
  END IF;
  IF p_dst_feed_tx_id IS NOT NULL THEN                                                                            -- 35
    INSERT INTO ledger.bank_feed_tx_claims (tenant_id, bank_feed_tx_id, claim_kind, treasury_transfer_id, claimed_signed_minor, claimed_signed_base_agorot)
    VALUES (p_tenant_id, p_dst_feed_tx_id, 'TREASURY_DST', p_transfer_id, v_tt.dest_amount_minor, v_tt.dest_base_agorot);
  END IF;
  -- dest + fee = CIT + fx difference (fx_diff_agorot is generated: dest + fee - source; a gain is a credit)
  v_diff := v_tt.dest_base_agorot + v_tt.transfer_fee_agorot - v_tt.source_base_agorot;
  v_je := ledger._r3_post_je(p_tenant_id, v_actor, 'INTER_BANK_TRANSFER', v_date, 'Treasury transfer leg 2',
            'TREASURY:TRANSFER', 'TT2:' || p_transfer_id,
            jsonb_build_array(
              jsonb_build_object('account_id', v_dst, 'side', 'DEBIT', 'amount', v_tt.dest_base_agorot,
                                 'fx_currency_code', CASE WHEN v_tt.dest_currency_code <> 'ILS' THEN v_tt.dest_currency_code END,
                                 'fx_amount_minor', CASE WHEN v_tt.dest_currency_code <> 'ILS' THEN v_tt.dest_amount_minor END,
                                 'fx_rate_micros', CASE WHEN v_tt.dest_currency_code <> 'ILS'
                                   THEN ledger.round_half_up_div(v_tt.dest_base_agorot::numeric * 1000000, v_tt.dest_amount_minor) END,
                                 'memo', 'destination'),
              jsonb_build_object('account_id', v_fee, 'side', 'DEBIT', 'amount', v_tt.transfer_fee_agorot, 'memo', 'transfer fee'),
              jsonb_build_object('account_id', v_cit, 'side', 'CREDIT', 'amount', v_tt.source_base_agorot, 'memo', 'cash in transit'),
              jsonb_build_object('account_id', v_fxd, 'side', 'CREDIT', 'amount', v_diff, 'memo', 'fx difference')), NULL);
  UPDATE ledger.treasury_transfers SET status = 'SETTLED', leg2_je_id = v_je, revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_transfer_id;
  RETURN v_je;
END;
$function$;

-- start_treasury_transfer: IRREVERSIBLE / treasury.transfers
CREATE OR REPLACE FUNCTION ledger.start_treasury_transfer(p_tenant_id uuid, p_transfer_id uuid, p_src_feed_tx_id uuid DEFAULT NULL::uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_tt    ledger.treasury_transfers%ROWTYPE;
  v_tx    ledger.bank_feed_transactions%ROWTYPE;
  v_src   UUID;
  v_cit   UUID;
  v_date  DATE;
  v_je    UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible('START_TREASURY_TRANSFER', 'treasury.transfers');   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_tt FROM ledger.treasury_transfers WHERE tenant_id = p_tenant_id AND id = p_transfer_id;
  IF v_tt.id IS NULL THEN
    RAISE EXCEPTION 'R3_TT_NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;
  IF v_tt.transfer_kind <> 'FX_CONVERSION' AND v_tt.transfer_fee_agorot <> 0 THEN
    RAISE EXCEPTION 'R3_TT_FEE_SAME_CCY: a same-currency transfer moves the full amount; book the bank fee as its own BANK_FEE line'
      USING ERRCODE = '23514';
  END IF;
  v_tx := ledger._r3_tt_check_line(p_tenant_id, p_src_feed_tx_id, v_tt.source_bank_account_id, 'OUTFLOW',
                                   v_tt.source_currency_code, v_tt.source_amount_minor, 'source');
  v_date := COALESCE(v_tx.booking_date, v_tt.transfer_date);
  v_src := ledger._r3_tt_side_account(p_tenant_id, v_tt.source_bank_account_id, v_tt.source_cashbox_id);
  v_cit := ledger._r3_role_account(p_tenant_id, 'CASH_IN_TRANSIT');
  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[v_date], ARRAY[v_src, v_cit]);
  PERFORM ledger.l6a_money_gate(p_tenant_id, ARRAY[v_actor, v_tt.created_by]);  -- L6 lane A money gate (#9)
  SELECT * INTO v_tt FROM ledger.treasury_transfers WHERE tenant_id = p_tenant_id AND id = p_transfer_id FOR UPDATE;  -- 35
  IF v_tt.status <> 'INITIATED' THEN
    RAISE EXCEPTION 'R3_TT_NOT_INITIATED: transfer is %', v_tt.status USING ERRCODE = '55000';
  END IF;
  IF p_src_feed_tx_id IS NOT NULL THEN                                                                            -- 35
    INSERT INTO ledger.bank_feed_tx_claims (tenant_id, bank_feed_tx_id, claim_kind, treasury_transfer_id, claimed_signed_minor, claimed_signed_base_agorot)
    VALUES (p_tenant_id, p_src_feed_tx_id, 'TREASURY_SRC', p_transfer_id, -v_tt.source_amount_minor, -v_tt.source_base_agorot);
  END IF;
  -- leg 1: CASH_IN_TRANSIT takes base agorot only (tg_r3_cit_base_only)
  v_je := ledger._r3_post_je(p_tenant_id, v_actor, 'INTER_BANK_TRANSFER', v_date, 'Treasury transfer leg 1',
            'TREASURY:TRANSFER', 'TT1:' || p_transfer_id,
            jsonb_build_array(
              jsonb_build_object('account_id', v_cit, 'side', 'DEBIT', 'amount', v_tt.source_base_agorot, 'memo', 'cash in transit'),
              jsonb_build_object('account_id', v_src, 'side', 'CREDIT', 'amount', v_tt.source_base_agorot,
                                 'fx_currency_code', CASE WHEN v_tt.source_currency_code <> 'ILS' THEN v_tt.source_currency_code END,
                                 'fx_amount_minor', CASE WHEN v_tt.source_currency_code <> 'ILS' THEN v_tt.source_amount_minor END,
                                 'fx_rate_micros', CASE WHEN v_tt.source_currency_code <> 'ILS'
                                   THEN ledger.round_half_up_div(v_tt.source_base_agorot::numeric * 1000000, v_tt.source_amount_minor) END,
                                 'memo', 'source')), NULL);
  UPDATE ledger.treasury_transfers SET status = 'IN_TRANSIT', leg1_je_id = v_je, revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_transfer_id;
  RETURN v_je;
END;
$function$;

-- submit_masav_debit_run: WRITE / payments.prepare_run
CREATE OR REPLACE FUNCTION ledger.submit_masav_debit_run(p_tenant_id uuid, p_run_id uuid)
 RETURNS smallint
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor  UUID;
  v_run    ledger.masav_debit_runs%ROWTYPE;
  v_n      INTEGER;
  v_sum    BIGINT;
  v_serial SMALLINT;
BEGIN
  PERFORM ledger.l6_guard('payments.prepare_run');   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_run FROM ledger.masav_debit_runs WHERE tenant_id = p_tenant_id AND id = p_run_id FOR UPDATE;  -- 24
  IF NOT FOUND OR v_run.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'R3_DEBIT_RUN_NOT_DRAFT: debit run is %', COALESCE(v_run.status, 'missing') USING ERRCODE = '55000';
  END IF;
  PERFORM 1 FROM ledger.masav_debit_run_items WHERE tenant_id = p_tenant_id AND masav_debit_run_id = p_run_id ORDER BY id FOR UPDATE;
  SELECT count(*), COALESCE(sum(debit_agorot), 0) INTO v_n, v_sum
    FROM ledger.masav_debit_run_items WHERE tenant_id = p_tenant_id AND masav_debit_run_id = p_run_id;
  IF v_n = 0 THEN
    RAISE EXCEPTION 'R3_DEBIT_RUN_EMPTY' USING ERRCODE = '22023';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger.business_calendar WHERE day = v_run.debit_value_date AND is_bank_business_day) THEN
    RAISE EXCEPTION 'R3_MASAV_VALUE_DATE_NOT_BUSINESS_DAY: % is not a bank business day', v_run.debit_value_date USING ERRCODE = '23514';
  END IF;
  -- the Masav serial is server-side: per institution and value date, never the client's number
  PERFORM pg_advisory_xact_lock(hashtextextended('r3_masav_debit_serial:' || p_tenant_id::text || ':' || v_run.masav_institution_code
                                                 || ':' || v_run.debit_value_date::text, 0));
  SELECT COALESCE(max(masav_serial_no), 0) + 1 INTO v_serial FROM ledger.masav_debit_runs
   WHERE tenant_id = p_tenant_id AND masav_institution_code = v_run.masav_institution_code
     AND debit_value_date = v_run.debit_value_date AND status NOT IN ('DRAFT','CANCELLED');
  UPDATE ledger.masav_debit_runs SET status = 'SUBMITTED', item_count = v_n, total_debit_agorot = v_sum,
         masav_serial_no = v_serial, revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_run_id;
  RETURN v_serial;
END;
$function$;

-- submit_payment_run: WRITE / payments.prepare_run
CREATE OR REPLACE FUNCTION ledger.submit_payment_run(p_tenant_id uuid, p_run_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_run   ledger.payment_runs%ROWTYPE;
  v_n     INTEGER;
BEGIN
  PERFORM ledger.l6_guard('payments.prepare_run', NULL, NULL, 'PAYMENT_RUN', NULL, (SELECT CASE WHEN count(DISTINCT i.supplier_id) = 1 THEN (array_agg(i.supplier_id))[1] END FROM ledger.payment_run_items i WHERE i.tenant_id = ledger.current_tenant_id() AND i.payment_run_id = p_run_id));   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_run FROM ledger.payment_runs WHERE tenant_id = p_tenant_id AND id = p_run_id FOR UPDATE;
  IF NOT FOUND OR v_run.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'R3_RUN_NOT_DRAFT' USING ERRCODE = '55000';
  END IF;
  SELECT count(*) INTO v_n FROM ledger.payment_run_items WHERE tenant_id = p_tenant_id AND payment_run_id = p_run_id;
  IF v_n = 0 THEN
    RAISE EXCEPTION 'R3_RUN_EMPTY' USING ERRCODE = '23514';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.payment_run_items i
              WHERE i.tenant_id = p_tenant_id AND i.payment_run_id = p_run_id
                AND ((i.fx_currency_code IS NULL AND v_run.currency_code = 'ILS'
                      AND i.gross_agorot <> (SELECT COALESCE(sum(a.allocated_gross_agorot), 0) FROM ledger.payment_run_item_allocations a
                                              WHERE a.tenant_id = i.tenant_id AND a.payment_run_item_id = i.id))
                  OR (i.fx_currency_code IS NOT NULL
                      AND (i.fx_currency_code <> v_run.currency_code
                           OR i.fx_gross_minor IS DISTINCT FROM (SELECT sum(a.allocated_fx_minor) FROM ledger.payment_run_item_allocations a
                                                                 WHERE a.tenant_id = i.tenant_id AND a.payment_run_item_id = i.id)))
                  OR (i.fx_currency_code IS NULL AND v_run.currency_code <> 'ILS'))) THEN
    RAISE EXCEPTION 'R3_RUN_ITEM_ALLOCATION_MISMATCH: every item gross (FX items: in the run currency) must equal its allocations'
      USING ERRCODE = '23514';
  END IF;
  IF v_run.rail = 'SWIFT_FX' AND v_run.currency_code = 'ILS' THEN
    RAISE EXCEPTION 'R3_RUN_SWIFT_NEEDS_FX: a SWIFT_FX run pays in a foreign currency' USING ERRCODE = '23514';
  END IF;
  PERFORM ledger._r3_wht_cert_gate(p_tenant_id, p_run_id);
  UPDATE ledger.payment_runs r
     SET status = 'PENDING_APPROVAL',
         total_gross_agorot = t.g, total_wht_agorot = t.w, total_net_payable_agorot = t.n,
         approval_mode = CASE WHEN (SELECT solo_owner_mode FROM ledger.tenants WHERE id = p_tenant_id) THEN 'SOLO_OWNER_STEPUP' ELSE 'DUAL' END,
         revision = r.revision + 1
    FROM (SELECT sum(gross_agorot) g, sum(wht_agorot) w, sum(net_payable_agorot) n
            FROM ledger.payment_run_items WHERE tenant_id = p_tenant_id AND payment_run_id = p_run_id) t
   WHERE r.tenant_id = p_tenant_id AND r.id = p_run_id;
END;
$function$;

-- verify_feed_batch_continuity: WRITE / system.worker_jobs
CREATE OR REPLACE FUNCTION ledger.verify_feed_batch_continuity(p_tenant_id uuid, p_batch_id uuid)
 RETURNS text
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_b      ledger.bank_feed_batches%ROWTYPE;
  v_prev   ledger.bank_feed_batches%ROWTYPE;
  v_sum    BIGINT;
  v_ok     BOOLEAN := true;
  v_run    RECORD;
  v_last   BIGINT;
  v_status TEXT;
BEGIN
  PERFORM ledger.l6_guard('system.worker_jobs');   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  SELECT * INTO v_b FROM ledger.bank_feed_batches WHERE tenant_id = p_tenant_id AND id = p_batch_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R3_BATCH_NOT_FOUND' USING ERRCODE = '23503';
  END IF;
  IF v_b.opening_balance_minor IS NULL OR v_b.closing_balance_minor IS NULL THEN
    v_status := 'NOT_APPLICABLE';
  ELSE
    SELECT COALESCE(sum(signed_amount_minor), 0) INTO v_sum FROM ledger.bank_feed_transactions
     WHERE tenant_id = p_tenant_id AND batch_id = p_batch_id AND tx_status = 'BOOKED'
       AND overlap_status <> 'CONFIRMED_DUPLICATE';
    v_ok := v_b.opening_balance_minor + v_sum = v_b.closing_balance_minor;
    IF v_b.prev_batch_id IS NOT NULL THEN
      SELECT * INTO v_prev FROM ledger.bank_feed_batches WHERE tenant_id = p_tenant_id AND id = v_b.prev_batch_id;
      v_ok := v_ok AND v_prev.closing_balance_minor IS NOT DISTINCT FROM v_b.opening_balance_minor
                   AND v_b.period_from <= v_prev.period_to + 1;
    END IF;
    -- PSD2 running balance must chain row by row
    v_last := v_b.opening_balance_minor;
    FOR v_run IN SELECT signed_amount_minor, running_balance_minor FROM ledger.bank_feed_transactions
                  WHERE tenant_id = p_tenant_id AND batch_id = p_batch_id AND tx_status = 'BOOKED'
                    AND running_balance_minor IS NOT NULL
                  ORDER BY booking_date, created_at, id LOOP
      v_last := v_last + v_run.signed_amount_minor;
      IF v_last <> v_run.running_balance_minor THEN
        v_ok := false;
        EXIT;
      END IF;
    END LOOP;
    v_status := CASE WHEN v_ok THEN 'VERIFIED' ELSE 'MISMATCH' END;
  END IF;
  UPDATE ledger.bank_feed_batches SET balance_continuity_status = v_status WHERE tenant_id = p_tenant_id AND id = p_batch_id;
  RETURN v_status;
END;
$function$;

-- void_fx_revaluation: IRREVERSIBLE / fx.revalue
CREATE OR REPLACE FUNCTION ledger.void_fx_revaluation(p_tenant_id uuid, p_run_id uuid, p_token_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_run   ledger.fx_revaluation_runs%ROWTYPE;
  v_fp    ledger.fiscal_periods%ROWTYPE;
  v_rec   UUID;
  v_l1    JSONB;
  v_l2    JSONB;
  v_s1    UUID;
  v_s2    UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible('VOID_FX_REVALUATION', 'fx.revalue');   -- L6 phase 2 (S2): permission guard, first statement
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_run FROM ledger.fx_revaluation_runs WHERE tenant_id = p_tenant_id AND id = p_run_id;
  IF v_run.id IS NULL THEN
    RAISE EXCEPTION 'R3_FX_REVAL_NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;
  SELECT * INTO v_fp FROM ledger.fiscal_periods WHERE tenant_id = p_tenant_id AND id = v_run.fiscal_period_id;
  -- flipped copies of both entries, each on its own date (positive lines, not STORNO)
  SELECT jsonb_agg(jsonb_build_object('account_id', account_id, 'side', CASE side WHEN 'DEBIT' THEN 'CREDIT' ELSE 'DEBIT' END,
           'amount', base_amount_agorot, 'fx_currency_code', fx_currency_code, 'fx_amount_minor', fx_amount_minor, 'memo', 'FX reval void') ORDER BY line_no)
    INTO v_l1 FROM ledger.journal_lines WHERE tenant_id = p_tenant_id AND journal_entry_id = v_run.reval_je_id;
  SELECT jsonb_agg(jsonb_build_object('account_id', account_id, 'side', CASE side WHEN 'DEBIT' THEN 'CREDIT' ELSE 'DEBIT' END,
           'amount', base_amount_agorot, 'fx_currency_code', fx_currency_code, 'fx_amount_minor', fx_amount_minor, 'memo', 'FX reval void') ORDER BY line_no)
    INTO v_l2 FROM ledger.journal_lines WHERE tenant_id = p_tenant_id AND journal_entry_id = v_run.auto_reverse_je_id;
  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[v_run.as_of_date, v_run.auto_reverse_on_date],
    ARRAY(SELECT DISTINCT (e->>'account_id')::uuid FROM jsonb_array_elements(v_l1) e));
  SELECT * INTO v_run FROM ledger.fx_revaluation_runs WHERE tenant_id = p_tenant_id AND id = p_run_id FOR UPDATE;   -- 36
  IF v_run.status <> 'POSTED' THEN
    RAISE EXCEPTION 'R3_FX_REVAL_NOT_POSTED: run is %', v_run.status USING ERRCODE = '55000';
  END IF;
  FOR v_rec IN SELECT id FROM ledger.reconciliations                                                 -- 38
                WHERE tenant_id = p_tenant_id AND origin_kind = 'FX_REVAL' AND origin_id = p_run_id AND status = 'ACTIVE'
                ORDER BY id FOR UPDATE
  LOOP
    PERFORM ledger._r3_cancel_system_recon(p_tenant_id, v_rec, v_actor);
  END LOOP;
  PERFORM ledger._r3_consume_token(p_tenant_id, p_token_id, 'VOID_FX_REVAL', p_run_id, v_actor);  -- 50
  v_s1 := ledger._r3_post_je(p_tenant_id, v_actor, 'FX_REVAL', v_run.as_of_date, 'FX revaluation void ' || v_fp.period_code,
            'TREASURY:FXREVAL', 'FXREVALVOID:' || p_run_id, v_l1, NULL);
  v_s2 := ledger._r3_post_je(p_tenant_id, v_actor, 'FX_REVAL', v_run.auto_reverse_on_date, 'FX reversal void ' || v_fp.period_code,
            'TREASURY:FXREVAL', 'FXREVALREVVOID:' || p_run_id, v_l2, NULL);
  UPDATE ledger.fx_revaluation_runs
     SET status = 'VOIDED_SAME_PERIOD', void_storno_je_id = v_s1, void_auto_reverse_storno_je_id = v_s2,
         void_approval_token_id = p_token_id, revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_run_id;
END;
$function$;
