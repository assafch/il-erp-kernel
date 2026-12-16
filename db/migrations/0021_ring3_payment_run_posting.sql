-- ============================================================================
-- 0021 — Ring 3: payment-run posting (weakness a) — #25 #26 #27 #28 #29
-- ============================================================================
-- dispatch_payment_run() now does what a payment really does in the books:
--   * one CASH_DISBURSEMENT entry per item (idempotent per item):
--       DR supplier AP  (sum of the item's 700 allocations, base)
--       DR/CR FX_DIFF   (SWIFT_FX only: payment-rate gross minus the 700 base)
--       DR WHT_GROSS_UP_EXPENSE (GROSS_UP basis only)
--       CR WHT_PAYABLE  (payer-withheld tax)
--       CR clearing     MASAV_CLEARING (Masav / domestic wire / PISP),
--                       POSTDATED_CHECKS_PAYABLE (outgoing check),
--                       the source bank GL with FX amounts (SWIFT_FX)
--   * an INTERNAL system reconciliation (origin PAYMENT_RUN) closing the 700 AP
--     credit line(s) against the item's AP debit -> the 700 is no longer open
--   * one withholding_tax_ledger row per item (uq_wht_run_item); payer rows feed
--     Form 102, section-170 rows (code 08, bank withheld) do not
--   * the Form 102 month row is created-if-missing and locked FOR UPDATE BEFORE any
--     WHT row is written, so a concurrent lock_form102_filing() serialises (#27)
-- settle_payment_run()      bank feed OUTFLOW claims the run, DR clearing / CR bank
-- settle_payment_run_item() per outgoing check: DR POSTDATED_CHECKS_PAYABLE / CR bank
-- reject_payment_run_item() CASH_DISBURSEMENT_REVERSAL (positive), cancels the system
--                           reconciliation (700 open again), negative WHT row in the
--                           return month; crossing into a new tax year after the
--                           original month was locked needs REVERSE_WHT_CROSS_YEAR
-- Lock order: _r3_prelock (ranks 1-5) -> payment_runs (24) -> items -> form102 (29)
--             -> recons (38) -> tokens (50) -> JEs/lines (51/52) -> counters (53)
-- ============================================================================

-- §1. submit: an FX item is matched in its own currency (the 700 base is at the invoice rate)
CREATE OR REPLACE FUNCTION ledger.submit_payment_run(p_tenant_id UUID, p_run_id UUID)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  v_run   ledger.payment_runs%ROWTYPE;
  v_n     INTEGER;
BEGIN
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
$$;

-- §2. the GL account a rail credits at dispatch
CREATE FUNCTION ledger._r3_rail_credit_account(p_tenant_id UUID, p_run_id UUID)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_run ledger.payment_runs%ROWTYPE;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  SELECT * INTO v_run FROM ledger.payment_runs WHERE tenant_id = p_tenant_id AND id = p_run_id;
  RETURN CASE v_run.rail
    WHEN 'OUTGOING_CHECK' THEN ledger._r3_role_account(p_tenant_id, 'POSTDATED_CHECKS_PAYABLE')
    WHEN 'SWIFT_FX' THEN (SELECT b.gl_account_id FROM ledger.bank_accounts b
                           WHERE b.tenant_id = p_tenant_id AND b.id = v_run.source_bank_account_id)
    ELSE ledger._r3_role_account(p_tenant_id, 'MASAV_CLEARING') END;
END;
$$;

-- the date the WHT is due for an item (outgoing check: the check's due date)
CREATE FUNCTION ledger._r3_item_wht_date(p_tenant_id UUID, p_item_id UUID)
RETURNS DATE
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_d DATE;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  SELECT COALESCE(c.due_date, r.payment_date) INTO v_d
    FROM ledger.payment_run_items i
    JOIN ledger.payment_runs r ON r.tenant_id = i.tenant_id AND r.id = i.payment_run_id
    LEFT JOIN ledger.checks c ON c.tenant_id = i.tenant_id AND c.id = i.outgoing_check_id
   WHERE i.tenant_id = p_tenant_id AND i.id = p_item_id;
  RETURN v_d;
END;
$$;

-- create-if-missing + lock a Form 102 month (rank 29); refuses a LOCKED month
CREATE FUNCTION ledger._r3_lock_form102_month(p_tenant_id UUID, p_date DATE)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_status TEXT;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  INSERT INTO ledger.form102_filings (tenant_id, filing_kind, tax_year, tax_month, status)
  VALUES (p_tenant_id, 'SUPPLIER_WHT', extract(year FROM p_date)::smallint, extract(month FROM p_date)::smallint, 'OPEN')
  ON CONFLICT (tenant_id, filing_kind, tax_year, tax_month) DO NOTHING;
  SELECT status INTO v_status FROM ledger.form102_filings
   WHERE tenant_id = p_tenant_id AND filing_kind = 'SUPPLIER_WHT'
     AND tax_year = extract(year FROM p_date)::smallint AND tax_month = extract(month FROM p_date)::smallint
   FOR UPDATE;
  IF v_status = 'LOCKED' THEN
    RAISE EXCEPTION 'FORM102_MONTH_LOCKED: Form 102 %/% is locked; no withholding can be added to it',
      extract(month FROM p_date)::int, extract(year FROM p_date)::int USING ERRCODE = '23514';
  END IF;
END;
$$;

-- §3. dispatch
CREATE OR REPLACE FUNCTION ledger.dispatch_payment_run(p_tenant_id UUID, p_run_id UUID)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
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
$$;

-- §4. settlement of a whole run by one bank OUTFLOW (Masav file / domestic wire / PISP / SWIFT)
CREATE FUNCTION ledger.settle_payment_run(p_tenant_id UUID, p_run_id UUID, p_feed_tx_id UUID)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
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
$$;

-- §5. per-check settlement (#29)
CREATE FUNCTION ledger.settle_payment_run_item(p_tenant_id UUID, p_item_id UUID, p_feed_tx_id UUID)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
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
$$;

-- §6. single-item rejection (#28, #43): the bank sends one payment back
CREATE FUNCTION ledger._r3_reject_payment_item(
  p_tenant_id UUID, p_item_id UUID, p_return_date DATE, p_reason TEXT, p_cross_year_token UUID, p_actor UUID, p_return_feed_tx_id UUID)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_item   ledger.payment_run_items%ROWTYPE;
  v_run    ledger.payment_runs%ROWTYPE;
  v_ap     UUID;
  v_wht_a  UUID;
  v_fx_a   UUID;
  v_gu_a   UUID;
  v_cr     UUID;
  v_bank   UUID;
  v_alloc  BIGINT;
  v_orig   ledger.withholding_tax_ledger%ROWTYPE;
  v_olock  TEXT;
  v_xtok   UUID;
  v_je     UUID;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  SELECT * INTO v_item FROM ledger.payment_run_items WHERE tenant_id = p_tenant_id AND id = p_item_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R3_ITEM_NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;
  SELECT * INTO v_run FROM ledger.payment_runs WHERE tenant_id = p_tenant_id AND id = v_item.payment_run_id;
  SELECT gl_account_id INTO v_ap FROM ledger.suppliers WHERE tenant_id = p_tenant_id AND id = v_item.supplier_id;
  SELECT gl_account_id INTO v_bank FROM ledger.bank_accounts WHERE tenant_id = p_tenant_id AND id = v_run.source_bank_account_id;
  v_wht_a := ledger._r3_role_account(p_tenant_id, 'WHT_PAYABLE');
  SELECT id INTO v_fx_a FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND system_role = 'FX_DIFF' AND is_active;
  SELECT id INTO v_gu_a FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND system_role = 'WHT_GROSS_UP_EXPENSE' AND is_active;
  v_cr := ledger._r3_rail_credit_account(p_tenant_id, v_run.id);
  PERFORM ledger._r3_prelock(p_tenant_id, p_actor, ARRAY[p_return_date], ARRAY[v_ap, v_wht_a, v_fx_a, v_gu_a, v_cr, v_bank]);
  SELECT * INTO v_run FROM ledger.payment_runs WHERE tenant_id = p_tenant_id AND id = v_item.payment_run_id FOR UPDATE;   -- 24
  SELECT * INTO v_item FROM ledger.payment_run_items WHERE tenant_id = p_tenant_id AND id = p_item_id FOR UPDATE;
  IF v_item.item_status NOT IN ('DISPATCHED','SETTLED') THEN
    RAISE EXCEPTION 'R3_ITEM_NOT_REJECTABLE: item % is %', v_item.item_seq, v_item.item_status USING ERRCODE = '55000';
  END IF;
  PERFORM 1 FROM ledger.documents d                                                                               -- 26
   WHERE d.tenant_id = p_tenant_id
     AND d.id IN (SELECT a.supplier_document_id FROM ledger.payment_run_item_allocations a
                   WHERE a.tenant_id = p_tenant_id AND a.payment_run_item_id = p_item_id)
   ORDER BY d.id FOR UPDATE;
  IF p_reason IS NULL OR btrim(p_reason) = '' THEN
    RAISE EXCEPTION 'R3_REJECT_REASON_REQUIRED' USING ERRCODE = '22023';
  END IF;
  SELECT * INTO v_orig FROM ledger.withholding_tax_ledger
   WHERE tenant_id = p_tenant_id AND source_payment_run_item_id = p_item_id AND reverses_ledger_id IS NULL;
  IF v_orig.id IS NOT NULL THEN
    PERFORM ledger._r3_lock_form102_month(p_tenant_id, p_return_date);                                           -- 29
    IF extract(year FROM v_orig.payment_date) <> extract(year FROM p_return_date) THEN
      SELECT status INTO v_olock FROM ledger.form102_filings
       WHERE tenant_id = p_tenant_id AND filing_kind = 'SUPPLIER_WHT' AND tax_year = v_orig.tax_year AND tax_month = v_orig.tax_month;
      IF v_olock = 'LOCKED' THEN
        IF p_cross_year_token IS NULL THEN
          RAISE EXCEPTION 'REVERSE_WHT_CROSS_YEAR_REQUIRED: the withholding of %/% is filed and locked; reversing it in % needs a REVERSE_WHT_CROSS_YEAR token',
            v_orig.tax_month, v_orig.tax_year, extract(year FROM p_return_date)::int USING ERRCODE = '42501';
        END IF;
        v_xtok := p_cross_year_token;
      END IF;
    END IF;
  END IF;
  IF p_return_feed_tx_id IS NOT NULL THEN                                                                         -- 35
    INSERT INTO ledger.bank_feed_tx_claims (tenant_id, bank_feed_tx_id, claim_kind, payment_run_item_id, claimed_signed_minor, claimed_signed_base_agorot)
    VALUES (p_tenant_id, p_return_feed_tx_id, 'PAYMENT_ITEM_RETURN', p_item_id,
            COALESCE(v_item.fx_net_minor, v_item.net_payable_agorot), v_item.net_payable_agorot);
  END IF;
  -- 700 back to open: business cancel of the system reconciliation (weakness b) — rank 38
  PERFORM ledger._r3_cancel_system_recon(p_tenant_id, v_item.internal_recon_id, p_actor);
  IF v_xtok IS NOT NULL THEN
    PERFORM ledger._r3_consume_token(p_tenant_id, v_xtok, 'REVERSE_WHT_CROSS_YEAR', p_item_id, p_actor);          -- 50
  END IF;
  SELECT COALESCE(sum(allocated_gross_agorot), 0) INTO v_alloc FROM ledger.payment_run_item_allocations
   WHERE tenant_id = p_tenant_id AND payment_run_item_id = p_item_id;
  v_je := ledger._r3_post_je(p_tenant_id, p_actor, 'CASH_DISBURSEMENT_REVERSAL', p_return_date,
            'Payment returned: run ' || v_run.run_no || ' item ' || v_item.item_seq, 'TREASURY:PAYMENT_RUN', 'REJECT:' || p_item_id,
            jsonb_build_array(
              CASE WHEN v_run.rail = 'SWIFT_FX' OR v_item.item_status = 'SETTLED' THEN
                jsonb_build_object('account_id', v_bank, 'side', 'DEBIT', 'amount', v_item.net_payable_agorot,
                                   'fx_currency_code', v_item.fx_currency_code, 'fx_amount_minor', v_item.fx_net_minor,
                                   'fx_rate_micros', v_item.fx_rate_micros, 'memo', 'returned to bank')
              ELSE jsonb_build_object('account_id', v_cr, 'side', 'DEBIT', 'amount', v_item.net_payable_agorot, 'memo', 'clearing') END,
              jsonb_build_object('account_id', v_wht_a, 'side', 'DEBIT', 'amount', v_item.wht_agorot, 'memo', 'WHT reversed'),
              jsonb_build_object('account_id', v_gu_a, 'side', 'CREDIT',
                                 'amount', CASE WHEN v_item.wht_basis = 'GROSS_UP' THEN v_item.wht_agorot ELSE 0 END, 'memo', 'gross-up reversed'),
              jsonb_build_object('account_id', v_fx_a, 'side', 'CREDIT', 'amount', v_item.gross_agorot - v_alloc, 'memo', 'FX diff reversed'),
              jsonb_build_object('account_id', v_ap, 'side', 'CREDIT', 'amount', v_alloc, 'memo', '700 open again')), NULL);
  IF v_orig.id IS NOT NULL THEN
    INSERT INTO ledger.withholding_tax_ledger (tenant_id, supplier_id, payment_date, deduction_type_code, system1000_section_no,
      net_payment_ex_vat_agorot, vat_paid_to_supplier_agorot, expense_reimbursement_agorot, gross_payment_inc_vat_agorot,
      tax_withheld_agorot, bank_withheld_tax_agorot, surtax_all_sources_agorot, surtax_capital_agorot, vat_reg6a_agorot,
      withholding_rate_pct_applied, cert_id_snapshot, cross_year_reversal_token_id, journal_entry_id, check_id,
      source_payment_run_item_id, reverses_ledger_id, created_by)
    VALUES (p_tenant_id, v_orig.supplier_id, p_return_date, v_orig.deduction_type_code, v_orig.system1000_section_no,
      -v_orig.net_payment_ex_vat_agorot, -v_orig.vat_paid_to_supplier_agorot, -v_orig.expense_reimbursement_agorot,
      -v_orig.gross_payment_inc_vat_agorot, -v_orig.tax_withheld_agorot, -v_orig.bank_withheld_tax_agorot,
      -v_orig.surtax_all_sources_agorot, -v_orig.surtax_capital_agorot, -v_orig.vat_reg6a_agorot,
      v_orig.withholding_rate_pct_applied, v_orig.cert_id_snapshot, v_xtok, v_je, v_orig.check_id, p_item_id, v_orig.id, p_actor);
  END IF;
  UPDATE ledger.payment_run_items SET item_status = 'BANK_REJECTED', rejection_reason = left(p_reason, 200), rejection_reversal_je_id = v_je
   WHERE tenant_id = p_tenant_id AND id = p_item_id;
  UPDATE ledger.payment_runs
     SET status = CASE WHEN NOT EXISTS (SELECT 1 FROM ledger.payment_run_items
                                         WHERE tenant_id = p_tenant_id AND payment_run_id = v_run.id AND item_status <> 'BANK_REJECTED')
                       THEN 'FULLY_REJECTED' ELSE 'PARTIALLY_REJECTED' END,
         revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = v_run.id;
  RETURN v_je;
END;
$$;

CREATE FUNCTION ledger.reject_payment_run_item(
  p_tenant_id UUID, p_item_id UUID, p_return_date DATE, p_reason TEXT, p_cross_year_token UUID DEFAULT NULL, p_return_feed_tx_id UUID DEFAULT NULL)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  RETURN ledger._r3_reject_payment_item(p_tenant_id, p_item_id, p_return_date, p_reason, p_cross_year_token, v_actor, p_return_feed_tx_id);
END;
$$;

-- ============================================================================
-- §Z. ownership, PUBLIC revoke, grants
-- ============================================================================
DO $$
DECLARE f RECORD;
BEGIN
  FOR f IN SELECT p.oid::regprocedure AS sig FROM pg_proc p
            WHERE p.pronamespace = 'ledger'::regnamespace
              AND p.proname IN ('submit_payment_run','dispatch_payment_run','_r3_rail_credit_account','_r3_item_wht_date',
                                '_r3_lock_form102_month','settle_payment_run','settle_payment_run_item',
                                '_r3_reject_payment_item','reject_payment_run_item')
  LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f.sig);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f.sig);
  END LOOP;
END
$$;
GRANT EXECUTE ON FUNCTION
  ledger._r3_rail_credit_account(UUID, UUID), ledger._r3_item_wht_date(UUID, UUID), ledger._r3_lock_form102_month(UUID, DATE),
  ledger._r3_reject_payment_item(UUID, UUID, DATE, TEXT, UUID, UUID, UUID)
TO il_erp_guard;
GRANT EXECUTE ON FUNCTION
  ledger.submit_payment_run(UUID, UUID), ledger.dispatch_payment_run(UUID, UUID),
  ledger.settle_payment_run(UUID, UUID, UUID), ledger.settle_payment_run_item(UUID, UUID, UUID),
  ledger.reject_payment_run_item(UUID, UUID, DATE, TEXT, UUID, UUID)
TO il_erp_tier3_post, il_erp_guard;
