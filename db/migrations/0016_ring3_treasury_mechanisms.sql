-- ============================================================================
-- 0016 — Ring 3 treasury mechanisms (torture #13 #15 #16 #17 #22 #23 #24 #25
--        #33 #34 #37 #43 #44). Builds on 0015 (_r3_actor, _r3_consume_token,
--        r3_require_tenant). Pattern: "who may write" gates are SECURITY INVOKER
--        and test current_user = il_erp_guard; validators that must read across
--        RLS are SECURITY DEFINER, filter by NEW.tenant_id and never read
--        current_user. Business functions are SECURITY DEFINER, owned by
--        il_erp_guard, and start with r3_require_tenant().
-- Not built here (stay fail-closed, see report): disbursement/settlement JEs,
-- WHT ledger + form 102 lock order (#26–#28), FX revaluation (#30), VAT/tax
-- advances (#31/#32), card cycles (#14), check maturity (#18/#19).
-- ============================================================================
RESET ROLE;

-- ============================================================================
-- §1. PISP state machine (#44) — spec §5.4 matrix, enforced BEFORE UPDATE
-- ============================================================================
CREATE FUNCTION ledger.tg_pisp_initiations_state_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_rej BOOLEAN;
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.lifecycle_status <> 'RECEIVED' THEN
      RAISE EXCEPTION 'PISP_INVALID_STATE_TRANSITION: a new initiation starts in RECEIVED' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
  END IF;
  IF OLD.lifecycle_status IN ('EXECUTED','REJECTED','EXPIRED') THEN
    RAISE EXCEPTION 'PISP_TERMINAL_STATE_IMMUTABLE: initiation % is %', OLD.id, OLD.lifecycle_status USING ERRCODE = '42501';
  END IF;
  IF (NEW.tenant_id, NEW.connection_id, NEW.payment_run_id, NEW.x_request_id, NEW.idempotency_key, NEW.mtls_qwac_thumbprint, NEW.initiated_at)
     IS DISTINCT FROM (OLD.tenant_id, OLD.connection_id, OLD.payment_run_id, OLD.x_request_id, OLD.idempotency_key, OLD.mtls_qwac_thumbprint, OLD.initiated_at) THEN
    RAISE EXCEPTION 'PISP_IDENTITY_IMMUTABLE: request identity fields are write-once' USING ERRCODE = '42501';
  END IF;
  IF NEW.lifecycle_status = OLD.lifecycle_status THEN
    RETURN NEW;
  END IF;
  v_rej := NEW.transaction_status IN ('RJCT','CANC') OR NEW.sca_status = 'FAILED';
  IF NOT (
       (OLD.lifecycle_status = 'RECEIVED' AND (
          NEW.lifecycle_status = 'SCA_REQUIRED'
       OR (NEW.lifecycle_status = 'AUTHORIZED' AND NEW.sca_status = 'EXEMPTED')
       OR (NEW.lifecycle_status = 'REJECTED' AND v_rej)
       OR NEW.lifecycle_status = 'EXPIRED'))
    OR (OLD.lifecycle_status = 'SCA_REQUIRED' AND (
          (NEW.lifecycle_status = 'AUTHORIZED' AND NEW.sca_status IN ('FINALISED','EXEMPTED'))
       OR (NEW.lifecycle_status = 'REJECTED' AND v_rej)
       OR NEW.lifecycle_status = 'EXPIRED'))
    OR (OLD.lifecycle_status = 'AUTHORIZED' AND (
          (NEW.lifecycle_status = 'EXECUTED' AND NEW.transaction_status IN ('ACCP','ACSC','ACSP','ACTC','ACWC'))
       OR (NEW.lifecycle_status = 'REJECTED' AND v_rej)))
  ) THEN
    RAISE EXCEPTION 'PISP_INVALID_STATE_TRANSITION: % -> % (sca=%, tx=%)', OLD.lifecycle_status, NEW.lifecycle_status,
      NEW.sca_status, NEW.transaction_status USING ERRCODE = '23514';
  END IF;
  NEW.updated_at := now();
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_pisp_initiations_state_guard
  BEFORE INSERT OR UPDATE ON ledger.open_banking_pisp_initiations
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_pisp_initiations_state_guard();
ALTER TABLE ledger.open_banking_pisp_initiations ENABLE ALWAYS TRIGGER trg_pisp_initiations_state_guard;

-- ============================================================================
-- §2. "שוטף + X" due dates (#33, R3-ADJ-20)
--   SHOTEF:                  last day of (base month + X div 30) + (X mod 30) days
--   EOM_PLUS_CALENDAR_DAYS:  last day of base month + X calendar days
--   NET:                     base + X days
-- ============================================================================
CREATE FUNCTION ledger.compute_il_due_date(p_base DATE, p_days INTEGER, p_mode TEXT DEFAULT 'SHOTEF')
RETURNS DATE
LANGUAGE plpgsql IMMUTABLE STRICT
SET search_path = pg_catalog
AS $$
BEGIN
  IF p_days < 0 THEN
    RAISE EXCEPTION 'R3_DUE_DATE_NEGATIVE_DAYS' USING ERRCODE = '22023';
  END IF;
  RETURN CASE p_mode
    WHEN 'SHOTEF' THEN (date_trunc('month', p_base) + make_interval(months => p_days / 30 + 1))::date - 1 + (p_days % 30)
    WHEN 'EOM_PLUS_CALENDAR_DAYS' THEN (date_trunc('month', p_base) + interval '1 month')::date - 1 + p_days
    WHEN 'NET' THEN p_base + p_days
  END;
END;
$$;

-- ============================================================================
-- §3. Cashbox counts (#34): expected values come from the GL, never the client;
--     verifier is server-stamped and must differ from the counter (DUAL).
-- ============================================================================
CREATE FUNCTION ledger.tg_r3_cashbox_count()
RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_box  ledger.cashboxes%ROWTYPE;
  v_base BIGINT;
  v_fx   BIGINT;
  v_solo BOOLEAN;
BEGIN
  IF TG_OP = 'UPDATE' AND OLD.status = 'APPROVED' THEN
    RAISE EXCEPTION 'R3_CASHBOX_COUNT_FINAL: approved count % is immutable', OLD.id USING ERRCODE = '42501';
  END IF;
  SELECT * INTO v_box FROM ledger.cashboxes WHERE tenant_id = NEW.tenant_id AND id = NEW.cashbox_id;
  IF NEW.currency_code IS DISTINCT FROM v_box.currency_code THEN
    RAISE EXCEPTION 'R3_CASHBOX_CURRENCY_MISMATCH: cashbox is %', v_box.currency_code USING ERRCODE = '23514';
  END IF;
  SELECT COALESCE(sum(CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END), 0),
         COALESCE(sum(CASE jl.side WHEN 'DEBIT' THEN jl.fx_amount_minor ELSE -jl.fx_amount_minor END)
                  FILTER (WHERE jl.fx_currency_code = v_box.currency_code), 0)
    INTO v_base, v_fx
    FROM ledger.journal_lines jl
    JOIN ledger.journal_entries je ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
   WHERE jl.tenant_id = NEW.tenant_id AND jl.account_id = v_box.cash_gl_account_id
     AND je.status = 'POSTED' AND je.posting_date <= NEW.count_date;
  NEW.expected_balance_agorot := v_base;
  NEW.expected_minor := CASE WHEN v_box.currency_code = 'ILS' THEN v_base ELSE v_fx END;
  -- variance_agorot is a STORED generated column (counted - expected); never assigned here
  IF TG_OP = 'INSERT' THEN
    IF NEW.status <> 'DRAFT' OR NEW.verified_by IS NOT NULL OR NEW.approved_at IS NOT NULL THEN
      RAISE EXCEPTION 'R3_CASHBOX_APPROVAL_SERVER_SIDE: counts start as DRAFT' USING ERRCODE = '42501';
    END IF;
  ELSIF NEW.status = 'APPROVED' THEN
    NEW.verified_by := ledger._r3_actor(NEW.tenant_id);
    SELECT solo_owner_mode INTO v_solo FROM ledger.tenants WHERE id = NEW.tenant_id;
    IF NOT v_solo AND NEW.verified_by = OLD.counted_by THEN
      RAISE EXCEPTION 'R3_SELF_APPROVAL: the counter cannot verify its own cash count' USING ERRCODE = '42501';
    END IF;
    NEW.approved_at := now();
  ELSIF NEW.verified_by IS DISTINCT FROM OLD.verified_by OR NEW.approved_at IS DISTINCT FROM OLD.approved_at THEN
    RAISE EXCEPTION 'R3_CASHBOX_APPROVAL_SERVER_SIDE' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r3_cashbox_count
  BEFORE INSERT OR UPDATE ON ledger.cashbox_counts
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_cashbox_count();
ALTER TABLE ledger.cashbox_counts ENABLE ALWAYS TRIGGER trg_r3_cashbox_count;

-- ============================================================================
-- §4. Cashflow category tree (#37): serialized per tenant, no cycles, a child
--     follows its parent's direction, and a parent's direction is frozen.
-- ============================================================================
CREATE FUNCTION ledger.tg_r3_cashflow_category()
RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_cur  UUID;
  v_dir  TEXT;
  v_hops INTEGER := 0;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtextextended('r3_cfcat:' || NEW.tenant_id::text, 0));
  IF TG_OP = 'UPDATE' AND NEW.direction IS DISTINCT FROM OLD.direction
     AND EXISTS (SELECT 1 FROM ledger.cashflow_categories WHERE tenant_id = NEW.tenant_id AND parent_id = NEW.id) THEN
    RAISE EXCEPTION 'R3_CATEGORY_DIRECTION_LOCKED: category % has children', NEW.id USING ERRCODE = '23514';
  END IF;
  IF NEW.parent_id IS NOT NULL THEN
    SELECT direction INTO v_dir FROM ledger.cashflow_categories WHERE tenant_id = NEW.tenant_id AND id = NEW.parent_id;
    IF v_dir IS DISTINCT FROM NEW.direction THEN
      RAISE EXCEPTION 'R3_CATEGORY_DIRECTION_MISMATCH: child % vs parent %', NEW.direction, v_dir USING ERRCODE = '23514';
    END IF;
    v_cur := NEW.parent_id;
    WHILE v_cur IS NOT NULL LOOP
      IF v_cur = NEW.id OR v_hops > 64 THEN
        RAISE EXCEPTION 'R3_CATEGORY_CYCLE: parent chain of % loops', NEW.id USING ERRCODE = '23514';
      END IF;
      SELECT parent_id INTO v_cur FROM ledger.cashflow_categories WHERE tenant_id = NEW.tenant_id AND id = v_cur;
      v_hops := v_hops + 1;
    END LOOP;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r3_cashflow_category
  BEFORE INSERT OR UPDATE ON ledger.cashflow_categories
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_cashflow_category();
ALTER TABLE ledger.cashflow_categories ENABLE ALWAYS TRIGGER trg_r3_cashflow_category;

-- ============================================================================
-- §5. Recon rules (#13): created PENDING, activated only by approve_recon_rule()
--     with a token from someone other than the creator; ACTIVE rules are frozen.
--     VAT facts can never come from a treasury/feed journal entry.
-- ============================================================================
CREATE FUNCTION ledger.tg_r3_recon_rules_gate()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF current_user = 'il_erp_guard' THEN
    RETURN NEW;
  END IF;
  IF TG_OP = 'INSERT' THEN
    IF NEW.status <> 'PENDING_APPROVAL' OR NEW.approved_by IS NOT NULL OR NEW.approval_token_id IS NOT NULL OR NEW.approved_at IS NOT NULL THEN
      RAISE EXCEPTION 'R3_RECON_RULE_APPROVAL_SERVER_SIDE: rules start PENDING_APPROVAL' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  IF (NEW.approved_by, NEW.approval_token_id, NEW.approved_at, NEW.created_by)
     IS DISTINCT FROM (OLD.approved_by, OLD.approval_token_id, OLD.approved_at, OLD.created_by)
     OR (NEW.status = 'ACTIVE' AND OLD.status <> 'ACTIVE') THEN
    RAISE EXCEPTION 'R3_RECON_RULE_APPROVAL_SERVER_SIDE: use approve_recon_rule()' USING ERRCODE = '42501';
  END IF;
  IF OLD.status = 'ACTIVE' AND NEW.status = 'ACTIVE' THEN
    RAISE EXCEPTION 'R3_RECON_RULE_ACTIVE_IMMUTABLE: disable the rule and submit a new one' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r3_recon_rules_gate
  BEFORE INSERT OR UPDATE ON ledger.recon_rules
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_recon_rules_gate();
ALTER TABLE ledger.recon_rules ENABLE ALWAYS TRIGGER trg_r3_recon_rules_gate;

CREATE FUNCTION ledger.approve_recon_rule(p_tenant_id UUID, p_rule_id UUID, p_token_id UUID)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor    UUID;
  v_rule     ledger.recon_rules%ROWTYPE;
  v_approver UUID;
  v_solo     BOOLEAN;
BEGIN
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
$$;

CREATE FUNCTION ledger.tg_r3_vat_fact_not_from_treasury()
RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM ledger.journal_entries je
              WHERE je.tenant_id = NEW.tenant_id AND je.id = NEW.journal_entry_id
                AND (je.source_system LIKE 'TREASURY:%'
                     OR je.entry_mode IN ('BANK_FEE_INTEREST','INTER_BANK_TRANSFER','CHECK_MATURITY','FX_REVAL'))) THEN
    RAISE EXCEPTION 'R3_VAT_FACT_FROM_FEED_BLOCKED: input VAT is recognised only from a FINALIZED supplier document, never from a bank-feed/treasury entry'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r3_vat_fact_not_from_treasury
  BEFORE INSERT OR UPDATE ON ledger.journal_vat_facts
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_vat_fact_not_from_treasury();
ALTER TABLE ledger.journal_vat_facts ENABLE ALWAYS TRIGGER trg_r3_vat_fact_not_from_treasury;

-- ============================================================================
-- §6. Treasury transfers (#16): lifecycle is server-side (settle/cancel
--     functions are not built yet, so non-guard writes stay INITIATED = fail
--     closed); CASH_IN_TRANSIT carries base agorot only, never FX.
-- ============================================================================
CREATE FUNCTION ledger.tg_r3_treasury_transfer_gate()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF current_user = 'il_erp_guard' THEN
    RETURN NEW;
  END IF;
  IF TG_OP = 'INSERT' THEN
    IF NEW.status <> 'INITIATED' OR num_nonnulls(NEW.leg1_je_id, NEW.leg1_reversal_je_id, NEW.leg2_je_id, NEW.approval_token_id) > 0 THEN
      RAISE EXCEPTION 'R3_TT_SERVER_SIDE: transfers start INITIATED without journal links' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  IF OLD.status <> 'INITIATED' OR NEW.status <> OLD.status
     OR (NEW.leg1_je_id, NEW.leg1_reversal_je_id, NEW.leg2_je_id, NEW.approval_token_id)
        IS DISTINCT FROM (OLD.leg1_je_id, OLD.leg1_reversal_je_id, OLD.leg2_je_id, OLD.approval_token_id) THEN
    RAISE EXCEPTION 'R3_TT_SERVER_SIDE: transfer lifecycle and journal links are set by the treasury functions only' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r3_treasury_transfer_gate
  BEFORE INSERT OR UPDATE ON ledger.treasury_transfers
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_treasury_transfer_gate();
ALTER TABLE ledger.treasury_transfers ENABLE ALWAYS TRIGGER trg_r3_treasury_transfer_gate;

CREATE FUNCTION ledger.tg_r3_cit_base_only()
RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF (NEW.fx_amount_minor IS NOT NULL OR (NEW.fx_currency_code IS NOT NULL AND NEW.fx_currency_code <> 'ILS'))
     AND EXISTS (SELECT 1 FROM ledger.gl_accounts g
                  WHERE g.tenant_id = NEW.tenant_id AND g.id = NEW.account_id AND g.system_role = 'CASH_IN_TRANSIT') THEN
    RAISE EXCEPTION 'R3_CIT_BASE_ONLY: CASH_IN_TRANSIT lines carry base agorot only (no FX amount)' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r3_cit_base_only
  BEFORE INSERT OR UPDATE ON ledger.journal_lines
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_cit_base_only();
ALTER TABLE ledger.journal_lines ENABLE ALWAYS TRIGGER trg_r3_cit_base_only;

-- ============================================================================
-- §7. Acquirer settlement batches (#15): a fee needs the acquirer's fee
--     supplier; the fee document must be that supplier's 700; a batch with a
--     fee reaches RECONCILED only once the fee 700 is FINALIZED (VAT source).
-- ============================================================================
CREATE FUNCTION ledger.tg_r3_acquirer_batch()
RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_fee_supplier UUID;
  v_doc_type     TEXT;
  v_doc_supplier UUID;
  v_doc_status   TEXT;
BEGIN
  SELECT fee_supplier_id INTO v_fee_supplier FROM ledger.card_acquirers
   WHERE tenant_id = NEW.tenant_id AND id = NEW.card_acquirer_id;
  IF NEW.acquirer_fee_deducted_agorot > 0 AND v_fee_supplier IS NULL THEN
    RAISE EXCEPTION 'R3_ACQ_FEE_SUPPLIER_REQUIRED: acquirer % has no fee_supplier_id', NEW.card_acquirer_id USING ERRCODE = '23514';
  END IF;
  IF NEW.fee_invoice_document_id IS NOT NULL THEN
    SELECT doc_type, supplier_id, status INTO v_doc_type, v_doc_supplier, v_doc_status FROM ledger.documents
     WHERE tenant_id = NEW.tenant_id AND id = NEW.fee_invoice_document_id;
    IF v_doc_type IS DISTINCT FROM '700' OR v_doc_supplier IS DISTINCT FROM v_fee_supplier THEN
      RAISE EXCEPTION 'R3_ACQ_FEE_DOC_MISMATCH: fee document must be a 700 of the acquirer fee supplier' USING ERRCODE = '23514';
    END IF;
  END IF;
  IF NEW.status = 'RECONCILED' AND NEW.acquirer_fee_deducted_agorot > 0
     AND (NEW.fee_invoice_document_id IS NULL OR v_doc_status IS DISTINCT FROM 'FINALIZED') THEN
    RAISE EXCEPTION 'R3_ACQ_FEE_VAT_NOT_FINAL: fee VAT is recognised only from a FINALIZED 700' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r3_acquirer_batch
  BEFORE INSERT OR UPDATE ON ledger.acquirer_settlement_batches
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_acquirer_batch();
ALTER TABLE ledger.acquirer_settlement_batches ENABLE ALWAYS TRIGGER trg_r3_acquirer_batch;

-- ============================================================================
-- §8. Payment runs (#21 #22 #23 #25)
-- ============================================================================
-- 8a. run header: lifecycle, approval and totals are server-side
CREATE FUNCTION ledger.tg_r3_payment_runs_gate()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF current_user = 'il_erp_guard' THEN
    RETURN NEW;
  END IF;
  IF TG_OP = 'INSERT' THEN
    IF NEW.status <> 'DRAFT' OR num_nonnulls(NEW.run_no, NEW.approved_by, NEW.approval_token_id, NEW.dispatch_approval_token_id,
         NEW.approved_at, NEW.approved_payload_sha256, NEW.dispatched_at, NEW.disbursement_je_id, NEW.settlement_je_id) > 0 THEN
      RAISE EXCEPTION 'R3_RUN_STATUS_SERVER_SIDE: runs start as DRAFT' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  IF OLD.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'R3_RUN_FROZEN: run % is %', OLD.id, OLD.status USING ERRCODE = '42501';
  END IF;
  IF (NEW.status, NEW.run_no, NEW.approved_by, NEW.approval_token_id, NEW.dispatch_approval_token_id, NEW.approved_at,
      NEW.approved_payload_sha256, NEW.dispatched_at, NEW.disbursement_je_id, NEW.settlement_je_id, NEW.approval_mode,
      NEW.total_gross_agorot, NEW.total_wht_agorot, NEW.total_net_payable_agorot)
     IS DISTINCT FROM
     (OLD.status, OLD.run_no, OLD.approved_by, OLD.approval_token_id, OLD.dispatch_approval_token_id, OLD.approved_at,
      OLD.approved_payload_sha256, OLD.dispatched_at, OLD.disbursement_je_id, OLD.settlement_je_id, OLD.approval_mode,
      OLD.total_gross_agorot, OLD.total_wht_agorot, OLD.total_net_payable_agorot) THEN
    RAISE EXCEPTION 'R3_RUN_STATUS_SERVER_SIDE: use submit/approve/dispatch_payment_run()' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r3_payment_runs_gate
  BEFORE INSERT OR UPDATE ON ledger.payment_runs
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_payment_runs_gate();
ALTER TABLE ledger.payment_runs ENABLE ALWAYS TRIGGER trg_r3_payment_runs_gate;

-- 8b. items + allocations freeze once the run leaves DRAFT; bank snapshot is server-stamped
CREATE FUNCTION ledger.tg_r3_payment_items_gate()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_run_id UUID;
  v_status TEXT;
  v_sup    RECORD;
BEGIN
  IF current_user = 'il_erp_guard' THEN
    RETURN COALESCE(NEW, OLD);
  END IF;
  IF TG_TABLE_NAME = 'payment_run_items' THEN
    v_run_id := COALESCE(NEW.payment_run_id, OLD.payment_run_id);
  ELSE
    SELECT i.payment_run_id INTO v_run_id FROM ledger.payment_run_items i
     WHERE i.tenant_id = COALESCE(NEW.tenant_id, OLD.tenant_id) AND i.id = COALESCE(NEW.payment_run_item_id, OLD.payment_run_item_id);
  END IF;
  SELECT status INTO v_status FROM ledger.payment_runs
   WHERE tenant_id = COALESCE(NEW.tenant_id, OLD.tenant_id) AND id = v_run_id;
  IF v_status IS DISTINCT FROM 'DRAFT' THEN
    RAISE EXCEPTION 'R3_RUN_FROZEN: run % is %; items and allocations are frozen', v_run_id, v_status USING ERRCODE = '42501';
  END IF;
  IF TG_TABLE_NAME = 'payment_run_items' AND TG_OP <> 'DELETE' THEN
    IF TG_OP = 'UPDATE' AND NEW.payment_run_id IS DISTINCT FROM OLD.payment_run_id THEN
      RAISE EXCEPTION 'R3_RUN_FROZEN: items cannot move between runs' USING ERRCODE = '42501';
    END IF;
    SELECT bank_code, bank_branch, bank_account, iban, bic_swift INTO v_sup FROM ledger.suppliers
     WHERE tenant_id = NEW.tenant_id AND id = NEW.supplier_id;
    NEW.snapshot_bank_code := v_sup.bank_code;
    NEW.snapshot_bank_branch := v_sup.bank_branch;
    NEW.snapshot_bank_account := v_sup.bank_account;
    NEW.snapshot_iban := v_sup.iban;
    NEW.snapshot_bic_swift := v_sup.bic_swift;
    IF NEW.item_status <> 'INCLUDED' OR NEW.item_settlement_je_id IS NOT NULL OR NEW.rejection_reversal_je_id IS NOT NULL THEN
      RAISE EXCEPTION 'R3_RUN_STATUS_SERVER_SIDE: item status is server-side' USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN COALESCE(NEW, OLD);
END;
$$;
CREATE TRIGGER trg_r3_payment_items_gate
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.payment_run_items
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_payment_items_gate();
CREATE TRIGGER trg_r3_payment_items_gate
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.payment_run_item_allocations
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_payment_items_gate();
ALTER TABLE ledger.payment_run_items ENABLE ALWAYS TRIGGER trg_r3_payment_items_gate;
ALTER TABLE ledger.payment_run_item_allocations ENABLE ALWAYS TRIGGER trg_r3_payment_items_gate;

-- 8c. a 700 can never be over-allocated across runs (two-session race: the
--     second allocator blocks on the document row lock, then sees the first)
CREATE FUNCTION ledger.tg_r3_allocation_open_balance()
RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_doc       RECORD;
  v_item_sup  UUID;
  v_allocated BIGINT;
BEGIN
  IF NEW.allocation_target_kind <> 'SUPPLIER_DOC_700' THEN
    RETURN NEW;
  END IF;
  SELECT supplier_id INTO v_item_sup FROM ledger.payment_run_items WHERE tenant_id = NEW.tenant_id AND id = NEW.payment_run_item_id;
  SELECT id, status, supplier_id, total_inc_vat_agorot INTO v_doc FROM ledger.documents
   WHERE tenant_id = NEW.tenant_id AND id = NEW.supplier_document_id FOR UPDATE;
  IF v_doc.status IS DISTINCT FROM 'FINALIZED' THEN
    RAISE EXCEPTION 'R3_ALLOCATION_DOC_NOT_FINAL: only a FINALIZED 700 can be paid' USING ERRCODE = '23514';
  END IF;
  IF v_doc.supplier_id IS DISTINCT FROM v_item_sup OR NEW.supplier_id IS DISTINCT FROM v_item_sup THEN
    RAISE EXCEPTION 'R3_ALLOCATION_SUPPLIER_MISMATCH: the 700 belongs to another supplier' USING ERRCODE = '23514';
  END IF;
  SELECT COALESCE(sum(a.allocated_gross_agorot), 0) INTO v_allocated
    FROM ledger.payment_run_item_allocations a
    JOIN ledger.payment_run_items i ON i.tenant_id = a.tenant_id AND i.id = a.payment_run_item_id
    JOIN ledger.payment_runs r ON r.tenant_id = i.tenant_id AND r.id = i.payment_run_id
   WHERE a.tenant_id = NEW.tenant_id AND a.supplier_document_id = NEW.supplier_document_id AND a.id <> NEW.id
     AND r.status NOT IN ('CANCELLED','FULLY_REJECTED') AND i.item_status <> 'BANK_REJECTED';
  IF v_allocated + NEW.allocated_gross_agorot > v_doc.total_inc_vat_agorot THEN
    RAISE EXCEPTION 'R3_ALLOCATION_EXCEEDS_OPEN_BALANCE: 700 % open %, requested %', NEW.supplier_document_id,
      v_doc.total_inc_vat_agorot - v_allocated, NEW.allocated_gross_agorot USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r3_z_allocation_open_balance
  BEFORE INSERT OR UPDATE ON ledger.payment_run_item_allocations
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_allocation_open_balance();
ALTER TABLE ledger.payment_run_item_allocations ENABLE ALWAYS TRIGGER trg_r3_z_allocation_open_balance;

-- 8d. payload hash: items, amounts, allocations and the payee bank data
CREATE FUNCTION ledger._r3_run_payload_sha256(p_tenant_id UUID, p_run_id UUID, p_live_bank BOOLEAN)
RETURNS BYTEA
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  RETURN (SELECT digest(convert_to(COALESCE(string_agg(concat_ws('|',
           i.id, i.supplier_id, i.gross_agorot, i.wht_agorot, i.net_payable_agorot, i.wht_rate_pct_applied,
           CASE WHEN p_live_bank THEN s.bank_code    ELSE i.snapshot_bank_code    END,
           CASE WHEN p_live_bank THEN s.bank_branch  ELSE i.snapshot_bank_branch  END,
           CASE WHEN p_live_bank THEN s.bank_account ELSE i.snapshot_bank_account END,
           CASE WHEN p_live_bank THEN s.iban         ELSE i.snapshot_iban         END,
           (SELECT string_agg(a.supplier_document_id::text || ':' || a.allocated_gross_agorot, ',' ORDER BY a.id)
              FROM ledger.payment_run_item_allocations a WHERE a.tenant_id = i.tenant_id AND a.payment_run_item_id = i.id)),
           E'\n' ORDER BY i.item_seq), ''), 'UTF8'), 'sha256')
    FROM ledger.payment_run_items i
    JOIN ledger.suppliers s ON s.tenant_id = i.tenant_id AND s.id = i.supplier_id
   WHERE i.tenant_id = p_tenant_id AND i.payment_run_id = p_run_id);
END;
$$;

-- 8e. WHT certificate gate (#25, REG-12): the applied rate may not be lower than
--     what the supplier's certificates justify on the payment date
CREATE FUNCTION ledger._r3_wht_cert_gate(p_tenant_id UUID, p_run_id UUID)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_run  ledger.payment_runs%ROWTYPE;
  v_item RECORD;
  v_rate SMALLINT;
  v_cert UUID;
  v_basis TEXT;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  SELECT * INTO v_run FROM ledger.payment_runs WHERE tenant_id = p_tenant_id AND id = p_run_id;
  FOR v_item IN SELECT * FROM ledger.payment_run_items
                 WHERE tenant_id = p_tenant_id AND payment_run_id = p_run_id AND wht_withheld_by = 'PAYER' LOOP
    SELECT * INTO v_rate, v_cert, v_basis
      FROM ledger.effective_wht_rate(p_tenant_id, v_item.supplier_id, v_item.wht_system1000_section_no,
                                     v_item.wht_deduction_type_code, v_run.payment_date);
    IF v_item.wht_rate_pct_applied < v_rate THEN
      RAISE EXCEPTION 'SUPPLIER_WHT_CERT_EXPIRED_BLOCK: item % applies %%% but only %%% is justified on % (%); raise withholding to the statutory floor',
        v_item.item_seq, v_item.wht_rate_pct_applied, v_rate, v_run.payment_date, v_basis USING ERRCODE = '23514';
    END IF;
  END LOOP;
END;
$$;

-- 8f. submit / approve / dispatch
CREATE FUNCTION ledger.submit_payment_run(p_tenant_id UUID, p_run_id UUID)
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
                AND i.gross_agorot <> (SELECT COALESCE(sum(a.allocated_gross_agorot), 0) FROM ledger.payment_run_item_allocations a
                                        WHERE a.tenant_id = i.tenant_id AND a.payment_run_item_id = i.id)) THEN
    RAISE EXCEPTION 'R3_RUN_ITEM_ALLOCATION_MISMATCH: every item gross must equal its allocations' USING ERRCODE = '23514';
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

CREATE FUNCTION ledger.approve_payment_run(p_tenant_id UUID, p_run_id UUID, p_token_id UUID)
RETURNS BIGINT
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor    UUID;
  v_run      ledger.payment_runs%ROWTYPE;
  v_approver UUID;
  v_no       BIGINT;
BEGIN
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
$$;

-- Dispatch re-hashes against LIVE supplier bank data: a bank change approved
-- between APPROVED and DISPATCHED breaks the hash (#22). Journal posting of the
-- disbursement, WHT ledger and form-102 lock order are NOT built (report: open).
CREATE FUNCTION ledger.dispatch_payment_run(p_tenant_id UUID, p_run_id UUID)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  v_run   ledger.payment_runs%ROWTYPE;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_run FROM ledger.payment_runs WHERE tenant_id = p_tenant_id AND id = p_run_id FOR UPDATE;
  IF NOT FOUND OR v_run.status <> 'APPROVED' THEN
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
  -- the run is DISPATCHED only when its rail really carries it (fail-closed for rails without a builder here)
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
  ELSE
    RAISE EXCEPTION 'R3_RUN_RAIL_NOT_AVAILABLE: rail % has no file/initiation builder in this build (fail-closed)', v_run.rail
      USING ERRCODE = '0A000';
  END IF;
  UPDATE ledger.payment_run_items SET item_status = 'DISPATCHED' WHERE tenant_id = p_tenant_id AND payment_run_id = p_run_id;
  UPDATE ledger.payment_runs SET status = 'DISPATCHED', dispatched_at = now(), revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_run_id;
END;
$$;

-- ============================================================================
-- §9. Masav batches (#24): totals/count match the run, value date is a bank
--     business day, account numbers are never truncated, serial is server-side.
-- ============================================================================
CREATE FUNCTION ledger.tg_r3_masav_batch()
RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_run   ledger.payment_runs%ROWTYPE;
  v_n     INTEGER;
  v_sum   BIGINT;
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF (NEW.payment_run_id, NEW.file_format, NEW.encoding, NEW.masav_institution_code, NEW.masav_sender_code, NEW.masav_serial_no,
        NEW.masav_value_date, NEW.record_count, NEW.control_sum_agorot, NEW.file_sha256, NEW.storage_uri, NEW.generated_by, NEW.generated_at)
       IS DISTINCT FROM
       (OLD.payment_run_id, OLD.file_format, OLD.encoding, OLD.masav_institution_code, OLD.masav_sender_code, OLD.masav_serial_no,
        OLD.masav_value_date, OLD.record_count, OLD.control_sum_agorot, OLD.file_sha256, OLD.storage_uri, OLD.generated_by, OLD.generated_at)
       OR OLD.batch_status <> 'ACTIVE' THEN
      RAISE EXCEPTION 'R3_MASAV_BATCH_IMMUTABLE: a generated file is write-once' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  SELECT * INTO v_run FROM ledger.payment_runs WHERE tenant_id = NEW.tenant_id AND id = NEW.payment_run_id FOR UPDATE;
  IF v_run.status NOT IN ('APPROVED','DISPATCHED') THEN
    RAISE EXCEPTION 'R3_MASAV_RUN_NOT_APPROVED: run is %', v_run.status USING ERRCODE = '55000';
  END IF;
  IF NEW.file_format = 'MASAV_128_IL' AND v_run.rail <> 'MASAV_IL' THEN
    RAISE EXCEPTION 'R3_MASAV_RAIL_MISMATCH' USING ERRCODE = '23514';
  END IF;
  SELECT count(*), COALESCE(sum(net_payable_agorot), 0) INTO v_n, v_sum
    FROM ledger.payment_run_items WHERE tenant_id = NEW.tenant_id AND payment_run_id = NEW.payment_run_id;
  IF NEW.record_count <> v_n OR NEW.control_sum_agorot <> v_sum THEN
    RAISE EXCEPTION 'R3_MASAV_CONTROL_MISMATCH: file says %/% agorot, run has %/%', NEW.record_count, NEW.control_sum_agorot, v_n, v_sum
      USING ERRCODE = '23514';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger.business_calendar WHERE day = NEW.masav_value_date AND is_bank_business_day) THEN
    RAISE EXCEPTION 'R3_MASAV_VALUE_DATE_NOT_BUSINESS_DAY: % is not a bank business day', NEW.masav_value_date USING ERRCODE = '23514';
  END IF;
  IF NEW.file_format = 'MASAV_128_IL' AND EXISTS (
       SELECT 1 FROM ledger.payment_run_items
        WHERE tenant_id = NEW.tenant_id AND payment_run_id = NEW.payment_run_id
          AND (snapshot_bank_account IS NULL OR snapshot_bank_account !~ '^[0-9]{1,9}$'
               OR snapshot_bank_code !~ '^[0-9]{1,2}$' OR snapshot_bank_branch !~ '^[0-9]{1,3}$')) THEN
    RAISE EXCEPTION 'R3_MASAV_ACCOUNT_TOO_LONG: a payee account does not fit the 9-digit Masav field (never truncated)' USING ERRCODE = '23514';
  END IF;
  IF NEW.file_format = 'MASAV_128_IL' THEN
    PERFORM pg_advisory_xact_lock(hashtextextended('r3_masav_serial:' || NEW.tenant_id::text || ':' || NEW.masav_institution_code
                                                   || ':' || NEW.masav_value_date::text, 0));
    SELECT COALESCE(max(masav_serial_no), 0) + 1 INTO NEW.masav_serial_no FROM ledger.masav_batches
     WHERE tenant_id = NEW.tenant_id AND masav_institution_code = NEW.masav_institution_code
       AND masav_value_date = NEW.masav_value_date AND file_format = 'MASAV_128_IL';
  END IF;
  NEW.batch_status := 'ACTIVE';
  NEW.generated_at := now();
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r3_masav_batch
  BEFORE INSERT OR UPDATE ON ledger.masav_batches
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_masav_batch();
ALTER TABLE ledger.masav_batches ENABLE ALWAYS TRIGGER trg_r3_masav_batch;

-- ============================================================================
-- §10. Masav return files (#43): byte parsing is src/compliance (TS); the DB
--      re-checks the trailer, the official code list, file uniqueness, and
--      matches credit returns 1:1 to dispatched run items.
-- ============================================================================
CREATE FUNCTION ledger.ingest_masav_return_file(
  p_tenant_id UUID, p_return_kind TEXT, p_file_sha256 BYTEA, p_storage_uri TEXT, p_institution_code TEXT,
  p_return_date DATE, p_trailer_count INTEGER, p_trailer_total_agorot BIGINT, p_items JSONB)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor   UUID;
  v_file    UUID;
  v_it      JSONB;
  v_line    INTEGER := 0;
  v_code    TEXT;
  v_item    UUID;
  v_unmatched INTEGER := 0;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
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
  INSERT INTO ledger.masav_return_files (tenant_id, return_kind, file_sha256, storage_uri, masav_institution_code, return_date,
                                         record_count, status, imported_by)
  VALUES (p_tenant_id, p_return_kind, p_file_sha256, p_storage_uri, p_institution_code, p_return_date, p_trailer_count, 'RECEIVED', v_actor)
  RETURNING id INTO v_file;
  FOR v_it IN SELECT * FROM jsonb_array_elements(p_items) LOOP
    v_line := v_line + 1;
    v_code := v_it->>'return_code';
    IF v_code IS NULL OR v_code !~ '^[0-9]{2}$'
       OR v_code NOT IN ('00','01','02','03','04','05','06','07','08','09','10','11','12','13','14','15','99') THEN
      RAISE EXCEPTION 'MASAV_UNKNOWN_RETURN_CODE: line % has code %', v_line, COALESCE(v_code, 'NULL') USING ERRCODE = '23514';
    END IF;
    v_item := NULL;
    IF p_return_kind = 'CREDIT_RETURN' THEN
      SELECT i.id INTO v_item
        FROM ledger.payment_run_items i JOIN ledger.payment_runs r ON r.tenant_id = i.tenant_id AND r.id = i.payment_run_id
       WHERE i.tenant_id = p_tenant_id AND r.rail = 'MASAV_IL' AND i.item_status IN ('DISPATCHED','SETTLED')
         AND i.payee_reference_20 = v_it->>'payee_reference_20' AND i.net_payable_agorot = (v_it->>'amount_agorot')::bigint
         AND i.snapshot_bank_code::int = (v_it->>'bank_code')::int AND i.snapshot_bank_branch::int = (v_it->>'branch_no')::int
         AND ltrim(i.snapshot_bank_account, '0') = ltrim(v_it->>'account_no_norm', '0')
       FOR UPDATE OF i;
    END IF;
    INSERT INTO ledger.masav_return_items (tenant_id, return_file_id, line_no, masav_institution_code, value_date, bank_code, branch_no,
        account_no_norm, payee_reference_20, masav_seq, amount_agorot, masav_return_code, return_reason_he, payment_run_item_id, match_status)
    VALUES (p_tenant_id, v_file, v_line, p_institution_code, (v_it->>'value_date')::date, (v_it->>'bank_code')::smallint,
        (v_it->>'branch_no')::smallint, v_it->>'account_no_norm', v_it->>'payee_reference_20', (v_it->>'masav_seq')::int,
        (v_it->>'amount_agorot')::bigint, v_code::ledger.masav_return_code_t, v_it->>'reason_he', v_item,
        CASE WHEN v_item IS NULL THEN 'UNMATCHED' ELSE 'MATCHED' END);
    IF v_item IS NULL THEN
      v_unmatched := v_unmatched + 1;
    ELSE
      UPDATE ledger.payment_run_items SET item_status = 'BANK_REJECTED', rejection_reason = 'MASAV ' || v_code
       WHERE tenant_id = p_tenant_id AND id = v_item;
    END IF;
  END LOOP;
  UPDATE ledger.masav_return_files SET status = CASE WHEN v_unmatched = 0 THEN 'PROCESSED' ELSE 'PARTIAL_UNMATCHED' END, processed_at = now()
   WHERE tenant_id = p_tenant_id AND id = v_file;
  RETURN v_file;
END;
$$;

-- ============================================================================
-- §11. BOI restricted accounts (#17, R3-ADJ-21): readable only through
--      is_restricted(); enforced when a 400/420 with checks is FINALIZED.
-- ============================================================================
REVOKE ALL ON ledger.boi_restricted_accounts FROM PUBLIC;
DO $$
DECLARE r TEXT;
BEGIN
  FOREACH r IN ARRAY ARRAY['il_erp_tier1_ro','il_erp_tier2_draft','il_erp_tier2_issue','il_erp_tier3_post','il_erp_cpa_auditor'] LOOP
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
      EXECUTE format('REVOKE ALL ON ledger.boi_restricted_accounts FROM %I', r);
    END IF;
  END LOOP;
END $$;

CREATE FUNCTION ledger.is_restricted(p_bank SMALLINT, p_branch SMALLINT, p_account TEXT, p_on DATE)
RETURNS BOOLEAN
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
  SELECT EXISTS (SELECT 1 FROM ledger.boi_restricted_accounts b
                  WHERE b.bank_code = p_bank AND b.branch_no = p_branch
                    AND b.account_no_norm = NULLIF(ltrim(regexp_replace(COALESCE(p_account, ''), '[^0-9]', '', 'g'), '0'), '')
                    AND b.restriction_end_date >= p_on);
$$;

CREATE FUNCTION ledger.tg_r3_restricted_check_on_finalize()
RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_hit RECORD;
BEGIN
  IF NEW.status = 'FINALIZED' AND OLD.status IS DISTINCT FROM 'FINALIZED' AND NEW.doc_type IN ('400','420') THEN
    SELECT p.payment_line_no, p.bank_code, p.bank_branch INTO v_hit
      FROM ledger.document_payments p
     WHERE p.tenant_id = NEW.tenant_id AND p.document_id = NEW.id AND p.bank_account_norm IS NOT NULL
       AND p.bank_code::text ~ '^[0-9]{1,2}$' AND p.bank_branch::text ~ '^[0-9]{1,3}$'
       AND ledger.is_restricted(p.bank_code::text::smallint, p.bank_branch::text::smallint, p.bank_account_norm, NEW.doc_date)
     LIMIT 1;
    IF FOUND THEN
      RAISE EXCEPTION 'R3_RESTRICTED_ACCOUNT_CHECK: payment line % draws on a Bank of Israel restricted account', v_hit.payment_line_no
        USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r3_restricted_check_on_finalize
  BEFORE UPDATE OF status ON ledger.documents
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_restricted_check_on_finalize();
ALTER TABLE ledger.documents ENABLE ALWAYS TRIGGER trg_r3_restricted_check_on_finalize;

-- ============================================================================
-- §Z. ownership, PUBLIC revoke, grants
-- ============================================================================
DO $$
DECLARE f RECORD;
BEGIN
  FOR f IN SELECT p.oid::regprocedure AS sig FROM pg_proc p
            WHERE p.pronamespace = 'ledger'::regnamespace
              AND (p.proname IN ('tg_pisp_initiations_state_guard','compute_il_due_date','approve_recon_rule','submit_payment_run',
                                 'approve_payment_run','dispatch_payment_run','ingest_masav_return_file','is_restricted')
                   OR p.proname IN ('tg_r3_cashbox_count','tg_r3_cashflow_category','tg_r3_recon_rules_gate','tg_r3_vat_fact_not_from_treasury',
                                    'tg_r3_treasury_transfer_gate','tg_r3_cit_base_only','tg_r3_acquirer_batch','tg_r3_payment_runs_gate',
                                    'tg_r3_payment_items_gate','tg_r3_allocation_open_balance','_r3_run_payload_sha256','_r3_wht_cert_gate',
                                    'tg_r3_masav_batch','tg_r3_restricted_check_on_finalize'))
  LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f.sig);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f.sig);
  END LOOP;
END $$;

GRANT EXECUTE ON FUNCTION ledger.compute_il_due_date(DATE, INTEGER, TEXT)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_treasury_worker, il_erp_guard;
GRANT EXECUTE ON FUNCTION ledger.is_restricted(SMALLINT, SMALLINT, TEXT, DATE)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_guard;
GRANT EXECUTE ON FUNCTION
  ledger.approve_recon_rule(UUID, UUID, UUID),
  ledger.submit_payment_run(UUID, UUID),
  ledger.approve_payment_run(UUID, UUID, UUID),
  ledger.dispatch_payment_run(UUID, UUID),
  ledger.ingest_masav_return_file(UUID, TEXT, BYTEA, TEXT, TEXT, DATE, INTEGER, BIGINT, JSONB)
TO il_erp_tier3_post, il_erp_guard;
GRANT EXECUTE ON FUNCTION ledger._r3_run_payload_sha256(UUID, UUID, BOOLEAN), ledger._r3_wht_cert_gate(UUID, UUID) TO il_erp_guard;
-- trigger functions run with the caller's EXECUTE (INVOKER gates) or the guard's (DEFINER validators)
GRANT EXECUTE ON FUNCTION
  ledger.tg_pisp_initiations_state_guard(), ledger.tg_r3_recon_rules_gate(), ledger.tg_r3_treasury_transfer_gate(),
  ledger.tg_r3_payment_runs_gate(), ledger.tg_r3_payment_items_gate()
TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_treasury_worker, il_erp_guard;
GRANT EXECUTE ON FUNCTION
  ledger.tg_r3_cashbox_count(), ledger.tg_r3_cashflow_category(), ledger.tg_r3_vat_fact_not_from_treasury(), ledger.tg_r3_cit_base_only(),
  ledger.tg_r3_acquirer_batch(), ledger.tg_r3_allocation_open_balance(), ledger.tg_r3_masav_batch(), ledger.tg_r3_restricted_check_on_finalize()
TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_treasury_worker, il_erp_guard, il_erp_owner;
