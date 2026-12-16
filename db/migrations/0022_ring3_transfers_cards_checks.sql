-- ============================================================================
-- 0022 Ring 3 — treasury transfers, corporate-card cycle close, check maturity
--
--   #16 start / settle / cancel_treasury_transfer: CASH_IN_TRANSIT carries base
--       agorot only; the TREASURY_SRC / TREASURY_DST claims own the two bank lines;
--       cancelling an IN_TRANSIT transfer posts the leg-1 reversal and releases
--       the source claim.
--   #14 close_card_cycle: the cycle's card lines must add up to the statement;
--       the bank debit is claimed (one bank line may pay several cards) and the
--       card liability is settled against the settlement bank.
--   #18 clear_deposited_checks: maturity against the bank the 420 was deposited
--       to (one 420 may mature in several parts); bounce_cleared_check: a check the
--       bank returns after clearing credits the bank GL, never custody;
--       reverse_check_maturity: CHECK_MATURITY_REVERSAL for a maturity booked in
--       error (custody back, claim released).
--   #19 clear vs Ring 2 bounce_check() on one check: both lock the check row
--       (rank 28) before any journal row, so one wins and the other sees the new
--       status.
--
-- Lock order (00-skeleton-design.md): _r3_prelock (tenants, users, FY, periods,
-- gl_accounts) -> customers (11) -> documents (26) -> checks (28) -> card cycles /
-- transfers / feed rows / claims (35) -> journal entries (51) -> lines (52) ->
-- counters (53) -> audit (54). Every pre-existing row is locked before the first
-- post takes the JE counter.
-- ============================================================================

-- ============================================================================
-- §1. Treasury transfers (#16)
-- ============================================================================
CREATE FUNCTION ledger._r3_tt_side_account(p_tenant_id UUID, p_bank UUID, p_cashbox UUID)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_gl UUID;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  IF p_bank IS NOT NULL THEN
    SELECT gl_account_id INTO v_gl FROM ledger.bank_accounts WHERE tenant_id = p_tenant_id AND id = p_bank;
  ELSE
    SELECT cash_gl_account_id INTO v_gl FROM ledger.cashboxes WHERE tenant_id = p_tenant_id AND id = p_cashbox;
  END IF;
  IF v_gl IS NULL THEN
    RAISE EXCEPTION 'R3_TT_ACCOUNT_MISSING' USING ERRCODE = 'P0002';
  END IF;
  RETURN v_gl;
END;
$$;

-- a bank side needs its own bank line: same account, direction, currency and amount
CREATE FUNCTION ledger._r3_tt_check_line(
  p_tenant_id UUID, p_tx_id UUID, p_bank UUID, p_dir TEXT, p_ccy CHAR(3), p_amount BIGINT, p_leg TEXT)
RETURNS ledger.bank_feed_transactions
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_tx ledger.bank_feed_transactions%ROWTYPE;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  IF p_bank IS NULL THEN
    IF p_tx_id IS NOT NULL THEN
      RAISE EXCEPTION 'R3_TT_CASH_SIDE_HAS_NO_BANK_LINE: the % side is a cashbox', p_leg USING ERRCODE = '23514';
    END IF;
    RETURN NULL;
  END IF;
  IF p_tx_id IS NULL THEN
    RAISE EXCEPTION 'R3_TT_BANK_LINE_REQUIRED: the % side of the transfer needs its bank line', p_leg USING ERRCODE = '23514';
  END IF;
  SELECT * INTO v_tx FROM ledger.bank_feed_transactions WHERE tenant_id = p_tenant_id AND id = p_tx_id;
  IF v_tx.id IS NULL OR v_tx.bank_account_id IS DISTINCT FROM p_bank OR v_tx.direction <> p_dir
     OR v_tx.currency_code <> p_ccy OR v_tx.amount_minor <> p_amount THEN
    RAISE EXCEPTION 'R3_TT_LINE_MISMATCH: the % side expects % % % on its own account', p_leg, p_dir, p_amount, p_ccy
      USING ERRCODE = '23514';
  END IF;
  RETURN v_tx;
END;
$$;

CREATE FUNCTION ledger.start_treasury_transfer(p_tenant_id UUID, p_transfer_id UUID, p_src_feed_tx_id UUID DEFAULT NULL)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  v_tt    ledger.treasury_transfers%ROWTYPE;
  v_tx    ledger.bank_feed_transactions%ROWTYPE;
  v_src   UUID;
  v_cit   UUID;
  v_date  DATE;
  v_je    UUID;
BEGIN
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
$$;

CREATE FUNCTION ledger.settle_treasury_transfer(p_tenant_id UUID, p_transfer_id UUID, p_dst_feed_tx_id UUID DEFAULT NULL)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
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
$$;

CREATE FUNCTION ledger.cancel_treasury_transfer(p_tenant_id UUID, p_transfer_id UUID, p_cancel_date DATE, p_reason TEXT)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  v_tt    ledger.treasury_transfers%ROWTYPE;
  v_src   UUID;
  v_cit   UUID;
  v_je    UUID;
BEGIN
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
$$;

-- ============================================================================
-- §2. Corporate card cycle close (#14)
-- ============================================================================
CREATE FUNCTION ledger.close_card_cycle(p_tenant_id UUID, p_cycle_id UUID, p_bank_feed_tx_id UUID DEFAULT NULL)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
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
$$;

-- ============================================================================
-- §3. Check maturity, bounce after clearing, maturity reversal (#18, #19)
-- ============================================================================
CREATE FUNCTION ledger._r3_check_event(p_tenant_id UUID, p_check_id UUID, p_kind TEXT, p_doc UUID, p_je UUID,
                                       p_date DATE, p_reason TEXT, p_bank UUID, p_actor UUID)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  INSERT INTO ledger.check_lifecycle_events (tenant_id, check_id, event_seq, event_kind, document_id, journal_entry_id,
                                             event_date, reason, bank_account_id, recorded_by)
  SELECT p_tenant_id, p_check_id, COALESCE(max(e.event_seq), 0) + 1, p_kind, p_doc, p_je, p_date, p_reason, p_bank, p_actor
    FROM ledger.check_lifecycle_events e WHERE e.tenant_id = p_tenant_id AND e.check_id = p_check_id;
END;
$$;

CREATE FUNCTION ledger.clear_deposited_checks(p_tenant_id UUID, p_deposit_doc_id UUID, p_check_ids UUID[], p_feed_tx_id UUID)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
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
$$;

CREATE FUNCTION ledger.bounce_cleared_check(p_tenant_id UUID, p_check_id UUID, p_feed_tx_id UUID, p_reason TEXT)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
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
$$;

CREATE FUNCTION ledger.reverse_check_maturity(p_tenant_id UUID, p_check_id UUID, p_date DATE, p_reason TEXT)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor   UUID;
  v_chk     ledger.checks%ROWTYPE;
  v_cmp     ledger.check_maturity_postings%ROWTYPE;
  v_bank    UUID;
  v_custody UUID;
  v_doc     UUID;
  v_je      UUID;
BEGIN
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
$$;

-- ============================================================================
-- §4. Message of the card-cycle door now that close_card_cycle() exists
-- ============================================================================
CREATE OR REPLACE FUNCTION ledger.tg_r3_card_cycle_gate()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF current_user = 'il_erp_guard' THEN
    RETURN NEW;
  END IF;
  IF TG_OP = 'INSERT' THEN
    IF NEW.status <> 'OPEN' OR num_nonnulls(NEW.settlement_je_id, NEW.closed_by, NEW.closed_at) > 0 THEN
      RAISE EXCEPTION 'R3_CARD_CYCLE_SERVER_SIDE: cycles start OPEN; close_card_cycle() settles them' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  IF OLD.status <> 'OPEN' THEN
    RAISE EXCEPTION 'R3_CARD_CYCLE_FROZEN: cycle % is %', OLD.id, OLD.status USING ERRCODE = '42501';
  END IF;
  IF (NEW.status, NEW.settlement_je_id, NEW.closed_by, NEW.closed_at, NEW.corporate_card_id, NEW.billing_date)
     IS DISTINCT FROM (OLD.status, OLD.settlement_je_id, OLD.closed_by, OLD.closed_at, OLD.corporate_card_id, OLD.billing_date) THEN
    RAISE EXCEPTION 'R3_CARD_CYCLE_SERVER_SIDE: only close_card_cycle() closes a cycle' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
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
              AND p.proname IN ('_r3_tt_side_account','_r3_tt_check_line','start_treasury_transfer','settle_treasury_transfer',
                                'cancel_treasury_transfer','close_card_cycle','_r3_check_event','clear_deposited_checks',
                                'bounce_cleared_check','reverse_check_maturity')
  LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f.sig);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f.sig);
  END LOOP;
END
$$;
GRANT EXECUTE ON FUNCTION
  ledger._r3_tt_side_account(UUID, UUID, UUID),
  ledger._r3_tt_check_line(UUID, UUID, UUID, TEXT, CHAR(3), BIGINT, TEXT),
  ledger._r3_check_event(UUID, UUID, TEXT, UUID, UUID, DATE, TEXT, UUID, UUID)
TO il_erp_guard;
GRANT EXECUTE ON FUNCTION
  ledger.start_treasury_transfer(UUID, UUID, UUID), ledger.settle_treasury_transfer(UUID, UUID, UUID),
  ledger.cancel_treasury_transfer(UUID, UUID, DATE, TEXT), ledger.close_card_cycle(UUID, UUID, UUID),
  ledger.clear_deposited_checks(UUID, UUID, UUID[], UUID), ledger.bounce_cleared_check(UUID, UUID, UUID, TEXT),
  ledger.reverse_check_maturity(UUID, UUID, DATE, TEXT)
TO il_erp_tier3_post, il_erp_guard;
