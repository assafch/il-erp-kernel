-- ============================================================================
-- 0028  Ring 3 — reconciliation suggestions (spec table #33, closes skeleton #42)
-- ----------------------------------------------------------------------------
-- generate_recon_suggestions(tenant, bank_account, from, to)
--   One PENDING suggestion per unclaimed BOOKED, non-quarantined, non-duplicate
--   bank line, from two sources only (no free-form AI here):
--     MATCH_PAYMENT_RUN  exactly one DISPATCHED run on the same account and
--                        currency pays this exact amount within [-3, +7] days
--                        of its payment date (two candidates = no suggestion)
--     CREATE_BANK_FEE    the first ACTIVE (maker-checked) IDENTIFY_BANK_FEE rule
--                        of this account that matches text, direction, amount
--   A suggestion a human DISMISSED (same line, kind, run/rule) is never repeated.
--   Before scanning, PENDING suggestions whose line is now claimed or whose
--   rule is no longer ACTIVE become SUPERSEDED.
-- accept_recon_suggestion(tenant, suggestion) -> JE id
--   MATCH_PAYMENT_RUN -> settle_payment_run() (all its own checks apply)
--   CREATE_BANK_FEE   -> re-checks the rule is ACTIVE and still matches, refuses
--                        a rule that requires a tax invoice, claims the line
--                        (BANK_FEE) and posts DR rule GL / CR bank GL
-- dismiss_recon_suggestion(tenant, suggestion)
-- tg_r3_recon_suggestion_gate: rows are written by these functions only.
-- ============================================================================

CREATE FUNCTION ledger.tg_r3_recon_suggestion_gate()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF current_user = 'il_erp_guard' THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'R3_SUGGESTION_SERVER_SIDE: suggestions are generated and decided by the recon suggestion functions only'
    USING ERRCODE = '42501';
END;
$$;
CREATE TRIGGER trg_r3_recon_suggestion_gate
  BEFORE INSERT OR UPDATE ON ledger.recon_suggestions
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_recon_suggestion_gate();
ALTER TABLE ledger.recon_suggestions ENABLE ALWAYS TRIGGER trg_r3_recon_suggestion_gate;

-- does an ACTIVE rule match a feed line? (text / direction / amount / account)
CREATE FUNCTION ledger._r3_rule_matches(p_rule ledger.recon_rules, p_tx ledger.bank_feed_transactions)
RETURNS BOOLEAN
LANGUAGE plpgsql STABLE
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_text TEXT;
  v_pat  TEXT := lower(btrim(p_rule.match_pattern));
BEGIN
  IF p_rule.status <> 'ACTIVE' OR p_rule.feed_scope <> p_tx.feed_scope
     OR (p_rule.bank_account_id IS NOT NULL AND p_rule.bank_account_id IS DISTINCT FROM p_tx.bank_account_id)
     OR (p_rule.corporate_card_id IS NOT NULL AND p_rule.corporate_card_id IS DISTINCT FROM p_tx.corporate_card_id)
     OR (p_rule.match_direction IS NOT NULL AND p_rule.match_direction <> p_tx.direction)
     OR (p_rule.min_amount_agorot IS NOT NULL AND p_tx.amount_minor < p_rule.min_amount_agorot)
     OR (p_rule.max_amount_agorot IS NOT NULL AND p_tx.amount_minor > p_rule.max_amount_agorot) THEN
    RETURN false;
  END IF;
  v_text := lower(btrim(CASE p_rule.match_field
              WHEN 'DESCRIPTION_NORM' THEN p_tx.description_norm
              WHEN 'COUNTERPARTY_RAW' THEN COALESCE(p_tx.counterparty_raw, '')
              WHEN 'BANK_OP_CODE'     THEN COALESCE(p_tx.bank_op_code, '')
              ELSE concat_ws(' ', p_tx.description_norm, p_tx.counterparty_raw, p_tx.bank_op_code) END));
  RETURN CASE p_rule.match_operator
           WHEN 'EXACT'    THEN v_text = v_pat
           WHEN 'CONTAINS' THEN strpos(v_text, v_pat) > 0
           ELSE v_text ~ p_rule.match_pattern END;
END;
$$;

CREATE FUNCTION ledger.generate_recon_suggestions(p_tenant_id UUID, p_bank_account_id UUID, p_from DATE, p_to DATE)
RETURNS INTEGER
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_tx    ledger.bank_feed_transactions%ROWTYPE;
  v_rule  ledger.recon_rules%ROWTYPE;
  v_runs  UUID[];
  v_run   RECORD;
  v_n     INTEGER := 0;
  v_k     INTEGER;
BEGIN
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
$$;

CREATE FUNCTION ledger.accept_recon_suggestion(p_tenant_id UUID, p_suggestion_id UUID)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  v_s     ledger.recon_suggestions%ROWTYPE;
  v_tx    ledger.bank_feed_transactions%ROWTYPE;
  v_rule  ledger.recon_rules%ROWTYPE;
  v_bank  RECORD;
  v_date  DATE;
  v_je    UUID;
BEGIN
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
$$;

CREATE FUNCTION ledger.dismiss_recon_suggestion(p_tenant_id UUID, p_suggestion_id UUID)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  UPDATE ledger.recon_suggestions SET status = 'DISMISSED', decided_by = v_actor, decided_at = now()
   WHERE tenant_id = p_tenant_id AND id = p_suggestion_id AND status = 'PENDING';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R3_SUGGESTION_NOT_PENDING' USING ERRCODE = '55000';
  END IF;
END;
$$;

DO $$
DECLARE v_fn TEXT;
BEGIN
  FOREACH v_fn IN ARRAY ARRAY[
    'ledger.tg_r3_recon_suggestion_gate()',
    'ledger._r3_rule_matches(ledger.recon_rules, ledger.bank_feed_transactions)',
    'ledger.generate_recon_suggestions(UUID, UUID, DATE, DATE)',
    'ledger.accept_recon_suggestion(UUID, UUID)',
    'ledger.dismiss_recon_suggestion(UUID, UUID)'] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', v_fn);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', v_fn);
  END LOOP;
END;
$$;
GRANT EXECUTE ON FUNCTION ledger._r3_rule_matches(ledger.recon_rules, ledger.bank_feed_transactions) TO il_erp_guard;
GRANT EXECUTE ON FUNCTION ledger.generate_recon_suggestions(UUID, UUID, DATE, DATE)
  TO il_erp_tier3_post, il_erp_treasury_worker, il_erp_guard;
GRANT EXECUTE ON FUNCTION ledger.accept_recon_suggestion(UUID, UUID), ledger.dismiss_recon_suggestion(UUID, UUID)
  TO il_erp_tier3_post, il_erp_guard;
GRANT EXECUTE ON FUNCTION ledger.tg_r3_recon_suggestion_gate()
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_treasury_worker, il_erp_guard, il_erp_owner;
