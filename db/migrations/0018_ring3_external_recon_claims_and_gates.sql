-- ============================================================================
-- 0018 — Ring 3: external reconciliation, bank-line claims, origin lock,
--        server-side gates for treasury flows whose business functions are
--        not built yet, and the two Ring 3 read views.
-- Torture: #7 #8 #9 #10 #11 #12 (full) · #14 #18 #19 #26–#32 #36 (doors shut)
-- Lock order (00-skeleton-design.md §35–38 after Ring 1 ranks 1/2/5):
--   1 tenants SHARE → 2 users SHARE → 5 gl_accounts SHARE → 35 bank_feed_transactions
--   FOR UPDATE ORDER BY id → 50 approval_tokens → 51 journal_entries FOR UPDATE
--   ORDER BY id → 53 sequence_counters → new rows (reconciliations, lines).
-- ============================================================================

-- ============================================================================
-- §1. external_recon_bank_lines: guard-only, append-only, validated per line
-- ============================================================================
CREATE FUNCTION ledger.tg_r3_ext_lines_gate()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP <> 'INSERT' THEN
    RAISE EXCEPTION 'R3_EXT_RECON_APPEND_ONLY: cancel the reconciliation instead' USING ERRCODE = '42501';
  END IF;
  IF current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'R3_EXT_RECON_SERVER_SIDE: call ledger.create_external_reconciliation() (caller=%)', current_user
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r3_ext_lines_a_gate
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.external_recon_bank_lines
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_ext_lines_gate();
ALTER TABLE ledger.external_recon_bank_lines ENABLE ALWAYS TRIGGER trg_r3_ext_lines_a_gate;

-- Per-line validator (DEFINER, tenant-filtered by NEW.tenant_id): the bank line belongs to the
-- reconciled account, is BOOKED and clean, has the right sign, and the EXTERNAL layer never
-- allocates more than the line amount (ILS: base agorot; FX account: original-currency minor units).
CREATE FUNCTION ledger.tg_r3_ext_lines_validate()
RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_recon     RECORD;
  v_tx        RECORD;
  v_acct_cur  CHAR(3);
  v_existing  BIGINT;
BEGIN
  SELECT recon_scope, recon_layer, status, account_id INTO v_recon
    FROM ledger.reconciliations WHERE tenant_id = NEW.tenant_id AND id = NEW.reconciliation_id;
  IF v_recon.recon_layer IS DISTINCT FROM 'EXTERNAL' OR v_recon.status <> 'ACTIVE' THEN
    RAISE EXCEPTION 'R3_EXT_RECON_SCOPE: bank lines attach only to an ACTIVE EXTERNAL reconciliation' USING ERRCODE = '23514';
  END IF;
  SELECT t.*, COALESCE(t.bank_account_id, t.corporate_card_id) AS acct_key INTO v_tx
    FROM ledger.bank_feed_transactions t
   WHERE t.tenant_id = NEW.tenant_id AND t.id = NEW.bank_feed_tx_id
   FOR UPDATE;
  -- the feed line's account must be the account whose GL is being reconciled, of the right kind
  IF v_recon.recon_scope IN ('EXTERNAL_BANK','EXTERNAL_BANK_ONESIDED') THEN
    SELECT b.currency_code INTO v_acct_cur FROM ledger.bank_accounts b
     WHERE b.tenant_id = NEW.tenant_id AND b.id = v_tx.bank_account_id AND b.gl_account_id = v_recon.account_id;
    IF NOT FOUND OR v_tx.feed_scope <> 'BANK_CHECKING' THEN
      RAISE EXCEPTION 'R3_EXT_RECON_WRONG_ACCOUNT: feed line % is not on the bank account of GL %', NEW.bank_feed_tx_id, v_recon.account_id
        USING ERRCODE = '23514';
    END IF;
  ELSE
    SELECT c.currency_code INTO v_acct_cur FROM ledger.corporate_cards c
     WHERE c.tenant_id = NEW.tenant_id AND c.id = v_tx.corporate_card_id AND c.liability_gl_account_id = v_recon.account_id;
    IF NOT FOUND OR v_tx.feed_scope <> 'CORPORATE_CARD' THEN
      RAISE EXCEPTION 'R3_EXT_RECON_WRONG_ACCOUNT: feed line % is not on the card of GL %', NEW.bank_feed_tx_id, v_recon.account_id
        USING ERRCODE = '23514';
    END IF;
  END IF;
  IF v_tx.tx_status <> 'BOOKED' OR v_tx.quarantined
     OR v_tx.overlap_status NOT IN ('UNIQUE_OK','CONFIRMED_DISTINCT') THEN
    RAISE EXCEPTION 'R3_EXT_RECON_LINE_NOT_CLEAN: feed line % is % / % / quarantined=%', NEW.bank_feed_tx_id,
      v_tx.tx_status, v_tx.overlap_status, v_tx.quarantined USING ERRCODE = '23514';
  END IF;
  IF v_acct_cur = 'ILS' THEN
    IF NEW.allocated_signed_agorot IS NULL OR NEW.allocated_fx_signed_minor IS NOT NULL THEN
      RAISE EXCEPTION 'R3_EXT_RECON_ILS_SHAPE: ILS accounts allocate agorot only' USING ERRCODE = '23514';
    END IF;
    IF sign(NEW.allocated_signed_agorot) <> sign(v_tx.signed_amount_minor) THEN
      RAISE EXCEPTION 'R3_EXT_RECON_SIGN: allocation sign differs from the feed line' USING ERRCODE = '23514';
    END IF;
    SELECT COALESCE(sum(e.allocated_signed_agorot), 0) INTO v_existing
      FROM ledger.external_recon_bank_lines e
      JOIN ledger.reconciliations r ON r.tenant_id = e.tenant_id AND r.id = e.reconciliation_id
     WHERE e.tenant_id = NEW.tenant_id AND e.bank_feed_tx_id = NEW.bank_feed_tx_id AND r.status = 'ACTIVE';
    IF abs(v_existing + NEW.allocated_signed_agorot) > v_tx.amount_minor THEN
      RAISE EXCEPTION 'R3_EXT_RECON_OVER_ALLOCATION: feed line % amount %, already %, requested %',
        NEW.bank_feed_tx_id, v_tx.amount_minor, v_existing, NEW.allocated_signed_agorot USING ERRCODE = '23514';
    END IF;
  ELSE
    -- R3-ADJ-06: FX account — balance and ceiling in the original currency only
    IF NEW.allocated_fx_signed_minor IS NULL OR v_tx.currency_code <> v_acct_cur THEN
      RAISE EXCEPTION 'R3_EXT_RECON_FX_SHAPE: % accounts allocate original-currency minor units', v_acct_cur USING ERRCODE = '23514';
    END IF;
    IF sign(NEW.allocated_fx_signed_minor) <> sign(v_tx.signed_amount_minor) THEN
      RAISE EXCEPTION 'R3_EXT_RECON_SIGN: allocation sign differs from the feed line' USING ERRCODE = '23514';
    END IF;
    SELECT COALESCE(sum(e.allocated_fx_signed_minor), 0) INTO v_existing
      FROM ledger.external_recon_bank_lines e
      JOIN ledger.reconciliations r ON r.tenant_id = e.tenant_id AND r.id = e.reconciliation_id
     WHERE e.tenant_id = NEW.tenant_id AND e.bank_feed_tx_id = NEW.bank_feed_tx_id AND r.status = 'ACTIVE';
    IF abs(v_existing + NEW.allocated_fx_signed_minor) > v_tx.amount_minor THEN
      RAISE EXCEPTION 'R3_EXT_RECON_OVER_ALLOCATION: feed line % amount % %, already %, requested %',
        NEW.bank_feed_tx_id, v_tx.amount_minor, v_tx.currency_code, v_existing, NEW.allocated_fx_signed_minor USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r3_ext_lines_b_validate
  BEFORE INSERT ON ledger.external_recon_bank_lines
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_ext_lines_validate();
ALTER TABLE ledger.external_recon_bank_lines ENABLE ALWAYS TRIGGER trg_r3_ext_lines_b_validate;

-- ============================================================================
-- §2. Set-level shape of an EXTERNAL reconciliation, checked at COMMIT
--     (one-sided recons have no reconciliation_lines, so this lives on reconciliations)
-- ============================================================================
CREATE FUNCTION ledger.tg_r3_external_recon_shape()
RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_r        RECORD;
  v_bank_n   INTEGER;
  v_gl_n     INTEGER;
  v_bank_ils BIGINT;
  v_bank_fx  BIGINT;
  v_gl_ils   BIGINT;
  v_gl_fx    BIGINT;
  v_a        RECORD;
  v_b        RECORD;
  v_token_ok BOOLEAN;
BEGIN
  SELECT * INTO v_r FROM ledger.reconciliations WHERE tenant_id = NEW.tenant_id AND id = NEW.id;
  IF v_r.recon_layer <> 'EXTERNAL' OR v_r.status <> 'ACTIVE' THEN
    RETURN NULL;
  END IF;
  SELECT count(*), COALESCE(sum(allocated_signed_agorot), 0), COALESCE(sum(allocated_fx_signed_minor), 0)
    INTO v_bank_n, v_bank_ils, v_bank_fx
    FROM ledger.external_recon_bank_lines WHERE tenant_id = NEW.tenant_id AND reconciliation_id = NEW.id;
  SELECT count(*), COALESCE(sum(allocated_signed_agorot), 0), COALESCE(sum(allocated_fx_signed_minor), 0)
    INTO v_gl_n, v_gl_ils, v_gl_fx
    FROM ledger.reconciliation_lines WHERE tenant_id = NEW.tenant_id AND reconciliation_id = NEW.id;
  IF v_r.recon_scope IN ('EXTERNAL_BANK','EXTERNAL_CARD') THEN
    IF v_bank_n = 0 OR v_gl_n = 0 THEN
      RAISE EXCEPTION 'R3_EXT_RECON_SHAPE: % needs bank lines and GL lines (bank=%, gl=%)', v_r.recon_scope, v_bank_n, v_gl_n
        USING ERRCODE = '23514';
    END IF;
    -- ILS: agorot equality; FX account: original-currency equality only (R3-ADJ-06)
    IF (v_bank_fx = 0 AND v_bank_ils <> v_gl_ils) OR (v_bank_fx <> 0 AND v_bank_fx <> v_gl_fx) THEN
      RAISE EXCEPTION 'R3_EXT_RECON_UNBALANCED: bank % / % vs GL % / %', v_bank_ils, v_bank_fx, v_gl_ils, v_gl_fx
        USING ERRCODE = '23514';
    END IF;
  ELSE
    -- R3-ADJ-19 one-sided: exactly two feed lines, same account, opposite directions, equal amounts,
    -- value dates <= 5 days apart, and the same entry_reference OR a consumed MANUAL_BANK_MATCH_OVERRIDE token
    IF v_gl_n <> 0 OR v_bank_n <> 2 THEN
      RAISE EXCEPTION 'R3_EXT_ONESIDED_SHAPE: exactly 2 feed lines and no GL lines (bank=%, gl=%)', v_bank_n, v_gl_n
        USING ERRCODE = '23514';
    END IF;
    SELECT t.* INTO v_a FROM ledger.external_recon_bank_lines e JOIN ledger.bank_feed_transactions t
      ON t.tenant_id = e.tenant_id AND t.id = e.bank_feed_tx_id
     WHERE e.tenant_id = NEW.tenant_id AND e.reconciliation_id = NEW.id ORDER BY t.id LIMIT 1;
    SELECT t.* INTO v_b FROM ledger.external_recon_bank_lines e JOIN ledger.bank_feed_transactions t
      ON t.tenant_id = e.tenant_id AND t.id = e.bank_feed_tx_id
     WHERE e.tenant_id = NEW.tenant_id AND e.reconciliation_id = NEW.id ORDER BY t.id DESC LIMIT 1;
    IF v_a.direction = v_b.direction OR v_a.amount_minor <> v_b.amount_minor OR v_a.currency_code <> v_b.currency_code
       OR v_bank_ils <> 0 OR v_bank_fx <> 0
       OR COALESCE(v_a.bank_account_id, v_a.corporate_card_id) <> COALESCE(v_b.bank_account_id, v_b.corporate_card_id) THEN
      RAISE EXCEPTION 'R3_EXT_ONESIDED_NOT_MIRROR: the two lines must be an exact +/- pair on one account, fully allocated'
        USING ERRCODE = '23514';
    END IF;
    IF abs(COALESCE(v_a.value_date, v_a.booking_date) - COALESCE(v_b.value_date, v_b.booking_date)) > 5 THEN
      RAISE EXCEPTION 'R3_EXT_ONESIDED_WINDOW: value dates % and % are more than 5 days apart',
        COALESCE(v_a.value_date, v_a.booking_date), COALESCE(v_b.value_date, v_b.booking_date) USING ERRCODE = '23514';
    END IF;
    v_token_ok := v_r.approval_token_id IS NOT NULL AND EXISTS (
      SELECT 1 FROM ledger.approval_tokens k
       WHERE k.tenant_id = NEW.tenant_id AND k.id = v_r.approval_token_id
         AND k.action_type = 'MANUAL_BANK_MATCH_OVERRIDE' AND k.consumed_at IS NOT NULL);
    IF NOT v_token_ok AND (COALESCE(v_a.entry_reference, '') = '' OR v_a.entry_reference IS DISTINCT FROM v_b.entry_reference) THEN
      RAISE EXCEPTION 'R3_EXT_ONESIDED_NEEDS_OVERRIDE: different entry_reference needs a MANUAL_BANK_MATCH_OVERRIDE token'
        USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER trg_r3_external_recon_shape
  AFTER INSERT ON ledger.reconciliations
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_external_recon_shape();
ALTER TABLE ledger.reconciliations ENABLE ALWAYS TRIGGER trg_r3_external_recon_shape;

-- ============================================================================
-- §3. create_external_reconciliation()
-- p_gl_lines:   [{journal_line_id, allocated_signed_agorot | allocated_fx_signed_minor}]
-- p_bank_lines: [{bank_feed_tx_id, allocated_signed_agorot | allocated_fx_signed_minor}]
-- ============================================================================
CREATE FUNCTION ledger.create_external_reconciliation(
  p_tenant_id      UUID,
  p_scope          TEXT,
  p_account_id     UUID,
  p_recon_date     DATE,
  p_gl_lines       JSONB,
  p_bank_lines     JSONB,
  p_override_token UUID DEFAULT NULL
)
RETURNS TABLE (reconciliation_id UUID, recon_no BIGINT)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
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

  PERFORM ledger._r3_refresh_triage(p_tenant_id, v_id);
  RETURN QUERY SELECT v_id, v_no;
END;
$$;

-- triage_status follows the ACTIVE external allocations of every feed line of one reconciliation
CREATE FUNCTION ledger._r3_refresh_triage(p_tenant_id UUID, p_recon_id UUID)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  UPDATE ledger.bank_feed_transactions t
     SET triage_status = CASE
           WHEN a.alloc = 0 THEN (CASE WHEN t.matched_rule_id IS NOT NULL THEN 'RULE_IDENTIFIED' ELSE 'OPEN' END)
           WHEN a.alloc >= t.amount_minor THEN 'RECONCILED'
           ELSE 'PARTIALLY_RECONCILED' END
    FROM (SELECT e0.bank_feed_tx_id AS tx_id,
                 COALESCE(sum(abs(COALESCE(e.allocated_fx_signed_minor, e.allocated_signed_agorot)))
                          FILTER (WHERE r.status = 'ACTIVE'), 0) AS alloc
            FROM ledger.external_recon_bank_lines e0
            LEFT JOIN ledger.external_recon_bank_lines e ON e.tenant_id = e0.tenant_id AND e.bank_feed_tx_id = e0.bank_feed_tx_id
            LEFT JOIN ledger.reconciliations r ON r.tenant_id = e.tenant_id AND r.id = e.reconciliation_id
           WHERE e0.tenant_id = p_tenant_id AND e0.reconciliation_id = p_recon_id
           GROUP BY e0.bank_feed_tx_id) a
   WHERE t.tenant_id = p_tenant_id AND t.id = a.tx_id AND t.triage_status <> 'IGNORED_DUPLICATE';
END;
$$;

-- ============================================================================
-- §4. Origin lock on cancel (#12) + triage refresh after an external cancel
-- A system-origin reconciliation is cancelled only by its business function
-- (bounce_cleared_check, cancel_payment_run, …). None of those is built in
-- this ring, so the door is shut for every caller, the guard role included.
-- ============================================================================
CREATE FUNCTION ledger.tg_r3_recon_origin_lock()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF OLD.status = 'ACTIVE' AND NEW.status = 'CANCELLED' AND OLD.origin_kind <> 'MANUAL' THEN
    RAISE EXCEPTION 'R3_RECON_SYSTEM_ORIGIN: reconciliation % was created by % and is cancelled only by its business function',
      OLD.id, OLD.origin_kind USING ERRCODE = '42501';
  END IF;
  IF (NEW.origin_kind, NEW.origin_id, NEW.recon_scope, NEW.approval_token_id)
     IS DISTINCT FROM (OLD.origin_kind, OLD.origin_id, OLD.recon_scope, OLD.approval_token_id) THEN
    RAISE EXCEPTION 'R3_RECON_ORIGIN_IMMUTABLE' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r3_recon_origin_lock
  BEFORE UPDATE ON ledger.reconciliations
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_recon_origin_lock();
ALTER TABLE ledger.reconciliations ENABLE ALWAYS TRIGGER trg_r3_recon_origin_lock;

CREATE FUNCTION ledger.tg_r3_recon_cancel_triage()
RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF OLD.status = 'ACTIVE' AND NEW.status = 'CANCELLED' AND NEW.recon_layer = 'EXTERNAL' THEN
    UPDATE ledger.bank_feed_transactions t
       SET triage_status = CASE
             WHEN a.alloc = 0 THEN (CASE WHEN t.matched_rule_id IS NOT NULL THEN 'RULE_IDENTIFIED' ELSE 'OPEN' END)
             WHEN a.alloc >= t.amount_minor THEN 'RECONCILED' ELSE 'PARTIALLY_RECONCILED' END
      FROM (SELECT e0.bank_feed_tx_id AS tx_id,
                   COALESCE(sum(abs(COALESCE(e.allocated_fx_signed_minor, e.allocated_signed_agorot)))
                            FILTER (WHERE r.status = 'ACTIVE'), 0) AS alloc
              FROM ledger.external_recon_bank_lines e0
              LEFT JOIN ledger.external_recon_bank_lines e ON e.tenant_id = e0.tenant_id AND e.bank_feed_tx_id = e0.bank_feed_tx_id
              LEFT JOIN ledger.reconciliations r ON r.tenant_id = e.tenant_id AND r.id = e.reconciliation_id
             WHERE e0.tenant_id = NEW.tenant_id AND e0.reconciliation_id = NEW.id
             GROUP BY e0.bank_feed_tx_id) a
     WHERE t.tenant_id = NEW.tenant_id AND t.id = a.tx_id AND t.triage_status <> 'IGNORED_DUPLICATE';
  END IF;
  RETURN NULL;
END;
$$;
CREATE TRIGGER trg_r3_recon_cancel_triage
  AFTER UPDATE OF status ON ledger.reconciliations
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_recon_cancel_triage();
ALTER TABLE ledger.reconciliations ENABLE ALWAYS TRIGGER trg_r3_recon_cancel_triage;

-- ============================================================================
-- §5. bank_feed_tx_claims (#12, R3-ADJ-11): one business owner per bank line
-- ============================================================================
CREATE FUNCTION ledger.tg_r3_claims_gate()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'R3_CLAIM_APPEND_ONLY: release a claim instead' USING ERRCODE = '42501';
  END IF;
  IF current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'R3_CLAIM_SERVER_SIDE: claims are written by the settling business function (caller=%)', current_user
      USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'UPDATE' AND (
       OLD.status <> 'ACTIVE' OR NEW.status <> 'RELEASED'
    OR (NEW.bank_feed_tx_id, NEW.claim_kind, NEW.payment_run_id, NEW.payment_run_item_id, NEW.card_billing_cycle_id,
        NEW.acquirer_batch_id, NEW.treasury_transfer_id, NEW.statutory_payment_id, NEW.check_id, NEW.journal_entry_id,
        NEW.claimed_signed_minor, NEW.claimed_signed_base_agorot)
       IS DISTINCT FROM
       (OLD.bank_feed_tx_id, OLD.claim_kind, OLD.payment_run_id, OLD.payment_run_item_id, OLD.card_billing_cycle_id,
        OLD.acquirer_batch_id, OLD.treasury_transfer_id, OLD.statutory_payment_id, OLD.check_id, OLD.journal_entry_id,
        OLD.claimed_signed_minor, OLD.claimed_signed_base_agorot)) THEN
    RAISE EXCEPTION 'R3_CLAIM_IMMUTABLE: a claim only moves ACTIVE -> RELEASED' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r3_claims_a_gate
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.bank_feed_tx_claims
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_claims_gate();
ALTER TABLE ledger.bank_feed_tx_claims ENABLE ALWAYS TRIGGER trg_r3_claims_a_gate;

CREATE FUNCTION ledger.tg_r3_claims_validate()
RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_tx      RECORD;
  v_other   RECORD;
  v_run     UUID;
  v_sum     BIGINT;
BEGIN
  IF TG_OP = 'UPDATE' THEN
    RETURN NEW;  -- release only (gate); the ceiling can only shrink
  END IF;
  SELECT t.* INTO v_tx FROM ledger.bank_feed_transactions t
   WHERE t.tenant_id = NEW.tenant_id AND t.id = NEW.bank_feed_tx_id FOR UPDATE;
  IF v_tx.tx_status <> 'BOOKED' OR v_tx.quarantined OR v_tx.overlap_status NOT IN ('UNIQUE_OK','CONFIRMED_DISTINCT') THEN
    RAISE EXCEPTION 'R3_CLAIM_LINE_NOT_CLEAN: feed line % is % / %', NEW.bank_feed_tx_id, v_tx.tx_status, v_tx.overlap_status
      USING ERRCODE = '23514';
  END IF;
  IF sign(NEW.claimed_signed_minor) <> sign(v_tx.signed_amount_minor) THEN
    RAISE EXCEPTION 'R3_CLAIM_SIGN: claim sign differs from the feed line' USING ERRCODE = '23514';
  END IF;
  -- one owner per line. Kinds that may share one line among several owners of the SAME kind:
  -- many checks in one deposit, several cards in one bank charge, several items of ONE payment run.
  FOR v_other IN SELECT c.* FROM ledger.bank_feed_tx_claims c
                  WHERE c.tenant_id = NEW.tenant_id AND c.bank_feed_tx_id = NEW.bank_feed_tx_id AND c.status = 'ACTIVE'
  LOOP
    IF v_other.claim_kind <> NEW.claim_kind
       OR NEW.claim_kind NOT IN ('CHECK_MATURITY','CHECK_BOUNCE','CARD_CYCLE','PAYMENT_ITEM_SETTLEMENT','PAYMENT_ITEM_RETURN') THEN
      RAISE EXCEPTION 'R3_CLAIM_OWNER_CONFLICT: feed line % is already claimed by % (%)', NEW.bank_feed_tx_id, v_other.claim_kind,
        COALESCE(v_other.payment_run_id, v_other.payment_run_item_id, v_other.card_billing_cycle_id, v_other.acquirer_batch_id,
                 v_other.treasury_transfer_id, v_other.statutory_payment_id, v_other.check_id, v_other.journal_entry_id)
        USING ERRCODE = '23505';
    END IF;
    IF NEW.claim_kind IN ('PAYMENT_ITEM_SETTLEMENT','PAYMENT_ITEM_RETURN') THEN
      SELECT i.payment_run_id INTO v_run FROM ledger.payment_run_items i
       WHERE i.tenant_id = NEW.tenant_id AND i.id = v_other.payment_run_item_id;
      IF v_run IS DISTINCT FROM (SELECT i.payment_run_id FROM ledger.payment_run_items i
                                  WHERE i.tenant_id = NEW.tenant_id AND i.id = NEW.payment_run_item_id) THEN
        RAISE EXCEPTION 'R3_CLAIM_OWNER_CONFLICT: feed line % already settles items of another payment run', NEW.bank_feed_tx_id
          USING ERRCODE = '23505';
      END IF;
    END IF;
  END LOOP;
  SELECT COALESCE(sum(claimed_signed_minor), 0) INTO v_sum FROM ledger.bank_feed_tx_claims
   WHERE tenant_id = NEW.tenant_id AND bank_feed_tx_id = NEW.bank_feed_tx_id AND status = 'ACTIVE';
  IF abs(v_sum + NEW.claimed_signed_minor) > v_tx.amount_minor THEN
    RAISE EXCEPTION 'R3_CLAIM_OVER_ALLOCATION: feed line % amount %, claimed %, requested %',
      NEW.bank_feed_tx_id, v_tx.amount_minor, v_sum, NEW.claimed_signed_minor USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r3_claims_b_validate
  BEFORE INSERT OR UPDATE ON ledger.bank_feed_tx_claims
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_claims_validate();
ALTER TABLE ledger.bank_feed_tx_claims ENABLE ALWAYS TRIGGER trg_r3_claims_b_validate;

-- ============================================================================
-- §6. Doors shut for flows whose business functions are open in this ring
--     (#14 card cycle close, #36/WP-1 Masav debit runs, #31 forecast, #32 advance rates).
--     #18/#19 check maturity, #26–#30 WHT/102/FX reval, #31 statutory payments and
--     vat_filings are already guard-only by GRANT (0014): no tier role can write them.
-- ============================================================================
CREATE FUNCTION ledger.tg_r3_card_cycle_gate()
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
  IF (NEW.status, NEW.settlement_je_id, NEW.closed_by, NEW.closed_at, NEW.corporate_card_id)
     IS DISTINCT FROM (OLD.status, OLD.settlement_je_id, OLD.closed_by, OLD.closed_at, OLD.corporate_card_id) THEN
    RAISE EXCEPTION 'R3_CARD_CYCLE_SERVER_SIDE: close_card_cycle() is not available in this build (fail-closed)' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r3_card_cycle_gate
  BEFORE INSERT OR UPDATE ON ledger.card_billing_cycles
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_card_cycle_gate();
ALTER TABLE ledger.card_billing_cycles ENABLE ALWAYS TRIGGER trg_r3_card_cycle_gate;

CREATE FUNCTION ledger.tg_r3_masav_debit_gate()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_status TEXT;
BEGIN
  IF current_user = 'il_erp_guard' THEN
    RETURN COALESCE(NEW, OLD);
  END IF;
  IF TG_TABLE_NAME = 'masav_debit_runs' THEN
    IF TG_OP = 'INSERT' THEN
      IF NEW.status <> 'DRAFT' OR num_nonnulls(NEW.approved_payload_sha256, NEW.approval_token_id, NEW.approved_by,
                                               NEW.approved_at, NEW.dispatched_at, NEW.file_sha256) > 0 THEN
        RAISE EXCEPTION 'R3_DEBIT_RUN_SERVER_SIDE: debit runs start as DRAFT' USING ERRCODE = '42501';
      END IF;
      RETURN NEW;
    END IF;
    IF OLD.status <> 'DRAFT' THEN
      RAISE EXCEPTION 'R3_DEBIT_RUN_FROZEN: debit run % is %', OLD.id, OLD.status USING ERRCODE = '42501';
    END IF;
    IF (NEW.status, NEW.approved_payload_sha256, NEW.approval_token_id, NEW.approved_by, NEW.approved_at, NEW.dispatched_at,
        NEW.file_sha256, NEW.run_no, NEW.masav_serial_no)
       IS DISTINCT FROM
       (OLD.status, OLD.approved_payload_sha256, OLD.approval_token_id, OLD.approved_by, OLD.approved_at, OLD.dispatched_at,
        OLD.file_sha256, OLD.run_no, OLD.masav_serial_no) THEN
      RAISE EXCEPTION 'R3_DEBIT_RUN_SERVER_SIDE: the debit-run approval/dispatch functions are not available in this build (fail-closed)'
        USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  -- masav_debit_run_items: editable only while the parent run is DRAFT, and never carry settlement links
  SELECT r.status INTO v_status FROM ledger.masav_debit_runs r
   WHERE r.tenant_id = COALESCE(NEW.tenant_id, OLD.tenant_id) AND r.id = COALESCE(NEW.masav_debit_run_id, OLD.masav_debit_run_id);
  IF v_status IS DISTINCT FROM 'DRAFT' THEN
    RAISE EXCEPTION 'R3_DEBIT_RUN_FROZEN: debit run is %', v_status USING ERRCODE = '42501';
  END IF;
  IF TG_OP <> 'DELETE' AND (NEW.item_status <> 'INCLUDED'
       OR num_nonnulls(NEW.receipt_document_id, NEW.internal_recon_id, NEW.rejection_reason, NEW.rejection_reversal_je_id) > 0) THEN
    RAISE EXCEPTION 'R3_DEBIT_RUN_SERVER_SIDE: receipts, reconciliation and rejection are set by the kernel' USING ERRCODE = '42501';
  END IF;
  RETURN COALESCE(NEW, OLD);
END;
$$;
CREATE TRIGGER trg_r3_masav_debit_gate
  BEFORE INSERT OR UPDATE ON ledger.masav_debit_runs
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_masav_debit_gate();
ALTER TABLE ledger.masav_debit_runs ENABLE ALWAYS TRIGGER trg_r3_masav_debit_gate;
CREATE TRIGGER trg_r3_masav_debit_items_gate
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.masav_debit_run_items
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_masav_debit_gate();
ALTER TABLE ledger.masav_debit_run_items ENABLE ALWAYS TRIGGER trg_r3_masav_debit_items_gate;

-- #31-table: forecast items never sit on an INTERNAL_TRANSFER category (no double count)
CREATE FUNCTION ledger.tg_r3_forecast_item()
RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM ledger.cashflow_categories c
              WHERE c.tenant_id = NEW.tenant_id AND c.id = NEW.category_id AND c.direction = 'INTERNAL_TRANSFER') THEN
    RAISE EXCEPTION 'R3_FORECAST_INTERNAL_TRANSFER: transfers between own accounts are not cash flow' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r3_forecast_item
  BEFORE INSERT OR UPDATE OF category_id ON ledger.cashflow_forecast_items
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_forecast_item();
ALTER TABLE ledger.cashflow_forecast_items ENABLE ALWAYS TRIGGER trg_r3_forecast_item;

-- #32-table: an advance rate in effect is never rewritten retroactively; only effective_to may close it
CREATE FUNCTION ledger.tg_r3_advance_rate_history()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF OLD.effective_from <= (now() AT TIME ZONE 'Asia/Jerusalem')::date
     AND (NEW.effective_from, NEW.advance_mode, NEW.rate_bps, NEW.fixed_amount_agorot, NEW.ita_notice_ref)
         IS DISTINCT FROM (OLD.effective_from, OLD.advance_mode, OLD.rate_bps, OLD.fixed_amount_agorot, OLD.ita_notice_ref) THEN
    RAISE EXCEPTION 'R3_ADVANCE_RATE_RETROACTIVE: rate % is in effect since %; add a new row instead', OLD.id, OLD.effective_from
      USING ERRCODE = '42501';
  END IF;
  IF NEW.effective_to IS NOT NULL AND NEW.effective_to < (now() AT TIME ZONE 'Asia/Jerusalem')::date
     AND NEW.effective_to IS DISTINCT FROM OLD.effective_to THEN
    RAISE EXCEPTION 'R3_ADVANCE_RATE_RETROACTIVE: effective_to cannot be moved into the past' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r3_advance_rate_history
  BEFORE UPDATE ON ledger.tenant_tax_advance_rates
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_advance_rate_history();
ALTER TABLE ledger.tenant_tax_advance_rates ENABLE ALWAYS TRIGGER trg_r3_advance_rate_history;

-- ============================================================================
-- §7. Views
-- ============================================================================
-- R3-ADJ-15: non-secret connection health, readable by TIER1_RO / CPA under their own RLS
CREATE VIEW ledger.v_open_banking_health
WITH (security_invoker = true)
AS
SELECT c.tenant_id, c.id AS connection_id, c.environment, c.provider_kind, c.institution_code, c.connection_status,
       c.consent_valid_until, c.last_successful_sync_at, c.last_error_code,
       (c.last_successful_sync_at IS NULL
        OR c.last_successful_sync_at < now() - make_interval(hours => c.stale_after_hours)) AS is_stale,
       (c.consent_valid_until IS NOT NULL AND c.consent_valid_until < now() + interval '14 days') AS consent_expiring
  FROM ledger.open_banking_connections c;

-- Actual cash movements: BOOKED, not quarantined, not a suspected/confirmed duplicate,
-- and never an INTERNAL_TRANSFER category (R3-ADJ-14/22)
CREATE VIEW ledger.v_cashflow_actuals
WITH (security_invoker = true)
AS
SELECT t.tenant_id, COALESCE(t.value_date, t.booking_date) AS cash_date, t.currency_code, t.cashflow_category_id,
       count(*) AS tx_count, sum(t.signed_amount_minor)::bigint AS net_minor, sum(t.signed_base_agorot)::bigint AS net_base_agorot
  FROM ledger.bank_feed_transactions t
  LEFT JOIN ledger.cashflow_categories c ON c.tenant_id = t.tenant_id AND c.id = t.cashflow_category_id
 WHERE t.tx_status = 'BOOKED' AND NOT t.quarantined
   AND t.overlap_status IN ('UNIQUE_OK','CONFIRMED_DISTINCT')
   AND t.triage_status <> 'IGNORED_DUPLICATE'
   AND c.direction IS DISTINCT FROM 'INTERNAL_TRANSFER'
 GROUP BY t.tenant_id, COALESCE(t.value_date, t.booking_date), t.currency_code, t.cashflow_category_id;

GRANT SELECT ON ledger.v_open_banking_health, ledger.v_cashflow_actuals
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ============================================================================
-- §Z. ownership, PUBLIC revoke, grants
-- ============================================================================
DO $$
DECLARE f RECORD;
BEGIN
  FOR f IN SELECT p.oid::regprocedure AS sig FROM pg_proc p
            WHERE p.pronamespace = 'ledger'::regnamespace
              AND p.proname IN ('tg_r3_ext_lines_gate','tg_r3_ext_lines_validate','tg_r3_external_recon_shape',
                                'create_external_reconciliation','_r3_refresh_triage','tg_r3_recon_origin_lock',
                                'tg_r3_recon_cancel_triage','tg_r3_claims_gate','tg_r3_claims_validate','tg_r3_card_cycle_gate',
                                'tg_r3_masav_debit_gate','tg_r3_forecast_item','tg_r3_advance_rate_history')
  LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f.sig);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f.sig);
  END LOOP;
END
$$;
GRANT EXECUTE ON FUNCTION ledger.create_external_reconciliation(UUID, TEXT, UUID, DATE, JSONB, JSONB, UUID)
  TO il_erp_tier3_post, il_erp_guard;
GRANT EXECUTE ON FUNCTION ledger._r3_refresh_triage(UUID, UUID) TO il_erp_guard;
GRANT EXECUTE ON FUNCTION
  ledger.tg_r3_ext_lines_gate(), ledger.tg_r3_recon_origin_lock(), ledger.tg_r3_claims_gate(),
  ledger.tg_r3_card_cycle_gate(), ledger.tg_r3_masav_debit_gate(), ledger.tg_r3_advance_rate_history()
TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_treasury_worker, il_erp_guard, il_erp_owner;
GRANT EXECUTE ON FUNCTION
  ledger.tg_r3_ext_lines_validate(), ledger.tg_r3_external_recon_shape(), ledger.tg_r3_recon_cancel_triage(),
  ledger.tg_r3_claims_validate(), ledger.tg_r3_forecast_item()
TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_treasury_worker, il_erp_guard, il_erp_owner;
