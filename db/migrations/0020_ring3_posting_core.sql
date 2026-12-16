-- ============================================================================
-- 0020 — Ring 3 posting core + weaknesses (b) (c) (e)
-- ============================================================================
-- Shared kernel helpers used by every Ring 3 business function from 0021 on:
--   _r3_period            REGULAR fiscal period covering a date (P0002 if none)
--   _r3_prelock           canonical lock prefix: tenants -> users -> fiscal_years ->
--                         fiscal_periods -> gl_accounts (ranks 1-5, ORDER BY id, FOR SHARE)
--                         taken BEFORE a function locks its own rank-24..38 rows, so
--                         _post_entry_internal never takes a low rank late (#40)
--   _r3_post_je           guard-internal JE builder + poster, idempotent per
--                         (source_system 'TREASURY:%', external_ref)
--   _r3_system_recon      INTERNAL reconciliation stamped with origin_kind/origin_id
--   _r3_cancel_system_recon  permit row (backend pid + xact id + recon) then Ring 1
--                         cancel_reconciliation(); the permit is removed again
-- Weakness (b): tg_r3_recon_origin_lock honours a permit of THIS backend/xact only.
-- Weakness (c): external-match shape checked inline + one-sided = full allocation.
-- Weakness (e): a 700 allocation is capped by the 700's OPEN AP amount (INTERNAL
--               recons, so payments outside runs count) minus allocations of runs
--               that have not posted yet.
-- ============================================================================

-- §1. period + lock prefix -----------------------------------------------------
CREATE FUNCTION ledger._r3_period(p_tenant_id UUID, p_date DATE)
RETURNS ledger.fiscal_periods
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_fp ledger.fiscal_periods%ROWTYPE;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  SELECT * INTO v_fp FROM ledger.fiscal_periods
   WHERE tenant_id = p_tenant_id AND period_kind = 'REGULAR' AND p_date BETWEEN start_date AND end_date
   ORDER BY start_date DESC LIMIT 1;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R3_NO_PERIOD: no REGULAR fiscal period covers %', p_date USING ERRCODE = 'P0002';
  END IF;
  RETURN v_fp;
END;
$$;

CREATE FUNCTION ledger._r3_prelock(p_tenant_id UUID, p_actor UUID, p_dates DATE[], p_accounts UUID[])
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  -- rank 1 in the mode _post_entry_internal takes it later (FOR NO KEY UPDATE): taking SHARE here and
  -- upgrading at the post deadlocks two posters that both hold SHARE (found by the full #40 race)
  PERFORM 1 FROM ledger.tenants WHERE id = p_tenant_id FOR NO KEY UPDATE;                           -- rank 1
  PERFORM 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = p_actor FOR SHARE;             -- rank 2
  PERFORM 1 FROM ledger.fiscal_years y                                                              -- rank 3
   WHERE y.tenant_id = p_tenant_id
     AND y.id IN (SELECT p.fiscal_year_id FROM ledger.fiscal_periods p
                   WHERE p.tenant_id = p_tenant_id AND p.period_kind = 'REGULAR'
                     AND EXISTS (SELECT 1 FROM unnest(p_dates) d WHERE d BETWEEN p.start_date AND p.end_date))
   ORDER BY y.id FOR SHARE;
  PERFORM 1 FROM ledger.fiscal_periods p                                                            -- rank 4
   WHERE p.tenant_id = p_tenant_id AND p.period_kind = 'REGULAR'
     AND EXISTS (SELECT 1 FROM unnest(p_dates) d WHERE d BETWEEN p.start_date AND p.end_date)
   ORDER BY p.id FOR SHARE;
  PERFORM 1 FROM ledger.gl_accounts a                                                               -- rank 5
   WHERE a.tenant_id = p_tenant_id AND a.id = ANY (p_accounts)
   ORDER BY a.id FOR SHARE;
END;
$$;

-- system-role GL account (P0002 when the tenant has not mapped it)
CREATE FUNCTION ledger._r3_role_account(p_tenant_id UUID, p_role TEXT)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_id UUID;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  SELECT id INTO v_id FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND system_role = p_role AND is_active;
  IF v_id IS NULL THEN
    RAISE EXCEPTION 'R3_SYSTEM_ACCOUNT_MISSING: no active GL account carries system_role %', p_role USING ERRCODE = 'P0002';
  END IF;
  RETURN v_id;
END;
$$;

-- §2. guard-internal journal entry ----------------------------------------------
-- p_lines: [{account_id, side DEBIT|CREDIT, amount (agorot; negative flips the side; 0 skipped),
--            fx_currency_code?, fx_amount_minor?, fx_rate_micros?, memo?}]
CREATE FUNCTION ledger._r3_post_je(
  p_tenant_id UUID, p_actor UUID, p_mode TEXT, p_date DATE, p_desc TEXT,
  p_source TEXT, p_ext_ref TEXT, p_lines JSONB, p_source_doc UUID)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_fp  ledger.fiscal_periods%ROWTYPE;
  v_je  UUID;
  v_no  INTEGER := 0;
  v_l   RECORD;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  IF p_source IS NULL OR p_source NOT LIKE 'TREASURY:%' OR p_ext_ref IS NULL THEN
    RAISE EXCEPTION 'R3_JE_SOURCE_REQUIRED: treasury entries carry source_system TREASURY:* and an external_ref' USING ERRCODE = '22023';
  END IF;
  SELECT id INTO v_je FROM ledger.journal_entries
   WHERE tenant_id = p_tenant_id AND source_system = p_source AND external_ref = p_ext_ref;
  IF FOUND THEN
    RETURN v_je;  -- idempotent: a replayed business call never posts twice
  END IF;
  v_fp := ledger._r3_period(p_tenant_id, p_date);
  PERFORM ledger._r3_prelock(p_tenant_id, p_actor, ARRAY[p_date],
    ARRAY(SELECT DISTINCT (e->>'account_id')::uuid FROM jsonb_array_elements(p_lines) e));
  v_je := ledger.gen_uuid_v7();
  INSERT INTO ledger.journal_entries (id, tenant_id, fiscal_year_id, fiscal_period_id, status, sign_mode, entry_mode,
    entry_type_label, posting_date, doc_date, value_date, description, source_system, external_ref, source_doc_id, created_by)
  VALUES (v_je, p_tenant_id, v_fp.fiscal_year_id, v_fp.id, 'DRAFT', 'POSITIVE', p_mode,
    left(p_mode, 15), p_date, p_date, p_date, left(p_desc, 50), p_source, left(p_ext_ref, 64), p_source_doc, p_actor);
  FOR v_l IN SELECT (e->>'account_id')::uuid AS acct, e->>'side' AS side, (e->>'amount')::bigint AS amt,
                    e->>'fx_currency_code' AS fxc, (e->>'fx_amount_minor')::bigint AS fxa, (e->>'fx_rate_micros')::bigint AS fxr,
                    e->>'memo' AS memo
               FROM jsonb_array_elements(p_lines) WITH ORDINALITY AS x(e, n)
              WHERE COALESCE((e->>'amount')::bigint, 0) <> 0
              ORDER BY n
  LOOP
    v_no := v_no + 1;
    INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot,
      fx_currency_code, fx_amount_minor, fx_rate_micros, line_memo)
    VALUES (p_tenant_id, v_je, v_no, v_l.acct,
      CASE WHEN v_l.amt > 0 THEN v_l.side WHEN v_l.side = 'DEBIT' THEN 'CREDIT' ELSE 'DEBIT' END,
      abs(v_l.amt), v_l.fxc, abs(v_l.fxa), v_l.fxr, left(v_l.memo, 50));
  END LOOP;
  PERFORM ledger._post_entry_internal(p_tenant_id, v_je, p_actor, NULL, NULL, true, NULL);
  RETURN v_je;
END;
$$;

-- first line of a JE on an account/side (NULL when absent)
CREATE FUNCTION ledger._r3_je_line(p_tenant_id UUID, p_je_id UUID, p_account_id UUID, p_side TEXT)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_id UUID;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  SELECT id INTO v_id FROM ledger.journal_lines
   WHERE tenant_id = p_tenant_id AND journal_entry_id = p_je_id AND account_id = p_account_id AND side = p_side
   ORDER BY line_no LIMIT 1;
  RETURN v_id;
END;
$$;

-- §3. system-origin INTERNAL reconciliation --------------------------------------
-- p_lines: [{journal_line_id, allocated_signed_agorot, allocated_fx_signed_minor?}]
CREATE FUNCTION ledger._r3_system_recon(
  p_tenant_id UUID, p_account_id UUID, p_date DATE, p_origin_kind TEXT, p_origin_id UUID, p_actor UUID, p_lines JSONB)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_id    UUID := ledger.gen_uuid_v7();
  v_no    BIGINT;
  v_item  RECORD;
  v_jl    RECORD;
  v_used  BIGINT;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  IF p_origin_kind IS NULL OR p_origin_kind = 'MANUAL' OR p_origin_id IS NULL THEN
    RAISE EXCEPTION 'R3_SYSTEM_RECON_ORIGIN: a system reconciliation names its business origin' USING ERRCODE = '22023';
  END IF;
  -- rank 51 / 52: entries FOR SHARE, lines FOR UPDATE, id order (same as Ring 1 create_reconciliation)
  PERFORM 1 FROM ledger.journal_entries je
   WHERE je.tenant_id = p_tenant_id
     AND je.id IN (SELECT jl.journal_entry_id FROM ledger.journal_lines jl
                    WHERE jl.tenant_id = p_tenant_id
                      AND jl.id IN (SELECT (e->>'journal_line_id')::uuid FROM jsonb_array_elements(p_lines) e))
   ORDER BY je.id FOR SHARE;
  PERFORM 1 FROM ledger.journal_lines jl
   WHERE jl.tenant_id = p_tenant_id
     AND jl.id IN (SELECT (e->>'journal_line_id')::uuid FROM jsonb_array_elements(p_lines) e)
   ORDER BY jl.id FOR UPDATE;
  FOR v_item IN SELECT (e->>'journal_line_id')::uuid AS jl_id, (e->>'allocated_signed_agorot')::bigint AS alloc,
                       (e->>'allocated_fx_signed_minor')::bigint AS alloc_fx
                  FROM jsonb_array_elements(p_lines) e ORDER BY 1
  LOOP
    SELECT jl.*, je.status AS je_status INTO v_jl
      FROM ledger.journal_lines jl JOIN ledger.journal_entries je ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
     WHERE jl.tenant_id = p_tenant_id AND jl.id = v_item.jl_id;
    IF NOT FOUND OR v_jl.je_status <> 'POSTED' OR v_jl.account_id <> p_account_id THEN
      RAISE EXCEPTION 'R3_SYSTEM_RECON_LINE: % is not a POSTED line of the reconciled account', v_item.jl_id USING ERRCODE = '23514';
    END IF;
    IF v_item.alloc = 0 OR sign(v_item.alloc) <> (CASE v_jl.side WHEN 'DEBIT' THEN 1 ELSE -1 END) THEN
      RAISE EXCEPTION 'R3_SYSTEM_RECON_SIGN: allocation sign differs from line %', v_item.jl_id USING ERRCODE = '23514';
    END IF;
    SELECT COALESCE(sum(rl.allocated_signed_agorot), 0) INTO v_used
      FROM ledger.reconciliation_lines rl JOIN ledger.reconciliations r ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
     WHERE rl.tenant_id = p_tenant_id AND rl.journal_line_id = v_item.jl_id AND r.status = 'ACTIVE' AND r.recon_layer = 'INTERNAL';
    IF abs(v_used + v_item.alloc) > v_jl.base_amount_agorot THEN
      RAISE EXCEPTION 'R3_SYSTEM_RECON_OVER_ALLOCATION: line % has %, already %, requested %',
        v_item.jl_id, v_jl.base_amount_agorot, v_used, v_item.alloc USING ERRCODE = '23514';
    END IF;
  END LOOP;
  UPDATE ledger.sequence_counters SET last_value = last_value + 1
   WHERE tenant_id = p_tenant_id AND scope_key = 'RECON_INTERNAL' RETURNING last_value INTO v_no;
  IF v_no IS NULL THEN
    INSERT INTO ledger.sequence_counters (tenant_id, scope_key, last_value) VALUES (p_tenant_id, 'RECON_INTERNAL', 1)
    ON CONFLICT (tenant_id, scope_key) DO UPDATE SET last_value = ledger.sequence_counters.last_value + 1
    RETURNING last_value INTO v_no;
  END IF;
  INSERT INTO ledger.reconciliations (id, tenant_id, recon_scope, recon_no, account_id, recon_date, created_by, origin_kind, origin_id)
  VALUES (v_id, p_tenant_id, 'INTERNAL', v_no, p_account_id, p_date, p_actor, p_origin_kind, p_origin_id);
  INSERT INTO ledger.reconciliation_lines (tenant_id, reconciliation_id, journal_line_id, allocated_signed_agorot, allocated_fx_signed_minor)
  SELECT p_tenant_id, v_id, (e->>'journal_line_id')::uuid, (e->>'allocated_signed_agorot')::bigint, (e->>'allocated_fx_signed_minor')::bigint
    FROM jsonb_array_elements(p_lines) e ORDER BY 3;
  RETURN v_id;
END;
$$;

-- §4. weakness (b): business cancel of a system-origin reconciliation -------------
CREATE FUNCTION ledger._r3_cancel_system_recon(p_tenant_id UUID, p_recon_id UUID, p_actor UUID)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  IF p_recon_id IS NULL THEN
    RETURN;
  END IF;
  INSERT INTO ledger._r3_cancel_permits (tenant_id, backend_pid, tx_id, recon_id)
  VALUES (p_tenant_id, pg_backend_pid(), pg_current_xact_id(), p_recon_id);
  PERFORM ledger.cancel_reconciliation(p_tenant_id, p_recon_id, p_actor, NULL, NULL, NULL, NULL);
  DELETE FROM ledger._r3_cancel_permits
   WHERE backend_pid = pg_backend_pid() AND tx_id = pg_current_xact_id() AND recon_id = p_recon_id;
END;
$$;

CREATE OR REPLACE FUNCTION ledger.tg_r3_recon_origin_lock()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  -- a system-origin reconciliation is cancelled only inside its business function, which writes a
  -- permit for THIS backend + THIS transaction + THIS reconciliation first (R3-ADJ-11, weakness b)
  IF OLD.status = 'ACTIVE' AND NEW.status = 'CANCELLED' AND OLD.origin_kind <> 'MANUAL'
     AND NOT EXISTS (SELECT 1 FROM ledger._r3_cancel_permits p
                      WHERE p.backend_pid = pg_backend_pid() AND p.tx_id = pg_current_xact_id()
                        AND p.recon_id = OLD.id AND p.tenant_id = OLD.tenant_id) THEN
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

-- §5. weakness (e): open balance of a 700 = its open AP amount minus not-yet-posted run allocations
CREATE FUNCTION ledger._r3_doc_ap_open(p_tenant_id UUID, p_doc_id UUID)
RETURNS BIGINT
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_open BIGINT;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  SELECT COALESCE(sum(jl.base_amount_agorot + COALESCE((
           SELECT sum(rl.allocated_signed_agorot) FROM ledger.reconciliation_lines rl
             JOIN ledger.reconciliations r ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
            WHERE rl.tenant_id = jl.tenant_id AND rl.journal_line_id = jl.id AND r.status = 'ACTIVE' AND r.recon_layer = 'INTERNAL'), 0)), 0)
    INTO v_open
    FROM ledger.documents d
    JOIN ledger.suppliers s ON s.tenant_id = d.tenant_id AND s.id = d.supplier_id
    JOIN ledger.journal_entries je ON je.tenant_id = d.tenant_id AND je.source_doc_id = d.id AND je.status = 'POSTED'
                                  AND je.entry_mode = 'SUPPLIER_INVOICE'
    JOIN ledger.journal_lines jl ON jl.tenant_id = je.tenant_id AND jl.journal_entry_id = je.id
                                AND jl.account_id = s.gl_account_id AND jl.side = 'CREDIT'
   WHERE d.tenant_id = p_tenant_id AND d.id = p_doc_id;
  RETURN v_open;
END;
$$;

-- the 700's AP credit line(s) (the payment reconciles against these)
CREATE FUNCTION ledger._r3_doc_ap_lines(p_tenant_id UUID, p_doc_id UUID)
RETURNS TABLE (journal_line_id UUID, open_agorot BIGINT)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  RETURN QUERY
  SELECT jl.id, (jl.base_amount_agorot + COALESCE((
           SELECT sum(rl.allocated_signed_agorot) FROM ledger.reconciliation_lines rl
             JOIN ledger.reconciliations r ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
            WHERE rl.tenant_id = jl.tenant_id AND rl.journal_line_id = jl.id AND r.status = 'ACTIVE' AND r.recon_layer = 'INTERNAL'), 0))::bigint
    FROM ledger.documents d
    JOIN ledger.suppliers s ON s.tenant_id = d.tenant_id AND s.id = d.supplier_id
    JOIN ledger.journal_entries je ON je.tenant_id = d.tenant_id AND je.source_doc_id = d.id AND je.status = 'POSTED'
                                  AND je.entry_mode = 'SUPPLIER_INVOICE'
    JOIN ledger.journal_lines jl ON jl.tenant_id = je.tenant_id AND jl.journal_entry_id = je.id
                                AND jl.account_id = s.gl_account_id AND jl.side = 'CREDIT'
   WHERE d.tenant_id = p_tenant_id AND d.id = p_doc_id
   ORDER BY jl.id;
END;
$$;

CREATE OR REPLACE FUNCTION ledger.tg_r3_allocation_open_balance()
RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_doc       RECORD;
  v_item_sup  UUID;
  v_item_ccy  CHAR(3);
  v_expect    BIGINT;
  v_pending   BIGINT;
  v_open      BIGINT;
BEGIN
  IF NEW.allocation_target_kind <> 'SUPPLIER_DOC_700' THEN
    RETURN NEW;
  END IF;
  SELECT supplier_id, fx_currency_code INTO v_item_sup, v_item_ccy FROM ledger.payment_run_items
   WHERE tenant_id = NEW.tenant_id AND id = NEW.payment_run_item_id;
  SELECT id, status, supplier_id, total_inc_vat_agorot, currency_code, fx_total_minor INTO v_doc FROM ledger.documents
   WHERE tenant_id = NEW.tenant_id AND id = NEW.supplier_document_id FOR UPDATE;
  IF v_doc.status IS DISTINCT FROM 'FINALIZED' THEN
    RAISE EXCEPTION 'R3_ALLOCATION_DOC_NOT_FINAL: only a FINALIZED 700 can be paid' USING ERRCODE = '23514';
  END IF;
  IF v_doc.supplier_id IS DISTINCT FROM v_item_sup OR NEW.supplier_id IS DISTINCT FROM v_item_sup THEN
    RAISE EXCEPTION 'R3_ALLOCATION_SUPPLIER_MISMATCH: the 700 belongs to another supplier' USING ERRCODE = '23514';
  END IF;
  -- FX 700: the base amount is tied to the 700's own booked rate, so paying the full foreign amount
  -- always closes the full base amount (otherwise a 1-agora base would leave the 700 open and payable again)
  IF v_doc.currency_code <> 'ILS' OR v_item_ccy IS NOT NULL OR NEW.allocated_fx_minor IS NOT NULL THEN
    IF v_doc.currency_code = 'ILS' OR v_item_ccy IS DISTINCT FROM v_doc.currency_code OR NEW.allocated_fx_minor IS NULL THEN
      RAISE EXCEPTION 'R3_ALLOCATION_FX_MISMATCH: 700 is %, item pays %', v_doc.currency_code, COALESCE(v_item_ccy, 'ILS')
        USING ERRCODE = '23514';
    END IF;
    v_expect := ledger.round_half_up_div(v_doc.total_inc_vat_agorot::numeric * NEW.allocated_fx_minor, v_doc.fx_total_minor);
    IF abs(NEW.allocated_gross_agorot - v_expect) > 1 THEN
      RAISE EXCEPTION 'R3_ALLOCATION_FX_BASE_MISMATCH: % minor of the 700 is % agorot at its booked rate, not %',
        NEW.allocated_fx_minor, v_expect, NEW.allocated_gross_agorot USING ERRCODE = '23514';
    END IF;
  END IF;
  -- weakness (e): the AP subledger is the truth. Its open amount already nets every payment that was
  -- reconciled to the 700 (dispatched runs, manual payments, set-offs). Runs that have not posted yet
  -- (DRAFT / PENDING_APPROVAL / APPROVED, item still INCLUDED) are subtracted on top.
  v_open := ledger._r3_doc_ap_open(NEW.tenant_id, NEW.supplier_document_id);
  SELECT COALESCE(sum(a.allocated_gross_agorot), 0) INTO v_pending
    FROM ledger.payment_run_item_allocations a
    JOIN ledger.payment_run_items i ON i.tenant_id = a.tenant_id AND i.id = a.payment_run_item_id
    JOIN ledger.payment_runs r ON r.tenant_id = i.tenant_id AND r.id = i.payment_run_id
   WHERE a.tenant_id = NEW.tenant_id AND a.supplier_document_id = NEW.supplier_document_id AND a.id <> NEW.id
     AND r.status IN ('DRAFT','PENDING_APPROVAL','APPROVED') AND i.item_status = 'INCLUDED';
  IF v_pending + NEW.allocated_gross_agorot > v_open THEN
    RAISE EXCEPTION 'R3_ALLOCATION_EXCEEDS_OPEN_BALANCE: 700 % AP open %, in unposted runs %, requested %', NEW.supplier_document_id,
      v_open, v_pending, NEW.allocated_gross_agorot USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;

CREATE FUNCTION ledger._r3_check_external_shape(p_tenant_id UUID, p_recon_id UUID)
RETURNS VOID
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
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  SELECT * INTO v_r FROM ledger.reconciliations WHERE tenant_id = p_tenant_id AND id = p_recon_id;
  IF v_r.recon_layer <> 'EXTERNAL' OR v_r.status <> 'ACTIVE' THEN
    RETURN;
  END IF;
  SELECT count(*), COALESCE(sum(allocated_signed_agorot), 0), COALESCE(sum(allocated_fx_signed_minor), 0)
    INTO v_bank_n, v_bank_ils, v_bank_fx
    FROM ledger.external_recon_bank_lines WHERE tenant_id = p_tenant_id AND reconciliation_id = p_recon_id;
  SELECT count(*), COALESCE(sum(allocated_signed_agorot), 0), COALESCE(sum(allocated_fx_signed_minor), 0)
    INTO v_gl_n, v_gl_ils, v_gl_fx
    FROM ledger.reconciliation_lines WHERE tenant_id = p_tenant_id AND reconciliation_id = p_recon_id;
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
     WHERE e.tenant_id = p_tenant_id AND e.reconciliation_id = p_recon_id ORDER BY t.id LIMIT 1;
    SELECT t.* INTO v_b FROM ledger.external_recon_bank_lines e JOIN ledger.bank_feed_transactions t
      ON t.tenant_id = e.tenant_id AND t.id = e.bank_feed_tx_id
     WHERE e.tenant_id = p_tenant_id AND e.reconciliation_id = p_recon_id ORDER BY t.id DESC LIMIT 1;
    IF v_a.direction = v_b.direction OR v_a.amount_minor <> v_b.amount_minor OR v_a.currency_code <> v_b.currency_code
       OR v_bank_ils <> 0 OR v_bank_fx <> 0
       OR COALESCE(v_a.bank_account_id, v_a.corporate_card_id) <> COALESCE(v_b.bank_account_id, v_b.corporate_card_id) THEN
      RAISE EXCEPTION 'R3_EXT_ONESIDED_NOT_MIRROR: the two lines must be an exact +/- pair on one account, fully allocated'
        USING ERRCODE = '23514';
    END IF;
    -- R3 weakness (c): a one-sided pair is matched in full, never a slice of each line
    IF EXISTS (SELECT 1 FROM ledger.external_recon_bank_lines e JOIN ledger.bank_feed_transactions t
                 ON t.tenant_id = e.tenant_id AND t.id = e.bank_feed_tx_id
                WHERE e.tenant_id = p_tenant_id AND e.reconciliation_id = p_recon_id
                  AND COALESCE(e.allocated_fx_signed_minor, e.allocated_signed_agorot) <> t.signed_amount_minor) THEN
      RAISE EXCEPTION 'R3_EXT_ONESIDED_PARTIAL: each line of a one-sided pair must be allocated in full' USING ERRCODE = '23514';
    END IF;
    IF abs(COALESCE(v_a.value_date, v_a.booking_date) - COALESCE(v_b.value_date, v_b.booking_date)) > 5 THEN
      RAISE EXCEPTION 'R3_EXT_ONESIDED_WINDOW: value dates % and % are more than 5 days apart',
        COALESCE(v_a.value_date, v_a.booking_date), COALESCE(v_b.value_date, v_b.booking_date) USING ERRCODE = '23514';
    END IF;
    v_token_ok := v_r.approval_token_id IS NOT NULL AND EXISTS (
      SELECT 1 FROM ledger.approval_tokens k
       WHERE k.tenant_id = p_tenant_id AND k.id = v_r.approval_token_id
         AND k.action_type = 'MANUAL_BANK_MATCH_OVERRIDE' AND k.consumed_at IS NOT NULL);
    IF NOT v_token_ok AND (COALESCE(v_a.entry_reference, '') = '' OR v_a.entry_reference IS DISTINCT FROM v_b.entry_reference) THEN
      RAISE EXCEPTION 'R3_EXT_ONESIDED_NEEDS_OVERRIDE: different entry_reference needs a MANUAL_BANK_MATCH_OVERRIDE token'
        USING ERRCODE = '42501';
    END IF;
  END IF;
END;
$$;

CREATE OR REPLACE FUNCTION ledger.tg_r3_external_recon_shape()
RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  -- defence in depth at COMMIT; create_external_reconciliation() already ran the same check inline
  PERFORM ledger._r3_check_external_shape(NEW.tenant_id, NEW.id);
  RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION ledger.create_external_reconciliation(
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

  -- R3 weakness (c): balance / one-sided shape enforced inline, not only at COMMIT
  PERFORM ledger._r3_check_external_shape(p_tenant_id, v_id);
  PERFORM ledger._r3_refresh_triage(p_tenant_id, v_id);
  RETURN QUERY SELECT v_id, v_no;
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
              AND p.proname IN ('_r3_period','_r3_prelock','_r3_role_account','_r3_post_je','_r3_je_line',
                                '_r3_system_recon','_r3_cancel_system_recon','tg_r3_recon_origin_lock',
                                '_r3_doc_ap_open','_r3_doc_ap_lines','tg_r3_allocation_open_balance',
                                '_r3_check_external_shape','tg_r3_external_recon_shape','create_external_reconciliation')
  LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f.sig);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f.sig);
  END LOOP;
END
$$;
-- internal helpers: guard only (business functions run as il_erp_guard)
GRANT EXECUTE ON FUNCTION
  ledger._r3_period(UUID, DATE), ledger._r3_prelock(UUID, UUID, DATE[], UUID[]), ledger._r3_role_account(UUID, TEXT),
  ledger._r3_post_je(UUID, UUID, TEXT, DATE, TEXT, TEXT, TEXT, JSONB, UUID), ledger._r3_je_line(UUID, UUID, UUID, TEXT),
  ledger._r3_system_recon(UUID, UUID, DATE, TEXT, UUID, UUID, JSONB), ledger._r3_cancel_system_recon(UUID, UUID, UUID),
  ledger._r3_doc_ap_open(UUID, UUID), ledger._r3_doc_ap_lines(UUID, UUID)
TO il_erp_guard;
-- read-only AP open amount is also useful to the tier-3 UI
GRANT EXECUTE ON FUNCTION ledger._r3_doc_ap_open(UUID, UUID) TO il_erp_tier3_post;
-- the shape check runs from an invoker trigger, so every writer role needs it
GRANT EXECUTE ON FUNCTION ledger._r3_check_external_shape(UUID, UUID), ledger.tg_r3_external_recon_shape()
TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_treasury_worker, il_erp_guard, il_erp_owner;
GRANT EXECUTE ON FUNCTION ledger.create_external_reconciliation(UUID, TEXT, UUID, DATE, JSONB, JSONB, UUID)
  TO il_erp_tier3_post, il_erp_guard;
GRANT EXECUTE ON FUNCTION ledger.tg_r3_recon_origin_lock()
TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_treasury_worker, il_erp_guard, il_erp_owner;
