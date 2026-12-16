-- ============================================================================
-- 0930 — BH-137: a period close, a fiscal year close or a VAT lock cannot strand a document that waits for its
-- allocation number (PENDING_SHAAM).
--
-- Defect. A service 305 (no stock line) above the allocation threshold, dated 2026-09-15, was PENDING_SHAAM (number
--   taken, no entry; the entry is posted at approval with the document posting date).
--   (1) ledger.close_period(period 2026-09, 'CLOSED') succeeded. ledger.record_shaam_outcome APPROVED was then refused
--       42501 PERIOD_CLOSED (SOFT_CLOSED: PERIOD_SOFT_CLOSED) by ledger._post_entry_internal. The document kept its
--       number and waited until a console-approved reopen.
--   (2) ledger.close_fiscal_year(2026) succeeded and posted the closing entry. ledger.reopen_period refuses a REGULAR
--       period of a CLOSED fiscal year and _post_entry_internal refuses FISCAL_YEAR_CLOSED, so the approval could
--       never post: the numbered document was stranded for good.
--   (3) ledger.lock_vat_period counted waiting documents by vat_period_id only (0303), so a waiting document with a
--       NULL VAT period (or another one) did not block the lock of the month of its posting date.
--   0860 (BH-105) held rule (1) only for a document with stock (ledger.inventory_pending_stock_holds).
-- Rule. Compliance matrix C-15 (two-phase finalization: the number first, the posting on approval; the flow must be
--   able to finish), C-01, C-20.
--
-- Fix.
--   a. ledger.tg_r4a_period_close_pending_stock (trigger trg_r4a_period_close_pending_stock, BEFORE UPDATE OF gl_status
--      ON fiscal_periods, WHEN OLD OPEN -> NEW not OPEN on a REGULAR period; trigger unchanged): after the 0860 stock
--      check (kept first, same code and text), a second check refuses the transition while any PENDING_SHAAM document
--      of the tenant has its posting_date in the period: 23514 PERIOD_CLOSE_PENDING_SHAAM, which names the first such
--      document (posting date, then id). A stock document still gets PERIOD_CLOSE_PENDING_SHAAM_STOCK.
--   b. ledger.tg_r4_fiscal_year_close_gate (trigger trg_r4_fiscal_year_close_gate, BEFORE UPDATE OF status ON
--      fiscal_years, WHEN NEW CLOSED and OLD not CLOSED; trigger unchanged): before the pack hooks
--      (ledger.r4_before_close_fiscal_year), the transition is refused while any PENDING_SHAAM document of the tenant
--      has its posting_date in [start_date, end_date] of the year: 23514 FISCAL_YEAR_CLOSE_PENDING_SHAAM, which names
--      the first such document. ledger.close_fiscal_year sets the status at its end, in the same transaction, so the
--      closing entry, its number and the period 14 status roll back with the refusal. A re-close of a year that is
--      already CLOSED does not fire the trigger (unchanged).
--   c. ledger.lock_vat_period: the PENDING_SHAAM count also takes a document whose posting_date is in a REGULAR fiscal
--      period of the VAT report period, whatever its vat_period_id (the old vat_period_id branch is kept). Same code
--      and text (PENDING_SHAAM_BLOCKS_VAT_LOCK: <n> PENDING_SHAAM document(s) exist in VAT period <p>); the text now
--      ends with the first such document.
--   FINALIZED and CANCELLED_BEFORE_ISSUE documents never block (status filter). A period, a year or a VAT period with
--   no waiting document closes or locks as before.
-- Concurrency.
--   a. close_period locks the period row FOR UPDATE before the UPDATE; finalize (ledger._r2_finalize_document_core)
--      locks the REGULAR period of the posting date FOR SHARE before it writes PENDING_SHAAM. The two are ordered: the
--      trigger query runs after the row lock and reads the commit of a pend that held it.
--   b. close_fiscal_year holds the year row FOR UPDATE; finalize does not lock the year row. The gate therefore locks
--      the REGULAR periods of the year FOR NO KEY UPDATE NOWAIT (ORDER BY id) before it reads: a finalize in flight in
--      that year holds its period FOR SHARE, so the close gets 40001 FISCAL_YEAR_CLOSE_LOCK_RETRY at once (never a
--      wait, so no deadlock with a finalize that later locks the year row); a finalize that starts after the lock
--      waits for the close to commit. FOR NO KEY UPDATE does not conflict with the FOR KEY SHARE of a foreign key.
--   c. lock_vat_period locks the fiscal periods of the VAT report period FOR UPDATE; finalize locks the REGULAR period
--      of the posting date and the VAT period of the document FOR SHARE. Ordered as in a.
--   Not changed (owner question, finalize path of another task): a document that ENTERS PENDING_SHAAM with a posting
--   date in a period that is already SOFT_CLOSED or CLOSED, or in a year that is already CLOSED, is not refused at
--   finalize (the finalize core reads no gl_status; the 0860 pend gate is for stock only).
--
-- Functions replaced (each from pg_get_functiondef on a DB migrated through 0912, commit 832f109; signature, owner
-- il_erp_guard, SECURITY DEFINER, VOLATILE, search_path and grants kept; CREATE OR REPLACE keeps owner and ACL):
--   ledger.tg_r4a_period_close_pending_stock()                 (0860)
--   ledger.tg_r4_fiscal_year_close_gate()                       (0036)
--   ledger.lock_vat_period(uuid,character,uuid,boolean,uuid)   (0303 and later)
-- No new object, no new trigger, no new grant.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------------------- a. period close
CREATE OR REPLACE FUNCTION ledger.tg_r4a_period_close_pending_stock()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v RECORD;
BEGIN
  SELECT o.id, o.doc_type::text AS doc_type, o.doc_no::text AS doc_no, h.movement_date INTO v
    FROM ledger.inventory_pending_stock_holds h
    JOIN ledger.documents o ON o.tenant_id = h.tenant_id AND o.id = h.document_id
   WHERE h.tenant_id = NEW.tenant_id AND h.movement_date BETWEEN NEW.start_date AND NEW.end_date
     AND o.status = 'PENDING_SHAAM'
   ORDER BY h.movement_date, o.id
   LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'PERIOD_CLOSE_PENDING_SHAAM_STOCK: period % cannot leave OPEN: document % % (%) waits for its allocation number with stock dated %; record the allocation outcome first',
      NEW.period_code, v.doc_type, COALESCE(v.doc_no, ''), v.id, v.movement_date
      USING ERRCODE = '23514';
  END IF;
  -- 0930 (BH-137): every document that waits for its allocation number, with or without stock, by its posting date
  SELECT o.id, o.doc_type::text AS doc_type, o.doc_no::text AS doc_no, o.posting_date INTO v
    FROM ledger.documents o
   WHERE o.tenant_id = NEW.tenant_id AND o.status = 'PENDING_SHAAM'
     AND o.posting_date BETWEEN NEW.start_date AND NEW.end_date
   ORDER BY o.posting_date, o.id
   LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'PERIOD_CLOSE_PENDING_SHAAM: period % cannot leave OPEN: document % % (%) dated % waits for its allocation number; record the allocation outcome first',
      NEW.period_code, v.doc_type, COALESCE(v.doc_no, ''), v.id, v.posting_date
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$function$;

-- ---------------------------------------------------------------------------- b. fiscal year close
CREATE OR REPLACE FUNCTION ledger.tg_r4_fiscal_year_close_gate()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v RECORD;
BEGIN
  -- 0930 (BH-137): a year cannot close while a document of it waits for its allocation number. The REGULAR periods
  -- of the year are locked first (NOWAIT): a finalize in flight holds its period FOR SHARE.
  BEGIN
    PERFORM 1 FROM ledger.fiscal_periods
     WHERE tenant_id = NEW.tenant_id AND fiscal_year_id = NEW.id AND period_kind = 'REGULAR'
     ORDER BY id
     FOR NO KEY UPDATE NOWAIT;
  EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'FISCAL_YEAR_CLOSE_LOCK_RETRY: a document of fiscal year % is being finalized; retry the close',
      NEW.tax_year USING ERRCODE = '40001';
  END;
  SELECT o.id, o.doc_type::text AS doc_type, o.doc_no::text AS doc_no, o.posting_date INTO v
    FROM ledger.documents o
   WHERE o.tenant_id = NEW.tenant_id AND o.status = 'PENDING_SHAAM'
     AND o.posting_date BETWEEN NEW.start_date AND NEW.end_date
   ORDER BY o.posting_date, o.id
   LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'FISCAL_YEAR_CLOSE_PENDING_SHAAM: fiscal year % cannot close: document % % (%) dated % waits for its allocation number; record the allocation outcome first',
      NEW.tax_year, v.doc_type, COALESCE(v.doc_no, ''), v.id, v.posting_date
      USING ERRCODE = '23514';
  END IF;
  PERFORM ledger.r4_before_close_fiscal_year(NEW.tenant_id, NEW.id);
  RETURN NEW;
END;
$function$;

-- ---------------------------------------------------------------------------- c. VAT lock
CREATE OR REPLACE FUNCTION ledger.lock_vat_period(p_tenant_id uuid, p_vat_report_period character, p_actor_user_id uuid, p_allow_stale_6m boolean DEFAULT false, p_api_key_id uuid DEFAULT NULL::uuid)
 RETURNS integer
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant    UUID := ledger.current_tenant_id();
  v_period_ids    UUID[];
  v_max_end       DATE;
  v_pending_cnt   INT;
  v_pending       RECORD;
  v_bad_mc        RECORD;
  v_stale_cnt     INT;
  v_locked_cnt    INT;
  v_override_tok  UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible('LOCK_VAT_PERIOD', 'vat.lock_period');   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  PERFORM 1 FROM ledger.users
   WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR KEY SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Actor user % missing or inactive', p_actor_user_id USING ERRCODE = '42501';
  END IF;

  SELECT array_agg(id ORDER BY id), MAX(end_date)
    INTO v_period_ids, v_max_end
    FROM (
      SELECT id, end_date
        FROM ledger.fiscal_periods
       WHERE tenant_id = p_tenant_id
         AND vat_report_period = p_vat_report_period
       ORDER BY id
       FOR UPDATE
    ) locked_fp;

  IF v_period_ids IS NULL OR cardinality(v_period_ids) = 0 THEN
    RAISE EXCEPTION 'No fiscal_periods found for vat_report_period %', p_vat_report_period USING ERRCODE = 'P0002';
  END IF;

  -- 0930 (BH-137): a waiting document by its VAT period, or by its posting date in a month of the VAT report period
  SELECT COUNT(*) OVER () AS n, d.id, d.doc_type::text AS doc_type, d.doc_no::text AS doc_no, d.posting_date
    INTO v_pending
    FROM ledger.documents d
   WHERE d.tenant_id = p_tenant_id
     AND d.status = 'PENDING_SHAAM'
     AND (d.vat_period_id = ANY(v_period_ids)
          OR EXISTS (SELECT 1 FROM ledger.fiscal_periods fp
                      WHERE fp.tenant_id = p_tenant_id AND fp.id = ANY(v_period_ids) AND fp.period_kind = 'REGULAR'
                        AND d.posting_date BETWEEN fp.start_date AND fp.end_date))
   ORDER BY d.posting_date, d.id
   LIMIT 1;
  v_pending_cnt := COALESCE(v_pending.n, 0);

  IF v_pending_cnt > 0 THEN
    RAISE EXCEPTION 'PENDING_SHAAM_BLOCKS_VAT_LOCK: % PENDING_SHAAM document(s) exist in VAT period %; first: document % % (%) dated %',
      v_pending_cnt, p_vat_report_period, v_pending.doc_type, COALESCE(v_pending.doc_no, ''), v_pending.id, v_pending.posting_date
      USING ERRCODE = '23514';
  END IF;

  FOR v_bad_mc IN
    WITH posted_facts AS (
      SELECT jvf.*
        FROM ledger.journal_vat_facts jvf
        JOIN ledger.journal_entries je
          ON je.tenant_id = jvf.tenant_id AND je.id = jvf.journal_entry_id
       WHERE jvf.tenant_id = p_tenant_id
         AND jvf.vat_period_id = ANY(v_period_ids)
         AND je.status = 'POSTED'
         AND jvf.pcn874_tx_type IN ('M', 'C')
         AND COALESCE(jvf.storno_reason, '') <> 'ALLOCATION_REJECTED'
    )
    SELECT
      counterparty_vat_id,
      doc_ref,
      COALESCE(SUM(vat_deductible_agorot) FILTER (WHERE pcn874_tx_type = 'M'), 0) AS m_vat,
      COALESCE(SUM(vat_deductible_agorot) FILTER (WHERE pcn874_tx_type = 'C'), 0) AS c_vat
      FROM posted_facts
     GROUP BY counterparty_vat_id, doc_ref
    HAVING COALESCE(SUM(vat_deductible_agorot) FILTER (WHERE pcn874_tx_type = 'C'), 0)
         > COALESCE(SUM(vat_deductible_agorot) FILTER (WHERE pcn874_tx_type = 'M'), 0)
  LOOP
    RAISE EXCEPTION 'PCN874_215_MC_MISMATCH: Self-invoice C vat (%) exceeds M vat (%) for supplier % ref %',
      v_bad_mc.c_vat, v_bad_mc.m_vat, v_bad_mc.counterparty_vat_id, v_bad_mc.doc_ref
      USING ERRCODE = '23514';
  END LOOP;

  SELECT COUNT(*) INTO v_stale_cnt
    FROM ledger.journal_vat_facts jvf
    JOIN ledger.journal_entries je
      ON je.tenant_id = jvf.tenant_id AND je.id = jvf.journal_entry_id
   WHERE jvf.tenant_id = p_tenant_id
     AND jvf.vat_period_id = ANY(v_period_ids)
     AND je.status = 'POSTED'
     AND jvf.pcn874_tx_type IN ('T', 'K', 'R', 'P', 'H', 'C')
     AND jvf.doc_date < (v_max_end - INTERVAL '6 months')::date;

  IF v_stale_cnt > 0 THEN
    IF NOT p_allow_stale_6m THEN
      RAISE EXCEPTION 'PCN874_208_STALE_INPUT: % input VAT fact(s) older than 6 months before %', v_stale_cnt, v_max_end
        USING ERRCODE = '23514';
    END IF;

    -- REG-11 Governance: overriding 6-month stale inputs REQUIRES a valid unconsumed OVERRIDE_STALE_INPUT_6M token!
    SELECT id INTO v_override_tok
      FROM ledger.approval_tokens
     WHERE tenant_id = p_tenant_id
       AND action_type = 'OVERRIDE_STALE_INPUT_6M'
       AND target_id = v_period_ids[1]
       AND consumed_at IS NULL
       AND expires_at > now()
     ORDER BY created_at DESC
     LIMIT 1
     FOR UPDATE;

    IF v_override_tok IS NULL THEN
      RAISE EXCEPTION 'PCN874_208_OVERRIDE_TOKEN_REQUIRED: Overriding % stale (>6m) input VAT facts requires an active OVERRIDE_STALE_INPUT_6M approval_token',
        v_stale_cnt
        USING ERRCODE = '42501';
    END IF;

    UPDATE ledger.approval_tokens SET consumed_at = now()
     WHERE tenant_id = p_tenant_id AND id = v_override_tok;

    PERFORM ledger.append_audit_event(
      p_tenant_id, 'VAT_STALE_6M_OVERRIDE', 'fiscal_periods', v_period_ids[1],
      p_actor_user_id, NULL, p_api_key_id,
      jsonb_build_object('vat_report_period', p_vat_report_period, 'stale_count', v_stale_cnt, 'approval_token_id', v_override_tok)
    );
  END IF;

  UPDATE ledger.fiscal_periods
     SET vat_status    = 'LOCKED',
         vat_locked_at = COALESCE(vat_locked_at, now()),
         vat_locked_by = COALESCE(vat_locked_by, p_actor_user_id)
   WHERE tenant_id = p_tenant_id
     AND id = ANY(v_period_ids)
     AND vat_status = 'OPEN';

  GET DIAGNOSTICS v_locked_cnt = ROW_COUNT;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'VAT_PERIOD_LOCKED', 'fiscal_periods', v_period_ids[1],
    p_actor_user_id, NULL, p_api_key_id,
    jsonb_build_object('vat_report_period', p_vat_report_period, 'periods_locked', v_locked_cnt)
  );

  RETURN v_locked_cnt;
END;
$function$;

-- ---------------------------------------------------------------------------- self-check
DO $$
DECLARE
  v_bad TEXT;
BEGIN
  SELECT string_agg(p.oid::regprocedure::text, ', ') INTO v_bad
    FROM pg_proc p
   WHERE p.oid IN ('ledger.tg_r4a_period_close_pending_stock()'::regprocedure,
                   'ledger.tg_r4_fiscal_year_close_gate()'::regprocedure,
                   'ledger.lock_vat_period(uuid,character,uuid,boolean,uuid)'::regprocedure)
     AND (pg_get_userbyid(p.proowner) <> 'il_erp_guard' OR NOT p.prosecdef OR p.provolatile <> 'v' OR p.proconfig IS NULL
          OR has_function_privilege('public', p.oid, 'EXECUTE'));
  IF v_bad IS NOT NULL THEN
    RAISE EXCEPTION '0930: wrong owner, security, volatility, search path or PUBLIC execute on %', v_bad;
  END IF;
  IF (SELECT proacl::text IS DISTINCT FROM '{il_erp_guard=X/il_erp_guard,il_erp_tier3_post=X/il_erp_guard}'
        FROM pg_proc WHERE oid = 'ledger.lock_vat_period(uuid,character,uuid,boolean,uuid)'::regprocedure)
     OR (SELECT proacl::text IS DISTINCT FROM '{il_erp_guard=X/il_erp_guard}'
           FROM pg_proc WHERE oid = 'ledger.tg_r4a_period_close_pending_stock()'::regprocedure)
     OR (SELECT proacl::text IS DISTINCT FROM '{il_erp_guard=X/il_erp_guard}'
           FROM pg_proc WHERE oid = 'ledger.tg_r4_fiscal_year_close_gate()'::regprocedure) THEN
    RAISE EXCEPTION '0930: the grants of a replaced function changed';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'trg_r4a_period_close_pending_stock' AND tgenabled = 'A'
                    AND tgrelid = 'ledger.fiscal_periods'::regclass)
     OR NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'trg_r4_fiscal_year_close_gate' AND tgenabled = 'A'
                    AND tgrelid = 'ledger.fiscal_years'::regclass) THEN
    RAISE EXCEPTION '0930: a close gate trigger is missing or not ENABLE ALWAYS';
  END IF;
END
$$;
