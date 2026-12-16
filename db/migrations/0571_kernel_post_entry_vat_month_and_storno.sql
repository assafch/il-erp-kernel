-- ============================================================================
-- 0571 — Posting: a locked VAT month stays equal between facts and ledger; no storno of a document entry (BH-05, BH-06).
--
-- BH-05. A 305 dated in a locked VAT month whose draft named a later, open VAT period was finalized: its entry posted
-- in the ledger period of the locked month (posting_date) and its VAT fact went to the open month. The only lock test
-- was on journal_vat_facts.vat_period_id, so the VAT accounts of the locked month moved and its workpaper gate
-- (v_pcn874_workpaper: facts by vat_period_id vs VAT-role GL lines by the entry's fiscal_period_id) broke.
--
-- BH-06. ledger.reverse_journal_entry on the entry of a FINALIZED 320 / 700 returned a storno. The document stayed
-- FINALIZED, no negative VAT fact was written, the VAT accounts were reversed and the gate of the month moved.
-- No kernel flow reverses a document entry: the internal callers of _reverse_journal_entry_internal are
-- close_fiscal_year (the previous closing entry), post_loan_current_portion_reclass, reverse_payroll_batch,
-- reverse_depreciation_run and cancel_reconciliation (recon contra entries); a SHAAM refusal cancels a PENDING_SHAAM
-- document before it posts (1228 = 1, no GL), and reissue_reverse_charge_action3 corrects a FINALIZED 40B document
-- with a 330 credit. The correction of a document is a credit document (C-01).
--
-- New: ledger._kernel_check_entry_vat_invariants(p_tenant_id, p_je_id, p_guard_internal), called by
-- ledger._post_entry_internal for every posting (documents, manual entries, pack and treasury entries, stornos), after
-- the fiscal-year / period-status refusals and before the line checks. It refuses:
--   VAT_PERIOD_LOCKED (42501)          the entry's own ledger period has vat_status LOCKED and the entry has a line on a
--                                      VAT-role account (VAT_OUTPUT, VAT_INPUT_*). The one exception is the kernel's VAT
--                                      settlement (close_vat_period_with_settlement: entry_mode VAT_SETTLEMENT, posted by
--                                      the internal path), which runs after the lock and clears the reported balances.
--   VAT_PERIOD_LEDGER_MISMATCH (23514) a VAT fact with VAT (vat_total or vat_deductible <> 0) whose VAT report period
--                                      (fiscal_periods.vat_report_period) is not the VAT report period of the entry's
--                                      ledger period. Facts and VAT ledger of a VAT month therefore move together.
--                                      (Two-month reporters: the two months of one report share vat_report_period.)
--   DOCUMENT_ENTRY_STORNO_FORBIDDEN (23514) a STORNO of the posting entry of a FINALIZED document (source_doc_id, entry
--                                      mode of a document posting). Correct the document with a credit document.
--   VAT_ENTRY_STORNO_FORBIDDEN (23514) a STORNO of an entry that carries journal_vat_facts (the storno has no facts, so
--                                      the VAT ledger would move without the facts).
-- Unchanged: storno of a manual entry, DUPLICATE_STORNO, PERIOD_CLOSED / FISCAL_YEAR_CLOSED / PERIOD_SOFT_CLOSED and the
-- existing VAT_PERIOD_LOCKED test on the facts' own VAT period.
--
-- Consequence for a late supplier invoice dated in a locked month: it is booked with its VAT period AND its posting
-- date in an open month (the whole entry posts in that month). The kernel never moves the posting date itself.
--
-- ledger._post_entry_internal is replaced from its live definition (pg_get_functiondef on a DB migrated to 0551); the
-- only change is one PERFORM line. Owner il_erp_guard, ACL, SECURITY DEFINER and search_path are unchanged.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE OR REPLACE FUNCTION ledger._kernel_check_entry_vat_invariants(p_tenant_id uuid, p_je_id uuid, p_guard_internal boolean)
 RETURNS void
 LANGUAGE plpgsql
 STABLE
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_je   RECORD;
  v_fp   RECORD;
  v_rev  RECORD;
  v_doc  RECORD;
  v_f    RECORD;
BEGIN
  SELECT je.id, je.entry_mode, je.fiscal_period_id, je.reverses_entry_id
    INTO v_je
    FROM ledger.journal_entries je
   WHERE je.tenant_id = p_tenant_id AND je.id = p_je_id;
  IF NOT FOUND THEN
    RETURN;  -- the caller reports a missing entry
  END IF;

  SELECT fp.id, fp.period_code, fp.vat_report_period, fp.vat_status
    INTO v_fp
    FROM ledger.fiscal_periods fp
   WHERE fp.tenant_id = p_tenant_id AND fp.id = v_je.fiscal_period_id;

  -- BH-06: a storno never reverses a document's entry or an entry with VAT facts
  IF v_je.entry_mode = 'STORNO' AND v_je.reverses_entry_id IS NOT NULL THEN
    SELECT r.id, r.entry_no, r.entry_mode, r.source_doc_id, r.ref_1, r.ref_1_doc_type
      INTO v_rev
      FROM ledger.journal_entries r
     WHERE r.tenant_id = p_tenant_id AND r.id = v_je.reverses_entry_id;
    -- not found: the STORNO branch of the caller reports a missing or unposted target; the month checks below still run
    IF FOUND AND v_rev.source_doc_id IS NOT NULL THEN
      SELECT d.doc_type, d.doc_no, d.status INTO v_doc
        FROM ledger.documents d
       WHERE d.tenant_id = p_tenant_id AND d.id = v_rev.source_doc_id;
      -- the document's own posting entry (ledger._post_document_to_gl): a document entry mode, or any mode (GENERAL for
      -- the types without one) carrying the document's own reference ref_1 / ref_1_doc_type
      IF FOUND AND v_doc.status = 'FINALIZED'
         AND (v_rev.entry_mode IN ('SALES_INVOICE','SALES_CREDIT','RECEIPT','CASH_DISBURSEMENT','BANK_DEPOSIT',
                                   'SUPPLIER_INVOICE','SUPPLIER_CREDIT')
              OR (v_rev.ref_1_doc_type::text = v_doc.doc_type::text AND v_rev.ref_1 = v_doc.doc_no)) THEN
        RAISE EXCEPTION 'DOCUMENT_ENTRY_STORNO_FORBIDDEN: entry % posts FINALIZED document % %; correct the document with a credit document',
          v_rev.entry_no, v_doc.doc_type, v_doc.doc_no
          USING ERRCODE = '23514';
      END IF;
    END IF;
    IF EXISTS (SELECT 1 FROM ledger.journal_vat_facts f
                          WHERE f.tenant_id = p_tenant_id AND f.journal_entry_id = v_je.reverses_entry_id) THEN
      RAISE EXCEPTION 'VAT_ENTRY_STORNO_FORBIDDEN: entry % carries VAT facts; a storno would move the VAT ledger without them',
        v_rev.entry_no
        USING ERRCODE = '23514';
    END IF;
  END IF;

  -- BH-05: no posting moves a VAT-role account inside the ledger period of a locked VAT month
  IF v_fp.vat_status = 'LOCKED'
     AND NOT (p_guard_internal AND v_je.entry_mode = 'VAT_SETTLEMENT')
     AND EXISTS (SELECT 1
                   FROM ledger.journal_lines jl
                   JOIN ledger.gl_accounts ga ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
                  WHERE jl.tenant_id = p_tenant_id AND jl.journal_entry_id = p_je_id
                    AND (ga.system_role = 'VAT_OUTPUT' OR ga.system_role LIKE 'VAT\_INPUT\_%')) THEN
    RAISE EXCEPTION 'VAT_PERIOD_LOCKED: ledger period % (VAT report %) is VAT-locked; the entry moves a VAT account in it',
      v_fp.period_code, v_fp.vat_report_period
      USING ERRCODE = '42501';
  END IF;

  -- BH-05: VAT facts and the VAT ledger of the entry belong to the same VAT month
  SELECT fpf.period_code, fpf.vat_report_period
    INTO v_f
    FROM ledger.journal_vat_facts f
    JOIN ledger.fiscal_periods fpf ON fpf.tenant_id = f.tenant_id AND fpf.id = f.vat_period_id
   WHERE f.tenant_id = p_tenant_id AND f.journal_entry_id = p_je_id
     AND (f.vat_total_agorot <> 0 OR f.vat_deductible_agorot <> 0)
     AND fpf.vat_report_period IS DISTINCT FROM v_fp.vat_report_period
   LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'VAT_PERIOD_LEDGER_MISMATCH: VAT fact in VAT report % but the entry posts in ledger period % (VAT report %); the VAT period and the posting date must be in the same VAT month',
      v_f.vat_report_period, v_fp.period_code, COALESCE(v_fp.vat_report_period::text, 'none')
      USING ERRCODE = '23514';
  END IF;
END;
$function$;
ALTER FUNCTION ledger._kernel_check_entry_vat_invariants(uuid, uuid, boolean) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._kernel_check_entry_vat_invariants(uuid, uuid, boolean) FROM PUBLIC;

-- ledger._post_entry_internal: live definition + the 0571 PERFORM (before Rank 52).
CREATE OR REPLACE FUNCTION ledger._post_entry_internal(p_tenant_id uuid, p_je_id uuid, p_actor_user_id uuid, p_api_key_id uuid, p_approval_token_id uuid, p_guard_internal boolean, p_cancelling_recon uuid)
 RETURNS bigint
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant      UUID := ledger.current_tenant_id();
  v_tenant          RECORD;
  v_actor           RECORD;
  v_fy              RECORD;
  v_fp              RECORD;
  v_je              RECORD;
  v_rev_je          RECORD;
  v_api_key         RECORD;
  v_token           RECORD;
  v_line_cnt        BIGINT;
  v_balance_sum     BIGINT;
  v_neg_cnt         BIGINT;
  v_pos_cnt         BIGINT;
  v_entry_no        BIGINT;
  v_vat_fp          RECORD;
  v_acct            RECORD;
  v_req_dim         RECORD;
  v_jvf             RECORD;
  v_jvf_cnt         BIGINT;
  v_exp_deduct      BIGINT;
  v_jvf_out_sum     BIGINT;
  v_jvf_in_loc_oth  BIGINT;
  v_jvf_in_loc_eqp  BIGINT;
  v_jvf_in_imp_oth  BIGINT;
  v_jvf_in_imp_eqp  BIGINT;
  v_gl_out_sum      BIGINT;
  v_gl_in_loc_oth   BIGINT;
  v_gl_in_loc_eqp   BIGINT;
  v_gl_in_imp_oth   BIGINT;
  v_gl_in_imp_eqp   BIGINT;
  v_active_recons   BIGINT;
  v_mirror_diff     BIGINT;
  v_je_fy_id        UUID;
  v_je_fp_id        UUID;
  v_je_import_id    UUID;
  v_je_reverses_id  UUID;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH: app.tenant_id does not match p_tenant_id'
      USING ERRCODE = '42501';
  END IF;

  SELECT fiscal_year_id, fiscal_period_id, import_batch_id, reverses_entry_id
    INTO v_je_fy_id, v_je_fp_id, v_je_import_id, v_je_reverses_id
    FROM ledger.journal_entries
   WHERE tenant_id = p_tenant_id AND id = p_je_id;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'journal_entry % not found for tenant %', p_je_id, p_tenant_id
      USING ERRCODE = 'P0002';
  END IF;

  -- Rank 1: tenants (no lock upgrade!)
  IF v_je_import_id IS NULL THEN
    SELECT id, environment, base_currency, migration_sealed_at
      INTO v_tenant
      FROM ledger.tenants
     WHERE id = p_tenant_id
     FOR NO KEY UPDATE;
  ELSE
    SELECT id, environment, base_currency, migration_sealed_at
      INTO v_tenant
      FROM ledger.tenants
     WHERE id = p_tenant_id
     FOR SHARE;
  END IF;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Tenant % not found', p_tenant_id USING ERRCODE = 'P0002';
  END IF;

  -- Rank 2: users
  SELECT id, role, is_active
    INTO v_actor
    FROM ledger.users
   WHERE tenant_id = p_tenant_id AND id = p_actor_user_id
   FOR SHARE;

  IF NOT FOUND OR NOT v_actor.is_active THEN
    RAISE EXCEPTION 'Actor user % is missing or inactive', p_actor_user_id
      USING ERRCODE = '42501';
  END IF;

  IF v_actor.role IN ('READONLY', 'CPA_AUDITOR') THEN
    RAISE EXCEPTION 'User role % is not permitted to post journal entries', v_actor.role
      USING ERRCODE = '42501';
  END IF;

  -- Rank 3: fiscal_years
  SELECT id, status, start_date, end_date
    INTO v_fy
    FROM ledger.fiscal_years
   WHERE tenant_id = p_tenant_id AND id = v_je_fy_id
   FOR SHARE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'fiscal_year % not found', v_je_fy_id USING ERRCODE = 'P0002';
  END IF;

  -- Rank 4: fiscal_periods (ORDER BY id FOR SHARE)
  FOR v_vat_fp IN
    SELECT fp.id, fp.period_kind, fp.period_seq, fp.start_date, fp.end_date, fp.gl_status, fp.vat_status
      FROM ledger.fiscal_periods fp
     WHERE fp.tenant_id = p_tenant_id
       AND fp.id IN (
         SELECT v_je_fp_id
         UNION
         SELECT jvf.vat_period_id
           FROM ledger.journal_vat_facts jvf
          WHERE jvf.tenant_id = p_tenant_id AND jvf.journal_entry_id = p_je_id
       )
     ORDER BY fp.id
     FOR SHARE
  LOOP
    IF v_vat_fp.id = v_je_fp_id THEN
      v_fp := v_vat_fp;
    END IF;
  END LOOP;

  IF v_fp.id IS NULL THEN
    RAISE EXCEPTION 'fiscal_period % not found', v_je_fp_id USING ERRCODE = 'P0002';
  END IF;

  PERFORM 1
    FROM ledger.journal_vat_facts jvf
    JOIN ledger.fiscal_periods fp
      ON fp.tenant_id = jvf.tenant_id AND fp.id = jvf.vat_period_id
   WHERE jvf.tenant_id = p_tenant_id
     AND jvf.journal_entry_id = p_je_id
     AND fp.vat_status = 'LOCKED';

  IF FOUND THEN
    RAISE EXCEPTION 'VAT_PERIOD_LOCKED: Cannot post journal_vat_facts into a LOCKED VAT period'
      USING ERRCODE = '42501';
  END IF;

  -- Rank 5: gl_accounts (ORDER BY id FOR SHARE)
  PERFORM 1
    FROM ledger.gl_accounts ga
   WHERE ga.tenant_id = p_tenant_id
     AND ga.id IN (
       SELECT jl.account_id
         FROM ledger.journal_lines jl
        WHERE jl.tenant_id = p_tenant_id AND jl.journal_entry_id = p_je_id
     )
   ORDER BY ga.id
   FOR SHARE;

  -- Rank 44: api_keys
  IF p_api_key_id IS NOT NULL THEN
    SELECT id, tenant_id, environment, actor_user_id, tier, expires_at, revoked_at
      INTO v_api_key
      FROM ledger.api_keys
     WHERE id = p_api_key_id
     FOR SHARE;

    IF NOT FOUND OR v_api_key.tenant_id <> p_tenant_id OR v_api_key.environment <> v_tenant.environment THEN
      RAISE EXCEPTION 'SANDBOX_OR_TENANT_KEY_MISMATCH: API key cannot post to tenant environment %', v_tenant.environment
        USING ERRCODE = '42501';
    END IF;

    IF v_api_key.revoked_at IS NOT NULL OR (v_api_key.expires_at IS NOT NULL AND v_api_key.expires_at <= now()) THEN
      RAISE EXCEPTION 'API key % is revoked or expired', p_api_key_id
        USING ERRCODE = '42501';
    END IF;

    IF v_api_key.tier <> 'TIER3_POST' THEN
      RAISE EXCEPTION 'API key tier % is not permitted to post entries', v_api_key.tier
        USING ERRCODE = '42501';
    END IF;

    IF v_api_key.actor_user_id <> p_actor_user_id THEN
      RAISE EXCEPTION 'API key actor_user_id mismatch'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  -- Rank 50: approval_tokens
  IF p_approval_token_id IS NOT NULL THEN
    SELECT id, action_type, target_id, expires_at, consumed_at
      INTO v_token
      FROM ledger.approval_tokens
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
     FOR UPDATE;

    IF NOT FOUND OR v_token.action_type <> 'POST_ENTRY' OR v_token.target_id <> p_je_id THEN
      RAISE EXCEPTION 'Invalid approval_token % for POST_ENTRY on %', p_approval_token_id, p_je_id
        USING ERRCODE = '42501';
    END IF;

    IF v_token.consumed_at IS NOT NULL OR v_token.expires_at <= now() THEN
      RAISE EXCEPTION 'approval_token % is already consumed or expired', p_approval_token_id
        USING ERRCODE = '42501';
    END IF;

    UPDATE ledger.approval_tokens
       SET consumed_at = now()
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;
  END IF;

  -- Rank 51: journal_entries (ORDER BY id FOR UPDATE)
  IF v_je_reverses_id IS NOT NULL THEN
    PERFORM 1
      FROM ledger.journal_entries
     WHERE tenant_id = p_tenant_id AND id IN (p_je_id, v_je_reverses_id)
     ORDER BY id
     FOR UPDATE;
  ELSE
    PERFORM 1
      FROM ledger.journal_entries
     WHERE tenant_id = p_tenant_id AND id = p_je_id
     FOR UPDATE;
  END IF;

  SELECT * INTO v_je
    FROM ledger.journal_entries
   WHERE tenant_id = p_tenant_id AND id = p_je_id;

  IF v_je.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'journal_entry % is already POSTED (entry_no=%)', p_je_id, v_je.entry_no
      USING ERRCODE = '23514';
  END IF;

  IF v_je.fiscal_year_id <> v_je_fy_id OR v_je.fiscal_period_id <> v_je_fp_id THEN
    RAISE EXCEPTION 'Concurrent period change detected on journal_entry %', p_je_id
      USING ERRCODE = '40001';
  END IF;

  IF v_fy.status = 'CLOSED' AND NOT (
    (p_guard_internal AND v_fp.period_kind IN ('ADJUSTMENT', 'CLOSING')) OR
    (v_fp.period_kind = 'ADJUSTMENT' AND v_je.entry_mode = 'ADJUSTING' AND v_fp.gl_status = 'OPEN')
  ) THEN
    RAISE EXCEPTION 'FISCAL_YEAR_CLOSED: Cannot post into closed fiscal year %', v_fy.id
      USING ERRCODE = '42501';
  END IF;

  IF v_je.posting_date < v_fp.start_date OR v_je.posting_date > v_fp.end_date THEN
    RAISE EXCEPTION 'posting_date % is outside fiscal_period [%, %]', v_je.posting_date, v_fp.start_date, v_fp.end_date
      USING ERRCODE = '23514';
  END IF;

  IF v_fp.gl_status = 'CLOSED' THEN
    RAISE EXCEPTION 'PERIOD_CLOSED: Cannot post into CLOSED fiscal_period %', v_fp.id
      USING ERRCODE = '42501';
  ELSIF v_fp.gl_status = 'SOFT_CLOSED' THEN
    IF NOT (
      (v_fp.period_kind = 'ADJUSTMENT' AND v_je.entry_mode = 'ADJUSTING') OR
      (v_fp.period_kind = 'CLOSING'    AND v_je.entry_mode IN ('YEAR_END_CLOSE', 'STORNO') AND p_guard_internal)
    ) THEN
      RAISE EXCEPTION 'PERIOD_SOFT_CLOSED: Only authorized adjusting/closing entries allowed in SOFT_CLOSED period'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  -- 0571 (BH-05 / BH-06): VAT month of the ledger period, facts period = entry period, no storno of a document entry
  -- or of an entry with VAT facts. After the fiscal-year and period-status refusals, so their codes stay first.
  PERFORM ledger._kernel_check_entry_vat_invariants(p_tenant_id, p_je_id, p_guard_internal);

  -- Rank 52: journal_lines (ORDER BY id FOR SHARE)
  PERFORM 1
    FROM ledger.journal_lines
   WHERE tenant_id = p_tenant_id AND journal_entry_id = p_je_id
   ORDER BY id
   FOR SHARE;

  SELECT
    COUNT(*),
    COALESCE(SUM(CASE side WHEN 'DEBIT' THEN base_amount_agorot ELSE -base_amount_agorot END), 0),
    COUNT(*) FILTER (WHERE base_amount_agorot < 0),
    COUNT(*) FILTER (WHERE base_amount_agorot > 0)
    INTO v_line_cnt, v_balance_sum, v_neg_cnt, v_pos_cnt
    FROM ledger.journal_lines
   WHERE tenant_id = p_tenant_id AND journal_entry_id = p_je_id;

  IF v_line_cnt < 2 THEN
    RAISE EXCEPTION 'UNBALANCED_OR_EMPTY_JE: journal_entry must have at least 2 lines (got %)', v_line_cnt
      USING ERRCODE = '23514';
  END IF;

  IF v_balance_sum <> 0 THEN
    RAISE EXCEPTION 'UNBALANCED_JE: journal_entry % debit-credit imbalance of % agorot', p_je_id, v_balance_sum
      USING ERRCODE = '23514';
  END IF;

  IF v_je.sign_mode = 'POSITIVE' AND v_neg_cnt > 0 THEN
    RAISE EXCEPTION 'SIGN_MODE_VIOLATION: POSITIVE journal_entry contains negative line amounts'
      USING ERRCODE = '23514';
  END IF;

  IF v_je.sign_mode = 'NEGATIVE' AND v_pos_cnt > 0 THEN
    RAISE EXCEPTION 'SIGN_MODE_VIOLATION: NEGATIVE journal_entry contains positive line amounts'
      USING ERRCODE = '23514';
  END IF;

  FOR v_acct IN
    SELECT DISTINCT ga.id, ga.account_no, ga.account_class, ga.is_active,
           ga.allow_manual_posting, ga.is_single_fx_currency, ga.default_currency
      FROM ledger.journal_lines jl
      JOIN ledger.gl_accounts ga
        ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
     WHERE jl.tenant_id = p_tenant_id AND jl.journal_entry_id = p_je_id
  LOOP
    IF NOT v_acct.is_active THEN
      RAISE EXCEPTION 'GL account % is inactive', v_acct.account_no USING ERRCODE = '23514';
    END IF;

    IF NOT v_acct.allow_manual_posting THEN
      IF NOT (
        p_guard_internal OR
        v_je.entry_mode = 'STORNO' OR
        (v_fp.period_kind = 'ADJUSTMENT' AND v_je.entry_mode = 'ADJUSTING')
      ) THEN
        RAISE EXCEPTION 'MANUAL_POSTING_FORBIDDEN: GL account % disallows manual posting', v_acct.account_no
          USING ERRCODE = '42501';
      END IF;
    END IF;

    IF v_acct.is_single_fx_currency AND v_acct.default_currency <> v_tenant.base_currency THEN
      PERFORM 1
        FROM ledger.journal_lines jl
       WHERE jl.tenant_id = p_tenant_id
         AND jl.journal_entry_id = p_je_id
         AND jl.account_id = v_acct.id
         AND jl.fx_currency_code IS DISTINCT FROM v_acct.default_currency;
      IF FOUND THEN
        RAISE EXCEPTION 'SINGLE_FX_CURRENCY_VIOLATION: account % requires currency %',
          v_acct.account_no, v_acct.default_currency
          USING ERRCODE = '23514';
      END IF;
    END IF;

    FOR v_req_dim IN
      SELECT d.id, d.dim_code
        FROM ledger.dimensions d
       WHERE d.tenant_id = p_tenant_id
         AND d.is_active = true
         AND v_acct.account_class = ANY(d.required_for_classes)
    LOOP
      PERFORM 1
        FROM ledger.journal_lines jl
       WHERE jl.tenant_id = p_tenant_id
         AND jl.journal_entry_id = p_je_id
         AND jl.account_id = v_acct.id
         AND NOT EXISTS (
           SELECT 1 FROM ledger.journal_line_dimensions jld
            WHERE jld.tenant_id = p_tenant_id
              AND jld.journal_line_id = jl.id
              AND jld.dimension_id = v_req_dim.id
         );
      IF FOUND THEN
        RAISE EXCEPTION 'REQUIRED_DIMENSION_MISSING: dimension % required for class % (account %)',
          v_req_dim.dim_code, v_acct.account_class, v_acct.account_no
          USING ERRCODE = '23514';
      END IF;
    END LOOP;
  END LOOP;

  IF v_je.entry_mode = 'STORNO' THEN
    SELECT * INTO v_rev_je
      FROM ledger.journal_entries
     WHERE tenant_id = p_tenant_id AND id = v_je.reverses_entry_id;

    IF NOT FOUND OR v_rev_je.status <> 'POSTED' THEN
      RAISE EXCEPTION 'STORNO target % must be a POSTED journal_entry', v_je.reverses_entry_id
        USING ERRCODE = '23514';
    END IF;

    IF v_rev_je.entry_mode = 'STORNO' THEN
      RAISE EXCEPTION 'Cannot STORNO an entry that is itself a STORNO'
        USING ERRCODE = '23514';
    END IF;

    PERFORM 1
      FROM ledger.journal_entries
     WHERE tenant_id = p_tenant_id
       AND reverses_entry_id = v_je.reverses_entry_id
       AND status = 'POSTED';
    IF FOUND THEN
      RAISE EXCEPTION 'DUPLICATE_STORNO: journal_entry % has already been reversed', v_je.reverses_entry_id
        USING ERRCODE = '23505';
    END IF;

    SELECT COUNT(*) INTO v_active_recons
      FROM ledger.reconciliation_lines rl
      JOIN ledger.reconciliations r
        ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
      JOIN ledger.journal_lines jl
        ON jl.tenant_id = rl.tenant_id AND jl.id = rl.journal_line_id
     WHERE rl.tenant_id = p_tenant_id
       AND jl.journal_entry_id = v_je.reverses_entry_id
       AND r.status = 'ACTIVE'
       AND (p_cancelling_recon IS NULL OR r.id <> p_cancelling_recon);

    IF v_active_recons > 0 THEN
      RAISE EXCEPTION 'STORNO_BLOCKED_BY_ACTIVE_RECON: Cancel active reconciliations on % before reversing', v_je.reverses_entry_id
        USING ERRCODE = '23514';
    END IF;

    WITH orig_ms AS (
      SELECT account_id, side, -base_amount_agorot AS exp_base,
             fx_currency_code, CASE WHEN fx_amount_minor IS NULL THEN NULL ELSE -fx_amount_minor END AS exp_fx,
             COUNT(*) AS cnt
        FROM ledger.journal_lines
       WHERE tenant_id = p_tenant_id AND journal_entry_id = v_je.reverses_entry_id
       GROUP BY 1, 2, 3, 4, 5
    ),
    rev_ms AS (
      SELECT account_id, side, base_amount_agorot AS exp_base,
             fx_currency_code, fx_amount_minor AS exp_fx,
             COUNT(*) AS cnt
        FROM ledger.journal_lines
       WHERE tenant_id = p_tenant_id AND journal_entry_id = p_je_id
       GROUP BY 1, 2, 3, 4, 5
    )
    SELECT COUNT(*) INTO v_mirror_diff
      FROM orig_ms o
      FULL OUTER JOIN rev_ms r
        ON o.account_id = r.account_id
       AND o.side = r.side
       AND o.exp_base = r.exp_base
       AND o.fx_currency_code IS NOT DISTINCT FROM r.fx_currency_code
       AND o.exp_fx IS NOT DISTINCT FROM r.exp_fx
     WHERE o.cnt IS DISTINCT FROM r.cnt;

    IF v_mirror_diff > 0 THEN
      RAISE EXCEPTION 'STORNO_MIRROR_MISMATCH: STORNO lines must be the exact negative mirror of original entry %', v_je.reverses_entry_id
        USING ERRCODE = '23514';
    END IF;
  END IF;

  SELECT COUNT(*) INTO v_jvf_cnt
    FROM ledger.journal_vat_facts
   WHERE tenant_id = p_tenant_id AND journal_entry_id = p_je_id;

  IF v_jvf_cnt > 0 THEN
    FOR v_jvf IN
      SELECT jvf.*, vr.report_in_pcn874, vr.pcn874_tx_type AS rule_tx_type
        FROM ledger.journal_vat_facts jvf
        JOIN ledger.vat_rules vr
          ON vr.tenant_id = jvf.tenant_id AND vr.id = jvf.vat_rule_id
       WHERE jvf.tenant_id = p_tenant_id AND jvf.journal_entry_id = p_je_id
    LOOP
      IF NOT v_jvf.report_in_pcn874 OR v_jvf.rule_tx_type IS DISTINCT FROM v_jvf.pcn874_tx_type THEN
        RAISE EXCEPTION 'VAT_RULE_MISMATCH: vat_fact % does not match vat_rule report_in_pcn874/tx_type', v_jvf.id
          USING ERRCODE = '23514';
      END IF;

      v_exp_deduct := ledger.calc_reg18_deductible_vat(
        v_jvf.vat_total_agorot,
        v_jvf.deductible_num_snapshot,
        v_jvf.deductible_den_snapshot
      );

      IF v_jvf.vat_deductible_agorot <> v_exp_deduct THEN
        RAISE EXCEPTION 'REG18_MISMATCH: vat_fact % deductible % != expected %',
          v_jvf.id, v_jvf.vat_deductible_agorot, v_exp_deduct
          USING ERRCODE = '23514';
      END IF;
    END LOOP;

    -- REG-15 Strict 5-Bucket VAT/GL Reconciliation (Output + Local Other/Equip + Import 'R' Other/Equip!)
    SELECT
      COALESCE(SUM(vat_deductible_agorot) FILTER (WHERE pcn874_tx_type IN ('S','L','M','Y','I')), 0),
      COALESCE(SUM(vat_deductible_agorot) FILTER (WHERE pcn874_tx_type IN ('T','K','P','H','C') AND input_category = 'OTHER'), 0),
      COALESCE(SUM(vat_deductible_agorot) FILTER (WHERE pcn874_tx_type IN ('T','K','P','H','C') AND input_category = 'EQUIPMENT'), 0),
      COALESCE(SUM(vat_deductible_agorot) FILTER (WHERE pcn874_tx_type = 'R' AND input_category = 'OTHER'), 0),
      COALESCE(SUM(vat_deductible_agorot) FILTER (WHERE pcn874_tx_type = 'R' AND input_category = 'EQUIPMENT'), 0)
      INTO v_jvf_out_sum, v_jvf_in_loc_oth, v_jvf_in_loc_eqp, v_jvf_in_imp_oth, v_jvf_in_imp_eqp
      FROM ledger.journal_vat_facts
     WHERE tenant_id = p_tenant_id AND journal_entry_id = p_je_id;

    SELECT
      COALESCE(SUM(CASE jl.side WHEN 'CREDIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END)
        FILTER (WHERE ga.system_role = 'VAT_OUTPUT'), 0),
      COALESCE(SUM(CASE jl.side WHEN 'DEBIT'  THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END)
        FILTER (WHERE ga.system_role = 'VAT_INPUT_OTHER'), 0),
      COALESCE(SUM(CASE jl.side WHEN 'DEBIT'  THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END)
        FILTER (WHERE ga.system_role = 'VAT_INPUT_EQUIPMENT'), 0),
      COALESCE(SUM(CASE jl.side WHEN 'DEBIT'  THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END)
        FILTER (WHERE ga.system_role = 'VAT_INPUT_IMPORT_OTHER'), 0),
      COALESCE(SUM(CASE jl.side WHEN 'DEBIT'  THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END)
        FILTER (WHERE ga.system_role = 'VAT_INPUT_IMPORT_EQUIPMENT'), 0)
      INTO v_gl_out_sum, v_gl_in_loc_oth, v_gl_in_loc_eqp, v_gl_in_imp_oth, v_gl_in_imp_eqp
      FROM ledger.journal_lines jl
      JOIN ledger.gl_accounts ga
        ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
     WHERE jl.tenant_id = p_tenant_id AND jl.journal_entry_id = p_je_id;

    IF v_jvf_out_sum    <> v_gl_out_sum
       OR v_jvf_in_loc_oth <> v_gl_in_loc_oth
       OR v_jvf_in_loc_eqp <> v_gl_in_loc_eqp
       OR v_jvf_in_imp_oth <> v_gl_in_imp_oth
       OR v_jvf_in_imp_eqp <> v_gl_in_imp_eqp THEN
      RAISE EXCEPTION 'VAT_GL_RECON_MISMATCH: facts(out=%,loc_oth=%,loc_eqp=%,imp_oth=%,imp_eqp=%) != GL(out=%,loc_oth=%,loc_eqp=%,imp_oth=%,imp_eqp=%)',
        v_jvf_out_sum, v_jvf_in_loc_oth, v_jvf_in_loc_eqp, v_jvf_in_imp_oth, v_jvf_in_imp_eqp,
        v_gl_out_sum, v_gl_in_loc_oth, v_gl_in_loc_eqp, v_gl_in_imp_oth, v_gl_in_imp_eqp
        USING ERRCODE = '23514';
    END IF;
  END IF;

  -- Auto-seal migration window on first live non-import posting
  IF v_tenant.environment = 'LIVE' AND v_tenant.migration_sealed_at IS NULL AND v_je.import_batch_id IS NULL THEN
    UPDATE ledger.tenants
       SET migration_sealed_at = now()
     WHERE id = p_tenant_id AND migration_sealed_at IS NULL;
  END IF;

  -- Rank 53: sequence_counters
  UPDATE ledger.sequence_counters
     SET last_value = last_value + 1
   WHERE tenant_id = p_tenant_id AND scope_key = 'JE'
   RETURNING last_value INTO v_entry_no;

  UPDATE ledger.journal_entries
     SET status                = 'POSTED',
         entry_no              = v_entry_no,
         posted_by             = p_actor_user_id,
         posted_via_api_key_id = p_api_key_id,
         approval_token_id     = p_approval_token_id,
         posted_at             = now()
   WHERE tenant_id = p_tenant_id AND id = p_je_id;

  -- Rank 54: audit_events
  PERFORM ledger.append_audit_event(
    p_tenant_id,
    'JE_POSTED',
    'journal_entries',
    p_je_id,
    p_actor_user_id,
    NULL,
    p_api_key_id,
    jsonb_build_object(
      'entry_no', v_entry_no,
      'entry_mode', v_je.entry_mode,
      'sign_mode', v_je.sign_mode,
      'posting_date', v_je.posting_date,
      'line_count', v_line_cnt
    )
  );

  RETURN v_entry_no;
END;
$function$;
