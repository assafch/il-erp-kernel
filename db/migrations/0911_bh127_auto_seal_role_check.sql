-- ============================================================================
-- 0911 — BH-127: the automatic seal of the first LIVE posting runs the role check of ledger.seal_migration.
--
-- Defect. ledger._post_entry_internal seals a LIVE tenant at its first posting that is not an import
-- (migration_sealed_at = now()). ledger.seal_migration (0871, BH-102) refuses a tenant that lacks a role a posting of
-- an enabled pack reads; the automatic seal ran no such check. A tenant could be sealed by a posting with a pack role
-- missing; after the seal no path adds a role, so the postings that read the role are refused for good.
--
-- Fix.
-- 1. ledger._seal_assert_roles(tenant) (new; owner il_erp_guard, SECURITY DEFINER, not executable by a client role, as
--    ledger._seal_required_roles): the role loop of ledger.seal_migration, moved unchanged. It raises
--    MIGRATION_SEAL_ROLE_MISSING (P0001, a 422) with the same text, naming the pack and the role.
-- 2. ledger.seal_migration calls the helper where the loop was. Same order of refusals, same audit event.
-- 3. ledger._post_entry_internal calls the helper inside the automatic-seal block, before it sets the seal time. The
--    block runs after every other refusal of the function, so their codes stay first. The refused posting writes
--    nothing (the error rolls the posting back) and the tenant stays unsealed: assign the role with
--    ledger.assign_account_system_role and post again. A sealed tenant, a SANDBOX tenant and an import posting run no
--    check, as before. No lock was added (the tenant row is already locked FOR NO KEY UPDATE at rank 1).
-- These two functions are the only ones that set migration_sealed_at (searched: every function body).
-- Not changed: the automatic seal writes no MIGRATION_SEALED audit event (the JE_POSTED event of the posting is its
-- record), as before.
--
-- seal_migration and _post_entry_internal: started from pg_get_functiondef on a DB migrated through 0894; signature,
-- owner, SECURITY DEFINER, volatility, search_path and grants kept.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE FUNCTION ledger._seal_assert_roles(p_tenant_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  r RECORD;
BEGIN
  -- 0791 (BH-81) / 0871 (BH-102) / 0911 (BH-127): after the seal no system role can be assigned
  -- (assign_account_system_role refuses), so every role a posting of an enabled pack reads must be held by an active
  -- account when the tenant is sealed, by ledger.seal_migration or by the first LIVE posting
  FOR r IN SELECT s.system_role, s.needed_by FROM ledger._seal_required_roles(p_tenant_id) s LOOP
    IF NOT EXISTS (SELECT 1 FROM ledger.gl_accounts g
                    WHERE g.tenant_id = p_tenant_id AND g.system_role = r.system_role AND g.is_active) THEN
      RAISE EXCEPTION 'MIGRATION_SEAL_ROLE_MISSING: % needs an active account with system role %; assign it with ledger.assign_account_system_role (or ledger.assign_history_vat_role for a history VAT role) before the seal',
        r.needed_by, r.system_role USING ERRCODE = 'P0001';
    END IF;
  END LOOP;
END;
$function$;
ALTER FUNCTION ledger._seal_assert_roles(uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._seal_assert_roles(uuid) FROM PUBLIC;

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
    -- 0791 (BH-81) / 0871 (BH-102): after the seal no system role can be assigned (assign_account_system_role refuses),
    -- so every role a posting of an enabled pack reads must be held by an active account now.
    -- 0911 (BH-127): the check is ledger._seal_assert_roles; the automatic seal of the first LIVE posting calls it too
    PERFORM ledger._seal_assert_roles(p_tenant_id);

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
ALTER FUNCTION ledger.seal_migration(p_tenant_id uuid, p_actor_user_id uuid, p_api_key_id uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.seal_migration(p_tenant_id uuid, p_actor_user_id uuid, p_api_key_id uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.seal_migration(p_tenant_id uuid, p_actor_user_id uuid, p_api_key_id uuid) TO il_erp_tier3_post;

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
    -- 0911 (BH-127): the same role check as ledger.seal_migration (MIGRATION_SEAL_ROLE_MISSING); a refused posting
    -- writes nothing and the tenant stays unsealed, so the missing role can still be assigned
    PERFORM ledger._seal_assert_roles(p_tenant_id);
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
ALTER FUNCTION ledger._post_entry_internal(p_tenant_id uuid, p_je_id uuid, p_actor_user_id uuid, p_api_key_id uuid, p_approval_token_id uuid, p_guard_internal boolean, p_cancelling_recon uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._post_entry_internal(p_tenant_id uuid, p_je_id uuid, p_actor_user_id uuid, p_api_key_id uuid, p_approval_token_id uuid, p_guard_internal boolean, p_cancelling_recon uuid) FROM PUBLIC;
