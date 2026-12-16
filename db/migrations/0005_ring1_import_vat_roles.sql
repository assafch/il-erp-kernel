-- ============================================================================
-- il-erp-kernel | Ring 1: Ledger Core
-- Migration 0005: Dedicated Import-Declaration VAT GL System Roles
--   Supports importers maintaining separate GL accounts for customs declaration
--   VAT (`VAT_INPUT_IMPORT_OTHER` / `VAT_INPUT_IMPORT_EQUIPMENT`) alongside local
--   input VAT (`VAT_INPUT_OTHER` / `VAT_INPUT_EQUIPMENT`) inside the same broker
--   settlement journal entry, while preserving 0-agorot GL <-> PCN874 reconciliation.
-- ============================================================================

SET LOCAL ROLE il_erp_owner;

ALTER TABLE ledger.gl_accounts
  DROP CONSTRAINT IF EXISTS gl_accounts_system_role_check;

ALTER TABLE ledger.gl_accounts
  ADD CONSTRAINT gl_accounts_system_role_check CHECK (
    system_role IS NULL OR system_role IN (
      'RETAINED_EARNINGS',
      'VAT_OUTPUT',
      'VAT_INPUT_OTHER',
      'VAT_INPUT_EQUIPMENT',
      'VAT_INPUT_IMPORT_OTHER',
      'VAT_INPUT_IMPORT_EQUIPMENT',
      'VAT_CLEARING',
      'FX_DIFF',
      'RECON_ADJ',
      'AR_CONTROL',
      'AP_CONTROL',
      'CUSTOMER_DISCOUNT_EXPENSE',
      'SUPPLIER_DISCOUNT_INCOME',
      'PURCHASE_TAX_PAYABLE',
      'CUSTOMER_INTEREST_INCOME'
    )
  );

RESET ROLE;

-- Update _post_entry_internal so GL VAT_INPUT_OTHER sums both local + import-other VAT accounts,
-- and GL VAT_INPUT_EQUIPMENT sums both local + import-equipment VAT accounts.
CREATE OR REPLACE FUNCTION ledger._post_entry_internal(
  p_tenant_id          UUID,
  p_je_id              UUID,
  p_actor_user_id      UUID,
  p_api_key_id         UUID,
  p_approval_token_id  UUID,
  p_guard_internal     BOOLEAN,
  p_cancelling_recon   UUID
)
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant     UUID := ledger.current_tenant_id();
  v_tenant         RECORD;
  v_actor          RECORD;
  v_fy             RECORD;
  v_fp             RECORD;
  v_je             RECORD;
  v_rev_je         RECORD;
  v_api_key        RECORD;
  v_token          RECORD;
  v_line_cnt       BIGINT;
  v_balance_sum    BIGINT;
  v_neg_cnt        BIGINT;
  v_pos_cnt        BIGINT;
  v_entry_no       BIGINT;
  v_vat_fp         RECORD;
  v_acct           RECORD;
  v_req_dim        RECORD;
  v_jvf            RECORD;
  v_jvf_cnt        BIGINT;
  v_exp_deduct     BIGINT;
  v_jvf_out_sum    BIGINT;
  v_jvf_in_oth     BIGINT;
  v_jvf_in_eqp     BIGINT;
  v_gl_out_sum     BIGINT;
  v_gl_in_oth      BIGINT;
  v_gl_in_eqp      BIGINT;
  v_active_recons  BIGINT;
  v_mirror_diff    BIGINT;
  v_je_fy_id       UUID;
  v_je_fp_id       UUID;
  v_je_import_id   UUID;
  v_je_reverses_id UUID;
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

    SELECT
      COALESCE(SUM(vat_deductible_agorot) FILTER (WHERE pcn874_tx_type IN ('S','L','M','Y','I')), 0),
      COALESCE(SUM(vat_deductible_agorot) FILTER (WHERE pcn874_tx_type IN ('T','K','R','P','H','C') AND input_category = 'OTHER'), 0),
      COALESCE(SUM(vat_deductible_agorot) FILTER (WHERE pcn874_tx_type IN ('T','K','R','P','H','C') AND input_category = 'EQUIPMENT'), 0)
      INTO v_jvf_out_sum, v_jvf_in_oth, v_jvf_in_eqp
      FROM ledger.journal_vat_facts
     WHERE tenant_id = p_tenant_id AND journal_entry_id = p_je_id;

    SELECT
      COALESCE(SUM(CASE jl.side WHEN 'CREDIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END)
        FILTER (WHERE ga.system_role = 'VAT_OUTPUT'), 0),
      COALESCE(SUM(CASE jl.side WHEN 'DEBIT'  THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END)
        FILTER (WHERE ga.system_role IN ('VAT_INPUT_OTHER', 'VAT_INPUT_IMPORT_OTHER')), 0),
      COALESCE(SUM(CASE jl.side WHEN 'DEBIT'  THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END)
        FILTER (WHERE ga.system_role IN ('VAT_INPUT_EQUIPMENT', 'VAT_INPUT_IMPORT_EQUIPMENT')), 0)
      INTO v_gl_out_sum, v_gl_in_oth, v_gl_in_eqp
      FROM ledger.journal_lines jl
      JOIN ledger.gl_accounts ga
        ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
     WHERE jl.tenant_id = p_tenant_id AND jl.journal_entry_id = p_je_id;

    IF v_jvf_out_sum <> v_gl_out_sum OR v_jvf_in_oth <> v_gl_in_oth OR v_jvf_in_eqp <> v_gl_in_eqp THEN
      RAISE EXCEPTION 'VAT_GL_RECON_MISMATCH: facts(out=%,oth=%,eqp=%) != GL(out=%,oth=%,eqp=%)',
        v_jvf_out_sum, v_jvf_in_oth, v_jvf_in_eqp, v_gl_out_sum, v_gl_in_oth, v_gl_in_eqp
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
$$;
ALTER FUNCTION ledger._post_entry_internal(UUID, UUID, UUID, UUID, UUID, BOOLEAN, UUID) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._post_entry_internal(UUID, UUID, UUID, UUID, UUID, BOOLEAN, UUID)
  FROM PUBLIC, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier3_post, il_erp_cpa_auditor;
