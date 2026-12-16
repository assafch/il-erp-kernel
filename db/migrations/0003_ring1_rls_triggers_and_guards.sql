-- ============================================================================
-- il-erp-kernel | Ring 1: Ledger Core
-- Migration 0003: FORCE RLS, Un-Spoofable Kernel-Enforced Immutability Triggers,
--                 il_erp_guard SECURITY DEFINER Functions, and Role Grants
-- Security Design: ZERO reliance on caller-spoofable GUCs!
--   - All permanent-book write-gate triggers check `current_user = 'il_erp_guard'`
--     via SECURITY INVOKER triggers (only achievable inside il_erp_guard SECURITY DEFINER).
--   - Internal posting bypasses live in private `ledger._post_entry_internal(...)`
--     with EXECUTE revoked from every non-guard role.
-- Canonical Lock Order: 00-skeleton-design.md §4 (Ranks 1->2->3->4->5->37->38->44->50->51->52->53->54)
-- ============================================================================

-- ============================================================================
-- PART 1: ENABLE + FORCE ROW LEVEL SECURITY ON ALL 24 TENANT TABLES (ADJ-01)
-- ============================================================================
SET LOCAL ROLE il_erp_owner;

ALTER TABLE ledger.tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.tenants FORCE  ROW LEVEL SECURITY;
CREATE POLICY p_tenant_iso ON ledger.tenants FOR ALL
  USING      (id = ledger.current_tenant_id())
  WITH CHECK (id = ledger.current_tenant_id());

DO $$
DECLARE
  v_tbl TEXT;
  v_tables TEXT[] := ARRAY[
    'users',
    'api_keys',
    'approval_tokens',
    'branches',
    'fiscal_years',
    'fiscal_periods',
    'fx_rates',
    'vat_rules',
    'dimensions',
    'dimension_values',
    'gl_accounts',
    'import_batches',
    'sequence_counters',
    'journal_entries',
    'journal_lines',
    'journal_line_dimensions',
    'journal_vat_facts',
    'reconciliations',
    'reconciliation_lines',
    'statutory_exports',
    'idempotency_keys',
    'audit_chain_heads',
    'audit_events'
  ];
BEGIN
  FOREACH v_tbl IN ARRAY v_tables LOOP
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ROW LEVEL SECURITY;', v_tbl);
    EXECUTE format('ALTER TABLE ledger.%I FORCE  ROW LEVEL SECURITY;', v_tbl);
    EXECUTE format(
      'CREATE POLICY p_tenant_iso ON ledger.%I FOR ALL
         USING      (tenant_id = ledger.current_tenant_id())
         WITH CHECK (tenant_id = ledger.current_tenant_id());',
      v_tbl
    );
  END LOOP;
END
$$;

-- CPA Auditor Period 13 Draft-Only Write Restriction (RESTRICTIVE RLS policies)
CREATE POLICY p_cpa_je_period13_ins ON ledger.journal_entries
  AS RESTRICTIVE FOR INSERT TO il_erp_cpa_auditor
  WITH CHECK (
    status = 'DRAFT'
    AND entry_mode = 'ADJUSTING'
    AND EXISTS (
      SELECT 1 FROM ledger.fiscal_periods fp
      WHERE fp.tenant_id = journal_entries.tenant_id
        AND fp.id = journal_entries.fiscal_period_id
        AND fp.period_kind = 'ADJUSTMENT'
        AND fp.period_seq = 13
    )
  );

CREATE POLICY p_cpa_je_period13_upd ON ledger.journal_entries
  AS RESTRICTIVE FOR UPDATE TO il_erp_cpa_auditor
  USING (
    status = 'DRAFT'
    AND entry_mode = 'ADJUSTING'
    AND EXISTS (
      SELECT 1 FROM ledger.fiscal_periods fp
      WHERE fp.tenant_id = journal_entries.tenant_id
        AND fp.id = journal_entries.fiscal_period_id
        AND fp.period_kind = 'ADJUSTMENT'
        AND fp.period_seq = 13
    )
  )
  WITH CHECK (
    status = 'DRAFT'
    AND entry_mode = 'ADJUSTING'
    AND EXISTS (
      SELECT 1 FROM ledger.fiscal_periods fp
      WHERE fp.tenant_id = journal_entries.tenant_id
        AND fp.id = journal_entries.fiscal_period_id
        AND fp.period_kind = 'ADJUSTMENT'
        AND fp.period_seq = 13
    )
  );

CREATE POLICY p_cpa_je_period13_del ON ledger.journal_entries
  AS RESTRICTIVE FOR DELETE TO il_erp_cpa_auditor
  USING (
    status = 'DRAFT'
    AND entry_mode = 'ADJUSTING'
    AND EXISTS (
      SELECT 1 FROM ledger.fiscal_periods fp
      WHERE fp.tenant_id = journal_entries.tenant_id
        AND fp.id = journal_entries.fiscal_period_id
        AND fp.period_kind = 'ADJUSTMENT'
        AND fp.period_seq = 13
    )
  );

RESET ROLE;

-- ============================================================================
-- PART 2: UN-SPOOFABLE TRIGGERS (SECURITY INVOKER for caller-identity checks;
--         SECURITY DEFINER owned by il_erp_guard only where cross-table bootstrap
--         or privileged lookup is needed)
-- ============================================================================

-- 2.1 Unconditional TRUNCATE Blocker (ADJ-05)
CREATE OR REPLACE FUNCTION ledger.tg_block_truncate()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  RAISE EXCEPTION 'TRUNCATE is permanently forbidden on statutory table %.%', TG_TABLE_SCHEMA, TG_TABLE_NAME
    USING ERRCODE = '42501';
END;
$$;
ALTER FUNCTION ledger.tg_block_truncate() OWNER TO il_erp_guard;

-- 2.2 Tenant Bootstrap (creates audit_chain_heads + sequence_counters rows)
CREATE OR REPLACE FUNCTION ledger.tg_tenant_bootstrap()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  INSERT INTO ledger.audit_chain_heads (tenant_id)
  VALUES (NEW.id)
  ON CONFLICT (tenant_id) DO NOTHING;

  INSERT INTO ledger.sequence_counters (tenant_id, scope_key, last_value)
  VALUES (NEW.id, 'JE', 0), (NEW.id, 'RECON_INTERNAL', 0)
  ON CONFLICT (tenant_id, scope_key) DO NOTHING;

  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_tenant_bootstrap() OWNER TO il_erp_guard;

-- 2.3 Tenants One-Way Migration Seal & Immutable Environment (ADJ-02, ADJ-15)
CREATE OR REPLACE FUNCTION ledger.tg_tenants_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF NEW.environment <> OLD.environment THEN
    RAISE EXCEPTION 'tenants.environment is immutable after creation'
      USING ERRCODE = '42501';
  END IF;

  IF OLD.migration_sealed_at IS NOT NULL THEN
    IF NEW.migration_sealed_at IS NULL OR NEW.migration_sealed_at <> OLD.migration_sealed_at THEN
      RAISE EXCEPTION 'tenants.migration_sealed_at is one-way immutable once sealed'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_tenants_guard() OWNER TO il_erp_owner;

-- 2.4 API Keys Role-Ceiling & Active-User Check
CREATE OR REPLACE FUNCTION ledger.tg_api_keys_validate()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_user_role   TEXT;
  v_user_active BOOLEAN;
BEGIN
  SELECT role, is_active
    INTO v_user_role, v_user_active
    FROM ledger.users
   WHERE tenant_id = NEW.tenant_id AND id = NEW.actor_user_id;

  IF NOT FOUND OR NOT v_user_active THEN
    RAISE EXCEPTION 'api_keys actor_user_id must be an active user in the same tenant'
      USING ERRCODE = '23514';
  END IF;

  IF v_user_role = 'READONLY' AND NEW.tier <> 'TIER1_READ' THEN
    RAISE EXCEPTION 'READONLY user cannot hold API key tier %', NEW.tier
      USING ERRCODE = '42501';
  ELSIF v_user_role = 'CPA_AUDITOR' AND NEW.tier NOT IN ('TIER1_READ', 'CPA_AUDITOR') THEN
    RAISE EXCEPTION 'CPA_AUDITOR user cannot hold API key tier %', NEW.tier
      USING ERRCODE = '42501';
  ELSIF v_user_role = 'OPERATOR' AND NEW.tier NOT IN ('TIER1_READ', 'TIER2_DRAFT') THEN
    RAISE EXCEPTION 'OPERATOR user cannot hold API key tier %', NEW.tier
      USING ERRCODE = '42501';
  END IF;

  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_api_keys_validate() OWNER TO il_erp_guard;

-- 2.5 Approval Tokens One-Shot Guard (SECURITY INVOKER: checks real kernel current_user!)
CREATE OR REPLACE FUNCTION ledger.tg_approval_tokens_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_role   TEXT;
  v_active BOOLEAN;
BEGIN
  IF TG_OP = 'INSERT' THEN
    SELECT role, is_active INTO v_role, v_active
      FROM ledger.users
     WHERE tenant_id = NEW.tenant_id AND id = NEW.approved_by;

    IF NOT FOUND OR NOT v_active OR v_role NOT IN ('OWNER', 'BOOKKEEPER') THEN
      RAISE EXCEPTION 'approval_tokens.approved_by must be an active OWNER or BOOKKEEPER'
        USING ERRCODE = '42501';
    END IF;
    IF NEW.consumed_at IS NOT NULL THEN
      RAISE EXCEPTION 'approval_tokens must be created unconsumed'
        USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
  END IF;

  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'approval_tokens cannot be deleted'
      USING ERRCODE = '42501';
  END IF;

  IF OLD.consumed_at IS NOT NULL THEN
    RAISE EXCEPTION 'approval_token already consumed and is immutable'
      USING ERRCODE = '42501';
  END IF;

  IF NEW.action_type <> OLD.action_type
     OR NEW.target_id <> OLD.target_id
     OR NEW.payload_sha256 <> OLD.payload_sha256
     OR NEW.approved_by <> OLD.approved_by
     OR NEW.expires_at <> OLD.expires_at THEN
    RAISE EXCEPTION 'approval_tokens fields are immutable'
      USING ERRCODE = '42501';
  END IF;

  IF NEW.consumed_at IS NOT NULL AND current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'approval_tokens may only be consumed by il_erp_guard (caller=%)', current_user
      USING ERRCODE = '42501';
  END IF;

  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_approval_tokens_guard() OWNER TO il_erp_owner;

-- 2.6 Fiscal Periods Containment & One-Way VAT Lock (ADJ-12, Test #6)
CREATE OR REPLACE FUNCTION ledger.tg_fiscal_periods_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_fy_start DATE;
  v_fy_end   DATE;
BEGIN
  SELECT start_date, end_date
    INTO v_fy_start, v_fy_end
    FROM ledger.fiscal_years
   WHERE tenant_id = NEW.tenant_id AND id = NEW.fiscal_year_id;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'fiscal_year not found for period'
      USING ERRCODE = '23503';
  END IF;

  IF NEW.start_date < v_fy_start OR NEW.end_date > v_fy_end THEN
    RAISE EXCEPTION 'fiscal_period [%, %] must lie within fiscal_year [%, %]',
      NEW.start_date, NEW.end_date, v_fy_start, v_fy_end
      USING ERRCODE = '23514';
  END IF;

  IF TG_OP = 'UPDATE' THEN
    IF OLD.vat_status = 'LOCKED' AND NEW.vat_status <> 'LOCKED' THEN
      RAISE EXCEPTION 'fiscal_periods.vat_status is one-way immutable (LOCKED -> OPEN is forbidden)'
        USING ERRCODE = '42501';
    END IF;
    IF OLD.vat_status = 'LOCKED' AND (
      NEW.vat_locked_at IS DISTINCT FROM OLD.vat_locked_at OR
      NEW.vat_locked_by IS DISTINCT FROM OLD.vat_locked_by
    ) THEN
      RAISE EXCEPTION 'fiscal_periods VAT lock metadata is immutable once LOCKED'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_fiscal_periods_guard() OWNER TO il_erp_guard;

-- 2.7 VAT Rules Lock After Use in POSTED Entry (ADJ-12)
CREATE OR REPLACE FUNCTION ledger.tg_vat_rules_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_used BOOLEAN;
BEGIN
  SELECT EXISTS (
    SELECT 1
      FROM ledger.journal_vat_facts jvf
      JOIN ledger.journal_entries je
        ON je.tenant_id = jvf.tenant_id AND je.id = jvf.journal_entry_id
     WHERE jvf.tenant_id = OLD.tenant_id
       AND jvf.vat_rule_id = OLD.id
       AND je.status = 'POSTED'
  ) INTO v_used;

  IF NOT v_used THEN
    RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
  END IF;

  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'Cannot delete vat_rule % referenced by POSTED journal entries', OLD.rule_code
      USING ERRCODE = '42501';
  END IF;

  IF NEW.statutory_rate_bps <> OLD.statutory_rate_bps
     OR NEW.deductible_num <> OLD.deductible_num
     OR NEW.deductible_den <> OLD.deductible_den
     OR NEW.direction <> OLD.direction
     OR NEW.report_in_pcn874 <> OLD.report_in_pcn874
     OR NEW.pcn874_tx_type IS DISTINCT FROM OLD.pcn874_tx_type THEN
    RAISE EXCEPTION 'Cannot modify rate/fraction/type of vat_rule % after POSTED usage', OLD.rule_code
      USING ERRCODE = '42501';
  END IF;

  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_vat_rules_guard() OWNER TO il_erp_guard;

-- 2.8 GL Accounts Cycle Detection & Post-Use Structural Lock (ADJ-12, ADJ-20)
CREATE OR REPLACE FUNCTION ledger.tg_gl_accounts_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_cur   UUID;
  v_depth INT := 0;
  v_used  BOOLEAN;
BEGIN
  IF TG_OP IN ('INSERT', 'UPDATE') AND NEW.parent_account_id IS NOT NULL THEN
    v_cur := NEW.parent_account_id;
    WHILE v_cur IS NOT NULL LOOP
      v_depth := v_depth + 1;
      IF v_cur = NEW.id THEN
        RAISE EXCEPTION 'Cycle detected in gl_accounts.parent_account_id hierarchy'
          USING ERRCODE = '23514';
      END IF;
      IF v_depth > 32 THEN
        RAISE EXCEPTION 'gl_accounts hierarchy exceeds maximum depth (32)'
          USING ERRCODE = '23514';
      END IF;
      SELECT parent_account_id INTO v_cur
        FROM ledger.gl_accounts
       WHERE tenant_id = NEW.tenant_id AND id = v_cur;
    END LOOP;
  END IF;

  IF TG_OP IN ('UPDATE', 'DELETE') THEN
    SELECT EXISTS (
      SELECT 1
        FROM ledger.journal_lines jl
        JOIN ledger.journal_entries je
          ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
       WHERE jl.tenant_id = OLD.tenant_id
         AND jl.account_id = OLD.id
         AND je.status = 'POSTED'
    ) INTO v_used;

    IF v_used THEN
      IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'Cannot delete gl_account % with POSTED journal lines', OLD.account_no
          USING ERRCODE = '42501';
      END IF;
      IF NEW.account_no <> OLD.account_no
         OR NEW.account_class <> OLD.account_class
         OR NEW.normal_side <> OLD.normal_side THEN
        RAISE EXCEPTION 'Cannot modify account_no/account_class/normal_side on gl_account % after POSTED usage', OLD.account_no
          USING ERRCODE = '42501';
      END IF;
    END IF;
  END IF;

  RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
END;
$$;
ALTER FUNCTION ledger.tg_gl_accounts_guard() OWNER TO il_erp_guard;

-- 2.9 Import Batches Blocked Once Migration Sealed (ADJ-15, Test #22)
CREATE OR REPLACE FUNCTION ledger.tg_import_batches_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_sealed TIMESTAMPTZ;
BEGIN
  SELECT migration_sealed_at INTO v_sealed
    FROM ledger.tenants
   WHERE id = NEW.tenant_id
   FOR SHARE;

  IF v_sealed IS NOT NULL THEN
    RAISE EXCEPTION 'MIGRATION_WINDOW_SEALED: Cannot create import_batch after migration_sealed_at (%)', v_sealed
      USING ERRCODE = '42501';
  END IF;

  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_import_batches_guard() OWNER TO il_erp_guard;

-- 2.10 Journal Entries Immutability Guard (SECURITY INVOKER: un-spoofable current_user = 'il_erp_guard'!)
CREATE OR REPLACE FUNCTION ledger.tg_journal_entries_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.status <> 'DRAFT' AND current_user <> 'il_erp_guard' THEN
      RAISE EXCEPTION 'Direct INSERT of POSTED journal_entries is forbidden (caller=%); create DRAFT and call ledger.post_entry()', current_user
        USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;

  IF TG_OP = 'DELETE' THEN
    IF OLD.status = 'POSTED' THEN
      RAISE EXCEPTION 'DELETE of POSTED journal_entry (entry_no=%) is permanently forbidden', OLD.entry_no
        USING ERRCODE = '42501';
    END IF;
    RETURN OLD;
  END IF;

  -- UPDATE: NO ONE (not even il_erp_guard!) can mutate an already-POSTED journal_entry
  IF OLD.status = 'POSTED' THEN
    RAISE EXCEPTION 'UPDATE of POSTED journal_entry (entry_no=%) is permanently forbidden; use STORNO', OLD.entry_no
      USING ERRCODE = '42501';
  END IF;

  IF NEW.id <> OLD.id OR NEW.tenant_id <> OLD.tenant_id OR NEW.system_created_at <> OLD.system_created_at THEN
    RAISE EXCEPTION 'Immutable header identity fields (id, tenant_id, system_created_at) cannot be altered'
      USING ERRCODE = '42501';
  END IF;

  IF NEW.status = 'POSTED' AND current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'Direct DRAFT -> POSTED transition is forbidden (caller=%); call ledger.post_entry()', current_user
      USING ERRCODE = '42501';
  END IF;

  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_journal_entries_guard() OWNER TO il_erp_owner;

-- 2.11 Journal Lines DRAFT-Only Guard + Base Currency Check (SECURITY INVOKER: un-spoofable!)
CREATE OR REPLACE FUNCTION ledger.tg_journal_lines_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_tid      UUID;
  v_je_id    UUID;
  v_status   TEXT;
  v_base_ccy CHAR(3);
BEGIN
  v_tid   := CASE WHEN TG_OP = 'DELETE' THEN OLD.tenant_id        ELSE NEW.tenant_id        END;
  v_je_id := CASE WHEN TG_OP = 'DELETE' THEN OLD.journal_entry_id ELSE NEW.journal_entry_id END;

  -- Lock parent journal_entries FOR SHARE to serialize against concurrent post_entry() (ADJ-05, Test #3)
  SELECT status INTO v_status
    FROM ledger.journal_entries
   WHERE tenant_id = v_tid AND id = v_je_id
   FOR SHARE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Parent journal_entry % not found', v_je_id
      USING ERRCODE = '23503';
  END IF;

  IF v_status <> 'DRAFT' AND NOT (TG_OP = 'INSERT' AND current_user = 'il_erp_guard') THEN
    RAISE EXCEPTION 'journal_lines cannot be % on POSTED journal_entry %', TG_OP, v_je_id
      USING ERRCODE = '42501';
  END IF;

  IF TG_OP = 'UPDATE' AND (NEW.journal_entry_id <> OLD.journal_entry_id OR NEW.tenant_id <> OLD.tenant_id) THEN
    RAISE EXCEPTION 'Cannot reassign journal_line to another journal_entry or tenant'
      USING ERRCODE = '42501';
  END IF;

  IF TG_OP IN ('INSERT', 'UPDATE') AND NEW.fx_currency_code IS NOT NULL THEN
    SELECT base_currency INTO v_base_ccy
      FROM ledger.tenants
     WHERE id = NEW.tenant_id;

    IF NEW.fx_currency_code = v_base_ccy THEN
      RAISE EXCEPTION 'fx_currency_code (%) must differ from tenant base_currency (%)', NEW.fx_currency_code, v_base_ccy
        USING ERRCODE = '23514';
    END IF;
  END IF;

  RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
END;
$$;
ALTER FUNCTION ledger.tg_journal_lines_guard() OWNER TO il_erp_owner;

-- 2.12 Journal Line Dimensions DRAFT-Only Guard (ADJ-19)
CREATE OR REPLACE FUNCTION ledger.tg_journal_line_dims_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_tid    UUID;
  v_jl_id  UUID;
  v_status TEXT;
BEGIN
  v_tid   := CASE WHEN TG_OP = 'DELETE' THEN OLD.tenant_id       ELSE NEW.tenant_id       END;
  v_jl_id := CASE WHEN TG_OP = 'DELETE' THEN OLD.journal_line_id ELSE NEW.journal_line_id END;

  SELECT je.status INTO v_status
    FROM ledger.journal_lines jl
    JOIN ledger.journal_entries je
      ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
   WHERE jl.tenant_id = v_tid AND jl.id = v_jl_id
   FOR SHARE OF je;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Parent journal_line % not found', v_jl_id
      USING ERRCODE = '23503';
  END IF;

  IF v_status <> 'DRAFT' THEN
    RAISE EXCEPTION 'journal_line_dimensions cannot be % on POSTED journal_entry', TG_OP
      USING ERRCODE = '42501';
  END IF;

  RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
END;
$$;
ALTER FUNCTION ledger.tg_journal_line_dims_guard() OWNER TO il_erp_owner;

-- 2.13 Journal VAT Facts DRAFT-Only Guard (ADJ-04, ADJ-05)
CREATE OR REPLACE FUNCTION ledger.tg_journal_vat_facts_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_tid     UUID;
  v_je_id   UUID;
  v_status  TEXT;
  v_line_je UUID;
BEGIN
  v_tid   := CASE WHEN TG_OP = 'DELETE' THEN OLD.tenant_id        ELSE NEW.tenant_id        END;
  v_je_id := CASE WHEN TG_OP = 'DELETE' THEN OLD.journal_entry_id ELSE NEW.journal_entry_id END;

  SELECT status INTO v_status
    FROM ledger.journal_entries
   WHERE tenant_id = v_tid AND id = v_je_id
   FOR SHARE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Parent journal_entry % not found', v_je_id
      USING ERRCODE = '23503';
  END IF;

  IF v_status <> 'DRAFT' THEN
    RAISE EXCEPTION 'journal_vat_facts cannot be % on POSTED journal_entry %', TG_OP, v_je_id
      USING ERRCODE = '42501';
  END IF;

  IF TG_OP IN ('INSERT', 'UPDATE') AND NEW.vat_line_id IS NOT NULL THEN
    SELECT journal_entry_id INTO v_line_je
      FROM ledger.journal_lines
     WHERE tenant_id = NEW.tenant_id AND id = NEW.vat_line_id;

    IF NOT FOUND OR v_line_je <> NEW.journal_entry_id THEN
      RAISE EXCEPTION 'journal_vat_facts.vat_line_id must belong to the same journal_entry_id'
        USING ERRCODE = '23514';
    END IF;
  END IF;

  RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
END;
$$;
ALTER FUNCTION ledger.tg_journal_vat_facts_guard() OWNER TO il_erp_owner;

-- 2.14 Reconciliations & Reconciliation Lines Immutability + Deferred Zero-Sum (SECURITY INVOKER!)
CREATE OR REPLACE FUNCTION ledger.tg_reconciliations_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'DELETE on reconciliations is forbidden; use ledger.cancel_reconciliation()'
      USING ERRCODE = '42501';
  END IF;

  IF TG_OP = 'INSERT' THEN
    IF current_user <> 'il_erp_guard' THEN
      RAISE EXCEPTION 'Direct INSERT into reconciliations is forbidden (caller=%); call ledger.create_reconciliation()', current_user
        USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;

  IF OLD.status = 'CANCELLED' THEN
    RAISE EXCEPTION 'Cancelled reconciliation is permanently immutable'
      USING ERRCODE = '42501';
  END IF;

  IF current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'Direct UPDATE of reconciliations is forbidden (caller=%); call ledger.cancel_reconciliation()', current_user
      USING ERRCODE = '42501';
  END IF;

  IF NEW.status <> 'CANCELLED' THEN
    RAISE EXCEPTION 'Only ACTIVE -> CANCELLED transition is permitted'
      USING ERRCODE = '23514';
  END IF;

  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_reconciliations_guard() OWNER TO il_erp_owner;

CREATE OR REPLACE FUNCTION ledger.tg_reconciliation_lines_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP IN ('UPDATE', 'DELETE') THEN
    RAISE EXCEPTION 'reconciliation_lines are append-only; cancel the reconciliation instead'
      USING ERRCODE = '42501';
  END IF;

  IF current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'Direct INSERT into reconciliation_lines is forbidden (caller=%); call ledger.create_reconciliation()', current_user
      USING ERRCODE = '42501';
  END IF;

  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_reconciliation_lines_guard() OWNER TO il_erp_owner;

CREATE OR REPLACE FUNCTION ledger.tg_reconciliation_zero_sum()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_scope    TEXT;
  v_sum_base BIGINT;
  v_cnt      BIGINT;
  v_bad_fx   RECORD;
BEGIN
  SELECT recon_scope INTO v_scope
    FROM ledger.reconciliations
   WHERE tenant_id = NEW.tenant_id AND id = NEW.reconciliation_id;

  IF v_scope = 'INTERNAL' THEN
    SELECT COUNT(*), COALESCE(SUM(allocated_signed_agorot), 0)
      INTO v_cnt, v_sum_base
      FROM ledger.reconciliation_lines
     WHERE tenant_id = NEW.tenant_id AND reconciliation_id = NEW.reconciliation_id;

    IF v_cnt < 2 OR v_sum_base <> 0 THEN
      RAISE EXCEPTION 'INTERNAL reconciliation % must have >= 2 lines and zero base sum (cnt=%, sum=%)',
        NEW.reconciliation_id, v_cnt, v_sum_base
        USING ERRCODE = '23514';
    END IF;

    FOR v_bad_fx IN
      SELECT jl.fx_currency_code, SUM(rl.allocated_fx_signed_minor) AS fx_sum
        FROM ledger.reconciliation_lines rl
        JOIN ledger.journal_lines jl
          ON jl.tenant_id = rl.tenant_id AND jl.id = rl.journal_line_id
       WHERE rl.tenant_id = NEW.tenant_id
         AND rl.reconciliation_id = NEW.reconciliation_id
         AND jl.fx_currency_code IS NOT NULL
       GROUP BY jl.fx_currency_code
      HAVING COALESCE(SUM(rl.allocated_fx_signed_minor), 0) <> 0
    LOOP
      RAISE EXCEPTION 'INTERNAL reconciliation % FX currency % is unbalanced (sum=%)',
        NEW.reconciliation_id, v_bad_fx.fx_currency_code, v_bad_fx.fx_sum
        USING ERRCODE = '23514';
    END LOOP;
  END IF;

  RETURN NULL;
END;
$$;
ALTER FUNCTION ledger.tg_reconciliation_zero_sum() OWNER TO il_erp_guard;

-- 2.15 Statutory Exports Guard (Blocks SANDBOX — ADJ-02, Test #11)
CREATE OR REPLACE FUNCTION ledger.tg_statutory_exports_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_env TEXT;
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'DELETE on statutory_exports is permanently forbidden'
      USING ERRCODE = '42501';
  END IF;

  IF TG_OP = 'INSERT' THEN
    SELECT environment INTO v_env
      FROM ledger.tenants
     WHERE id = NEW.tenant_id;

    IF v_env IS DISTINCT FROM 'LIVE' THEN
      RAISE EXCEPTION 'STATUTORY_EXPORT_FORBIDDEN_IN_SANDBOX: tenant environment is %', COALESCE(v_env, 'NULL')
        USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;

  IF NEW.tenant_id <> OLD.tenant_id
     OR NEW.export_type <> OLD.export_type
     OR NEW.primary_id_15 IS DISTINCT FROM OLD.primary_id_15
     OR NEW.period_from <> OLD.period_from
     OR NEW.period_to <> OLD.period_to
     OR NEW.file_sha256_map <> OLD.file_sha256_map
     OR NEW.audit_chain_head_hash <> OLD.audit_chain_head_hash
     OR NEW.exported_by <> OLD.exported_by
     OR NEW.exported_at <> OLD.exported_at THEN
    RAISE EXCEPTION 'statutory_exports content fields are immutable'
      USING ERRCODE = '42501';
  END IF;

  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_statutory_exports_guard() OWNER TO il_erp_guard;

-- 2.16 Audit Events Append-Only Guard (SECURITY INVOKER: un-spoofable current_user = 'il_erp_guard'!)
CREATE OR REPLACE FUNCTION ledger.tg_audit_events_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP IN ('UPDATE', 'DELETE') THEN
    RAISE EXCEPTION 'audit_events is strictly append-only (% forbidden)', TG_OP
      USING ERRCODE = '42501';
  END IF;

  IF current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'Direct INSERT into audit_events is forbidden (caller=%); use ledger.append_audit_event()', current_user
      USING ERRCODE = '42501';
  END IF;

  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_audit_events_guard() OWNER TO il_erp_owner;

-- ============================================================================
-- PART 3: ATTACH TRIGGERS (ENABLE ALWAYS ON ALL STATUTORY PROTECTION TRIGGERS)
-- ============================================================================
SET LOCAL ROLE il_erp_owner;

CREATE TRIGGER trg_tenants_bootstrap
  AFTER INSERT ON ledger.tenants
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_tenant_bootstrap();

CREATE TRIGGER trg_tenants_guard
  BEFORE UPDATE ON ledger.tenants
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_tenants_guard();
ALTER TABLE ledger.tenants ENABLE ALWAYS TRIGGER trg_tenants_guard;

CREATE TRIGGER trg_api_keys_validate
  BEFORE INSERT OR UPDATE ON ledger.api_keys
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_api_keys_validate();
ALTER TABLE ledger.api_keys ENABLE ALWAYS TRIGGER trg_api_keys_validate;

CREATE TRIGGER trg_approval_tokens_guard
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.approval_tokens
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_approval_tokens_guard();
ALTER TABLE ledger.approval_tokens ENABLE ALWAYS TRIGGER trg_approval_tokens_guard;

CREATE TRIGGER trg_fiscal_periods_guard
  BEFORE INSERT OR UPDATE ON ledger.fiscal_periods
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_fiscal_periods_guard();
ALTER TABLE ledger.fiscal_periods ENABLE ALWAYS TRIGGER trg_fiscal_periods_guard;

CREATE TRIGGER trg_vat_rules_guard
  BEFORE UPDATE OR DELETE ON ledger.vat_rules
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_vat_rules_guard();
ALTER TABLE ledger.vat_rules ENABLE ALWAYS TRIGGER trg_vat_rules_guard;

CREATE TRIGGER trg_gl_accounts_guard
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.gl_accounts
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_gl_accounts_guard();
ALTER TABLE ledger.gl_accounts ENABLE ALWAYS TRIGGER trg_gl_accounts_guard;

CREATE TRIGGER trg_import_batches_guard
  BEFORE INSERT ON ledger.import_batches
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_import_batches_guard();
ALTER TABLE ledger.import_batches ENABLE ALWAYS TRIGGER trg_import_batches_guard;

CREATE TRIGGER trg_journal_entries_guard
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.journal_entries
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_journal_entries_guard();
ALTER TABLE ledger.journal_entries ENABLE ALWAYS TRIGGER trg_journal_entries_guard;

CREATE TRIGGER trg_journal_lines_guard
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.journal_lines
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_journal_lines_guard();
ALTER TABLE ledger.journal_lines ENABLE ALWAYS TRIGGER trg_journal_lines_guard;

CREATE TRIGGER trg_journal_line_dims_guard
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.journal_line_dimensions
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_journal_line_dims_guard();
ALTER TABLE ledger.journal_line_dimensions ENABLE ALWAYS TRIGGER trg_journal_line_dims_guard;

CREATE TRIGGER trg_journal_vat_facts_guard
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.journal_vat_facts
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_journal_vat_facts_guard();
ALTER TABLE ledger.journal_vat_facts ENABLE ALWAYS TRIGGER trg_journal_vat_facts_guard;

CREATE TRIGGER trg_reconciliations_guard
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.reconciliations
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_reconciliations_guard();
ALTER TABLE ledger.reconciliations ENABLE ALWAYS TRIGGER trg_reconciliations_guard;

CREATE TRIGGER trg_reconciliation_lines_guard
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.reconciliation_lines
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_reconciliation_lines_guard();
ALTER TABLE ledger.reconciliation_lines ENABLE ALWAYS TRIGGER trg_reconciliation_lines_guard;

CREATE CONSTRAINT TRIGGER trg_reconciliation_zero_sum
  AFTER INSERT ON ledger.reconciliation_lines
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_reconciliation_zero_sum();
ALTER TABLE ledger.reconciliation_lines ENABLE ALWAYS TRIGGER trg_reconciliation_zero_sum;

CREATE TRIGGER trg_statutory_exports_guard
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.statutory_exports
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_statutory_exports_guard();
ALTER TABLE ledger.statutory_exports ENABLE ALWAYS TRIGGER trg_statutory_exports_guard;

CREATE TRIGGER trg_audit_events_guard
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.audit_events
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_audit_events_guard();
ALTER TABLE ledger.audit_events ENABLE ALWAYS TRIGGER trg_audit_events_guard;

-- Attach BEFORE TRUNCATE ENABLE ALWAYS triggers on all statutory permanent tables
DO $$
DECLARE
  v_tbl TEXT;
  v_tables TEXT[] := ARRAY[
    'tenants',
    'approval_tokens',
    'fiscal_years',
    'fiscal_periods',
    'gl_accounts',
    'import_batches',
    'sequence_counters',
    'journal_entries',
    'journal_lines',
    'journal_line_dimensions',
    'journal_vat_facts',
    'reconciliations',
    'reconciliation_lines',
    'statutory_exports',
    'audit_chain_heads',
    'audit_events'
  ];
BEGIN
  FOREACH v_tbl IN ARRAY v_tables LOOP
    EXECUTE format(
      'CREATE TRIGGER trg_%I_no_truncate BEFORE TRUNCATE ON ledger.%I FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate();',
      v_tbl, v_tbl
    );
    EXECUTE format(
      'ALTER TABLE ledger.%I ENABLE ALWAYS TRIGGER trg_%I_no_truncate;',
      v_tbl, v_tbl
    );
  END LOOP;
END
$$;

RESET ROLE;

-- ============================================================================
-- PART 4: il_erp_guard SECURITY DEFINER TRANSACTIONAL API FUNCTIONS
--         ALL functions verify `p_tenant_id = ledger.current_tenant_id()`
--         and strictly follow 00-skeleton-design.md §4 canonical lock order!
-- ============================================================================

-- 4.1 Hash-Chained Audit Append (Rank 54: audit_chain_heads FOR UPDATE — ADJ-13, Test #17)
CREATE OR REPLACE FUNCTION ledger.append_audit_event(
  p_tenant_id      UUID,
  p_event_type     TEXT,
  p_entity_table   TEXT,
  p_entity_id      UUID,
  p_actor_user_id  UUID,
  p_break_glass_id UUID    DEFAULT NULL,
  p_api_key_id     UUID    DEFAULT NULL,
  p_payload        JSONB   DEFAULT '{}'::jsonb
)
RETURNS TABLE (event_id UUID, event_seq BIGINT, event_hash BYTEA)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_prev_seq   BIGINT;
  v_prev_hash  BYTEA;
  v_new_seq    BIGINT;
  v_new_hash   BYTEA;
  v_event_id   UUID := ledger.gen_uuid_v7();
  v_canon      TEXT;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH: app.tenant_id does not match p_tenant_id'
      USING ERRCODE = '42501';
  END IF;

  -- Rank 54: lock audit_chain_heads FOR UPDATE to linearize parallel transactions
  SELECT ach.last_seq, ach.last_hash
    INTO v_prev_seq, v_prev_hash
    FROM ledger.audit_chain_heads ach
   WHERE ach.tenant_id = p_tenant_id
   FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'audit_chain_heads missing for tenant %', p_tenant_id
      USING ERRCODE = 'P0002';
  END IF;

  v_new_seq := v_prev_seq + 1;
  v_canon   := encode(v_prev_hash, 'hex') || '|' ||
               p_tenant_id::text || '|' ||
               v_new_seq::text || '|' ||
               p_event_type || '|' ||
               p_entity_table || '|' ||
               p_entity_id::text || '|' ||
               COALESCE(p_actor_user_id::text, '') || '|' ||
               COALESCE(p_break_glass_id::text, '') || '|' ||
               COALESCE(p_payload::text, '{}');

  v_new_hash := digest(convert_to(v_canon, 'UTF8'), 'sha256');

  UPDATE ledger.audit_chain_heads
     SET last_seq = v_new_seq, last_hash = v_new_hash
   WHERE tenant_id = p_tenant_id;

  INSERT INTO ledger.audit_events (
    id, tenant_id, event_seq, prev_hash, event_hash,
    event_type, entity_table, entity_id,
    actor_user_id, break_glass_id, api_key_id, payload
  ) VALUES (
    v_event_id, p_tenant_id, v_new_seq, v_prev_hash, v_new_hash,
    p_event_type, p_entity_table, p_entity_id,
    p_actor_user_id, p_break_glass_id, p_api_key_id, COALESCE(p_payload, '{}'::jsonb)
  );

  RETURN QUERY SELECT v_event_id, v_new_seq, v_new_hash;
END;
$$;
ALTER FUNCTION ledger.append_audit_event(UUID, TEXT, TEXT, UUID, UUID, UUID, UUID, JSONB) OWNER TO il_erp_guard;

-- 4.2 Private Core Posting Implementation (EXECUTE strictly restricted to il_erp_guard!)
--     Canonical Lock Order: 1->2->3->4->5->44->50->51->52->53->54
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

  -- Rank 44: api_keys (Sandbox vs Live isolation — Test #11)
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
      COALESCE(SUM(CASE jl.side WHEN 'CREDIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END) FILTER (WHERE ga.system_role = 'VAT_OUTPUT'), 0),
      COALESCE(SUM(CASE jl.side WHEN 'DEBIT'  THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END) FILTER (WHERE ga.system_role = 'VAT_INPUT_OTHER'), 0),
      COALESCE(SUM(CASE jl.side WHEN 'DEBIT'  THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END) FILTER (WHERE ga.system_role = 'VAT_INPUT_EQUIPMENT'), 0)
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

  -- Auto-seal migration window on first live non-import posting (ADJ-15, Test #22)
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

-- Public Single Write Path: post_entry (never allows caller-supplied internal bypass!)
CREATE OR REPLACE FUNCTION ledger.post_entry(
  p_tenant_id         UUID,
  p_je_id             UUID,
  p_actor_user_id     UUID,
  p_api_key_id        UUID DEFAULT NULL,
  p_approval_token_id UUID DEFAULT NULL
)
RETURNS BIGINT
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT ledger._post_entry_internal(
    p_tenant_id, p_je_id, p_actor_user_id, p_api_key_id, p_approval_token_id, false, NULL
  );
$$;
ALTER FUNCTION ledger.post_entry(UUID, UUID, UUID, UUID, UUID) OWNER TO il_erp_guard;

-- 4.3 Private & Public Atomic Storno Helper: reverse_journal_entry
CREATE OR REPLACE FUNCTION ledger._reverse_journal_entry_internal(
  p_tenant_id        UUID,
  p_orig_je_id       UUID,
  p_fiscal_period_id UUID,
  p_posting_date     DATE,
  p_actor_user_id    UUID,
  p_api_key_id       UUID,
  p_guard_internal   BOOLEAN,
  p_cancelling_recon UUID
)
RETURNS TABLE (storno_je_id UUID, storno_entry_no BIGINT)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_orig       RECORD;
  v_fp         RECORD;
  v_storno_id  UUID := ledger.gen_uuid_v7();
  v_entry_no   BIGINT;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT * INTO v_orig
    FROM ledger.journal_entries
   WHERE tenant_id = p_tenant_id AND id = p_orig_je_id;

  IF NOT FOUND OR v_orig.status <> 'POSTED' THEN
    RAISE EXCEPTION 'Original journal_entry % not found or not POSTED', p_orig_je_id
      USING ERRCODE = '23514';
  END IF;

  SELECT fiscal_year_id INTO v_fp
    FROM ledger.fiscal_periods
   WHERE tenant_id = p_tenant_id AND id = p_fiscal_period_id;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Target fiscal_period % not found', p_fiscal_period_id
      USING ERRCODE = 'P0002';
  END IF;

  INSERT INTO ledger.journal_entries (
    id, tenant_id, fiscal_year_id, fiscal_period_id, branch_id,
    status, sign_mode, entry_mode, entry_type_label,
    posting_date, doc_date, value_date,
    ref_1, ref_1_doc_type, ref_2, ref_2_doc_type,
    description, reverses_entry_id,
    created_by, created_via_api_key_id
  ) VALUES (
    v_storno_id, p_tenant_id, v_fp.fiscal_year_id, p_fiscal_period_id, v_orig.branch_id,
    'DRAFT', 'NEGATIVE', 'STORNO', left('סטורנו ' || v_orig.entry_type_label, 15),
    p_posting_date, p_posting_date, p_posting_date,
    v_orig.ref_1, v_orig.ref_1_doc_type, v_orig.ref_2, v_orig.ref_2_doc_type,
    left('סטורנו פקודה ' || v_orig.entry_no::text, 50), p_orig_je_id,
    p_actor_user_id, p_api_key_id
  );

  INSERT INTO ledger.journal_lines (
    tenant_id, journal_entry_id, line_no, account_id, counter_account_id,
    side, base_amount_agorot, fx_currency_code, fx_amount_minor, fx_rate_micros,
    quantity_scaled, line_value_date, line_ref_1, line_ref_2, line_memo
  )
  SELECT
    p_tenant_id, v_storno_id, jl.line_no, jl.account_id, jl.counter_account_id,
    jl.side, -jl.base_amount_agorot, jl.fx_currency_code,
    CASE WHEN jl.fx_amount_minor IS NULL THEN NULL ELSE -jl.fx_amount_minor END,
    jl.fx_rate_micros, -jl.quantity_scaled,
    jl.line_value_date, jl.line_ref_1, jl.line_ref_2, jl.line_memo
    FROM ledger.journal_lines jl
   WHERE jl.tenant_id = p_tenant_id AND jl.journal_entry_id = p_orig_je_id
   ORDER BY jl.line_no;

  v_entry_no := ledger._post_entry_internal(
    p_tenant_id, v_storno_id, p_actor_user_id, p_api_key_id, NULL,
    p_guard_internal, p_cancelling_recon
  );

  RETURN QUERY SELECT v_storno_id, v_entry_no;
END;
$$;
ALTER FUNCTION ledger._reverse_journal_entry_internal(UUID, UUID, UUID, DATE, UUID, UUID, BOOLEAN, UUID) OWNER TO il_erp_guard;

CREATE OR REPLACE FUNCTION ledger.reverse_journal_entry(
  p_tenant_id        UUID,
  p_orig_je_id       UUID,
  p_fiscal_period_id UUID,
  p_posting_date     DATE,
  p_actor_user_id    UUID,
  p_api_key_id       UUID DEFAULT NULL
)
RETURNS TABLE (storno_je_id UUID, storno_entry_no BIGINT)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT * FROM ledger._reverse_journal_entry_internal(
    p_tenant_id, p_orig_je_id, p_fiscal_period_id, p_posting_date, p_actor_user_id, p_api_key_id, false, NULL
  );
$$;
ALTER FUNCTION ledger.reverse_journal_entry(UUID, UUID, UUID, DATE, UUID, UUID) OWNER TO il_erp_guard;

-- 4.4 Signed Reconciliation Engine (ADJ-07, ADJ-11, ADJ-16, Tests #14, #15)
CREATE OR REPLACE FUNCTION ledger.create_reconciliation(
  p_tenant_id       UUID,
  p_account_id      UUID,
  p_recon_date      DATE,
  p_lines           JSONB,
  p_actor_user_id   UUID,
  p_contra_entry_id UUID DEFAULT NULL,
  p_api_key_id      UUID DEFAULT NULL
)
RETURNS TABLE (reconciliation_id UUID, recon_no BIGINT)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant  UUID := ledger.current_tenant_id();
  v_recon_id    UUID := ledger.gen_uuid_v7();
  v_recon_no    BIGINT;
  v_item        RECORD;
  v_jl          RECORD;
  v_line_signed BIGINT;
  v_existing    BIGINT;
  v_total_sum   BIGINT := 0;
  v_cnt         INT := 0;
  v_line_ids    UUID[];
  v_je_ids      UUID[];
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  IF p_lines IS NULL OR jsonb_typeof(p_lines) <> 'array' OR jsonb_array_length(p_lines) < 2 THEN
    RAISE EXCEPTION 'create_reconciliation requires at least 2 allocation lines'
      USING ERRCODE = '23514';
  END IF;

  SELECT array_agg(DISTINCT (elem->>'journal_line_id')::uuid ORDER BY (elem->>'journal_line_id')::uuid)
    INTO v_line_ids
    FROM jsonb_array_elements(p_lines) AS elem;

  IF array_length(v_line_ids, 1) <> jsonb_array_length(p_lines) THEN
    RAISE EXCEPTION 'Duplicate journal_line_id in reconciliation payload'
      USING ERRCODE = '23505';
  END IF;

  -- Rank 1 -> 2 -> 5 -> 51 -> 52 -> 53 -> 54
  PERFORM 1 FROM ledger.tenants WHERE id = p_tenant_id FOR SHARE;
  PERFORM 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Actor user % missing or inactive', p_actor_user_id USING ERRCODE = '42501';
  END IF;
  PERFORM 1 FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND id = p_account_id FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'GL account % not found', p_account_id USING ERRCODE = 'P0002';
  END IF;

  SELECT array_agg(DISTINCT x.je_id ORDER BY x.je_id)
    INTO v_je_ids
    FROM (
      SELECT jl.journal_entry_id AS je_id
        FROM ledger.journal_lines jl
       WHERE jl.tenant_id = p_tenant_id AND jl.id = ANY(v_line_ids)
      UNION
      SELECT p_contra_entry_id WHERE p_contra_entry_id IS NOT NULL
    ) x;

  PERFORM 1
    FROM ledger.journal_entries
   WHERE tenant_id = p_tenant_id AND id = ANY(v_je_ids)
   ORDER BY id
   FOR SHARE;

  IF p_contra_entry_id IS NOT NULL THEN
    PERFORM 1 FROM ledger.journal_entries
     WHERE tenant_id = p_tenant_id AND id = p_contra_entry_id AND status = 'POSTED';
    IF NOT FOUND THEN
      RAISE EXCEPTION 'contra_entry_id % must be a POSTED journal_entry', p_contra_entry_id
        USING ERRCODE = '23514';
    END IF;
  END IF;

  -- Rank 52: Lock ALL target journal_lines FOR UPDATE in sorted UUID order (Test #14 race guard!)
  PERFORM 1
    FROM ledger.journal_lines
   WHERE tenant_id = p_tenant_id AND id = ANY(v_line_ids)
   ORDER BY id
   FOR UPDATE;

  FOR v_item IN
    SELECT
      (elem->>'journal_line_id')::uuid                       AS journal_line_id,
      (elem->>'allocated_signed_agorot')::bigint             AS alloc_agorot,
      NULLIF(elem->>'allocated_fx_signed_minor', '')::bigint AS alloc_fx
    FROM jsonb_array_elements(p_lines) AS elem
    ORDER BY (elem->>'journal_line_id')::uuid
  LOOP
    SELECT jl.id, jl.account_id, jl.side, jl.base_amount_agorot,
           jl.fx_currency_code, jl.fx_amount_minor, je.status AS je_status
      INTO v_jl
      FROM ledger.journal_lines jl
      JOIN ledger.journal_entries je
        ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
     WHERE jl.tenant_id = p_tenant_id AND jl.id = v_item.journal_line_id;

    IF NOT FOUND THEN
      RAISE EXCEPTION 'journal_line % not found in tenant', v_item.journal_line_id
        USING ERRCODE = 'P0002';
    END IF;

    IF v_jl.je_status <> 'POSTED' THEN
      RAISE EXCEPTION 'Cannot reconcile DRAFT journal_line %', v_item.journal_line_id
        USING ERRCODE = '23514';
    END IF;

    IF v_jl.account_id <> p_account_id THEN
      RAISE EXCEPTION 'journal_line % belongs to account %, expected %',
        v_item.journal_line_id, v_jl.account_id, p_account_id
        USING ERRCODE = '23514';
    END IF;

    IF v_item.alloc_agorot IS NULL OR v_item.alloc_agorot = 0 THEN
      RAISE EXCEPTION 'allocated_signed_agorot must be non-zero'
        USING ERRCODE = '23514';
    END IF;

    v_line_signed := CASE v_jl.side WHEN 'DEBIT' THEN v_jl.base_amount_agorot ELSE -v_jl.base_amount_agorot END;

    IF SIGN(v_item.alloc_agorot) <> SIGN(v_line_signed) THEN
      RAISE EXCEPTION 'Allocation sign (%) does not match journal_line signed amount (%) on line %',
        v_item.alloc_agorot, v_line_signed, v_item.journal_line_id
        USING ERRCODE = '23514';
    END IF;

    SELECT COALESCE(SUM(rl.allocated_signed_agorot), 0)
      INTO v_existing
      FROM ledger.reconciliation_lines rl
      JOIN ledger.reconciliations r
        ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
     WHERE rl.tenant_id = p_tenant_id
       AND rl.journal_line_id = v_item.journal_line_id
       AND r.status = 'ACTIVE';

    IF ABS(v_existing + v_item.alloc_agorot) > ABS(v_line_signed) THEN
      RAISE EXCEPTION 'OVER_ALLOCATION: line % has signed %, existing active alloc %, requested %',
        v_item.journal_line_id, v_line_signed, v_existing, v_item.alloc_agorot
        USING ERRCODE = '23514';
    END IF;

    IF v_jl.fx_currency_code IS NULL AND v_item.alloc_fx IS NOT NULL THEN
      RAISE EXCEPTION 'allocated_fx_signed_minor must be NULL for non-FX line %', v_item.journal_line_id
        USING ERRCODE = '23514';
    END IF;

    v_total_sum := v_total_sum + v_item.alloc_agorot;
    v_cnt := v_cnt + 1;
  END LOOP;

  IF v_cnt < 2 OR v_total_sum <> 0 THEN
    RAISE EXCEPTION 'RECON_UNBALANCED: total allocated_signed_agorot must equal 0 (got %)', v_total_sum
      USING ERRCODE = '23514';
  END IF;

  -- Rank 53: Allocate gap-free recon_no
  UPDATE ledger.sequence_counters
     SET last_value = last_value + 1
   WHERE tenant_id = p_tenant_id AND scope_key = 'RECON_INTERNAL'
   RETURNING last_value INTO v_recon_no;

  INSERT INTO ledger.reconciliations (
    id, tenant_id, recon_scope, recon_no, account_id, recon_date,
    contra_entry_id, status, created_by
  ) VALUES (
    v_recon_id, p_tenant_id, 'INTERNAL', v_recon_no, p_account_id, p_recon_date,
    p_contra_entry_id, 'ACTIVE', p_actor_user_id
  );

  INSERT INTO ledger.reconciliation_lines (
    tenant_id, reconciliation_id, journal_line_id,
    allocated_signed_agorot, allocated_fx_signed_minor
  )
  SELECT
    p_tenant_id,
    v_recon_id,
    (elem->>'journal_line_id')::uuid,
    (elem->>'allocated_signed_agorot')::bigint,
    NULLIF(elem->>'allocated_fx_signed_minor', '')::bigint
  FROM jsonb_array_elements(p_lines) AS elem;

  -- Rank 54: Audit log
  PERFORM ledger.append_audit_event(
    p_tenant_id,
    'RECON_CREATED',
    'reconciliations',
    v_recon_id,
    p_actor_user_id,
    NULL,
    p_api_key_id,
    jsonb_build_object('recon_no', v_recon_no, 'account_id', p_account_id, 'line_count', v_cnt)
  );

  RETURN QUERY SELECT v_recon_id, v_recon_no;
END;
$$;
ALTER FUNCTION ledger.create_reconciliation(UUID, UUID, DATE, JSONB, UUID, UUID, UUID) OWNER TO il_erp_guard;

-- 4.5 Atomic Cancel Reconciliation (ADJ-11, Test #16)
CREATE OR REPLACE FUNCTION ledger.cancel_reconciliation(
  p_tenant_id          UUID,
  p_recon_id           UUID,
  p_actor_user_id      UUID,
  p_reversal_period_id UUID DEFAULT NULL,
  p_reversal_date      DATE DEFAULT NULL,
  p_api_key_id         UUID DEFAULT NULL,
  p_approval_token_id  UUID DEFAULT NULL
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant   UUID := ledger.current_tenant_id();
  v_recon        RECORD;
  v_token        RECORD;
  v_rev_je_id    UUID := NULL;
  v_rev_entry_no BIGINT;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  PERFORM 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Actor user % missing or inactive', p_actor_user_id USING ERRCODE = '42501';
  END IF;

  -- Rank 38: reconciliations FOR UPDATE
  SELECT * INTO v_recon
    FROM ledger.reconciliations
   WHERE tenant_id = p_tenant_id AND id = p_recon_id
   FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Reconciliation % not found', p_recon_id USING ERRCODE = 'P0002';
  END IF;

  IF v_recon.status <> 'ACTIVE' THEN
    RAISE EXCEPTION 'Reconciliation % is already CANCELLED', p_recon_id USING ERRCODE = '23514';
  END IF;

  -- Rank 50: approval_tokens
  IF p_approval_token_id IS NOT NULL THEN
    SELECT * INTO v_token
      FROM ledger.approval_tokens
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
     FOR UPDATE;

    IF NOT FOUND OR v_token.action_type <> 'CANCEL_RECON' OR v_token.target_id <> p_recon_id
       OR v_token.consumed_at IS NOT NULL OR v_token.expires_at <= now() THEN
      RAISE EXCEPTION 'Invalid/expired/consumed approval_token for CANCEL_RECON' USING ERRCODE = '42501';
    END IF;

    UPDATE ledger.approval_tokens SET consumed_at = now()
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;
  END IF;

  IF v_recon.contra_entry_id IS NOT NULL THEN
    IF p_reversal_period_id IS NULL OR p_reversal_date IS NULL THEN
      RAISE EXCEPTION 'CONTRA_REVERSAL_REQUIRED: Cannot cancel reconciliation % with contra_entry_id without reversal period and date', p_recon_id
        USING ERRCODE = '23514';
    END IF;

    PERFORM 1
      FROM ledger.reconciliation_lines rl
      JOIN ledger.reconciliations r
        ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
      JOIN ledger.journal_lines jl
        ON jl.tenant_id = rl.tenant_id AND jl.id = rl.journal_line_id
     WHERE rl.tenant_id = p_tenant_id
       AND jl.journal_entry_id = v_recon.contra_entry_id
       AND r.status = 'ACTIVE'
       AND r.id <> p_recon_id;

    IF FOUND THEN
      RAISE EXCEPTION 'contra_entry_id % is still referenced by another ACTIVE reconciliation', v_recon.contra_entry_id
        USING ERRCODE = '23514';
    END IF;

    SELECT s.storno_je_id, s.storno_entry_no
      INTO v_rev_je_id, v_rev_entry_no
      FROM ledger._reverse_journal_entry_internal(
        p_tenant_id, v_recon.contra_entry_id, p_reversal_period_id,
        p_reversal_date, p_actor_user_id, p_api_key_id, true, p_recon_id
      ) s;
  END IF;

  UPDATE ledger.reconciliations
     SET status                   = 'CANCELLED',
         contra_reversal_entry_id = v_rev_je_id,
         cancelled_by             = p_actor_user_id,
         cancelled_at             = now()
   WHERE tenant_id = p_tenant_id AND id = p_recon_id;

  PERFORM ledger.append_audit_event(
    p_tenant_id,
    'RECON_CANCELLED',
    'reconciliations',
    p_recon_id,
    p_actor_user_id,
    NULL,
    p_api_key_id,
    jsonb_build_object('contra_reversal_entry_id', v_rev_je_id)
  );

  RETURN v_rev_je_id;
END;
$$;
ALTER FUNCTION ledger.cancel_reconciliation(UUID, UUID, UUID, UUID, DATE, UUID, UUID) OWNER TO il_erp_guard;

-- 4.6 Lock VAT Period (supports monthly & bimonthly pairs + M<->C + 6-month check — ADJ-18, Test #6)
CREATE OR REPLACE FUNCTION ledger.lock_vat_period(
  p_tenant_id         UUID,
  p_vat_report_period CHAR(6),
  p_actor_user_id     UUID,
  p_allow_stale_6m    BOOLEAN DEFAULT false,
  p_api_key_id        UUID    DEFAULT NULL
)
RETURNS INT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_period_ids UUID[];
  v_max_end    DATE;
  v_bad_mc     RECORD;
  v_stale_cnt  BIGINT;
  v_locked_cnt INT;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  PERFORM 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Actor user % missing or inactive', p_actor_user_id USING ERRCODE = '42501';
  END IF;

  -- Rank 4: Lock ALL fiscal_periods sharing vat_report_period FOR UPDATE in ORDER BY id
  SELECT array_agg(id ORDER BY id), MAX(end_date)
    INTO v_period_ids, v_max_end
    FROM (
      SELECT id, end_date
        FROM ledger.fiscal_periods
       WHERE tenant_id = p_tenant_id AND vat_report_period = p_vat_report_period
       ORDER BY id
       FOR UPDATE
    ) locked;

  IF v_period_ids IS NULL OR array_length(v_period_ids, 1) = 0 THEN
    RAISE EXCEPTION 'No fiscal_periods found for vat_report_period %', p_vat_report_period
      USING ERRCODE = 'P0002';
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

  IF NOT p_allow_stale_6m THEN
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
      RAISE EXCEPTION 'PCN874_208_STALE_INPUT: % input VAT fact(s) older than 6 months before %', v_stale_cnt, v_max_end
        USING ERRCODE = '23514';
    END IF;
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
    p_tenant_id,
    'VAT_PERIOD_LOCKED',
    'fiscal_periods',
    v_period_ids[1],
    p_actor_user_id,
    NULL,
    p_api_key_id,
    jsonb_build_object('vat_report_period', p_vat_report_period, 'periods_locked', v_locked_cnt)
  );

  RETURN v_locked_cnt;
END;
$$;
ALTER FUNCTION ledger.lock_vat_period(UUID, CHAR(6), UUID, BOOLEAN, UUID) OWNER TO il_erp_guard;

-- 4.7 Close Period (Rank 4: fiscal_periods FOR UPDATE — serializes against post_entry! Test #5)
CREATE OR REPLACE FUNCTION ledger.close_period(
  p_tenant_id        UUID,
  p_fiscal_period_id UUID,
  p_target_status    TEXT,
  p_actor_user_id    UUID,
  p_api_key_id       UUID DEFAULT NULL
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_old_status TEXT;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  IF p_target_status NOT IN ('SOFT_CLOSED', 'CLOSED') THEN
    RAISE EXCEPTION 'target_status must be SOFT_CLOSED or CLOSED' USING ERRCODE = '22023';
  END IF;

  PERFORM 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Actor user % missing or inactive', p_actor_user_id USING ERRCODE = '42501';
  END IF;

  SELECT gl_status INTO v_old_status
    FROM ledger.fiscal_periods
   WHERE tenant_id = p_tenant_id AND id = p_fiscal_period_id
   FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'fiscal_period % not found', p_fiscal_period_id USING ERRCODE = 'P0002';
  END IF;

  UPDATE ledger.fiscal_periods
     SET gl_status = p_target_status
   WHERE tenant_id = p_tenant_id AND id = p_fiscal_period_id;

  PERFORM ledger.append_audit_event(
    p_tenant_id,
    'PERIOD_CLOSED',
    'fiscal_periods',
    p_fiscal_period_id,
    p_actor_user_id,
    NULL,
    p_api_key_id,
    jsonb_build_object('from_status', v_old_status, 'to_status', p_target_status)
  );
END;
$$;
ALTER FUNCTION ledger.close_period(UUID, UUID, TEXT, UUID, UUID) OWNER TO il_erp_guard;

-- 4.8 Reopen Period (requires approval_token, NEVER touches vat_status)
CREATE OR REPLACE FUNCTION ledger.reopen_period(
  p_tenant_id         UUID,
  p_fiscal_period_id  UUID,
  p_actor_user_id     UUID,
  p_approval_token_id UUID,
  p_api_key_id        UUID DEFAULT NULL
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_fp         RECORD;
  v_fy_status  TEXT;
  v_token      RECORD;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  PERFORM 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Actor user % missing or inactive', p_actor_user_id USING ERRCODE = '42501';
  END IF;

  SELECT fiscal_year_id, gl_status, period_kind
    INTO v_fp
    FROM ledger.fiscal_periods
   WHERE tenant_id = p_tenant_id AND id = p_fiscal_period_id;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'fiscal_period % not found', p_fiscal_period_id USING ERRCODE = 'P0002';
  END IF;

  SELECT status INTO v_fy_status
    FROM ledger.fiscal_years
   WHERE tenant_id = p_tenant_id AND id = v_fp.fiscal_year_id
   FOR SHARE;

  IF v_fy_status = 'CLOSED' AND v_fp.period_kind <> 'ADJUSTMENT' THEN
    RAISE EXCEPTION 'Cannot reopen non-adjustment period of a CLOSED fiscal year'
      USING ERRCODE = '42501';
  END IF;

  PERFORM 1 FROM ledger.fiscal_periods
   WHERE tenant_id = p_tenant_id AND id = p_fiscal_period_id
   FOR UPDATE;

  SELECT * INTO v_token
    FROM ledger.approval_tokens
   WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
   FOR UPDATE;

  IF NOT FOUND OR v_token.action_type <> 'REOPEN_PERIOD' OR v_token.target_id <> p_fiscal_period_id
     OR v_token.consumed_at IS NOT NULL OR v_token.expires_at <= now() THEN
    RAISE EXCEPTION 'Invalid/expired/consumed approval_token for REOPEN_PERIOD'
      USING ERRCODE = '42501';
  END IF;

  UPDATE ledger.approval_tokens SET consumed_at = now()
   WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;

  UPDATE ledger.fiscal_periods
     SET gl_status = 'OPEN'
   WHERE tenant_id = p_tenant_id AND id = p_fiscal_period_id;

  PERFORM ledger.append_audit_event(
    p_tenant_id,
    'PERIOD_REOPENED',
    'fiscal_periods',
    p_fiscal_period_id,
    p_actor_user_id,
    NULL,
    p_api_key_id,
    jsonb_build_object('from_status', v_fp.gl_status, 'to_status', 'OPEN')
  );
END;
$$;
ALTER FUNCTION ledger.reopen_period(UUID, UUID, UUID, UUID, UUID) OWNER TO il_erp_guard;

-- 4.9 Close (or Re-Close after Period 13 CPA adjustment) Fiscal Year (ADJ-08, Test #21)
CREATE OR REPLACE FUNCTION ledger.close_fiscal_year(
  p_tenant_id         UUID,
  p_fiscal_year_id    UUID,
  p_actor_user_id     UUID,
  p_api_key_id        UUID DEFAULT NULL,
  p_approval_token_id UUID DEFAULT NULL
)
RETURNS TABLE (closing_je_id UUID, closing_entry_no BIGINT)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant     UUID := ledger.current_tenant_id();
  v_fy             RECORD;
  v_closing_fp     RECORD;
  v_re_acct_id     UUID;
  v_token          RECORD;
  v_prev_close_id  UUID;
  v_storno_res     RECORD;
  v_new_close_id   UUID := ledger.gen_uuid_v7();
  v_new_entry_no   BIGINT;
  v_pnl            RECORD;
  v_line_no        INT := 0;
  v_net_pnl_signed BIGINT := 0;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  -- Rank 2 -> 3 -> 4 -> 5 -> 50
  PERFORM 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Actor user % missing or inactive', p_actor_user_id USING ERRCODE = '42501';
  END IF;

  SELECT * INTO v_fy
    FROM ledger.fiscal_years
   WHERE tenant_id = p_tenant_id AND id = p_fiscal_year_id
   FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'fiscal_year % not found', p_fiscal_year_id USING ERRCODE = 'P0002';
  END IF;

  SELECT * INTO v_closing_fp
    FROM ledger.fiscal_periods
   WHERE tenant_id = p_tenant_id
     AND fiscal_year_id = p_fiscal_year_id
     AND period_seq = 14
     AND period_kind = 'CLOSING'
   FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'CLOSING period (period_seq=14) missing for fiscal_year %', v_fy.tax_year
      USING ERRCODE = 'P0002';
  END IF;

  SELECT id INTO v_re_acct_id
    FROM ledger.gl_accounts
   WHERE tenant_id = p_tenant_id AND system_role = 'RETAINED_EARNINGS' AND is_active = true
   FOR SHARE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Active GL account with system_role = RETAINED_EARNINGS is required to close fiscal year'
      USING ERRCODE = 'P0002';
  END IF;

  IF p_approval_token_id IS NOT NULL THEN
    SELECT * INTO v_token
      FROM ledger.approval_tokens
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
     FOR UPDATE;

    IF NOT FOUND OR v_token.action_type <> 'CLOSE_YEAR' OR v_token.target_id <> p_fiscal_year_id
       OR v_token.consumed_at IS NOT NULL OR v_token.expires_at <= now() THEN
      RAISE EXCEPTION 'Invalid/expired/consumed approval_token for CLOSE_YEAR' USING ERRCODE = '42501';
    END IF;

    UPDATE ledger.approval_tokens SET consumed_at = now()
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;
  END IF;

  IF v_closing_fp.gl_status = 'CLOSED' THEN
    UPDATE ledger.fiscal_periods SET gl_status = 'SOFT_CLOSED'
     WHERE tenant_id = p_tenant_id AND id = v_closing_fp.id;
  END IF;

  -- If an unreversed YEAR_END_CLOSE entry already exists in period 14, reverse it first (re-closing after Period 13!)
  SELECT je.id INTO v_prev_close_id
    FROM ledger.journal_entries je
   WHERE je.tenant_id = p_tenant_id
     AND je.fiscal_year_id = p_fiscal_year_id
     AND je.fiscal_period_id = v_closing_fp.id
     AND je.entry_mode = 'YEAR_END_CLOSE'
     AND je.status = 'POSTED'
     AND NOT EXISTS (
       SELECT 1 FROM ledger.journal_entries rev
        WHERE rev.tenant_id = p_tenant_id
          AND rev.reverses_entry_id = je.id
          AND rev.status = 'POSTED'
     )
   LIMIT 1;

  IF v_prev_close_id IS NOT NULL THEN
    SELECT * INTO v_storno_res
      FROM ledger._reverse_journal_entry_internal(
        p_tenant_id, v_prev_close_id, v_closing_fp.id, v_fy.end_date, p_actor_user_id, p_api_key_id, true, NULL
      );
  END IF;

  INSERT INTO ledger.journal_entries (
    id, tenant_id, fiscal_year_id, fiscal_period_id,
    status, sign_mode, entry_mode, entry_type_label,
    posting_date, doc_date, value_date,
    description, created_by, created_via_api_key_id
  ) VALUES (
    v_new_close_id, p_tenant_id, p_fiscal_year_id, v_closing_fp.id,
    'DRAFT', 'POSITIVE', 'YEAR_END_CLOSE', 'סגירת שנה',
    v_fy.end_date, v_fy.end_date, v_fy.end_date,
    left('סגירת תוצאות לשנת מס ' || v_fy.tax_year::text, 50),
    p_actor_user_id, p_api_key_id
  );

  FOR v_pnl IN
    SELECT
      ga.id AS account_id,
      SUM(CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END) AS net_signed
      FROM ledger.journal_lines jl
      JOIN ledger.journal_entries je
        ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
      JOIN ledger.gl_accounts ga
        ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
     WHERE jl.tenant_id = p_tenant_id
       AND je.status = 'POSTED'
       AND je.posting_date BETWEEN v_fy.start_date AND v_fy.end_date
       AND ga.account_class IN ('REVENUE', 'COGS', 'EXPENSE')
     GROUP BY ga.id
    HAVING SUM(CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END) <> 0
     ORDER BY ga.id
  LOOP
    v_line_no := v_line_no + 1;
    v_net_pnl_signed := v_net_pnl_signed + v_pnl.net_signed;

    INSERT INTO ledger.journal_lines (
      tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot
    ) VALUES (
      p_tenant_id, v_new_close_id, v_line_no, v_pnl.account_id,
      CASE WHEN v_pnl.net_signed > 0 THEN 'CREDIT' ELSE 'DEBIT' END,
      ABS(v_pnl.net_signed)
    );
  END LOOP;

  IF v_line_no = 0 THEN
    DELETE FROM ledger.journal_entries WHERE tenant_id = p_tenant_id AND id = v_new_close_id;
    v_new_close_id := NULL;
    v_new_entry_no := NULL;
  ELSE
    IF v_net_pnl_signed <> 0 THEN
      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (
        tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot
      ) VALUES (
        p_tenant_id, v_new_close_id, v_line_no, v_re_acct_id,
        CASE WHEN v_net_pnl_signed > 0 THEN 'DEBIT' ELSE 'CREDIT' END,
        ABS(v_net_pnl_signed)
      );
    END IF;

    v_new_entry_no := ledger._post_entry_internal(
      p_tenant_id, v_new_close_id, p_actor_user_id, p_api_key_id, NULL, true, NULL
    );
  END IF;

  UPDATE ledger.fiscal_periods
     SET gl_status = 'CLOSED'
   WHERE tenant_id = p_tenant_id AND id = v_closing_fp.id;

  UPDATE ledger.fiscal_years
     SET status = 'CLOSED', closed_by = p_actor_user_id, closed_at = now()
   WHERE tenant_id = p_tenant_id AND id = p_fiscal_year_id;

  PERFORM ledger.append_audit_event(
    p_tenant_id,
    'FISCAL_YEAR_CLOSED',
    'fiscal_years',
    p_fiscal_year_id,
    p_actor_user_id,
    NULL,
    p_api_key_id,
    jsonb_build_object(
      'tax_year', v_fy.tax_year,
      'reclosed', (v_prev_close_id IS NOT NULL),
      'closing_je_id', v_new_close_id,
      'closing_entry_no', v_new_entry_no
    )
  );

  RETURN QUERY SELECT v_new_close_id, v_new_entry_no;
END;
$$;
ALTER FUNCTION ledger.close_fiscal_year(UUID, UUID, UUID, UUID, UUID) OWNER TO il_erp_guard;

-- 4.10 Explicit One-Way Migration Seal (ADJ-15, Test #22)
CREATE OR REPLACE FUNCTION ledger.seal_migration(
  p_tenant_id     UUID,
  p_actor_user_id UUID,
  p_api_key_id    UUID DEFAULT NULL
)
RETURNS TIMESTAMPTZ
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_sealed_at  TIMESTAMPTZ;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT migration_sealed_at INTO v_sealed_at
    FROM ledger.tenants
   WHERE id = p_tenant_id
   FOR UPDATE;

  IF v_sealed_at IS NULL THEN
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
$$;
ALTER FUNCTION ledger.seal_migration(UUID, UUID, UUID) OWNER TO il_erp_guard;

-- 4.11 Historical Migration Importer: import_journal_entry (Strictly pre-seal only! ADJ-15)
CREATE OR REPLACE FUNCTION ledger.import_journal_entry(
  p_tenant_id        UUID,
  p_import_batch_id  UUID,
  p_fiscal_year_id   UUID,
  p_fiscal_period_id UUID,
  p_entry            JSONB,
  p_lines            JSONB,
  p_actor_user_id    UUID
)
RETURNS TABLE (je_id UUID, entry_no BIGINT)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_sealed     TIMESTAMPTZ;
  v_je_id      UUID := ledger.gen_uuid_v7();
  v_entry_no   BIGINT;
  v_legacy_no  BIGINT;
  v_sign_mode  TEXT;
  v_sum        BIGINT;
  v_cnt        INT;
  v_neg_cnt    INT;
  v_pos_cnt    INT;
  v_posted_by  UUID;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT migration_sealed_at INTO v_sealed
    FROM ledger.tenants
   WHERE id = p_tenant_id
   FOR SHARE;

  IF v_sealed IS NOT NULL THEN
    RAISE EXCEPTION 'MIGRATION_WINDOW_SEALED: import_journal_entry forbidden after %', v_sealed
      USING ERRCODE = '42501';
  END IF;

  PERFORM 1 FROM ledger.import_batches
   WHERE tenant_id = p_tenant_id AND id = p_import_batch_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'import_batch % not found', p_import_batch_id USING ERRCODE = 'P0002';
  END IF;

  IF p_lines IS NULL OR jsonb_typeof(p_lines) <> 'array' OR jsonb_array_length(p_lines) < 2 THEN
    RAISE EXCEPTION 'Imported JE requires >= 2 lines' USING ERRCODE = '23514';
  END IF;

  v_sign_mode := COALESCE(p_entry->>'sign_mode', 'POSITIVE');
  v_posted_by := COALESCE(NULLIF(p_entry->>'posted_by', '')::uuid, p_actor_user_id);

  SELECT
    COUNT(*),
    COALESCE(SUM(CASE (e->>'side') WHEN 'DEBIT' THEN (e->>'base_amount_agorot')::bigint ELSE -(e->>'base_amount_agorot')::bigint END), 0),
    COUNT(*) FILTER (WHERE (e->>'base_amount_agorot')::bigint < 0),
    COUNT(*) FILTER (WHERE (e->>'base_amount_agorot')::bigint > 0)
    INTO v_cnt, v_sum, v_neg_cnt, v_pos_cnt
    FROM jsonb_array_elements(p_lines) e;

  IF v_cnt < 2 OR v_sum <> 0 THEN
    RAISE EXCEPTION 'Imported JE unbalanced: cnt=%, sum=%', v_cnt, v_sum USING ERRCODE = '23514';
  END IF;
  IF (v_sign_mode = 'POSITIVE' AND v_neg_cnt > 0) OR (v_sign_mode = 'NEGATIVE' AND v_pos_cnt > 0) THEN
    RAISE EXCEPTION 'Imported JE sign_mode % violated', v_sign_mode USING ERRCODE = '23514';
  END IF;

  v_legacy_no := NULLIF(p_entry->>'legacy_entry_no', '')::bigint;
  IF v_legacy_no IS NOT NULL AND v_legacy_no BETWEEN 1 AND 9999999999 THEN
    v_entry_no := v_legacy_no;
    UPDATE ledger.sequence_counters
       SET last_value = GREATEST(last_value, v_entry_no)
     WHERE tenant_id = p_tenant_id AND scope_key = 'JE';
  ELSE
    UPDATE ledger.sequence_counters
       SET last_value = last_value + 1
     WHERE tenant_id = p_tenant_id AND scope_key = 'JE'
     RETURNING last_value INTO v_entry_no;
  END IF;

  INSERT INTO ledger.journal_entries (
    id, tenant_id, fiscal_year_id, fiscal_period_id, branch_id,
    entry_no, batch_no, status, sign_mode, entry_mode, entry_type_label,
    posting_date, doc_date, value_date, legacy_created_on,
    ref_1, ref_1_doc_type, ref_2, ref_2_doc_type, description,
    source_system, external_ref, import_batch_id, legacy_entry_no,
    created_by, posted_by, posted_at
  ) VALUES (
    v_je_id, p_tenant_id, p_fiscal_year_id, p_fiscal_period_id,
    NULLIF(p_entry->>'branch_id', '')::uuid,
    v_entry_no,
    NULLIF(p_entry->>'batch_no', '')::int,
    'POSTED',
    v_sign_mode,
    COALESCE(p_entry->>'entry_mode', 'GENERAL'),
    left(COALESCE(p_entry->>'entry_type_label', 'כללי'), 15),
    (p_entry->>'posting_date')::date,
    COALESCE(NULLIF(p_entry->>'doc_date', '')::date, (p_entry->>'posting_date')::date),
    COALESCE(NULLIF(p_entry->>'value_date', '')::date, (p_entry->>'posting_date')::date),
    NULLIF(p_entry->>'legacy_created_on', '')::date,
    NULLIF(left(p_entry->>'ref_1', 20), ''),
    NULLIF(left(p_entry->>'ref_1_doc_type', 3), ''),
    NULLIF(left(p_entry->>'ref_2', 20), ''),
    NULLIF(left(p_entry->>'ref_2_doc_type', 3), ''),
    NULLIF(left(p_entry->>'description', 50), ''),
    NULLIF(p_entry->>'source_system', ''),
    NULLIF(p_entry->>'external_ref', ''),
    p_import_batch_id,
    v_legacy_no,
    v_posted_by,
    v_posted_by,
    now()
  );

  INSERT INTO ledger.journal_lines (
    tenant_id, journal_entry_id, line_no, account_id, counter_account_id,
    side, base_amount_agorot, fx_currency_code, fx_amount_minor, fx_rate_micros,
    quantity_scaled, line_value_date, line_ref_1, line_ref_2, line_memo,
    legacy_recon1, legacy_recon2
  )
  SELECT
    p_tenant_id,
    v_je_id,
    (e->>'line_no')::int,
    (e->>'account_id')::uuid,
    NULLIF(e->>'counter_account_id', '')::uuid,
    e->>'side',
    (e->>'base_amount_agorot')::bigint,
    NULLIF(e->>'fx_currency_code', ''),
    NULLIF(e->>'fx_amount_minor', '')::bigint,
    NULLIF(e->>'fx_rate_micros', '')::bigint,
    COALESCE(NULLIF(e->>'quantity_scaled', '')::bigint, 0),
    NULLIF(e->>'line_value_date', '')::date,
    NULLIF(left(e->>'line_ref_1', 20), ''),
    NULLIF(left(e->>'line_ref_2', 20), ''),
    NULLIF(left(e->>'line_memo', 50), ''),
    NULLIF(left(e->>'legacy_recon1', 10), ''),
    NULLIF(left(e->>'legacy_recon2', 10), '')
  FROM jsonb_array_elements(p_lines) e;

  RETURN QUERY SELECT v_je_id, v_entry_no;
END;
$$;
ALTER FUNCTION ledger.import_journal_entry(UUID, UUID, UUID, UUID, JSONB, JSONB, UUID) OWNER TO il_erp_guard;

-- 4.12 Record Statutory Export (Captures audit_chain_head_hash, blocks SANDBOX — Test #11)
CREATE OR REPLACE FUNCTION ledger.record_statutory_export(
  p_tenant_id       UUID,
  p_export_type     TEXT,
  p_primary_id_15   CHAR(15),
  p_export_dir_ts   CHAR(8),
  p_export_path     VARCHAR(50),
  p_period_from     DATE,
  p_period_to       DATE,
  p_record_counts   JSONB,
  p_summary_totals  JSONB,
  p_file_sha256_map JSONB,
  p_actor_user_id   UUID,
  p_api_key_id      UUID DEFAULT NULL
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_export_id  UUID := ledger.gen_uuid_v7();
  v_meta       RECORD;
  v_head_hash  BYTEA;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT registered_edition, build_id INTO v_meta
    FROM ledger.software_release_metadata
   WHERE id = true;

  SELECT last_hash INTO v_head_hash
    FROM ledger.audit_chain_heads
   WHERE tenant_id = p_tenant_id
   FOR SHARE;

  INSERT INTO ledger.statutory_exports (
    id, tenant_id, export_type, primary_id_15, export_dir_timestamp, export_path,
    period_from, period_to, registered_edition, build_id,
    record_counts, summary_totals, file_sha256_map, audit_chain_head_hash,
    exported_by
  ) VALUES (
    v_export_id, p_tenant_id, p_export_type, p_primary_id_15, p_export_dir_ts, p_export_path,
    p_period_from, p_period_to, v_meta.registered_edition, v_meta.build_id,
    p_record_counts, p_summary_totals, p_file_sha256_map, v_head_hash,
    p_actor_user_id
  );

  PERFORM ledger.append_audit_event(
    p_tenant_id,
    'STATUTORY_EXPORT_RECORDED',
    'statutory_exports',
    v_export_id,
    p_actor_user_id,
    NULL,
    p_api_key_id,
    jsonb_build_object('export_type', p_export_type, 'primary_id_15', p_primary_id_15)
  );

  RETURN v_export_id;
END;
$$;
ALTER FUNCTION ledger.record_statutory_export(UUID, TEXT, CHAR(15), CHAR(8), VARCHAR(50), DATE, DATE, JSONB, JSONB, JSONB, UUID, UUID) OWNER TO il_erp_guard;

-- 4.13 Atomic Concurrency-Safe Idempotency Claim & Complete (ADJ-09, Test #18)
CREATE OR REPLACE FUNCTION ledger.claim_idempotency_key(
  p_tenant_id    UUID,
  p_api_key_id   UUID,
  p_idem_key     VARCHAR(128),
  p_request_hash BYTEA,
  p_ttl_hours    INT DEFAULT 24
)
RETURNS TABLE (acquired BOOLEAN, existing_status TEXT, existing_result_id UUID, existing_response JSONB)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_inserted   INT;
  v_existing   RECORD;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  -- In READ COMMITTED, concurrent duplicate INSERT blocks on the PK index lock until Session A commits/rolls back!
  INSERT INTO ledger.idempotency_keys (
    tenant_id, api_key_id, idem_key, request_hash, status, expires_at
  ) VALUES (
    p_tenant_id, p_api_key_id, p_idem_key, p_request_hash, 'IN_PROGRESS',
    now() + make_interval(hours => p_ttl_hours)
  )
  ON CONFLICT (tenant_id, api_key_id, idem_key) DO NOTHING;

  GET DIAGNOSTICS v_inserted = ROW_COUNT;

  IF v_inserted = 1 THEN
    RETURN QUERY SELECT true, 'IN_PROGRESS'::text, NULL::uuid, NULL::jsonb;
    RETURN;
  END IF;

  SELECT status, request_hash, result_id, response_payload
    INTO v_existing
    FROM ledger.idempotency_keys
   WHERE tenant_id = p_tenant_id
     AND api_key_id = p_api_key_id
     AND idem_key = p_idem_key;

  IF v_existing.request_hash <> p_request_hash THEN
    RAISE EXCEPTION 'IDEMPOTENCY_HASH_CONFLICT: idem_key % reused with different payload', p_idem_key
      USING ERRCODE = '23505';
  END IF;

  RETURN QUERY SELECT false, v_existing.status, v_existing.result_id, v_existing.response_payload;
END;
$$;
ALTER FUNCTION ledger.claim_idempotency_key(UUID, UUID, VARCHAR(128), BYTEA, INT) OWNER TO il_erp_guard;

CREATE OR REPLACE FUNCTION ledger.complete_idempotency_key(
  p_tenant_id        UUID,
  p_api_key_id       UUID,
  p_idem_key         VARCHAR(128),
  p_result_id        UUID,
  p_response_payload JSONB
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  UPDATE ledger.idempotency_keys
     SET status           = 'COMPLETED',
         result_id        = p_result_id,
         response_payload = p_response_payload
   WHERE tenant_id = p_tenant_id
     AND api_key_id = p_api_key_id
     AND idem_key = p_idem_key;
END;
$$;
ALTER FUNCTION ledger.complete_idempotency_key(UUID, UUID, VARCHAR(128), UUID, JSONB) OWNER TO il_erp_guard;

-- ============================================================================
-- PART 5: LEAST-PRIVILEGE GRANT MATRIX ACROSS ALL 6 ROLES (ADJ-01, ADJ-02, Test #13)
-- ============================================================================

-- CRITICAL: Revoke default PUBLIC EXECUTE on ALL functions owned by BOTH il_erp_owner and il_erp_guard!
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA ledger
  FROM PUBLIC, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier3_post, il_erp_cpa_auditor;
ALTER DEFAULT PRIVILEGES FOR ROLE il_erp_owner IN SCHEMA ledger REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE il_erp_guard IN SCHEMA ledger REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

SET LOCAL ROLE il_erp_owner;

REVOKE ALL ON ALL TABLES IN SCHEMA ledger FROM PUBLIC, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier3_post, il_erp_cpa_auditor;

REVOKE TRUNCATE, TRIGGER, REFERENCES ON ALL TABLES IN SCHEMA ledger
  FROM PUBLIC, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier3_post, il_erp_cpa_auditor;

GRANT SELECT ON ALL TABLES IN SCHEMA ledger
  TO il_erp_guard, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier3_post, il_erp_cpa_auditor;

GRANT INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA ledger TO il_erp_guard;

-- il_erp_tier2_draft: DRAFT journal authoring ONLY (NO status/entry_no/posted_* UPDATE, NO post_entry!)
GRANT INSERT, DELETE ON ledger.journal_entries TO il_erp_tier2_draft;
GRANT UPDATE (
  fiscal_year_id, fiscal_period_id, branch_id, batch_no,
  sign_mode, entry_mode, entry_type_label,
  posting_date, doc_date, value_date,
  ref_1, ref_1_doc_type, ref_2, ref_2_doc_type,
  description, source_system, external_ref, source_doc_id, reverses_entry_id
) ON ledger.journal_entries TO il_erp_tier2_draft;

GRANT INSERT, UPDATE, DELETE ON
  ledger.journal_lines,
  ledger.journal_line_dimensions,
  ledger.journal_vat_facts
TO il_erp_tier2_draft;

-- il_erp_tier3_post: DRAFT authoring + master setup + EXECUTE on posting/reconciliation/period functions
GRANT INSERT, DELETE ON ledger.journal_entries TO il_erp_tier3_post;
GRANT UPDATE (
  fiscal_year_id, fiscal_period_id, branch_id, batch_no,
  sign_mode, entry_mode, entry_type_label,
  posting_date, doc_date, value_date,
  ref_1, ref_1_doc_type, ref_2, ref_2_doc_type,
  description, source_system, external_ref, source_doc_id, reverses_entry_id
) ON ledger.journal_entries TO il_erp_tier3_post;

GRANT INSERT, UPDATE, DELETE ON
  ledger.journal_lines,
  ledger.journal_line_dimensions,
  ledger.journal_vat_facts,
  ledger.branches,
  ledger.fiscal_years,
  ledger.fiscal_periods,
  ledger.fx_rates,
  ledger.vat_rules,
  ledger.dimensions,
  ledger.dimension_values,
  ledger.gl_accounts,
  ledger.import_batches,
  ledger.users,
  ledger.api_keys
TO il_erp_tier3_post;

GRANT INSERT ON ledger.approval_tokens TO il_erp_tier3_post;

-- il_erp_cpa_auditor: Read + statutory export + Period 13 ADJUSTING drafts ONLY (NO post_entry!)
GRANT INSERT, DELETE ON ledger.journal_entries TO il_erp_cpa_auditor;
GRANT UPDATE (
  fiscal_year_id, fiscal_period_id, branch_id, batch_no,
  sign_mode, entry_mode, entry_type_label,
  posting_date, doc_date, value_date,
  ref_1, ref_1_doc_type, ref_2, ref_2_doc_type,
  description, source_system, external_ref
) ON ledger.journal_entries TO il_erp_cpa_auditor;

GRANT INSERT, UPDATE, DELETE ON
  ledger.journal_lines,
  ledger.journal_line_dimensions,
  ledger.journal_vat_facts
TO il_erp_cpa_auditor;

RESET ROLE;

-- Explicitly ensure private internal functions have ZERO external EXECUTE grants
REVOKE ALL ON FUNCTION
  ledger._post_entry_internal(UUID, UUID, UUID, UUID, UUID, BOOLEAN, UUID),
  ledger._reverse_journal_entry_internal(UUID, UUID, UUID, DATE, UUID, UUID, BOOLEAN, UUID)
FROM PUBLIC, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier3_post, il_erp_cpa_auditor;

-- Pure helpers for all runtime roles
GRANT EXECUTE ON FUNCTION
  ledger.current_tenant_id(),
  ledger.gen_uuid_v7(),
  ledger.is_valid_il_id(TEXT),
  ledger.round_half_up_div(NUMERIC, NUMERIC),
  ledger.calc_reg18_deductible_vat(BIGINT, SMALLINT, SMALLINT),
  ledger.convert_fx_to_base(BIGINT, BIGINT, INTEGER, SMALLINT, SMALLINT)
TO il_erp_guard, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier3_post, il_erp_cpa_auditor;

-- Trigger functions used as SECURITY INVOKER need EXECUTE for roles that run DML
GRANT EXECUTE ON FUNCTION
  ledger.tg_tenants_guard(),
  ledger.tg_approval_tokens_guard(),
  ledger.tg_journal_entries_guard(),
  ledger.tg_journal_lines_guard(),
  ledger.tg_journal_line_dims_guard(),
  ledger.tg_journal_vat_facts_guard(),
  ledger.tg_reconciliations_guard(),
  ledger.tg_reconciliation_lines_guard(),
  ledger.tg_audit_events_guard()
TO il_erp_guard, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier3_post, il_erp_cpa_auditor;

-- Idempotency helpers for tier2_draft and tier3_post
GRANT EXECUTE ON FUNCTION
  ledger.claim_idempotency_key(UUID, UUID, VARCHAR(128), BYTEA, INT),
  ledger.complete_idempotency_key(UUID, UUID, VARCHAR(128), UUID, JSONB)
TO il_erp_tier2_draft, il_erp_tier3_post;

-- Statutory export recording for tier3_post and cpa_auditor
GRANT EXECUTE ON FUNCTION
  ledger.record_statutory_export(UUID, TEXT, CHAR(15), CHAR(8), VARCHAR(50), DATE, DATE, JSONB, JSONB, JSONB, UUID, UUID)
TO il_erp_tier3_post, il_erp_cpa_auditor;

-- Posting / reconciliation / period / year-end / migration functions EXCLUSIVELY to il_erp_tier3_post!
GRANT EXECUTE ON FUNCTION
  ledger.append_audit_event(UUID, TEXT, TEXT, UUID, UUID, UUID, UUID, JSONB),
  ledger.post_entry(UUID, UUID, UUID, UUID, UUID),
  ledger.reverse_journal_entry(UUID, UUID, UUID, DATE, UUID, UUID),
  ledger.create_reconciliation(UUID, UUID, DATE, JSONB, UUID, UUID, UUID),
  ledger.cancel_reconciliation(UUID, UUID, UUID, UUID, DATE, UUID, UUID),
  ledger.lock_vat_period(UUID, CHAR(6), UUID, BOOLEAN, UUID),
  ledger.close_period(UUID, UUID, TEXT, UUID, UUID),
  ledger.reopen_period(UUID, UUID, UUID, UUID, UUID),
  ledger.close_fiscal_year(UUID, UUID, UUID, UUID, UUID),
  ledger.seal_migration(UUID, UUID, UUID),
  ledger.import_journal_entry(UUID, UUID, UUID, UUID, JSONB, JSONB, UUID)
TO il_erp_tier3_post;
