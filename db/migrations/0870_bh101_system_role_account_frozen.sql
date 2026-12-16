-- ============================================================================
-- 0870 — BH-101: an account that holds a system role keeps its class, side, sub-ledger kind and active flag, and it
-- cannot be deleted.
--
-- 0790 (BH-80) made gl_accounts.system_role writable only by the two guarded writers (ledger.assign_account_system_role,
-- ledger.assign_history_vat_role). Both writers refuse after the seal, and both check the class rule of the role
-- (SYSTEM_ROLE_CLASS_MISMATCH) and the active flag (ACCOUNT_INACTIVE). il_erp_tier3_post still holds UPDATE on every
-- other column and DELETE on the table (account maintenance). ledger.tg_gl_accounts_guard protects account_no, class and
-- side only on an account with POSTED lines. So an owner-key request (SET LOCAL ROLE il_erp_tier3_post) on a sealed tenant
-- could, on a role account:
--   - move INVENTORY_CHANGE_PERIODIC to ASSET (the writer allows only COGS or EXPENSE / DEBIT);
--   - move the VAT_OUTPUT account to sub-ledger CUSTOMER, or make VAT_OUTPUT / RETAINED_EARNINGS inactive;
--   - delete a role account with no posted line: the role is gone, the writer refuses to set it again
--     (MIGRATION_WINDOW_SEALED), and a posting that reads the role fails (a raw 23502 in the 700 path);
--   - rename account_no.
-- That breaks docs/history-runbook.md §2a ("after the seal no system role changes") through the other columns.
--
-- After this migration a BEFORE UPDATE OR DELETE trigger (trg_gl_accounts_frozen_role, ledger.tg_gl_accounts_frozen_role)
-- refuses, for every role (client tier roles, il_erp_guard inside a definer, the admin login), when OLD.system_role IS
-- NOT NULL:
--   - DELETE of the account;
--   - a change of id, tenant_id, account_class, normal_side, subledger_kind or is_active (also reactivation: the
--     writers never give a role to an inactive account, so a role account is active);
--   - a change of account_no AFTER the seal. Decision: before the seal account_no stays editable (the cut-over may still
--     renumber its chart; an account with POSTED lines keeps its number by tg_gl_accounts_guard as before). After the
--     seal the role map is certified: the cut-over reports, the GL_ACCOUNT_SYSTEM_ROLE_ASSIGNED audit events and the
--     open-format exports name the role account by its number, so the number is frozen with the role.
-- The refusal is P0001 'SYSTEM_ROLE_ACCOUNT_FROZEN: ...' (a 422 with that code at the gateway), before and after the seal.
-- Still editable on a role account: account_name, the 6111 codes, trial_balance_code / _desc, parent_account_id, branch,
-- currency and the other columns. The role itself is not a client column (0790). A row with no role is not affected.
-- The admin fixture of the tests can still clear a role (UPDATE system_role = NULL with no other column): that changes no
-- frozen column. 0790 column grants, ledger.tg_gl_accounts_guard and the DELETE grant of il_erp_tier3_post are kept.
-- The trigger name sorts before trg_gl_accounts_guard, so a role account answers with this code first.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE FUNCTION ledger.tg_gl_accounts_frozen_role()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v_sealed timestamptz;
  v_cols   text[] := ARRAY[]::text[];
BEGIN
  IF OLD.system_role IS NULL THEN
    RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
  END IF;
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'SYSTEM_ROLE_ACCOUNT_FROZEN: account % holds system role %; an account with a system role cannot be deleted',
      OLD.account_no, OLD.system_role USING ERRCODE = 'P0001';
  END IF;
  IF NEW.id IS DISTINCT FROM OLD.id THEN v_cols := v_cols || 'id'::text; END IF;
  IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN v_cols := v_cols || 'tenant_id'::text; END IF;
  IF NEW.account_class IS DISTINCT FROM OLD.account_class THEN v_cols := v_cols || 'account_class'::text; END IF;
  IF NEW.normal_side IS DISTINCT FROM OLD.normal_side THEN v_cols := v_cols || 'normal_side'::text; END IF;
  IF NEW.subledger_kind IS DISTINCT FROM OLD.subledger_kind THEN v_cols := v_cols || 'subledger_kind'::text; END IF;
  IF NEW.is_active IS DISTINCT FROM OLD.is_active THEN v_cols := v_cols || 'is_active'::text; END IF;
  IF NEW.account_no IS DISTINCT FROM OLD.account_no THEN
    SELECT t.migration_sealed_at INTO v_sealed FROM ledger.tenants t WHERE t.id = OLD.tenant_id;
    IF v_sealed IS NOT NULL THEN
      v_cols := v_cols || 'account_no'::text;
    END IF;
  END IF;
  IF cardinality(v_cols) > 0 THEN
    RAISE EXCEPTION 'SYSTEM_ROLE_ACCOUNT_FROZEN: account % holds system role %; % cannot change (account_no after the seal)',
      OLD.account_no, OLD.system_role, array_to_string(v_cols, ', ') USING ERRCODE = 'P0001';
  END IF;
  RETURN NEW;
END;
$function$;
ALTER FUNCTION ledger.tg_gl_accounts_frozen_role() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.tg_gl_accounts_frozen_role() FROM PUBLIC;

CREATE TRIGGER trg_gl_accounts_frozen_role
  BEFORE UPDATE OR DELETE ON ledger.gl_accounts
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_gl_accounts_frozen_role();
-- as trg_gl_accounts_guard: it also fires under session_replication_role = replica
ALTER TABLE ledger.gl_accounts ENABLE ALWAYS TRIGGER trg_gl_accounts_frozen_role;
