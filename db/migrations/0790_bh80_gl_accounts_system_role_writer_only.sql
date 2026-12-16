-- ============================================================================
-- 0790 — BH-80: gl_accounts.system_role is written only by the guarded writers.
--
-- il_erp_tier3_post held a table-level INSERT and UPDATE grant on ledger.gl_accounts (0003 / 0008). A TIER3 session
-- (for example the owner API key) could run `UPDATE ledger.gl_accounts SET system_role = ...` or insert an account with
-- a role. That skipped ledger.assign_account_system_role: no seal check, no class check, no "taken" check and no
-- GL_ACCOUNT_SYSTEM_ROLE_ASSIGNED audit event. It worked after the seal too (docs/history-runbook.md §2a: "after the
-- seal no system role changes"). Migration 0531 closed the same gap for gl_posting_rules and document_series.
--
-- After this migration:
--   - il_erp_tier3_post keeps INSERT and UPDATE on every gl_accounts column except system_role (column grants). Account
--     maintenance (name, 6111 codes, parent, address, active flag ...) is unchanged. A statement that writes
--     system_role, or an INSERT that names the column, is refused with 42501 (permission denied).
--   - Only SECURITY DEFINER writers (il_erp_guard) write system_role:
--       ledger.assign_account_system_role (0442 / 0521 / 0532 / 0791): the cut-over roles, before the seal;
--       ledger.assign_history_vat_role (new, below): the VAT roles a history load derives from the documents
--       (VAT_OUTPUT, VAT_INPUT_OTHER, VAT_INPUT_IMPORT_OTHER), before the seal. The history loader used a direct UPDATE.
--   - No other runtime role had INSERT or UPDATE on gl_accounts. Admin / owner connections (migrations, test fixtures)
--     are unchanged.
-- A column added to gl_accounts after this migration gets no TIER3 grant from the old table-level grant: grant it in the
-- migration that adds it.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------------------- the history VAT role writer
CREATE FUNCTION ledger.assign_history_vat_role(p_tenant_id uuid, p_account_id uuid, p_system_role text)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant uuid := ledger.current_tenant_id();
  v_actor      uuid;
  v_sealed     timestamptz;
  a            ledger.gl_accounts;
  v_holder     text;
BEGIN
  PERFORM ledger.l6_guard_irreversible('ASSIGN_ACCOUNT_SYSTEM_ROLE', 'ledger.migration_import');   -- as 0532: IRREVERSIBLE
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT migration_sealed_at INTO v_sealed FROM ledger.tenants WHERE id = p_tenant_id FOR SHARE;
  IF v_sealed IS NOT NULL THEN
    RAISE EXCEPTION 'MIGRATION_WINDOW_SEALED: assign_history_vat_role forbidden after %', v_sealed USING ERRCODE = '42501';
  END IF;
  IF p_system_role IS NULL OR p_system_role NOT IN ('VAT_OUTPUT', 'VAT_INPUT_OTHER', 'VAT_INPUT_IMPORT_OTHER') THEN
    RAISE EXCEPTION 'SYSTEM_ROLE_NOT_ASSIGNABLE: % (a history load assigns only VAT_OUTPUT, VAT_INPUT_OTHER or VAT_INPUT_IMPORT_OTHER)', p_system_role
      USING ERRCODE = '22023';
  END IF;
  SELECT * INTO a FROM ledger.gl_accounts x WHERE x.tenant_id = p_tenant_id AND x.id = p_account_id FOR UPDATE;
  IF a.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: gl account %', p_account_id USING ERRCODE = 'P0002';
  END IF;
  IF a.system_role IS NOT NULL THEN
    RAISE EXCEPTION 'SYSTEM_ROLE_ALREADY_SET: account % holds %', a.account_no, a.system_role USING ERRCODE = '23505';
  END IF;
  IF NOT a.is_active THEN
    RAISE EXCEPTION 'ACCOUNT_INACTIVE: account % is inactive', a.account_no USING ERRCODE = '22023';
  END IF;
  -- a VAT account is a balance-sheet account: an asset (input VAT receivable) or a liability (VAT payable; a legacy chart
  -- may keep input VAT as LIABILITY / CREDIT), never revenue or expense
  IF (a.account_class, a.normal_side) NOT IN (('ASSET', 'DEBIT'), ('LIABILITY', 'CREDIT')) OR a.subledger_kind <> 'GENERAL' THEN
    RAISE EXCEPTION 'SYSTEM_ROLE_CLASS_MISMATCH: % needs ASSET/DEBIT or LIABILITY/CREDIT/GENERAL, account % is %/%/%', p_system_role,
      a.account_no, a.account_class, a.normal_side, a.subledger_kind USING ERRCODE = '22023';
  END IF;
  SELECT x.account_no INTO v_holder FROM ledger.gl_accounts x
   WHERE x.tenant_id = p_tenant_id AND x.system_role = p_system_role AND x.id <> p_account_id;
  IF v_holder IS NOT NULL THEN
    RAISE EXCEPTION 'SYSTEM_ROLE_TAKEN: % is already held by account %', p_system_role, v_holder USING ERRCODE = '23505';
  END IF;
  UPDATE ledger.gl_accounts SET system_role = p_system_role WHERE tenant_id = p_tenant_id AND id = p_account_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'GL_ACCOUNT_SYSTEM_ROLE_ASSIGNED', 'gl_accounts', p_account_id, v_actor, NULL, NULL,
    jsonb_build_object('account_no', a.account_no, 'system_role', p_system_role, 'source', 'HISTORY_LOAD'));
  RETURN p_account_id;
END;
$function$;
ALTER FUNCTION ledger.assign_history_vat_role(uuid, uuid, text) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.assign_history_vat_role(uuid, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.assign_history_vat_role(uuid, uuid, text) TO il_erp_tier3_post;

-- ---------------------------------------------------------------------------- TIER3: every column but system_role
REVOKE INSERT, UPDATE ON ledger.gl_accounts FROM il_erp_tier3_post;
REVOKE INSERT (system_role), UPDATE (system_role) ON ledger.gl_accounts FROM il_erp_tier3_post;
DO $grant$
DECLARE
  v_cols text;
BEGIN
  SELECT string_agg(quote_ident(attname), ', ' ORDER BY attnum) INTO v_cols
    FROM pg_attribute
   WHERE attrelid = 'ledger.gl_accounts'::regclass AND attnum > 0 AND NOT attisdropped AND attname <> 'system_role';
  EXECUTE format('GRANT INSERT (%s), UPDATE (%s) ON ledger.gl_accounts TO il_erp_tier3_post', v_cols, v_cols);
END
$grant$;
