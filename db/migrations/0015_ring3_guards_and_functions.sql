-- ============================================================================
-- il-erp-kernel | Ring 3: Open Banking & Treasury
-- Migration 0015: triggers, guards and business functions.
--
-- Trigger security convention (same as Ring 1/2):
--   * "who may write" gates are SECURITY INVOKER and test current_user = 'il_erp_guard'
--     (inside a SECURITY DEFINER function owned by il_erp_guard current_user IS il_erp_guard;
--      a direct client write runs as the tier role).
--   * validation / locking triggers that must read across tables are SECURITY DEFINER,
--     never look at current_user, and always filter by NEW.tenant_id explicitly.
--   * every SECURITY DEFINER business function calls ledger.r3_require_tenant() first.
-- Functions are created as the migration superuser and handed to il_erp_guard at the end.
-- ============================================================================

-- ============================================================================
-- §A. Tenant context, verified actor (R3-ADJ-03), one-shot tokens (R3-ADJ-22)
-- ============================================================================

CREATE FUNCTION ledger.r3_require_tenant(p_tenant_id UUID)
RETURNS VOID
LANGUAGE plpgsql STABLE
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF p_tenant_id IS NULL OR ledger.current_tenant_id() IS DISTINCT FROM p_tenant_id THEN
    RAISE EXCEPTION 'R3_TENANT_CONTEXT_MISMATCH: function called for tenant % from context %',
      p_tenant_id, ledger.current_tenant_id() USING ERRCODE = '42501';
  END IF;
END;
$$;

-- Verified actor of this transaction: bound API key (not revoked/expired) of an active human user.
CREATE FUNCTION ledger._r3_actor(p_tenant_id UUID)
RETURNS UUID
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  SELECT sac.actor_user_id INTO v_actor
    FROM ledger._session_auth_contexts sac
    JOIN ledger.api_keys k ON k.tenant_id = sac.tenant_id AND k.id = sac.api_key_id
    JOIN ledger.users u    ON u.tenant_id = sac.tenant_id AND u.id = sac.actor_user_id
   WHERE sac.backend_pid = pg_backend_pid()
     AND sac.tx_id = pg_current_xact_id()
     AND sac.tenant_id = p_tenant_id
     AND k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > now())
     AND k.tier = 'TIER3_POST'   -- a TIER1/TIER2 key bound into a tier-3 session is not a Ring 3 actor
     AND u.is_active AND NOT u.is_system;
  IF v_actor IS NULL THEN
    RAISE EXCEPTION 'R3_ACTOR_NOT_BOUND: no verified, active TIER3_POST actor bound to this transaction (call bind_authenticated_session)'
      USING ERRCODE = '42501';
  END IF;
  RETURN v_actor;
END;
$$;

-- One-shot approval token consumption. DUAL: approver must be another active human user.
-- SOLO_OWNER_STEPUP tokens are honoured only while tenants.solo_owner_mode = true.
CREATE FUNCTION ledger._r3_consume_token(
  p_tenant_id UUID, p_token_id UUID, p_action TEXT, p_target_id UUID, p_actor UUID)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_tok  ledger.approval_tokens%ROWTYPE;
  v_solo BOOLEAN;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  IF p_token_id IS NULL THEN
    RAISE EXCEPTION 'R3_TOKEN_REQUIRED: % requires an approval token', p_action USING ERRCODE = '42501';
  END IF;
  SELECT * INTO v_tok FROM ledger.approval_tokens
   WHERE tenant_id = p_tenant_id AND id = p_token_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R3_TOKEN_INVALID: token % not found for tenant', p_token_id USING ERRCODE = '42501';
  END IF;
  IF v_tok.consumed_at IS NOT NULL THEN
    RAISE EXCEPTION 'R3_TOKEN_REPLAY: token % was already consumed', p_token_id USING ERRCODE = '42501';
  END IF;
  IF v_tok.expires_at <= now() THEN
    RAISE EXCEPTION 'R3_TOKEN_EXPIRED: token % expired', p_token_id USING ERRCODE = '42501';
  END IF;
  IF v_tok.target_id IS DISTINCT FROM p_target_id THEN
    RAISE EXCEPTION 'R3_TOKEN_TARGET_MISMATCH: token % targets %, not %', p_token_id, v_tok.target_id, p_target_id
      USING ERRCODE = '42501';
  END IF;
  SELECT solo_owner_mode INTO v_solo FROM ledger.tenants WHERE id = p_tenant_id;
  IF v_tok.action_type = 'SOLO_OWNER_STEPUP' THEN
    IF NOT v_solo THEN
      RAISE EXCEPTION 'R3_SOLO_STEPUP_DENIED: tenant is in DUAL mode' USING ERRCODE = '42501';
    END IF;
  ELSIF v_tok.action_type <> p_action THEN
    RAISE EXCEPTION 'R3_TOKEN_ACTION_MISMATCH: token is %, % required', v_tok.action_type, p_action
      USING ERRCODE = '42501';
  ELSIF v_tok.approved_by = p_actor THEN
    RAISE EXCEPTION 'R3_SELF_APPROVAL: approver must differ from the acting user' USING ERRCODE = '42501';
  END IF;
  -- both users locked FOR SHARE so neither can be deactivated mid-approval (R3-ADJ-03)
  PERFORM 1 FROM ledger.users
    WHERE tenant_id = p_tenant_id AND id IN (v_tok.approved_by, p_actor)
      AND is_active AND NOT is_system AND role IN ('OWNER','BOOKKEEPER')
    FOR SHARE;
  IF NOT EXISTS (SELECT 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = v_tok.approved_by
                   AND is_active AND NOT is_system AND role IN ('OWNER','BOOKKEEPER')) THEN
    RAISE EXCEPTION 'R3_APPROVER_INVALID: approver is not an active approver user' USING ERRCODE = '42501';
  END IF;
  UPDATE ledger.approval_tokens SET consumed_at = now() WHERE tenant_id = p_tenant_id AND id = p_token_id;
  RETURN v_tok.approved_by;
END;
$$;

-- Server-side actor stamping (R3-ADJ-03). TG_ARGV[0] = actor column, TG_ARGV[1] = 'optional'.
CREATE FUNCTION ledger.tg_r3_stamp_actor()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_col   TEXT := TG_ARGV[0];
  v_given UUID;
  v_actor UUID;
BEGIN
  v_given := (to_jsonb(NEW) ->> v_col)::uuid;
  IF TG_OP = 'UPDATE' THEN
    IF v_given IS DISTINCT FROM (to_jsonb(OLD) ->> v_col)::uuid AND current_user <> 'il_erp_guard' THEN
      RAISE EXCEPTION 'R3_ACTOR_COLUMN_IMMUTABLE: %.% cannot be rewritten', TG_TABLE_NAME, v_col USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  IF current_user = 'il_erp_guard' AND v_given IS NOT NULL THEN
    RETURN NEW;  -- kernel functions stamp the verified actor themselves
  END IF;
  IF TG_NARGS > 1 AND TG_ARGV[1] = 'optional'
     AND ledger.current_verified_session_actor(NEW.tenant_id) IS NULL AND v_given IS NULL THEN
    RETURN NEW;  -- unattended worker ingestion
  END IF;
  v_actor := ledger._r3_actor(NEW.tenant_id);
  IF v_given IS NOT NULL AND v_given <> v_actor THEN
    RAISE EXCEPTION 'R3_ACTOR_SPOOFED: %.% = % but the verified session actor is %', TG_TABLE_NAME, v_col, v_given, v_actor
      USING ERRCODE = '42501';
  END IF;
  NEW := jsonb_populate_record(NEW, jsonb_build_object(v_col, v_actor));
  RETURN NEW;
END;
$$;

DO $$
DECLARE
  v_pair TEXT[];
BEGIN
  FOREACH v_pair SLICE 1 IN ARRAY ARRAY[
    ['payment_runs','created_by',''], ['treasury_transfers','created_by',''], ['recon_rules','created_by',''],
    ['cashbox_counts','counted_by',''], ['tenant_tax_advance_rates','created_by',''],
    ['cashflow_forecast_items','created_by',''], ['customer_masav_mandates','created_by',''],
    ['masav_debit_runs','created_by',''], ['cashflow_scenarios','created_by',''],
    ['supplier_bank_change_requests','requested_by',''], ['masav_batches','generated_by',''],
    ['statutory_tax_payments','created_by',''], ['open_banking_pisp_initiations','initiated_by',''],
    ['masav_return_files','imported_by',''], ['bank_feed_batches','imported_by','optional']
  ] LOOP
    EXECUTE format(
      'CREATE TRIGGER trg_r3_stamp_actor BEFORE INSERT OR UPDATE ON ledger.%I
         FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_stamp_actor(%L%s)',
      v_pair[1], v_pair[2], CASE WHEN v_pair[3] = '' THEN '' ELSE ', ' || quote_literal(v_pair[3]) END);
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ALWAYS TRIGGER trg_r3_stamp_actor', v_pair[1]);
  END LOOP;
END
$$;

-- ============================================================================
-- §B. solo_owner_mode one-way + DUAL approver floor (R3-ADJ-03, conflict C3)
-- ============================================================================
CREATE FUNCTION ledger.tg_r3_tenants_solo_owner_one_way()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF OLD.solo_owner_mode = false AND NEW.solo_owner_mode = true THEN
    RAISE EXCEPTION 'R3_SOLO_OWNER_ONE_WAY: solo_owner_mode cannot be re-enabled (true -> false is one-way)'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r3_tenants_solo_owner BEFORE UPDATE OF solo_owner_mode ON ledger.tenants
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_tenants_solo_owner_one_way();
ALTER TABLE ledger.tenants ENABLE ALWAYS TRIGGER trg_r3_tenants_solo_owner;

CREATE FUNCTION ledger.tg_r3_users_dual_floor()
RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_solo   BOOLEAN;
  v_others INTEGER;
BEGIN
  IF NOT (OLD.is_active AND NOT OLD.is_system AND OLD.role IN ('OWNER','BOOKKEEPER'))
     OR (NEW.is_active AND NOT NEW.is_system AND NEW.role IN ('OWNER','BOOKKEEPER')) THEN
    RETURN NEW;  -- not removing an approver
  END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended('r3_dual_floor:' || NEW.tenant_id::text, 0));
  SELECT solo_owner_mode INTO v_solo FROM ledger.tenants WHERE id = NEW.tenant_id;
  IF v_solo THEN
    RETURN NEW;
  END IF;
  SELECT count(*) INTO v_others FROM ledger.users
   WHERE tenant_id = NEW.tenant_id AND id <> NEW.id
     AND is_active AND NOT is_system AND role IN ('OWNER','BOOKKEEPER');
  IF v_others < 2 THEN
    RAISE EXCEPTION 'R3_DUAL_APPROVER_FLOOR: DUAL tenant would drop below two active approvers'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r3_users_dual_floor BEFORE UPDATE OF is_active, role, is_system ON ledger.users
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_users_dual_floor();
ALTER TABLE ledger.users ENABLE ALWAYS TRIGGER trg_r3_users_dual_floor;

-- ============================================================================
-- §C. BOI bank directory existence for text bank fields (torture #42)
-- ============================================================================
CREATE FUNCTION ledger.r3_bank_in_directory(p_bank TEXT, p_branch TEXT)
RETURNS BOOLEAN
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
  SELECT p_bank IS NULL OR p_bank !~ '^[0-9]{1,2}$'
      OR (p_branch ~ '^[0-9]{1,3}$' AND EXISTS (
            SELECT 1 FROM ledger.il_bank_directory d
             WHERE d.bank_code = p_bank::smallint AND d.branch_no = p_branch::smallint AND d.is_active IS NOT FALSE));
$$;

CREATE FUNCTION ledger.tg_r3_bank_directory_check()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_bank   TEXT := to_jsonb(NEW) ->> TG_ARGV[0];
  v_branch TEXT := to_jsonb(NEW) ->> TG_ARGV[1];
BEGIN
  IF NOT ledger.r3_bank_in_directory(v_bank, v_branch) THEN
    RAISE EXCEPTION 'R3_BANK_BRANCH_NOT_IN_DIRECTORY: bank % branch % is not in il_bank_directory', v_bank, v_branch
      USING ERRCODE = '23503';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r3_suppliers_bank_directory BEFORE INSERT OR UPDATE OF bank_code, bank_branch ON ledger.suppliers
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_bank_directory_check('bank_code', 'bank_branch');
CREATE TRIGGER trg_r3_sbcr_bank_directory BEFORE INSERT OR UPDATE ON ledger.supplier_bank_change_requests
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_bank_directory_check('new_bank_code', 'new_bank_branch');
CREATE TRIGGER trg_r3_cmm_bank_directory BEFORE INSERT OR UPDATE ON ledger.customer_masav_mandates
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_bank_directory_check('bank_code', 'bank_branch');
ALTER TABLE ledger.suppliers ENABLE ALWAYS TRIGGER trg_r3_suppliers_bank_directory;
ALTER TABLE ledger.supplier_bank_change_requests ENABLE ALWAYS TRIGGER trg_r3_sbcr_bank_directory;
ALTER TABLE ledger.customer_masav_mandates ENABLE ALWAYS TRIGGER trg_r3_cmm_bank_directory;

-- ============================================================================
-- §D. Anti-BEC on suppliers (R3-ADJ-02): bank columns change only via approved requests
-- ============================================================================
-- SECURITY INVOKER on purpose: tenants RLS limits a tier role to its own row (a DEFINER
-- version leaked another tenant's seal status; caught by the #3 cross-tenant sweep).
CREATE FUNCTION ledger._r3_tenant_sealed(p_tenant_id UUID)
RETURNS BOOLEAN
LANGUAGE sql STABLE SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
  SELECT migration_sealed_at IS NOT NULL FROM ledger.tenants WHERE id = p_tenant_id;
$$;

CREATE FUNCTION ledger.tg_r3_suppliers_anti_bec()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF current_user = 'il_erp_guard' THEN
    RETURN NEW;
  END IF;
  IF TG_OP = 'UPDATE' THEN
    IF (NEW.bank_code, NEW.bank_branch, NEW.bank_account, NEW.iban, NEW.bic_swift)
       IS DISTINCT FROM (OLD.bank_code, OLD.bank_branch, OLD.bank_account, OLD.iban, OLD.bic_swift) THEN
      RAISE EXCEPTION 'ANTI_BEC_DIRECT_BANK_UPDATE: supplier bank details change only through an approved supplier_bank_change_request'
        USING ERRCODE = '42501';
    END IF;
  ELSIF num_nonnulls(NEW.bank_code, NEW.bank_branch, NEW.bank_account, NEW.iban, NEW.bic_swift) > 0
        AND ledger._r3_tenant_sealed(NEW.tenant_id) THEN
    RAISE EXCEPTION 'ANTI_BEC_SEALED_INSERT: after migration seal a new supplier is created without bank details; use request_supplier_bank_change()'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r3_suppliers_anti_bec BEFORE INSERT OR UPDATE ON ledger.suppliers
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_suppliers_anti_bec();
ALTER TABLE ledger.suppliers ENABLE ALWAYS TRIGGER trg_r3_suppliers_anti_bec;

-- Defence in depth: tier 3 keeps INSERT/UPDATE only on the non-bank columns.
REVOKE INSERT, UPDATE ON ledger.suppliers FROM il_erp_tier3_post;
DO $$
DECLARE
  v_cols TEXT;
BEGIN
  SELECT string_agg(quote_ident(column_name), ', ' ORDER BY ordinal_position) INTO v_cols
    FROM information_schema.columns
   WHERE table_schema = 'ledger' AND table_name = 'suppliers'
     AND column_name NOT IN ('bank_code','bank_branch','bank_account','iban','bic_swift');
  EXECUTE format('GRANT INSERT (%s), UPDATE (%s) ON ledger.suppliers TO il_erp_tier3_post', v_cols, v_cols);
END
$$;

-- old_bank_snapshot is filled by the server, never by the caller
CREATE FUNCTION ledger.tg_r3_sbcr_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'R3_SBCR_DIRECT_WRITE: use request/approve/reject_supplier_bank_change()' USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'UPDATE' AND OLD.status <> 'PENDING_APPROVAL' AND NEW.status IS DISTINCT FROM OLD.status THEN
    RAISE EXCEPTION 'R3_SBCR_FINAL: decided request % cannot change status', OLD.id USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r3_sbcr_guard BEFORE INSERT OR UPDATE OR DELETE ON ledger.supplier_bank_change_requests
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_sbcr_guard();
ALTER TABLE ledger.supplier_bank_change_requests ENABLE ALWAYS TRIGGER trg_r3_sbcr_guard;

CREATE FUNCTION ledger.request_supplier_bank_change(
  p_tenant_id UUID, p_supplier_id UUID, p_new_bank_code TEXT, p_new_bank_branch TEXT, p_new_bank_account TEXT,
  p_new_iban TEXT, p_new_bic_swift TEXT, p_evidence_ref TEXT)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  v_sup   ledger.suppliers%ROWTYPE;
  v_id    UUID;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_sup FROM ledger.suppliers WHERE tenant_id = p_tenant_id AND id = p_supplier_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R3_SUPPLIER_NOT_FOUND' USING ERRCODE = '23503';
  END IF;
  INSERT INTO ledger.supplier_bank_change_requests (
    tenant_id, supplier_id, old_bank_snapshot, new_bank_code, new_bank_branch, new_bank_account,
    new_iban, new_bic_swift, verification_evidence_ref, requested_by)
  VALUES (p_tenant_id, p_supplier_id,
    jsonb_build_object('bank_code', v_sup.bank_code, 'bank_branch', v_sup.bank_branch, 'bank_account', v_sup.bank_account,
                       'iban', v_sup.iban, 'bic_swift', v_sup.bic_swift),
    p_new_bank_code, p_new_bank_branch, p_new_bank_account, p_new_iban, p_new_bic_swift, p_evidence_ref, v_actor)
  RETURNING id INTO v_id;
  RETURN v_id;
END;
$$;

CREATE FUNCTION ledger.approve_supplier_bank_change(p_tenant_id UUID, p_request_id UUID, p_token_id UUID)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor    UUID;
  v_req      ledger.supplier_bank_change_requests%ROWTYPE;
  v_approver UUID;
  v_solo     BOOLEAN;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_req FROM ledger.supplier_bank_change_requests
   WHERE tenant_id = p_tenant_id AND id = p_request_id FOR UPDATE;
  IF NOT FOUND OR v_req.status <> 'PENDING_APPROVAL' THEN
    RAISE EXCEPTION 'R3_SBCR_NOT_PENDING' USING ERRCODE = '55000';
  END IF;
  SELECT solo_owner_mode INTO v_solo FROM ledger.tenants WHERE id = p_tenant_id;
  IF NOT v_solo AND v_actor = v_req.requested_by THEN
    RAISE EXCEPTION 'R3_SELF_APPROVAL: the requester cannot approve its own bank change' USING ERRCODE = '42501';
  END IF;
  v_approver := ledger._r3_consume_token(p_tenant_id, p_token_id, 'APPROVE_SUPPLIER_BANK_CHANGE', p_request_id, v_req.requested_by);
  PERFORM 1 FROM ledger.suppliers WHERE tenant_id = p_tenant_id AND id = v_req.supplier_id FOR UPDATE;
  UPDATE ledger.suppliers
     SET bank_code = v_req.new_bank_code, bank_branch = v_req.new_bank_branch, bank_account = v_req.new_bank_account,
         iban = v_req.new_iban, bic_swift = v_req.new_bic_swift
   WHERE tenant_id = p_tenant_id AND id = v_req.supplier_id;
  UPDATE ledger.supplier_bank_change_requests
     SET status = 'APPROVED', approved_by = v_approver, approval_token_id = p_token_id, decided_at = now(),
         revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_request_id;
END;
$$;

CREATE FUNCTION ledger.reject_supplier_bank_change(p_tenant_id UUID, p_request_id UUID, p_note TEXT)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  UPDATE ledger.supplier_bank_change_requests
     SET status = 'REJECTED', decided_at = now(), decision_note = p_note, revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_request_id AND status = 'PENDING_APPROVAL';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R3_SBCR_NOT_PENDING' USING ERRCODE = '55000';
  END IF;
END;
$$;

-- ============================================================================
-- §E. Open Banking private-account firewall (R3-ADJ-16)
-- ============================================================================
CREATE FUNCTION ledger.tg_r3_obea_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF current_user <> 'il_erp_guard' AND NEW.binding_status <> 'UNLINKED_HOLD' THEN
      RAISE EXCEPTION 'R3_OBEA_FAIL_CLOSED: a new external account always starts as UNLINKED_HOLD' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  IF OLD.binding_status = 'EXCLUDED_PRIVATE' AND NEW.binding_status <> 'EXCLUDED_PRIVATE' THEN
    RAISE EXCEPTION 'R3_EXCLUDED_PRIVATE_IRREVERSIBLE: external account % is permanently excluded', OLD.id
      USING ERRCODE = '42501';
  END IF;
  IF current_user <> 'il_erp_guard'
     AND (NEW.binding_status, NEW.bank_account_id, NEW.corporate_card_id, NEW.approved_by, NEW.approved_at,
          NEW.override_approval_token_id, NEW.allow_business_flag, NEW.account_holder_vat_id, NEW.currency_code,
          NEW.provider_account_kind)
         IS DISTINCT FROM
         (OLD.binding_status, OLD.bank_account_id, OLD.corporate_card_id, OLD.approved_by, OLD.approved_at,
          OLD.override_approval_token_id, OLD.allow_business_flag, OLD.account_holder_vat_id, OLD.currency_code,
          OLD.provider_account_kind) THEN
    RAISE EXCEPTION 'R3_OBEA_DIRECT_BINDING: binding changes only via link_external_account()/exclude_external_account()'
      USING ERRCODE = '42501';
  END IF;
  IF OLD.binding_status IN ('LINKED_BANK','LINKED_CORPORATE_CARD') AND NEW.binding_status NOT IN ('LINKED_BANK','LINKED_CORPORATE_CARD') THEN
    UPDATE ledger.bank_feed_transactions SET quarantined = true
     WHERE tenant_id = OLD.tenant_id AND external_account_id = OLD.id AND NOT quarantined;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r3_obea_guard BEFORE INSERT OR UPDATE ON ledger.open_banking_external_accounts
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_obea_guard();
ALTER TABLE ledger.open_banking_external_accounts ENABLE ALWAYS TRIGGER trg_r3_obea_guard;

CREATE FUNCTION ledger.link_external_account(
  p_tenant_id UUID, p_external_account_id UUID, p_bank_account_id UUID, p_corporate_card_id UUID, p_token_id UUID DEFAULT NULL)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor  UUID;
  v_ext    ledger.open_banking_external_accounts%ROWTYPE;
  v_vat    TEXT;
  v_ccy    TEXT;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_ext FROM ledger.open_banking_external_accounts
   WHERE tenant_id = p_tenant_id AND id = p_external_account_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R3_OBEA_NOT_FOUND' USING ERRCODE = '23503';
  END IF;
  IF v_ext.binding_status = 'EXCLUDED_PRIVATE' THEN
    RAISE EXCEPTION 'R3_EXCLUDED_PRIVATE_IRREVERSIBLE: external account % is permanently excluded', v_ext.id
      USING ERRCODE = '42501';
  END IF;
  IF num_nonnulls(p_bank_account_id, p_corporate_card_id) <> 1 THEN
    RAISE EXCEPTION 'R3_OBEA_LINK_TARGET: exactly one of bank account / corporate card' USING ERRCODE = '22023';
  END IF;
  IF p_bank_account_id IS NOT NULL THEN
    IF v_ext.provider_account_kind NOT IN ('CHECKING','FX_CHECKING') THEN
      RAISE EXCEPTION 'R3_OBEA_KIND_MISMATCH: % cannot link to a bank account', v_ext.provider_account_kind USING ERRCODE = '22023';
    END IF;
    SELECT currency_code INTO v_ccy FROM ledger.bank_accounts WHERE tenant_id = p_tenant_id AND id = p_bank_account_id;
  ELSE
    IF v_ext.provider_account_kind <> 'CREDIT_CARD' THEN
      RAISE EXCEPTION 'R3_OBEA_KIND_MISMATCH: % cannot link to a corporate card', v_ext.provider_account_kind USING ERRCODE = '22023';
    END IF;
    SELECT currency_code INTO v_ccy FROM ledger.corporate_cards WHERE tenant_id = p_tenant_id AND id = p_corporate_card_id;
  END IF;
  IF v_ccy IS DISTINCT FROM v_ext.currency_code THEN
    RAISE EXCEPTION 'R3_OBEA_CURRENCY_MISMATCH: external % vs target %', v_ext.currency_code, v_ccy USING ERRCODE = '22023';
  END IF;
  SELECT vat_id INTO v_vat FROM ledger.tenants WHERE id = p_tenant_id;
  IF NOT (v_ext.allow_business_flag AND v_ext.account_holder_vat_id IS NOT DISTINCT FROM v_vat) THEN
    PERFORM ledger._r3_consume_token(p_tenant_id, p_token_id, 'LINK_NON_BUSINESS_BANK_ACCOUNT', p_external_account_id, v_actor);
  END IF;
  UPDATE ledger.open_banking_external_accounts
     SET binding_status = CASE WHEN p_bank_account_id IS NOT NULL THEN 'LINKED_BANK' ELSE 'LINKED_CORPORATE_CARD' END,
         bank_account_id = p_bank_account_id, corporate_card_id = p_corporate_card_id,
         override_approval_token_id = p_token_id, approved_by = v_actor, approved_at = now(),
         revision = revision + 1, updated_at = now()
   WHERE tenant_id = p_tenant_id AND id = p_external_account_id;
END;
$$;

CREATE FUNCTION ledger.exclude_external_account(p_tenant_id UUID, p_external_account_id UUID)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  PERFORM ledger._r3_actor(p_tenant_id);
  UPDATE ledger.open_banking_external_accounts
     SET binding_status = 'EXCLUDED_PRIVATE', bank_account_id = NULL, corporate_card_id = NULL,
         approved_by = NULL, approved_at = NULL, revision = revision + 1, updated_at = now()
   WHERE tenant_id = p_tenant_id AND id = p_external_account_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R3_OBEA_NOT_FOUND' USING ERRCODE = '23503';
  END IF;
END;
$$;

-- ============================================================================
-- §F. Bank feed: write gate, firewall, overlap gate, aliases, PAN guard (R3-ADJ-05/06/16/22)
-- ============================================================================
CREATE FUNCTION ledger.tg_r3_feed_tx_gate()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'R3_FEED_APPEND_ONLY: bank feed rows are never deleted' USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'INSERT' THEN
    IF current_user <> 'il_erp_guard'
       AND (NEW.overlap_status <> 'UNIQUE_OK' OR NEW.duplicate_of_tx_id IS NOT NULL OR NEW.overlap_decided_by IS NOT NULL
            OR NEW.quarantined OR NEW.triage_status NOT IN ('OPEN','RULE_IDENTIFIED')) THEN
      RAISE EXCEPTION 'R3_FEED_CLASSIFICATION_IS_SERVER_SIDE: overlap / quarantine / reconciliation state is set by the kernel'
        USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  -- UPDATE
  IF OLD.tx_status = 'BOOKED' AND (
       NEW.tx_status <> 'BOOKED' OR NEW.amount_minor <> OLD.amount_minor OR NEW.direction <> OLD.direction
    OR NEW.currency_code <> OLD.currency_code OR NEW.base_agorot IS DISTINCT FROM OLD.base_agorot
    OR NEW.booking_date IS DISTINCT FROM OLD.booking_date OR NEW.value_date IS DISTINCT FROM OLD.value_date
    OR NEW.provider_tx_id IS DISTINCT FROM OLD.provider_tx_id OR NEW.dedup_fingerprint <> OLD.dedup_fingerprint
    OR NEW.bank_account_id IS DISTINCT FROM OLD.bank_account_id OR NEW.corporate_card_id IS DISTINCT FROM OLD.corporate_card_id
    OR NEW.batch_id <> OLD.batch_id OR NEW.external_account_id IS DISTINCT FROM OLD.external_account_id) THEN
    RAISE EXCEPTION 'R3_FEED_BOOKED_IMMUTABLE: BOOKED feed row % is immutable', OLD.id USING ERRCODE = '42501';
  END IF;
  IF OLD.tx_status = 'DROPPED' THEN
    RAISE EXCEPTION 'R3_FEED_DROPPED_FINAL: DROPPED feed row % is final', OLD.id USING ERRCODE = '42501';
  END IF;
  IF current_user <> 'il_erp_guard'
     AND (NEW.overlap_status, NEW.duplicate_of_tx_id, NEW.superseded_by_tx_id, NEW.overlap_decided_by,
          NEW.overlap_decided_at, NEW.quarantined, NEW.triage_status)
         IS DISTINCT FROM
         (OLD.overlap_status, OLD.duplicate_of_tx_id, OLD.superseded_by_tx_id, OLD.overlap_decided_by,
          OLD.overlap_decided_at, OLD.quarantined, OLD.triage_status) THEN
    RAISE EXCEPTION 'R3_FEED_CLASSIFICATION_IS_SERVER_SIDE: use decide_feed_overlap() / reconciliation functions'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;

CREATE FUNCTION ledger.tg_r3_feed_tx_validate()
RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_batch ledger.bank_feed_batches%ROWTYPE;
  v_ext   ledger.open_banking_external_accounts%ROWTYPE;
  -- account_key is a STORED generated column: it reads NULL inside a BEFORE trigger, so recompute it here
  v_key   UUID := COALESCE(NEW.bank_account_id, NEW.corporate_card_id);
BEGIN
  -- PCI-DSS SAQ-A zero-PAN on every free-text field of the feed row (torture #39/#45)
  IF ledger.contains_card_pan(NEW.description_raw) OR ledger.contains_card_pan(NEW.description_norm)
     OR ledger.contains_card_pan(COALESCE(NEW.counterparty_raw, '')) OR ledger.contains_card_pan(COALESCE(NEW.entry_reference, ''))
     OR ledger.contains_card_pan(COALESCE(NEW.bank_op_code, '')) OR ledger.contains_card_pan(NEW.raw_payload::text) THEN
    RAISE EXCEPTION 'PCI_ZERO_PAN_VIOLATION: Raw credit card PAN detected in bank_feed_transactions (SAQ-A strictly forbids PAN storage)'
      USING ERRCODE = '23514';
  END IF;

  IF TG_OP = 'UPDATE' THEN
    IF OLD.tx_status = 'PENDING' AND NEW.tx_status = 'BOOKED'
       AND OLD.provider_tx_id IS NOT NULL AND NEW.provider_tx_id IS DISTINCT FROM OLD.provider_tx_id THEN
      INSERT INTO ledger.bank_feed_provider_aliases (tenant_id, account_key, alias_provider_tx_id, canonical_feed_tx_id)
      VALUES (NEW.tenant_id, v_key, OLD.provider_tx_id, NEW.id)
      ON CONFLICT DO NOTHING;
    END IF;
    RETURN NEW;
  END IF;

  SELECT * INTO v_batch FROM ledger.bank_feed_batches WHERE tenant_id = NEW.tenant_id AND id = NEW.batch_id;
  IF v_batch.card_acquirer_id IS NOT NULL
     OR NEW.bank_account_id IS DISTINCT FROM v_batch.bank_account_id
     OR NEW.corporate_card_id IS DISTINCT FROM v_batch.corporate_card_id THEN
    RAISE EXCEPTION 'R3_FEED_BATCH_ACCOUNT_MISMATCH: feed row account differs from its batch account' USING ERRCODE = '23514';
  END IF;

  IF v_batch.source_kind = 'FINANCY_PSD2' OR NEW.external_account_id IS NOT NULL THEN
    IF NEW.external_account_id IS NULL THEN
      RAISE EXCEPTION 'R3_PSD2_FIREWALL: FINANCY_PSD2 rows require external_account_id' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO v_ext FROM ledger.open_banking_external_accounts
     WHERE tenant_id = NEW.tenant_id AND id = NEW.external_account_id;
    IF v_ext.connection_id IS DISTINCT FROM v_batch.connection_id
       OR v_ext.currency_code IS DISTINCT FROM NEW.currency_code
       OR NOT ((v_ext.binding_status = 'LINKED_BANK' AND v_ext.bank_account_id = NEW.bank_account_id)
            OR (v_ext.binding_status = 'LINKED_CORPORATE_CARD' AND v_ext.corporate_card_id = NEW.corporate_card_id)) THEN
      RAISE EXCEPTION 'R3_PSD2_FIREWALL: external account % is % / not linked to this account or currency',
        NEW.external_account_id, COALESCE(v_ext.binding_status, 'UNKNOWN') USING ERRCODE = '42501';
    END IF;
  END IF;

  -- provider id seen before under an alias (PENDING -> BOOKED rename) = duplicate
  IF NEW.provider_tx_id IS NOT NULL AND EXISTS (
       SELECT 1 FROM ledger.bank_feed_provider_aliases a
        WHERE a.tenant_id = NEW.tenant_id AND a.account_key = v_key AND a.alias_provider_tx_id = NEW.provider_tx_id) THEN
    RAISE EXCEPTION 'R3_FEED_ALIAS_DUPLICATE: provider id % is an alias of an existing feed row', NEW.provider_tx_id
      USING ERRCODE = '23505';
  END IF;

  -- Overlap gate over ALL sources, serialized per (tenant, account)
  PERFORM pg_advisory_xact_lock(hashtextextended('r3_feed:' || NEW.tenant_id::text || ':' || v_key::text, 0));
  IF EXISTS (SELECT 1 FROM ledger.bank_feed_transactions t
              WHERE t.tenant_id = NEW.tenant_id AND t.account_key = v_key
                AND t.dedup_fingerprint = NEW.dedup_fingerprint AND t.batch_id <> NEW.batch_id
                AND t.tx_status <> 'DROPPED' AND t.overlap_status IN ('UNIQUE_OK','CONFIRMED_DISTINCT')) THEN
    NEW.overlap_status := 'SUSPECTED_OVERLAP';
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_r3_feed_tx_a_gate BEFORE INSERT OR UPDATE OR DELETE ON ledger.bank_feed_transactions
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_feed_tx_gate();
CREATE TRIGGER trg_r3_feed_tx_b_validate BEFORE INSERT OR UPDATE ON ledger.bank_feed_transactions
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_feed_tx_validate();
ALTER TABLE ledger.bank_feed_transactions ENABLE ALWAYS TRIGGER trg_r3_feed_tx_a_gate;
ALTER TABLE ledger.bank_feed_transactions ENABLE ALWAYS TRIGGER trg_r3_feed_tx_b_validate;

-- Overlap decision: DUAL = decider differs from the importer; solo = DECIDE_FEED_OVERLAP / step-up token
CREATE FUNCTION ledger.decide_feed_overlap(
  p_tenant_id UUID, p_feed_tx_id UUID, p_is_duplicate BOOLEAN, p_duplicate_of UUID, p_token_id UUID DEFAULT NULL)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor    UUID;
  v_tx       ledger.bank_feed_transactions%ROWTYPE;
  v_importer UUID;
  v_solo     BOOLEAN;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_tx FROM ledger.bank_feed_transactions WHERE tenant_id = p_tenant_id AND id = p_feed_tx_id FOR UPDATE;
  IF NOT FOUND OR v_tx.overlap_status <> 'SUSPECTED_OVERLAP' THEN
    RAISE EXCEPTION 'R3_FEED_NOT_SUSPECTED' USING ERRCODE = '55000';
  END IF;
  SELECT imported_by INTO v_importer FROM ledger.bank_feed_batches WHERE tenant_id = p_tenant_id AND id = v_tx.batch_id;
  SELECT solo_owner_mode INTO v_solo FROM ledger.tenants WHERE id = p_tenant_id;
  IF v_solo OR p_token_id IS NOT NULL THEN
    PERFORM ledger._r3_consume_token(p_tenant_id, p_token_id, 'DECIDE_FEED_OVERLAP', p_feed_tx_id, v_actor);
  ELSIF v_importer IS NOT NULL AND v_importer = v_actor THEN
    RAISE EXCEPTION 'R3_SELF_APPROVAL: the importer cannot classify its own overlap' USING ERRCODE = '42501';
  END IF;
  UPDATE ledger.bank_feed_transactions
     SET overlap_status = CASE WHEN p_is_duplicate THEN 'CONFIRMED_DUPLICATE' ELSE 'CONFIRMED_DISTINCT' END,
         duplicate_of_tx_id = CASE WHEN p_is_duplicate THEN p_duplicate_of END,
         triage_status = CASE WHEN p_is_duplicate THEN 'IGNORED_DUPLICATE' ELSE triage_status END,
         overlap_decided_by = v_actor, overlap_decided_at = now()
   WHERE tenant_id = p_tenant_id AND id = p_feed_tx_id;
END;
$$;

-- Batches: continuity status is computed by the server only (R3-ADJ-22, torture #35)
CREATE FUNCTION ledger.tg_r3_feed_batch_gate()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF current_user <> 'il_erp_guard' THEN
    IF TG_OP = 'INSERT' AND NEW.balance_continuity_status = 'VERIFIED' THEN
      RAISE EXCEPTION 'R3_CONTINUITY_IS_SERVER_SIDE: VERIFIED is set only by verify_feed_batch_continuity()' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'UPDATE' AND NEW.balance_continuity_status IS DISTINCT FROM OLD.balance_continuity_status THEN
      RAISE EXCEPTION 'R3_CONTINUITY_IS_SERVER_SIDE: VERIFIED/MISMATCH is set only by verify_feed_batch_continuity()' USING ERRCODE = '42501';
    END IF;
  END IF;
  IF TG_OP = 'UPDATE' AND (NEW.file_sha256, NEW.worm_storage_uri, NEW.retain_until, NEW.source_kind,
                           NEW.bank_account_id, NEW.corporate_card_id, NEW.card_acquirer_id)
                          IS DISTINCT FROM (OLD.file_sha256, OLD.worm_storage_uri, OLD.retain_until, OLD.source_kind,
                           OLD.bank_account_id, OLD.corporate_card_id, OLD.card_acquirer_id)
     AND OLD.worm_storage_uri IS NOT NULL THEN
    RAISE EXCEPTION 'R3_WORM_IMMUTABLE: archived batch % is write-once', OLD.id USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r3_feed_batch_gate BEFORE INSERT OR UPDATE ON ledger.bank_feed_batches
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_feed_batch_gate();
ALTER TABLE ledger.bank_feed_batches ENABLE ALWAYS TRIGGER trg_r3_feed_batch_gate;

CREATE FUNCTION ledger.verify_feed_batch_continuity(p_tenant_id UUID, p_batch_id UUID)
RETURNS TEXT
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_b      ledger.bank_feed_batches%ROWTYPE;
  v_prev   ledger.bank_feed_batches%ROWTYPE;
  v_sum    BIGINT;
  v_ok     BOOLEAN := true;
  v_run    RECORD;
  v_last   BIGINT;
  v_status TEXT;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  SELECT * INTO v_b FROM ledger.bank_feed_batches WHERE tenant_id = p_tenant_id AND id = p_batch_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R3_BATCH_NOT_FOUND' USING ERRCODE = '23503';
  END IF;
  IF v_b.opening_balance_minor IS NULL OR v_b.closing_balance_minor IS NULL THEN
    v_status := 'NOT_APPLICABLE';
  ELSE
    SELECT COALESCE(sum(signed_amount_minor), 0) INTO v_sum FROM ledger.bank_feed_transactions
     WHERE tenant_id = p_tenant_id AND batch_id = p_batch_id AND tx_status = 'BOOKED'
       AND overlap_status <> 'CONFIRMED_DUPLICATE';
    v_ok := v_b.opening_balance_minor + v_sum = v_b.closing_balance_minor;
    IF v_b.prev_batch_id IS NOT NULL THEN
      SELECT * INTO v_prev FROM ledger.bank_feed_batches WHERE tenant_id = p_tenant_id AND id = v_b.prev_batch_id;
      v_ok := v_ok AND v_prev.closing_balance_minor IS NOT DISTINCT FROM v_b.opening_balance_minor
                   AND v_b.period_from <= v_prev.period_to + 1;
    END IF;
    -- PSD2 running balance must chain row by row
    v_last := v_b.opening_balance_minor;
    FOR v_run IN SELECT signed_amount_minor, running_balance_minor FROM ledger.bank_feed_transactions
                  WHERE tenant_id = p_tenant_id AND batch_id = p_batch_id AND tx_status = 'BOOKED'
                    AND running_balance_minor IS NOT NULL
                  ORDER BY booking_date, created_at, id LOOP
      v_last := v_last + v_run.signed_amount_minor;
      IF v_last <> v_run.running_balance_minor THEN
        v_ok := false;
        EXIT;
      END IF;
    END LOOP;
    v_status := CASE WHEN v_ok THEN 'VERIFIED' ELSE 'MISMATCH' END;
  END IF;
  UPDATE ledger.bank_feed_batches SET balance_continuity_status = v_status WHERE tenant_id = p_tenant_id AND id = p_batch_id;
  RETURN v_status;
END;
$$;

-- ============================================================================
-- §A2. Ring 3 approval tokens are minted only by the approver itself.
-- Ring 1 lets any tier-3 session INSERT a token naming any OWNER/BOOKKEEPER as
-- approved_by, which would let one person satisfy every maker-checker rule alone.
-- For Ring 3 action types, approved_by must equal the verified TIER3 actor bound
-- to the minting transaction (bind_authenticated_session).
-- ============================================================================
CREATE FUNCTION ledger.tg_r3_token_mint_by_approver()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF NEW.action_type IN ('APPROVE_SUPPLIER_BANK_CHANGE','REVERIFY_SUPPLIER_BANK_CHANGE','APPROVE_PAYMENT_RUN',
       'DISPATCH_PAYMENT_RUN','APPROVE_AND_DISPATCH_PAYMENT_RUN','SETTLE_PAYMENT_RUN','APPROVE_FX_REVAL',
       'VOID_FX_REVAL','OVERRIDE_RESTRICTED_ACCOUNT','MANUAL_BANK_MATCH_OVERRIDE',
       'LINK_NON_BUSINESS_BANK_ACCOUNT','DECIDE_FEED_OVERLAP','APPROVE_RECON_RULE','VOID_MASAV_BATCH',
       'REVERSE_WHT_CROSS_YEAR','CREATE_RECON','CREATE_EXTERNAL_RECON','CANCEL_EXTERNAL_RECON',
       'POST_TAX_ADVANCE_ACCRUAL','APPROVE_DUPLICATE_SUPPLIER_VAT','SOLO_OWNER_STEPUP')
     AND NEW.approved_by IS DISTINCT FROM ledger._r3_actor(NEW.tenant_id) THEN
    RAISE EXCEPTION 'R3_TOKEN_MINT_NOT_APPROVER: a Ring 3 approval token can only be minted by its approver''s own verified session'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;  -- field immutability after INSERT is Ring 1 tg_approval_tokens_guard
END;
$$;
CREATE TRIGGER trg_r3_token_mint_by_approver
  BEFORE INSERT ON ledger.approval_tokens
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_token_mint_by_approver();
ALTER TABLE ledger.approval_tokens ENABLE ALWAYS TRIGGER trg_r3_token_mint_by_approver;

-- @@R3_SLICES_END@@ (later slices are inserted above this line)

-- ============================================================================
-- §Z. Ownership, PUBLIC revoke, least-privilege EXECUTE grants
-- ============================================================================
DO $$
DECLARE
  r RECORD;
BEGIN
  FOR r IN
    SELECT p.oid::regprocedure AS sig
      FROM pg_proc p
     WHERE p.pronamespace = 'ledger'::regnamespace
       AND (p.proname LIKE 'tg\_r3\_%' OR p.proname LIKE '\_r3\_%' OR p.proname LIKE 'r3\_%'
            OR p.proname = ANY (ARRAY[
              'request_supplier_bank_change','approve_supplier_bank_change','reject_supplier_bank_change',
              'link_external_account','exclude_external_account','decide_feed_overlap','verify_feed_batch_continuity']))
  LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', r.sig);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', r.sig);
  END LOOP;
END
$$;

-- helpers called from INVOKER triggers / by any authenticated caller (they reveal only the caller's own context)
GRANT EXECUTE ON FUNCTION ledger.r3_require_tenant(UUID), ledger._r3_actor(UUID),
  ledger._r3_tenant_sealed(UUID), ledger.r3_bank_in_directory(TEXT, TEXT)
TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor,
   il_erp_treasury_worker, il_erp_guard, il_erp_owner, il_erp_vendor_admin, il_erp_security_officer;

GRANT EXECUTE ON FUNCTION ledger._r3_consume_token(UUID, UUID, TEXT, UUID, UUID) TO il_erp_guard;

GRANT EXECUTE ON FUNCTION
  ledger.request_supplier_bank_change(UUID, UUID, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT),
  ledger.approve_supplier_bank_change(UUID, UUID, UUID),
  ledger.reject_supplier_bank_change(UUID, UUID, TEXT),
  ledger.link_external_account(UUID, UUID, UUID, UUID, UUID),
  ledger.exclude_external_account(UUID, UUID),
  ledger.decide_feed_overlap(UUID, UUID, BOOLEAN, UUID, UUID)
TO il_erp_tier3_post, il_erp_guard;

GRANT EXECUTE ON FUNCTION ledger.verify_feed_batch_continuity(UUID, UUID)
TO il_erp_tier3_post, il_erp_treasury_worker, il_erp_guard;
