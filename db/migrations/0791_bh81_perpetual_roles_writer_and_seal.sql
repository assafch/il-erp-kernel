-- ============================================================================
-- 0791 — BH-81: a PERPETUAL inventory tenant can get the roles its stock postings read, and the seal checks them.
--
-- In inventory_gl_mode PERPETUAL the finalize hook (_r4a_on_finalized) posts every stock movement to the GL. A sale of a
-- stock item reads COGS_DEFAULT (ledger._r4a_role) and the inventory account of the pool (INVENTORY_NON_BONDED /
-- INVENTORY_BONDED, ledger._r4a_inventory_account); a receipt reads GRNI_CLEARING; a linked 700 reads GRNI_CLEARING,
-- FX_DIFF and COGS_DEFAULT; 810 / 820 / 840 read INVENTORY_SHRINKAGE_ADJ (820 first INVENTORY_SCRAP_EXPENSE); an NRV
-- write-down reads INVENTORY_NRV_WRITEDOWN. ledger.assign_account_system_role (0532) assigned none of COGS_DEFAULT,
-- INVENTORY_BONDED, FX_DIFF, INVENTORY_SHRINKAGE_ADJ, INVENTORY_SCRAP_EXPENSE and INVENTORY_NRV_WRITEDOWN, and
-- ledger.seal_migration checked no role. A sealed PERPETUAL cut-over then refused every stock sale with
-- INV_GL_ROLE_UNMAPPED, and no path could add the role (0790 closes the direct UPDATE).
--
-- 1. ledger.assign_account_system_role: same function, signature, guard and refusals as 0532. New roles and rules
--    (subledger GENERAL always):
--      COGS_DEFAULT, INVENTORY_SHRINKAGE_ADJ, INVENTORY_SCRAP_EXPENSE, INVENTORY_NRV_WRITEDOWN : COGS or EXPENSE / DEBIT
--      INVENTORY_BONDED                                                                     : ASSET / DEBIT
--      FX_DIFF                                                                              : EXPENSE / DEBIT or REVENUE / CREDIT
--    It is still refused after the seal.
-- 2. ledger.seal_migration: before it seals, a tenant with PACK_INVENTORY_COMMERCE enabled in mode PERPETUAL must have an
--    active account for INVENTORY_NON_BONDED, COGS_DEFAULT and GRNI_CLEARING, and for INVENTORY_BONDED when it has an
--    active BONDED warehouse. Else: MIGRATION_SEAL_ROLE_MISSING (P0001, a 422 at the gateway). A PERIODIC tenant and a
--    tenant without the pack seal as before. A sealed tenant answers as before (no check).
-- 3. ledger._r4a_role: INV_GL_ROLE_UNMAPPED is a domain refusal (P0001, a 422 with that code), not P0002 (a 404).
-- Owners, grants, SECURITY DEFINER, volatility and search_path are kept; they are set again below.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------------------- 1. the role writer
CREATE OR REPLACE FUNCTION ledger.assign_account_system_role(p_tenant_id uuid, p_account_id uuid, p_system_role text)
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
  v_vat_in     ledger.gl_accounts;
BEGIN
  PERFORM ledger.l6_guard_irreversible('ASSIGN_ACCOUNT_SYSTEM_ROLE', 'ledger.migration_import');   -- 0442/0521/0532/0791: IRREVERSIBLE
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT migration_sealed_at INTO v_sealed FROM ledger.tenants WHERE id = p_tenant_id FOR SHARE;
  IF v_sealed IS NOT NULL THEN
    RAISE EXCEPTION 'MIGRATION_WINDOW_SEALED: assign_account_system_role forbidden after %', v_sealed USING ERRCODE = '42501';
  END IF;
  IF p_system_role IS NULL OR p_system_role NOT IN ('INVENTORY_NON_BONDED', 'RETAINED_EARNINGS', 'GRNI_CLEARING', 'INVENTORY_CHANGE_PERIODIC',
                                                   'WHT_PAYABLE', 'VAT_INPUT_EQUIPMENT',
                                                   'COGS_DEFAULT', 'INVENTORY_BONDED', 'INVENTORY_SHRINKAGE_ADJ', 'INVENTORY_SCRAP_EXPENSE',
                                                   'INVENTORY_NRV_WRITEDOWN', 'FX_DIFF') THEN
    RAISE EXCEPTION 'SYSTEM_ROLE_NOT_ASSIGNABLE: % (a cut-over assigns only INVENTORY_NON_BONDED, RETAINED_EARNINGS, GRNI_CLEARING, INVENTORY_CHANGE_PERIODIC, WHT_PAYABLE, VAT_INPUT_EQUIPMENT, COGS_DEFAULT, INVENTORY_BONDED, INVENTORY_SHRINKAGE_ADJ, INVENTORY_SCRAP_EXPENSE, INVENTORY_NRV_WRITEDOWN or FX_DIFF)', p_system_role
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
  SELECT * INTO v_vat_in FROM ledger.gl_accounts x WHERE x.tenant_id = p_tenant_id AND x.system_role = 'VAT_INPUT_OTHER' ORDER BY x.id LIMIT 1;
  IF (p_system_role IN ('INVENTORY_NON_BONDED', 'INVENTORY_BONDED') AND (a.account_class, a.normal_side) <> ('ASSET', 'DEBIT'))
     OR (p_system_role = 'RETAINED_EARNINGS' AND (a.account_class, a.normal_side) <> ('EQUITY', 'CREDIT'))
     OR (p_system_role = 'GRNI_CLEARING' AND (a.account_class, a.normal_side) <> ('LIABILITY', 'CREDIT'))
     OR (p_system_role IN ('INVENTORY_CHANGE_PERIODIC', 'COGS_DEFAULT', 'INVENTORY_SHRINKAGE_ADJ', 'INVENTORY_SCRAP_EXPENSE',
                           'INVENTORY_NRV_WRITEDOWN')
         AND (a.account_class NOT IN ('COGS', 'EXPENSE') OR a.normal_side <> 'DEBIT'))
     OR (p_system_role = 'FX_DIFF' AND (a.account_class, a.normal_side) NOT IN (('EXPENSE', 'DEBIT'), ('REVENUE', 'CREDIT')))
     OR (p_system_role = 'WHT_PAYABLE' AND (a.account_class, a.normal_side) <> ('LIABILITY', 'CREDIT'))
     OR (p_system_role = 'VAT_INPUT_EQUIPMENT' AND v_vat_in.id IS NOT NULL
         AND (a.account_class, a.normal_side) <> (v_vat_in.account_class, v_vat_in.normal_side))
     OR (p_system_role = 'VAT_INPUT_EQUIPMENT' AND v_vat_in.id IS NULL
         AND (a.account_class, a.normal_side) NOT IN (('ASSET', 'DEBIT'), ('LIABILITY', 'CREDIT')))
     OR a.subledger_kind <> 'GENERAL' THEN
    RAISE EXCEPTION 'SYSTEM_ROLE_CLASS_MISMATCH: % needs %, account % is %/%/%', p_system_role,
      CASE p_system_role WHEN 'INVENTORY_NON_BONDED' THEN 'ASSET/DEBIT/GENERAL' WHEN 'INVENTORY_BONDED' THEN 'ASSET/DEBIT/GENERAL'
                         WHEN 'RETAINED_EARNINGS' THEN 'EQUITY/CREDIT/GENERAL'
                         WHEN 'GRNI_CLEARING' THEN 'LIABILITY/CREDIT/GENERAL' WHEN 'WHT_PAYABLE' THEN 'LIABILITY/CREDIT/GENERAL'
                         WHEN 'FX_DIFF' THEN 'EXPENSE/DEBIT or REVENUE/CREDIT/GENERAL'
                         WHEN 'VAT_INPUT_EQUIPMENT' THEN COALESCE(v_vat_in.account_class || '/' || v_vat_in.normal_side, 'ASSET/DEBIT or LIABILITY/CREDIT') || '/GENERAL (as VAT_INPUT_OTHER)'
                         ELSE 'COGS or EXPENSE/DEBIT/GENERAL' END,
      a.account_no, a.account_class, a.normal_side, a.subledger_kind USING ERRCODE = '22023';
  END IF;
  SELECT x.account_no INTO v_holder FROM ledger.gl_accounts x
   WHERE x.tenant_id = p_tenant_id AND x.system_role = p_system_role AND x.id <> p_account_id;
  IF v_holder IS NOT NULL THEN
    RAISE EXCEPTION 'SYSTEM_ROLE_TAKEN: % is already held by account %', p_system_role, v_holder USING ERRCODE = '23505';
  END IF;
  UPDATE ledger.gl_accounts SET system_role = p_system_role WHERE tenant_id = p_tenant_id AND id = p_account_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'GL_ACCOUNT_SYSTEM_ROLE_ASSIGNED', 'gl_accounts', p_account_id, v_actor, NULL, NULL,
    jsonb_build_object('account_no', a.account_no, 'system_role', p_system_role));
  RETURN p_account_id;
END;
$function$;
ALTER FUNCTION ledger.assign_account_system_role(uuid, uuid, text) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.assign_account_system_role(uuid, uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.assign_account_system_role(uuid, uuid, text) TO il_erp_tier3_post;

-- ---------------------------------------------------------------------------- 2. the seal checks the PERPETUAL roles
CREATE OR REPLACE FUNCTION ledger.seal_migration(p_tenant_id uuid, p_actor_user_id uuid, p_api_key_id uuid DEFAULT NULL::uuid)
 RETURNS timestamp with time zone
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_sealed_at  TIMESTAMPTZ;
  v_mode       TEXT;
  v_role       TEXT;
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
    -- 0791 (BH-81): after the seal no system role can be assigned (assign_account_system_role refuses), so every role
    -- the enabled inventory GL mode reads on each sale or receipt must be held now
    SELECT p.inventory_gl_mode INTO v_mode
      FROM ledger.tenant_enabled_packs p
     WHERE p.tenant_id = p_tenant_id AND p.pack_code = 'PACK_INVENTORY_COMMERCE' AND p.disabled_at IS NULL;
    IF v_mode = 'PERPETUAL' THEN
      FOR v_role IN
        SELECT r FROM unnest(ARRAY['INVENTORY_NON_BONDED', 'COGS_DEFAULT', 'GRNI_CLEARING']) r
        UNION ALL
        SELECT 'INVENTORY_BONDED' WHERE EXISTS (
          SELECT 1 FROM ledger.warehouses w
           WHERE w.tenant_id = p_tenant_id AND w.valuation_pool = 'BONDED' AND w.is_active)
      LOOP
        IF NOT EXISTS (SELECT 1 FROM ledger.gl_accounts g
                        WHERE g.tenant_id = p_tenant_id AND g.system_role = v_role AND g.is_active) THEN
          RAISE EXCEPTION 'MIGRATION_SEAL_ROLE_MISSING: inventory_gl_mode PERPETUAL needs an active account with system role %; assign it with ledger.assign_account_system_role before the seal (or run the pack in PERIODIC mode)', v_role
            USING ERRCODE = 'P0001';
        END IF;
      END LOOP;
    END IF;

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
ALTER FUNCTION ledger.seal_migration(uuid, uuid, uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.seal_migration(uuid, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.seal_migration(uuid, uuid, uuid) TO il_erp_tier3_post;

-- ---------------------------------------------------------------------------- 3. an unmapped role is a domain refusal
CREATE OR REPLACE FUNCTION ledger._r4a_role(p_tenant_id uuid, p_role text, p_fallback text DEFAULT NULL::text)
 RETURNS uuid
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v UUID;
BEGIN
  SELECT id INTO v FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND system_role = p_role AND is_active ORDER BY id LIMIT 1;
  IF v IS NULL AND p_fallback IS NOT NULL THEN
    SELECT id INTO v FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND system_role = p_fallback AND is_active ORDER BY id LIMIT 1;
  END IF;
  IF v IS NULL THEN
    -- 0791 (BH-81): a configuration gap of the tenant, not a missing record: P0001 (422 INV_GL_ROLE_UNMAPPED), not P0002 (404)
    RAISE EXCEPTION 'INV_GL_ROLE_UNMAPPED: tenant has no active % account', p_role USING ERRCODE = 'P0001';
  END IF;
  RETURN v;
END;
$function$;
ALTER FUNCTION ledger._r4a_role(uuid, text, text) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._r4a_role(uuid, text, text) FROM PUBLIC;
