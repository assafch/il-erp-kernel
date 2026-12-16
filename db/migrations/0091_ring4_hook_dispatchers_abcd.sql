-- 0091 — Ring 4 hook dispatchers after merging Pack A (0043 replaced them with A-only bodies, and 0090
-- with B/C/D-only bodies). Single merged dispatcher per lifecycle hook: A, B, C, D in pack order.
-- The v1.4 regulatory merge re-defines these again if it adds a dispatch line.

RESET ROLE;  -- guard-owned stubs from 0036: replaced as superuser, ownership and ACLs kept

CREATE OR REPLACE FUNCTION ledger.r4_before_close_fiscal_year(p_tenant_id UUID, p_fiscal_year_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF ledger.pack_enabled(p_tenant_id, 'PACK_INVENTORY_COMMERCE') THEN PERFORM ledger._r4a_before_close_fiscal_year(p_tenant_id, p_fiscal_year_id); END IF;
  IF ledger.pack_enabled(p_tenant_id, 'PACK_IMPORT_LANDED_COST') THEN PERFORM ledger._r4b_before_close_fiscal_year(p_tenant_id, p_fiscal_year_id); END IF;
END;
$$;

CREATE OR REPLACE FUNCTION ledger.r4_before_seal_migration(p_tenant_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF ledger.pack_enabled(p_tenant_id, 'PACK_INVENTORY_COMMERCE') THEN PERFORM ledger._r4a_before_seal_migration(p_tenant_id); END IF;
  IF ledger.pack_enabled(p_tenant_id, 'PACK_FIXED_ASSETS') THEN PERFORM ledger._r4c_before_seal_migration(p_tenant_id); END IF;
  IF ledger.pack_enabled(p_tenant_id, 'PACK_FINANCE_OPS') THEN PERFORM ledger._r4d_before_seal_migration(p_tenant_id); END IF;
END;
$$;

CREATE OR REPLACE FUNCTION ledger.r4_before_disable_pack(p_tenant_id UUID, p_pack_code TEXT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF ledger.pack_enabled(p_tenant_id, 'PACK_INVENTORY_COMMERCE') THEN PERFORM ledger._r4a_before_disable_pack(p_tenant_id, p_pack_code); END IF;
  IF ledger.pack_enabled(p_tenant_id, 'PACK_IMPORT_LANDED_COST') THEN PERFORM ledger._r4b_before_disable_pack(p_tenant_id, p_pack_code); END IF;
  IF ledger.pack_enabled(p_tenant_id, 'PACK_FIXED_ASSETS') THEN PERFORM ledger._r4c_before_disable_pack(p_tenant_id, p_pack_code); END IF;
  IF ledger.pack_enabled(p_tenant_id, 'PACK_FINANCE_OPS') THEN PERFORM ledger._r4d_before_disable_pack(p_tenant_id, p_pack_code); END IF;
END;
$$;
