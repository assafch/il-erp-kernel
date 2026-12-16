-- 0090 — Ring 4 parallel-pack integration (parent merge of Pack B 0050/0053 and Packs C+D 0069).
-- 0069 sorts after 0050/0053 and replaced post_entry_from_pack and r4_before_disable_pack with bodies that
-- did not contain Pack B's changes. This migration defines the single merged version of every shared
-- object two or more packs replaced. Later pack merges (A, v1.4) re-define the dispatchers in a later file.
--
--   REPLACE ledger._r4_pack_may_post_locked   SYSTEM_ROLE rows filtered by match_kind (0050) +
--                                              SUPPLIER_KIND rows (0050) + per-pack account refs (0069)
--   REPLACE ledger.post_entry_from_pack       0069 body (dimensions, _r4_pack_may_post_locked) + Pack B 0050
--                                              vat_facts hunks (2a privilege check, 2b R facts while DRAFT)
--   REPLACE ledger.r4_before_close_fiscal_year  B
--   REPLACE ledger.r4_before_seal_migration     C, D
--   REPLACE ledger.r4_before_disable_pack       B, C, D

RESET ROLE;  -- guard-owned functions: replaced as superuser, ownership and ACLs kept

CREATE OR REPLACE FUNCTION ledger._r4_pack_may_post_locked(p_tenant_id UUID, p_pack_code TEXT, p_account_id UUID)
RETURNS BOOLEAN LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_role TEXT;
  v_ref  RECORD;
  v_hit  BOOLEAN;
BEGIN
  SELECT system_role INTO v_role FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND id = p_account_id;
  IF NOT FOUND THEN
    RETURN false;
  END IF;
  IF v_role IS NOT NULL THEN
    RETURN EXISTS (SELECT 1 FROM ledger._r4_pack_control_roles r
                    WHERE r.pack_code = p_pack_code AND r.match_kind = 'SYSTEM_ROLE' AND v_role LIKE r.system_role_like);
  END IF;
  -- Pack B (0050): the AP account of an active supplier of a whitelisted kind (e.g. CUSTOMS_BROKER)
  IF EXISTS (SELECT 1 FROM ledger._r4_pack_control_roles r
              JOIN ledger.suppliers s ON s.tenant_id = p_tenant_id AND s.gl_account_id = p_account_id AND s.is_active
                                     AND s.supplier_kind LIKE r.system_role_like
             WHERE r.pack_code = p_pack_code AND r.match_kind = 'SUPPLIER_KIND') THEN
    RETURN true;
  END IF;
  -- Packs C/D (0069): an account named in one of the pack's own rows
  FOR v_ref IN SELECT table_name, column_name FROM ledger._r4_pack_control_account_refs
                WHERE pack_code = p_pack_code ORDER BY table_name, column_name LOOP
    EXECUTE format('SELECT EXISTS (SELECT 1 FROM ledger.%I WHERE tenant_id = $1 AND %I = $2)', v_ref.table_name, v_ref.column_name)
      INTO v_hit USING p_tenant_id, p_account_id;
    IF v_hit THEN
      RETURN true;
    END IF;
  END LOOP;
  RETURN false;
END;
$$;

CREATE OR REPLACE FUNCTION ledger.post_entry_from_pack(p_tenant_id UUID, p_je_payload JSONB, p_pack_code TEXT,
  p_source_table TEXT, p_external_ref TEXT)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_source TEXT;
  v_mode   TEXT := p_je_payload->>'entry_mode';
  v_date   DATE;
  v_actor  UUID;
  v_srcdoc UUID := (p_je_payload->>'source_doc_id')::uuid;
  v_fp     ledger.fiscal_periods%ROWTYPE;
  v_je     UUID;
  v_old    RECORD;
  v_no     INTEGER := 0;
  v_l      RECORD;
  v_bad    TEXT;
  v_jl     UUID;    -- [0069] per-line dimension
  v_f      JSONB;   -- [PACK B 0050] vat_facts
BEGIN
  PERFORM ledger.require_pack(p_tenant_id, p_pack_code);
  IF p_source_table IS NULL OR NOT EXISTS (SELECT 1 FROM ledger._r4_pack_tables
                                            WHERE table_name = p_source_table AND pack_code = p_pack_code) THEN
    RAISE EXCEPTION 'PACK_SOURCE_TABLE_INVALID: % is not a table of %', p_source_table, p_pack_code USING ERRCODE = '42501';
  END IF;
  IF p_external_ref IS NULL OR length(p_external_ref) = 0 OR length(p_external_ref) > 64 THEN
    RAISE EXCEPTION 'PACK_EXTERNAL_REF_REQUIRED: 1..64 chars' USING ERRCODE = '22023';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger._r4_pack_entry_modes WHERE pack_code = p_pack_code AND entry_mode = v_mode) THEN
    RAISE EXCEPTION 'PACK_ENTRY_MODE_FORBIDDEN: % may not post entry_mode %', p_pack_code, v_mode USING ERRCODE = '42501';
  END IF;
  v_date  := (p_je_payload->>'posting_date')::date;
  v_actor := (p_je_payload->>'actor_user_id')::uuid;
  IF v_date IS NULL OR v_actor IS NULL OR NULLIF(p_je_payload->>'description', '') IS NULL
     OR jsonb_typeof(p_je_payload->'lines') IS DISTINCT FROM 'array' OR jsonb_array_length(p_je_payload->'lines') < 2 THEN
    RAISE EXCEPTION 'PACK_JE_PAYLOAD_INVALID: posting_date, actor_user_id, description and >= 2 lines are required' USING ERRCODE = '22023';
  END IF;
  IF EXISTS (SELECT 1 FROM jsonb_array_elements(p_je_payload->'lines') e
              WHERE (e->>'amount') IS NULL OR (e->>'amount')::bigint <= 0
                 OR e->>'side' NOT IN ('DEBIT','CREDIT') OR (e->>'account_id') IS NULL) THEN
    RAISE EXCEPTION 'PACK_JE_SIGN_MODE: every line needs account_id, side DEBIT|CREDIT and amount > 0 (sign_mode POSITIVE)'
      USING ERRCODE = '23514';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = v_actor AND is_active AND NOT is_system) THEN
    RAISE EXCEPTION 'PACK_ACTOR_INVALID: actor % is not an active user of the tenant', v_actor USING ERRCODE = '42501';
  END IF;
  -- [PACK B 0050] (2a) vat_facts are a Pack B / customs_declarations privilege, R facts only
  IF p_je_payload ? 'vat_facts' THEN
    IF p_pack_code <> 'PACK_IMPORT_LANDED_COST' OR p_source_table <> 'customs_declarations'
       OR jsonb_typeof(p_je_payload->'vat_facts') IS DISTINCT FROM 'array'
       OR EXISTS (SELECT 1 FROM jsonb_array_elements(p_je_payload->'vat_facts') e
                   WHERE e->>'pcn874_tx_type' IS DISTINCT FROM 'R') THEN
      RAISE EXCEPTION 'PACK_VAT_FACTS_FORBIDDEN: only PACK_IMPORT_LANDED_COST posting customs_declarations may carry VAT facts, and only pcn874_tx_type R'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  v_source := 'PACK:' || p_source_table;
  -- ranks 1-5; a pack RPC already holds these (r4_prelock), so this re-acquires without waiting
  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[v_date],
    ARRAY(SELECT DISTINCT (e->>'account_id')::uuid FROM jsonb_array_elements(p_je_payload->'lines') e));

  -- idempotency AFTER the tenant lock: concurrent replays serialise on rank 1
  SELECT id, entry_mode INTO v_old FROM ledger.journal_entries
   WHERE tenant_id = p_tenant_id AND source_system = v_source AND external_ref = p_external_ref;
  IF FOUND THEN
    IF v_old.entry_mode <> v_mode
       OR (SELECT count(*) FROM ledger.journal_lines WHERE tenant_id = p_tenant_id AND journal_entry_id = v_old.id)
          <> jsonb_array_length(p_je_payload->'lines')
       OR (SELECT COALESCE(sum(base_amount_agorot), 0) FROM ledger.journal_lines
            WHERE tenant_id = p_tenant_id AND journal_entry_id = v_old.id AND side = 'DEBIT')
          <> (SELECT COALESCE(sum((e->>'amount')::bigint), 0) FROM jsonb_array_elements(p_je_payload->'lines') e WHERE e->>'side' = 'DEBIT') THEN
      RAISE EXCEPTION 'PACK_EXTERNAL_REF_CONFLICT: % was already posted with a different mode, line count or total', p_external_ref
        USING ERRCODE = '23505';
    END IF;
    RETURN v_old.id;
  END IF;

  -- locked accounts: only what the pack may post (system roles, supplier kinds, own account refs)
  SELECT string_agg(a.account_no, ',') INTO v_bad
    FROM ledger.gl_accounts a
   WHERE a.tenant_id = p_tenant_id
     AND a.id IN (SELECT (e->>'account_id')::uuid FROM jsonb_array_elements(p_je_payload->'lines') e)
     AND NOT a.allow_manual_posting
     AND NOT ledger._r4_pack_may_post_locked(p_tenant_id, p_pack_code, a.id);
  IF v_bad IS NOT NULL THEN
    RAISE EXCEPTION 'PACK_CONTROL_ACCOUNT_FORBIDDEN: % may not post to locked account(s) %', p_pack_code, v_bad USING ERRCODE = '42501';
  END IF;

  v_fp := ledger._r3_period(p_tenant_id, v_date);
  v_je := ledger.gen_uuid_v7();
  INSERT INTO ledger.journal_entries (id, tenant_id, fiscal_year_id, fiscal_period_id, status, sign_mode, entry_mode,
    entry_type_label, posting_date, doc_date, value_date, description, source_system, external_ref, source_doc_id, created_by)
  VALUES (v_je, p_tenant_id, v_fp.fiscal_year_id, v_fp.id, 'DRAFT', 'POSITIVE', v_mode,
    left(v_mode, 15), v_date, COALESCE((p_je_payload->>'doc_date')::date, v_date), COALESCE((p_je_payload->>'value_date')::date, v_date),
    left(p_je_payload->>'description', 50), v_source, p_external_ref, v_srcdoc, v_actor);
  FOR v_l IN SELECT (e->>'account_id')::uuid AS acct, e->>'side' AS side, (e->>'amount')::bigint AS amt,
                    e->>'fx_currency_code' AS fxc, (e->>'fx_amount_minor')::bigint AS fxa, (e->>'fx_rate_micros')::bigint AS fxr,
                    e->>'memo' AS memo, (e->>'dimension_value_id')::uuid AS dimv
               FROM jsonb_array_elements(p_je_payload->'lines') WITH ORDINALITY AS x(e, n)
              ORDER BY n
  LOOP
    v_no := v_no + 1;
    INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot,
      fx_currency_code, fx_amount_minor, fx_rate_micros, line_memo)
    VALUES (p_tenant_id, v_je, v_no, v_l.acct, v_l.side, v_l.amt, v_l.fxc, v_l.fxa, v_l.fxr, left(v_l.memo, 50))
    RETURNING id INTO v_jl;
    -- [0069] optional per-line dimension (journal_line_dimensions are frozen once POSTED)
    IF v_l.dimv IS NOT NULL THEN
      INSERT INTO ledger.journal_line_dimensions (tenant_id, journal_line_id, dimension_id, dimension_value_id)
      SELECT p_tenant_id, v_jl, dv.dimension_id, dv.id FROM ledger.dimension_values dv
       WHERE dv.tenant_id = p_tenant_id AND dv.id = v_l.dimv;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'PACK_DIMENSION_INVALID: % is not a dimension value of the tenant', v_l.dimv USING ERRCODE = '23503';
      END IF;
    END IF;
  END LOOP;
  -- [PACK B 0050] (2b) R facts while the JE is still DRAFT (Ring 1 forbids facts on a POSTED JE)
  IF p_je_payload ? 'vat_facts' THEN
    FOR v_f IN SELECT e FROM jsonb_array_elements(p_je_payload->'vat_facts') e LOOP
      INSERT INTO ledger.journal_vat_facts (tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
        pcn874_tx_type, input_category, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
        base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
        rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot, allocation_number, customs_declaration_no)
      VALUES (p_tenant_id, v_je,
        (SELECT jl.id FROM ledger.journal_lines jl
          WHERE jl.tenant_id = p_tenant_id AND jl.journal_entry_id = v_je AND jl.line_no = (v_f->>'vat_line_no')::int),
        COALESCE((v_f->>'vat_period_id')::uuid, v_fp.id), (v_f->>'vat_rule_id')::uuid,
        'R', v_f->>'input_category', v_f->>'counterparty_vat_id', (v_f->>'doc_date')::date, (v_f->>'tax_point_date')::date,
        left(v_f->>'doc_ref', 20), (v_f->>'base_agorot')::bigint, (v_f->>'vat_total_agorot')::bigint,
        (v_f->>'vat_deductible_agorot')::bigint, (v_f->>'vat_non_deductible_agorot')::bigint,
        (v_f->>'rate_bps_snapshot')::int, (v_f->>'deductible_num_snapshot')::smallint, (v_f->>'deductible_den_snapshot')::smallint,
        NULL, v_f->>'customs_declaration_no');
    END LOOP;
  END IF;
  -- guard-internal post: balance, period, FX, sign_mode and audit-chain checks of Ring 1 all apply
  PERFORM ledger._post_entry_internal(p_tenant_id, v_je, v_actor, NULL, NULL, true, NULL);
  PERFORM ledger.append_audit_event(p_tenant_id, 'PACK_JE_POSTED', 'journal_entries', v_je, v_actor, NULL, NULL,
    jsonb_build_object('pack_code', p_pack_code, 'source_table', p_source_table, 'external_ref', p_external_ref, 'entry_mode', v_mode));
  RETURN v_je;
END;
$$;

CREATE OR REPLACE FUNCTION ledger.r4_before_close_fiscal_year(p_tenant_id UUID, p_fiscal_year_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF ledger.pack_enabled(p_tenant_id, 'PACK_IMPORT_LANDED_COST') THEN PERFORM ledger._r4b_before_close_fiscal_year(p_tenant_id, p_fiscal_year_id); END IF;
END;
$$;

CREATE OR REPLACE FUNCTION ledger.r4_before_seal_migration(p_tenant_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF ledger.pack_enabled(p_tenant_id, 'PACK_FIXED_ASSETS') THEN PERFORM ledger._r4c_before_seal_migration(p_tenant_id); END IF;
  IF ledger.pack_enabled(p_tenant_id, 'PACK_FINANCE_OPS') THEN PERFORM ledger._r4d_before_seal_migration(p_tenant_id); END IF;
END;
$$;

CREATE OR REPLACE FUNCTION ledger.r4_before_disable_pack(p_tenant_id UUID, p_pack_code TEXT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF ledger.pack_enabled(p_tenant_id, 'PACK_IMPORT_LANDED_COST') THEN PERFORM ledger._r4b_before_disable_pack(p_tenant_id, p_pack_code); END IF;
  IF ledger.pack_enabled(p_tenant_id, 'PACK_FIXED_ASSETS') THEN PERFORM ledger._r4c_before_disable_pack(p_tenant_id, p_pack_code); END IF;
  IF ledger.pack_enabled(p_tenant_id, 'PACK_FINANCE_OPS') THEN PERFORM ledger._r4d_before_disable_pack(p_tenant_id, p_pack_code); END IF;
END;
$$;
