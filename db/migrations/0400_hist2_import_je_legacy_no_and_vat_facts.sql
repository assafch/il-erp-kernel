-- ============================================================================
-- 0400 — History phase 2: imported journal entries keep the legacy number natively and carry their VAT facts.
--
-- 1. ledger.import_journal_entry: a legacy entry number (p_entry.legacy_entry_no) becomes the entry number only while
--    no POSTED entry of the tenant holds it. On a collision the entry takes the next kernel number (JE counter, locked
--    first) and legacy_entry_no still keeps the legacy number. Before 0400 the collision failed on uq_je_entry_no and
--    the loader had to drop the legacy number into external_ref.
-- 2. ledger.import_journal_entry: optional p_entry.vat_facts (array). Each element: vat_rule_id, vat_line_no (or
--    null), counterparty_vat_id, doc_date, tax_point_date, doc_ref, base_agorot, vat_total_agorot,
--    vat_deductible_agorot, rate_bps, input_category. The VAT period is the entry's fiscal period. The PCN874
--    workpaper (v_pcn874_workpaper, 0131) and its GL gate then work on loaded history.
-- 3. ledger.tg_journal_vat_facts_guard: a POSTED entry still refuses every fact write, except the INSERT that
--    import_journal_entry makes for the entry it imports (current_user il_erp_guard + transaction-local marker
--    ledger.import_vat_facts_je = that entry + the entry belongs to an import batch).
-- Both functions start from pg_get_functiondef on a freshly migrated DB (0399 state). Signatures, owners and grants
-- do not change.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE OR REPLACE FUNCTION ledger.import_journal_entry(p_tenant_id uuid, p_import_batch_id uuid, p_fiscal_year_id uuid, p_fiscal_period_id uuid, p_entry jsonb, p_lines jsonb, p_actor_user_id uuid)
 RETURNS TABLE(je_id uuid, entry_no bigint)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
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
  v_facts      JSONB;
  v_fact_cnt   INT;
BEGIN
  PERFORM ledger.l6_guard_irreversible('IMPORT_JOURNAL_ENTRY', 'ledger.migration_import');   -- L6 phase 2 (S1): IRR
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
  -- 0400: the JE counter row is locked first. The legacy number becomes the entry number only while no POSTED entry of
  -- the tenant holds it; otherwise the entry takes the next kernel number. Either way legacy_entry_no keeps the legacy number.
  PERFORM 1 FROM ledger.sequence_counters WHERE tenant_id = v_ctx_tenant AND scope_key = 'JE' FOR UPDATE;
  IF v_legacy_no IS NOT NULL AND v_legacy_no BETWEEN 1 AND 9999999999
     AND NOT EXISTS (SELECT 1 FROM ledger.journal_entries x
                      WHERE x.tenant_id = v_ctx_tenant AND x.entry_no = v_legacy_no AND x.status = 'POSTED') THEN
    v_entry_no := v_legacy_no;
    UPDATE ledger.sequence_counters
       SET last_value = GREATEST(last_value, v_entry_no)
     WHERE tenant_id = v_ctx_tenant AND scope_key = 'JE';
  ELSE
    UPDATE ledger.sequence_counters
       SET last_value = last_value + 1
     WHERE tenant_id = v_ctx_tenant AND scope_key = 'JE'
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

  -- 0400: VAT facts of the imported entry (p_entry.vat_facts), written in this call. The VAT period is the entry's
  -- fiscal period; vat_line_no names the entry line that carries the VAT (or null). The facts guard admits this INSERT
  -- on the POSTED entry only for il_erp_guard, only for the entry named in the transaction-local marker, and only
  -- for an entry of an import batch.
  v_facts := p_entry->'vat_facts';
  IF v_facts IS NOT NULL AND jsonb_typeof(v_facts) = 'array' AND jsonb_array_length(v_facts) > 0 THEN
    IF EXISTS (SELECT 1 FROM jsonb_array_elements(v_facts) f
                WHERE NULLIF(f->>'vat_line_no', '') IS NOT NULL
                  AND NOT EXISTS (SELECT 1 FROM ledger.journal_lines jl
                                   WHERE jl.tenant_id = v_ctx_tenant AND jl.journal_entry_id = v_je_id
                                     AND jl.line_no = (f->>'vat_line_no')::int)) THEN
      RAISE EXCEPTION 'IMPORT_VAT_FACT_BAD_LINE: a VAT fact names a line that the entry does not have' USING ERRCODE = '23514';
    END IF;
    PERFORM set_config('ledger.import_vat_facts_je', v_je_id::text, true);
    INSERT INTO ledger.journal_vat_facts (
      tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
      pcn874_tx_type, input_category, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
      base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
      rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot
    )
    SELECT
      p_tenant_id, v_je_id, jl.id, p_fiscal_period_id, vr.id,
      vr.pcn874_tx_type,
      CASE WHEN vr.pcn874_tx_type IN ('T','K','R','P','H','C')
           THEN COALESCE(NULLIF(f->>'input_category', ''), vr.default_input_category, 'OTHER') END,
      COALESCE(NULLIF(f->>'counterparty_vat_id', ''), '000000000'),
      (f->>'doc_date')::date,
      COALESCE(NULLIF(f->>'tax_point_date', '')::date, (f->>'doc_date')::date),
      left(COALESCE(NULLIF(f->>'doc_ref', ''), '0'), 20),
      (f->>'base_agorot')::bigint,
      (f->>'vat_total_agorot')::bigint,
      COALESCE(NULLIF(f->>'vat_deductible_agorot', '')::bigint, (f->>'vat_total_agorot')::bigint),
      (f->>'vat_total_agorot')::bigint - COALESCE(NULLIF(f->>'vat_deductible_agorot', '')::bigint, (f->>'vat_total_agorot')::bigint),
      COALESCE(NULLIF(f->>'rate_bps', '')::int, vr.statutory_rate_bps),
      vr.deductible_num, vr.deductible_den
    FROM jsonb_array_elements(v_facts) f
    JOIN ledger.vat_rules vr ON vr.tenant_id = v_ctx_tenant AND vr.id = (f->>'vat_rule_id')::uuid
    LEFT JOIN ledger.journal_lines jl
      ON jl.tenant_id = v_ctx_tenant AND jl.journal_entry_id = v_je_id AND jl.line_no = NULLIF(f->>'vat_line_no', '')::int;
    GET DIAGNOSTICS v_fact_cnt = ROW_COUNT;
    PERFORM set_config('ledger.import_vat_facts_je', '', true);
    IF v_fact_cnt <> jsonb_array_length(v_facts) THEN
      RAISE EXCEPTION 'IMPORT_VAT_FACT_BAD_RULE: % of % VAT facts name no VAT rule of the tenant', jsonb_array_length(v_facts) - v_fact_cnt, jsonb_array_length(v_facts)
        USING ERRCODE = '23503';
    END IF;
  END IF;

  RETURN QUERY SELECT v_je_id, v_entry_no;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.tg_journal_vat_facts_guard()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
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
    RAISE EXCEPTION 'Parent journal_entry % not found', v_je_id USING ERRCODE = '23503';
  END IF;

  IF v_status <> 'DRAFT' THEN
    -- Allow ONLY Write-Once allocation_number (NULL -> value) by il_erp_guard (R2-ADJ-05)!
    IF TG_OP = 'UPDATE' AND current_user = 'il_erp_guard'
       AND OLD.allocation_number IS NULL AND NEW.allocation_number IS NOT NULL
       AND NEW.base_agorot = OLD.base_agorot
       AND NEW.vat_total_agorot = OLD.vat_total_agorot
       AND NEW.vat_deductible_agorot = OLD.vat_deductible_agorot
       AND NEW.vat_non_deductible_agorot = OLD.vat_non_deductible_agorot
       AND NEW.pcn874_tx_type = OLD.pcn874_tx_type
       AND NEW.vat_period_id = OLD.vat_period_id THEN
      RETURN NEW;
    END IF;
    -- 0400: ledger.import_journal_entry (owner il_erp_guard) writes the VAT facts of the entry it imports in the same
    -- call; it names that entry in the transaction-local marker ledger.import_vat_facts_je. Only INSERT, only that entry,
    -- only an entry of an import batch.
    IF NOT (TG_OP = 'INSERT' AND current_user = 'il_erp_guard'
            AND v_tid = ledger.current_tenant_id()
            AND NEW.journal_entry_id::text = current_setting('ledger.import_vat_facts_je', true)
            AND EXISTS (SELECT 1 FROM ledger.journal_entries x
                         WHERE x.tenant_id = v_tid AND x.id = v_je_id AND x.import_batch_id IS NOT NULL)) THEN
      RAISE EXCEPTION 'journal_vat_facts cannot be % on POSTED journal_entry %', TG_OP, v_je_id
        USING ERRCODE = '42501';
    END IF;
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
$function$;
