-- ============================================================================
-- 0050  Ring 4 Pack B (PACK_IMPORT_LANDED_COST) — shared-contract widening,
--       the R-fact declaration guard, customs-declaration WORM triggers (REG-15)
-- ----------------------------------------------------------------------------
-- SHARED OBJECTS TOUCHED (merge hazards, listed in the Pack B report):
--  * ledger._r4_pack_control_roles  ADD COLUMN match_kind (default 'SYSTEM_ROLE' — existing
--                                    rows keep their meaning) + Pack B rows (INSERT only)
--  * ledger.post_entry_from_pack()  CREATE OR REPLACE — the 0035 body verbatim except the
--                                    two hunks marked [PACK B 0050]:
--                                      (1) control-account match honours match_kind
--                                      (2) optional payload.vat_facts (R only, Pack B +
--                                          customs_declarations only), inserted while the JE
--                                          is DRAFT so Ring 1's 5-bucket VAT<->GL check runs
--  * ledger.journal_vat_facts       two NEW triggers (no change to existing ones)
--  * GRANT EXECUTE on ledger.il_customs_decl_ok / normalize_customs_decl (0011) to the tiers
--    that write customs_declarations (the CHECK calls it as the writing role)
-- Everything else here is Pack B-owned.
-- ============================================================================

SET LOCAL ROLE il_erp_owner;

-- ---------------------------------------------------------------------------
-- A. _r4_pack_control_roles: a second match kind.
--    SYSTEM_ROLE   : gl_accounts.system_role LIKE system_role_like   (0035 semantics)
--    SUPPLIER_KIND : the account is the AP account (suppliers.gl_account_id) of an ACTIVE
--                    supplier whose supplier_kind LIKE system_role_like and the account has
--                    no system_role — used for the customs broker's AP account, which is a
--                    supplier sub-ledger account without a system role.
-- ---------------------------------------------------------------------------
ALTER TABLE ledger._r4_pack_control_roles
  ADD COLUMN IF NOT EXISTS match_kind TEXT NOT NULL DEFAULT 'SYSTEM_ROLE'
  CHECK (match_kind IN ('SYSTEM_ROLE','SUPPLIER_KIND'));

INSERT INTO ledger._r4_pack_control_roles (pack_code, system_role_like, match_kind) VALUES
  ('PACK_IMPORT_LANDED_COST', 'VAT\_INPUT\_IMPORT\_%',      'SYSTEM_ROLE'),   -- import VAT (R) deductible part
  ('PACK_IMPORT_LANDED_COST', 'COGS_DEFAULT',               'SYSTEM_ROLE'),   -- true-up share of sold units
  ('PACK_IMPORT_LANDED_COST', 'PURCHASE_PRICE_VARIANCE',    'SYSTEM_ROLE'),   -- true-up share of units returned (610)
  ('PACK_IMPORT_LANDED_COST', 'CUSTOMS_BROKER',             'SUPPLIER_KIND')  -- broker AP (settlement_mode CUSTOMS_BROKER_AP)
ON CONFLICT DO NOTHING;
-- INVENTORY_SHRINKAGE_ADJ is already covered by Pack B's 'INVENTORY\_%' row of 0035.

RESET ROLE;  -- post_entry_from_pack is owned by il_erp_guard: only the superuser may replace it (ownership kept)
-- ---------------------------------------------------------------------------
-- B. post_entry_from_pack(): 0035 body + [PACK B 0050] hunks.
-- payload.vat_facts (optional; PACK_IMPORT_LANDED_COST + source table customs_declarations only):
--   [ { "pcn874_tx_type": "R", "vat_rule_id": uuid, "input_category": "OTHER"|"EQUIPMENT",
--       "counterparty_vat_id": "000000000", "doc_date": date, "tax_point_date": date,
--       "doc_ref": text<=20, "base_agorot": bigint, "vat_total_agorot": bigint,
--       "vat_deductible_agorot": bigint, "vat_non_deductible_agorot": bigint,
--       "rate_bps_snapshot": int, "deductible_num_snapshot": int, "deductible_den_snapshot": int,
--       "customs_declaration_no": text<=14, "vat_line_no": int|null  (1-based index into lines),
--       "vat_period_id": uuid|null (default: the posting period) } ]
-- Facts are inserted after the idempotency early-return (a replay never re-inserts) and
-- before _post_entry_internal, which validates them (rule match, REG-18, 5-bucket VAT<->GL).
-- ---------------------------------------------------------------------------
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
  v_f      JSONB;   -- [PACK B 0050]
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
    -- a replay must be the same entry: mode, line count and debit total (amounts are agorot, sign POSITIVE)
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

  -- locked accounts: only the pack's own control roles
  -- [PACK B 0050] (1) match_kind: SYSTEM_ROLE (0035 semantics) or SUPPLIER_KIND (supplier AP account)
  SELECT string_agg(a.account_no, ',') INTO v_bad
    FROM ledger.gl_accounts a
   WHERE a.tenant_id = p_tenant_id
     AND a.id IN (SELECT (e->>'account_id')::uuid FROM jsonb_array_elements(p_je_payload->'lines') e)
     AND NOT a.allow_manual_posting
     AND NOT EXISTS (SELECT 1 FROM ledger._r4_pack_control_roles r
                      WHERE r.pack_code = p_pack_code
                        AND ((r.match_kind = 'SYSTEM_ROLE' AND a.system_role LIKE r.system_role_like)
                          OR (r.match_kind = 'SUPPLIER_KIND' AND a.system_role IS NULL
                              AND EXISTS (SELECT 1 FROM ledger.suppliers s
                                           WHERE s.tenant_id = a.tenant_id AND s.gl_account_id = a.id AND s.is_active
                                             AND s.supplier_kind LIKE r.system_role_like))));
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
                    e->>'memo' AS memo
               FROM jsonb_array_elements(p_je_payload->'lines') WITH ORDINALITY AS x(e, n)
              ORDER BY n
  LOOP
    v_no := v_no + 1;
    INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot,
      fx_currency_code, fx_amount_minor, fx_rate_micros, line_memo)
    VALUES (p_tenant_id, v_je, v_no, v_l.acct, v_l.side, v_l.amt, v_l.fxc, v_l.fxa, v_l.fxr, left(v_l.memo, 50));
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

SET LOCAL ROLE il_erp_owner;

-- ---------------------------------------------------------------------------
-- C. The R-fact declaration guard (0030 left this to Pack B). Active only while
--    PACK_IMPORT_LANDED_COST is enabled for the fact's tenant.
--    Immediate (BEFORE INSERT/UPDATE): an R fact may come only from a JE posted by Pack B for
--      customs_declarations, and its counterparty is the customs authority ('000000000').
--      A 700 finalised by Ring 2 with an R rule is therefore refused here.
--    Deferred (commit): a POSTED declaration owns the JE, with the same digits-only number and
--      importer = tenant; one R fact per JE; RIGHT(no, 9) unique among the tenant's R facts
--      (uq_jvf_import_decl_9 — enforced here, not as a Core index, so Ring 1-only tenants are
--      unaffected).
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.tg_r4b_jvf_r_declaration_guard()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_src TEXT;
BEGIN
  IF NEW.pcn874_tx_type IS DISTINCT FROM 'R' AND (TG_OP = 'INSERT' OR OLD.pcn874_tx_type IS DISTINCT FROM 'R') THEN
    RETURN NEW;
  END IF;
  IF NOT ledger.pack_enabled(NEW.tenant_id, 'PACK_IMPORT_LANDED_COST') THEN
    RETURN NEW;
  END IF;
  SELECT source_system INTO v_src FROM ledger.journal_entries WHERE tenant_id = NEW.tenant_id AND id = NEW.journal_entry_id;
  IF v_src IS DISTINCT FROM 'PACK:customs_declarations' OR NEW.pcn874_tx_type IS DISTINCT FROM 'R' THEN
    RAISE EXCEPTION 'PACK_B_IMPORT_VAT_MUST_POST_VIA_DECLARATION: import VAT (R) is recorded only by post_import_vat_declaration() while PACK_IMPORT_LANDED_COST is enabled (source %)', COALESCE(v_src, 'NONE')
      USING ERRCODE = '42501';
  END IF;
  IF NEW.counterparty_vat_id <> '000000000' THEN
    RAISE EXCEPTION 'PACK_B_R_COUNTERPARTY: an R fact''s counterparty is the customs authority 000000000, not %', NEW.counterparty_vat_id
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_pack_b_jvf_r_declaration_guard BEFORE INSERT OR UPDATE ON ledger.journal_vat_facts
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4b_jvf_r_declaration_guard();
ALTER TABLE ledger.journal_vat_facts ENABLE ALWAYS TRIGGER trg_pack_b_jvf_r_declaration_guard;

CREATE FUNCTION ledger.tg_r4b_jvf_r_declaration_deferred()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_no TEXT;
BEGIN
  IF NEW.pcn874_tx_type IS DISTINCT FROM 'R' OR NOT ledger.pack_enabled(NEW.tenant_id, 'PACK_IMPORT_LANDED_COST') THEN
    RETURN NULL;
  END IF;
  v_no := ledger.normalize_customs_decl(NEW.customs_declaration_no);
  IF NOT EXISTS (SELECT 1 FROM ledger.customs_declarations d JOIN ledger.tenants t ON t.id = d.tenant_id
                  WHERE d.tenant_id = NEW.tenant_id AND d.status = 'POSTED' AND d.import_vat_je_id = NEW.journal_entry_id
                    AND d.declaration_no = v_no AND d.importer_vat_id = t.vat_id) THEN
    RAISE EXCEPTION 'PACK_B_R_DECLARATION_MISSING: R fact % has no POSTED customs declaration % of this importer owning JE % (PCN874 218/219)',
      NEW.id, COALESCE(v_no, 'NULL'), NEW.journal_entry_id USING ERRCODE = '23514';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.journal_vat_facts f
              WHERE f.tenant_id = NEW.tenant_id AND f.id <> NEW.id AND f.pcn874_tx_type = 'R'
                AND (f.journal_entry_id = NEW.journal_entry_id
                     OR RIGHT(ledger.normalize_customs_decl(f.customs_declaration_no), 9) = RIGHT(v_no, 9))) THEN
    RAISE EXCEPTION 'uq_jvf_import_decl_9: declaration ...% is already reported in another R fact', RIGHT(v_no, 9)
      USING ERRCODE = '23505';
  END IF;
  RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER trg_pack_b_jvf_r_declaration_deferred AFTER INSERT OR UPDATE ON ledger.journal_vat_facts
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4b_jvf_r_declaration_deferred();

-- ---------------------------------------------------------------------------
-- D. customs_declarations / customs_declaration_lines — WORM freeze + deferred line
--    reconciliation (spec §5.2 REG-15 DDL; SECURITY INVOKER so current_user is the caller:
--    only an il_erp_guard RPC may cancel a POSTED declaration).
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.tg_customs_declarations_freeze_posted()
RETURNS TRIGGER LANGUAGE plpgsql
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    IF OLD.status <> 'DRAFT' THEN
      RAISE EXCEPTION 'CUSTOMS_DECL_POSTED_IMMUTABLE: Cannot delete % customs declaration %', OLD.status, OLD.id USING ERRCODE = '23514';
    END IF;
    RETURN OLD;
  END IF;
  IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
    RAISE EXCEPTION 'CUSTOMS_DECL_TENANT_IMMUTABLE: Cannot move customs declaration % across tenants', OLD.id USING ERRCODE = '42501';
  END IF;
  IF OLD.status = 'POSTED' THEN
    IF NOT (current_user = 'il_erp_guard'
            AND NEW.status = 'CANCELLED'
            AND NEW.revision = OLD.revision + 1
            AND (to_jsonb(NEW) - ARRAY['status','revision','declaration_no_9','broker_doc_type_gen','import_vat_je_mode_gen'])
              = (to_jsonb(OLD) - ARRAY['status','revision','declaration_no_9','broker_doc_type_gen','import_vat_je_mode_gen'])) THEN
      RAISE EXCEPTION 'CUSTOMS_DECL_POSTED_IMMUTABLE: Posted customs declaration % is immutable (use STORNO RPC)', OLD.id USING ERRCODE = '23514';
    END IF;
  ELSIF OLD.status = 'CANCELLED' THEN
    RAISE EXCEPTION 'CUSTOMS_DECL_CANCELLED_IMMUTABLE: Cancelled customs declaration % cannot be mutated', OLD.id USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_customs_declarations_freeze_posted
  BEFORE UPDATE OR DELETE ON ledger.customs_declarations
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_customs_declarations_freeze_posted();
ALTER TABLE ledger.customs_declarations ENABLE ALWAYS TRIGGER trg_customs_declarations_freeze_posted;

CREATE FUNCTION ledger.tg_customs_declarations_reconcile_deferred()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_cnt BIGINT; v_val BIGINT; v_duty BIGINT; v_ptax BIGINT; v_vat BIGINT;
BEGIN
  IF NEW.status <> 'POSTED' THEN RETURN NULL; END IF;
  SELECT COUNT(*), COALESCE(SUM(customs_value_agorot), 0), COALESCE(SUM(duty_agorot), 0),
         COALESCE(SUM(purchase_tax_agorot), 0), COALESCE(SUM(vat_agorot), 0)
    INTO v_cnt, v_val, v_duty, v_ptax, v_vat
    FROM ledger.customs_declaration_lines
   WHERE tenant_id = NEW.tenant_id AND customs_declaration_id = NEW.id;
  IF v_cnt < 1 OR v_val <> NEW.customs_taxable_base_agorot OR v_duty <> NEW.duty_agorot
     OR v_ptax <> NEW.purchase_tax_agorot OR v_vat <> NEW.import_vat_agorot THEN
    RAISE EXCEPTION 'CUSTOMS_LINES_TOTAL_MISMATCH: Posted declaration % header totals do not match line sums (lines=%)', NEW.id, v_cnt USING ERRCODE = '23514';
  END IF;
  RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER trg_customs_declarations_reconcile_deferred
  AFTER INSERT OR UPDATE ON ledger.customs_declarations
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_customs_declarations_reconcile_deferred();

CREATE FUNCTION ledger.tg_customs_declaration_lines_freeze_posted()
RETURNS TRIGGER LANGUAGE plpgsql
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_old_status TEXT;
  v_new_status TEXT;
BEGIN
  IF TG_OP = 'UPDATE' AND NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
    RAISE EXCEPTION 'CUSTOMS_DECL_LINES_TENANT_IMMUTABLE: Cannot move customs declaration line % across tenants', OLD.id USING ERRCODE = '42501';
  END IF;
  IF TG_OP IN ('UPDATE', 'DELETE') THEN
    SELECT status INTO v_old_status
      FROM ledger.customs_declarations
     WHERE tenant_id = OLD.tenant_id AND id = OLD.customs_declaration_id
       FOR SHARE;
    IF v_old_status IS DISTINCT FROM 'DRAFT' THEN
      RAISE EXCEPTION 'CUSTOMS_DECL_LINES_POSTED_IMMUTABLE: Cannot modify or move lines out of % customs declaration %',
        COALESCE(v_old_status, 'MISSING'), OLD.customs_declaration_id USING ERRCODE = '23514';
    END IF;
  END IF;
  IF TG_OP IN ('INSERT', 'UPDATE') THEN
    SELECT status INTO v_new_status
      FROM ledger.customs_declarations
     WHERE tenant_id = NEW.tenant_id AND id = NEW.customs_declaration_id
       FOR SHARE;
    IF v_new_status IS DISTINCT FROM 'DRAFT' THEN
      RAISE EXCEPTION 'CUSTOMS_DECL_LINES_POSTED_IMMUTABLE: Cannot add or move lines into % customs declaration %',
        COALESCE(v_new_status, 'MISSING'), NEW.customs_declaration_id USING ERRCODE = '23514';
    END IF;
  END IF;
  IF TG_OP = 'DELETE' THEN
    RETURN OLD;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_customs_declaration_lines_freeze_posted
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.customs_declaration_lines
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_customs_declaration_lines_freeze_posted();
ALTER TABLE ledger.customs_declaration_lines ENABLE ALWAYS TRIGGER trg_customs_declaration_lines_freeze_posted;

CREATE FUNCTION ledger.tg_customs_decl_lines_reconcile_deferred()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_old_tenant UUID;
  v_old_decl   UUID;
  v_new_tenant UUID;
  v_new_decl   UUID;
  v_rec        RECORD;
  v_hdr        ledger.customs_declarations%ROWTYPE;
  v_cnt BIGINT; v_val BIGINT; v_duty BIGINT; v_ptax BIGINT; v_vat BIGINT;
BEGIN
  IF TG_OP IN ('UPDATE', 'DELETE') THEN
    v_old_tenant := OLD.tenant_id;
    v_old_decl   := OLD.customs_declaration_id;
  END IF;
  IF TG_OP IN ('INSERT', 'UPDATE') THEN
    v_new_tenant := NEW.tenant_id;
    v_new_decl   := NEW.customs_declaration_id;
  END IF;
  FOR v_rec IN
    SELECT DISTINCT t_id, d_id
      FROM (VALUES (v_old_tenant, v_old_decl), (v_new_tenant, v_new_decl)) AS affected(t_id, d_id)
     WHERE t_id IS NOT NULL AND d_id IS NOT NULL
  LOOP
    SELECT * INTO v_hdr FROM ledger.customs_declarations WHERE tenant_id = v_rec.t_id AND id = v_rec.d_id;
    IF NOT FOUND OR v_hdr.status <> 'POSTED' THEN
      CONTINUE;
    END IF;
    SELECT COUNT(*), COALESCE(SUM(customs_value_agorot), 0), COALESCE(SUM(duty_agorot), 0),
           COALESCE(SUM(purchase_tax_agorot), 0), COALESCE(SUM(vat_agorot), 0)
      INTO v_cnt, v_val, v_duty, v_ptax, v_vat
      FROM ledger.customs_declaration_lines
     WHERE tenant_id = v_rec.t_id AND customs_declaration_id = v_rec.d_id;
    IF v_cnt < 1 OR v_val <> v_hdr.customs_taxable_base_agorot OR v_duty <> v_hdr.duty_agorot
       OR v_ptax <> v_hdr.purchase_tax_agorot OR v_vat <> v_hdr.import_vat_agorot THEN
      RAISE EXCEPTION 'CUSTOMS_LINES_TOTAL_MISMATCH: Declaration % line sums do not reconcile to header totals (lines=%)', v_rec.d_id, v_cnt USING ERRCODE = '23514';
    END IF;
  END LOOP;
  RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER trg_customs_declaration_lines_reconcile_deferred
  AFTER INSERT OR UPDATE OR DELETE ON ledger.customs_declaration_lines
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_customs_decl_lines_reconcile_deferred();

-- ---------------------------------------------------------------------------
-- E. Importer authorisation gate (POA 168 + annual importer declaration + smart card)
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4b_assert_importer_authorized(p_tenant_id UUID, p_decl_date DATE,
  p_settlement_mode TEXT, p_broker_supplier_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_cert TEXT; v_kind TEXT;
BEGIN
  -- after merge with 0071 (REG-15): delegate to the regulatory gate (stricter blank-certificate test)
  IF to_regprocedure('ledger.r4_check_importer_authorization(uuid,date,text,uuid)') IS NOT NULL THEN
    EXECUTE 'SELECT ledger.r4_check_importer_authorization($1, $2, $3, $4)'
      USING p_tenant_id, p_decl_date, p_settlement_mode, p_broker_supplier_id;
    RETURN;
  END IF;
  FOREACH v_kind IN ARRAY CASE WHEN p_settlement_mode = 'CUSTOMS_BROKER_AP'
                               THEN ARRAY['ANNUAL_IMPORTER_DECLARATION','CUSTOMS_BROKER_POA_168']
                               ELSE ARRAY['ANNUAL_IMPORTER_DECLARATION'] END LOOP
    SELECT a.smart_card_cert_ref INTO v_cert
      FROM ledger.importer_authorizations a
     WHERE a.tenant_id = p_tenant_id AND a.auth_kind = v_kind AND a.status = 'ACTIVE'
       AND a.valid_from <= p_decl_date AND a.valid_to >= p_decl_date
       AND (v_kind <> 'CUSTOMS_BROKER_POA_168' OR a.customs_broker_supplier_id = p_broker_supplier_id)
     ORDER BY a.valid_to DESC, a.id
     LIMIT 1;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'CUSTOMS_POA_OR_ANNUAL_DECL_EXPIRED: no ACTIVE % valid on %', v_kind, p_decl_date USING ERRCODE = '23514';
    END IF;
    IF v_cert IS NULL OR btrim(v_cert) = '' THEN
      RAISE EXCEPTION 'CUSTOMS_SMART_CARD_CERT_REQUIRED: % has no smart-card certificate', v_kind USING ERRCODE = '23514';
    END IF;
  END LOOP;
END;
$$;

-- Declarations: only a guard RPC posts; DRAFT edits bump revision; posting re-checks importer + authorisations.
CREATE FUNCTION ledger.tg_r4b_customs_declarations_guard()
RETURNS TRIGGER LANGUAGE plpgsql
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_vat CHAR(9); v_case TEXT;
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF current_user <> 'il_erp_guard' AND (NEW.status <> 'DRAFT' OR NEW.import_vat_je_id IS NOT NULL OR NEW.posted_by IS NOT NULL
                                           OR NEW.approval_token_id IS NOT NULL OR NEW.revision <> 0) THEN
      RAISE EXCEPTION 'CUSTOMS_DECL_POST_VIA_RPC: a declaration is created as DRAFT and posted only by post_import_vat_declaration()'
        USING ERRCODE = '42501';
    END IF;
    SELECT status INTO v_case FROM ledger.import_cases WHERE tenant_id = NEW.tenant_id AND id = NEW.import_case_id
       FOR SHARE;   -- serialises with an in-flight close_import_case_landed_cost()
    IF v_case IN ('CLOSED_FINAL','CLOSED_SUPPLEMENTED','CANCELLED') THEN
      RAISE EXCEPTION 'IMPORT_CASE_CLOSED: import case % is %', NEW.import_case_id, v_case USING ERRCODE = '23514';
    END IF;
  ELSIF OLD.status = 'DRAFT' AND current_user <> 'il_erp_guard' THEN
    IF NEW.status NOT IN ('DRAFT','CANCELLED') OR NEW.import_vat_je_id IS NOT NULL OR NEW.posted_by IS NOT NULL
       OR NEW.approval_token_id IS NOT NULL THEN
      RAISE EXCEPTION 'CUSTOMS_DECL_POST_VIA_RPC: only post_import_vat_declaration() posts a declaration' USING ERRCODE = '42501';
    END IF;
    NEW.revision := OLD.revision + 1;      -- A->B->A edits stay visible
  END IF;
  IF NEW.status = 'POSTED' AND (TG_OP = 'INSERT' OR OLD.status <> 'POSTED') THEN
    SELECT vat_id INTO v_vat FROM ledger.tenants WHERE id = NEW.tenant_id;
    IF NEW.importer_vat_id IS DISTINCT FROM v_vat THEN
      RAISE EXCEPTION 'CUSTOMS_IMPORTER_VAT_MISMATCH: declaration importer % is not the tenant %', NEW.importer_vat_id, v_vat
        USING ERRCODE = '23514';
    END IF;
    PERFORM ledger._r4b_assert_importer_authorized(NEW.tenant_id, NEW.declaration_date, NEW.settlement_mode, NEW.broker_supplier_id);
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4b_customs_declarations_guard BEFORE INSERT OR UPDATE ON ledger.customs_declarations
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4b_customs_declarations_guard();
ALTER TABLE ledger.customs_declarations ENABLE ALWAYS TRIGGER trg_r4b_customs_declarations_guard;

-- ---------------------------------------------------------------------------
-- F. (intentionally empty) The REG-15 authorisation lifecycle — tg_importer_auth_rearm_alerts,
--    check_importer_authorization_expiry_alerts(), register / renew / revoke — is owned by the v1.4
--    regulatory migration 0071 (same object names, plain CREATE). Pack B only gates posting (E).
-- ---------------------------------------------------------------------------

RESET ROLE;

-- the declaration-number CHECK runs as the writing role (0036 revoked PUBLIC on every ledger function)
GRANT EXECUTE ON FUNCTION ledger.il_customs_decl_ok(TEXT), ledger.normalize_customs_decl(TEXT)
  TO il_erp_tier1_ro, il_erp_cpa_auditor, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_guard;
