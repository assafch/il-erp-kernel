-- ============================================================================
-- 0052  Ring 4 Pack B — import case / declaration / bonded release / landed-cost RPCs
-- ----------------------------------------------------------------------------
-- Every RPC: _r3_actor() -> r4_prelock(Pack B, dates, every account it may touch) FIRST,
-- then ranks 18 (INV advisory) -> 19 -> 20 import_cases -> 21 customs_declarations ->
-- 22 bonded releases -> 26 documents -> 30 stock balances -> 32 layers/cost lines/allocations
-- -> 50 approval token -> 51+ JE (post_entry_from_pack) -> hook.
--
--   post_import_vat_declaration(t, decl, token, posting_date?)        token POST_IMPORT_VAT
--   post_broker_import_settlement(t, decl, broker_700, token, date?)  token POST_BROKER_IMPORT_SETTLEMENT
--   post_estimated_landed_cost(t, case, token, posting_date)          token POST_ESTIMATED_LANDED_COST
--   release_from_bonded_warehouse(t, release, token)                  token RELEASE_BONDED_WAREHOUSE
--   close_import_case_landed_cost(t, case, token, posting_date)       token CLOSE_IMPORT_CASE
--   post_supplementary_import_cost(t, cost_line, token, posting_date) token POST_SUPPLEMENTARY_IMPORT_COST
--
-- Reopen: a CLOSED_* case is never reopened (its true-up JE is not reversed). Late costs go
-- through SUPPLEMENTARY lines + post_supplementary_import_cost (-> CLOSED_SUPPLEMENTED).
-- ============================================================================

SET LOCAL ROLE il_erp_owner;

-- ---------------------------------------------------------------------------
-- A. small helpers
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4b_is_closed(p_status TEXT)
RETURNS BOOLEAN LANGUAGE sql IMMUTABLE
SET search_path = pg_catalog, ledger
AS $$ SELECT p_status IN ('CLOSED_FINAL','CLOSED_SUPPLEMENTED','CANCELLED') $$;

-- the broker's own AP control account (suppliers.gl_account_id is UNIQUE per supplier)
CREATE FUNCTION ledger._r4b_broker_ap(p_tenant_id UUID, p_supplier_id UUID)
RETURNS UUID LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE s RECORD;
BEGIN
  SELECT supplier_kind, is_active, gl_account_id INTO s FROM ledger.suppliers WHERE tenant_id = p_tenant_id AND id = p_supplier_id;
  IF NOT FOUND OR s.supplier_kind IS DISTINCT FROM 'CUSTOMS_BROKER' OR NOT s.is_active THEN
    RAISE EXCEPTION 'IMPORT_BROKER_INVALID: supplier % is not an active CUSTOMS_BROKER', p_supplier_id USING ERRCODE = '23514';
  END IF;
  IF s.gl_account_id IS NULL THEN
    RAISE EXCEPTION 'IMPORT_BROKER_AP_ACCOUNT_MISSING: customs broker % has no AP account', p_supplier_id USING ERRCODE = 'P0002';
  END IF;
  RETURN s.gl_account_id;
END;
$$;

-- every account a Pack B posting may touch (+ the given brokers' AP accounts), for rank 5
CREATE FUNCTION ledger._r4b_accounts(p_tenant_id UUID, p_brokers UUID[])
RETURNS UUID[] LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT ledger._r4b_role_accounts(p_tenant_id)
      || COALESCE((SELECT array_agg(s.gl_account_id ORDER BY s.gl_account_id) FROM ledger.suppliers s
                    WHERE s.tenant_id = p_tenant_id AND s.id = ANY (COALESCE(p_brokers, '{}')) AND s.gl_account_id IS NOT NULL),
                  ARRAY[]::uuid[]);
$$;

-- rank 18 + 19 + 32 for a case's stock: advisory (item, both pools), items FOR SHARE, root layers FOR SHARE.
-- Must be called BEFORE the case row lock (rank 20); the layer lock (32) is taken by _r4b_lock_case_layers.
CREATE FUNCTION ledger._r4b_lock_case_items(p_tenant_id UUID, p_case_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_items UUID[];
BEGIN
  SELECT array_agg(DISTINCT x.item_id) INTO v_items FROM (
    SELECT l.item_id FROM ledger.inventory_cost_layers l WHERE l.tenant_id = p_tenant_id AND l.import_case_id = p_case_id
    UNION SELECT m.item_id FROM ledger.inventory_movements m WHERE m.tenant_id = p_tenant_id AND m.import_case_id = p_case_id) x;
  IF v_items IS NULL THEN RETURN; END IF;
  PERFORM ledger.r4_lock_inventory_pools(p_tenant_id, v_items || v_items,
    array_fill('NON_BONDED'::text, ARRAY[array_length(v_items, 1)]) || array_fill('BONDED'::text, ARRAY[array_length(v_items, 1)]));
  PERFORM ledger.r4_lock_inventory_master(p_tenant_id, v_items, NULL);
END;
$$;

CREATE FUNCTION ledger._r4b_lock_case_layers(p_tenant_id UUID, p_case_id UUID)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  PERFORM 1 FROM ledger.inventory_cost_layers l
   WHERE l.tenant_id = p_tenant_id AND l.import_case_id = p_case_id ORDER BY l.id FOR SHARE;
END;
$$;

-- open (qty, value) of a FIFO layer net of BONDED_RELEASE rows still sitting in the Pack B staging stub
CREATE FUNCTION ledger._r4b_layer_open(p_tenant_id UUID, p_layer_id UUID, OUT qty BIGINT, OUT val BIGINT)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT l.remaining_qty_scaled4 - COALESCE(sum(s.qty_scaled4), 0)::bigint,
         ledger._r4b_layer_value(p_tenant_id, l.id) - COALESCE(sum((s.payload->>'transferred_value_agorot')::bigint), 0)::bigint
    FROM ledger.inventory_cost_layers l
    LEFT JOIN ledger.r4b_stock_cost_adjustment_staging s
      ON s.tenant_id = l.tenant_id AND s.cost_layer_id = l.id AND s.kind = 'BONDED_RELEASE'
   WHERE l.tenant_id = p_tenant_id AND l.id = p_layer_id
   GROUP BY l.id, l.remaining_qty_scaled4;
$$;

-- ---------------------------------------------------------------------------
-- B. import_cases guard: closing/true-up columns are RPC-only; a closed case is frozen
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.tg_r4b_import_cases_guard()
RETURNS TRIGGER LANGUAGE plpgsql
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_kind TEXT;
BEGIN
  IF current_user = 'il_erp_guard' THEN RETURN NEW; END IF;
  IF TG_OP = 'INSERT' THEN
    IF NEW.status <> 'DRAFT' OR NEW.landed_cost_trueup_je_id IS NOT NULL OR NEW.closed_by IS NOT NULL
       OR NEW.approval_token_id IS NOT NULL OR NEW.revision <> 0
       OR NEW.estimated_landed_costs_agorot <> 0 OR NEW.actual_landed_costs_agorot <> 0 THEN
      RAISE EXCEPTION 'IMPORT_CASE_GUARD_COLUMNS: a case starts as DRAFT; closing columns are set only by close_import_case_landed_cost()'
        USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  IF ledger._r4b_is_closed(OLD.status) THEN
    RAISE EXCEPTION 'IMPORT_CASE_CLOSED: import case % is % and frozen', OLD.id, OLD.status USING ERRCODE = '23514';
  END IF;
  IF NEW.landed_cost_trueup_je_id IS DISTINCT FROM OLD.landed_cost_trueup_je_id OR NEW.closed_by IS DISTINCT FROM OLD.closed_by
     OR NEW.closed_at IS DISTINCT FROM OLD.closed_at OR NEW.approval_token_id IS DISTINCT FROM OLD.approval_token_id
     OR NEW.estimated_landed_costs_agorot <> OLD.estimated_landed_costs_agorot
     OR NEW.actual_landed_costs_agorot <> OLD.actual_landed_costs_agorot
     OR NEW.status IN ('CLOSED_FINAL','CLOSED_SUPPLEMENTED') THEN
    RAISE EXCEPTION 'IMPORT_CASE_CLOSE_VIA_RPC: closing columns change only through close_import_case_landed_cost()'
      USING ERRCODE = '42501';
  END IF;
  IF NEW.status <> OLD.status THEN
    IF NOT ((OLD.status, NEW.status) IN (('DRAFT','IN_TRANSIT'),('IN_TRANSIT','BONDED_STORED'),('IN_TRANSIT','CLEARED_PROVISIONAL'),
                                          ('DRAFT','CLEARED_PROVISIONAL'),('DRAFT','BONDED_STORED'),('BONDED_STORED','CLEARED_PROVISIONAL'))
            OR NEW.status = 'CANCELLED') THEN
      RAISE EXCEPTION 'IMPORT_CASE_STATUS_TRANSITION: % -> % is not allowed', OLD.status, NEW.status USING ERRCODE = '23514';
    END IF;
    IF NEW.status = 'BONDED_STORED' THEN
      SELECT warehouse_kind INTO v_kind FROM ledger.warehouses WHERE tenant_id = NEW.tenant_id AND id = NEW.destination_warehouse_id;
      IF v_kind IS DISTINCT FROM 'BONDED' THEN
        RAISE EXCEPTION 'IMPORT_CASE_NOT_BONDED: BONDED_STORED needs a BONDED destination warehouse' USING ERRCODE = '23514';
      END IF;
    END IF;
    IF NEW.status = 'CANCELLED' AND (
         EXISTS (SELECT 1 FROM ledger.customs_declarations d WHERE d.tenant_id = NEW.tenant_id AND d.import_case_id = NEW.id AND d.status = 'POSTED')
      OR EXISTS (SELECT 1 FROM ledger.import_cost_allocations a WHERE a.tenant_id = NEW.tenant_id AND a.import_case_id = NEW.id)
      OR EXISTS (SELECT 1 FROM ledger.bonded_warehouse_releases r WHERE r.tenant_id = NEW.tenant_id AND r.import_case_id = NEW.id AND r.status = 'RELEASED')) THEN
      RAISE EXCEPTION 'IMPORT_CASE_HAS_POSTINGS: import case % has posted declarations, allocations or releases', NEW.id USING ERRCODE = '23514';
    END IF;
  END IF;
  NEW.revision := OLD.revision + 1;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4b_import_cases_guard BEFORE INSERT OR UPDATE ON ledger.import_cases
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4b_import_cases_guard();
ALTER TABLE ledger.import_cases ENABLE ALWAYS TRIGGER trg_r4b_import_cases_guard;

-- ---------------------------------------------------------------------------
-- C. import_case_cost_lines guard (R4-ADJ-08): closed case, bonded duty estimates,
--    declaration caps, 700/710 routing to LANDED_COST_ACCRUAL, cross-case line cap.
--    The invoker trigger knows who writes; the definer helper does the cross-table reads.
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4b_cost_line_checks(p_new ledger.import_case_cost_lines, p_is_guard BOOLEAN)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c        RECORD;
  d        RECORD;
  v_wkind  TEXT;
  v_used   BIGINT;
  v_cap    BIGINT;
  v_routed BIGINT;
  v_acc    UUID;
  v_doc    RECORD;
BEGIN
  IF EXISTS (SELECT 1 FROM ledger.import_case_cost_lines WHERE tenant_id = p_new.tenant_id AND id = p_new.id) THEN
    -- UPDATE: the cost-line row is already locked (rank after 20); close takes the case first and then these
    -- rows FOR UPDATE, so the row lock serialises us — taking the case here would invert the order (deadlock)
    SELECT * INTO c FROM ledger.import_cases WHERE tenant_id = p_new.tenant_id AND id = p_new.import_case_id;
  ELSE
    SELECT * INTO c FROM ledger.import_cases WHERE tenant_id = p_new.tenant_id AND id = p_new.import_case_id FOR SHARE;   -- rank 20
  END IF;
  IF p_new.cost_stage = 'SUPPLEMENTARY_ACTUAL' THEN
    IF c.status NOT IN ('CLOSED_FINAL','CLOSED_SUPPLEMENTED') THEN
      RAISE EXCEPTION 'IMPORT_COST_SUPPLEMENTARY_NEEDS_CLOSED_CASE: case % is %', c.id, c.status USING ERRCODE = '23514';
    END IF;
  ELSIF ledger._r4b_is_closed(c.status) THEN
    RAISE EXCEPTION 'IMPORT_CASE_CLOSED: import case % is %', c.id, c.status USING ERRCODE = '23514';
  END IF;
  IF p_new.cost_stage = 'ESTIMATED_ACCRUAL' AND p_new.cost_category IN ('CUSTOMS_DUTY','PURCHASE_TAX') THEN
    SELECT warehouse_kind INTO v_wkind FROM ledger.warehouses WHERE tenant_id = c.tenant_id AND id = c.destination_warehouse_id;
    IF v_wkind = 'BONDED' THEN
      RAISE EXCEPTION 'IMPORT_COST_BONDED_DUTY_ESTIMATE_FORBIDDEN: duty/purchase tax of a bonded case load only at release'
        USING ERRCODE = '23514';
    END IF;
  END IF;

  IF p_new.customs_declaration_id IS NOT NULL THEN
    SELECT * INTO d FROM ledger.customs_declarations WHERE tenant_id = p_new.tenant_id AND id = p_new.customs_declaration_id;
    IF d.import_case_id <> p_new.import_case_id THEN
      RAISE EXCEPTION 'IMPORT_COST_DECL_OTHER_CASE: declaration % belongs to another case', d.id USING ERRCODE = '23514';
    END IF;
    IF d.status <> 'POSTED' THEN
      RAISE EXCEPTION 'IMPORT_COST_DECL_NOT_POSTED: declaration % is %', d.id, d.status USING ERRCODE = '23514';
    END IF;
    IF p_new.cost_category NOT IN ('CUSTOMS_DUTY','PURCHASE_TAX','OTHER_CAPITALIZABLE') THEN
      RAISE EXCEPTION 'IMPORT_COST_DECL_CATEGORY: a declaration carries duty, purchase tax or non-deductible VAT only' USING ERRCODE = '23514';
    END IF;
    IF d.declaration_kind = 'EX_BOND_RELEASE' AND p_new.cost_category IN ('CUSTOMS_DUTY','PURCHASE_TAX') THEN
      RAISE EXCEPTION 'IMPORT_COST_DUTY_CAPITALIZED_BY_RELEASE: ex-bond duty is capitalised by release_from_bonded_warehouse()'
        USING ERRCODE = '23514';
    END IF;
    v_cap := CASE p_new.cost_category WHEN 'CUSTOMS_DUTY' THEN d.duty_agorot WHEN 'PURCHASE_TAX' THEN d.purchase_tax_agorot
             ELSE COALESCE((SELECT f.vat_non_deductible_agorot FROM ledger.journal_vat_facts f
                             WHERE f.tenant_id = d.tenant_id AND f.journal_entry_id = d.import_vat_je_id AND f.pcn874_tx_type = 'R'), 0) END;
    SELECT COALESCE(sum(abs(l.amount_ex_vat_agorot)), 0) INTO v_used FROM ledger.import_case_cost_lines l
     WHERE l.tenant_id = p_new.tenant_id AND l.customs_declaration_id = d.id AND l.cost_category = p_new.cost_category AND l.id <> p_new.id;
    IF v_used + abs(p_new.amount_ex_vat_agorot) > v_cap THEN
      RAISE EXCEPTION 'IMPORT_COST_DECL_CAP_EXCEEDED: % of % on declaration % would reach % > %', p_new.cost_category, d.declaration_no,
        d.id, v_used + abs(p_new.amount_ex_vat_agorot), v_cap USING ERRCODE = '23514';
    END IF;
  END IF;

  IF p_new.supplier_document_line_id IS NOT NULL THEN
    -- serialise every writer of this supplier line (the cap spans cases)
    PERFORM pg_advisory_xact_lock(hashtextextended('ICCL:' || p_new.tenant_id::text || ':' || p_new.supplier_document_line_id::text, 0));
    SELECT doc_type, status INTO v_doc FROM ledger.documents WHERE tenant_id = p_new.tenant_id AND id = p_new.supplier_document_id;
    IF v_doc.doc_type NOT IN ('700','710') OR v_doc.status <> 'FINALIZED' THEN
      RAISE EXCEPTION 'IMPORT_COST_SUPPLIER_DOC_INVALID: cost lines reference a FINALIZED 700/710 only (got % %)', v_doc.doc_type, v_doc.status
        USING ERRCODE = '23514';
    END IF;
    v_acc := ledger._r3_role_account(p_new.tenant_id, 'LANDED_COST_ACCRUAL');
    SELECT COALESCE(sum(jl.base_amount_agorot), 0) INTO v_routed
      FROM ledger.journal_lines jl
      JOIN ledger.journal_entries je ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id AND je.status = 'POSTED'
     WHERE jl.tenant_id = p_new.tenant_id AND jl.source_doc_line_id = p_new.supplier_document_line_id AND jl.account_id = v_acc;
    IF v_routed = 0 THEN
      RAISE EXCEPTION 'IMPORT_COST_NOT_ROUTED_TO_ACCRUAL: supplier line % did not post to LANDED_COST_ACCRUAL', p_new.supplier_document_line_id
        USING ERRCODE = '23514';
    END IF;
    SELECT COALESCE(sum(abs(l.amount_ex_vat_agorot)), 0) INTO v_used FROM ledger.import_case_cost_lines l
     WHERE l.tenant_id = p_new.tenant_id AND l.supplier_document_line_id = p_new.supplier_document_line_id AND l.id <> p_new.id;
    IF v_used + abs(p_new.amount_ex_vat_agorot) > v_routed THEN
      RAISE EXCEPTION 'IMPORT_COST_LINE_CAP_EXCEEDED: supplier line % carries % agorot; % already allocated, % more requested',
        p_new.supplier_document_line_id, v_routed, v_used, abs(p_new.amount_ex_vat_agorot) USING ERRCODE = '23514';
    END IF;
  END IF;
END;
$$;

CREATE FUNCTION ledger.tg_r4b_cost_lines_guard()
RETURNS TRIGGER LANGUAGE plpgsql
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_guard BOOLEAN := current_user = 'il_erp_guard';
BEGIN
  IF TG_OP = 'DELETE' THEN
    IF OLD.accrual_je_id IS NOT NULL OR EXISTS (SELECT 1 FROM ledger.import_cost_allocations a
                                                 WHERE a.tenant_id = OLD.tenant_id AND a.cost_line_id = OLD.id) THEN
      RAISE EXCEPTION 'IMPORT_COST_LINE_POSTED_IMMUTABLE: cost line % is posted', OLD.id USING ERRCODE = '42501';
    END IF;
    RETURN OLD;
  END IF;
  IF NOT v_guard THEN
    IF TG_OP = 'INSERT' AND (NEW.accrual_je_id IS NOT NULL OR NEW.supplementary_approval_token_id IS NOT NULL) THEN
      RAISE EXCEPTION 'IMPORT_COST_LINE_GUARD_COLUMNS: accrual_je_id / approval token are set only by the posting RPCs' USING ERRCODE = '42501';
    END IF;
    IF TG_OP = 'UPDATE' THEN
      IF OLD.accrual_je_id IS NOT NULL OR OLD.supplementary_approval_token_id IS NOT NULL
         OR EXISTS (SELECT 1 FROM ledger.import_cost_allocations a WHERE a.tenant_id = OLD.tenant_id AND a.cost_line_id = OLD.id) THEN
        RAISE EXCEPTION 'IMPORT_COST_LINE_POSTED_IMMUTABLE: cost line % is posted', OLD.id USING ERRCODE = '42501';
      END IF;
      IF NEW.accrual_je_id IS NOT NULL OR NEW.supplementary_approval_token_id IS NOT NULL OR NEW.import_case_id <> OLD.import_case_id THEN
        RAISE EXCEPTION 'IMPORT_COST_LINE_GUARD_COLUMNS: accrual_je_id / approval token / case are RPC-only' USING ERRCODE = '42501';
      END IF;
    END IF;
  END IF;
  IF TG_OP = 'INSERT' OR NOT v_guard THEN
    PERFORM ledger._r4b_cost_line_checks(NEW, v_guard);
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4b_cost_lines_guard BEFORE INSERT OR UPDATE OR DELETE ON ledger.import_case_cost_lines
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4b_cost_lines_guard();
ALTER TABLE ledger.import_case_cost_lines ENABLE ALWAYS TRIGGER trg_r4b_cost_lines_guard;

-- ---------------------------------------------------------------------------
-- D. bonded releases: RELEASED only via release_from_bonded_warehouse(); lines frozen after
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.tg_r4b_bonded_release_guard()
RETURNS TRIGGER LANGUAGE plpgsql
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_case TEXT;
BEGIN
  IF current_user = 'il_erp_guard' THEN RETURN COALESCE(NEW, OLD); END IF;
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'IMPORT_RELEASE_IMMUTABLE: releases are cancelled, never deleted' USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'UPDATE' AND OLD.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'IMPORT_RELEASE_IMMUTABLE: release % is %', OLD.id, OLD.status USING ERRCODE = '42501';
  END IF;
  IF NEW.status NOT IN ('DRAFT','CANCELLED') OR NEW.release_je_id IS NOT NULL OR NEW.approval_token_id IS NOT NULL OR NEW.released_by IS NOT NULL THEN
    RAISE EXCEPTION 'IMPORT_RELEASE_VIA_RPC: only release_from_bonded_warehouse() releases goods' USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'INSERT' THEN   -- waits for an in-flight close, then sees CLOSED_* (no DRAFT release slips into a closing case)
    SELECT status INTO v_case FROM ledger.import_cases WHERE tenant_id = NEW.tenant_id AND id = NEW.import_case_id FOR SHARE;
  ELSE                       -- UPDATE: the release row lock already serialises with close (case -> releases)
    SELECT status INTO v_case FROM ledger.import_cases WHERE tenant_id = NEW.tenant_id AND id = NEW.import_case_id;
  END IF;
  IF ledger._r4b_is_closed(v_case) THEN
    RAISE EXCEPTION 'IMPORT_CASE_CLOSED: import case % is %', NEW.import_case_id, v_case USING ERRCODE = '23514';
  END IF;
  IF TG_OP = 'UPDATE' THEN NEW.revision := OLD.revision + 1; ELSE NEW.revision := 0; END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r4b_bonded_release_guard BEFORE INSERT OR UPDATE OR DELETE ON ledger.bonded_warehouse_releases
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4b_bonded_release_guard();
ALTER TABLE ledger.bonded_warehouse_releases ENABLE ALWAYS TRIGGER trg_r4b_bonded_release_guard;

CREATE FUNCTION ledger.tg_r4b_bonded_release_lines_guard()
RETURNS TRIGGER LANGUAGE plpgsql
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE v_status TEXT; r RECORD;
BEGIN
  IF current_user = 'il_erp_guard' THEN RETURN COALESCE(NEW, OLD); END IF;
  r := COALESCE(NEW, OLD);
  SELECT status INTO v_status FROM ledger.bonded_warehouse_releases
   WHERE tenant_id = r.tenant_id AND id = r.bonded_release_id FOR SHARE;
  IF v_status IS DISTINCT FROM 'DRAFT' THEN
    RAISE EXCEPTION 'IMPORT_RELEASE_IMMUTABLE: release % is %', r.bonded_release_id, v_status USING ERRCODE = '42501';
  END IF;
  IF TG_OP <> 'DELETE' AND (NEW.out_movement_id IS NOT NULL OR NEW.in_movement_id IS NOT NULL) THEN
    RAISE EXCEPTION 'IMPORT_RELEASE_VIA_RPC: movement links are written by the release RPC' USING ERRCODE = '42501';
  END IF;
  RETURN COALESCE(NEW, OLD);
END;
$$;
CREATE TRIGGER trg_r4b_bonded_release_lines_guard BEFORE INSERT OR UPDATE OR DELETE ON ledger.bonded_warehouse_release_lines
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r4b_bonded_release_lines_guard();
ALTER TABLE ledger.bonded_warehouse_release_lines ENABLE ALWAYS TRIGGER trg_r4b_bonded_release_lines_guard;

-- ---------------------------------------------------------------------------
-- E. _r4b_post_import_vat(): the ONLY writer of an R fact (via post_entry_from_pack vat_facts).
--    Caller holds rank 1-5/17 (prelock incl. broker AP), 20 (case) and 21 (declaration FOR UPDATE).
--    DR VAT_INPUT_IMPORT_<cat> (deductible, reg. 18)  DR LANDED_COST_ACCRUAL (non-deductible VAT,
--    + duty + purchase tax on HOME_USE)  /  CR broker AP | CUSTOMS_AUTHORITY_PAYABLE
--    (import purchase tax is collected by the Customs Authority with the duty: one payable).
--    EX_BOND_RELEASE: duty/purchase tax are NOT here — release_from_bonded_warehouse() capitalises them.
--    BOND_ENTRY: no money moves; the declaration is just POSTED.
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger._r4b_post_import_vat(p_tenant_id UUID, p_decl_id UUID, p_actor UUID, p_token UUID, p_posting_date DATE)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  d       ledger.customs_declarations%ROWTYPE;
  c       ledger.import_cases%ROWTYPE;
  vr      ledger.vat_rules%ROWTYPE;
  v_date  DATE;
  v_ded   BIGINT := 0;
  v_nd    BIGINT := 0;
  v_cap   BIGINT;
  v_duty  BIGINT := 0;
  v_pt    BIGINT := 0;
  v_total BIGINT;
  v_jl    JSONB := '[]'::jsonb;
  v_pl    JSONB;
  v_je    UUID;
  v_no    TEXT;
  v_meth  TEXT;
  s       RECORD;
BEGIN
  SELECT * INTO d FROM ledger.customs_declarations WHERE tenant_id = p_tenant_id AND id = p_decl_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'CUSTOMS_DECL_NOT_FOUND: %', p_decl_id USING ERRCODE = 'P0002';
  END IF;
  IF d.status = 'POSTED' THEN RETURN d.import_vat_je_id; END IF;
  IF d.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'CUSTOMS_DECL_NOT_DRAFT: declaration % is %', d.id, d.status USING ERRCODE = '23514';
  END IF;
  SELECT * INTO c FROM ledger.import_cases WHERE tenant_id = p_tenant_id AND id = d.import_case_id;
  IF ledger._r4b_is_closed(c.status) THEN
    RAISE EXCEPTION 'IMPORT_CASE_CLOSED: import case % is %', c.id, c.status USING ERRCODE = '23514';
  END IF;
  v_date := COALESCE(p_posting_date, d.declaration_date);
  IF v_date < d.declaration_date OR d.declaration_date < (v_date - INTERVAL '6 months')::date THEN
    RAISE EXCEPTION 'CUSTOMS_DECL_VAT_WINDOW_EXPIRED: declaration of % claimed on % is outside the 6-month window (PCN874 208)',
      d.declaration_date, v_date USING ERRCODE = '23514';
  END IF;
  SELECT count(*) AS n, COALESCE(sum(customs_value_agorot), 0) AS cv, COALESCE(sum(duty_agorot), 0) AS du,
         COALESCE(sum(purchase_tax_agorot), 0) AS pt, COALESCE(sum(vat_agorot), 0) AS va INTO s
    FROM ledger.customs_declaration_lines WHERE tenant_id = p_tenant_id AND customs_declaration_id = d.id;
  IF s.n = 0 THEN
    RAISE EXCEPTION 'CUSTOMS_DECL_NO_LINES: declaration % has no HS lines', d.id USING ERRCODE = '23514';
  END IF;
  IF s.n > 0 AND (s.cv <> d.customs_taxable_base_agorot OR s.du <> d.duty_agorot OR s.pt <> d.purchase_tax_agorot OR s.va <> d.import_vat_agorot) THEN
    RAISE EXCEPTION 'CUSTOMS_LINES_TOTAL_MISMATCH: lines (%,%,%,%) <> header (%,%,%,%)', s.cv, s.du, s.pt, s.va,
      d.customs_taxable_base_agorot, d.duty_agorot, d.purchase_tax_agorot, d.import_vat_agorot USING ERRCODE = '23514';
  END IF;

  IF d.import_vat_agorot > 0 THEN
    SELECT * INTO vr FROM ledger.vat_rules WHERE tenant_id = p_tenant_id AND id = d.import_vat_rule_id;
    IF vr.direction IS DISTINCT FROM 'INPUT' OR vr.pcn874_tx_type IS DISTINCT FROM 'R'
       OR d.declaration_date < vr.effective_from OR (vr.effective_to IS NOT NULL AND d.declaration_date > vr.effective_to) THEN
      RAISE EXCEPTION 'CUSTOMS_DECL_VAT_RULE_INVALID: import VAT needs an INPUT rule of PCN874 type R in force on %', d.declaration_date
        USING ERRCODE = '23514';
    END IF;
    v_ded := ledger.calc_reg18_deductible_vat(d.import_vat_agorot, vr.deductible_num, vr.deductible_den);
    v_nd  := d.import_vat_agorot - v_ded;
  END IF;
  IF d.declaration_kind = 'HOME_USE' THEN v_duty := d.duty_agorot; v_pt := d.purchase_tax_agorot; END IF;
  v_cap   := v_nd + v_duty + v_pt;
  v_total := v_ded + v_cap;

  IF v_total > 0 THEN
    IF v_ded > 0 THEN   -- first line: the R fact points at it (vat_line_no = 1)
      v_jl := v_jl || jsonb_build_array(jsonb_build_object('account_id',
                ledger._r3_role_account(p_tenant_id, CASE d.input_category WHEN 'EQUIPMENT' THEN 'VAT_INPUT_IMPORT_EQUIPMENT' ELSE 'VAT_INPUT_IMPORT_OTHER' END),
                'side', 'DEBIT', 'amount', v_ded, 'memo', 'מע"מ יבוא ' || d.declaration_no));
    END IF;
    IF v_cap > 0 THEN
      v_jl := v_jl || jsonb_build_array(jsonb_build_object('account_id', ledger._r3_role_account(p_tenant_id, 'LANDED_COST_ACCRUAL'),
                'side', 'DEBIT', 'amount', v_cap, 'memo', 'מכס/מס קנייה/מע"מ לא מותר'));
    END IF;
    IF d.settlement_mode = 'CUSTOMS_BROKER_AP' THEN
      v_jl := v_jl || jsonb_build_array(jsonb_build_object('account_id', ledger._r4b_broker_ap(p_tenant_id, d.broker_supplier_id),
                'side', 'CREDIT', 'amount', v_total, 'memo', 'עמיל מכס ' || d.declaration_no));
    ELSE
      v_jl := v_jl || jsonb_build_array(jsonb_build_object('account_id', ledger._r3_role_account(p_tenant_id, 'CUSTOMS_AUTHORITY_PAYABLE'),
                'side', 'CREDIT', 'amount', v_total, 'memo', 'רשות המכס ' || d.declaration_no));
    END IF;
    v_no := ledger.normalize_customs_decl(d.declaration_no);
    v_pl := jsonb_build_object('entry_mode', 'IMPORT_VAT_DECLARATION', 'posting_date', v_date,
              'description', left('הצהרת יבוא ' || d.declaration_no, 50), 'actor_user_id', p_actor,
              'doc_date', d.declaration_date, 'lines', v_jl);
    IF d.import_vat_agorot > 0 THEN
      v_pl := v_pl || jsonb_build_object('vat_facts', jsonb_build_array(jsonb_strip_nulls(jsonb_build_object(
                'pcn874_tx_type', 'R', 'vat_line_no', CASE WHEN v_ded > 0 THEN 1 END, 'vat_rule_id', vr.id, 'input_category', d.input_category,
                'counterparty_vat_id', '000000000', 'doc_date', d.declaration_date, 'tax_point_date', d.declaration_date,
                'doc_ref', v_no, 'base_agorot', d.customs_taxable_base_agorot, 'vat_total_agorot', d.import_vat_agorot,
                'vat_deductible_agorot', v_ded, 'vat_non_deductible_agorot', v_nd, 'rate_bps_snapshot', vr.statutory_rate_bps,
                'deductible_num_snapshot', vr.deductible_num, 'deductible_den_snapshot', vr.deductible_den,
                'customs_declaration_no', v_no))));
    END IF;
    v_je := ledger.post_entry_from_pack(p_tenant_id, v_pl, 'PACK_IMPORT_LANDED_COST', 'customs_declarations', 'CDECL:' || d.id::text);
  END IF;

  UPDATE ledger.customs_declarations
     SET status = 'POSTED', import_vat_je_id = v_je, posted_by = p_actor, posted_at = now(),
         approval_token_id = p_token, revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = d.id;

  -- the capitalisable parts become ACTUAL cost lines of the case (allocated at close)
  v_meth := CASE WHEN d.duty_agorot + d.purchase_tax_agorot > 0 THEN 'BY_TARIFF_DUTY' ELSE 'BY_FOB_VALUE' END;
  IF v_duty > 0 THEN
    INSERT INTO ledger.import_case_cost_lines (tenant_id, import_case_id, cost_category, cost_stage, allocation_method,
      customs_declaration_id, amount_ex_vat_agorot, notes, created_by)
    VALUES (p_tenant_id, d.import_case_id, 'CUSTOMS_DUTY', 'ACTUAL_INVOICED', 'BY_TARIFF_DUTY', d.id, v_duty, left('מכס ' || d.declaration_no, 100), p_actor);
  END IF;
  IF v_pt > 0 THEN
    INSERT INTO ledger.import_case_cost_lines (tenant_id, import_case_id, cost_category, cost_stage, allocation_method,
      customs_declaration_id, amount_ex_vat_agorot, notes, created_by)
    VALUES (p_tenant_id, d.import_case_id, 'PURCHASE_TAX', 'ACTUAL_INVOICED', 'BY_TARIFF_DUTY', d.id, v_pt, left('מס קנייה ' || d.declaration_no, 100), p_actor);
  END IF;
  IF v_nd > 0 THEN
    INSERT INTO ledger.import_case_cost_lines (tenant_id, import_case_id, cost_category, cost_stage, allocation_method,
      customs_declaration_id, amount_ex_vat_agorot, notes, created_by)
    VALUES (p_tenant_id, d.import_case_id, 'OTHER_CAPITALIZABLE', 'ACTUAL_INVOICED', v_meth, d.id, v_nd, left('מע"מ יבוא לא מותר ' || d.declaration_no, 100), p_actor);
  END IF;
  RETURN v_je;
END;
$$;

-- ---------------------------------------------------------------------------
-- F. post_import_vat_declaration()
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.post_import_vat_declaration(p_tenant_id UUID, p_declaration_id UUID, p_approval_token_id UUID,
  p_posting_date DATE DEFAULT NULL)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID := ledger._r3_actor(p_tenant_id);
  d       RECORD;
BEGIN
  SELECT id, import_case_id, declaration_date, broker_supplier_id, status, import_vat_je_id INTO d
    FROM ledger.customs_declarations WHERE tenant_id = p_tenant_id AND id = p_declaration_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'CUSTOMS_DECL_NOT_FOUND: %', p_declaration_id USING ERRCODE = 'P0002';
  END IF;
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_IMPORT_LANDED_COST',
    ARRAY[COALESCE(p_posting_date, d.declaration_date)], ledger._r4b_accounts(p_tenant_id, ARRAY[d.broker_supplier_id]));
  PERFORM 1 FROM ledger.import_cases WHERE tenant_id = p_tenant_id AND id = d.import_case_id FOR UPDATE;          -- rank 20
  SELECT status, import_vat_je_id INTO d.status, d.import_vat_je_id
    FROM ledger.customs_declarations WHERE tenant_id = p_tenant_id AND id = p_declaration_id FOR UPDATE;           -- rank 21
  IF d.status = 'POSTED' THEN
    RETURN d.import_vat_je_id;   -- replay: idempotent, no second token
  END IF;
  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'POST_IMPORT_VAT', p_declaration_id, v_actor);   -- rank 50
  RETURN ledger._r4b_post_import_vat(p_tenant_id, p_declaration_id, v_actor, p_approval_token_id, p_posting_date);
END;
$$;

-- ---------------------------------------------------------------------------
-- G. post_broker_import_settlement(): the broker's 700 + the declaration it settles.
--    DRAFT declaration -> link the 700 and post the import VAT (credit = the broker's AP).
--    POSTED declaration -> link the 700 to the case (BROKER_BILL) and return the existing JE.
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.post_broker_import_settlement(p_tenant_id UUID, p_declaration_id UUID, p_broker_document_id UUID,
  p_approval_token_id UUID, p_posting_date DATE DEFAULT NULL)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID := ledger._r3_actor(p_tenant_id);
  d       ledger.customs_declarations%ROWTYPE;
  v_doc   RECORD;
  v_je    UUID;
BEGIN
  SELECT * INTO d FROM ledger.customs_declarations WHERE tenant_id = p_tenant_id AND id = p_declaration_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'CUSTOMS_DECL_NOT_FOUND: %', p_declaration_id USING ERRCODE = 'P0002';
  END IF;
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_IMPORT_LANDED_COST',
    ARRAY[COALESCE(p_posting_date, d.declaration_date)], ledger._r4b_accounts(p_tenant_id, ARRAY[d.broker_supplier_id]));
  PERFORM 1 FROM ledger.import_cases WHERE tenant_id = p_tenant_id AND id = d.import_case_id FOR UPDATE;          -- rank 20
  SELECT * INTO d FROM ledger.customs_declarations WHERE tenant_id = p_tenant_id AND id = p_declaration_id FOR UPDATE;   -- rank 21
  IF d.settlement_mode <> 'CUSTOMS_BROKER_AP' THEN
    RAISE EXCEPTION 'IMPORT_BROKER_SETTLEMENT_MODE: declaration % is settled %', d.id, d.settlement_mode USING ERRCODE = '23514';
  END IF;
  SELECT doc_type, status, supplier_id INTO v_doc FROM ledger.documents
   WHERE tenant_id = p_tenant_id AND id = p_broker_document_id FOR SHARE;                                           -- rank 26
  IF NOT FOUND OR v_doc.doc_type <> '700' OR v_doc.status <> 'FINALIZED' OR v_doc.supplier_id IS DISTINCT FROM d.broker_supplier_id THEN
    RAISE EXCEPTION 'IMPORT_BROKER_DOC_INVALID: broker settlement needs the broker''s FINALIZED 700' USING ERRCODE = '23514';
  END IF;
  IF d.linked_broker_document_id IS NOT NULL AND d.linked_broker_document_id <> p_broker_document_id THEN
    RAISE EXCEPTION 'IMPORT_BROKER_DOC_MISMATCH: declaration % is settled by another broker document', d.id USING ERRCODE = '23514';
  END IF;
  IF d.status = 'DRAFT' THEN
    PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'POST_BROKER_IMPORT_SETTLEMENT', p_declaration_id, v_actor);
    UPDATE ledger.customs_declarations SET linked_broker_document_id = p_broker_document_id
     WHERE tenant_id = p_tenant_id AND id = d.id;
    v_je := ledger._r4b_post_import_vat(p_tenant_id, d.id, v_actor, NULL, p_posting_date);
  ELSIF d.status = 'POSTED' THEN
    v_je := d.import_vat_je_id;
  ELSE
    RAISE EXCEPTION 'CUSTOMS_DECL_NOT_DRAFT: declaration % is %', d.id, d.status USING ERRCODE = '23514';
  END IF;
  INSERT INTO ledger.import_case_documents (tenant_id, import_case_id, document_id, link_role, linked_by)
  VALUES (p_tenant_id, d.import_case_id, p_broker_document_id, 'BROKER_BILL', v_actor)
  ON CONFLICT DO NOTHING;
  RETURN v_je;
END;
$$;

-- ---------------------------------------------------------------------------
-- H. post_estimated_landed_cost(): every unposted ESTIMATED_ACCRUAL line of the case
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.post_estimated_landed_cost(p_tenant_id UUID, p_import_case_id UUID, p_approval_token_id UUID,
  p_posting_date DATE DEFAULT CURRENT_DATE)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID := ledger._r3_actor(p_tenant_id);
  c       ledger.import_cases%ROWTYPE;
  v_lines JSONB;
  v_ids   UUID[];
  v_res   JSONB;
BEGIN
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_IMPORT_LANDED_COST', ARRAY[p_posting_date], ledger._r4b_accounts(p_tenant_id, NULL));
  PERFORM ledger._r4b_lock_case_items(p_tenant_id, p_import_case_id);                                              -- 18, 19
  SELECT * INTO c FROM ledger.import_cases WHERE tenant_id = p_tenant_id AND id = p_import_case_id FOR UPDATE;     -- 20
  IF NOT FOUND THEN
    RAISE EXCEPTION 'IMPORT_CASE_NOT_FOUND: %', p_import_case_id USING ERRCODE = 'P0002';
  END IF;
  IF ledger._r4b_is_closed(c.status) THEN
    RAISE EXCEPTION 'IMPORT_CASE_CLOSED: import case % is %', c.id, c.status USING ERRCODE = '23514';
  END IF;
  PERFORM ledger._r4b_lock_case_layers(p_tenant_id, p_import_case_id);                                             -- 32
  SELECT array_agg(l.id ORDER BY l.id), jsonb_agg(jsonb_build_object('cost_line_id', l.id, 'amount', l.amount_ex_vat_agorot) ORDER BY l.id)
    INTO v_ids, v_lines
    FROM ledger.import_case_cost_lines l
   WHERE l.tenant_id = p_tenant_id AND l.import_case_id = p_import_case_id AND l.cost_stage = 'ESTIMATED_ACCRUAL' AND l.accrual_je_id IS NULL;
  IF v_ids IS NULL THEN
    RAISE EXCEPTION 'IMPORT_NO_ESTIMATES_TO_POST: case % has no unposted estimates', p_import_case_id USING ERRCODE = '23514';
  END IF;
  PERFORM 1 FROM ledger.import_case_cost_lines WHERE tenant_id = p_tenant_id AND id = ANY (v_ids) ORDER BY id FOR UPDATE;
  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'POST_ESTIMATED_LANDED_COST', p_import_case_id, v_actor);
  v_res := ledger._r4b_emit_landed_cost_adjustments(p_tenant_id, p_import_case_id, 'ESTIMATED', v_lines, p_posting_date, v_actor,
             'EST:' || v_ids[1]::text);
  UPDATE ledger.import_case_cost_lines SET accrual_je_id = (v_res->>'je_id')::uuid
   WHERE tenant_id = p_tenant_id AND id = ANY (v_ids);
  UPDATE ledger.import_cases SET estimated_landed_costs_agorot = estimated_landed_costs_agorot
           + (SELECT sum(amount_ex_vat_agorot) FROM ledger.import_case_cost_lines WHERE tenant_id = p_tenant_id AND id = ANY (v_ids)),
         revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_import_case_id;
  RETURN (v_res->>'je_id')::uuid;
END;
$$;

-- ---------------------------------------------------------------------------
-- I. release_from_bonded_warehouse(): BONDED -> REGULAR, duty capitalised once (here only)
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.release_from_bonded_warehouse(p_tenant_id UUID, p_release_id UUID, p_approval_token_id UUID)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor  UUID := ledger._r3_actor(p_tenant_id);
  r        ledger.bonded_warehouse_releases%ROWTYPE;
  d        ledger.customs_declarations%ROWTYPE;
  c        ledger.import_cases%ROWTYPE;
  ln       RECORD;
  v_items  UUID[];
  v_lots   UUID[];
  v_keys   JSONB;
  v_q      BIGINT[];
  v_dut    BIGINT[];
  v_pt     BIGINT[];
  v_oth    BIGINT[];
  v_ids    UUID[];
  v_open   JSONB := '{}'::jsonb;   -- layer -> [qty, value] still open
  v_oq     BIGINT;
  v_ov     BIGINT;
  v_tv     BIGINT;
  v_transf BIGINT := 0;
  v_adj    JSONB := '[]'::jsonb;
  v_jl     JSONB;
  v_je     UUID;
  v_cap    BIGINT;
  i        INTEGER;
BEGIN
  SELECT * INTO r FROM ledger.bonded_warehouse_releases WHERE tenant_id = p_tenant_id AND id = p_release_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'IMPORT_RELEASE_NOT_FOUND: %', p_release_id USING ERRCODE = 'P0002';
  END IF;
  IF r.status = 'RELEASED' THEN RETURN r.release_je_id; END IF;
  SELECT * INTO d FROM ledger.customs_declarations
   WHERE tenant_id = p_tenant_id AND bonded_release_id = p_release_id AND status <> 'CANCELLED';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'IMPORT_RELEASE_DECL_MISSING: release % has no EX_BOND_RELEASE declaration', p_release_id USING ERRCODE = '23514';
  END IF;
  SELECT array_agg(DISTINCT item_id), array_agg(DISTINCT lot_id) FILTER (WHERE lot_id IS NOT NULL) INTO v_items, v_lots
    FROM ledger.bonded_warehouse_release_lines WHERE tenant_id = p_tenant_id AND bonded_release_id = p_release_id;
  IF v_items IS NULL THEN
    RAISE EXCEPTION 'IMPORT_RELEASE_NO_LINES: release % has no lines', p_release_id USING ERRCODE = '23514';
  END IF;

  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_IMPORT_LANDED_COST', ARRAY[r.release_date, d.declaration_date],
    ledger._r4b_accounts(p_tenant_id, ARRAY[r.broker_supplier_id, d.broker_supplier_id]));
  PERFORM ledger.r4_lock_inventory_pools(p_tenant_id, v_items || v_items,
    array_fill('NON_BONDED'::text, ARRAY[array_length(v_items, 1)]) || array_fill('BONDED'::text, ARRAY[array_length(v_items, 1)]));   -- 18
  PERFORM ledger.r4_lock_inventory_master(p_tenant_id, v_items, ARRAY[r.from_warehouse_id, r.to_warehouse_id], NULL, v_lots);          -- 19
  SELECT * INTO c FROM ledger.import_cases WHERE tenant_id = p_tenant_id AND id = r.import_case_id FOR UPDATE;                          -- 20
  IF ledger._r4b_is_closed(c.status) THEN
    RAISE EXCEPTION 'IMPORT_CASE_CLOSED: import case % is %', c.id, c.status USING ERRCODE = '23514';
  END IF;
  IF c.status NOT IN ('BONDED_STORED','CLEARED_PROVISIONAL') THEN
    RAISE EXCEPTION 'IMPORT_CASE_NOT_BONDED: case % is % (needs BONDED_STORED)', c.id, c.status USING ERRCODE = '23514';
  END IF;
  SELECT * INTO d FROM ledger.customs_declarations WHERE tenant_id = p_tenant_id AND id = d.id FOR UPDATE;                               -- 21
  SELECT * INTO r FROM ledger.bonded_warehouse_releases WHERE tenant_id = p_tenant_id AND id = p_release_id FOR UPDATE;                  -- 22
  IF r.status = 'RELEASED' THEN RETURN r.release_je_id; END IF;
  IF r.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'IMPORT_RELEASE_NOT_DRAFT: release % is %', r.id, r.status USING ERRCODE = '23514';
  END IF;
  IF d.duty_agorot <> r.duty_paid_agorot OR d.purchase_tax_agorot <> r.purchase_tax_paid_agorot THEN
    RAISE EXCEPTION 'IMPORT_RELEASE_DECL_MISMATCH: release duty/purchase tax (%/%) <> ex-bond declaration (%/%)',
      r.duty_paid_agorot, r.purchase_tax_paid_agorot, d.duty_agorot, d.purchase_tax_agorot USING ERRCODE = '23514';
  END IF;
  SELECT array_agg(id ORDER BY line_no), array_agg(released_qty_scaled4 ORDER BY line_no),
         array_agg(allocated_duty_agorot ORDER BY line_no), array_agg(allocated_purchase_tax_agorot ORDER BY line_no),
         array_agg(allocated_other_release_costs_agorot ORDER BY line_no),
         jsonb_agg(DISTINCT jsonb_build_object('item_id', item_id, 'warehouse_id', r.from_warehouse_id, 'lot_id', lot_id))
           || jsonb_agg(DISTINCT jsonb_build_object('item_id', item_id, 'warehouse_id', r.to_warehouse_id, 'lot_id', lot_id))
    INTO v_ids, v_q, v_dut, v_pt, v_oth, v_keys
    FROM (SELECT * FROM ledger.bonded_warehouse_release_lines
           WHERE tenant_id = p_tenant_id AND bonded_release_id = r.id ORDER BY line_no FOR UPDATE) l;
  PERFORM ledger.r4_lock_stock_balances(p_tenant_id, v_keys);                                                                           -- 30
  PERFORM 1 FROM ledger.inventory_cost_layers WHERE tenant_id = p_tenant_id
     AND id IN (SELECT source_cost_layer_id FROM ledger.bonded_warehouse_release_lines WHERE tenant_id = p_tenant_id AND bonded_release_id = r.id)
   ORDER BY id FOR SHARE;                                                                                                                -- 32

  -- duty / purchase tax / other: given per line (must add up) or split here by released qty
  IF (SELECT sum(x) FROM unnest(v_dut) x) = 0 AND (SELECT sum(x) FROM unnest(v_pt) x) = 0 AND (SELECT sum(x) FROM unnest(v_oth) x) = 0 THEN
    v_dut := ledger._r4b_lr_split(r.duty_paid_agorot, v_q::numeric[]);
    v_pt  := ledger._r4b_lr_split(r.purchase_tax_paid_agorot, v_q::numeric[]);
    v_oth := ledger._r4b_lr_split(r.other_release_costs_agorot, v_q::numeric[]);
    FOR i IN 1..array_length(v_ids, 1) LOOP
      UPDATE ledger.bonded_warehouse_release_lines
         SET allocated_duty_agorot = v_dut[i], allocated_purchase_tax_agorot = v_pt[i], allocated_other_release_costs_agorot = v_oth[i]
       WHERE tenant_id = p_tenant_id AND id = v_ids[i];
    END LOOP;
  ELSIF (SELECT sum(x) FROM unnest(v_dut) x) <> r.duty_paid_agorot OR (SELECT sum(x) FROM unnest(v_pt) x) <> r.purchase_tax_paid_agorot
     OR (SELECT sum(x) FROM unnest(v_oth) x) <> r.other_release_costs_agorot THEN
    RAISE EXCEPTION 'IMPORT_RELEASE_ALLOC_MISMATCH: line allocations do not add up to the release header' USING ERRCODE = '23514';
  END IF;

  i := 0;
  FOR ln IN SELECT l.*, cl.import_case_id AS layer_case, cl.item_id AS layer_item
              FROM ledger.bonded_warehouse_release_lines l
              LEFT JOIN ledger.inventory_cost_layers cl ON cl.tenant_id = l.tenant_id AND cl.id = l.source_cost_layer_id
             WHERE l.tenant_id = p_tenant_id AND l.bonded_release_id = r.id ORDER BY l.line_no
  LOOP
    i := i + 1;
    IF ln.source_cost_layer_id IS NULL THEN
      RAISE EXCEPTION 'IMPORT_RELEASE_SOURCE_LAYER_REQUIRED: release line % names no bonded cost layer', ln.line_no USING ERRCODE = '23514';
    END IF;
    IF ln.layer_case IS DISTINCT FROM r.import_case_id THEN
      RAISE EXCEPTION 'IMPORT_RELEASE_LAYER_NOT_IN_CASE: layer % is not stock of case %', ln.source_cost_layer_id, r.import_case_id
        USING ERRCODE = '23514';
    END IF;
    IF v_open ? ln.source_cost_layer_id::text THEN
      v_oq := (v_open->ln.source_cost_layer_id::text->>0)::bigint; v_ov := (v_open->ln.source_cost_layer_id::text->>1)::bigint;
    ELSE
      SELECT o.qty, o.val INTO v_oq, v_ov FROM ledger._r4b_layer_open(p_tenant_id, ln.source_cost_layer_id) o;
    END IF;
    IF ln.released_qty_scaled4 > v_oq THEN
      RAISE EXCEPTION 'IMPORT_RELEASE_QTY_EXCEEDS_LAYER: line % releases % but layer % holds %', ln.line_no, ln.released_qty_scaled4,
        ln.source_cost_layer_id, v_oq USING ERRCODE = '23514';
    END IF;
    v_tv := CASE WHEN ln.released_qty_scaled4 = v_oq THEN v_ov
                 ELSE ledger.round_half_up_div(v_ov::numeric * ln.released_qty_scaled4, v_oq)::bigint END;
    v_open := v_open || jsonb_build_object(ln.source_cost_layer_id::text, jsonb_build_array(v_oq - ln.released_qty_scaled4, v_ov - v_tv));
    v_transf := v_transf + v_tv;
    v_adj := v_adj || jsonb_build_array(jsonb_build_object('kind', 'BONDED_RELEASE', 'bonded_release_id', r.id,
               'bonded_release_line_id', ln.id, 'source_cost_layer_id', ln.source_cost_layer_id, 'item_id', ln.item_id,
               'lot_id', ln.lot_id, 'from_warehouse_id', r.from_warehouse_id, 'to_warehouse_id', r.to_warehouse_id,
               'qty_scaled4', ln.released_qty_scaled4, 'transferred_value_agorot', v_tv,
               'capitalized_agorot', v_dut[i] + v_pt[i] + v_oth[i]));
  END LOOP;

  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'RELEASE_BONDED_WAREHOUSE', p_release_id, v_actor);           -- 50
  IF d.status = 'DRAFT' THEN
    PERFORM ledger._r4b_post_import_vat(p_tenant_id, d.id, v_actor, NULL, NULL);    -- the ex-bond VAT, once
  END IF;

  v_cap := r.duty_paid_agorot + r.purchase_tax_paid_agorot + r.other_release_costs_agorot;
  v_jl := jsonb_build_array(
    jsonb_build_object('account_id', ledger._r3_role_account(p_tenant_id, 'INVENTORY_NON_BONDED'), 'side', 'DEBIT',
                       'amount', v_transf + v_cap, 'memo', 'שחרור מפיקוח ' || r.release_no));
  IF v_transf > 0 THEN
    v_jl := v_jl || jsonb_build_array(jsonb_build_object('account_id', ledger._r3_role_account(p_tenant_id, 'INVENTORY_BONDED'),
              'side', 'CREDIT', 'amount', v_transf, 'memo', 'מלאי במחסן ערובה'));
  END IF;
  IF r.duty_settlement_mode = 'CUSTOMS_BROKER_AP' THEN
    IF v_cap > 0 THEN
      v_jl := v_jl || jsonb_build_array(jsonb_build_object('account_id', ledger._r4b_broker_ap(p_tenant_id, r.broker_supplier_id),
                'side', 'CREDIT', 'amount', v_cap, 'memo', 'עמיל מכס ' || r.release_no));
    END IF;
  ELSE
    IF v_cap > 0 THEN
      v_jl := v_jl || jsonb_build_array(jsonb_build_object('account_id', ledger._r3_role_account(p_tenant_id, 'CUSTOMS_AUTHORITY_PAYABLE'),
                'side', 'CREDIT', 'amount', v_cap, 'memo', 'רשות המכס ' || r.release_no));
    END IF;
  END IF;
  IF v_transf + v_cap > 0 THEN
    v_je := ledger.post_entry_from_pack(p_tenant_id, jsonb_build_object('entry_mode', 'BONDED_RELEASE', 'posting_date', r.release_date,
              'description', left('שחרור מפיקוח ' || r.release_no, 50), 'actor_user_id', v_actor, 'lines', v_jl),
            'PACK_IMPORT_LANDED_COST', 'bonded_warehouse_releases', 'BREL:' || r.id::text);
  END IF;
  PERFORM ledger.r4_apply_stock_cost_adjustment(p_tenant_id, jsonb_build_object('batch_ref', 'BREL:' || r.id::text,
    'import_case_id', r.import_case_id, 'je_id', v_je, 'effective_date', r.release_date, 'actor_user_id', v_actor, 'adjustments', v_adj));
  UPDATE ledger.bonded_warehouse_releases
     SET status = 'RELEASED', release_je_id = v_je, approval_token_id = p_approval_token_id,
         released_by = v_actor, released_at = now(), revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = r.id;
  RETURN v_je;
END;
$$;

-- ---------------------------------------------------------------------------
-- J. close_import_case_landed_cost(): FINAL_TRUEUP = actual - estimated, recursive, floored
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.close_import_case_landed_cost(p_tenant_id UUID, p_import_case_id UUID, p_approval_token_id UUID,
  p_posting_date DATE DEFAULT CURRENT_DATE)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID := ledger._r3_actor(p_tenant_id);
  c       ledger.import_cases%ROWTYPE;
  v_lines JSONB;
  v_est   BIGINT;
  v_act   BIGINT;
  v_res   JSONB;
  v_je    UUID;
BEGIN
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_IMPORT_LANDED_COST', ARRAY[p_posting_date], ledger._r4b_accounts(p_tenant_id, NULL));
  PERFORM ledger._r4b_lock_case_items(p_tenant_id, p_import_case_id);                                              -- 18, 19
  SELECT * INTO c FROM ledger.import_cases WHERE tenant_id = p_tenant_id AND id = p_import_case_id FOR UPDATE;     -- 20
  IF NOT FOUND THEN
    RAISE EXCEPTION 'IMPORT_CASE_NOT_FOUND: %', p_import_case_id USING ERRCODE = 'P0002';
  END IF;
  IF ledger._r4b_is_closed(c.status) THEN
    RAISE EXCEPTION 'IMPORT_CASE_CLOSED: import case % is already %', c.id, c.status USING ERRCODE = '23514';
  END IF;
  IF c.status NOT IN ('CLEARED_PROVISIONAL','BONDED_STORED') THEN
    RAISE EXCEPTION 'IMPORT_CASE_NOT_CLOSABLE: case % is %', c.id, c.status USING ERRCODE = '23514';
  END IF;
  PERFORM 1 FROM ledger.customs_declarations WHERE tenant_id = p_tenant_id AND import_case_id = c.id ORDER BY id FOR SHARE;   -- 21
  IF EXISTS (SELECT 1 FROM ledger.customs_declarations WHERE tenant_id = p_tenant_id AND import_case_id = c.id AND status = 'DRAFT') THEN
    RAISE EXCEPTION 'IMPORT_CASE_DECL_DRAFT: case % has unposted customs declarations', c.id USING ERRCODE = '23514';
  END IF;
  PERFORM 1 FROM ledger.bonded_warehouse_releases WHERE tenant_id = p_tenant_id AND import_case_id = c.id ORDER BY id FOR SHARE; -- 22
  IF EXISTS (SELECT 1 FROM ledger.bonded_warehouse_releases WHERE tenant_id = p_tenant_id AND import_case_id = c.id AND status = 'DRAFT') THEN
    RAISE EXCEPTION 'IMPORT_CASE_RELEASE_DRAFT: case % has unreleased bonded releases', c.id USING ERRCODE = '23514';
  END IF;
  PERFORM ledger._r4b_lock_case_layers(p_tenant_id, c.id);                                                         -- 32
  PERFORM 1 FROM ledger.import_case_cost_lines WHERE tenant_id = p_tenant_id AND import_case_id = c.id ORDER BY id FOR UPDATE;
  IF EXISTS (SELECT 1 FROM ledger.import_case_cost_lines WHERE tenant_id = p_tenant_id AND import_case_id = c.id
                AND cost_stage = 'ESTIMATED_ACCRUAL' AND accrual_je_id IS NULL) THEN
    RAISE EXCEPTION 'IMPORT_CASE_ESTIMATES_UNPOSTED: post the estimates of case % first', c.id USING ERRCODE = '23514';
  END IF;
  SELECT COALESCE(sum(amount_ex_vat_agorot) FILTER (WHERE cost_stage = 'ESTIMATED_ACCRUAL'), 0),
         COALESCE(sum(amount_ex_vat_agorot) FILTER (WHERE cost_stage = 'ACTUAL_INVOICED'), 0),
         jsonb_agg(jsonb_build_object('cost_line_id', id,
                     'amount', CASE cost_stage WHEN 'ESTIMATED_ACCRUAL' THEN -amount_ex_vat_agorot ELSE amount_ex_vat_agorot END)
                   ORDER BY id) FILTER (WHERE cost_stage IN ('ESTIMATED_ACCRUAL','ACTUAL_INVOICED'))
    INTO v_est, v_act, v_lines
    FROM ledger.import_case_cost_lines WHERE tenant_id = p_tenant_id AND import_case_id = c.id;
  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'CLOSE_IMPORT_CASE', c.id, v_actor);           -- 50
  IF v_lines IS NOT NULL THEN
    v_res := ledger._r4b_emit_landed_cost_adjustments(p_tenant_id, c.id, 'FINAL_TRUEUP', v_lines, p_posting_date, v_actor,
               'CLOSE:' || c.id::text);
    v_je := (v_res->>'je_id')::uuid;
  END IF;
  UPDATE ledger.import_cases
     SET status = 'CLOSED_FINAL', estimated_landed_costs_agorot = GREATEST(v_est, 0), actual_landed_costs_agorot = GREATEST(v_act, 0),
         landed_cost_trueup_je_id = v_je, closed_by = v_actor, closed_at = now(), approval_token_id = p_approval_token_id,
         revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = c.id;
  RETURN v_je;
END;
$$;

-- ---------------------------------------------------------------------------
-- K. post_supplementary_import_cost(): a late cost on a CLOSED case (the "reopen" path)
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.post_supplementary_import_cost(p_tenant_id UUID, p_cost_line_id UUID, p_approval_token_id UUID,
  p_posting_date DATE DEFAULT CURRENT_DATE)
RETURNS UUID LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID := ledger._r3_actor(p_tenant_id);
  l       ledger.import_case_cost_lines%ROWTYPE;
  c       ledger.import_cases%ROWTYPE;
  v_res   JSONB;
BEGIN
  SELECT * INTO l FROM ledger.import_case_cost_lines WHERE tenant_id = p_tenant_id AND id = p_cost_line_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'IMPORT_COST_LINE_NOT_FOUND: %', p_cost_line_id USING ERRCODE = 'P0002';
  END IF;
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_IMPORT_LANDED_COST', ARRAY[p_posting_date], ledger._r4b_accounts(p_tenant_id, NULL));
  PERFORM ledger._r4b_lock_case_items(p_tenant_id, l.import_case_id);
  SELECT * INTO c FROM ledger.import_cases WHERE tenant_id = p_tenant_id AND id = l.import_case_id FOR UPDATE;
  IF c.status NOT IN ('CLOSED_FINAL','CLOSED_SUPPLEMENTED') THEN
    RAISE EXCEPTION 'IMPORT_COST_SUPPLEMENTARY_NEEDS_CLOSED_CASE: case % is %', c.id, c.status USING ERRCODE = '23514';
  END IF;
  PERFORM ledger._r4b_lock_case_layers(p_tenant_id, c.id);
  SELECT * INTO l FROM ledger.import_case_cost_lines WHERE tenant_id = p_tenant_id AND id = p_cost_line_id FOR UPDATE;
  IF l.cost_stage <> 'SUPPLEMENTARY_ACTUAL' THEN
    RAISE EXCEPTION 'IMPORT_COST_NOT_SUPPLEMENTARY: cost line % is %', l.id, l.cost_stage USING ERRCODE = '23514';
  END IF;
  IF l.accrual_je_id IS NOT NULL THEN
    RETURN l.accrual_je_id;
  END IF;
  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'POST_SUPPLEMENTARY_IMPORT_COST', l.id, v_actor);
  v_res := ledger._r4b_emit_landed_cost_adjustments(p_tenant_id, c.id, 'SUPPLEMENTARY',
             jsonb_build_array(jsonb_build_object('cost_line_id', l.id, 'amount', l.amount_ex_vat_agorot)), p_posting_date, v_actor,
             'SUPP:' || l.id::text);
  UPDATE ledger.import_case_cost_lines SET accrual_je_id = (v_res->>'je_id')::uuid, supplementary_approval_token_id = p_approval_token_id
   WHERE tenant_id = p_tenant_id AND id = l.id;
  UPDATE ledger.import_cases SET status = 'CLOSED_SUPPLEMENTED',
         actual_landed_costs_agorot = GREATEST(actual_landed_costs_agorot + l.amount_ex_vat_agorot, 0), revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = c.id;
  RETURN (v_res->>'je_id')::uuid;
END;
$$;

-- ---------------------------------------------------------------------------
-- L. calc_customs_duty(): tariff (+ FTA preference in force) -> duty and purchase tax, to the agora.
--    duty = round_half_up(value * duty_bps / 10000) + round_half_up(specific_per_unit * qty_scaled4 / 10000)
--    purchase tax = round_half_up((value + duty) * purchase_tax_bps / 10000)
--    trade_agreement <> 'NONE' with no FTA row in force on the date -> the general rate (no silent preference).
-- ---------------------------------------------------------------------------
CREATE FUNCTION ledger.calc_customs_duty(p_tenant_id UUID, p_hs_code TEXT, p_trade_agreement TEXT, p_on_date DATE,
  p_customs_value_agorot BIGINT, p_qty_scaled4 BIGINT,
  OUT duty_agorot BIGINT, OUT purchase_tax_agorot BIGINT, OUT applied_rate_source TEXT)
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE t ledger.customs_tariffs%ROWTYPE; f ledger.customs_tariff_fta_rates%ROWTYPE; v_bps INTEGER; v_spec BIGINT;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  SELECT * INTO t FROM ledger.customs_tariffs WHERE tenant_id = p_tenant_id AND hs_code = p_hs_code AND is_active;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'CUSTOMS_TARIFF_MISSING: no active tariff for HS %', p_hs_code USING ERRCODE = 'P0002';
  END IF;
  v_bps := t.general_duty_bps; v_spec := t.specific_duty_agorot_per_unit; applied_rate_source := 'GENERAL';
  IF COALESCE(p_trade_agreement, 'NONE') <> 'NONE' THEN
    SELECT * INTO f FROM ledger.customs_tariff_fta_rates
     WHERE tenant_id = p_tenant_id AND customs_tariff_id = t.id AND trade_agreement = p_trade_agreement
       AND p_on_date >= effective_from AND (effective_to IS NULL OR p_on_date <= effective_to);
    IF FOUND THEN
      v_bps := f.duty_bps; v_spec := f.specific_duty_agorot_per_unit; applied_rate_source := p_trade_agreement;
    END IF;
  END IF;
  duty_agorot := ledger.round_half_up_div(p_customs_value_agorot::numeric * v_bps, 10000)::bigint
               + ledger.round_half_up_div(v_spec::numeric * p_qty_scaled4, 10000)::bigint;
  purchase_tax_agorot := ledger.round_half_up_div((p_customs_value_agorot + duty_agorot)::numeric * t.purchase_tax_bps, 10000)::bigint;
END;
$$;

RESET ROLE;
