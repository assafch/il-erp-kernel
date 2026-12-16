-- ============================================================================
-- 0731 — BH-66 sweep: ledger._r4b_cost_line_checks checks the tenant of the cost line before it reads anything.
--
-- Defect. _r4b_cost_line_checks (0052) is SECURITY DEFINER (il_erp_guard, which bypasses RLS) and EXECUTE for
-- il_erp_tier2_draft, il_erp_tier2_issue and il_erp_tier3_post (0053: the INVOKER trigger tg_r4b_cost_lines_guard calls
-- it as the writer). Its only tenant check was r3_require_tenant inside _r3_role_account. That call runs only when the
-- row has a supplier line, and only after the body has read the import case, the customs declaration and the journal
-- facts of p_new.tenant_id. A request role could call the function directly with a forged row of another tenant (no
-- re-point needed). The error text then told the status of that tenant's import case, its declaration numbers and its
-- duty caps. The BH-66 sweep (every gateway-reachable definer function that reaches a tenant helper) found it: with a
-- forged row it returned without a refusal in both attack shapes.
-- Rule: CLAUDE.md tenant isolation and zero-trust boundary; 0015 header (every SECURITY DEFINER business function calls
-- ledger.r3_require_tenant() first); 0640; 0691.
-- Fix: the first statement is PERFORM ledger.r3_require_tenant(p_new.tenant_id) (0730 rule: the context tenant on the
-- gateway login). Nothing else changes. The trigger path keeps working: a writer inside a request writes only its own
-- tenant's rows (RLS WITH CHECK), the posting RPCs run inside the caller's request, and the admin and Ring harness
-- writers set app.tenant_id.
-- Kept: signature, owner il_erp_guard, SECURITY DEFINER, VOLATILE, search_path and grants (CREATE OR REPLACE; started
-- from pg_get_functiondef() on a DB with all migrations through 0720).
-- tests/bughunt/bh-66-67-73-helpers-vendor-book.test.ts
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE OR REPLACE FUNCTION ledger._r4b_cost_line_checks(p_new ledger.import_case_cost_lines, p_is_guard boolean)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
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
  PERFORM ledger.r3_require_tenant(p_new.tenant_id);   -- 0731 (BH-66 sweep): the tenant first, before any read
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
$function$;
