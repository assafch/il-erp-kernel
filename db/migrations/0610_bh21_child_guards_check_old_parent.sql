-- ============================================================================
-- 0610 — BH-21: a child row of a FINALIZED document or a POSTED journal entry cannot move to a draft parent.
--
-- Defect: on UPDATE the draft-only child guards read the parent from NEW only. An UPDATE that changes the parent key
-- (UPDATE ledger.document_payments SET document_id = <draft> WHERE document_id = <finalized>) passed the guard, because
-- the NEW parent is a draft. The FINALIZED / POSTED parent lost its payments, line dimensions, links, lines or VAT facts
-- and kept its status. In-place UPDATE and DELETE were refused correctly.
-- Rule: CLAUDE.md Immutability (Appendix E): permanent records are append-only. C-01, C-02; C-10 reads the payments.
--
-- Fix: on UPDATE, when the parent key or the tenant changes, the guard also reads the OLD parent and refuses when it is
-- not a draft. Both parents must be drafts.
--   1. ledger.tg_doc_child_draft_only() (bound by 0008 to document_lines, document_line_dimensions, document_payments
--      and document_line_links): the OLD parent is OLD.document_id / OLD.target_doc_id / the document of
--      OLD.document_line_id, under OLD.tenant_id. The il_erp_guard exemption (INSERT / UPDATE by the kernel's own
--      SECURITY DEFINER writers, e.g. the finalize path) is unchanged and applies to both parents.
--   2. ledger.tg_journal_line_dims_guard() (journal_line_dimensions): the OLD parent is the entry of OLD.journal_line_id.
--   3. journal_vat_facts has the same pattern in ledger.tg_journal_vat_facts_guard(), which this lane does not own.
--      A NEW trigger, trg_bh21_journal_vat_facts_old_parent (BEFORE UPDATE OF journal_entry_id, tenant_id), refuses a
--      move off a non-DRAFT journal entry. No kernel writer moves a VAT fact to another entry.
--   journal_lines already refuses every change of journal_entry_id / tenant_id (tg_journal_lines_guard): unchanged.
-- Draft editing (both parents drafts), the import paths (INSERT) and the finalize path (il_erp_guard) are unchanged.
-- Every CREATE OR REPLACE starts from pg_get_functiondef on a freshly migrated DB (0551 state); owner, grants,
-- SECURITY INVOKER and search_path stay.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE OR REPLACE FUNCTION ledger.tg_doc_child_draft_only()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v_tid        UUID;
  v_doc_id     UUID;
  v_status     TEXT;
  v_currency   CHAR(3);
  v_old_doc_id UUID;
  v_old_status TEXT;
BEGIN
  v_tid := CASE WHEN TG_OP = 'DELETE' THEN OLD.tenant_id ELSE NEW.tenant_id END;
  IF TG_TABLE_NAME = 'document_line_links' THEN
    v_doc_id := CASE WHEN TG_OP = 'DELETE' THEN OLD.target_doc_id ELSE NEW.target_doc_id END;
  ELSIF TG_TABLE_NAME = 'document_line_dimensions' THEN
    SELECT dl.document_id INTO v_doc_id
      FROM ledger.document_lines dl
     WHERE dl.tenant_id = v_tid
       AND dl.id = (CASE WHEN TG_OP = 'DELETE' THEN OLD.document_line_id ELSE NEW.document_line_id END);
  ELSE
    v_doc_id := CASE WHEN TG_OP = 'DELETE' THEN OLD.document_id ELSE NEW.document_id END;
  END IF;

  SELECT status, currency_code INTO v_status, v_currency
    FROM ledger.documents
   WHERE tenant_id = v_tid AND id = v_doc_id
   FOR SHARE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Parent document % not found', v_doc_id USING ERRCODE = '23503';
  END IF;

  IF v_status <> 'DRAFT' AND NOT (current_user = 'il_erp_guard' AND TG_OP IN ('INSERT', 'UPDATE')) THEN
    RAISE EXCEPTION '% cannot be % on % document %', TG_TABLE_NAME, TG_OP, v_status, v_doc_id
      USING ERRCODE = '42501';
  END IF;

  -- 0610 (BH-21): an UPDATE that changes the parent key or the tenant also needs a DRAFT OLD parent. Otherwise the row
  -- leaves a FINALIZED document (payments, lines, dimensions, links) while the guard sees only the draft NEW parent.
  IF TG_OP = 'UPDATE' THEN
    IF TG_TABLE_NAME = 'document_line_links' THEN
      IF NEW.target_doc_id IS DISTINCT FROM OLD.target_doc_id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
        v_old_doc_id := OLD.target_doc_id;
      END IF;
    ELSIF TG_TABLE_NAME = 'document_line_dimensions' THEN
      IF NEW.document_line_id IS DISTINCT FROM OLD.document_line_id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
        SELECT dl.document_id INTO v_old_doc_id
          FROM ledger.document_lines dl
         WHERE dl.tenant_id = OLD.tenant_id AND dl.id = OLD.document_line_id;
      END IF;
    ELSE
      IF NEW.document_id IS DISTINCT FROM OLD.document_id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
        v_old_doc_id := OLD.document_id;
      END IF;
    END IF;
    IF v_old_doc_id IS NOT NULL THEN
      SELECT status INTO v_old_status
        FROM ledger.documents
       WHERE tenant_id = OLD.tenant_id AND id = v_old_doc_id
       FOR SHARE;
      IF COALESCE(v_old_status, '') <> 'DRAFT' AND current_user <> 'il_erp_guard' THEN
        RAISE EXCEPTION '% cannot be moved off % document %', TG_TABLE_NAME, COALESCE(v_old_status, 'UNKNOWN'), v_old_doc_id
          USING ERRCODE = '42501';
      END IF;
    END IF;
  END IF;

  -- Enforce non-ILS document_lines carry line_total_fx_minor (v1.2)
  IF TG_TABLE_NAME = 'document_lines' AND TG_OP IN ('INSERT', 'UPDATE') AND v_currency <> 'ILS' AND current_user <> 'il_erp_guard' THEN
    IF NEW.line_total_fx_minor IS NULL THEN
      RAISE EXCEPTION 'Foreign currency document (%) requires document_lines.line_total_fx_minor NOT NULL', v_currency
        USING ERRCODE = '23514';
    END IF;
  END IF;

  -- Enforce live document_payments check requirements (REG-14: mandatory non-empty payee_name + payee_name_specified=true!)
  IF TG_TABLE_NAME = 'document_payments' AND TG_OP IN ('INSERT', 'UPDATE') AND current_user <> 'il_erp_guard' THEN
    IF NEW.payment_method = '2' THEN
      IF NEW.check_id IS NULL OR NEW.bank_code IS NULL OR NEW.bank_branch IS NULL
         OR NEW.bank_account_norm IS NULL OR NEW.check_no_norm IS NULL
         OR NEW.due_date IS NULL OR NEW.is_non_negotiable_check IS NULL
         OR COALESCE(NEW.payee_name_specified, false) = false
         OR NEW.payee_name IS NULL OR length(btrim(NEW.payee_name)) < 2 THEN
        RAISE EXCEPTION 'CASH_LAW_OPEN_CHECK_FORBIDDEN: Check payment requires check_id, bank details, due_date, non-negotiable flag, payee_name_specified=true, and non-empty payee_name (>=2 chars)'
          USING ERRCODE = '23514';
      END IF;
    END IF;
  END IF;

  RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.tg_journal_line_dims_guard()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v_tid        UUID;
  v_jl_id      UUID;
  v_status     TEXT;
  v_old_status TEXT;
BEGIN
  v_tid   := CASE WHEN TG_OP = 'DELETE' THEN OLD.tenant_id       ELSE NEW.tenant_id       END;
  v_jl_id := CASE WHEN TG_OP = 'DELETE' THEN OLD.journal_line_id ELSE NEW.journal_line_id END;

  SELECT je.status INTO v_status
    FROM ledger.journal_lines jl
    JOIN ledger.journal_entries je
      ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
   WHERE jl.tenant_id = v_tid AND jl.id = v_jl_id
   FOR SHARE OF je;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Parent journal_line % not found', v_jl_id
      USING ERRCODE = '23503';
  END IF;

  IF v_status <> 'DRAFT' THEN
    RAISE EXCEPTION 'journal_line_dimensions cannot be % on POSTED journal_entry', TG_OP
      USING ERRCODE = '42501';
  END IF;

  -- 0610 (BH-21): a move to another journal line (or tenant) also needs a DRAFT entry behind the OLD line
  IF TG_OP = 'UPDATE' AND (NEW.journal_line_id IS DISTINCT FROM OLD.journal_line_id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id) THEN
    SELECT je.status INTO v_old_status
      FROM ledger.journal_lines jl
      JOIN ledger.journal_entries je
        ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
     WHERE jl.tenant_id = OLD.tenant_id AND jl.id = OLD.journal_line_id
     FOR SHARE OF je;
    IF COALESCE(v_old_status, '') <> 'DRAFT' THEN
      RAISE EXCEPTION 'journal_line_dimensions cannot be moved off a % journal_entry', COALESCE(v_old_status, 'UNKNOWN')
        USING ERRCODE = '42501';
    END IF;
  END IF;

  RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
END;
$function$;

-- journal_vat_facts: a new trigger beside tg_journal_vat_facts_guard (not owned here, unchanged)
CREATE FUNCTION ledger.tg_bh21_journal_vat_facts_old_parent()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v_old_status TEXT;
BEGIN
  IF NEW.journal_entry_id IS DISTINCT FROM OLD.journal_entry_id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
    SELECT status INTO v_old_status
      FROM ledger.journal_entries
     WHERE tenant_id = OLD.tenant_id AND id = OLD.journal_entry_id
     FOR SHARE;
    IF COALESCE(v_old_status, '') <> 'DRAFT' THEN
      RAISE EXCEPTION 'journal_vat_facts cannot be moved off a % journal_entry %', COALESCE(v_old_status, 'UNKNOWN'), OLD.journal_entry_id
        USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN NEW;
END;
$function$;
ALTER FUNCTION ledger.tg_bh21_journal_vat_facts_old_parent() OWNER TO il_erp_owner;
REVOKE ALL ON FUNCTION ledger.tg_bh21_journal_vat_facts_old_parent() FROM PUBLIC;

CREATE TRIGGER trg_bh21_journal_vat_facts_old_parent
  BEFORE UPDATE OF journal_entry_id, tenant_id ON ledger.journal_vat_facts
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_bh21_journal_vat_facts_old_parent();
