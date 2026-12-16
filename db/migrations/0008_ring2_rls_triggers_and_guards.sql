-- ============================================================================
-- il-erp-kernel | Ring 2: Documents, SHAAM v2, e-Sign, Checks, 856 & AP Inbox
-- Migration 0008: FORCE RLS, Un-Spoofable Immutability Triggers,
--                 il_erp_guard SECURITY DEFINER Functions, and Role Grant Matrix
-- Canonical Lock Order: 00-skeleton-design.md §4
--   1.tenants -> 2.users -> 4.fiscal_periods -> 5.gl_accounts -> 11.customers
--   -> 13.suppliers -> 24.ap_inbox_invoices -> 25.document_series -> 26.documents
--   -> 27.document_lines -> 28.checks -> 29.form102_filings -> 37.shaam_emergency_numbers
--   -> 50.approval_tokens -> 51.journal_entries -> 52.journal_lines -> 53.sequence_counters
--   -> 54.audit_chain_heads
-- ============================================================================

-- ============================================================================
-- PART 1: ENABLE + FORCE ROW LEVEL SECURITY ON ALL 26 RING 2 TENANT TABLES
-- ============================================================================
SET LOCAL ROLE il_erp_owner;

DO $$
DECLARE
  v_tbl TEXT;
  v_tables TEXT[] := ARRAY[
    'payment_terms',
    'customers',
    'customer_addresses',
    'customer_esign_consents',
    'suppliers',
    'supplier_withholding_certs',
    'gl_posting_rules',
    'document_series',
    'documents',
    'document_lines',
    'document_line_links',
    'document_payments',
    'checks',
    'check_lifecycle_events',
    'cash_law_deal_ledger',
    'shaam_oauth_tokens',
    'shaam_allocations',
    'shaam_emergency_numbers',
    'shaam_outage_declarations',
    'tenant_signing_profiles',
    'document_signatures',
    'ap_inbox_files',
    'ap_inbox_invoices',
    'form102_filings',
    'withholding_tax_ledger',
    'document_line_dimensions'
  ];
BEGIN
  FOREACH v_tbl IN ARRAY v_tables LOOP
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ROW LEVEL SECURITY;', v_tbl);
    EXECUTE format('ALTER TABLE ledger.%I FORCE  ROW LEVEL SECURITY;', v_tbl);
    EXECUTE format(
      'CREATE POLICY p_tenant_iso ON ledger.%I FOR ALL
         USING      (tenant_id = ledger.current_tenant_id())
         WITH CHECK (tenant_id = ledger.current_tenant_id());',
      v_tbl
    );
  END LOOP;
END
$$;

RESET ROLE;

-- ============================================================================
-- PART 2: STATUTORY HELPER FUNCTIONS
-- ============================================================================

-- 2.1 Effective Withholding Tax Rate per System 1000 + wht_statutory_defaults (R2-ADJ-08, Test #26)
CREATE OR REPLACE FUNCTION ledger.effective_wht_rate(
  p_tenant_id      UUID,
  p_supplier_id    UUID,
  p_section_no     SMALLINT,
  p_deduction_code CHAR(2),
  p_payment_date   DATE
)
RETURNS TABLE (required_rate_pct SMALLINT, cert_id UUID, rate_reason TEXT)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_cert          ledger.supplier_withholding_certs%ROWTYPE;
  v_rate_no_cert  SMALLINT;
  v_rate_bk_only  SMALLINT;
  v_bk_valid      BOOLEAN := false;
BEGIN
  -- Lookup statutory default for (section, deduction_code) active on payment_date
  SELECT rate_no_cert_pct, rate_bookkeeping_only_pct
    INTO v_rate_no_cert, v_rate_bk_only
    FROM ledger.wht_statutory_defaults
   WHERE system1000_section_no = p_section_no
     AND form856_deduction_code = p_deduction_code
     AND p_payment_date >= effective_from
     AND (effective_to IS NULL OR p_payment_date <= effective_to)
   ORDER BY effective_from DESC
   LIMIT 1;

  IF NOT FOUND THEN
    -- Fallback by section if deduction_code not explicitly listed (e.g., 07/08 -> 25%, sec 6 -> 35%, else 30%)
    IF p_deduction_code IN ('07', '08') THEN
      v_rate_no_cert := 25;
      v_rate_bk_only := 25;
    ELSIF p_section_no = 6 OR p_deduction_code = '13' THEN
      v_rate_no_cert := 35;
      v_rate_bk_only := 35;
    ELSE
      v_rate_no_cert := 30;
      v_rate_bk_only := 20;
    END IF;
  END IF;

  -- Lookup System 1000 certificate for (supplier, section) covering payment_date
  SELECT * INTO v_cert
    FROM ledger.supplier_withholding_certs
   WHERE tenant_id = p_tenant_id
     AND supplier_id = p_supplier_id
     AND system1000_section_no = p_section_no
     AND p_payment_date BETWEEN wht_valid_from AND wht_valid_to
   LIMIT 1;

  IF NOT FOUND THEN
    -- No valid certificate on payment_date -> full statutory default (30% / 35% / 25%)!
    RETURN QUERY SELECT v_rate_no_cert, NULL::uuid, 'NO_CERT_STATUTORY_DEFAULT'::text;
    RETURN;
  END IF;

  v_bk_valid := v_cert.has_valid_bookkeeping_cert
    AND (v_cert.bookkeeping_valid_from IS NULL OR p_payment_date >= v_cert.bookkeeping_valid_from)
    AND (v_cert.bookkeeping_valid_to   IS NULL OR p_payment_date <= v_cert.bookkeeping_valid_to);

  IF v_cert.cert_status = 'EXEMPT_99' THEN
    RETURN QUERY SELECT 0::smallint, v_cert.id, 'EXEMPT_99'::text;
    RETURN;
  ELSIF v_cert.cert_status = 'REDUCED_RATE' THEN
    RETURN QUERY SELECT v_cert.withholding_rate_pct, v_cert.id, 'REDUCED_RATE'::text;
    RETURN;
  ELSE
    -- NO_CERT_00 or EXPIRED: if valid bookkeeping cert exists, use rate_bookkeeping_only_pct (20% for services),
    -- else full statutory rate_no_cert_pct (30% / 35% / 25%)!
    IF v_bk_valid THEN
      RETURN QUERY SELECT GREATEST(v_rate_bk_only, v_cert.withholding_rate_pct)::smallint,
                          v_cert.id, 'BOOKKEEPING_ONLY_DEFAULT'::text;
    ELSE
      RETURN QUERY SELECT GREATEST(v_rate_no_cert, v_cert.withholding_rate_pct)::smallint,
                          v_cert.id, 'NO_CERT_OR_EXPIRED_DEFAULT'::text;
    END IF;
    RETURN;
  END IF;
END;
$$;
ALTER FUNCTION ledger.effective_wht_rate(UUID, UUID, SMALLINT, CHAR(2), DATE) OWNER TO il_erp_guard;

-- 2.2 Write-Once Late SHAAM Allocation Number Attachment on Ring 1 journal_vat_facts (R2-ADJ-05, Test #13)
CREATE OR REPLACE FUNCTION ledger.attach_late_allocation(
  p_tenant_id     UUID,
  p_je_id         UUID,
  p_alloc_no      VARCHAR(30),
  p_actor_user_id UUID
)
RETURNS INT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_locked_cnt INT;
  v_upd_cnt    INT;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  IF p_alloc_no IS NULL OR length(trim(p_alloc_no)) < 9 THEN
    RAISE EXCEPTION 'Invalid allocation number' USING ERRCODE = '22023';
  END IF;

  -- Check all affected VAT periods are still OPEN
  SELECT COUNT(*) INTO v_locked_cnt
    FROM ledger.journal_vat_facts jvf
    JOIN ledger.fiscal_periods fp
      ON fp.tenant_id = jvf.tenant_id AND fp.id = jvf.vat_period_id
   WHERE jvf.tenant_id = p_tenant_id
     AND jvf.journal_entry_id = p_je_id
     AND fp.vat_status <> 'OPEN';

  IF v_locked_cnt > 0 THEN
    RAISE EXCEPTION 'VAT_PERIOD_LOCKED: Cannot attach late allocation after VAT period is locked; issue credit+reinvoice'
      USING ERRCODE = '42501';
  END IF;

  -- Check write-once invariant (NULL -> value ONLY)
  PERFORM 1
    FROM ledger.journal_vat_facts
   WHERE tenant_id = p_tenant_id
     AND journal_entry_id = p_je_id
     AND allocation_number IS NOT NULL
     AND allocation_number <> p_alloc_no;

  IF FOUND THEN
    RAISE EXCEPTION 'ALLOCATION_ALREADY_SET: journal_vat_facts.allocation_number is write-once'
      USING ERRCODE = '42501';
  END IF;

  UPDATE ledger.journal_vat_facts
     SET allocation_number = p_alloc_no
   WHERE tenant_id = p_tenant_id
     AND journal_entry_id = p_je_id
     AND allocation_number IS NULL;

  GET DIAGNOSTICS v_upd_cnt = ROW_COUNT;

  IF v_upd_cnt > 0 THEN
    PERFORM ledger.append_audit_event(
      p_tenant_id,
      'LATE_ALLOCATION_ATTACHED',
      'journal_entries',
      p_je_id,
      p_actor_user_id,
      NULL,
      NULL,
      jsonb_build_object('allocation_number', p_alloc_no, 'facts_updated', v_upd_cnt)
    );
  END IF;

  RETURN v_upd_cnt;
END;
$$;
ALTER FUNCTION ledger.attach_late_allocation(UUID, UUID, VARCHAR(30), UUID) OWNER TO il_erp_guard;

-- Update Ring 1 journal_vat_facts trigger so il_erp_guard's Write-Once attach_late_allocation() is allowed on POSTED JEs!
CREATE OR REPLACE FUNCTION ledger.tg_journal_vat_facts_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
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
    RAISE EXCEPTION 'journal_vat_facts cannot be % on POSTED journal_entry %', TG_OP, v_je_id
      USING ERRCODE = '42501';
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
$$;
ALTER FUNCTION ledger.tg_journal_vat_facts_guard() OWNER TO il_erp_owner;

-- Update Ring 1 lock_vat_period() to BLOCK locking a VAT period with PENDING_SHAAM documents (R2-ADJ-05, Test #15!)
CREATE OR REPLACE FUNCTION ledger.lock_vat_period(
  p_tenant_id         UUID,
  p_vat_report_period CHAR(6),
  p_actor_user_id     UUID,
  p_allow_stale_6m    BOOLEAN DEFAULT false,
  p_api_key_id        UUID    DEFAULT NULL
)
RETURNS INT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant  UUID := ledger.current_tenant_id();
  v_period_ids  UUID[];
  v_max_end     DATE;
  v_bad_mc      RECORD;
  v_stale_cnt   BIGINT;
  v_pending_cnt BIGINT;
  v_locked_cnt  INT;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  PERFORM 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Actor user % missing or inactive', p_actor_user_id USING ERRCODE = '42501';
  END IF;

  SELECT array_agg(id ORDER BY id), MAX(end_date)
    INTO v_period_ids, v_max_end
    FROM (
      SELECT id, end_date
        FROM ledger.fiscal_periods
       WHERE tenant_id = p_tenant_id AND vat_report_period = p_vat_report_period
       ORDER BY id
       FOR UPDATE
    ) locked;

  IF v_period_ids IS NULL OR array_length(v_period_ids, 1) = 0 THEN
    RAISE EXCEPTION 'No fiscal_periods found for vat_report_period %', p_vat_report_period
      USING ERRCODE = 'P0002';
  END IF;

  -- Ring 2 Guard (R2-ADJ-05, Test #15): Block VAT lock if ANY PENDING_SHAAM document exists in this VAT period!
  SELECT COUNT(*) INTO v_pending_cnt
    FROM ledger.documents
   WHERE tenant_id = p_tenant_id
     AND vat_period_id = ANY(v_period_ids)
     AND status = 'PENDING_SHAAM';

  IF v_pending_cnt > 0 THEN
    RAISE EXCEPTION 'PENDING_SHAAM_BLOCKS_VAT_LOCK: % document(s) still PENDING_SHAAM in VAT period %',
      v_pending_cnt, p_vat_report_period
      USING ERRCODE = '23514';
  END IF;

  FOR v_bad_mc IN
    WITH posted_facts AS (
      SELECT jvf.*
        FROM ledger.journal_vat_facts jvf
        JOIN ledger.journal_entries je
          ON je.tenant_id = jvf.tenant_id AND je.id = jvf.journal_entry_id
       WHERE jvf.tenant_id = p_tenant_id
         AND jvf.vat_period_id = ANY(v_period_ids)
         AND je.status = 'POSTED'
         AND jvf.pcn874_tx_type IN ('M', 'C')
         AND COALESCE(jvf.storno_reason, '') <> 'ALLOCATION_REJECTED'
    )
    SELECT
      counterparty_vat_id,
      doc_ref,
      COALESCE(SUM(vat_deductible_agorot) FILTER (WHERE pcn874_tx_type = 'M'), 0) AS m_vat,
      COALESCE(SUM(vat_deductible_agorot) FILTER (WHERE pcn874_tx_type = 'C'), 0) AS c_vat
      FROM posted_facts
     GROUP BY counterparty_vat_id, doc_ref
    HAVING COALESCE(SUM(vat_deductible_agorot) FILTER (WHERE pcn874_tx_type = 'C'), 0)
         > COALESCE(SUM(vat_deductible_agorot) FILTER (WHERE pcn874_tx_type = 'M'), 0)
  LOOP
    RAISE EXCEPTION 'PCN874_215_MC_MISMATCH: Self-invoice C vat (%) exceeds M vat (%) for supplier % ref %',
      v_bad_mc.c_vat, v_bad_mc.m_vat, v_bad_mc.counterparty_vat_id, v_bad_mc.doc_ref
      USING ERRCODE = '23514';
  END LOOP;

  IF NOT p_allow_stale_6m THEN
    SELECT COUNT(*) INTO v_stale_cnt
      FROM ledger.journal_vat_facts jvf
      JOIN ledger.journal_entries je
        ON je.tenant_id = jvf.tenant_id AND je.id = jvf.journal_entry_id
     WHERE jvf.tenant_id = p_tenant_id
       AND jvf.vat_period_id = ANY(v_period_ids)
       AND je.status = 'POSTED'
       AND jvf.pcn874_tx_type IN ('T', 'K', 'R', 'P', 'H', 'C')
       AND jvf.doc_date < (v_max_end - INTERVAL '6 months')::date;

    IF v_stale_cnt > 0 THEN
      RAISE EXCEPTION 'PCN874_208_STALE_INPUT: % input VAT fact(s) older than 6 months before %', v_stale_cnt, v_max_end
        USING ERRCODE = '23514';
    END IF;
  END IF;

  UPDATE ledger.fiscal_periods
     SET vat_status    = 'LOCKED',
         vat_locked_at = COALESCE(vat_locked_at, now()),
         vat_locked_by = COALESCE(vat_locked_by, p_actor_user_id)
   WHERE tenant_id = p_tenant_id
     AND id = ANY(v_period_ids)
     AND vat_status = 'OPEN';

  GET DIAGNOSTICS v_locked_cnt = ROW_COUNT;

  PERFORM ledger.append_audit_event(
    p_tenant_id,
    'VAT_PERIOD_LOCKED',
    'fiscal_periods',
    v_period_ids[1],
    p_actor_user_id,
    NULL,
    p_api_key_id,
    jsonb_build_object('vat_report_period', p_vat_report_period, 'periods_locked', v_locked_cnt)
  );

  RETURN v_locked_cnt;
END;
$$;
ALTER FUNCTION ledger.lock_vat_period(UUID, CHAR(6), UUID, BOOLEAN, UUID) OWNER TO il_erp_guard;


-- ============================================================================
-- PART 3: UN-SPOOFABLE IMMUTABILITY & COMPLIANCE TRIGGERS (ENABLE ALWAYS)
-- ============================================================================

-- 3.1 Customers Guard (subledger_kind = CUSTOMER + billing hierarchy depth <= 1)
CREATE OR REPLACE FUNCTION ledger.tg_customers_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_sub    TEXT;
  v_parent UUID;
BEGIN
  SELECT subledger_kind INTO v_sub
    FROM ledger.gl_accounts
   WHERE tenant_id = NEW.tenant_id AND id = NEW.gl_account_id;

  IF v_sub IS DISTINCT FROM 'CUSTOMER' THEN
    RAISE EXCEPTION 'customers.gl_account_id must have subledger_kind = CUSTOMER (got %)', COALESCE(v_sub, 'NULL')
      USING ERRCODE = '23514';
  END IF;

  IF NEW.billing_customer_id IS NOT NULL THEN
    -- Billing customer cannot itself point to another billing customer (depth <= 1!)
    SELECT billing_customer_id INTO v_parent
      FROM ledger.customers
     WHERE tenant_id = NEW.tenant_id AND id = NEW.billing_customer_id;

    IF v_parent IS NOT NULL THEN
      RAISE EXCEPTION 'BILLING_HIERARCHY_DEPTH_EXCEEDED: billing_customer_id cannot chain past depth 1'
        USING ERRCODE = '23514';
    END IF;

    -- Also cannot assign a billing_customer_id if other customers already use THIS customer as their billing_customer!
    PERFORM 1 FROM ledger.customers
     WHERE tenant_id = NEW.tenant_id AND billing_customer_id = NEW.id;
    IF FOUND THEN
      RAISE EXCEPTION 'BILLING_HIERARCHY_DEPTH_EXCEEDED: customer % already has child branches', NEW.id
        USING ERRCODE = '23514';
    END IF;
  END IF;

  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_customers_guard() OWNER TO il_erp_guard;

-- 3.2 Suppliers Guard (subledger_kind = SUPPLIER)
CREATE OR REPLACE FUNCTION ledger.tg_suppliers_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_sub TEXT;
BEGIN
  SELECT subledger_kind INTO v_sub
    FROM ledger.gl_accounts
   WHERE tenant_id = NEW.tenant_id AND id = NEW.gl_account_id;

  IF v_sub IS DISTINCT FROM 'SUPPLIER' THEN
    RAISE EXCEPTION 'suppliers.gl_account_id must have subledger_kind = SUPPLIER (got %)', COALESCE(v_sub, 'NULL')
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_suppliers_guard() OWNER TO il_erp_guard;

-- 3.3 Customer e-Sign Consents Pure Append-Only (R2-ADJ-07)
CREATE OR REPLACE FUNCTION ledger.tg_esign_consents_append_only()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  RAISE EXCEPTION 'customer_esign_consents is strictly append-only (% forbidden); insert a REVOKED event instead', TG_OP
    USING ERRCODE = '42501';
END;
$$;
ALTER FUNCTION ledger.tg_esign_consents_append_only() OWNER TO il_erp_owner;

-- 3.4 Supplier WHT Certs Lock After Usage in withholding_tax_ledger (R2-ADJ-02)
CREATE OR REPLACE FUNCTION ledger.tg_supplier_wht_certs_lock()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  PERFORM 1 FROM ledger.withholding_tax_ledger
   WHERE tenant_id = OLD.tenant_id AND cert_id_snapshot = OLD.id;
  IF FOUND THEN
    RAISE EXCEPTION 'supplier_withholding_certs % is referenced by withholding_tax_ledger and is immutable', OLD.id
      USING ERRCODE = '42501';
  END IF;
  RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
END;
$$;
ALTER FUNCTION ledger.tg_supplier_wht_certs_lock() OWNER TO il_erp_guard;

-- 3.5 Documents Un-Spoofable State Machine & Freeze Guard (SECURITY INVOKER — R2-ADJ-02, Tests #1, #2!)
CREATE OR REPLACE FUNCTION ledger.tg_documents_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.status <> 'DRAFT' AND current_user <> 'il_erp_guard' THEN
      RAISE EXCEPTION 'Direct INSERT of non-DRAFT document is forbidden (caller=%); create DRAFT and call finalize_document()', current_user
        USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;

  IF TG_OP = 'DELETE' THEN
    IF OLD.status <> 'DRAFT' THEN
      RAISE EXCEPTION 'DELETE of non-DRAFT document (status=%, doc_no=%) is permanently forbidden', OLD.status, OLD.doc_no
        USING ERRCODE = '42501';
    END IF;
    RETURN OLD;
  END IF;

  -- UPDATE
  IF OLD.status <> 'DRAFT' THEN
    IF current_user <> 'il_erp_guard' THEN
      RAISE EXCEPTION 'UPDATE of % document (doc_no=%) is permanently forbidden (caller=%)', OLD.status, OLD.doc_no, current_user
        USING ERRCODE = '42501';
    END IF;

    -- Even il_erp_guard can ONLY make strict allow-listed transitions!
    IF OLD.status IN ('CANCELLED_BEFORE_ISSUE', 'VOIDED_ORDER') THEN
      RAISE EXCEPTION 'Terminal document status % is permanently immutable', OLD.status
        USING ERRCODE = '42501';
    END IF;

    IF OLD.status = 'FINALIZED' THEN
      -- Allowed ONLY: Write-Once delivery_paper_printed_at OR VOIDED_ORDER for 100/500!
      IF NEW.status = 'VOIDED_ORDER' AND OLD.doc_type IN ('100', '500') THEN
        RETURN NEW;
      END IF;
      IF NEW.status = 'FINALIZED'
         AND OLD.delivery_paper_printed_at IS NULL
         AND NEW.delivery_paper_printed_at IS NOT NULL
         AND NEW.total_inc_vat_agorot = OLD.total_inc_vat_agorot
         AND NEW.doc_no = OLD.doc_no THEN
        RETURN NEW;
      END IF;
      RAISE EXCEPTION 'FINALIZED document % is permanently immutable', OLD.doc_no
        USING ERRCODE = '42501';
    END IF;

    IF OLD.status = 'PENDING_SHAAM' AND NEW.status NOT IN ('FINALIZED', 'CANCELLED_BEFORE_ISSUE') THEN
      RAISE EXCEPTION 'Invalid transition from PENDING_SHAAM to %', NEW.status
        USING ERRCODE = '42501';
    END IF;
  ELSE
    -- OLD.status = 'DRAFT'
    IF NEW.status <> 'DRAFT' AND current_user <> 'il_erp_guard' THEN
      RAISE EXCEPTION 'Direct DRAFT -> % transition is forbidden (caller=%); call finalize_document()', NEW.status, current_user
        USING ERRCODE = '42501';
    END IF;
  END IF;

  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_documents_guard() OWNER TO il_erp_owner;

-- 3.6 Document Child Tables Freeze Guard (document_lines, document_payments, document_line_links, document_line_dimensions)
CREATE OR REPLACE FUNCTION ledger.tg_doc_child_draft_only()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_tid      UUID;
  v_doc_id   UUID;
  v_status   TEXT;
  v_currency CHAR(3);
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

  -- Enforce non-ILS document_lines carry line_total_fx_minor (v1.2)
  IF TG_TABLE_NAME = 'document_lines' AND TG_OP IN ('INSERT', 'UPDATE') AND v_currency <> 'ILS' AND current_user <> 'il_erp_guard' THEN
    IF NEW.line_total_fx_minor IS NULL THEN
      RAISE EXCEPTION 'Foreign currency document (%) requires document_lines.line_total_fx_minor NOT NULL', v_currency
        USING ERRCODE = '23514';
    END IF;
  END IF;

  -- Enforce live document_payments check requirements (Test #8 payee_name_specified!)
  IF TG_TABLE_NAME = 'document_payments' AND TG_OP IN ('INSERT', 'UPDATE') AND current_user <> 'il_erp_guard' THEN
    IF NEW.payment_method = '2' THEN
      IF NEW.check_id IS NULL OR NEW.bank_code IS NULL OR NEW.bank_branch IS NULL
         OR NEW.bank_account_norm IS NULL OR NEW.check_no_norm IS NULL
         OR NEW.due_date IS NULL OR NEW.is_non_negotiable_check IS NULL
         OR COALESCE(NEW.payee_name_specified, false) = false THEN
        RAISE EXCEPTION 'CASH_LAW_OPEN_CHECK_FORBIDDEN: Check payment requires check_id, bank details, due_date, non-negotiable flag, and payee_name_specified=true'
          USING ERRCODE = '23514';
      END IF;
    END IF;
  END IF;

  RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
END;
$$;
ALTER FUNCTION ledger.tg_doc_child_draft_only() OWNER TO il_erp_owner;

-- 3.7 Check Lifecycle Events Append-Only Guard (R2-ADJ-11)
CREATE OR REPLACE FUNCTION ledger.tg_check_lifecycle_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP IN ('UPDATE', 'DELETE') THEN
    RAISE EXCEPTION 'check_lifecycle_events is strictly append-only (% forbidden)', TG_OP
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_check_lifecycle_guard() OWNER TO il_erp_owner;

-- 3.8 Tenant Signing Profiles Guard (cert_subject_vat_id = tenants.vat_id + post-use lock)
CREATE OR REPLACE FUNCTION ledger.tg_signing_profiles_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_tenant_vat CHAR(9);
BEGIN
  IF TG_OP IN ('INSERT', 'UPDATE') THEN
    SELECT vat_id INTO v_tenant_vat FROM ledger.tenants WHERE id = NEW.tenant_id;
    IF NEW.cert_subject_vat_id <> v_tenant_vat THEN
      RAISE EXCEPTION 'SIGNING_CERT_VAT_MISMATCH: cert_subject_vat_id (%) != tenant vat_id (%)',
        NEW.cert_subject_vat_id, v_tenant_vat
        USING ERRCODE = '23514';
    END IF;
  END IF;

  IF TG_OP IN ('UPDATE', 'DELETE') THEN
    PERFORM 1 FROM ledger.document_signatures
     WHERE tenant_id = OLD.tenant_id AND signing_profile_id = OLD.id;
    IF FOUND THEN
      IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'Cannot delete signing profile referenced by document_signatures' USING ERRCODE = '42501';
      END IF;
      IF NEW.kms_key_arn_or_ref <> OLD.kms_key_arn_or_ref
         OR NEW.cert_serial_number <> OLD.cert_serial_number
         OR NEW.signature_level <> OLD.signature_level THEN
        RAISE EXCEPTION 'Cannot mutate key/cert/level of used signing profile' USING ERRCODE = '42501';
      END IF;
    END IF;
  END IF;

  RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
END;
$$;
ALTER FUNCTION ledger.tg_signing_profiles_guard() OWNER TO il_erp_guard;

-- 3.9 Document Signatures s.18b(b)/(c)/(d) Allowlist & One-Shot Original Guard (R2-ADJ-07, Tests #4, #6, #7, #9!)
CREATE OR REPLACE FUNCTION ledger.tg_document_signatures_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_doc         ledger.documents%ROWTYPE;
  v_tenant      ledger.tenants%ROWTYPE;
  v_prof        ledger.tenant_signing_profiles%ROWTYPE;
  v_latest_cons ledger.customer_esign_consents%ROWTYPE;
  v_bad_pay_cnt INT;
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'document_signatures cannot be deleted' USING ERRCODE = '42501';
  END IF;

  IF TG_OP = 'UPDATE' THEN
    IF OLD.signing_status IN ('SIGNED', 'PAPER_ISSUED') THEN
      RAISE EXCEPTION 'ORIGINAL_ALREADY_ISSUED: document_signatures row is terminal and immutable'
        USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;

  -- INSERT validations (enforced BOTH on direct INSERT and via claim_document_original!)
  SELECT * INTO v_doc FROM ledger.documents WHERE tenant_id = NEW.tenant_id AND id = NEW.document_id;
  IF NOT FOUND OR v_doc.status <> 'FINALIZED' THEN
    RAISE EXCEPTION 'ESIGN_REQUIRES_FINALIZED: Cannot sign or issue original for non-FINALIZED document (status=%)',
      COALESCE(v_doc.status, 'NOT_FOUND')
      USING ERRCODE = '23514';
  END IF;

  SELECT * INTO v_tenant FROM ledger.tenants WHERE id = NEW.tenant_id;

  -- Digital delivery checks
  IF NEW.delivery_mode IN ('DIGITAL_CERTIFIED', 'DIGITAL_SECURE') THEN
    -- s.18b(b): Tax authority notice must have been sent
    IF v_tenant.esign_ita_notice_sent_at IS NULL THEN
      RAISE EXCEPTION 'ESIGN_18B_B_MISSING_NOTICE: Tenant must file s.18b(b) ITA notice before digital document dispatch'
        USING ERRCODE = '42501';
    END IF;

    -- Tenant esign_mode compatibility
    IF v_tenant.esign_mode = 'PRINT_ONLY' THEN
      RAISE EXCEPTION 'ESIGN_MODE_PRINT_ONLY: Digital signature forbidden while tenants.esign_mode = PRINT_ONLY'
        USING ERRCODE = '42501';
    END IF;
    IF v_tenant.esign_mode = 'SECURE_ONLY' AND NEW.delivery_mode = 'DIGITAL_CERTIFIED' THEN
      RAISE EXCEPTION 'ESIGN_MODE_MISMATCH: DIGITAL_CERTIFIED requires tenants.esign_mode = CERTIFIED'
        USING ERRCODE = '42501';
    END IF;

    -- Delivery note 200/205 digital dispatch requires active s.3(b)(1) exemption (Test #9!)
    IF v_doc.doc_type IN ('200', '205') THEN
      IF v_tenant.delivery_note_exemption_ref IS NULL
         OR v_tenant.delivery_note_exemption_valid_until IS NULL
         OR v_tenant.delivery_note_exemption_valid_until < v_doc.doc_date THEN
        RAISE EXCEPTION 'DELIVERY_NOTE_DIGITAL_FORBIDDEN: 200/205 digital delivery requires active s.3(b)(1) ITA exemption'
          USING ERRCODE = '42501';
      END IF;
    END IF;

    -- Verify signing profile is active & certificate is valid right now!
    SELECT * INTO v_prof
      FROM ledger.tenant_signing_profiles
     WHERE tenant_id = NEW.tenant_id AND id = NEW.signing_profile_id;

    IF NOT FOUND OR NOT v_prof.is_active OR now() < v_prof.valid_from OR now() > v_prof.valid_to THEN
      RAISE EXCEPTION 'SIGNING_CERT_EXPIRED_OR_INACTIVE: Signing profile % is inactive or expired', NEW.signing_profile_id
        USING ERRCODE = '42501';
    END IF;

    -- s.18b(c): Valid un-revoked customer consent for internal docs 200..405 (Test #6!)
    IF v_doc.doc_type BETWEEN '200' AND '405' AND v_doc.customer_id IS NOT NULL THEN
      IF NEW.customer_consent_id IS NULL THEN
        RAISE EXCEPTION 'ESIGN_18B_C_CONSENT_REQUIRED: customer_consent_id required for digital dispatch'
          USING ERRCODE = '23514';
      END IF;

      -- Ensure the referenced consent belongs to the customer AND the customer's LATEST consent event is GRANTED!
      SELECT * INTO v_latest_cons
        FROM ledger.customer_esign_consents
       WHERE tenant_id = NEW.tenant_id AND customer_id = v_doc.customer_id
       ORDER BY effective_at DESC, id DESC
       LIMIT 1;

      IF NOT FOUND OR v_latest_cons.event_kind <> 'GRANTED' THEN
        RAISE EXCEPTION 'ESIGN_18B_C_CONSENT_REVOKED: Customer latest e-sign consent is not GRANTED'
          USING ERRCODE = '42501';
      END IF;
    END IF;

    -- s.18b(d) STRICT ALLOWLIST for DIGITAL_SECURE (Test #4!):
    -- ONLY credit card ('3'), bank transfer ('4'), standing order ('8'), OR non-negotiable check ('2' with is_non_negotiable_check=true)!
    -- Blocks cash ('1'), negotiable check, vouchers ('5','6'), promissory note ('7'), other ('9')!
    IF NEW.delivery_mode = 'DIGITAL_SECURE' THEN
      SELECT COUNT(*) INTO v_bad_pay_cnt
        FROM ledger.document_payments dp
       WHERE dp.tenant_id = NEW.tenant_id
         AND dp.document_id = NEW.document_id
         AND NOT (
           dp.payment_method IN ('3', '4', '8') OR
           (dp.payment_method = '2' AND COALESCE(dp.is_non_negotiable_check, false) = true)
         );

      IF v_bad_pay_cnt > 0 THEN
        RAISE EXCEPTION 'ESIGN_18B_D_ALLOWLIST_VIOLATION: DIGITAL_SECURE forbidden for cash, negotiable checks, promissory notes (7), or vouchers; require DIGITAL_CERTIFIED or PAPER_ORIGINAL_ONLY'
          USING ERRCODE = '42501';
      END IF;
    END IF;
  END IF;

  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_document_signatures_guard() OWNER TO il_erp_guard;

-- 3.10 Form 102 Filings One-Way Lock Guard (R2-ADJ-08, Test #28)
CREATE OR REPLACE FUNCTION ledger.tg_form102_filings_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'form102_filings cannot be deleted' USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'UPDATE' THEN
    IF OLD.status = 'LOCKED' THEN
      RAISE EXCEPTION 'FORM102_LOCKED_IMMUTABLE: Locked Form 102 filing cannot be modified or reopened'
        USING ERRCODE = '42501';
    END IF;
    IF NEW.status = 'LOCKED' AND current_user <> 'il_erp_guard' THEN
      RAISE EXCEPTION 'Use ledger.lock_form102_filing() to lock Form 102' USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_form102_filings_guard() OWNER TO il_erp_owner;

-- 3.11 Withholding Tax Ledger Guard (Append-Only + Form 102 Lock + Effective WHT Rate Enforcement! Tests #26, #28)
CREATE OR REPLACE FUNCTION ledger.tg_wht_ledger_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_102_status TEXT;
  v_req        RECORD;
  v_tok        RECORD;
BEGIN
  IF TG_OP IN ('UPDATE', 'DELETE') THEN
    RAISE EXCEPTION 'withholding_tax_ledger is strictly append-only (% forbidden); insert a negative reversal row instead', TG_OP
      USING ERRCODE = '42501';
  END IF;

  -- Check Form 102 SUPPLIER_WHT filing is NOT locked for (tax_year, tax_month) (Test #28!)
  SELECT status INTO v_102_status
    FROM ledger.form102_filings
   WHERE tenant_id = NEW.tenant_id
     AND filing_kind = 'SUPPLIER_WHT'
     AND tax_year = EXTRACT(YEAR FROM NEW.payment_date)::smallint
     AND tax_month = EXTRACT(MONTH FROM NEW.payment_date)::smallint;

  IF v_102_status = 'LOCKED' THEN
    RAISE EXCEPTION 'FORM102_PERIOD_LOCKED: Cannot post withholding_tax_ledger into locked Form 102 month %-%',
      EXTRACT(YEAR FROM NEW.payment_date)::int, EXTRACT(MONTH FROM NEW.payment_date)::int
      USING ERRCODE = '42501';
  END IF;

  -- Enforce minimum effective WHT rate on forward (non-reversal) rows unless valid OVERRIDE_WHT_RATE token! (Test #26!)
  IF NEW.reverses_ledger_id IS NULL THEN
    SELECT * INTO v_req
      FROM ledger.effective_wht_rate(
        NEW.tenant_id, NEW.supplier_id, NEW.system1000_section_no, NEW.deduction_type_code, NEW.payment_date
      );

    IF NEW.withholding_rate_pct_applied < v_req.required_rate_pct THEN
      IF NEW.override_approval_token_id IS NULL THEN
        RAISE EXCEPTION 'WHT_RATE_BELOW_STATUTORY: applied rate % < required effective rate % (%) without OVERRIDE_WHT_RATE token',
          NEW.withholding_rate_pct_applied, v_req.required_rate_pct, v_req.rate_reason
          USING ERRCODE = '23514';
      END IF;

      SELECT action_type, consumed_at, expires_at INTO v_tok
        FROM ledger.approval_tokens
       WHERE tenant_id = NEW.tenant_id AND id = NEW.override_approval_token_id
       FOR UPDATE;

      IF NOT FOUND OR v_tok.action_type <> 'OVERRIDE_WHT_RATE' OR v_tok.consumed_at IS NOT NULL OR v_tok.expires_at <= now() THEN
        RAISE EXCEPTION 'Invalid/expired/consumed OVERRIDE_WHT_RATE approval token' USING ERRCODE = '42501';
      END IF;

      UPDATE ledger.approval_tokens SET consumed_at = now()
       WHERE tenant_id = NEW.tenant_id AND id = NEW.override_approval_token_id;
    END IF;
  END IF;

  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_wht_ledger_guard() OWNER TO il_erp_guard;


-- ============================================================================
-- PART 4: ATTACH RING 2 TRIGGERS (ENABLE ALWAYS)
-- ============================================================================
GRANT EXECUTE ON FUNCTION
  ledger.tg_block_truncate(),
  ledger.tg_document_signatures_guard(),
  ledger.tg_wht_ledger_guard()
TO il_erp_owner;

SET LOCAL ROLE il_erp_owner;

CREATE TRIGGER trg_customers_guard
  BEFORE INSERT OR UPDATE ON ledger.customers
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_customers_guard();
ALTER TABLE ledger.customers ENABLE ALWAYS TRIGGER trg_customers_guard;

CREATE TRIGGER trg_suppliers_guard
  BEFORE INSERT OR UPDATE ON ledger.suppliers
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_suppliers_guard();
ALTER TABLE ledger.suppliers ENABLE ALWAYS TRIGGER trg_suppliers_guard;

CREATE TRIGGER trg_esign_consents_append_only
  BEFORE UPDATE OR DELETE ON ledger.customer_esign_consents
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_esign_consents_append_only();
ALTER TABLE ledger.customer_esign_consents ENABLE ALWAYS TRIGGER trg_esign_consents_append_only;

CREATE TRIGGER trg_supplier_wht_certs_lock
  BEFORE UPDATE OR DELETE ON ledger.supplier_withholding_certs
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_supplier_wht_certs_lock();
ALTER TABLE ledger.supplier_withholding_certs ENABLE ALWAYS TRIGGER trg_supplier_wht_certs_lock;

CREATE TRIGGER trg_documents_guard
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.documents
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_documents_guard();
ALTER TABLE ledger.documents ENABLE ALWAYS TRIGGER trg_documents_guard;

CREATE TRIGGER trg_document_lines_guard
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.document_lines
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_doc_child_draft_only();
ALTER TABLE ledger.document_lines ENABLE ALWAYS TRIGGER trg_document_lines_guard;

CREATE TRIGGER trg_document_line_dims_guard
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.document_line_dimensions
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_doc_child_draft_only();
ALTER TABLE ledger.document_line_dimensions ENABLE ALWAYS TRIGGER trg_document_line_dims_guard;

CREATE TRIGGER trg_document_payments_guard
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.document_payments
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_doc_child_draft_only();
ALTER TABLE ledger.document_payments ENABLE ALWAYS TRIGGER trg_document_payments_guard;

CREATE TRIGGER trg_document_line_links_guard
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.document_line_links
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_doc_child_draft_only();
ALTER TABLE ledger.document_line_links ENABLE ALWAYS TRIGGER trg_document_line_links_guard;

CREATE TRIGGER trg_check_lifecycle_guard
  BEFORE UPDATE OR DELETE ON ledger.check_lifecycle_events
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_check_lifecycle_guard();
ALTER TABLE ledger.check_lifecycle_events ENABLE ALWAYS TRIGGER trg_check_lifecycle_guard;

CREATE TRIGGER trg_signing_profiles_guard
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.tenant_signing_profiles
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_signing_profiles_guard();
ALTER TABLE ledger.tenant_signing_profiles ENABLE ALWAYS TRIGGER trg_signing_profiles_guard;

CREATE TRIGGER trg_document_signatures_guard
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.document_signatures
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_document_signatures_guard();
ALTER TABLE ledger.document_signatures ENABLE ALWAYS TRIGGER trg_document_signatures_guard;

CREATE TRIGGER trg_form102_filings_guard
  BEFORE UPDATE OR DELETE ON ledger.form102_filings
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_form102_filings_guard();
ALTER TABLE ledger.form102_filings ENABLE ALWAYS TRIGGER trg_form102_filings_guard;

CREATE TRIGGER trg_wht_ledger_guard
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.withholding_tax_ledger
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_wht_ledger_guard();
ALTER TABLE ledger.withholding_tax_ledger ENABLE ALWAYS TRIGGER trg_wht_ledger_guard;

-- Attach BEFORE TRUNCATE ENABLE ALWAYS on ALL 26 Ring 2 tenant tables!
DO $$
DECLARE
  v_tbl TEXT;
  v_tables TEXT[] := ARRAY[
    'payment_terms','customers','customer_addresses','customer_esign_consents',
    'suppliers','supplier_withholding_certs','gl_posting_rules',
    'document_series','documents','document_lines','document_line_links',
    'document_payments','checks','check_lifecycle_events','cash_law_deal_ledger',
    'shaam_oauth_tokens','shaam_allocations','shaam_emergency_numbers',
    'shaam_outage_declarations','tenant_signing_profiles','document_signatures',
    'ap_inbox_files','ap_inbox_invoices','form102_filings',
    'withholding_tax_ledger','document_line_dimensions'
  ];
BEGIN
  FOREACH v_tbl IN ARRAY v_tables LOOP
    EXECUTE format(
      'CREATE TRIGGER trg_%I_no_truncate BEFORE TRUNCATE ON ledger.%I FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate();',
      v_tbl, v_tbl
    );
    EXECUTE format(
      'ALTER TABLE ledger.%I ENABLE ALWAYS TRIGGER trg_%I_no_truncate;',
      v_tbl, v_tbl
    );
  END LOOP;
END
$$;

RESET ROLE;


-- ============================================================================
-- PART 5: il_erp_guard SECURITY DEFINER TRANSACTIONAL DOCUMENT & SHAAM APIs
-- ============================================================================

-- 5.1 Private Helper: Lookup GL account from gl_posting_rules (Fail-Closed!)
CREATE OR REPLACE FUNCTION ledger._resolve_gl_rule(
  p_tenant_id       UUID,
  p_doc_type        CHAR(3),
  p_tax_class       TEXT,
  p_family          VARCHAR(32),
  p_line_role       TEXT,
  p_posting_date    DATE
)
RETURNS UUID
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_acct UUID;
BEGIN
  -- 1. Try exact (doc_type, tax_class, item_family_code, line_role)
  IF p_family IS NOT NULL THEN
    SELECT target_gl_account_id INTO v_acct
      FROM ledger.gl_posting_rules
     WHERE tenant_id = p_tenant_id
       AND doc_type = p_doc_type
       AND counterparty_tax_class = p_tax_class
       AND item_family_code = p_family
       AND line_role = p_line_role
       AND is_active = true
       AND p_posting_date >= effective_from
       AND (effective_to IS NULL OR p_posting_date <= effective_to)
     LIMIT 1;
    IF FOUND THEN RETURN v_acct; END IF;
  END IF;

  -- 2. Try default family (item_family_code IS NULL)
  SELECT target_gl_account_id INTO v_acct
    FROM ledger.gl_posting_rules
   WHERE tenant_id = p_tenant_id
     AND doc_type = p_doc_type
     AND counterparty_tax_class = p_tax_class
     AND item_family_code IS NULL
     AND line_role = p_line_role
     AND is_active = true
     AND p_posting_date >= effective_from
     AND (effective_to IS NULL OR p_posting_date <= effective_to)
   LIMIT 1;
  IF FOUND THEN RETURN v_acct; END IF;

  -- 3. Fallback for SALES_DISCOUNT -> gl_accounts(system_role='CUSTOMER_DISCOUNT_EXPENSE') (v1.2)
  IF p_line_role = 'SALES_DISCOUNT' THEN
    SELECT id INTO v_acct
      FROM ledger.gl_accounts
     WHERE tenant_id = p_tenant_id AND system_role = 'CUSTOMER_DISCOUNT_EXPENSE' AND is_active = true
     LIMIT 1;
    IF FOUND THEN RETURN v_acct; END IF;
  END IF;

  RAISE EXCEPTION 'GL_POSTING_RULE_MISSING: No active gl_posting_rules for (doc_type=%, tax_class=%, family=%, role=%, date=%)',
    p_doc_type, p_tax_class, COALESCE(p_family, 'DEFAULT'), p_line_role, p_posting_date
    USING ERRCODE = 'P0002';
END;
$$;
ALTER FUNCTION ledger._resolve_gl_rule(UUID, CHAR(3), TEXT, VARCHAR(32), TEXT, DATE) OWNER TO il_erp_guard;

-- 5.2 Private Helper: Post Finalized Document into Ring 1 GL + journal_line_dimensions + journal_vat_facts
--     ONLY callable by il_erp_guard! Bypasses allow_manual_posting safely via _post_entry_internal(..., true, NULL).
CREATE OR REPLACE FUNCTION ledger._post_document_to_gl(
  p_tenant_id              UUID,
  p_doc_id                 UUID,
  p_actor_user_id          UUID,
  p_api_key_id             UUID,
  p_alloc_no               VARCHAR(30),
  p_force_zero_deductible  BOOLEAN DEFAULT false
)
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_doc            ledger.documents%ROWTYPE;
  v_fp             RECORD;
  v_cust           ledger.customers%ROWTYPE;
  v_sup            ledger.suppliers%ROWTYPE;
  v_tax_class      TEXT := 'INTERNAL';
  v_je_id          UUID := ledger.gen_uuid_v7();
  v_entry_mode     TEXT;
  v_label          VARCHAR(15);
  v_line_no        INT := 0;
  v_dl             RECORD;
  v_dp             RECORD;
  v_target_acct    UUID;
  v_vat_out_acct   UUID;
  v_vat_in_oth     UUID;
  v_vat_in_eqp     UUID;
  v_vat_in_imp     UUID;
  v_disc_acct      UUID;
  v_round_acct     UUID;
  v_wht_rec_acct   UUID;
  v_jl_id          UUID;
  v_vat_jl_id      UUID;
  v_eff_net        BIGINT;
  v_ded_num        SMALLINT;
  v_ded_den        SMALLINT;
  v_ded_vat        BIGINT;
  v_nonded_vat     BIGINT;
  v_in_cat         TEXT;
  v_m_fact_id      UUID;
  v_entry_no       BIGINT;
BEGIN
  SELECT * INTO v_doc FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id;

  -- Non-posting documents (Orders, Delivery Notes, Proforma 300/332, Goods Receipts, Stock docs in Ring 2) produce 0 GL!
  IF v_doc.doc_type IN ('100','200','205','210','300','332','500','600','610','800','810','820','830','840','900','910') THEN
    RETURN NULL;
  END IF;

  -- Resolve fiscal period for posting_date
  SELECT id, fiscal_year_id INTO v_fp
    FROM ledger.fiscal_periods
   WHERE tenant_id = p_tenant_id
     AND period_kind = 'REGULAR'
     AND v_doc.posting_date BETWEEN start_date AND end_date
   LIMIT 1;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'No REGULAR fiscal_period covers posting_date %', v_doc.posting_date USING ERRCODE = 'P0002';
  END IF;

  IF v_doc.customer_id IS NOT NULL THEN
    SELECT * INTO v_cust FROM ledger.customers WHERE tenant_id = p_tenant_id AND id = v_doc.customer_id;
    v_tax_class := v_cust.tax_classification;
  ELSIF v_doc.supplier_id IS NOT NULL THEN
    SELECT * INTO v_sup FROM ledger.suppliers WHERE tenant_id = p_tenant_id AND id = v_doc.supplier_id;
    v_tax_class := v_sup.tax_classification;
  END IF;

  SELECT id INTO v_vat_out_acct FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND system_role = 'VAT_OUTPUT' LIMIT 1;
  SELECT id INTO v_vat_in_oth   FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND system_role = 'VAT_INPUT_OTHER' LIMIT 1;
  SELECT id INTO v_vat_in_eqp   FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND system_role = 'VAT_INPUT_EQUIPMENT' LIMIT 1;
  SELECT id INTO v_vat_in_imp   FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND system_role = 'VAT_INPUT_IMPORT_OTHER' LIMIT 1;

  v_entry_mode := CASE v_doc.doc_type
    WHEN '305' THEN 'SALES_INVOICE'
    WHEN '310' THEN 'SALES_INVOICE'
    WHEN '320' THEN 'SALES_INVOICE'
    WHEN '340' THEN 'SALES_INVOICE'
    WHEN '345' THEN 'SALES_INVOICE'
    WHEN '330' THEN 'SALES_CREDIT'
    WHEN '400' THEN 'RECEIPT'
    WHEN '405' THEN 'RECEIPT'
    WHEN '410' THEN 'CASH_DISBURSEMENT'
    WHEN '420' THEN 'BANK_DEPOSIT'
    WHEN '700' THEN 'SUPPLIER_INVOICE'
    WHEN '710' THEN 'SUPPLIER_CREDIT'
    ELSE 'GENERAL'
  END;

  v_label := CASE v_doc.doc_type
    WHEN '305' THEN 'חשבונית מס'
    WHEN '310' THEN 'חשבונית ריכוז'
    WHEN '320' THEN 'חשבונית קבלה'
    WHEN '330' THEN 'חשבונית זיכוי'
    WHEN '400' THEN 'קבלה'
    WHEN '410' THEN 'יציאה מקופה'
    WHEN '420' THEN 'הפקדת בנק'
    WHEN '700' THEN 'חשבונית ספק'
    WHEN '710' THEN 'זיכוי ספק'
    ELSE v_doc.doc_type
  END;

  INSERT INTO ledger.journal_entries (
    id, tenant_id, fiscal_year_id, fiscal_period_id, branch_id,
    status, sign_mode, entry_mode, entry_type_label,
    posting_date, doc_date, value_date,
    ref_1, ref_1_doc_type, ref_2, description,
    source_doc_id, created_by, created_via_api_key_id
  ) VALUES (
    v_je_id, p_tenant_id, v_fp.fiscal_year_id, v_fp.id, v_doc.branch_id,
    'DRAFT', 'POSITIVE', v_entry_mode, v_label,
    v_doc.posting_date, v_doc.doc_date, v_doc.value_date,
    v_doc.doc_no, v_doc.doc_type, v_doc.supplier_doc_no,
    left(COALESCE(v_doc.notes, v_label || ' ' || v_doc.doc_no), 50),
    v_doc.id, p_actor_user_id, p_api_key_id
  );

  -- === SALES INVOICES (305/310/320/340/345) & SALES CREDITS (330) ===
  IF v_doc.doc_type IN ('305','310','320','330','340','345') THEN
    -- For 330 (Credit Note): lines stored positive per 1.31 -> flip Debit/Credit for GL & negate for PCN874!
    -- Customer AR (or Payment accounts for 320):
    IF v_doc.doc_type = '320' THEN
      FOR v_dp IN
        SELECT * FROM ledger.document_payments
         WHERE tenant_id = p_tenant_id AND document_id = v_doc.id
         ORDER BY payment_line_no
      LOOP
        v_target_acct := ledger._resolve_gl_rule(
          p_tenant_id, '320', v_tax_class, NULL,
          CASE v_dp.payment_method
            WHEN '1' THEN 'CASH'
            WHEN '2' THEN 'CHECK_BOX'
            WHEN '3' THEN 'CARD_CLEARING'
            ELSE 'BANK'
          END,
          v_doc.posting_date
        );
        v_line_no := v_line_no + 1;
        INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
        VALUES (p_tenant_id, v_je_id, v_line_no, v_target_acct,
                CASE WHEN v_dp.amount_agorot > 0 THEN 'DEBIT' ELSE 'CREDIT' END,
                ABS(v_dp.amount_agorot));
      END LOOP;
    ELSE
      IF v_doc.total_inc_vat_agorot <> 0 THEN
        v_line_no := v_line_no + 1;
        INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
        VALUES (
          p_tenant_id, v_je_id, v_line_no, v_cust.gl_account_id,
          CASE
            WHEN (v_doc.doc_type = '330') <> (v_doc.total_inc_vat_agorot < 0) THEN 'CREDIT'
            ELSE 'DEBIT'
          END,
          ABS(v_doc.total_inc_vat_agorot)
        );
      END IF;
    END IF;

    -- Document discount line (if > 0) -> SALES_DISCOUNT contra-revenue
    IF v_doc.doc_discount_agorot > 0 THEN
      v_disc_acct := ledger._resolve_gl_rule(p_tenant_id, v_doc.doc_type, v_tax_class, NULL, 'SALES_DISCOUNT', v_doc.posting_date);
      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
      VALUES (p_tenant_id, v_je_id, v_line_no, v_disc_acct,
              CASE WHEN v_doc.doc_type = '330' THEN 'CREDIT' ELSE 'DEBIT' END,
              v_doc.doc_discount_agorot);
    END IF;

    -- Rounding adjustment line (if <> 0)
    IF v_doc.rounding_adjustment_agorot <> 0 THEN
      v_round_acct := ledger._resolve_gl_rule(p_tenant_id, v_doc.doc_type, v_tax_class, NULL, 'ROUNDING', v_doc.posting_date);
      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
      VALUES (
        p_tenant_id, v_je_id, v_line_no, v_round_acct,
        CASE WHEN (v_doc.doc_type = '330') <> (v_doc.rounding_adjustment_agorot < 0) THEN 'DEBIT' ELSE 'CREDIT' END,
        ABS(v_doc.rounding_adjustment_agorot)
      );
    END IF;

    -- Revenue & Output VAT per document_line + copy document_line_dimensions -> journal_line_dimensions!
    FOR v_dl IN
      SELECT dl.*, vr.report_in_pcn874, vr.pcn874_tx_type, vr.statutory_rate_bps,
             vr.deductible_num, vr.deductible_den
        FROM ledger.document_lines dl
        JOIN ledger.vat_rules vr ON vr.tenant_id = dl.tenant_id AND vr.id = dl.vat_rule_id
       WHERE dl.tenant_id = p_tenant_id AND dl.document_id = v_doc.id
       ORDER BY dl.line_no
    LOOP
      v_target_acct := COALESCE(
        v_dl.gl_account_override_id,
        ledger._resolve_gl_rule(p_tenant_id, v_doc.doc_type, v_tax_class, v_dl.item_family_code, 'REVENUE', v_doc.posting_date)
      );

      IF v_dl.line_total_ex_vat_agorot <> 0 THEN
        v_line_no := v_line_no + 1;
        INSERT INTO ledger.journal_lines (
          tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, source_doc_line_id
        ) VALUES (
          p_tenant_id, v_je_id, v_line_no, v_target_acct,
          CASE WHEN (v_doc.doc_type = '330') <> (v_dl.line_total_ex_vat_agorot < 0) THEN 'DEBIT' ELSE 'CREDIT' END,
          ABS(v_dl.line_total_ex_vat_agorot), v_dl.id
        ) RETURNING id INTO v_jl_id;

        -- Propagate document_line_dimensions -> journal_line_dimensions (v1.2!)
        INSERT INTO ledger.journal_line_dimensions (tenant_id, journal_line_id, dimension_id, dimension_value_id)
        SELECT p_tenant_id, v_jl_id, dld.dimension_id, dld.dimension_value_id
          FROM ledger.document_line_dimensions dld
         WHERE dld.tenant_id = p_tenant_id AND dld.document_line_id = v_dl.id;
      END IF;

      v_vat_jl_id := NULL;
      IF v_dl.line_vat_agorot <> 0 THEN
        v_line_no := v_line_no + 1;
        INSERT INTO ledger.journal_lines (
          tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, source_doc_line_id
        ) VALUES (
          p_tenant_id, v_je_id, v_line_no, v_vat_out_acct,
          CASE WHEN (v_doc.doc_type = '330') <> (v_dl.line_vat_agorot < 0) THEN 'DEBIT' ELSE 'CREDIT' END,
          ABS(v_dl.line_vat_agorot), v_dl.id
        ) RETURNING id INTO v_vat_jl_id;
      END IF;

      IF v_dl.report_in_pcn874 AND v_doc.vat_period_id IS NOT NULL THEN
        -- Effective net base after deterministic pro-rata doc discount allocation (R2-ADJ-15, Test #25!)
        v_eff_net := v_dl.line_total_ex_vat_agorot - v_dl.line_doc_discount_alloc_agorot;
        IF v_doc.doc_type = '330' THEN
          v_eff_net := -v_eff_net;
        END IF;
        INSERT INTO ledger.journal_vat_facts (
          tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
          pcn874_tx_type, counterparty_vat_id, doc_date, tax_point_date,
          doc_ref, base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
          rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot, allocation_number
        ) VALUES (
          p_tenant_id, v_je_id, v_vat_jl_id, v_doc.vat_period_id, v_dl.vat_rule_id,
          v_dl.pcn874_tx_type,
          COALESCE(v_cust.vat_id, '000000000'),
          v_doc.doc_date, COALESCE(v_doc.tax_point_date, v_doc.doc_date),
          v_doc.doc_no,
          v_eff_net,
          CASE WHEN v_doc.doc_type = '330' THEN -v_dl.line_vat_agorot ELSE v_dl.line_vat_agorot END,
          CASE WHEN v_doc.doc_type = '330' THEN -v_dl.line_vat_agorot ELSE v_dl.line_vat_agorot END,
          0,
          v_dl.vat_rate_bps_snapshot, 1, 1,
          p_alloc_no
        );
      END IF;
    END LOOP;

  -- === RECEIPTS (400/405) ===
  ELSIF v_doc.doc_type IN ('400','405') THEN
    FOR v_dp IN
      SELECT * FROM ledger.document_payments
       WHERE tenant_id = p_tenant_id AND document_id = v_doc.id
       ORDER BY payment_line_no
    LOOP
      v_target_acct := ledger._resolve_gl_rule(
        p_tenant_id, v_doc.doc_type, v_tax_class, NULL,
        CASE v_dp.payment_method
          WHEN '1' THEN 'CASH'
          WHEN '2' THEN 'CHECK_BOX'
          WHEN '3' THEN 'CARD_CLEARING'
          ELSE 'BANK'
        END,
        v_doc.posting_date
      );
      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, line_value_date)
      VALUES (p_tenant_id, v_je_id, v_line_no, v_target_acct,
              CASE WHEN v_dp.amount_agorot > 0 THEN 'DEBIT' ELSE 'CREDIT' END,
              ABS(v_dp.amount_agorot), v_dp.due_date);
    END LOOP;

    IF v_doc.withholding_tax_agorot > 0 THEN
      v_wht_rec_acct := ledger._resolve_gl_rule(p_tenant_id, v_doc.doc_type, v_tax_class, NULL, 'WITHHOLDING_RECEIVABLE', v_doc.posting_date);
      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
      VALUES (p_tenant_id, v_je_id, v_line_no, v_wht_rec_acct, 'DEBIT', v_doc.withholding_tax_agorot);
    END IF;

    v_line_no := v_line_no + 1;
    INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
    VALUES (p_tenant_id, v_je_id, v_line_no, v_cust.gl_account_id, 'CREDIT',
            v_doc.total_inc_vat_agorot + v_doc.withholding_tax_agorot);

  -- === BANK DEPOSIT (420) ===
  ELSIF v_doc.doc_type = '420' THEN
    FOR v_dp IN
      SELECT * FROM ledger.document_payments
       WHERE tenant_id = p_tenant_id AND document_id = v_doc.id
       ORDER BY payment_line_no
    LOOP
      -- DR BANK_CUSTODY (or BANK for cash), CR CHECK_BOX (or CASH)
      v_target_acct := ledger._resolve_gl_rule(
        p_tenant_id, '420', 'INTERNAL', NULL,
        CASE WHEN v_dp.payment_method = '2' THEN 'BANK_CUSTODY' ELSE 'BANK' END,
        v_doc.posting_date
      );
      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, line_value_date)
      VALUES (p_tenant_id, v_je_id, v_line_no, v_target_acct, 'DEBIT', ABS(v_dp.amount_agorot), v_dp.due_date);

      v_target_acct := ledger._resolve_gl_rule(
        p_tenant_id, '420', 'INTERNAL', NULL,
        CASE WHEN v_dp.payment_method = '2' THEN 'CHECK_BOX' ELSE 'CASH' END,
        v_doc.posting_date
      );
      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, line_value_date)
      VALUES (p_tenant_id, v_je_id, v_line_no, v_target_acct, 'CREDIT', ABS(v_dp.amount_agorot), v_dp.due_date);
    END LOOP;

  -- === SUPPLIER INVOICE (700) & SUPPLIER CREDIT (710) — INCLUDING REVERSE CHARGE M+C & OVERRIDE DED=0! ===
  ELSIF v_doc.doc_type IN ('700','710') THEN
    -- Supplier AP line (for reverse charge 700, supplier is paid EX-VAT because buyer self-assesses M+C!)
    v_line_no := v_line_no + 1;
    INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
    VALUES (
      p_tenant_id, v_je_id, v_line_no, v_sup.gl_account_id,
      CASE WHEN v_doc.doc_type = '710' THEN 'DEBIT' ELSE 'CREDIT' END,
      CASE WHEN v_doc.is_reverse_charge THEN ABS(v_doc.amount_after_discount_agorot) ELSE ABS(v_doc.total_inc_vat_agorot) END
    );

    IF v_doc.doc_discount_agorot > 0 THEN
      v_disc_acct := ledger._resolve_gl_rule(p_tenant_id, v_doc.doc_type, v_tax_class, NULL, 'PURCHASE_DISCOUNT', v_doc.posting_date);
      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
      VALUES (p_tenant_id, v_je_id, v_line_no, v_disc_acct,
              CASE WHEN v_doc.doc_type = '710' THEN 'DEBIT' ELSE 'CREDIT' END,
              v_doc.doc_discount_agorot);
    END IF;

    IF v_doc.rounding_adjustment_agorot <> 0 THEN
      v_round_acct := ledger._resolve_gl_rule(p_tenant_id, v_doc.doc_type, v_tax_class, NULL, 'ROUNDING', v_doc.posting_date);
      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
      VALUES (p_tenant_id, v_je_id, v_line_no, v_round_acct,
              CASE WHEN (v_doc.doc_type = '710') <> (v_doc.rounding_adjustment_agorot < 0) THEN 'CREDIT' ELSE 'DEBIT' END,
              ABS(v_doc.rounding_adjustment_agorot));
    END IF;

    FOR v_dl IN
      SELECT dl.*, vr.report_in_pcn874, vr.pcn874_tx_type, vr.statutory_rate_bps,
             vr.deductible_num, vr.deductible_den, vr.default_input_category
        FROM ledger.document_lines dl
        JOIN ledger.vat_rules vr ON vr.tenant_id = dl.tenant_id AND vr.id = dl.vat_rule_id
       WHERE dl.tenant_id = p_tenant_id AND dl.document_id = v_doc.id
       ORDER BY dl.line_no
    LOOP
      v_target_acct := COALESCE(
        v_dl.gl_account_override_id,
        ledger._resolve_gl_rule(p_tenant_id, v_doc.doc_type, v_tax_class, v_dl.item_family_code, 'EXPENSE', v_doc.posting_date)
      );

      -- Enforce deductible_num = 0 when OVERRIDE_AP_UNVERIFIED forced! (R2-ADJ-13, Test #24!)
      v_ded_num := CASE WHEN p_force_zero_deductible THEN 0 ELSE v_dl.deductible_num END;
      v_ded_den := v_dl.deductible_den;
      v_ded_vat := ledger.calc_reg18_deductible_vat(v_dl.line_vat_agorot, v_ded_num, v_ded_den);
      v_nonded_vat := v_dl.line_vat_agorot - v_ded_vat;
      v_in_cat := COALESCE(v_dl.input_category_override, v_dl.default_input_category, 'OTHER');

      -- Expense line includes non-deductible VAT!
      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (
        tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, source_doc_line_id
      ) VALUES (
        p_tenant_id, v_je_id, v_line_no, v_target_acct,
        CASE WHEN v_doc.doc_type = '710' THEN 'CREDIT' ELSE 'DEBIT' END,
        ABS(v_dl.line_total_ex_vat_agorot + v_nonded_vat), v_dl.id
      ) RETURNING id INTO v_jl_id;

      INSERT INTO ledger.journal_line_dimensions (tenant_id, journal_line_id, dimension_id, dimension_value_id)
      SELECT p_tenant_id, v_jl_id, dld.dimension_id, dld.dimension_value_id
        FROM ledger.document_line_dimensions dld
       WHERE dld.tenant_id = p_tenant_id AND dld.document_line_id = v_dl.id;

      -- Reverse-Charge 700 (Buyer side): generates BOTH M (output VAT credit) AND C (input VAT debit)! (Test #24!)
      IF v_doc.is_reverse_charge AND v_doc.doc_type = '700' AND v_dl.line_vat_agorot > 0 THEN
        -- M Output VAT Credit
        v_line_no := v_line_no + 1;
        INSERT INTO ledger.journal_lines (
          tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, source_doc_line_id
        ) VALUES (p_tenant_id, v_je_id, v_line_no, v_vat_out_acct, 'CREDIT', v_dl.line_vat_agorot, v_dl.id)
        RETURNING id INTO v_vat_jl_id;

        -- Lookup M rule for tenant
        INSERT INTO ledger.journal_vat_facts (
          tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
          pcn874_tx_type, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
          base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
          rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot, allocation_number
        )
        SELECT p_tenant_id, v_je_id, v_vat_jl_id, v_doc.vat_period_id, vr_m.id,
               'M', COALESCE(v_sup.vat_id, '000000000'), v_doc.doc_date, COALESCE(v_doc.tax_point_date, v_doc.doc_date),
               v_doc.supplier_doc_no,
               v_dl.line_total_ex_vat_agorot - v_dl.line_doc_discount_alloc_agorot,
               v_dl.line_vat_agorot, v_dl.line_vat_agorot, 0,
               v_dl.vat_rate_bps_snapshot, 1, 1, v_doc.supplier_allocation_number_full
          FROM ledger.vat_rules vr_m
         WHERE vr_m.tenant_id = p_tenant_id AND vr_m.pcn874_tx_type = 'M'
         LIMIT 1
        RETURNING id INTO v_m_fact_id;

        IF v_m_fact_id IS NULL THEN
          RAISE EXCEPTION 'Missing vat_rule with pcn874_tx_type = M for reverse-charge 700' USING ERRCODE = 'P0002';
        END IF;

        -- C Input VAT Debit
        IF v_ded_vat > 0 THEN
          v_line_no := v_line_no + 1;
          INSERT INTO ledger.journal_lines (
            tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, source_doc_line_id
          ) VALUES (
            p_tenant_id, v_je_id, v_line_no,
            CASE WHEN v_in_cat = 'EQUIPMENT' THEN v_vat_in_eqp ELSE v_vat_in_oth END,
            'DEBIT', v_ded_vat, v_dl.id
          ) RETURNING id INTO v_vat_jl_id;

          INSERT INTO ledger.journal_vat_facts (
            tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
            pcn874_tx_type, input_category, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
            base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
            rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot,
            allocation_number, pair_fact_id
          )
          SELECT p_tenant_id, v_je_id, v_vat_jl_id, v_doc.vat_period_id, vr_c.id,
                 'C', v_in_cat, COALESCE(v_sup.vat_id, '000000000'), v_doc.doc_date, COALESCE(v_doc.tax_point_date, v_doc.doc_date),
                 v_doc.supplier_doc_no,
                 v_dl.line_total_ex_vat_agorot - v_dl.line_doc_discount_alloc_agorot,
                 v_dl.line_vat_agorot, v_ded_vat, v_nonded_vat,
                 v_dl.vat_rate_bps_snapshot, v_ded_num, v_ded_den,
                 v_doc.supplier_allocation_number_full, v_m_fact_id
            FROM ledger.vat_rules vr_c
           WHERE vr_c.tenant_id = p_tenant_id AND vr_c.pcn874_tx_type = 'C'
           LIMIT 1;
        END IF;

      ELSE
        -- Standard 700/710 Input VAT
        v_vat_jl_id := NULL;
        IF v_ded_vat <> 0 THEN
          v_line_no := v_line_no + 1;
          INSERT INTO ledger.journal_lines (
            tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, source_doc_line_id
          ) VALUES (
            p_tenant_id, v_je_id, v_line_no,
            CASE
              WHEN v_dl.pcn874_tx_type = 'R' AND v_in_cat = 'OTHER' AND v_vat_in_imp IS NOT NULL THEN v_vat_in_imp
              WHEN v_in_cat = 'EQUIPMENT' THEN v_vat_in_eqp
              ELSE v_vat_in_oth
            END,
            CASE WHEN v_doc.doc_type = '710' THEN 'CREDIT' ELSE 'DEBIT' END,
            ABS(v_ded_vat), v_dl.id
          ) RETURNING id INTO v_vat_jl_id;
        END IF;

        IF v_dl.report_in_pcn874 AND v_doc.vat_period_id IS NOT NULL THEN
          v_eff_net := v_dl.line_total_ex_vat_agorot - v_dl.line_doc_discount_alloc_agorot;
          IF v_doc.doc_type = '710' THEN v_eff_net := -v_eff_net; END IF;
          INSERT INTO ledger.journal_vat_facts (
            tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
            pcn874_tx_type, input_category, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
            base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
            rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot,
            allocation_number, customs_declaration_no
          ) VALUES (
            p_tenant_id, v_je_id, v_vat_jl_id, v_doc.vat_period_id, v_dl.vat_rule_id,
            v_dl.pcn874_tx_type, v_in_cat, COALESCE(v_sup.vat_id, '000000000'),
            v_doc.doc_date, COALESCE(v_doc.tax_point_date, v_doc.doc_date),
            v_doc.supplier_doc_no,
            v_eff_net,
            CASE WHEN v_doc.doc_type = '710' THEN -v_dl.line_vat_agorot ELSE v_dl.line_vat_agorot END,
            CASE WHEN v_doc.doc_type = '710' THEN -v_ded_vat ELSE v_ded_vat END,
            CASE WHEN v_doc.doc_type = '710' THEN -v_nonded_vat ELSE v_nonded_vat END,
            v_dl.vat_rate_bps_snapshot, v_ded_num, v_ded_den,
            v_doc.supplier_allocation_number_full, v_doc.customs_declaration_no
          );
        END IF;
      END IF;
    END LOOP;
  END IF;

  -- Post atomically through Ring 1's private _post_entry_internal(..., true, NULL)!
  v_entry_no := ledger._post_entry_internal(
    p_tenant_id, v_je_id, p_actor_user_id, p_api_key_id, NULL, true, NULL
  );

  RETURN v_entry_no;
END;
$$;
ALTER FUNCTION ledger._post_document_to_gl(UUID, UUID, UUID, UUID, VARCHAR(30), BOOLEAN) OWNER TO il_erp_guard;

-- 5.3 Primary Atomic Document Engine: finalize_document()
--     Strictly obeys Canonical Lock Order (00-skeleton-design.md §4)!
CREATE OR REPLACE FUNCTION ledger.finalize_document(
  p_tenant_id         UUID,
  p_doc_id            UUID,
  p_actor_user_id     UUID,
  p_api_key_id        UUID DEFAULT NULL,
  p_approval_token_id UUID DEFAULT NULL,
  p_override_token_id UUID DEFAULT NULL
)
RETURNS TABLE (
  final_status        TEXT,
  doc_no              VARCHAR(20),
  journal_entry_no    BIGINT,
  shaam_allocation_id UUID
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant         UUID := ledger.current_tenant_id();
  v_doc                ledger.documents%ROWTYPE;
  v_tenant             ledger.tenants%ROWTYPE;
  v_meta               ledger.software_release_metadata%ROWTYPE;
  v_cust               ledger.customers%ROWTYPE;
  v_credit_group_id    UUID;
  v_billing_cust       ledger.customers%ROWTYPE;
  v_sup                ledger.suppliers%ROWTYPE;
  v_series             ledger.document_series%ROWTYPE;
  v_next_num           BIGINT;
  v_doc_no             VARCHAR(20);
  v_d110_sum           BIGINT;
  v_d110_cnt           BIGINT;
  v_d120_sum           BIGINT;
  v_d120_cnt           BIGINT;
  v_cash_sum           BIGINT;
  v_shaam_env          TEXT;
  v_min_amt            ledger.shaam_minimum_amounts%ROWTYPE;
  v_needs_shaam        BOOLEAN := false;
  v_force_zero_ded     BOOLEAN := false;
  v_ap_verified        BOOLEAN := false;
  v_tok                RECORD;
  v_alloc_id           UUID := NULL;
  v_je_no              BIGINT := NULL;
  v_sw_num             TEXT;
  v_shaam_inv_id       VARCHAR(50);
  v_req_payload        JSONB;
  v_deal_key           TEXT;
  v_deal_total         BIGINT;
  v_deal_party         TEXT;
  v_cash_thresh        ledger.cash_law_thresholds%ROWTYPE;
  v_cur_cum_cash       BIGINT;
  v_allowed_cash       BIGINT;
  v_obligo_now         BIGINT;
  v_src_line           RECORD;
  v_already_linked     BIGINT;
  v_332_src            RECORD;
  v_332_used           BIGINT;
  v_chk                RECORD;
  v_next_ev_seq        INT;
  v_snap_addr          ledger.customer_addresses%ROWTYPE;
  -- Largest Remainder doc discount allocation variables
  v_rem_disc           BIGINT;
  v_abs_total_lines    BIGINT;
  v_dl_rec             RECORD;
  v_alloc_amt          BIGINT;
  v_sum_alloc          BIGINT := 0;
  v_disc_sign          INT;
  v_max_rem_line_id    UUID;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  -- Lightweight pre-read of target DRAFT doc to gather FK IDs for canonical ascending lock acquisition
  SELECT * INTO v_doc FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Document % not found', p_doc_id USING ERRCODE = 'P0002';
  END IF;
  IF v_doc.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'Document % is already % (doc_no=%)', p_doc_id, v_doc.status, v_doc.doc_no
      USING ERRCODE = '23514';
  END IF;

  -- Rank 1: tenants (FOR KEY SHARE — compatible with _post_entry_internal's FOR NO KEY UPDATE, 0 lock-upgrade deadlocks!)
  SELECT * INTO v_tenant FROM ledger.tenants WHERE id = p_tenant_id FOR KEY SHARE;
  SELECT * INTO v_meta   FROM ledger.software_release_metadata WHERE id = true;
  v_shaam_env := CASE WHEN v_tenant.environment = 'LIVE' THEN 'PRODUCTION' ELSE 'SANDBOX' END;

  -- Rank 2: users (FOR KEY SHARE)
  PERFORM 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR KEY SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Actor user % missing or inactive', p_actor_user_id USING ERRCODE = '42501';
  END IF;

  -- Rank 4: fiscal_periods (FOR SHARE — lock VAT period & posting period in ORDER BY id!)
  PERFORM 1
    FROM ledger.fiscal_periods
   WHERE tenant_id = p_tenant_id
     AND (id = v_doc.vat_period_id OR (period_kind = 'REGULAR' AND v_doc.posting_date BETWEEN start_date AND end_date))
   ORDER BY id
   FOR SHARE;

  -- Rank 11: customers [credit_group] FOR UPDATE (serializes concurrent obligo checks — Test #20!)
  IF v_doc.customer_id IS NOT NULL THEN
    SELECT * INTO v_cust FROM ledger.customers WHERE tenant_id = p_tenant_id AND id = v_doc.customer_id;
    v_credit_group_id := COALESCE(v_cust.billing_customer_id, v_cust.id);
    SELECT * INTO v_billing_cust
      FROM ledger.customers
     WHERE tenant_id = p_tenant_id AND id = v_credit_group_id
     FOR UPDATE;
  END IF;

  -- Rank 13: suppliers FOR SHARE
  IF v_doc.supplier_id IS NOT NULL THEN
    SELECT * INTO v_sup
      FROM ledger.suppliers
     WHERE tenant_id = p_tenant_id AND id = v_doc.supplier_id
     FOR SHARE;
  END IF;

  -- Rank 25: document_series FOR UPDATE (gap-free numbering! Test #18!)
  IF v_doc.series_id IS NULL THEN
    SELECT * INTO v_series
      FROM ledger.document_series
     WHERE tenant_id = p_tenant_id
       AND doc_type = v_doc.doc_type
       AND is_default = true
       AND is_active = true
     ORDER BY id
     LIMIT 1
     FOR UPDATE;
  ELSE
    SELECT * INTO v_series
      FROM ledger.document_series
     WHERE tenant_id = p_tenant_id AND id = v_doc.series_id AND doc_type = v_doc.doc_type AND is_active = true
     FOR UPDATE;
  END IF;

  IF v_series.id IS NULL THEN
    RAISE EXCEPTION 'No active document_series found for doc_type %', v_doc.doc_type USING ERRCODE = 'P0002';
  END IF;

  -- Rank 26: documents (lock this doc AND any source docs in document_line_links in ORDER BY id FOR UPDATE!)
  PERFORM 1
    FROM ledger.documents
   WHERE tenant_id = p_tenant_id
     AND id IN (
       SELECT p_doc_id
       UNION
       SELECT dll.source_doc_id
         FROM ledger.document_line_links dll
        WHERE dll.tenant_id = p_tenant_id AND dll.target_doc_id = p_doc_id
     )
   ORDER BY id
   FOR UPDATE;

  -- Re-read doc under lock
  SELECT * INTO v_doc FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id;
  IF v_doc.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'Concurrent finalization detected on document %', p_doc_id USING ERRCODE = '40001';
  END IF;

  -- Rank 27: Lock source document_lines (ORDER BY id FOR UPDATE) to serialize over-fulfillment races! (Test #19!)
  PERFORM 1
    FROM ledger.document_lines
   WHERE tenant_id = p_tenant_id
     AND id IN (
       SELECT dll.source_line_id
         FROM ledger.document_line_links dll
        WHERE dll.tenant_id = p_tenant_id AND dll.target_doc_id = p_doc_id AND dll.source_line_id IS NOT NULL
     )
   ORDER BY id
   FOR UPDATE;

  -- Rank 28: Lock linked checks (ORDER BY id FOR UPDATE) to serialize double-deposit races! (Test #21!)
  PERFORM 1
    FROM ledger.checks
   WHERE tenant_id = p_tenant_id
     AND id IN (
       SELECT dp.check_id
         FROM ledger.document_payments dp
        WHERE dp.tenant_id = p_tenant_id AND dp.document_id = p_doc_id AND dp.check_id IS NOT NULL
     )
   ORDER BY id
   FOR UPDATE;

  -- Validate delivery note dispatch_timestamp (R2-ADJ-18, Test #9)
  IF v_doc.doc_type IN ('200','205') AND v_doc.dispatch_timestamp IS NULL THEN
    RAISE EXCEPTION 'DISPATCH_TIMESTAMP_REQUIRED: Delivery note (%) requires dispatch_timestamp', v_doc.doc_type
      USING ERRCODE = '23514';
  END IF;

  -- Validate D110 totals + rounding_adjustment_agorot against C100[1219] (R2-ADJ-01, Test #3!)
  SELECT COUNT(*), COALESCE(SUM(line_total_ex_vat_agorot), 0)
    INTO v_d110_cnt, v_d110_sum
    FROM ledger.document_lines
   WHERE tenant_id = p_tenant_id AND document_id = p_doc_id;

  IF v_doc.doc_type NOT IN ('400','405','410','420') THEN
    IF v_d110_cnt = 0 THEN
      RAISE EXCEPTION 'Document type % requires at least 1 document_line', v_doc.doc_type USING ERRCODE = '23514';
    END IF;
    -- Enforce non-zero qty on live non-840 documents
    IF v_doc.doc_type <> '840' THEN
      PERFORM 1 FROM ledger.document_lines
       WHERE tenant_id = p_tenant_id AND document_id = p_doc_id AND quantity_scaled4 = 0;
      IF FOUND THEN
        RAISE EXCEPTION 'Live document type % cannot contain zero-quantity lines', v_doc.doc_type USING ERRCODE = '23514';
      END IF;
    END IF;
    IF v_d110_sum + v_doc.rounding_adjustment_agorot <> v_doc.amount_before_discount_agorot THEN
      RAISE EXCEPTION 'DOC_TOTAL_MISMATCH: SUM(D110) (%) + rounding (%) != amount_before_discount (%)',
        v_d110_sum, v_doc.rounding_adjustment_agorot, v_doc.amount_before_discount_agorot
        USING ERRCODE = '23514';
    END IF;
  END IF;

  -- Deterministic Pro-Rata Allocation of doc_discount_agorot to document_lines (Largest Remainder — R2-ADJ-15, Test #25!)
  IF v_doc.doc_discount_agorot > 0 AND v_d110_cnt > 0 THEN
    SELECT COALESCE(SUM(ABS(line_total_ex_vat_agorot)), 0)
      INTO v_abs_total_lines
      FROM ledger.document_lines
     WHERE tenant_id = p_tenant_id AND document_id = p_doc_id;

    IF v_abs_total_lines > 0 THEN
      v_sum_alloc := 0;
      -- Pass 1: floor share per line
      FOR v_dl_rec IN
        SELECT id, line_total_ex_vat_agorot,
               (v_doc.doc_discount_agorot::numeric * ABS(line_total_ex_vat_agorot)::numeric) / v_abs_total_lines::numeric AS exact_share
          FROM ledger.document_lines
         WHERE tenant_id = p_tenant_id AND document_id = p_doc_id
         ORDER BY line_no
      LOOP
        v_alloc_amt := FLOOR(v_dl_rec.exact_share)::bigint;
        v_sum_alloc := v_sum_alloc + v_alloc_amt;
        UPDATE ledger.document_lines
           SET line_doc_discount_alloc_agorot = v_alloc_amt
         WHERE tenant_id = p_tenant_id AND id = v_dl_rec.id;
      END LOOP;

      -- Pass 2: distribute remaining agorot by largest fractional remainder (tie-break by line_no ASC)
      v_rem_disc := v_doc.doc_discount_agorot - v_sum_alloc;
      IF v_rem_disc > 0 THEN
        FOR v_dl_rec IN
          SELECT id
            FROM ledger.document_lines
           WHERE tenant_id = p_tenant_id AND document_id = p_doc_id
           ORDER BY ((v_doc.doc_discount_agorot::numeric * ABS(line_total_ex_vat_agorot)::numeric) % v_abs_total_lines::numeric) DESC,
                    line_no ASC
           LIMIT v_rem_disc
        LOOP
          UPDATE ledger.document_lines
             SET line_doc_discount_alloc_agorot = line_doc_discount_alloc_agorot + 1
           WHERE tenant_id = p_tenant_id AND id = v_dl_rec.id;
        END LOOP;
      END IF;
    END IF;
  END IF;

  -- Validate D120 payments sum against C100[1223] (for 320/400/405/410/420)
  SELECT COUNT(*), COALESCE(SUM(amount_agorot), 0),
         COALESCE(SUM(amount_agorot) FILTER (WHERE payment_method = '1'), 0)
    INTO v_d120_cnt, v_d120_sum, v_cash_sum
    FROM ledger.document_payments
   WHERE tenant_id = p_tenant_id AND document_id = p_doc_id;

  IF v_doc.doc_type IN ('320','400','405','410','420') THEN
    IF v_d120_cnt = 0 THEN
      RAISE EXCEPTION 'Document type % requires at least 1 document_payments line', v_doc.doc_type USING ERRCODE = '23514';
    END IF;
    IF v_d120_sum <> v_doc.total_inc_vat_agorot THEN
      RAISE EXCEPTION 'D120_SUM_MISMATCH: SUM(document_payments) (%) != total_inc_vat_agorot (%)',
        v_d120_sum, v_doc.total_inc_vat_agorot
        USING ERRCODE = '23514';
    END IF;
  END IF;

  -- Validate N:M line fulfillment ceilings (R2-ADJ-10, Test #19!)
  FOR v_src_line IN
    SELECT dll.source_line_id, dll.link_kind, dll.linked_qty_scaled4, dll.override_approval_token_id,
           sl.quantity_scaled4 AS orig_qty
      FROM ledger.document_line_links dll
      JOIN ledger.document_lines sl
        ON sl.tenant_id = dll.tenant_id AND sl.id = dll.source_line_id
     WHERE dll.tenant_id = p_tenant_id
       AND dll.target_doc_id = p_doc_id
       AND dll.source_line_id IS NOT NULL
       AND dll.link_kind IN ('FULFILLMENT', 'CONSOLIDATION', 'RESERVATION_FULFILLMENT')
  LOOP
    SELECT COALESCE(SUM(dll2.linked_qty_scaled4), 0) INTO v_already_linked
      FROM ledger.document_line_links dll2
      JOIN ledger.documents td
        ON td.tenant_id = dll2.tenant_id AND td.id = dll2.target_doc_id
     WHERE dll2.tenant_id = p_tenant_id
       AND dll2.source_line_id = v_src_line.source_line_id
       AND dll2.link_kind IN ('FULFILLMENT', 'CONSOLIDATION', 'RESERVATION_FULFILLMENT')
       AND td.status IN ('FINALIZED', 'PENDING_SHAAM')
       AND td.id <> p_doc_id;

    IF ABS(v_already_linked + v_src_line.linked_qty_scaled4) > ABS(v_src_line.orig_qty) THEN
      IF v_src_line.override_approval_token_id IS NULL THEN
        RAISE EXCEPTION 'OVER_FULFILLMENT: source line % qty=% already_linked=% requested=%',
          v_src_line.source_line_id, v_src_line.orig_qty, v_already_linked, v_src_line.linked_qty_scaled4
          USING ERRCODE = '23514';
      END IF;
    END IF;
  END LOOP;

  -- Validate Proforma 332 conversion ceiling (R2-ADJ-04, Test #12!)
  FOR v_332_src IN
    SELECT dll.source_doc_id, dll.linked_amount_agorot, sd.amount_after_discount_agorot AS src_net
      FROM ledger.document_line_links dll
      JOIN ledger.documents sd
        ON sd.tenant_id = dll.tenant_id AND sd.id = dll.source_doc_id
     WHERE dll.tenant_id = p_tenant_id
       AND dll.target_doc_id = p_doc_id
       AND dll.link_kind = 'PROFORMA_CONVERT'
       AND sd.doc_type = '332'
  LOOP
    SELECT COALESCE(SUM(dll2.linked_amount_agorot), 0) INTO v_332_used
      FROM ledger.document_line_links dll2
      JOIN ledger.documents td
        ON td.tenant_id = dll2.tenant_id AND td.id = dll2.target_doc_id
     WHERE dll2.tenant_id = p_tenant_id
       AND dll2.source_doc_id = v_332_src.source_doc_id
       AND dll2.link_kind = 'PROFORMA_CONVERT'
       AND td.status IN ('FINALIZED', 'PENDING_SHAAM')
       AND td.id <> p_doc_id;

    IF v_332_used + COALESCE(v_332_src.linked_amount_agorot, v_doc.amount_after_discount_agorot) > v_332_src.src_net THEN
      RAISE EXCEPTION 'PROFORMA_332_CEILING_EXCEEDED: converted total exceeds 332 net %', v_332_src.src_net
        USING ERRCODE = '23514';
    END IF;
  END LOOP;

  -- Validate Israeli Cash Reduction Law (Aug 2022+) with Cumulative Deal Ledger! (R2-ADJ-06, Test #8!)
  IF v_cash_sum > 0 AND v_doc.doc_type IN ('320','400','405','410') THEN
    v_deal_party := CASE WHEN v_cust.id IS NOT NULL AND v_cust.customer_kind = 'TOURIST' THEN 'TOURIST' ELSE 'DEALER_ANY' END;

    SELECT * INTO v_cash_thresh
      FROM ledger.cash_law_thresholds
     WHERE deal_party_kind = v_deal_party
       AND v_doc.doc_date >= effective_from
       AND (effective_to IS NULL OR v_doc.doc_date <= effective_to)
     LIMIT 1;

    -- Determine deal_key & deal_total_inc_vat_agorot (from PAYMENT_AGAINST link if present, else self/unlinked)
    SELECT dll.source_doc_id::text, sd.total_inc_vat_agorot
      INTO v_deal_key, v_deal_total
      FROM ledger.document_line_links dll
      JOIN ledger.documents sd ON sd.tenant_id = dll.tenant_id AND sd.id = dll.source_doc_id
     WHERE dll.tenant_id = p_tenant_id AND dll.target_doc_id = p_doc_id AND dll.link_kind = 'PAYMENT_AGAINST'
     LIMIT 1;

    IF v_deal_key IS NULL THEN
      IF v_doc.doc_type = '320' THEN
        v_deal_key := p_doc_id::text;
        v_deal_total := v_doc.total_inc_vat_agorot;
      ELSE
        v_deal_key := 'UNLINKED:' || COALESCE(v_doc.customer_id::text, 'ANON') || ':' || v_doc.doc_date::text;
        v_deal_total := v_doc.total_inc_vat_agorot;
      END IF;
    END IF;

    -- Upsert & lock cash_law_deal_ledger row FOR UPDATE to serialize concurrent split receipts!
    INSERT INTO ledger.cash_law_deal_ledger (
      tenant_id, deal_key, deal_party_kind, deal_total_inc_vat_agorot, cumulative_cash_agorot, last_receipt_doc_id
    ) VALUES (
      p_tenant_id, v_deal_key, v_deal_party, v_deal_total, 0, p_doc_id
    ) ON CONFLICT (tenant_id, deal_key) DO NOTHING;

    SELECT cumulative_cash_agorot, deal_total_inc_vat_agorot
      INTO v_cur_cum_cash, v_deal_total
      FROM ledger.cash_law_deal_ledger
     WHERE tenant_id = p_tenant_id AND deal_key = v_deal_key
     FOR UPDATE;

    -- Legal formula (Aug 2022+):
    -- IF deal_total <= max_cash (6,000 ILS / 40,000 tourist) -> 100% cash allowed
    -- IF deal_total >  max_cash -> cap = LEAST(max_cash, deal_total * 10%)!
    IF v_deal_total <= v_cash_thresh.max_cash_agorot THEN
      v_allowed_cash := v_deal_total;
    ELSE
      v_allowed_cash := LEAST(
        v_cash_thresh.max_cash_agorot,
        (v_deal_total * v_cash_thresh.pct_cap_bps) / 10000
      );
    END IF;

    IF (v_cur_cum_cash + v_cash_sum) > v_allowed_cash THEN
      RAISE EXCEPTION 'CASH_LAW_LIMIT_EXCEEDED: cumulative cash % (existing % + new %) exceeds legal limit % for deal total % (%)',
        v_cur_cum_cash + v_cash_sum, v_cur_cum_cash, v_cash_sum, v_allowed_cash, v_deal_total, v_deal_party
        USING ERRCODE = '23514';
    END IF;

    UPDATE ledger.cash_law_deal_ledger
       SET cumulative_cash_agorot = v_cur_cum_cash + v_cash_sum,
           last_receipt_doc_id    = p_doc_id,
           updated_at             = now()
     WHERE tenant_id = p_tenant_id AND deal_key = v_deal_key;
  END IF;

  -- Validate Customer Credit Limit & Hold at billing_customer_id group level (R2-ADJ-12, Test #20!)
  IF v_doc.customer_id IS NOT NULL
     AND v_doc.doc_type IN ('100','200','305','310')
     AND v_series.series_purpose <> 'NON_SALE_DELIVERY' THEN
    IF v_billing_cust.credit_hold OR v_billing_cust.credit_limit_agorot IS NOT NULL THEN
      SELECT COALESCE(total_obligo_agorot, 0) INTO v_obligo_now
        FROM ledger.v_customer_obligo
       WHERE tenant_id = p_tenant_id AND credit_group_id = v_credit_group_id;

      IF v_billing_cust.credit_hold
         OR (v_billing_cust.credit_limit_agorot IS NOT NULL AND (v_obligo_now + v_doc.total_inc_vat_agorot) > v_billing_cust.credit_limit_agorot) THEN
        IF p_override_token_id IS NULL THEN
          RAISE EXCEPTION 'CREDIT_LIMIT_EXCEEDED: credit_group % obligo % + doc % exceeds limit % (hold=%)',
            v_credit_group_id, v_obligo_now, v_doc.total_inc_vat_agorot, v_billing_cust.credit_limit_agorot, v_billing_cust.credit_hold
            USING ERRCODE = '23514';
        END IF;

        SELECT action_type, consumed_at, expires_at INTO v_tok
          FROM ledger.approval_tokens
         WHERE tenant_id = p_tenant_id AND id = p_override_token_id
         FOR UPDATE;
        IF NOT FOUND OR v_tok.action_type <> 'OVERRIDE_CREDIT_HOLD' OR v_tok.consumed_at IS NOT NULL OR v_tok.expires_at <= now() THEN
          RAISE EXCEPTION 'Invalid OVERRIDE_CREDIT_HOLD approval token' USING ERRCODE = '42501';
        END IF;
        UPDATE ledger.approval_tokens SET consumed_at = now() WHERE tenant_id = p_tenant_id AND id = p_override_token_id;
      END IF;
    END IF;
  END IF;

  -- Lookup SHAAM minimum threshold for doc_date
  SELECT *
    INTO v_min_amt
    FROM ledger.shaam_minimum_amounts
   WHERE shaam_env = v_shaam_env
     AND v_doc.doc_date >= effective_from
     AND (effective_to IS NULL OR v_doc.doc_date <= effective_to)
   LIMIT 1;

  -- Universal Supplier 700 SHAAM Allocation Gate (R2-ADJ-13, Test #24!)
  IF v_doc.doc_type = '700' AND v_sup.supplier_kind = 'LOCAL' AND NOT v_doc.is_reverse_charge AND v_min_amt.min_vat_amount_agorot IS NOT NULL THEN
    IF v_doc.vat_amount_agorot >= v_min_amt.min_vat_amount_agorot
       OR v_doc.amount_after_discount_agorot >= v_min_amt.min_net_reference_agorot THEN
      -- Check if verified via ap_inbox_invoices (matching supplier & allocation)
      SELECT EXISTS (
        SELECT 1 FROM ledger.ap_inbox_invoices api
         WHERE api.tenant_id = p_tenant_id
           AND api.shaam_verify_status = 'VERIFIED_MATCH'
           AND api.shaam_confirmation_number_full = v_doc.supplier_allocation_number_full
           AND api.recipient_vat_id_extracted IN (v_tenant.vat_id, COALESCE(v_tenant.shaam_union_vat_id, v_tenant.vat_id))
      ) INTO v_ap_verified;

      IF NOT v_ap_verified THEN
        IF p_override_token_id IS NULL THEN
          RAISE EXCEPTION 'AP_SHAAM_VERIFICATION_REQUIRED: Supplier 700 above SHAAM threshold requires VERIFIED_MATCH allocation or OVERRIDE_AP_UNVERIFIED token'
            USING ERRCODE = '23514';
        END IF;

        SELECT action_type, consumed_at, expires_at INTO v_tok
          FROM ledger.approval_tokens
         WHERE tenant_id = p_tenant_id AND id = p_override_token_id
         FOR UPDATE;
        IF NOT FOUND OR v_tok.action_type <> 'OVERRIDE_AP_UNVERIFIED' OR v_tok.consumed_at IS NOT NULL OR v_tok.expires_at <= now() THEN
          RAISE EXCEPTION 'Invalid OVERRIDE_AP_UNVERIFIED approval token' USING ERRCODE = '42501';
        END IF;
        UPDATE ledger.approval_tokens SET consumed_at = now() WHERE tenant_id = p_tenant_id AND id = p_override_token_id;
        -- CRITICAL STATUTORY RULE: Override without verified allocation FORCES 0% deductible input VAT!
        v_force_zero_ded := true;
      END IF;
    END IF;
  END IF;

  -- Validate 420 Bank Deposit Checks (no double-depositing! Test #21!)
  IF v_doc.doc_type = '420' THEN
    FOR v_chk IN
      SELECT c.*
        FROM ledger.document_payments dp
        JOIN ledger.checks c ON c.tenant_id = dp.tenant_id AND c.id = dp.check_id
       WHERE dp.tenant_id = p_tenant_id AND dp.document_id = p_doc_id AND dp.payment_method = '2'
       ORDER BY c.id
    LOOP
      IF v_chk.status NOT IN ('IN_DRAWER', 'BOUNCED') THEN
        RAISE EXCEPTION 'CHECK_ALREADY_DEPOSITED: Check % has status % and cannot be deposited in 420',
          v_chk.check_no_norm, v_chk.status
          USING ERRCODE = '23514';
      END IF;
    END LOOP;
  END IF;

  -- Allocate gap-free document number from locked document_series (Rank 25!)
  UPDATE ledger.document_series
     SET last_number = last_number + 1
   WHERE tenant_id = p_tenant_id AND id = v_series.id
   RETURNING last_number INTO v_next_num;

  v_doc_no := v_series.prefix || lpad(v_next_num::text, v_series.padding_width, '0');

  -- Freeze counterparty & shipping snapshot
  IF v_doc.shipping_address_id IS NOT NULL THEN
    SELECT * INTO v_snap_addr FROM ledger.customer_addresses
     WHERE tenant_id = p_tenant_id AND id = v_doc.shipping_address_id;
  END IF;

  -- Determine whether SHAAM v2 Outbox Allocation is required (305/310/320/332 to B2B_DEALER above threshold!)
  IF v_doc.doc_type IN ('305','310','320','332')
     AND v_cust.id IS NOT NULL
     AND v_cust.customer_kind = 'B2B_DEALER'
     AND NOT v_doc.is_reverse_charge
     AND v_min_amt.min_vat_amount_agorot IS NOT NULL THEN
    IF v_doc.force_shaam_allocation
       OR v_doc.vat_amount_agorot >= v_min_amt.min_vat_amount_agorot
       OR v_doc.amount_after_discount_agorot >= v_min_amt.min_net_reference_agorot THEN
      v_needs_shaam := true;
    END IF;
  END IF;

  IF v_needs_shaam THEN
    -- Transition DRAFT -> PENDING_SHAAM (0 GL, 0 PCN874, 0 PDF!)
    UPDATE ledger.documents
       SET series_id            = v_series.id,
           status               = 'PENDING_SHAAM',
           doc_no               = v_doc_no,
           doc_no_numeric       = v_next_num,
           issue_timestamp      = now(),
           pending_deadline_at  = now() + INTERVAL '72 hours',
           snapshot_name        = COALESCE(snapshot_name, v_cust.legal_name),
           snapshot_vat_id      = COALESCE(snapshot_vat_id, v_cust.vat_id),
           snapshot_account_key = COALESCE(snapshot_account_key, (SELECT account_no FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND id = v_cust.gl_account_id)),
           snapshot_dest_code   = COALESCE(snapshot_dest_code, v_snap_addr.dest_code),
           snapshot_gln_code    = COALESCE(snapshot_gln_code, v_snap_addr.gln_code),
           finalized_by         = p_actor_user_id,
           finalized_via_api_key_id = p_api_key_id,
           approval_token_id    = p_approval_token_id,
           credit_override_token_id = CASE WHEN p_override_token_id IS NOT NULL THEN p_override_token_id ELSE credit_override_token_id END
     WHERE tenant_id = p_tenant_id AND id = p_doc_id;

    -- accounting_software_number: V1 self-use ('00000000') sends tenants.vat_id! (R2-ADJ-17, Test #16!)
    v_sw_num := CASE WHEN v_meta.registration_cert_no = '00000000' THEN v_tenant.vat_id ELSE v_meta.registration_cert_no END;
    v_shaam_inv_id := v_doc.doc_type || '-' || v_doc_no;
    v_req_payload := jsonb_build_object(
      'invoice_id', v_shaam_inv_id,
      'invoice_type', v_doc.doc_type::int,
      'vat_number', v_tenant.vat_id,
      'customer_vat_number', v_cust.vat_id,
      'invoice_reference_number', v_doc_no,
      'invoice_date', v_doc.doc_date,
      'accounting_software_number', v_sw_num,
      'amount_before_discount', v_doc.amount_before_discount_agorot,
      'discount', v_doc.doc_discount_agorot,
      'payment_amount', v_doc.amount_after_discount_agorot,
      'vat_amount', v_doc.vat_amount_agorot,
      'payment_amount_including_vat', v_doc.total_inc_vat_agorot
    );

    v_alloc_id := ledger.gen_uuid_v7();
    INSERT INTO ledger.shaam_allocations (
      id, tenant_id, shaam_invoice_id, attempt_no, document_id,
      request_kind, transport_outcome, status, payload_sha256,
      actor_user_id, request_payload
    ) VALUES (
      v_alloc_id, p_tenant_id, v_shaam_inv_id, 1, p_doc_id,
      CASE WHEN v_doc.doc_type = '332' THEN 'FROM_PROFORMA_A4' ELSE 'APPROVAL' END,
      'NOT_SENT', 'QUEUED',
      digest(convert_to(v_req_payload::text, 'UTF8'), 'sha256'),
      p_actor_user_id, v_req_payload
    );

    PERFORM ledger.append_audit_event(
      p_tenant_id, 'DOC_PENDING_SHAAM', 'documents', p_doc_id, p_actor_user_id, NULL, p_api_key_id,
      jsonb_build_object('doc_type', v_doc.doc_type, 'doc_no', v_doc_no, 'shaam_allocation_id', v_alloc_id, 'accounting_software_number', v_sw_num)
    );

    RETURN QUERY SELECT 'PENDING_SHAAM'::text, v_doc_no, NULL::bigint, v_alloc_id;
    RETURN;
  END IF;

  -- Direct FINALIZED path (under threshold, B2C, 330, 400, 420, 700, 100/200/500/600, etc.)
  UPDATE ledger.documents
     SET series_id            = v_series.id,
         status               = 'FINALIZED',
         doc_no               = v_doc_no,
         doc_no_numeric       = v_next_num,
         issue_timestamp      = now(),
         mandatory_print_legend_code = COALESCE(
           mandatory_print_legend_code,
           CASE
             WHEN v_doc.doc_type = '332' THEN 'PROFORMA_332'
             WHEN v_doc.is_reverse_charge THEN 'REVERSE_CHARGE'
             ELSE NULL
           END
         ),
         snapshot_name        = COALESCE(
           snapshot_name,
           v_cust.legal_name,
           v_sup.legal_name,
           CASE WHEN v_doc.doc_type = '420' THEN 'הפקדת בנק' ELSE 'פנימי' END
         ),
         snapshot_vat_id      = COALESCE(snapshot_vat_id, v_cust.vat_id, v_sup.vat_id),
         snapshot_account_key = COALESCE(
           snapshot_account_key,
           (SELECT account_no FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND id = COALESCE(v_cust.gl_account_id, v_sup.gl_account_id)),
           'INTERNAL'
         ),
         snapshot_dest_code   = COALESCE(snapshot_dest_code, v_snap_addr.dest_code),
         snapshot_gln_code    = COALESCE(snapshot_gln_code, v_snap_addr.gln_code),
         finalized_by         = p_actor_user_id,
         finalized_via_api_key_id = p_api_key_id,
         approval_token_id    = p_approval_token_id
   WHERE tenant_id = p_tenant_id AND id = p_doc_id;

  -- Update check statuses & append check_lifecycle_events for 420 deposits and 320/400 incoming checks!
  IF v_doc.doc_type = '420' THEN
    FOR v_chk IN
      SELECT c.*
        FROM ledger.document_payments dp
        JOIN ledger.checks c ON c.tenant_id = dp.tenant_id AND c.id = dp.check_id
       WHERE dp.tenant_id = p_tenant_id AND dp.document_id = p_doc_id AND dp.payment_method = '2'
       ORDER BY c.id
    LOOP
      SELECT COALESCE(MAX(event_seq), 0) + 1 INTO v_next_ev_seq
        FROM ledger.check_lifecycle_events
       WHERE tenant_id = p_tenant_id AND check_id = v_chk.id;

      INSERT INTO ledger.check_lifecycle_events (
        tenant_id, check_id, event_seq, event_kind, document_id, event_date, recorded_by
      ) VALUES (
        p_tenant_id, v_chk.id, v_next_ev_seq,
        CASE WHEN v_chk.status = 'BOUNCED' THEN 'REDEPOSITED' ELSE 'DEPOSITED' END,
        p_doc_id, v_doc.doc_date, p_actor_user_id
      );

      UPDATE ledger.checks SET status = 'DEPOSITED_CUSTODY'
       WHERE tenant_id = p_tenant_id AND id = v_chk.id;
    END LOOP;
  ELSIF v_doc.doc_type IN ('320', '400') THEN
    FOR v_chk IN
      SELECT c.*
        FROM ledger.document_payments dp
        JOIN ledger.checks c ON c.tenant_id = dp.tenant_id AND c.id = dp.check_id
       WHERE dp.tenant_id = p_tenant_id AND dp.document_id = p_doc_id AND dp.payment_method = '2'
       ORDER BY c.id
    LOOP
      SELECT COALESCE(MAX(event_seq), 0) + 1 INTO v_next_ev_seq
        FROM ledger.check_lifecycle_events
       WHERE tenant_id = p_tenant_id AND check_id = v_chk.id;

      INSERT INTO ledger.check_lifecycle_events (
        tenant_id, check_id, event_seq, event_kind, document_id, event_date, recorded_by
      ) VALUES (
        p_tenant_id, v_chk.id, v_next_ev_seq, 'RECEIVED',
        p_doc_id, v_doc.doc_date, p_actor_user_id
      );
    END LOOP;
  END IF;

  -- Post to Ring 1 GL atomically (for posting doc types only; 332/100/200/500/600 return NULL!)
  v_je_no := ledger._post_document_to_gl(
    p_tenant_id, p_doc_id, p_actor_user_id, p_api_key_id,
    v_doc.supplier_allocation_number_full, v_force_zero_ded
  );

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'DOC_FINALIZED', 'documents', p_doc_id, p_actor_user_id, NULL, p_api_key_id,
    jsonb_build_object('doc_type', v_doc.doc_type, 'doc_no', v_doc_no, 'journal_entry_no', v_je_no)
  );

  RETURN QUERY SELECT 'FINALIZED'::text, v_doc_no, v_je_no, NULL::uuid;
END;
$$;
ALTER FUNCTION ledger.finalize_document(UUID, UUID, UUID, UUID, UUID, UUID) OWNER TO il_erp_guard;

-- 5.4 SHAAM Outcome & Saga Recovery Engine (Tests #10, #13, #14, #18!)
CREATE OR REPLACE FUNCTION ledger.record_shaam_outcome(
  p_tenant_id         UUID,
  p_doc_id            UUID,
  p_outcome_status    TEXT,
  p_transport_outcome TEXT,
  p_actor_user_id     UUID,
  p_alloc_no          VARCHAR(30) DEFAULT NULL,
  p_error_code        VARCHAR(10) DEFAULT NULL,
  p_error_msg         TEXT        DEFAULT NULL,
  p_response_payload  JSONB       DEFAULT NULL,
  p_approval_token_id UUID        DEFAULT NULL
)
RETURNS TABLE (
  new_doc_status   TEXT,
  journal_entry_no BIGINT,
  allocation_no_9  CHAR(9)
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant     UUID := ledger.current_tenant_id();
  v_doc            ledger.documents%ROWTYPE;
  v_last_alloc     ledger.shaam_allocations%ROWTYPE;
  v_next_attempt   INT;
  v_alloc_full     VARCHAR(30) := p_alloc_no;
  v_alloc_9        CHAR(9) := NULL;
  v_emerg          ledger.shaam_emergency_numbers%ROWTYPE;
  v_je_id          UUID;
  v_je_no          BIGINT := NULL;
  v_tenant_env     TEXT;
  v_shaam_env      TEXT;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT environment INTO v_tenant_env FROM ledger.tenants WHERE id = p_tenant_id FOR KEY SHARE;
  v_shaam_env := CASE WHEN v_tenant_env = 'LIVE' THEN 'PRODUCTION' ELSE 'SANDBOX' END;

  -- Lock document FOR UPDATE (Rank 26)
  SELECT * INTO v_doc FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Document % not found', p_doc_id USING ERRCODE = 'P0002';
  END IF;

  SELECT * INTO v_last_alloc
    FROM ledger.shaam_allocations
   WHERE tenant_id = p_tenant_id AND document_id = p_doc_id
   ORDER BY attempt_no DESC
   LIMIT 1;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'No shaam_allocations queue record found for document %', p_doc_id USING ERRCODE = 'P0002';
  END IF;

  v_next_attempt := v_last_alloc.attempt_no + 1;

  -- EMERGENCY_USED: STRICTLY FORBIDDEN if prior transport_outcome was SENT_NO_RESPONSE! (R2-ADJ-05, Test #14!)
  IF p_outcome_status = 'EMERGENCY_USED' THEN
    IF v_last_alloc.transport_outcome = 'SENT_NO_RESPONSE' OR p_transport_outcome = 'SENT_NO_RESPONSE' THEN
      RAISE EXCEPTION 'EMERGENCY_FORBIDDEN_AFTER_SENT_NO_RESPONSE: Must retry with identical shaam_invoice_id & payload_sha256 instead of consuming emergency pool'
        USING ERRCODE = '23514';
    END IF;

    -- Rank 37: FOR UPDATE SKIP LOCKED on shaam_emergency_numbers (concurrent race-free! Test #18!)
    SELECT * INTO v_emerg
      FROM ledger.shaam_emergency_numbers
     WHERE tenant_id = p_tenant_id
       AND shaam_env = v_shaam_env
       AND status = 'AVAILABLE'
       AND (expires_at IS NULL OR expires_at > now())
     ORDER BY fetched_at ASC, id ASC
     LIMIT 1
     FOR UPDATE SKIP LOCKED;

    IF NOT FOUND THEN
      RAISE EXCEPTION 'EMERGENCY_POOL_EXHAUSTED: No available emergency numbers for %', v_shaam_env
        USING ERRCODE = 'P0002';
    END IF;

    UPDATE ledger.shaam_emergency_numbers
       SET status = 'RESERVED', document_id = p_doc_id, reserved_at = now()
     WHERE tenant_id = p_tenant_id AND id = v_emerg.id;

    v_alloc_full := v_emerg.emergency_number_full;
    v_alloc_9 := v_emerg.emergency_number_9;
  ELSIF v_alloc_full IS NOT NULL THEN
    v_alloc_9 := right(regexp_replace(v_alloc_full, '\D', '', 'g'), 9);
    v_alloc_9 := lpad(v_alloc_9, 9, '0');
  END IF;

  -- Record append-only attempt row preserving identical shaam_invoice_id & payload_sha256!
  INSERT INTO ledger.shaam_allocations (
    tenant_id, shaam_invoice_id, attempt_no, document_id,
    request_kind, transport_outcome, status, payload_sha256,
    allocation_number_full, allocation_number_9,
    shaam_error_code, shaam_error_msg,
    actor_user_id, decision_taken_by, decision_approval_token_id,
    decision_taken_at, request_payload, response_payload
  ) VALUES (
    p_tenant_id, v_last_alloc.shaam_invoice_id, v_next_attempt, p_doc_id,
    CASE
      WHEN p_outcome_status = 'DECISION_CANCEL'   THEN 'DECISION_CANCEL'
      WHEN p_outcome_status = 'DECISION_CONTINUE' THEN 'DECISION_CONTINUE'
      WHEN p_outcome_status = 'DECISION_FURTHER_OBJECTION' THEN 'DECISION_OBJECTION'
      ELSE v_last_alloc.request_kind
    END,
    p_transport_outcome, p_outcome_status, v_last_alloc.payload_sha256,
    v_alloc_full, v_alloc_9,
    p_error_code, p_error_msg,
    p_actor_user_id,
    CASE WHEN p_outcome_status LIKE 'DECISION_%' THEN p_actor_user_id ELSE NULL END,
    p_approval_token_id,
    CASE WHEN p_outcome_status LIKE 'DECISION_%' THEN now() ELSE NULL END,
    v_last_alloc.request_payload, p_response_payload
  );

  -- State transition on document
  IF p_outcome_status = 'DECISION_CANCEL' THEN
    -- Test #10: CANCELLED_BEFORE_ISSUE (1228=1), 0 GL, 0 PCN874, 0 series gap!
    UPDATE ledger.documents
       SET status = 'CANCELLED_BEFORE_ISSUE', is_cancelled_1228 = true
     WHERE tenant_id = p_tenant_id AND id = p_doc_id;

    PERFORM ledger.append_audit_event(
      p_tenant_id, 'DOC_CANCELLED_BEFORE_ISSUE', 'documents', p_doc_id, p_actor_user_id, NULL, NULL,
      jsonb_build_object('doc_no', v_doc.doc_no, 'reason', 'SHAAM_DECISION_CANCEL')
    );

    RETURN QUERY SELECT 'CANCELLED_BEFORE_ISSUE'::text, NULL::bigint, NULL::char(9);
    RETURN;

  ELSIF p_outcome_status IN ('APPROVED', 'DECISION_CONTINUE', 'EMERGENCY_USED', 'OUTAGE_40B') THEN
    IF v_doc.status = 'PENDING_SHAAM' THEN
      UPDATE ledger.documents
         SET status = 'FINALIZED',
             mandatory_print_legend_code = CASE
               WHEN p_outcome_status = 'DECISION_CONTINUE' THEN 'CONTINUE_NO_INPUT_VAT'
               WHEN p_outcome_status = 'OUTAGE_40B'        THEN 'OUTAGE_40B'
               ELSE mandatory_print_legend_code
             END
       WHERE tenant_id = p_tenant_id AND id = p_doc_id;

      v_je_no := ledger._post_document_to_gl(
        p_tenant_id, p_doc_id, p_actor_user_id, NULL, v_alloc_full, false
      );
      RETURN QUERY SELECT 'FINALIZED'::text, v_je_no, v_alloc_9;
      RETURN;

    ELSIF v_doc.status = 'FINALIZED' AND p_outcome_status = 'APPROVED' AND v_alloc_full IS NOT NULL THEN
      -- Late APPROVED after DECISION_CONTINUE / Objection! Write-Once attach_late_allocation() (Test #13!)
      SELECT id, entry_no INTO v_je_id, v_je_no
        FROM ledger.journal_entries
       WHERE tenant_id = p_tenant_id AND source_doc_id = p_doc_id AND status = 'POSTED'
       LIMIT 1;

      IF v_je_id IS NOT NULL THEN
        PERFORM ledger.attach_late_allocation(p_tenant_id, v_je_id, v_alloc_full, p_actor_user_id);
      END IF;
      RETURN QUERY SELECT 'FINALIZED'::text, v_je_no, v_alloc_9;
      RETURN;
    END IF;
  END IF;

  -- Non-terminal outcome (REFUSED_460, REFUSED_461, ERROR_RETRYABLE, etc.): stay PENDING_SHAAM
  RETURN QUERY SELECT v_doc.status::text, NULL::bigint, v_alloc_9;
END;
$$;
ALTER FUNCTION ledger.record_shaam_outcome(UUID, UUID, TEXT, TEXT, UUID, VARCHAR(30), VARCHAR(10), TEXT, JSONB, UUID) OWNER TO il_erp_guard;

-- 5.5 Reverse Charge action=3 Atomic Reissue (R2-ADJ-03, Test #11!)
--     Cancels PENDING_SHAAM original (1228=1, 0 GL), creates & finalizes NEW 305 at 0% VAT with consent ref!
CREATE OR REPLACE FUNCTION ledger.reissue_reverse_charge_action3(
  p_tenant_id         UUID,
  p_pending_doc_id    UUID,
  p_consent_ref       TEXT,
  p_zero_vat_rule_id  UUID,
  p_actor_user_id     UUID,
  p_special_alloc_no  VARCHAR(30) DEFAULT NULL
)
RETURNS TABLE (new_doc_id UUID, new_doc_no VARCHAR(20), new_je_no BIGINT)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_orig       RECORD;
  v_new_id     UUID := ledger.gen_uuid_v7();
  v_fin        RECORD;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  IF p_consent_ref IS NULL OR trim(p_consent_ref) = '' THEN
    RAISE EXCEPTION 'REVERSE_CHARGE_CONSENT_REQUIRED' USING ERRCODE = '23514';
  END IF;

  SELECT * INTO v_orig FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_pending_doc_id FOR UPDATE;
  IF NOT FOUND OR v_orig.status <> 'PENDING_SHAAM' OR v_orig.doc_type NOT IN ('305','310') THEN
    RAISE EXCEPTION 'action=3 Reverse Charge requires a PENDING_SHAAM 305/310 document (got % / %)',
      COALESCE(v_orig.doc_type, 'NULL'), COALESCE(v_orig.status, 'NULL')
      USING ERRCODE = '23514';
  END IF;

  -- Step 1: Cancel original PENDING_SHAAM document (1228=1, 0 GL)
  UPDATE ledger.documents
     SET status = 'CANCELLED_BEFORE_ISSUE', is_cancelled_1228 = true
   WHERE tenant_id = p_tenant_id AND id = p_pending_doc_id;

  -- Step 2: Create NEW 305 at 0% VAT with is_reverse_charge=true & reverse_charge_consent_ref
  INSERT INTO ledger.documents (
    id, tenant_id, doc_type, series_id, branch_id, status,
    customer_id, shipping_address_id, payment_term_id,
    doc_date, posting_date, value_date, vat_period_id, tax_point_date,
    currency_code, fx_rate_micros, fx_rate_unit, fx_total_minor,
    amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
    amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot,
    is_reverse_charge, reverse_charge_consent_ref,
    mandatory_print_legend_code, supplier_allocation_number_full,
    notes, created_by
  ) VALUES (
    v_new_id, p_tenant_id, '305', v_orig.series_id, v_orig.branch_id, 'DRAFT',
    v_orig.customer_id, v_orig.shipping_address_id, v_orig.payment_term_id,
    v_orig.doc_date, v_orig.posting_date, v_orig.value_date, v_orig.vat_period_id, v_orig.tax_point_date,
    v_orig.currency_code, v_orig.fx_rate_micros, v_orig.fx_rate_unit, v_orig.fx_total_minor,
    v_orig.amount_before_discount_agorot, v_orig.doc_discount_agorot, v_orig.rounding_adjustment_agorot,
    v_orig.amount_after_discount_agorot, 0, v_orig.amount_after_discount_agorot,
    true, p_consent_ref, 'REVERSE_CHARGE', p_special_alloc_no,
    left('היפוך חיוב ' || COALESCE(v_orig.doc_no, ''), 100), p_actor_user_id
  );

  INSERT INTO ledger.document_lines (
    tenant_id, document_id, line_no, transaction_type, item_id, sku_snapshot, item_family_code,
    description, extended_description, trans_uom_desc, uom_factor_micros,
    quantity_scaled4, unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
    vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
  )
  SELECT
    p_tenant_id, v_new_id, line_no, transaction_type, item_id, sku_snapshot, item_family_code,
    description, extended_description, trans_uom_desc, uom_factor_micros,
    quantity_scaled4, unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
    p_zero_vat_rule_id, 0, 0
    FROM ledger.document_lines
   WHERE tenant_id = p_tenant_id AND document_id = p_pending_doc_id
   ORDER BY line_no;

  -- Link original -> new via REVERSE_CHARGE_REISSUE
  INSERT INTO ledger.document_line_links (
    tenant_id, source_doc_id, target_doc_id, link_kind, linked_amount_agorot
  ) VALUES (
    p_tenant_id, p_pending_doc_id, v_new_id, 'REVERSE_CHARGE_REISSUE', v_orig.amount_after_discount_agorot
  );

  -- Finalize new 0% reverse-charge 305 (seller PCN874 emits S with vat=0 — NEVER M!)
  SELECT * INTO v_fin FROM ledger.finalize_document(p_tenant_id, v_new_id, p_actor_user_id);

  RETURN QUERY SELECT v_new_id, v_fin.doc_no, v_fin.journal_entry_no;
END;
$$;
ALTER FUNCTION ledger.reissue_reverse_charge_action3(UUID, UUID, TEXT, UUID, UUID, VARCHAR(30)) OWNER TO il_erp_guard;

-- 5.6 Void Open Order (100/500 ONLY, with ZERO fulfilled targets — R2-ADJ-01, Test #2!)
CREATE OR REPLACE FUNCTION ledger.void_order(
  p_tenant_id         UUID,
  p_doc_id            UUID,
  p_actor_user_id     UUID,
  p_approval_token_id UUID DEFAULT NULL
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_doc        RECORD;
  v_used_cnt   BIGINT;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT * INTO v_doc FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Document % not found', p_doc_id USING ERRCODE = 'P0002';
  END IF;

  IF v_doc.doc_type NOT IN ('100', '500') THEN
    RAISE EXCEPTION 'VOID_ORDER_INVALID_TYPE: Only orders (100/500) may be voided; got %', v_doc.doc_type
      USING ERRCODE = '23514';
  END IF;

  IF v_doc.status <> 'FINALIZED' THEN
    RAISE EXCEPTION 'Only FINALIZED orders may be voided (current status=%)', v_doc.status
      USING ERRCODE = '23514';
  END IF;

  SELECT COUNT(*) INTO v_used_cnt
    FROM ledger.document_line_links dll
    JOIN ledger.documents td ON td.tenant_id = dll.tenant_id AND td.id = dll.target_doc_id
   WHERE dll.tenant_id = p_tenant_id
     AND dll.source_doc_id = p_doc_id
     AND td.status IN ('FINALIZED', 'PENDING_SHAAM');

  IF v_used_cnt > 0 THEN
    RAISE EXCEPTION 'VOID_ORDER_ALREADY_FULFILLED: Order % has % active downstream document link(s)', p_doc_id, v_used_cnt
      USING ERRCODE = '23514';
  END IF;

  UPDATE ledger.documents SET status = 'VOIDED_ORDER'
   WHERE tenant_id = p_tenant_id AND id = p_doc_id;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'ORDER_VOIDED', 'documents', p_doc_id, p_actor_user_id, NULL, NULL,
    jsonb_build_object('doc_type', v_doc.doc_type, 'doc_no', v_doc.doc_no)
  );
END;
$$;
ALTER FUNCTION ledger.void_order(UUID, UUID, UUID, UUID) OWNER TO il_erp_guard;

-- 5.7 Bounce Individual Check (1 of N in a 420 deposit — R2-ADJ-11, Test #21, Test #22!)
CREATE OR REPLACE FUNCTION ledger.bounce_check(
  p_tenant_id         UUID,
  p_check_id          UUID,
  p_bounce_date       DATE,
  p_fiscal_period_id  UUID,
  p_reason            TEXT,
  p_actor_user_id     UUID,
  p_approval_token_id UUID DEFAULT NULL
)
RETURNS TABLE (reversal_je_id UUID, reversal_entry_no BIGINT)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant    UUID := ledger.current_tenant_id();
  v_chk           RECORD;
  v_fp            RECORD;
  v_cust          RECORD;
  v_custody_acct  UUID;
  v_je_id         UUID := ledger.gen_uuid_v7();
  v_entry_no      BIGINT;
  v_next_seq      INT;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  -- Canonical Lock Order: Rank 1 (tenants FOR KEY SHARE) -> Rank 4 (fiscal_periods) -> Rank 11 (customers credit_group) -> Rank 28 (checks) -> Rank 51..54 (GL)!
  PERFORM 1 FROM ledger.tenants WHERE id = p_tenant_id FOR KEY SHARE;

  SELECT * INTO v_fp FROM ledger.fiscal_periods
   WHERE tenant_id = p_tenant_id AND id = p_fiscal_period_id FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'fiscal_period not found' USING ERRCODE = 'P0002'; END IF;

  SELECT customer_id INTO v_chk FROM ledger.checks WHERE tenant_id = p_tenant_id AND id = p_check_id;
  IF NOT FOUND THEN RAISE EXCEPTION 'Check % not found', p_check_id USING ERRCODE = 'P0002'; END IF;

  IF v_chk.customer_id IS NOT NULL THEN
    SELECT * INTO v_cust FROM ledger.customers WHERE tenant_id = p_tenant_id AND id = v_chk.customer_id;
    PERFORM 1 FROM ledger.customers
     WHERE tenant_id = p_tenant_id AND id = COALESCE(v_cust.billing_customer_id, v_cust.id)
     FOR UPDATE;
  END IF;

  SELECT * INTO v_chk FROM ledger.checks WHERE tenant_id = p_tenant_id AND id = p_check_id FOR UPDATE;
  IF v_chk.status <> 'DEPOSITED_CUSTODY' THEN
    RAISE EXCEPTION 'Only DEPOSITED_CUSTODY check can bounce (current status=%)', v_chk.status USING ERRCODE = '23514';
  END IF;

  v_custody_acct := ledger._resolve_gl_rule(p_tenant_id, '420', 'INTERNAL', NULL, 'BANK_CUSTODY', p_bounce_date);

  -- Post RECEIPT_REVERSAL JE in Ring 1 (DR Customer AR, CR Bank Custody — NOT a fake 410!)
  INSERT INTO ledger.journal_entries (
    id, tenant_id, fiscal_year_id, fiscal_period_id,
    status, sign_mode, entry_mode, entry_type_label,
    posting_date, doc_date, value_date,
    ref_1, description, created_by
  ) VALUES (
    v_je_id, p_tenant_id, v_fp.fiscal_year_id, p_fiscal_period_id,
    'DRAFT', 'POSITIVE', 'RECEIPT_REVERSAL', 'שיק חוזר',
    p_bounce_date, p_bounce_date, p_bounce_date,
    v_chk.check_no_norm, left('החזרת שיק ' || v_chk.check_no_norm || ' - ' || COALESCE(p_reason, ''), 50),
    p_actor_user_id
  );

  INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot) VALUES
    (p_tenant_id, v_je_id, 1, v_cust.gl_account_id, 'DEBIT',  v_chk.base_agorot),
    (p_tenant_id, v_je_id, 2, v_custody_acct,       'CREDIT', v_chk.base_agorot);

  v_entry_no := ledger._post_entry_internal(p_tenant_id, v_je_id, p_actor_user_id, NULL, NULL, true, NULL);

  UPDATE ledger.checks SET status = 'BOUNCED' WHERE tenant_id = p_tenant_id AND id = p_check_id;

  SELECT COALESCE(MAX(event_seq), 0) + 1 INTO v_next_seq
    FROM ledger.check_lifecycle_events
   WHERE tenant_id = p_tenant_id AND check_id = p_check_id;

  INSERT INTO ledger.check_lifecycle_events (
    tenant_id, check_id, event_seq, event_kind, journal_entry_id, event_date, reason, recorded_by
  ) VALUES (
    p_tenant_id, p_check_id, v_next_seq, 'BOUNCED', v_je_id, p_bounce_date, p_reason, p_actor_user_id
  );

  RETURN QUERY SELECT v_je_id, v_entry_no;
END;
$$;
ALTER FUNCTION ledger.bounce_check(UUID, UUID, DATE, UUID, TEXT, UUID, UUID) OWNER TO il_erp_guard;

-- 5.8 2-Phase e-Sign Claim & Completion + Write-Once Delivery Paper Print (R2-ADJ-07, R2-ADJ-18)
CREATE OR REPLACE FUNCTION ledger.claim_document_original(
  p_tenant_id           UUID,
  p_doc_id              UUID,
  p_delivery_mode       TEXT,
  p_signing_profile_id  UUID,
  p_customer_consent_id UUID,
  p_delivered_to_email  TEXT,
  p_actor_user_id       UUID
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_sig_id     UUID := ledger.gen_uuid_v7();
  v_doc        RECORD;
  v_sig_level  TEXT := NULL;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT id, customer_id INTO v_doc FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Document not found' USING ERRCODE = 'P0002'; END IF;

  IF p_delivery_mode = 'DIGITAL_CERTIFIED' THEN v_sig_level := 'CERTIFIED_PADES';
  ELSIF p_delivery_mode = 'DIGITAL_SECURE' THEN v_sig_level := 'SECURE_PADES';
  END IF;

  INSERT INTO ledger.document_signatures (
    id, tenant_id, document_id, customer_id, signing_status,
    signing_profile_id, signature_level_snapshot, delivery_mode,
    customer_consent_id, delivered_to_email, original_issued_by
  ) VALUES (
    v_sig_id, p_tenant_id, p_doc_id, v_doc.customer_id,
    CASE WHEN p_delivery_mode = 'PAPER_ORIGINAL_ONLY' THEN 'PAPER_ISSUED' ELSE 'CLAIMING' END,
    p_signing_profile_id, v_sig_level, p_delivery_mode,
    p_customer_consent_id, p_delivered_to_email, p_actor_user_id
  );

  RETURN v_sig_id;
END;
$$;
ALTER FUNCTION ledger.claim_document_original(UUID, UUID, TEXT, UUID, UUID, TEXT, UUID) OWNER TO il_erp_guard;

CREATE OR REPLACE FUNCTION ledger.complete_document_signature(
  p_tenant_id     UUID,
  p_signature_id  UUID,
  p_new_status    TEXT,
  p_pdf_sha256    BYTEA,
  p_pdf_uri       TEXT,
  p_tsa_token     BYTEA,
  p_actor_user_id UUID
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  IF p_new_status NOT IN ('SIGNED', 'CLAIM_FAILED') THEN
    RAISE EXCEPTION 'Invalid signature completion status %', p_new_status USING ERRCODE = '22023';
  END IF;

  UPDATE ledger.document_signatures
     SET signing_status      = p_new_status,
         pdf_original_sha256 = p_pdf_sha256,
         pdf_storage_uri     = p_pdf_uri,
         tsa_timestamp_token = p_tsa_token
   WHERE tenant_id = p_tenant_id AND id = p_signature_id;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'DOCUMENT_SIGNATURE_' || p_new_status, 'document_signatures', p_signature_id,
    p_actor_user_id, NULL, NULL, jsonb_build_object('pdf_uri', p_pdf_uri)
  );
END;
$$;
ALTER FUNCTION ledger.complete_document_signature(UUID, UUID, TEXT, BYTEA, TEXT, BYTEA, UUID) OWNER TO il_erp_guard;

CREATE OR REPLACE FUNCTION ledger.record_delivery_paper_print(
  p_tenant_id     UUID,
  p_doc_id        UUID,
  p_actor_user_id UUID
)
RETURNS TIMESTAMPTZ
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_ts         TIMESTAMPTZ := now();
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  UPDATE ledger.documents
     SET delivery_paper_printed_at = v_ts
   WHERE tenant_id = p_tenant_id AND id = p_doc_id AND status = 'FINALIZED' AND delivery_paper_printed_at IS NULL;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Document % not FINALIZED or delivery_paper_printed_at already stamped', p_doc_id
      USING ERRCODE = '23514';
  END IF;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'DELIVERY_PAPER_PRINTED', 'documents', p_doc_id, p_actor_user_id, NULL, NULL,
    jsonb_build_object('printed_at', v_ts)
  );

  RETURN v_ts;
END;
$$;
ALTER FUNCTION ledger.record_delivery_paper_print(UUID, UUID, UUID) OWNER TO il_erp_guard;

-- 5.9 Lock Form 102 Filing (One-Way OPEN -> LOCKED — R2-ADJ-08, Test #28!)
CREATE OR REPLACE FUNCTION ledger.lock_form102_filing(
  p_tenant_id         UUID,
  p_filing_kind       TEXT,
  p_tax_year          SMALLINT,
  p_tax_month         SMALLINT,
  p_actor_user_id     UUID,
  p_approval_token_id UUID DEFAULT NULL,
  p_shaam_receipt_id  TEXT DEFAULT NULL
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_filing_id  UUID;
  v_agg        RECORD;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  -- Upsert-then-lock (Rank 29!)
  INSERT INTO ledger.form102_filings (tenant_id, filing_kind, tax_year, tax_month, status)
  VALUES (p_tenant_id, p_filing_kind, p_tax_year, p_tax_month, 'OPEN')
  ON CONFLICT (tenant_id, filing_kind, tax_year, tax_month) DO NOTHING;

  SELECT id INTO v_filing_id
    FROM ledger.form102_filings
   WHERE tenant_id = p_tenant_id AND filing_kind = p_filing_kind AND tax_year = p_tax_year AND tax_month = p_tax_month
   FOR UPDATE;

  IF p_filing_kind = 'SUPPLIER_WHT' THEN
    SELECT
      ledger.round_half_up_div(COALESCE(SUM(gross_payment_inc_vat_agorot) FILTER (WHERE NOT is_dividend), 0)::numeric, 100) AS g_non,
      ledger.round_half_up_div(COALESCE(SUM(tax_withheld_agorot)          FILTER (WHERE NOT is_dividend), 0)::numeric, 100) AS t_non,
      ledger.round_half_up_div(COALESCE(SUM(gross_payment_inc_vat_agorot) FILTER (WHERE is_dividend),     0)::numeric, 100) AS g_div,
      ledger.round_half_up_div(COALESCE(SUM(tax_withheld_agorot)          FILTER (WHERE is_dividend),     0)::numeric, 100) AS t_div,
      ledger.round_half_up_div(COALESCE(SUM(vat_reg6a_agorot), 0)::numeric, 100) AS v6a
      INTO v_agg
      FROM ledger.withholding_tax_ledger
     WHERE tenant_id = p_tenant_id AND tax_year = p_tax_year AND tax_month = p_tax_month;

    UPDATE ledger.form102_filings
       SET status                 = 'LOCKED',
           filed_gross_non_div_nis = v_agg.g_non,
           filed_tax_non_div_nis   = v_agg.t_non,
           filed_gross_div_nis     = v_agg.g_div,
           filed_tax_div_nis       = v_agg.t_div,
           filed_vat_reg6a_nis     = v_agg.v6a,
           shaam_receipt_id       = p_shaam_receipt_id,
           lock_approval_token_id = p_approval_token_id,
           locked_by              = p_actor_user_id,
           locked_at              = now(),
           revision               = revision + 1
     WHERE tenant_id = p_tenant_id AND id = v_filing_id;
  ELSE
    UPDATE ledger.form102_filings
       SET status = 'LOCKED', shaam_receipt_id = p_shaam_receipt_id,
           lock_approval_token_id = p_approval_token_id, locked_by = p_actor_user_id,
           locked_at = now(), revision = revision + 1
     WHERE tenant_id = p_tenant_id AND id = v_filing_id;
  END IF;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'FORM102_LOCKED', 'form102_filings', v_filing_id, p_actor_user_id, NULL, NULL,
    jsonb_build_object('filing_kind', p_filing_kind, 'tax_year', p_tax_year, 'tax_month', p_tax_month)
  );

  RETURN v_filing_id;
END;
$$;
ALTER FUNCTION ledger.lock_form102_filing(UUID, TEXT, SMALLINT, SMALLINT, UUID, UUID, TEXT) OWNER TO il_erp_guard;

-- 5.10 Historical Migration Document Importer: import_document() (Strictly Pre-Seal Only — R2-ADJ-16, Test #30 & Gate B2!)
CREATE OR REPLACE FUNCTION ledger.import_document(
  p_tenant_id       UUID,
  p_import_batch_id UUID,
  p_doc             JSONB,
  p_lines           JSONB,
  p_payments        JSONB,
  p_actor_user_id   UUID
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant   UUID := ledger.current_tenant_id();
  v_sealed       TIMESTAMPTZ;
  v_doc_id       UUID := ledger.gen_uuid_v7();
  v_status       TEXT;
  v_is_canc      BOOLEAN;
  v_doc_type     CHAR(3);
  v_doc_no       VARCHAR(20);
  v_doc_num      BIGINT;
  v_series_id    UUID;
  v_issue_ts     TIMESTAMPTZ;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT migration_sealed_at INTO v_sealed FROM ledger.tenants WHERE id = p_tenant_id FOR SHARE;
  IF v_sealed IS NOT NULL THEN
    RAISE EXCEPTION 'MIGRATION_WINDOW_SEALED: import_document forbidden after %', v_sealed
      USING ERRCODE = '42501';
  END IF;

  PERFORM 1 FROM ledger.import_batches WHERE tenant_id = p_tenant_id AND id = p_import_batch_id;
  IF NOT FOUND THEN RAISE EXCEPTION 'import_batch % not found', p_import_batch_id USING ERRCODE = 'P0002'; END IF;

  v_doc_type  := (p_doc->>'doc_type')::char(3);
  v_doc_no    := left(p_doc->>'doc_no', 20);
  v_is_canc   := COALESCE((p_doc->>'is_cancelled_1228')::boolean, false);
  v_status    := CASE WHEN v_is_canc THEN 'CANCELLED_BEFORE_ISSUE' ELSE 'FINALIZED' END;
  v_series_id := NULLIF(p_doc->>'series_id', '')::uuid;
  v_doc_num   := NULLIF(regexp_replace(v_doc_no, '\D', '', 'g'), '')::bigint;
  v_issue_ts  := COALESCE(NULLIF(p_doc->>'issue_timestamp', '')::timestamptz, ((p_doc->>'doc_date')::date)::timestamptz);

  INSERT INTO ledger.documents (
    id, tenant_id, doc_type, series_id, branch_id, status, doc_no, doc_no_numeric,
    supplier_doc_no, customer_id, supplier_id,
    snapshot_name, snapshot_vat_id, snapshot_account_key,
    snapshot_street, snapshot_house_no, snapshot_city, snapshot_zip,
    snapshot_country, snapshot_country_code, snapshot_phone,
    doc_date, posting_date, value_date, issue_timestamp, dispatch_timestamp,
    currency_code, fx_rate_micros, fx_total_minor,
    amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
    amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot,
    is_cancelled_1228, legacy_recon_field, import_batch_id, legacy_doc_no,
    created_by, finalized_by
  ) VALUES (
    v_doc_id, p_tenant_id, v_doc_type, v_series_id, NULLIF(p_doc->>'branch_id', '')::uuid,
    v_status, v_doc_no, v_doc_num,
    NULLIF(left(p_doc->>'supplier_doc_no', 20), ''),
    NULLIF(p_doc->>'customer_id', '')::uuid,
    NULLIF(p_doc->>'supplier_id', '')::uuid,
    left(COALESCE(NULLIF(p_doc->>'snapshot_name', ''), 'היסטורי'), 50),
    NULLIF(left(p_doc->>'snapshot_vat_id', 9), ''),
    left(COALESCE(NULLIF(p_doc->>'snapshot_account_key', ''), 'LEGACY'), 15),
    NULLIF(left(p_doc->>'snapshot_street', 50), ''),
    NULLIF(left(p_doc->>'snapshot_house_no', 10), ''),
    NULLIF(left(p_doc->>'snapshot_city', 30), ''),
    NULLIF(left(p_doc->>'snapshot_zip', 8), ''),
    NULLIF(left(p_doc->>'snapshot_country', 30), ''),
    NULLIF(left(p_doc->>'snapshot_country_code', 2), ''),
    NULLIF(left(p_doc->>'snapshot_phone', 15), ''),
    (p_doc->>'doc_date')::date,
    COALESCE(NULLIF(p_doc->>'posting_date', '')::date, (p_doc->>'doc_date')::date),
    COALESCE(NULLIF(p_doc->>'value_date', '')::date, (p_doc->>'doc_date')::date),
    v_issue_ts,
    CASE WHEN v_doc_type IN ('200','205') THEN v_issue_ts ELSE NULL END,
    COALESCE(NULLIF(p_doc->>'currency_code', ''), 'ILS'),
    CASE WHEN COALESCE(NULLIF(p_doc->>'currency_code', ''), 'ILS') <> 'ILS' THEN COALESCE(NULLIF(p_doc->>'fx_rate_micros', '')::bigint, 1000000) ELSE NULL END,
    CASE WHEN COALESCE(NULLIF(p_doc->>'currency_code', ''), 'ILS') <> 'ILS' THEN COALESCE(NULLIF(p_doc->>'fx_total_minor', '')::bigint, 0) ELSE NULL END,
    (p_doc->>'amount_before_discount_agorot')::bigint,
    (p_doc->>'doc_discount_agorot')::bigint,
    COALESCE((p_doc->>'rounding_adjustment_agorot')::bigint, 0),
    (p_doc->>'amount_after_discount_agorot')::bigint,
    (p_doc->>'vat_amount_agorot')::bigint,
    (p_doc->>'total_inc_vat_agorot')::bigint,
    COALESCE((p_doc->>'withholding_tax_agorot')::bigint, 0),
    v_is_canc,
    NULLIF(left(p_doc->>'legacy_recon_field', 10), ''),
    p_import_batch_id,
    left(COALESCE(p_doc->>'legacy_doc_no', v_doc_no), 20),
    COALESCE(NULLIF(p_doc->>'finalized_by', '')::uuid, p_actor_user_id),
    COALESCE(NULLIF(p_doc->>'finalized_by', '')::uuid, p_actor_user_id)
  );

  IF v_series_id IS NOT NULL AND v_doc_num IS NOT NULL THEN
    UPDATE ledger.document_series
       SET last_number = GREATEST(last_number, v_doc_num)
     WHERE tenant_id = p_tenant_id AND id = v_series_id;
  END IF;

  IF p_lines IS NOT NULL AND jsonb_typeof(p_lines) = 'array' AND jsonb_array_length(p_lines) > 0 THEN
    INSERT INTO ledger.document_lines (
      tenant_id, document_id, line_no, transaction_type, sku_snapshot,
      description, manufacturer_name, serial_number, trans_uom_desc,
      quantity_scaled4, unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
      vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
    )
    SELECT
      p_tenant_id, v_doc_id,
      (e->>'line_no')::int,
      COALESCE(NULLIF(e->>'transaction_type', ''), '2'),
      NULLIF(left(e->>'sku_snapshot', 20), ''),
      left(COALESCE(NULLIF(e->>'description', ''), 'פריט'), 30),
      NULLIF(left(e->>'manufacturer_name', 50), ''),
      NULLIF(left(e->>'serial_number', 30), ''),
      left(COALESCE(NULLIF(e->>'trans_uom_desc', ''), 'יחידה'), 20),
      (e->>'quantity_scaled4')::bigint,
      (e->>'unit_price_ex_vat_micros')::bigint,
      GREATEST(0, COALESCE((e->>'line_discount_agorot')::bigint, 0)),
      (e->>'line_total_ex_vat_agorot')::bigint,
      (e->>'vat_rule_id')::uuid,
      LEAST(9999, GREATEST(0, COALESCE((e->>'vat_rate_bps_snapshot')::int, 0))),
      COALESCE((e->>'line_vat_agorot')::bigint, 0)
    FROM jsonb_array_elements(p_lines) e;
  END IF;

  IF p_payments IS NOT NULL AND jsonb_typeof(p_payments) = 'array' AND jsonb_array_length(p_payments) > 0 THEN
    INSERT INTO ledger.document_payments (
      tenant_id, document_id, payment_line_no, payment_method,
      bank_code, bank_branch, bank_account_norm, check_no_norm,
      due_date, amount_agorot, acquirer_code, card_brand_name, credit_tx_type
    )
    SELECT
      p_tenant_id, v_doc_id,
      (e->>'payment_line_no')::int,
      e->>'payment_method',
      NULLIF(e->>'bank_code', '')::int,
      NULLIF(e->>'bank_branch', '')::int,
      NULLIF(e->>'bank_account_norm', ''),
      NULLIF(e->>'check_no_norm', ''),
      NULLIF(e->>'due_date', '')::date,
      (e->>'amount_agorot')::bigint,
      CASE WHEN (e->>'acquirer_code') IN ('1','2','3','4','6') THEN e->>'acquirer_code' ELSE NULL END,
      NULLIF(left(e->>'card_brand_name', 20), ''),
      CASE WHEN (e->>'credit_tx_type') IN ('1','2','3','4','5') THEN e->>'credit_tx_type' ELSE NULL END
    FROM jsonb_array_elements(p_payments) e;
  END IF;

  RETURN v_doc_id;
END;
$$;
ALTER FUNCTION ledger.import_document(UUID, UUID, JSONB, JSONB, JSONB, UUID) OWNER TO il_erp_guard;


-- ============================================================================
-- PART 6: LEAST-PRIVILEGE GRANT MATRIX ACROSS ALL 8 ROLES (R2-ADJ-02, R2-ADJ-09, Test #17!)
-- ============================================================================

-- Revoke default PUBLIC EXECUTE on all Ring 2 functions first!
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA ledger
  FROM PUBLIC;

SET LOCAL ROLE il_erp_owner;

REVOKE ALL ON ALL TABLES IN SCHEMA ledger
  FROM PUBLIC, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker;

REVOKE TRUNCATE, TRIGGER, REFERENCES ON ALL TABLES IN SCHEMA ledger
  FROM PUBLIC, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker;

-- Read grants for all runtime roles on all tables EXCEPT shaam_oauth_tokens!
GRANT SELECT ON ALL TABLES IN SCHEMA ledger
  TO il_erp_guard, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker;

-- CRITICAL ISOLATION (Test #17!): ZERO access to shaam_oauth_tokens for TIER1/2/3/CPA!
REVOKE ALL ON ledger.shaam_oauth_tokens
  FROM PUBLIC, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;
GRANT SELECT, INSERT, UPDATE ON ledger.shaam_oauth_tokens TO il_erp_shaam_worker, il_erp_guard;

-- il_erp_guard full DML
GRANT INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA ledger TO il_erp_guard;

-- Re-apply Ring 1 table DML grants for tier2_draft, tier3_post, cpa_auditor + add Ring 2 grants!
GRANT INSERT, DELETE ON ledger.journal_entries TO il_erp_tier2_draft, il_erp_tier3_post, il_erp_cpa_auditor;
GRANT UPDATE (
  fiscal_year_id, fiscal_period_id, branch_id, batch_no, sign_mode, entry_mode, entry_type_label,
  posting_date, doc_date, value_date, ref_1, ref_1_doc_type, ref_2, ref_2_doc_type,
  description, source_system, external_ref, source_doc_id, reverses_entry_id
) ON ledger.journal_entries TO il_erp_tier2_draft, il_erp_tier3_post;
GRANT UPDATE (
  fiscal_year_id, fiscal_period_id, branch_id, batch_no, sign_mode, entry_mode, entry_type_label,
  posting_date, doc_date, value_date, ref_1, ref_1_doc_type, ref_2, ref_2_doc_type,
  description, source_system, external_ref
) ON ledger.journal_entries TO il_erp_cpa_auditor;

GRANT INSERT, UPDATE, DELETE ON
  ledger.journal_lines, ledger.journal_line_dimensions, ledger.journal_vat_facts
TO il_erp_tier2_draft, il_erp_tier3_post, il_erp_cpa_auditor;

-- Ring 2 DRAFT authoring for tier2_draft, tier2_issue, tier3_post (NO status/doc_no/issue_timestamp/is_cancelled_1228 UPDATE!)
GRANT INSERT, DELETE ON ledger.documents TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;
GRANT UPDATE (
  series_id, branch_id, supplier_doc_no, supplier_allocation_number_full,
  manual_book_id, manual_book_serial, customer_id, supplier_id, shipping_address_id,
  payment_term_id, incoterms, snapshot_name, snapshot_vat_id, snapshot_account_key,
  snapshot_dest_code, snapshot_gln_code, snapshot_street, snapshot_house_no,
  snapshot_city, snapshot_zip, snapshot_country, snapshot_country_code, snapshot_phone, snapshot_email,
  doc_date, posting_date, value_date, due_date, received_date, vat_period_id, tax_point_date,
  dispatch_timestamp, currency_code, fx_rate_micros, fx_rate_unit, fx_total_minor,
  amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
  amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot, withholding_tax_agorot,
  customs_declaration_no, is_reverse_charge, reverse_charge_consent_ref, force_shaam_allocation,
  notes, source_system, external_ref
) ON ledger.documents TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

GRANT INSERT, UPDATE, DELETE ON
  ledger.document_lines,
  ledger.document_line_dimensions,
  ledger.document_line_links,
  ledger.document_payments,
  ledger.checks,
  ledger.ap_inbox_files,
  ledger.ap_inbox_invoices
TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

GRANT INSERT ON ledger.customer_esign_consents TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- Master data & statutory setup for il_erp_tier3_post
GRANT INSERT, UPDATE, DELETE ON
  ledger.branches, ledger.fiscal_years, ledger.fiscal_periods, ledger.fx_rates,
  ledger.vat_rules, ledger.dimensions, ledger.dimension_values, ledger.gl_accounts,
  ledger.import_batches, ledger.users, ledger.api_keys,
  ledger.payment_terms, ledger.customers, ledger.customer_addresses,
  ledger.suppliers, ledger.supplier_withholding_certs, ledger.gl_posting_rules,
  ledger.document_series, ledger.tenant_signing_profiles,
  ledger.shaam_emergency_numbers, ledger.shaam_outage_declarations,
  ledger.form102_filings
TO il_erp_tier3_post;

GRANT INSERT ON ledger.approval_tokens, ledger.withholding_tax_ledger TO il_erp_tier3_post;

-- SHAAM worker permissions on outbox & emergency pool
GRANT SELECT, UPDATE ON ledger.shaam_allocations, ledger.shaam_emergency_numbers TO il_erp_shaam_worker;

RESET ROLE;

-- Private functions: ZERO external grants!
REVOKE ALL ON FUNCTION
  ledger._post_entry_internal(UUID, UUID, UUID, UUID, UUID, BOOLEAN, UUID),
  ledger._reverse_journal_entry_internal(UUID, UUID, UUID, DATE, UUID, UUID, BOOLEAN, UUID),
  ledger._resolve_gl_rule(UUID, CHAR(3), TEXT, VARCHAR(32), TEXT, DATE),
  ledger._post_document_to_gl(UUID, UUID, UUID, UUID, VARCHAR(30), BOOLEAN)
FROM PUBLIC, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker;

-- Pure & read helpers for all runtime roles
GRANT EXECUTE ON FUNCTION
  ledger.current_tenant_id(),
  ledger.gen_uuid_v7(),
  ledger.is_valid_il_id(TEXT),
  ledger.round_half_up_div(NUMERIC, NUMERIC),
  ledger.calc_reg18_deductible_vat(BIGINT, SMALLINT, SMALLINT),
  ledger.convert_fx_to_base(BIGINT, BIGINT, INTEGER, SMALLINT, SMALLINT),
  ledger.effective_wht_rate(UUID, UUID, SMALLINT, CHAR(2), DATE),
  ledger.v_trial_balance(DATE, DATE, BOOLEAN),
  ledger.v_gl_export_b100(DATE, DATE),
  ledger.v_gl_export_b110(DATE, DATE),
  ledger.v_form_6111_report(DATE, DATE)
TO il_erp_guard, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker;

-- SECURITY INVOKER & guard trigger functions need EXECUTE for DML roles + il_erp_owner
GRANT EXECUTE ON FUNCTION
  ledger.tg_block_truncate(),
  ledger.tg_tenants_guard(),
  ledger.tg_approval_tokens_guard(),
  ledger.tg_journal_entries_guard(),
  ledger.tg_journal_lines_guard(),
  ledger.tg_journal_line_dims_guard(),
  ledger.tg_journal_vat_facts_guard(),
  ledger.tg_reconciliations_guard(),
  ledger.tg_reconciliation_lines_guard(),
  ledger.tg_audit_events_guard(),
  ledger.tg_customers_guard(),
  ledger.tg_suppliers_guard(),
  ledger.tg_supplier_wht_certs_lock(),
  ledger.tg_esign_consents_append_only(),
  ledger.tg_documents_guard(),
  ledger.tg_doc_child_draft_only(),
  ledger.tg_check_lifecycle_guard(),
  ledger.tg_signing_profiles_guard(),
  ledger.tg_document_signatures_guard(),
  ledger.tg_form102_filings_guard(),
  ledger.tg_wht_ledger_guard()
TO il_erp_owner, il_erp_guard, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker;

-- Idempotency & export helpers
GRANT EXECUTE ON FUNCTION
  ledger.claim_idempotency_key(UUID, UUID, VARCHAR(128), BYTEA, INT),
  ledger.complete_idempotency_key(UUID, UUID, VARCHAR(128), UUID, JSONB)
TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

GRANT EXECUTE ON FUNCTION
  ledger.record_statutory_export(UUID, TEXT, CHAR(15), CHAR(8), VARCHAR(50), DATE, DATE, JSONB, JSONB, JSONB, UUID, UUID)
TO il_erp_tier3_post, il_erp_cpa_auditor;

-- Document issuance & signing for tier2_issue AND tier3_post (NEVER tier2_draft or cpa_auditor! Test #17!)
GRANT EXECUTE ON FUNCTION
  ledger.finalize_document(UUID, UUID, UUID, UUID, UUID, UUID),
  ledger.claim_document_original(UUID, UUID, TEXT, UUID, UUID, TEXT, UUID),
  ledger.complete_document_signature(UUID, UUID, TEXT, BYTEA, TEXT, BYTEA, UUID),
  ledger.record_delivery_paper_print(UUID, UUID, UUID),
  ledger.void_order(UUID, UUID, UUID, UUID)
TO il_erp_tier2_issue, il_erp_tier3_post;

-- SHAAM outcome & late allocation for shaam_worker AND tier3_post
GRANT EXECUTE ON FUNCTION
  ledger.record_shaam_outcome(UUID, UUID, TEXT, TEXT, UUID, VARCHAR(30), VARCHAR(10), TEXT, JSONB, UUID),
  ledger.attach_late_allocation(UUID, UUID, VARCHAR(30), UUID)
TO il_erp_shaam_worker, il_erp_tier3_post;

-- Full Ring 1 + Ring 2 privileged operations exclusively for il_erp_tier3_post
GRANT EXECUTE ON FUNCTION
  ledger.append_audit_event(UUID, TEXT, TEXT, UUID, UUID, UUID, UUID, JSONB),
  ledger.post_entry(UUID, UUID, UUID, UUID, UUID),
  ledger.reverse_journal_entry(UUID, UUID, UUID, DATE, UUID, UUID),
  ledger.create_reconciliation(UUID, UUID, DATE, JSONB, UUID, UUID, UUID),
  ledger.cancel_reconciliation(UUID, UUID, UUID, UUID, DATE, UUID, UUID),
  ledger.lock_vat_period(UUID, CHAR(6), UUID, BOOLEAN, UUID),
  ledger.close_period(UUID, UUID, TEXT, UUID, UUID),
  ledger.reopen_period(UUID, UUID, UUID, UUID, UUID),
  ledger.close_fiscal_year(UUID, UUID, UUID, UUID, UUID),
  ledger.seal_migration(UUID, UUID, UUID),
  ledger.import_journal_entry(UUID, UUID, UUID, UUID, JSONB, JSONB, UUID),
  ledger.reissue_reverse_charge_action3(UUID, UUID, TEXT, UUID, UUID, VARCHAR(30)),
  ledger.bounce_check(UUID, UUID, DATE, UUID, TEXT, UUID, UUID),
  ledger.lock_form102_filing(UUID, TEXT, SMALLINT, SMALLINT, UUID, UUID, TEXT),
  ledger.import_document(UUID, UUID, JSONB, JSONB, JSONB, UUID)
TO il_erp_tier3_post;
