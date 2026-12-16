-- ============================================================================
-- il-erp-kernel | v1.3 WP-1 Core Additive Patch for Rings 1 & 2
-- Migration 0010:
--   Closes Priority Market Audit WP-1 gaps & contradictions in built Rings 1-2:
--     1. PAIN-61 / PAIN-33 : tenants.lifecycle_status ('READ_ONLY_ARCHIVE') + country_pack_code
--     2. PAIN-06           : api_keys.scoped_permissions
--     3. PAIN-03           : tenant_signing_profiles Multi-Provider KMS ('TENANT_AZURE_KV','TENANT_LOCAL_HSM')
--     4. PAIN-29 / PAIN-68 : customers.vat_union_id, suppliers.vat_union_id (PCN874 vs 856/1.31),
--                            documents.is_casual_transaction ('עסקת אקראי')
--     5. PAIN-67           : suppliers.linked_customer_id + ledger.net_customer_supplier_balances()
--                            ('PARTY_NETTING' JE + dual INTERNAL reconciliations in 1 call),
--                            ledger.ap_disputes + open/resolve Guards + v_ap_payable_ceiling,
--                            ledger.v_trial_balance_dynamic() (auto-sync unclosed prior-year P&L!)
--     6. PAIN-75           : ledger.document_line_balance_closures + ledger.close_order_line_balance()
--                            + updated ledger.v_customer_obligo subtracting closed order balances
--     7. PAIN-24           : ledger.bulk_writeoff_small_balances() (atomic RECON_ADJ + INTERNAL recons)
--     8. PAIN-66           : ledger.tenant_feature_flags (Opt-In breaking policies:
--                            enforce_doc_date_monotonicity, disallow_negative_doc_qty)
--     9. Typed Composite FK readiness: UNIQUE (tenant_id, id, doc_type, supplier_id) on documents
--        & UNIQUE (tenant_id, id, action_type) on approval_tokens
-- Target: PostgreSQL 16+ (Strictly additive, 0 regressions on 0001..0009, 53/53 tests, Gate B/B2)
-- ============================================================================

SET LOCAL ROLE il_erp_owner;

-- ============================================================================
-- PART 1: ADDITIVE EXTENSIONS TO EXISTING RING 1 & RING 2 TABLES
-- ============================================================================

-- 1.1 tenants: lifecycle_status (READ_ONLY_ARCHIVE for 7y zero-hostage exit) & country_pack_code
ALTER TABLE ledger.tenants
  ADD COLUMN IF NOT EXISTS lifecycle_status TEXT NOT NULL DEFAULT 'ACTIVE'
    CHECK (lifecycle_status IN ('ACTIVE','SUSPENDED','READ_ONLY_ARCHIVE')),
  ADD COLUMN IF NOT EXISTS country_pack_code CHAR(2) NOT NULL DEFAULT 'IL'
    CHECK (country_pack_code ~ '^[A-Z]{2}$');

-- 1.2 api_keys: fine-grained per-key permission subset (PAIN-06)
ALTER TABLE ledger.api_keys
  ADD COLUMN IF NOT EXISTS scoped_permissions VARCHAR(50)[];

-- 1.3 approval_tokens: extend action_type + add typed Composite FK anchor
ALTER TABLE ledger.approval_tokens
  DROP CONSTRAINT IF EXISTS approval_tokens_action_type_check;
ALTER TABLE ledger.approval_tokens
  ADD CONSTRAINT approval_tokens_action_type_check CHECK (action_type IN (
    'POST_ENTRY','REOPEN_PERIOD','CLOSE_YEAR','CANCEL_RECON',
    'FINALIZE_DOCUMENT','SHAAM_DECISION','OVERRIDE_CREDIT_HOLD',
    'OVERRIDE_AP_UNVERIFIED','OVERRIDE_OVER_FULFILL','OVERRIDE_WHT_RATE',
    'OVERRIDE_CASH_UNLINKED','OVERRIDE_GL_ACCOUNT','LOCK_FORM102',
    'BOUNCE_CHECK','CLAIM_DOCUMENT_ORIGINAL','VOID_ORDER',
    -- v1.3 WP-1 / WP-2 action types
    'EXPORT_TENANT_EXIT_BUNDLE','BULK_SMALL_BALANCE_WRITEOFF',
    'NET_CUSTOMER_SUPPLIER','OVERRIDE_BELOW_COST','CLOSE_ORDER_BALANCE',
    'APPROVE_MASAV_DEBIT_RUN','POST_INVENTORY_DISPOSAL','MANAGE_FEATURE_FLAGS',
    'MANAGE_TENANT_LIFECYCLE'
  ));

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'ledger.approval_tokens'::regclass
       AND conname  = 'uq_approval_tokens_tenant_id_action'
  ) THEN
    ALTER TABLE ledger.approval_tokens
      ADD CONSTRAINT uq_approval_tokens_tenant_id_action UNIQUE (tenant_id, id, action_type);
  END IF;
END
$$;

-- 1.4 journal_entries: add PARTY_NETTING entry_mode (PAIN-67)
ALTER TABLE ledger.journal_entries
  DROP CONSTRAINT IF EXISTS journal_entries_entry_mode_check;
ALTER TABLE ledger.journal_entries
  ADD CONSTRAINT journal_entries_entry_mode_check CHECK (entry_mode IN (
    'GENERAL','SALES_INVOICE','SALES_CREDIT','RECEIPT','RECEIPT_REVERSAL',
    'CASH_DISBURSEMENT','CASH_DISBURSEMENT_REVERSAL','BANK_DEPOSIT','BANK_DEPOSIT_REVERSAL',
    'SUPPLIER_INVOICE','SUPPLIER_CREDIT','SELF_INVOICE','BANK_FEE_INTEREST',
    'PAYROLL','DEPRECIATION','ACCRUAL','FX_DIFF','FX_REVAL','RECON_ADJ',
    'PARTY_TRANSFER','PARTY_NETTING','VAT_SETTLEMENT','ADJUSTING',
    'YEAR_END_CLOSE','OPENING_BALANCE','STORNO'
  ));

-- 1.5 customers & suppliers: vat_union_id (PAIN-29/68) & linked_customer_id (PAIN-67)
ALTER TABLE ledger.customers
  ADD COLUMN IF NOT EXISTS vat_union_id CHAR(9)
    CHECK (vat_union_id IS NULL OR ledger.is_valid_il_id(vat_union_id));

ALTER TABLE ledger.suppliers
  ADD COLUMN IF NOT EXISTS vat_union_id CHAR(9)
    CHECK (vat_union_id IS NULL OR ledger.is_valid_il_id(vat_union_id)),
  ADD COLUMN IF NOT EXISTS linked_customer_id UUID;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'ledger.suppliers'::regclass
       AND conname  = 'fk_suppliers_linked_customer'
  ) THEN
    ALTER TABLE ledger.suppliers
      ADD CONSTRAINT fk_suppliers_linked_customer
      FOREIGN KEY (tenant_id, linked_customer_id)
      REFERENCES ledger.customers(tenant_id, id) ON DELETE RESTRICT;
  END IF;
END
$$;

CREATE UNIQUE INDEX IF NOT EXISTS uq_suppliers_linked_cust
  ON ledger.suppliers (tenant_id, linked_customer_id)
  WHERE linked_customer_id IS NOT NULL;

-- 1.6 documents: is_casual_transaction (PAIN-68) + Composite FK anchor (tenant_id, id, doc_type, supplier_id)
ALTER TABLE ledger.documents
  ADD COLUMN IF NOT EXISTS is_casual_transaction BOOLEAN NOT NULL DEFAULT false;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'ledger.documents'::regclass
       AND conname  = 'chk_documents_casual_tx'
  ) THEN
    -- On supplier 700, a casual transaction from a non-dealer MUST be self-assessed (is_reverse_charge = true -> M+C)!
    ALTER TABLE ledger.documents
      ADD CONSTRAINT chk_documents_casual_tx
      CHECK (NOT is_casual_transaction OR (doc_type IN ('305','320','700') AND (doc_type <> '700' OR is_reverse_charge = true)));
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'ledger.documents'::regclass
       AND conname  = 'uq_docs_tenant_id_type_sup'
  ) THEN
    ALTER TABLE ledger.documents
      ADD CONSTRAINT uq_docs_tenant_id_type_sup UNIQUE (tenant_id, id, doc_type, supplier_id);
  END IF;
END
$$;

-- 1.7 tenant_signing_profiles: Multi-Provider KMS support (PAIN-03)
ALTER TABLE ledger.tenant_signing_profiles
  DROP CONSTRAINT IF EXISTS tenant_signing_profiles_provider_name_check;
ALTER TABLE ledger.tenant_signing_profiles
  ADD CONSTRAINT tenant_signing_profiles_provider_name_check CHECK (provider_name IN (
    'COMSIGN','PERSONALID','TENANT_AWS_KMS','TENANT_GCP_KMS','TENANT_AZURE_KV','TENANT_LOCAL_HSM'
  ));


-- ============================================================================
-- PART 2: THREE NEW MULTI-TENANT TABLES (FORCE RLS + COMPOSITE FKs + NO TRUNCATE)
--   1. ledger.document_line_balance_closures (Ring 2 #30 — PAIN-75)
--   2. ledger.ap_disputes                    (Ring 2 #31 — PAIN-67)
--   3. ledger.tenant_feature_flags           (Layer 5 #18 early seed — PAIN-66)
-- ============================================================================

-- #30 document_line_balance_closures (Append-Only closure of unfulfilled order quantity!)
CREATE TABLE ledger.document_line_balance_closures (
  id                 UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id          UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  document_id        UUID         NOT NULL,
  document_line_id   UUID         NOT NULL,
  closed_qty_scaled4 BIGINT       NOT NULL CHECK (closed_qty_scaled4 > 0),
  reason             VARCHAR(120) NOT NULL CHECK (length(btrim(reason)) >= 3),
  approval_token_id  UUID,
  closed_by          UUID         NOT NULL,
  closed_at          TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, document_id, document_line_id)
    REFERENCES ledger.document_lines(tenant_id, document_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, closed_by)
    REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approval_token_id)
    REFERENCES ledger.approval_tokens(tenant_id, id) ON DELETE RESTRICT
);

CREATE INDEX idx_dlbc_line
  ON ledger.document_line_balance_closures (tenant_id, document_line_id);

-- #31 ap_disputes (Partial Supplier Invoice 700 Dispute holding disputed amount from payment runs!)
CREATE TABLE ledger.ap_disputes (
  id                             UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                      UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  dispute_no                     VARCHAR(20) NOT NULL,
  supplier_id                    UUID        NOT NULL,
  supplier_doc_type_gen          CHAR(3)     GENERATED ALWAYS AS ('700') STORED,
  supplier_document_id           UUID        NOT NULL,
  supplier_document_line_id      UUID,
  dispute_kind                   TEXT        NOT NULL CHECK (dispute_kind IN (
    'PRICE_VARIANCE','QTY_SHORTAGE','DAMAGED_GOODS','QUALITY','DUPLICATE','TAX_MISMATCH','OTHER'
  )),
  disputed_amount_agorot         BIGINT      NOT NULL CHECK (disputed_amount_agorot > 0),
  status                         TEXT        NOT NULL DEFAULT 'OPEN' CHECK (status IN (
    'OPEN','UNDER_REVIEW','RESOLVED_CREDITED','RESOLVED_APPROVED_TO_PAY','REJECTED'
  )),
  resolution_credit_doc_type_gen CHAR(3)     GENERATED ALWAYS AS (
    CASE WHEN resolution_credit_doc_id IS NOT NULL THEN '710' END
  ) STORED,
  resolution_credit_doc_id       UUID,
  summary                        TEXT        NOT NULL CHECK (length(btrim(summary)) >= 5),
  opened_by                      UUID        NOT NULL,
  resolved_by                    UUID,
  resolved_at                    TIMESTAMPTZ,
  revision                       BIGINT      NOT NULL DEFAULT 0 CHECK (revision >= 0),
  created_at                     TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK ((status IN ('RESOLVED_CREDITED','RESOLVED_APPROVED_TO_PAY','REJECTED')) = (resolved_at IS NOT NULL AND resolved_by IS NOT NULL)),
  CHECK ((status = 'RESOLVED_CREDITED') = (resolution_credit_doc_id IS NOT NULL)),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, dispute_no),
  FOREIGN KEY (tenant_id, supplier_id)
    REFERENCES ledger.suppliers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, supplier_document_id, supplier_doc_type_gen, supplier_id)
    REFERENCES ledger.documents(tenant_id, id, doc_type, supplier_id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, supplier_document_id, supplier_document_line_id)
    REFERENCES ledger.document_lines(tenant_id, document_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, resolution_credit_doc_id, resolution_credit_doc_type_gen, supplier_id)
    REFERENCES ledger.documents(tenant_id, id, doc_type, supplier_id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, opened_by)
    REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, resolved_by)
    REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);

CREATE INDEX idx_ap_disputes_doc
  ON ledger.ap_disputes (tenant_id, supplier_document_id)
  WHERE status IN ('OPEN','UNDER_REVIEW');

-- #18 (Layer 5 early seed) tenant_feature_flags (Opt-In Breaking Policy Controls — PAIN-66)
CREATE TABLE ledger.tenant_feature_flags (
  id                UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id         UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  flag_key          VARCHAR(60) NOT NULL CHECK (flag_key IN (
    'enforce_doc_date_monotonicity',
    'disallow_negative_doc_qty',
    'auto_open_next_fiscal_period',
    'strict_duplicate_sku_check'
  )),
  is_enabled        BOOLEAN     NOT NULL DEFAULT false,
  rollout_policy    TEXT        NOT NULL DEFAULT 'OPT_IN' CHECK (rollout_policy IN ('OPT_IN','RECOMMENDED','TENANT_LOCKED')),
  opt_in_by         UUID,
  opt_in_at         TIMESTAMPTZ,
  approval_token_id UUID,
  updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, flag_key),
  FOREIGN KEY (tenant_id, opt_in_by)         REFERENCES ledger.users(tenant_id, id)           ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approval_token_id) REFERENCES ledger.approval_tokens(tenant_id, id) ON DELETE RESTRICT
);

-- Enable + FORCE RLS & BEFORE TRUNCATE on all 3 new tables
DO $$
DECLARE
  v_tbl TEXT;
BEGIN
  FOREACH v_tbl IN ARRAY ARRAY['document_line_balance_closures', 'ap_disputes', 'tenant_feature_flags'] LOOP
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ROW LEVEL SECURITY;', v_tbl);
    EXECUTE format('ALTER TABLE ledger.%I FORCE  ROW LEVEL SECURITY;', v_tbl);
    EXECUTE format(
      'CREATE POLICY p_tenant_iso ON ledger.%I FOR ALL
         USING      (tenant_id = ledger.current_tenant_id())
         WITH CHECK (tenant_id = ledger.current_tenant_id());',
      v_tbl
    );
    EXECUTE format(
      'CREATE TRIGGER trg_%I_no_truncate BEFORE TRUNCATE ON ledger.%I
         FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate();',
      v_tbl, v_tbl
    );
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ALWAYS TRIGGER trg_%I_no_truncate;', v_tbl, v_tbl);
  END LOOP;
END
$$;

RESET ROLE;


-- ============================================================================
-- PART 3: SECURITY DEFINER TRIGGERS (ARCHIVED TENANT, VAT UNION ID, FEATURE FLAGS,
--         APPEND-ONLY IMMUTABILITY)
-- ============================================================================

-- 3.1 Block ALL writes on READ_ONLY_ARCHIVE / SUSPENDED tenants (PAIN-61)
CREATE OR REPLACE FUNCTION ledger.tg_block_archived_tenant_write()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_tid    UUID := COALESCE(NEW.tenant_id, OLD.tenant_id);
  v_status TEXT;
BEGIN
  SELECT lifecycle_status INTO v_status FROM ledger.tenants WHERE id = v_tid;
  IF v_status IS NOT NULL AND v_status <> 'ACTIVE' THEN
    RAISE EXCEPTION 'TENANT_NOT_ACTIVE: Tenant % is in % mode (read-only statutory archive; writes blocked)',
      v_tid, v_status
      USING ERRCODE = '42501';
  END IF;
  RETURN COALESCE(NEW, OLD);
END;
$$;
ALTER FUNCTION ledger.tg_block_archived_tenant_write() OWNER TO il_erp_guard;

-- 3.2 Apply counterparty vat_union_id on journal_vat_facts for PCN874 (PAIN-29/68)
--     Keeps legal vat_id intact on documents/Form 856 while reporting union VAT ID to PCN874!
CREATE OR REPLACE FUNCTION ledger.tg_jvf_apply_vat_union_id()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_src_doc_id  UUID;
  v_union_vat   CHAR(9);
BEGIN
  IF NEW.pcn874_tx_type IN ('K', 'R') THEN
    RETURN NEW;
  END IF;

  SELECT je.source_doc_id INTO v_src_doc_id
    FROM ledger.journal_entries je
   WHERE je.tenant_id = NEW.tenant_id AND je.id = NEW.journal_entry_id;

  IF v_src_doc_id IS NOT NULL THEN
    SELECT COALESCE(s.vat_union_id, c.vat_union_id)
      INTO v_union_vat
      FROM ledger.documents d
      LEFT JOIN ledger.suppliers s ON s.tenant_id = d.tenant_id AND s.id = d.supplier_id
      LEFT JOIN ledger.customers c ON c.tenant_id = d.tenant_id AND c.id = d.customer_id
     WHERE d.tenant_id = NEW.tenant_id AND d.id = v_src_doc_id;

    IF v_union_vat IS NOT NULL THEN
      NEW.counterparty_vat_id := v_union_vat;
    END IF;
  END IF;

  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_jvf_apply_vat_union_id() OWNER TO il_erp_guard;

-- 3.3 Opt-In Feature Flag & Closed-Order-Balance enforcement on document finalization (PAIN-66, PAIN-75)
CREATE OR REPLACE FUNCTION ledger.tg_documents_v13_feature_flags()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_disallow_neg   BOOLEAN := false;
  v_mono_date      BOOLEAN := false;
  v_max_prior_date DATE;
  v_src_line       RECORD;
  v_closed_qty     BIGINT;
  v_already_linked BIGINT;
BEGIN
  IF OLD.status = 'DRAFT' AND NEW.status IN ('FINALIZED', 'PENDING_SHAAM') THEN
    -- (a) Enforce closed order line balance ceiling (PAIN-75): closed_qty reduces fulfillable ceiling!
    FOR v_src_line IN
      SELECT dll.source_line_id, dll.linked_qty_scaled4, dll.override_approval_token_id,
             sl.quantity_scaled4 AS orig_qty
        FROM ledger.document_line_links dll
        JOIN ledger.document_lines sl
          ON sl.tenant_id = dll.tenant_id AND sl.id = dll.source_line_id
       WHERE dll.tenant_id = NEW.tenant_id
         AND dll.target_doc_id = NEW.id
         AND dll.source_line_id IS NOT NULL
         AND dll.link_kind IN ('FULFILLMENT', 'CONSOLIDATION', 'RESERVATION_FULFILLMENT')
    LOOP
      SELECT COALESCE(SUM(dlbc.closed_qty_scaled4), 0)::BIGINT
        INTO v_closed_qty
        FROM ledger.document_line_balance_closures dlbc
       WHERE dlbc.tenant_id = NEW.tenant_id
         AND dlbc.document_line_id = v_src_line.source_line_id;

      IF v_closed_qty > 0 THEN
        SELECT COALESCE(SUM(ABS(dll2.linked_qty_scaled4)), 0)::BIGINT
          INTO v_already_linked
          FROM ledger.document_line_links dll2
          JOIN ledger.documents td
            ON td.tenant_id = dll2.tenant_id AND td.id = dll2.target_doc_id
         WHERE dll2.tenant_id = NEW.tenant_id
           AND dll2.source_line_id = v_src_line.source_line_id
           AND dll2.link_kind IN ('FULFILLMENT', 'CONSOLIDATION', 'RESERVATION_FULFILLMENT')
           AND td.status IN ('FINALIZED', 'PENDING_SHAAM')
           AND td.id <> NEW.id;

        IF (v_already_linked + ABS(v_src_line.linked_qty_scaled4) + v_closed_qty) > ABS(v_src_line.orig_qty) THEN
          IF v_src_line.override_approval_token_id IS NULL THEN
            RAISE EXCEPTION 'OVER_FULFILLMENT_CLOSED_BALANCE: source line % orig=% linked=% closed=% requested=%',
              v_src_line.source_line_id, v_src_line.orig_qty, v_already_linked, v_closed_qty, v_src_line.linked_qty_scaled4
              USING ERRCODE = '23514';
          END IF;
        END IF;
      END IF;
    END LOOP;

    -- (b) Opt-In Tenant Feature Flags (PAIN-66)
    SELECT COALESCE(BOOL_OR(flag_key = 'disallow_negative_doc_qty' AND is_enabled), false),
           COALESCE(BOOL_OR(flag_key = 'enforce_doc_date_monotonicity' AND is_enabled), false)
      INTO v_disallow_neg, v_mono_date
      FROM ledger.tenant_feature_flags
     WHERE tenant_id = NEW.tenant_id
       AND flag_key IN ('disallow_negative_doc_qty', 'enforce_doc_date_monotonicity');

    IF v_disallow_neg AND NEW.doc_type NOT IN ('830', '840') THEN
      PERFORM 1
        FROM ledger.document_lines dl
       WHERE dl.tenant_id = NEW.tenant_id
         AND dl.document_id = NEW.id
         AND dl.quantity_scaled4 < 0;
      IF FOUND THEN
        RAISE EXCEPTION 'FEATURE_FLAG_NEGATIVE_QTY_BLOCKED: Tenant opted in to disallow_negative_doc_qty (doc_type=%)',
          NEW.doc_type
          USING ERRCODE = '23514';
      END IF;
    END IF;

    IF v_mono_date AND NEW.series_id IS NOT NULL THEN
      SELECT MAX(d.doc_date)
        INTO v_max_prior_date
        FROM ledger.documents d
       WHERE d.tenant_id = NEW.tenant_id
         AND d.series_id = NEW.series_id
         AND d.id <> NEW.id
         AND d.status IN ('FINALIZED', 'PENDING_SHAAM');

      IF v_max_prior_date IS NOT NULL AND NEW.doc_date < v_max_prior_date THEN
        RAISE EXCEPTION 'FEATURE_FLAG_DOC_DATE_REGRESSION: doc_date % precedes latest issued date % in series %',
          NEW.doc_date, v_max_prior_date, NEW.series_id
          USING ERRCODE = '23514';
      END IF;
    END IF;
  END IF;

  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_documents_v13_feature_flags() OWNER TO il_erp_guard;

-- 3.4 Append-Only & Guard-Only triggers for new tables
CREATE OR REPLACE FUNCTION ledger.tg_dlbc_append_only_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF current_user <> 'il_erp_guard' THEN
      RAISE EXCEPTION 'document_line_balance_closures may only be inserted via ledger.close_order_line_balance()'
        USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'document_line_balance_closures is strictly append-only (UPDATE/DELETE forbidden)'
    USING ERRCODE = '42501';
END;
$$;
ALTER FUNCTION ledger.tg_dlbc_append_only_guard() OWNER TO il_erp_guard;

CREATE OR REPLACE FUNCTION ledger.tg_ap_disputes_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'ap_disputes may only be mutated via ledger.open_ap_dispute() / resolve_ap_dispute()'
      USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'ap_disputes rows cannot be deleted (resolve or reject instead)'
      USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'UPDATE' THEN
    NEW.revision := OLD.revision + 1;
  END IF;
  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_ap_disputes_guard() OWNER TO il_erp_guard;

CREATE OR REPLACE FUNCTION ledger.tg_feature_flags_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'tenant_feature_flags may only be changed via ledger.set_tenant_feature_flag()'
      USING ERRCODE = '42501';
  END IF;
  RETURN COALESCE(NEW, OLD);
END;
$$;
ALTER FUNCTION ledger.tg_feature_flags_guard() OWNER TO il_erp_guard;

-- Attach all triggers (alphabetical order guarantees trg_01_* fires BEFORE Ring 1/2 guards!)
SET LOCAL ROLE il_erp_owner;

DO $$
DECLARE
  v_tbl TEXT;
BEGIN
  FOREACH v_tbl IN ARRAY ARRAY[
    'journal_entries','journal_lines','documents','document_lines',
    'reconciliations','document_line_balance_closures','ap_disputes'
  ] LOOP
    EXECUTE format(
      'CREATE TRIGGER trg_01_%I_archive_block
         BEFORE INSERT OR UPDATE OR DELETE ON ledger.%I
         FOR EACH ROW EXECUTE FUNCTION ledger.tg_block_archived_tenant_write();',
      v_tbl, v_tbl
    );
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ALWAYS TRIGGER trg_01_%I_archive_block;', v_tbl, v_tbl);
  END LOOP;
END
$$;

CREATE TRIGGER trg_01_jvf_apply_vat_union_id
  BEFORE INSERT ON ledger.journal_vat_facts
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_jvf_apply_vat_union_id();
ALTER TABLE ledger.journal_vat_facts ENABLE ALWAYS TRIGGER trg_01_jvf_apply_vat_union_id;

CREATE TRIGGER trg_02_documents_v13_feature_flags
  BEFORE UPDATE ON ledger.documents
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_documents_v13_feature_flags();
ALTER TABLE ledger.documents ENABLE ALWAYS TRIGGER trg_02_documents_v13_feature_flags;

CREATE TRIGGER trg_dlbc_append_only
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.document_line_balance_closures
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_dlbc_append_only_guard();
ALTER TABLE ledger.document_line_balance_closures ENABLE ALWAYS TRIGGER trg_dlbc_append_only;

CREATE TRIGGER trg_ap_disputes_guard
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.ap_disputes
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_ap_disputes_guard();
ALTER TABLE ledger.ap_disputes ENABLE ALWAYS TRIGGER trg_ap_disputes_guard;

CREATE TRIGGER trg_feature_flags_guard
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.tenant_feature_flags
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_feature_flags_guard();
ALTER TABLE ledger.tenant_feature_flags ENABLE ALWAYS TRIGGER trg_feature_flags_guard;

RESET ROLE;


-- ============================================================================
-- PART 4: GUARD FUNCTIONS (il_erp_guard SECURITY DEFINER, CANONICAL LOCK ORDER)
-- ============================================================================

-- 4.1 Close Unfulfilled Order Line Balance (100/500 ONLY, Append-Only — PAIN-75)
CREATE OR REPLACE FUNCTION ledger.close_order_line_balance(
  p_tenant_id         UUID,
  p_document_line_id  UUID,
  p_closed_qty_scaled4 BIGINT,
  p_reason            VARCHAR(120),
  p_actor_user_id     UUID,
  p_approval_token_id UUID DEFAULT NULL
)
RETURNS TABLE (
  closure_id            UUID,
  remaining_qty_scaled4 BIGINT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant     UUID := ledger.current_tenant_id();
  v_line           ledger.document_lines%ROWTYPE;
  v_doc            ledger.documents%ROWTYPE;
  v_used_qty       BIGINT;
  v_already_closed BIGINT;
  v_available      BIGINT;
  v_tok            RECORD;
  v_closure_id     UUID := ledger.gen_uuid_v7();
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  IF p_closed_qty_scaled4 IS NULL OR p_closed_qty_scaled4 <= 0 THEN
    RAISE EXCEPTION 'closed_qty_scaled4 must be positive' USING ERRCODE = '23514';
  END IF;

  -- Pre-read line to acquire canonical locks: 1.tenants -> 2.users -> 26.documents -> 27.document_lines -> 50.approval_tokens
  SELECT * INTO v_line
    FROM ledger.document_lines
   WHERE tenant_id = p_tenant_id AND id = p_document_line_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Document line % not found', p_document_line_id USING ERRCODE = 'P0002';
  END IF;

  PERFORM 1 FROM ledger.tenants WHERE id = p_tenant_id AND lifecycle_status = 'ACTIVE' FOR KEY SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'TENANT_NOT_ACTIVE' USING ERRCODE = '42501';
  END IF;

  PERFORM 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR KEY SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Actor user % missing or inactive', p_actor_user_id USING ERRCODE = '42501';
  END IF;

  SELECT * INTO v_doc
    FROM ledger.documents
   WHERE tenant_id = p_tenant_id AND id = v_line.document_id
   FOR UPDATE;

  IF v_doc.doc_type NOT IN ('100', '500') OR v_doc.status <> 'FINALIZED' THEN
    RAISE EXCEPTION 'CLOSE_ORDER_BALANCE_INVALID: Only FINALIZED orders (100/500) support balance closure (got % / %)',
      v_doc.doc_type, v_doc.status
      USING ERRCODE = '23514';
  END IF;

  -- Lock document_line (Rank 27) to serialize concurrent fulfillment / closure races!
  SELECT * INTO v_line
    FROM ledger.document_lines
   WHERE tenant_id = p_tenant_id AND id = p_document_line_id
   FOR UPDATE;

  IF v_line.quantity_scaled4 <= 0 THEN
    RAISE EXCEPTION 'Cannot close balance on non-positive order line' USING ERRCODE = '23514';
  END IF;

  SELECT COALESCE(SUM(ABS(dll.linked_qty_scaled4)), 0)::BIGINT
    INTO v_used_qty
    FROM ledger.document_line_links dll
    JOIN ledger.documents td ON td.tenant_id = dll.tenant_id AND td.id = dll.target_doc_id
   WHERE dll.tenant_id = p_tenant_id
     AND dll.source_line_id = p_document_line_id
     AND dll.link_kind IN ('FULFILLMENT', 'CONSOLIDATION', 'RETURN_AGAINST')
     AND td.status IN ('FINALIZED', 'PENDING_SHAAM');

  SELECT COALESCE(SUM(closed_qty_scaled4), 0)::BIGINT
    INTO v_already_closed
    FROM ledger.document_line_balance_closures
   WHERE tenant_id = p_tenant_id
     AND document_line_id = p_document_line_id;

  v_available := v_line.quantity_scaled4 - v_used_qty - v_already_closed;
  IF p_closed_qty_scaled4 > v_available THEN
    RAISE EXCEPTION 'OVER_CLOSE_ORDER_BALANCE: Requested close % exceeds remaining unfulfilled qty % (ordered=%, fulfilled=%, already_closed=%)',
      p_closed_qty_scaled4, v_available, v_line.quantity_scaled4, v_used_qty, v_already_closed
      USING ERRCODE = '23514';
  END IF;

  IF p_approval_token_id IS NOT NULL THEN
    SELECT action_type, consumed_at, expires_at INTO v_tok
      FROM ledger.approval_tokens
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
     FOR UPDATE;
    IF NOT FOUND OR v_tok.action_type <> 'CLOSE_ORDER_BALANCE' OR v_tok.consumed_at IS NOT NULL OR v_tok.expires_at <= now() THEN
      RAISE EXCEPTION 'Invalid CLOSE_ORDER_BALANCE approval token' USING ERRCODE = '42501';
    END IF;
    UPDATE ledger.approval_tokens SET consumed_at = now()
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;
  END IF;

  INSERT INTO ledger.document_line_balance_closures (
    id, tenant_id, document_id, document_line_id, closed_qty_scaled4, reason, approval_token_id, closed_by
  ) VALUES (
    v_closure_id, p_tenant_id, v_doc.id, p_document_line_id, p_closed_qty_scaled4, p_reason, p_approval_token_id, p_actor_user_id
  );

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'ORDER_LINE_BALANCE_CLOSED', 'document_line_balance_closures', v_closure_id, p_actor_user_id, NULL, NULL,
    jsonb_build_object(
      'doc_type', v_doc.doc_type,
      'doc_no', v_doc.doc_no,
      'document_line_id', p_document_line_id,
      'closed_qty_scaled4', p_closed_qty_scaled4,
      'remaining_qty_scaled4', v_available - p_closed_qty_scaled4,
      'reason', p_reason
    )
  );

  RETURN QUERY SELECT v_closure_id, (v_available - p_closed_qty_scaled4)::BIGINT;
END;
$$;
ALTER FUNCTION ledger.close_order_line_balance(UUID, UUID, BIGINT, VARCHAR(120), UUID, UUID) OWNER TO il_erp_guard;

-- 4.2 AP Dispute Guards: open_ap_dispute() & resolve_ap_dispute() (PAIN-67)
CREATE OR REPLACE FUNCTION ledger.open_ap_dispute(
  p_tenant_id               UUID,
  p_dispute_no              VARCHAR(20),
  p_supplier_document_id    UUID,
  p_supplier_document_line_id UUID,
  p_dispute_kind            TEXT,
  p_disputed_amount_agorot  BIGINT,
  p_summary                 TEXT,
  p_actor_user_id           UUID
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant    UUID := ledger.current_tenant_id();
  v_doc           ledger.documents%ROWTYPE;
  v_open_disputed BIGINT;
  v_id            UUID := ledger.gen_uuid_v7();
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  PERFORM 1 FROM ledger.tenants WHERE id = p_tenant_id AND lifecycle_status = 'ACTIVE' FOR KEY SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'TENANT_NOT_ACTIVE' USING ERRCODE = '42501'; END IF;

  PERFORM 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR KEY SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Actor user % missing or inactive', p_actor_user_id USING ERRCODE = '42501'; END IF;

  SELECT * INTO v_doc
    FROM ledger.documents
   WHERE tenant_id = p_tenant_id AND id = p_supplier_document_id
   FOR UPDATE;

  IF NOT FOUND OR v_doc.doc_type <> '700' OR v_doc.status <> 'FINALIZED' THEN
    RAISE EXCEPTION 'AP_DISPUTE_INVALID_DOC: Only FINALIZED supplier 700 invoices may be disputed'
      USING ERRCODE = '23514';
  END IF;

  SELECT COALESCE(SUM(disputed_amount_agorot), 0)::BIGINT
    INTO v_open_disputed
    FROM ledger.ap_disputes
   WHERE tenant_id = p_tenant_id
     AND supplier_document_id = p_supplier_document_id
     AND status IN ('OPEN', 'UNDER_REVIEW');

  IF (v_open_disputed + p_disputed_amount_agorot) > ABS(v_doc.total_inc_vat_agorot) THEN
    RAISE EXCEPTION 'AP_DISPUTE_EXCEEDS_INVOICE: Active disputes % + new % exceeds invoice total %',
      v_open_disputed, p_disputed_amount_agorot, ABS(v_doc.total_inc_vat_agorot)
      USING ERRCODE = '23514';
  END IF;

  INSERT INTO ledger.ap_disputes (
    id, tenant_id, dispute_no, supplier_id, supplier_document_id, supplier_document_line_id,
    dispute_kind, disputed_amount_agorot, status, summary, opened_by
  ) VALUES (
    v_id, p_tenant_id, p_dispute_no, v_doc.supplier_id, p_supplier_document_id, p_supplier_document_line_id,
    p_dispute_kind, p_disputed_amount_agorot, 'OPEN', p_summary, p_actor_user_id
  );

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'AP_DISPUTE_OPENED', 'ap_disputes', v_id, p_actor_user_id, NULL, NULL,
    jsonb_build_object(
      'dispute_no', p_dispute_no,
      'supplier_document_id', p_supplier_document_id,
      'disputed_amount_agorot', p_disputed_amount_agorot
    )
  );

  RETURN v_id;
END;
$$;
ALTER FUNCTION ledger.open_ap_dispute(UUID, VARCHAR(20), UUID, UUID, TEXT, BIGINT, TEXT, UUID) OWNER TO il_erp_guard;

CREATE OR REPLACE FUNCTION ledger.resolve_ap_dispute(
  p_tenant_id                UUID,
  p_dispute_id               UUID,
  p_new_status               TEXT,
  p_resolution_credit_doc_id UUID,
  p_actor_user_id            UUID
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_disp       ledger.ap_disputes%ROWTYPE;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  PERFORM 1 FROM ledger.tenants WHERE id = p_tenant_id AND lifecycle_status = 'ACTIVE' FOR KEY SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'TENANT_NOT_ACTIVE' USING ERRCODE = '42501'; END IF;

  PERFORM 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR KEY SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Actor user % missing or inactive', p_actor_user_id USING ERRCODE = '42501'; END IF;

  SELECT * INTO v_disp
    FROM ledger.ap_disputes
   WHERE tenant_id = p_tenant_id AND id = p_dispute_id
   FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'AP dispute % not found', p_dispute_id USING ERRCODE = 'P0002';
  END IF;
  IF v_disp.status NOT IN ('OPEN', 'UNDER_REVIEW') THEN
    RAISE EXCEPTION 'AP dispute % is already terminal (%)', p_dispute_id, v_disp.status USING ERRCODE = '23514';
  END IF;

  IF p_new_status = 'RESOLVED_CREDITED' THEN
    PERFORM 1
      FROM ledger.documents
     WHERE tenant_id = p_tenant_id
       AND id = p_resolution_credit_doc_id
       AND doc_type = '710'
       AND supplier_id = v_disp.supplier_id
       AND status = 'FINALIZED';
    IF NOT FOUND THEN
      RAISE EXCEPTION 'RESOLVED_CREDITED requires a FINALIZED 710 supplier credit for the same supplier'
        USING ERRCODE = '23514';
    END IF;
  END IF;

  UPDATE ledger.ap_disputes
     SET status                   = p_new_status,
         resolution_credit_doc_id = CASE WHEN p_new_status = 'RESOLVED_CREDITED' THEN p_resolution_credit_doc_id ELSE NULL END,
         resolved_by              = p_actor_user_id,
         resolved_at              = now()
   WHERE tenant_id = p_tenant_id AND id = p_dispute_id;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'AP_DISPUTE_RESOLVED', 'ap_disputes', p_dispute_id, p_actor_user_id, NULL, NULL,
    jsonb_build_object(
      'dispute_no', v_disp.dispute_no,
      'new_status', p_new_status,
      'resolution_credit_doc_id', p_resolution_credit_doc_id
    )
  );
END;
$$;
ALTER FUNCTION ledger.resolve_ap_dispute(UUID, UUID, TEXT, UUID, UUID) OWNER TO il_erp_guard;

-- 4.3 Customer <-> Supplier Netting Guard (1-Click Atomic PARTY_NETTING + Dual Recons — PAIN-67)
CREATE OR REPLACE FUNCTION ledger.net_customer_supplier_balances(
  p_tenant_id           UUID,
  p_supplier_id         UUID,
  p_fiscal_period_id    UUID,
  p_posting_date        DATE,
  p_net_amount_agorot   BIGINT,
  p_customer_allocs     JSONB DEFAULT NULL,
  p_supplier_allocs     JSONB DEFAULT NULL,
  p_actor_user_id       UUID  DEFAULT NULL,
  p_api_key_id          UUID  DEFAULT NULL,
  p_approval_token_id   UUID  DEFAULT NULL
)
RETURNS TABLE (
  netting_je_id      UUID,
  netting_entry_no   BIGINT,
  customer_recon_id  UUID,
  supplier_recon_id  UUID
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant      UUID := ledger.current_tenant_id();
  v_sup             ledger.suppliers%ROWTYPE;
  v_cust            ledger.customers%ROWTYPE;
  v_fp              RECORD;
  v_tok             RECORD;
  v_je_id           UUID := ledger.gen_uuid_v7();
  v_entry_no        BIGINT;
  v_dr_line_id      UUID := ledger.gen_uuid_v7();
  v_cr_line_id      UUID := ledger.gen_uuid_v7();
  v_cust_recon_id   UUID := NULL;
  v_sup_recon_id    UUID := NULL;
  v_cust_recon_no   BIGINT;
  v_sup_recon_no    BIGINT;
  v_cust_lines_full JSONB;
  v_sup_lines_full  JSONB;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  IF p_net_amount_agorot IS NULL OR p_net_amount_agorot <= 0 THEN
    RAISE EXCEPTION 'p_net_amount_agorot must be positive' USING ERRCODE = '23514';
  END IF;

  -- Pre-read supplier -> customer link to obey Canonical Lock Order (1 -> 2 -> 4 -> 5 -> 11.customers -> 13.suppliers!)
  SELECT * INTO v_sup FROM ledger.suppliers WHERE tenant_id = p_tenant_id AND id = p_supplier_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Supplier % not found', p_supplier_id USING ERRCODE = 'P0002';
  END IF;
  IF v_sup.linked_customer_id IS NULL THEN
    RAISE EXCEPTION 'SUPPLIER_NOT_LINKED_TO_CUSTOMER: Set suppliers.linked_customer_id before netting'
      USING ERRCODE = '23514';
  END IF;

  -- Rank 1: tenants (FOR NO KEY UPDATE — matches _post_entry_internal, zero lock upgrade!)
  PERFORM 1 FROM ledger.tenants WHERE id = p_tenant_id AND lifecycle_status = 'ACTIVE' FOR NO KEY UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'TENANT_NOT_ACTIVE' USING ERRCODE = '42501'; END IF;

  -- Rank 2: users
  PERFORM 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Actor user % missing or inactive', p_actor_user_id USING ERRCODE = '42501'; END IF;

  -- Rank 4: fiscal_periods
  SELECT id, fiscal_year_id INTO v_fp
    FROM ledger.fiscal_periods
   WHERE tenant_id = p_tenant_id AND id = p_fiscal_period_id
   FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'fiscal_period % not found', p_fiscal_period_id USING ERRCODE = 'P0002'; END IF;

  -- Rank 11: customers BEFORE Rank 13: suppliers!
  SELECT * INTO v_cust FROM ledger.customers WHERE tenant_id = p_tenant_id AND id = v_sup.linked_customer_id FOR UPDATE;
  SELECT * INTO v_sup  FROM ledger.suppliers WHERE tenant_id = p_tenant_id AND id = p_supplier_id FOR UPDATE;

  -- Rank 50: approval_token (optional)
  IF p_approval_token_id IS NOT NULL THEN
    SELECT action_type, consumed_at, expires_at INTO v_tok
      FROM ledger.approval_tokens
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
     FOR UPDATE;
    IF NOT FOUND OR v_tok.action_type <> 'NET_CUSTOMER_SUPPLIER' OR v_tok.consumed_at IS NOT NULL OR v_tok.expires_at <= now() THEN
      RAISE EXCEPTION 'Invalid NET_CUSTOMER_SUPPLIER approval token' USING ERRCODE = '42501';
    END IF;
    UPDATE ledger.approval_tokens SET consumed_at = now()
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;
  END IF;

  -- Create & post balanced PARTY_NETTING JE (DR Supplier AP / CR Customer AR)
  INSERT INTO ledger.journal_entries (
    id, tenant_id, fiscal_year_id, fiscal_period_id,
    status, sign_mode, entry_mode, entry_type_label,
    posting_date, doc_date, value_date,
    ref_1, ref_2, description, created_by, created_via_api_key_id
  ) VALUES (
    v_je_id, p_tenant_id, v_fp.fiscal_year_id, v_fp.id,
    'DRAFT', 'POSITIVE', 'PARTY_NETTING', 'קיזוז לקוח-ספק',
    p_posting_date, p_posting_date, p_posting_date,
    left(v_cust.customer_no, 20), left(v_sup.supplier_no, 20),
    left('קיזוז ' || v_cust.customer_no || ' <-> ' || v_sup.supplier_no, 50),
    p_actor_user_id, p_api_key_id
  );

  INSERT INTO ledger.journal_lines (
    id, tenant_id, journal_entry_id, line_no, account_id, counter_account_id, side, base_amount_agorot
  ) VALUES
    (v_dr_line_id, p_tenant_id, v_je_id, 1, v_sup.gl_account_id,  v_cust.gl_account_id, 'DEBIT',  p_net_amount_agorot),
    (v_cr_line_id, p_tenant_id, v_je_id, 2, v_cust.gl_account_id, v_sup.gl_account_id,  'CREDIT', p_net_amount_agorot);

  v_entry_no := ledger._post_entry_internal(
    p_tenant_id, v_je_id, p_actor_user_id, p_api_key_id, NULL, true, NULL
  );

  -- Optional atomic INTERNAL reconciliation on Customer AR (pairs open AR DR lines with new CR -net_amount!)
  IF p_customer_allocs IS NOT NULL AND jsonb_array_length(p_customer_allocs) > 0 THEN
    v_cust_lines_full := p_customer_allocs || jsonb_build_array(
      jsonb_build_object('journal_line_id', v_cr_line_id, 'allocated_signed_agorot', -p_net_amount_agorot)
    );
    SELECT r.reconciliation_id, r.recon_no INTO v_cust_recon_id, v_cust_recon_no
      FROM ledger.create_reconciliation(
        p_tenant_id, v_cust.gl_account_id, p_posting_date, v_cust_lines_full, p_actor_user_id, NULL, p_api_key_id
      ) r;
  END IF;

  -- Optional atomic INTERNAL reconciliation on Supplier AP (pairs open AP CR lines with new DR +net_amount!)
  IF p_supplier_allocs IS NOT NULL AND jsonb_array_length(p_supplier_allocs) > 0 THEN
    v_sup_lines_full := p_supplier_allocs || jsonb_build_array(
      jsonb_build_object('journal_line_id', v_dr_line_id, 'allocated_signed_agorot', p_net_amount_agorot)
    );
    SELECT r.reconciliation_id, r.recon_no INTO v_sup_recon_id, v_sup_recon_no
      FROM ledger.create_reconciliation(
        p_tenant_id, v_sup.gl_account_id, p_posting_date, v_sup_lines_full, p_actor_user_id, NULL, p_api_key_id
      ) r;
  END IF;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'CUSTOMER_SUPPLIER_NETTED', 'journal_entries', v_je_id, p_actor_user_id, NULL, p_api_key_id,
    jsonb_build_object(
      'customer_id', v_cust.id,
      'supplier_id', v_sup.id,
      'net_amount_agorot', p_net_amount_agorot,
      'entry_no', v_entry_no,
      'customer_recon_id', v_cust_recon_id,
      'supplier_recon_id', v_sup_recon_id
    )
  );

  RETURN QUERY SELECT v_je_id, v_entry_no, v_cust_recon_id, v_sup_recon_id;
END;
$$;
ALTER FUNCTION ledger.net_customer_supplier_balances(UUID, UUID, UUID, DATE, BIGINT, JSONB, JSONB, UUID, UUID, UUID) OWNER TO il_erp_guard;

-- 4.4 Bulk Small-Balance Write-Off Guard (PAIN-24 — 1 JE + Atomic INTERNAL Recons!)
CREATE OR REPLACE FUNCTION ledger.bulk_writeoff_small_balances(
  p_tenant_id            UUID,
  p_fiscal_period_id     UUID,
  p_posting_date         DATE,
  p_account_ids          UUID[],
  p_max_abs_agorot       BIGINT,
  p_contra_gl_account_id UUID,
  p_reason               VARCHAR(80),
  p_actor_user_id        UUID,
  p_api_key_id           UUID DEFAULT NULL,
  p_approval_token_id    UUID DEFAULT NULL
)
RETURNS TABLE (
  writeoff_je_id         UUID,
  writeoff_entry_no      BIGINT,
  accounts_cleared_count INTEGER,
  net_writeoff_agorot    BIGINT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant    UUID := ledger.current_tenant_id();
  v_fp            RECORD;
  v_contra        RECORD;
  v_tok           RECORD;
  v_acct_id       UUID;
  v_open_sum      BIGINT;
  v_je_id         UUID := ledger.gen_uuid_v7();
  v_entry_no      BIGINT;
  v_line_no       INT := 0;
  v_new_jl_id     UUID;
  v_net_contra    BIGINT := 0; -- signed sum of offset lines written to party accounts; contra needs -v_net_contra
  v_cleared_cnt   INT := 0;
  v_recon_plans   JSONB := '[]'::jsonb;
  v_open_allocs   JSONB;
  v_plan          RECORD;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  IF p_max_abs_agorot IS NULL OR p_max_abs_agorot <= 0 THEN
    RAISE EXCEPTION 'p_max_abs_agorot must be positive' USING ERRCODE = '23514';
  END IF;
  IF p_account_ids IS NULL OR cardinality(p_account_ids) = 0 THEN
    RAISE EXCEPTION 'p_account_ids cannot be empty' USING ERRCODE = '23514';
  END IF;

  -- Rank 1 -> 2 -> 4 -> 5
  PERFORM 1 FROM ledger.tenants WHERE id = p_tenant_id AND lifecycle_status = 'ACTIVE' FOR NO KEY UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'TENANT_NOT_ACTIVE' USING ERRCODE = '42501'; END IF;

  PERFORM 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Actor user % missing or inactive', p_actor_user_id USING ERRCODE = '42501'; END IF;

  SELECT id, fiscal_year_id INTO v_fp
    FROM ledger.fiscal_periods
   WHERE tenant_id = p_tenant_id AND id = p_fiscal_period_id
   FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'fiscal_period % not found', p_fiscal_period_id USING ERRCODE = 'P0002'; END IF;

  SELECT id, account_class INTO v_contra
    FROM ledger.gl_accounts
   WHERE tenant_id = p_tenant_id AND id = p_contra_gl_account_id AND is_active = true
   FOR SHARE;
  IF NOT FOUND OR v_contra.account_class NOT IN ('REVENUE', 'COGS', 'EXPENSE') THEN
    RAISE EXCEPTION 'Contra GL account for small-balance write-off must be active REVENUE/COGS/EXPENSE'
      USING ERRCODE = '23514';
  END IF;

  IF p_approval_token_id IS NOT NULL THEN
    SELECT action_type, consumed_at, expires_at INTO v_tok
      FROM ledger.approval_tokens
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
     FOR UPDATE;
    IF NOT FOUND OR v_tok.action_type <> 'BULK_SMALL_BALANCE_WRITEOFF' OR v_tok.consumed_at IS NOT NULL OR v_tok.expires_at <= now() THEN
      RAISE EXCEPTION 'Invalid BULK_SMALL_BALANCE_WRITEOFF approval token' USING ERRCODE = '42501';
    END IF;
    UPDATE ledger.approval_tokens SET consumed_at = now()
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;
  END IF;

  -- Create DRAFT RECON_ADJ journal entry
  INSERT INTO ledger.journal_entries (
    id, tenant_id, fiscal_year_id, fiscal_period_id,
    status, sign_mode, entry_mode, entry_type_label,
    posting_date, doc_date, value_date,
    description, created_by, created_via_api_key_id
  ) VALUES (
    v_je_id, p_tenant_id, v_fp.fiscal_year_id, v_fp.id,
    'DRAFT', 'POSITIVE', 'RECON_ADJ', 'ביטול יתרות',
    p_posting_date, p_posting_date, p_posting_date,
    left(COALESCE(NULLIF(btrim(p_reason), ''), 'ביטול יתרות זניחות מרוכז'), 50),
    p_actor_user_id, p_api_key_id
  );

  -- Process each distinct account deterministically ORDER BY account_id
  FOR v_acct_id IN
    SELECT DISTINCT a_id FROM unnest(p_account_ids) AS a_id ORDER BY a_id
  LOOP
    SELECT COALESCE(SUM(open_signed_agorot), 0)::BIGINT,
           COALESCE(jsonb_agg(
             jsonb_build_object('journal_line_id', journal_line_id, 'allocated_signed_agorot', open_signed_agorot)
             ORDER BY journal_line_id
           ), '[]'::jsonb)
      INTO v_open_sum, v_open_allocs
      FROM ledger.v_open_items
     WHERE tenant_id = p_tenant_id
       AND account_id = v_acct_id
       AND open_signed_agorot <> 0;

    IF v_open_sum = 0 THEN
      RAISE EXCEPTION 'SMALL_BALANCE_ZERO: Account % has zero open balance', v_acct_id USING ERRCODE = '23514';
    END IF;
    IF ABS(v_open_sum) > p_max_abs_agorot THEN
      RAISE EXCEPTION 'SMALL_BALANCE_EXCEEDS_CAP: Account % open balance % exceeds cap %',
        v_acct_id, ABS(v_open_sum), p_max_abs_agorot
        USING ERRCODE = '23514';
    END IF;

    -- To zero out v_open_sum, post -v_open_sum (if open > 0 DR -> post CREDIT; if open < 0 CR -> post DEBIT)
    v_line_no := v_line_no + 1;
    v_new_jl_id := ledger.gen_uuid_v7();
    INSERT INTO ledger.journal_lines (
      id, tenant_id, journal_entry_id, line_no, account_id, counter_account_id, side, base_amount_agorot
    ) VALUES (
      v_new_jl_id, p_tenant_id, v_je_id, v_line_no, v_acct_id, p_contra_gl_account_id,
      CASE WHEN v_open_sum > 0 THEN 'CREDIT' ELSE 'DEBIT' END,
      ABS(v_open_sum)
    );

    -- Signed contribution of this offsetting line is (-v_open_sum)
    v_net_contra := v_net_contra + (-v_open_sum);
    v_cleared_cnt := v_cleared_cnt + 1;

    v_recon_plans := v_recon_plans || jsonb_build_array(
      jsonb_build_object(
        'account_id', v_acct_id,
        'lines', v_open_allocs || jsonb_build_array(
          jsonb_build_object('journal_line_id', v_new_jl_id, 'allocated_signed_agorot', -v_open_sum)
        )
      )
    );
  END LOOP;

  -- Balancing contra P&L line (if sum across accounts is non-zero)
  IF v_net_contra <> 0 THEN
    v_line_no := v_line_no + 1;
    INSERT INTO ledger.journal_lines (
      tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot
    ) VALUES (
      p_tenant_id, v_je_id, v_line_no, p_contra_gl_account_id,
      CASE WHEN v_net_contra < 0 THEN 'DEBIT' ELSE 'CREDIT' END,
      ABS(v_net_contra)
    );
  END IF;

  v_entry_no := ledger._post_entry_internal(
    p_tenant_id, v_je_id, p_actor_user_id, p_api_key_id, NULL, true, NULL
  );

  -- Reconcile every cleared account to 0.00 ILS atomically
  FOR v_plan IN
    SELECT (elem->>'account_id')::uuid AS account_id, (elem->'lines') AS lines
      FROM jsonb_array_elements(v_recon_plans) AS elem
  LOOP
    PERFORM ledger.create_reconciliation(
      p_tenant_id, v_plan.account_id, p_posting_date, v_plan.lines, p_actor_user_id, NULL, p_api_key_id
    );
  END LOOP;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'BULK_SMALL_BALANCE_WRITEOFF', 'journal_entries', v_je_id, p_actor_user_id, NULL, p_api_key_id,
    jsonb_build_object(
      'entry_no', v_entry_no,
      'accounts_cleared_count', v_cleared_cnt,
      'max_abs_agorot', p_max_abs_agorot,
      'net_writeoff_agorot', -v_net_contra,
      'reason', p_reason
    )
  );

  RETURN QUERY SELECT v_je_id, v_entry_no, v_cleared_cnt, (-v_net_contra)::BIGINT;
END;
$$;
ALTER FUNCTION ledger.bulk_writeoff_small_balances(UUID, UUID, DATE, UUID[], BIGINT, UUID, VARCHAR(80), UUID, UUID, UUID) OWNER TO il_erp_guard;

-- 4.5 Tenant Feature Flags & Lifecycle Guards (PAIN-66, PAIN-61)
CREATE OR REPLACE FUNCTION ledger.set_tenant_feature_flag(
  p_tenant_id         UUID,
  p_flag_key          VARCHAR(60),
  p_is_enabled        BOOLEAN,
  p_actor_user_id     UUID,
  p_approval_token_id UUID DEFAULT NULL
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_role       TEXT;
  v_tok        RECORD;
  v_flag_id    UUID;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT role INTO v_role FROM ledger.users
   WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR SHARE;
  IF NOT FOUND OR v_role NOT IN ('OWNER', 'BOOKKEEPER') THEN
    RAISE EXCEPTION 'Only active OWNER/BOOKKEEPER may change tenant feature flags' USING ERRCODE = '42501';
  END IF;

  IF p_approval_token_id IS NOT NULL THEN
    SELECT action_type, consumed_at, expires_at INTO v_tok
      FROM ledger.approval_tokens
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
     FOR UPDATE;
    IF NOT FOUND OR v_tok.action_type <> 'MANAGE_FEATURE_FLAGS' OR v_tok.consumed_at IS NOT NULL OR v_tok.expires_at <= now() THEN
      RAISE EXCEPTION 'Invalid MANAGE_FEATURE_FLAGS approval token' USING ERRCODE = '42501';
    END IF;
    UPDATE ledger.approval_tokens SET consumed_at = now()
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;
  END IF;

  INSERT INTO ledger.tenant_feature_flags (
    tenant_id, flag_key, is_enabled, opt_in_by, opt_in_at, approval_token_id, updated_at
  ) VALUES (
    p_tenant_id, p_flag_key, p_is_enabled, p_actor_user_id, now(), p_approval_token_id, now()
  )
  ON CONFLICT (tenant_id, flag_key) DO UPDATE
    SET is_enabled        = EXCLUDED.is_enabled,
        opt_in_by         = EXCLUDED.opt_in_by,
        opt_in_at         = EXCLUDED.opt_in_at,
        approval_token_id = COALESCE(EXCLUDED.approval_token_id, ledger.tenant_feature_flags.approval_token_id),
        updated_at        = now()
  RETURNING id INTO v_flag_id;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'FEATURE_FLAG_UPDATED', 'tenant_feature_flags', v_flag_id, p_actor_user_id, NULL, NULL,
    jsonb_build_object('flag_key', p_flag_key, 'is_enabled', p_is_enabled)
  );

  RETURN v_flag_id;
END;
$$;
ALTER FUNCTION ledger.set_tenant_feature_flag(UUID, VARCHAR(60), BOOLEAN, UUID, UUID) OWNER TO il_erp_guard;

CREATE OR REPLACE FUNCTION ledger.set_tenant_lifecycle_status(
  p_tenant_id         UUID,
  p_new_status        TEXT,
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
  v_role       TEXT;
  v_old_status TEXT;
  v_tok        RECORD;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT lifecycle_status INTO v_old_status FROM ledger.tenants WHERE id = p_tenant_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Tenant % not found', p_tenant_id USING ERRCODE = 'P0002'; END IF;

  SELECT role INTO v_role FROM ledger.users
   WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR SHARE;
  IF NOT FOUND OR v_role <> 'OWNER' THEN
    RAISE EXCEPTION 'Only active OWNER may change tenant lifecycle_status' USING ERRCODE = '42501';
  END IF;

  IF p_approval_token_id IS NOT NULL THEN
    SELECT action_type, consumed_at, expires_at INTO v_tok
      FROM ledger.approval_tokens
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
     FOR UPDATE;
    IF NOT FOUND OR v_tok.action_type <> 'MANAGE_TENANT_LIFECYCLE' OR v_tok.consumed_at IS NOT NULL OR v_tok.expires_at <= now() THEN
      RAISE EXCEPTION 'Invalid MANAGE_TENANT_LIFECYCLE approval token' USING ERRCODE = '42501';
    END IF;
    UPDATE ledger.approval_tokens SET consumed_at = now()
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;
  END IF;

  UPDATE ledger.tenants SET lifecycle_status = p_new_status WHERE id = p_tenant_id;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'TENANT_LIFECYCLE_CHANGED', 'tenants', p_tenant_id, p_actor_user_id, NULL, NULL,
    jsonb_build_object('from_status', v_old_status, 'to_status', p_new_status)
  );
END;
$$;
ALTER FUNCTION ledger.set_tenant_lifecycle_status(UUID, TEXT, UUID, UUID) OWNER TO il_erp_guard;


-- ============================================================================
-- PART 5: SECURITY-INVOKER VIEWS & DYNAMIC TRIAL BALANCE ROLL-FORWARD
-- ============================================================================

SET LOCAL ROLE il_erp_owner;

-- 5.1 Upgrade v_customer_obligo to subtract closed_qty_scaled4 on 100 Sales Orders (PAIN-75)
CREATE OR REPLACE VIEW ledger.v_customer_obligo
WITH (security_invoker = true)
AS
WITH cust_groups AS (
  SELECT
    c.tenant_id,
    c.id AS customer_id,
    COALESCE(c.billing_customer_id, c.id) AS credit_group_id,
    c.gl_account_id
  FROM ledger.customers c
),
gl_ar AS (
  SELECT
    cg.tenant_id,
    cg.credit_group_id,
    COALESCE(SUM(CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END), 0)::BIGINT AS gl_ar_agorot
  FROM cust_groups cg
  JOIN ledger.journal_lines jl
    ON jl.tenant_id = cg.tenant_id AND jl.account_id = cg.gl_account_id
  JOIN ledger.journal_entries je
    ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id AND je.status = 'POSTED'
  GROUP BY cg.tenant_id, cg.credit_group_id
),
open_checks AS (
  SELECT
    cg.tenant_id,
    cg.credit_group_id,
    COALESCE(SUM(ch.base_agorot), 0)::BIGINT AS open_checks_agorot
  FROM cust_groups cg
  JOIN ledger.checks ch
    ON ch.tenant_id = cg.tenant_id
   AND ch.customer_id = cg.customer_id
   AND ch.direction = 'INCOMING'
   AND ch.status IN ('IN_DRAWER', 'DEPOSITED_CUSTODY')
  GROUP BY cg.tenant_id, cg.credit_group_id
),
pending_shaam AS (
  SELECT
    cg.tenant_id,
    cg.credit_group_id,
    COALESCE(SUM(d.total_inc_vat_agorot), 0)::BIGINT AS pending_shaam_agorot
  FROM cust_groups cg
  JOIN ledger.documents d
    ON d.tenant_id = cg.tenant_id
   AND d.customer_id = cg.customer_id
   AND d.status = 'PENDING_SHAAM'
   AND d.doc_type IN ('305', '310', '320')
  GROUP BY cg.tenant_id, cg.credit_group_id
),
open_orders_and_dn AS (
  SELECT
    cg.tenant_id,
    cg.credit_group_id,
    COALESCE(SUM(
      CASE
        WHEN d.doc_type = '100' THEN
          GREATEST(0,
            ledger.round_half_up_div(
              ((dl.line_total_ex_vat_agorot - dl.line_doc_discount_alloc_agorot + dl.line_vat_agorot)::numeric)
              * GREATEST(0, dl.quantity_scaled4 - COALESCE(ful.used_qty, 0) - COALESCE(cls.closed_qty, 0))::numeric,
              NULLIF(ABS(dl.quantity_scaled4), 0)::numeric
            )
          )
        ELSE 0
      END
    ), 0)::BIGINT AS open_orders_agorot,
    COALESCE(SUM(
      CASE
        WHEN d.doc_type IN ('200', '205') AND COALESCE(ds.series_purpose, 'STANDARD') <> 'NON_SALE_DELIVERY' THEN
          GREATEST(0,
            ledger.round_half_up_div(
              ((dl.line_total_ex_vat_agorot - dl.line_doc_discount_alloc_agorot + dl.line_vat_agorot)::numeric)
              * GREATEST(0, dl.quantity_scaled4 - COALESCE(ful.used_qty, 0))::numeric,
              NULLIF(ABS(dl.quantity_scaled4), 0)::numeric
            )
          )
        ELSE 0
      END
    ), 0)::BIGINT AS open_delivery_notes_agorot
  FROM cust_groups cg
  JOIN ledger.documents d
    ON d.tenant_id = cg.tenant_id
   AND d.customer_id = cg.customer_id
   AND d.status = 'FINALIZED'
   AND d.doc_type IN ('100', '200', '205')
  LEFT JOIN ledger.document_series ds
    ON ds.tenant_id = d.tenant_id AND ds.id = d.series_id
  JOIN ledger.document_lines dl
    ON dl.tenant_id = d.tenant_id AND dl.document_id = d.id AND dl.quantity_scaled4 > 0
  LEFT JOIN LATERAL (
    SELECT 1 AS is_res
      FROM ledger.document_line_links rl
      JOIN ledger.documents sd ON sd.tenant_id = rl.tenant_id AND sd.id = rl.source_doc_id
     WHERE rl.tenant_id = dl.tenant_id
       AND rl.target_doc_id = d.id
       AND (rl.target_line_id = dl.id OR rl.target_line_id IS NULL)
       AND rl.link_kind = 'RESERVATION_FULFILLMENT'
       AND sd.doc_type = '340'
       AND sd.status = 'FINALIZED'
     LIMIT 1
  ) res340 ON true
  LEFT JOIN LATERAL (
    SELECT COALESCE(SUM(ABS(dll.linked_qty_scaled4)), 0)::BIGINT AS used_qty
      FROM ledger.document_line_links dll
      JOIN ledger.documents td ON td.tenant_id = dll.tenant_id AND td.id = dll.target_doc_id
     WHERE dll.tenant_id = dl.tenant_id
       AND dll.source_line_id = dl.id
       AND dll.link_kind IN ('FULFILLMENT', 'CONSOLIDATION', 'RETURN_AGAINST')
       AND td.status IN ('FINALIZED', 'PENDING_SHAAM')
  ) ful ON true
  LEFT JOIN LATERAL (
    SELECT COALESCE(SUM(dlbc.closed_qty_scaled4), 0)::BIGINT AS closed_qty
      FROM ledger.document_line_balance_closures dlbc
     WHERE dlbc.tenant_id = dl.tenant_id
       AND dlbc.document_line_id = dl.id
  ) cls ON true
  WHERE res340.is_res IS NULL
  GROUP BY cg.tenant_id, cg.credit_group_id
)
SELECT
  b.tenant_id,
  b.id AS credit_group_id,
  b.customer_no AS billing_customer_no,
  b.legal_name AS billing_customer_name,
  b.credit_limit_agorot,
  b.credit_hold,
  COALESCE(g.gl_ar_agorot, 0)::BIGINT                 AS gl_ar_agorot,
  COALESCE(oc.open_checks_agorot, 0)::BIGINT          AS open_checks_agorot,
  COALESCE(oo.open_orders_agorot, 0)::BIGINT          AS open_orders_agorot,
  COALESCE(oo.open_delivery_notes_agorot, 0)::BIGINT  AS open_delivery_notes_agorot,
  COALESCE(ps.pending_shaam_agorot, 0)::BIGINT        AS pending_shaam_agorot,
  (
    COALESCE(g.gl_ar_agorot, 0)
    + COALESCE(oc.open_checks_agorot, 0)
    + COALESCE(oo.open_orders_agorot, 0)
    + COALESCE(oo.open_delivery_notes_agorot, 0)
    + COALESCE(ps.pending_shaam_agorot, 0)
  )::BIGINT AS total_obligo_agorot
FROM ledger.customers b
LEFT JOIN gl_ar g               ON g.tenant_id  = b.tenant_id AND g.credit_group_id  = b.id
LEFT JOIN open_checks oc        ON oc.tenant_id = b.tenant_id AND oc.credit_group_id = b.id
LEFT JOIN open_orders_and_dn oo ON oo.tenant_id = b.tenant_id AND oo.credit_group_id = b.id
LEFT JOIN pending_shaam ps      ON ps.tenant_id = b.tenant_id AND ps.credit_group_id = b.id
WHERE b.billing_customer_id IS NULL;

-- 5.2 v_ap_payable_ceiling (WITH security_invoker = true — PAIN-67!)
--     Shows exact net payable amount per supplier 700 invoice after deducting OPEN/UNDER_REVIEW ap_disputes!
CREATE OR REPLACE VIEW ledger.v_ap_payable_ceiling
WITH (security_invoker = true)
AS
WITH active_disputes AS (
  SELECT
    tenant_id,
    supplier_document_id,
    COALESCE(SUM(disputed_amount_agorot), 0)::BIGINT AS open_disputed_agorot,
    COUNT(*)::INTEGER AS open_dispute_count
  FROM ledger.ap_disputes
  WHERE status IN ('OPEN', 'UNDER_REVIEW')
  GROUP BY tenant_id, supplier_document_id
)
SELECT
  d.tenant_id,
  d.id AS supplier_document_id,
  d.supplier_id,
  d.doc_no,
  d.supplier_doc_no,
  d.doc_date,
  d.due_date,
  d.total_inc_vat_agorot,
  COALESCE(ad.open_disputed_agorot, 0)::BIGINT AS open_disputed_agorot,
  COALESCE(ad.open_dispute_count, 0)::INTEGER  AS open_dispute_count,
  GREATEST(0, d.total_inc_vat_agorot - COALESCE(ad.open_disputed_agorot, 0))::BIGINT AS max_payable_agorot
FROM ledger.documents d
LEFT JOIN active_disputes ad
  ON ad.tenant_id = d.tenant_id AND ad.supplier_document_id = d.id
WHERE d.doc_type = '700'
  AND d.status = 'FINALIZED';

-- 5.3 v_trial_balance_dynamic (WITH security_invoker — PAIN-67!)
--     Automatically rolls unclosed prior-year P&L (REVENUE/COGS/EXPENSE before target FY start_date)
--     into RETAINED_EARNINGS so Year N+1 ALWAYS has 0.00 ILS P&L opening and exact BS opening
--     even BEFORE close_fiscal_year() runs or after Period 13 CPA adjustments — ZERO double-counting after close!
CREATE OR REPLACE FUNCTION ledger.v_trial_balance_dynamic(
  p_from            DATE,
  p_to              DATE,
  p_include_closing BOOLEAN DEFAULT false
)
RETURNS TABLE (
  tenant_id              UUID,
  account_id             UUID,
  account_no             VARCHAR(15),
  account_name           VARCHAR(50),
  account_class          TEXT,
  normal_side            TEXT,
  subledger_kind         TEXT,
  trial_balance_code     VARCHAR(15),
  trial_balance_desc     VARCHAR(30),
  form_6111_code         CHAR(4),
  form_6111_code_credit  CHAR(4),
  form_6111_code_debit   CHAR(4),
  opening_balance_agorot BIGINT,
  period_debit_agorot    BIGINT,
  period_credit_agorot   BIGINT,
  closing_balance_agorot BIGINT
)
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
  WITH target_fy AS (
    SELECT
      fy.tenant_id,
      fy.start_date AS fy_start_date
    FROM ledger.fiscal_years fy
    WHERE p_from BETWEEN fy.start_date AND fy.end_date
  ),
  posted_lines AS (
    SELECT
      jl.tenant_id,
      jl.account_id,
      ga.account_class,
      jl.side,
      jl.base_amount_agorot,
      je.posting_date,
      fp.period_kind,
      COALESCE(tf.fy_start_date, date_trunc('year', p_from)::date) AS fy_start_date
    FROM ledger.journal_lines jl
    JOIN ledger.journal_entries je
      ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
    JOIN ledger.fiscal_periods fp
      ON fp.tenant_id = je.tenant_id AND fp.id = je.fiscal_period_id
    JOIN ledger.gl_accounts ga
      ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
    LEFT JOIN target_fy tf
      ON tf.tenant_id = jl.tenant_id
    WHERE je.status = 'POSTED'
      AND je.posting_date <= p_to
  ),
  prior_unclosed_pnl AS (
    SELECT
      pl.tenant_id,
      COALESCE(SUM(
        CASE WHEN pl.side = 'DEBIT' THEN pl.base_amount_agorot ELSE -pl.base_amount_agorot END
      ), 0)::BIGINT AS unclosed_pnl_signed_agorot
    FROM posted_lines pl
    WHERE pl.account_class IN ('REVENUE', 'COGS', 'EXPENSE')
      AND pl.posting_date < pl.fy_start_date
    GROUP BY pl.tenant_id
  ),
  agg AS (
    SELECT
      pl.tenant_id,
      pl.account_id,
      COALESCE(SUM(
        CASE WHEN pl.side = 'DEBIT' THEN pl.base_amount_agorot ELSE -pl.base_amount_agorot END
      ) FILTER (
        WHERE (
          (pl.account_class NOT IN ('REVENUE', 'COGS', 'EXPENSE')
            AND (pl.posting_date < p_from OR (pl.posting_date = p_from AND pl.period_kind = 'OPENING')))
          OR
          (pl.account_class IN ('REVENUE', 'COGS', 'EXPENSE')
            AND pl.posting_date >= pl.fy_start_date
            AND pl.posting_date < p_from)
        )
      ), 0)::BIGINT AS raw_opening_agorot,
      COALESCE(SUM(pl.base_amount_agorot) FILTER (
        WHERE pl.side = 'DEBIT'
          AND pl.posting_date BETWEEN p_from AND p_to
          AND NOT (pl.posting_date = p_from AND pl.period_kind = 'OPENING')
          AND (p_include_closing OR pl.period_kind <> 'CLOSING')
      ), 0)::BIGINT AS period_debit_agorot,
      COALESCE(SUM(pl.base_amount_agorot) FILTER (
        WHERE pl.side = 'CREDIT'
          AND pl.posting_date BETWEEN p_from AND p_to
          AND NOT (pl.posting_date = p_from AND pl.period_kind = 'OPENING')
          AND (p_include_closing OR pl.period_kind <> 'CLOSING')
      ), 0)::BIGINT AS period_credit_agorot
    FROM posted_lines pl
    GROUP BY pl.tenant_id, pl.account_id
  )
  SELECT
    ga.tenant_id,
    ga.id AS account_id,
    ga.account_no,
    ga.account_name,
    ga.account_class,
    ga.normal_side,
    ga.subledger_kind,
    ga.trial_balance_code,
    ga.trial_balance_desc,
    ga.form_6111_code,
    ga.form_6111_code_credit,
    ga.form_6111_code_debit,
    (
      COALESCE(a.raw_opening_agorot, 0)
      + CASE WHEN ga.system_role = 'RETAINED_EARNINGS' THEN COALESCE(pup.unclosed_pnl_signed_agorot, 0) ELSE 0 END
    )::BIGINT AS opening_balance_agorot,
    COALESCE(a.period_debit_agorot, 0)::BIGINT  AS period_debit_agorot,
    COALESCE(a.period_credit_agorot, 0)::BIGINT AS period_credit_agorot,
    (
      COALESCE(a.raw_opening_agorot, 0)
      + CASE WHEN ga.system_role = 'RETAINED_EARNINGS' THEN COALESCE(pup.unclosed_pnl_signed_agorot, 0) ELSE 0 END
      + COALESCE(a.period_debit_agorot, 0)
      - COALESCE(a.period_credit_agorot, 0)
    )::BIGINT AS closing_balance_agorot
  FROM ledger.gl_accounts ga
  LEFT JOIN agg a
    ON a.tenant_id = ga.tenant_id AND a.account_id = ga.id
  LEFT JOIN prior_unclosed_pnl pup
    ON pup.tenant_id = ga.tenant_id
  ORDER BY ga.account_no;
$$;


-- ============================================================================
-- PART 6: ROLE GRANTS MATRIX FOR NEW TABLES, VIEWS & GUARD FUNCTIONS
-- ============================================================================

GRANT SELECT ON
  ledger.document_line_balance_closures,
  ledger.ap_disputes,
  ledger.tenant_feature_flags,
  ledger.v_ap_payable_ceiling
TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_guard;

GRANT INSERT, UPDATE, DELETE ON
  ledger.document_line_balance_closures,
  ledger.ap_disputes,
  ledger.tenant_feature_flags
TO il_erp_guard;

GRANT UPDATE (is_casual_transaction)
  ON ledger.documents
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

REVOKE TRUNCATE, TRIGGER, REFERENCES ON
  ledger.document_line_balance_closures,
  ledger.ap_disputes,
  ledger.tenant_feature_flags
FROM PUBLIC, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker;

-- Views & SECURITY INVOKER functions owned by il_erp_owner:
REVOKE EXECUTE ON FUNCTION
  ledger.v_trial_balance_dynamic(DATE, DATE, BOOLEAN)
FROM PUBLIC;

GRANT EXECUTE ON FUNCTION
  ledger.v_trial_balance_dynamic(DATE, DATE, BOOLEAN)
TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_guard;

RESET ROLE;

-- Functions owned by il_erp_guard: MUST run REVOKE/GRANT as owner (il_erp_guard) or migration superuser!
REVOKE EXECUTE ON FUNCTION
  ledger.tg_block_archived_tenant_write(),
  ledger.tg_jvf_apply_vat_union_id(),
  ledger.tg_documents_v13_feature_flags(),
  ledger.tg_dlbc_append_only_guard(),
  ledger.tg_ap_disputes_guard(),
  ledger.tg_feature_flags_guard(),
  ledger.close_order_line_balance(UUID, UUID, BIGINT, VARCHAR(120), UUID, UUID),
  ledger.open_ap_dispute(UUID, VARCHAR(20), UUID, UUID, TEXT, BIGINT, TEXT, UUID),
  ledger.resolve_ap_dispute(UUID, UUID, TEXT, UUID, UUID),
  ledger.net_customer_supplier_balances(UUID, UUID, UUID, DATE, BIGINT, JSONB, JSONB, UUID, UUID, UUID),
  ledger.bulk_writeoff_small_balances(UUID, UUID, DATE, UUID[], BIGINT, UUID, VARCHAR(80), UUID, UUID, UUID),
  ledger.set_tenant_feature_flag(UUID, VARCHAR(60), BOOLEAN, UUID, UUID),
  ledger.set_tenant_lifecycle_status(UUID, TEXT, UUID, UUID)
FROM PUBLIC;

GRANT EXECUTE ON FUNCTION
  ledger.close_order_line_balance(UUID, UUID, BIGINT, VARCHAR(120), UUID, UUID),
  ledger.open_ap_dispute(UUID, VARCHAR(20), UUID, UUID, TEXT, BIGINT, TEXT, UUID)
TO il_erp_tier2_issue, il_erp_tier3_post, il_erp_guard;

GRANT EXECUTE ON FUNCTION
  ledger.resolve_ap_dispute(UUID, UUID, TEXT, UUID, UUID),
  ledger.net_customer_supplier_balances(UUID, UUID, UUID, DATE, BIGINT, JSONB, JSONB, UUID, UUID, UUID),
  ledger.bulk_writeoff_small_balances(UUID, UUID, DATE, UUID[], BIGINT, UUID, VARCHAR(80), UUID, UUID, UUID),
  ledger.set_tenant_feature_flag(UUID, VARCHAR(60), BOOLEAN, UUID, UUID),
  ledger.set_tenant_lifecycle_status(UUID, TEXT, UUID, UUID)
TO il_erp_tier3_post, il_erp_guard;
