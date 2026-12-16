-- ============================================================================
-- 0120 — Layer 5 slice 2: customer payment matching (AR), the second AI-first process on the 0097 gateway pattern
--
--   An incoming bank credit (Ring 3 bank feed) settles open customer invoices (305/310). The agent proposes the
--   settlement over MCP; a human approves it in a console session; the commit books it through Ring 2 / Ring 3:
--
--   ledger.l5_ar_payment_match(bank_tx, customer, proposal)   tier2+  SECURITY INVOKER: resolves the customer from the
--                                                              hints (explicit id, feed identification, invoice numbers
--                                                              in the reference, payer name), allocates (one payment ->
--                                                              many invoices, partial, bank fee inside the tenant
--                                                              tolerance) and, only when nothing is ambiguous, drafts the
--                                                              receipt (400, method 4, PAYMENT_AGAINST links) and the fee
--                                                              entry (DRAFT, Dr fee / Cr bank). Anything else stays
--                                                              NEEDS_REVIEW with coded mismatches and no drafts.
--   ledger.preview_ar_payment_match(match)                    il_erp_preview  approval_previews only: FINALIZE_DOCUMENT
--                                                              on the receipt and, with a fee, POST_ENTRY on the fee entry
--                                                              (same JCS payload, same SHA-256). No number, counter or
--                                                              audit link is allocated.
--   ledger.commit_ar_payment_match(match, token, fee_token)   tier3   match lock -> R4 prelock -> receipt lock -> recompute
--                                                              hash -> consume token(s) -> finalize_document() ->
--                                                              post_entry(fee) -> create_reconciliation (customer AR) ->
--                                                              create_external_reconciliation (bank GL vs feed line)
--   ledger.l5_ar_bank_credits_list / l5_ar_open_items / l5_ar_payment_match_get   reads (INVOKER, RLS applies)
--
--   Tables (FORCE RLS): ar_payment_match_settings (fee tolerance + fee account), ar_payment_matches.
--   Existing objects changed: approval_tokens_action_type_check (superset: + MANAGE_WEBHOOK, + MATCH_AR_PAYMENT) and
--   tg_r3_token_mint_by_approver (rebuilt from pg_get_functiondef; legacy list unchanged; the two new types accept a
--   console mint by the session's own user, otherwise the Ring 3 bound-actor rule).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- approval_tokens.action_type: superset re-add
-- Built from the live constraint so that values other migrations added are kept whatever the merge order.
DO $$
DECLARE
  v_def  text;
  v_vals text[];
  v_new  text;
BEGIN
  SELECT pg_get_constraintdef(oid) INTO v_def FROM pg_constraint
   WHERE conrelid = 'ledger.approval_tokens'::regclass AND conname = 'approval_tokens_action_type_check';
  SELECT array_agg(m[1] ORDER BY ord) INTO v_vals
    FROM regexp_matches(v_def, '''([A-Z0-9_]+)''', 'g') WITH ORDINALITY AS x(m, ord);
  IF v_vals IS NULL OR cardinality(v_vals) < 10 THEN
    RAISE EXCEPTION '0120: could not read approval_tokens_action_type_check (%).', v_def;
  END IF;
  FOREACH v_new IN ARRAY ARRAY['MANAGE_WEBHOOK','MATCH_AR_PAYMENT'] LOOP
    IF NOT v_new = ANY (v_vals) THEN
      v_vals := v_vals || v_new;
    END IF;
  END LOOP;
  ALTER TABLE ledger.approval_tokens DROP CONSTRAINT approval_tokens_action_type_check;
  EXECUTE format('ALTER TABLE ledger.approval_tokens ADD CONSTRAINT approval_tokens_action_type_check CHECK (action_type = ANY (%L::text[]))',
                 v_vals);
END
$$;

-- ---------------------------------------------------------------- mint-by-approver trigger (rebuilt from pg_get_functiondef)
CREATE OR REPLACE FUNCTION ledger.tg_r3_token_mint_by_approver()
 RETURNS trigger LANGUAGE plpgsql SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c ledger.request_context;
BEGIN
  IF NEW.action_type IN ('APPROVE_SUPPLIER_BANK_CHANGE','REVERIFY_SUPPLIER_BANK_CHANGE','APPROVE_PAYMENT_RUN',
       'DISPATCH_PAYMENT_RUN','APPROVE_AND_DISPATCH_PAYMENT_RUN','SETTLE_PAYMENT_RUN','APPROVE_FX_REVAL',
       'VOID_FX_REVAL','OVERRIDE_RESTRICTED_ACCOUNT','MANUAL_BANK_MATCH_OVERRIDE',
       'LINK_NON_BUSINESS_BANK_ACCOUNT','DECIDE_FEED_OVERLAP','APPROVE_RECON_RULE','VOID_MASAV_BATCH',
       'REVERSE_WHT_CROSS_YEAR','CREATE_RECON','CREATE_EXTERNAL_RECON','CANCEL_EXTERNAL_RECON',
       'POST_TAX_ADVANCE_ACCRUAL','APPROVE_DUPLICATE_SUPPLIER_VAT','SOLO_OWNER_STEPUP','APPROVE_MASAV_DEBIT_RUN')
     AND NEW.approved_by IS DISTINCT FROM ledger._r3_actor(NEW.tenant_id) THEN
    RAISE EXCEPTION 'R3_TOKEN_MINT_NOT_APPROVER: a Ring 3 approval token can only be minted by its approver''s own verified session'
      USING ERRCODE = '42501';
  END IF;
  -- Layer 5 types: a console session (0097 mint_approval_token) is the approver's own verified session; anywhere
  -- else the Ring 3 bound-actor rule applies unchanged.
  IF NEW.action_type IN ('MANAGE_WEBHOOK','MATCH_AR_PAYMENT') THEN
    c := ledger.l5_current_context();
    IF c.xid IS NOT NULL AND c.credential_kind = 'CONSOLE_SESSION' THEN
      IF NEW.approved_by IS DISTINCT FROM c.actor_user_id THEN
        RAISE EXCEPTION 'R3_TOKEN_MINT_NOT_APPROVER: a Layer 5 approval token can only be minted by its approver''s own console session'
          USING ERRCODE = '42501';
      END IF;
    ELSIF NEW.approved_by IS DISTINCT FROM ledger._r3_actor(NEW.tenant_id) THEN
      RAISE EXCEPTION 'R3_TOKEN_MINT_NOT_APPROVER: a Ring 3 approval token can only be minted by its approver''s own verified session'
        USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN NEW;  -- field immutability after INSERT is Ring 1 tg_approval_tokens_guard
END;
$function$;

-- ---------------------------------------------------------------- tables
CREATE TABLE ledger.ar_payment_match_settings (
  id                    UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id             UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  fee_tolerance_agorot  BIGINT      NOT NULL DEFAULT 0 CHECK (fee_tolerance_agorot >= 0 AND fee_tolerance_agorot <= 100000),
  fee_gl_account_id     UUID,
  updated_by            UUID        NOT NULL,
  updated_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id),
  FOREIGN KEY (tenant_id, fee_gl_account_id) REFERENCES ledger.gl_accounts(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, updated_by)        REFERENCES ledger.users(tenant_id, id)       ON DELETE RESTRICT
);

CREATE TABLE ledger.ar_payment_matches (
  id                          UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                   UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  bank_feed_tx_id             UUID        NOT NULL,
  status                      TEXT        NOT NULL CHECK (status IN ('NEEDS_REVIEW','READY_TO_COMMIT','COMMITTED','SUPERSEDED')),
  customer_id                 UUID,
  bank_amount_agorot          BIGINT      NOT NULL CHECK (bank_amount_agorot > 0),
  receipt_amount_agorot       BIGINT      CHECK (receipt_amount_agorot IS NULL OR receipt_amount_agorot > 0),
  fee_agorot                  BIGINT      NOT NULL DEFAULT 0 CHECK (fee_agorot >= 0),
  fee_gl_account_id           UUID,
  bank_gl_account_id          UUID,
  allocations_jsonb           JSONB       NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(allocations_jsonb) = 'array'),
  proposal_jsonb              JSONB,
  evidence_jsonb              JSONB       NOT NULL DEFAULT '{}'::jsonb,
  mismatches_jsonb            JSONB       NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(mismatches_jsonb) = 'array'),
  proposed_document_id        UUID,
  fee_journal_entry_id        UUID,
  internal_reconciliation_id  UUID,
  external_reconciliation_id  UUID,
  created_by                  UUID        NOT NULL,
  created_via_api_key_id      UUID,
  reviewed_by                 UUID,
  created_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
  committed_at                TIMESTAMPTZ,
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, bank_feed_tx_id)            REFERENCES ledger.bank_feed_transactions(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, customer_id)                REFERENCES ledger.customers(tenant_id, id)              ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, fee_gl_account_id)          REFERENCES ledger.gl_accounts(tenant_id, id)            ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, bank_gl_account_id)         REFERENCES ledger.gl_accounts(tenant_id, id)            ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, proposed_document_id)       REFERENCES ledger.documents(tenant_id, id)              ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, fee_journal_entry_id)       REFERENCES ledger.journal_entries(tenant_id, id)        ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, internal_reconciliation_id) REFERENCES ledger.reconciliations(tenant_id, id)        ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, external_reconciliation_id) REFERENCES ledger.reconciliations(tenant_id, id)        ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, created_by)                 REFERENCES ledger.users(tenant_id, id)                  ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, reviewed_by)                REFERENCES ledger.users(tenant_id, id)                  ON DELETE RESTRICT,
  -- a READY match carries its drafts; a NEEDS_REVIEW match never does
  CHECK (status <> 'READY_TO_COMMIT' OR (customer_id IS NOT NULL AND proposed_document_id IS NOT NULL
                                         AND receipt_amount_agorot IS NOT NULL AND jsonb_array_length(mismatches_jsonb) = 0)),
  CHECK (status <> 'NEEDS_REVIEW' OR (proposed_document_id IS NULL AND fee_journal_entry_id IS NULL)),
  CHECK (status <> 'COMMITTED' OR (internal_reconciliation_id IS NOT NULL AND external_reconciliation_id IS NOT NULL
                                   AND committed_at IS NOT NULL AND reviewed_by IS NOT NULL)),
  CHECK (fee_agorot = 0 OR fee_gl_account_id IS NOT NULL)
);
-- one live match per bank line (NEEDS_REVIEW rows are superseded when the agent re-proposes)
CREATE UNIQUE INDEX uq_ar_payment_matches_live ON ledger.ar_payment_matches (tenant_id, bank_feed_tx_id)
  WHERE status <> 'SUPERSEDED';
CREATE INDEX idx_ar_payment_matches_status ON ledger.ar_payment_matches (tenant_id, status, created_at);

DO $$
DECLARE
  v_tbl TEXT;
BEGIN
  FOREACH v_tbl IN ARRAY ARRAY['ar_payment_match_settings','ar_payment_matches'] LOOP
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ROW LEVEL SECURITY', v_tbl);
    EXECUTE format('ALTER TABLE ledger.%I FORCE ROW LEVEL SECURITY', v_tbl);
    EXECUTE format('CREATE POLICY p_tenant_iso ON ledger.%I FOR ALL
                      USING (tenant_id = ledger.current_tenant_id())
                      WITH CHECK (tenant_id = ledger.current_tenant_id())', v_tbl);
    EXECUTE format('CREATE TRIGGER trg_%s_no_truncate BEFORE TRUNCATE ON ledger.%I
                      FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate()', v_tbl, v_tbl);
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ALWAYS TRIGGER trg_%s_no_truncate', v_tbl, v_tbl);
    EXECUTE format('ALTER TABLE ledger.%I OWNER TO il_erp_owner', v_tbl);
    EXECUTE format('REVOKE ALL ON ledger.%I FROM PUBLIC', v_tbl);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON ledger.%I TO il_erp_guard', v_tbl);
    EXECUTE format('GRANT SELECT ON ledger.%I TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor', v_tbl);
  END LOOP;
END
$$;
-- the INVOKER match writes its own row (insert, supersede); settings are written by the guard only
GRANT INSERT, UPDATE ON ledger.ar_payment_matches TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- ---------------------------------------------------------------- helpers
-- payer / customer name key: lower case, no spaces or punctuation (Hebrew geresh/gershayim included)
CREATE FUNCTION ledger._l5_ar_norm(p text)
RETURNS text
LANGUAGE sql
IMMUTABLE
SET search_path = pg_catalog
AS $$
  SELECT NULLIF(regexp_replace(lower(COALESCE(p, '')), '[[:space:][:punct:]״׳“”‘’־–—]+', '', 'g'), '');
$$;

-- the GL account a method-4 receipt debits (the 400 BANK rule); _resolve_gl_rule is guard-only
CREATE FUNCTION ledger._l5_ar_receipt_bank_gl(p_tenant_id uuid, p_tax_class text, p_date date)
RETURNS uuid
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context;
BEGIN
  c := ledger.l5_ctx();
  IF p_tenant_id <> c.tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  RETURN ledger._resolve_gl_rule(p_tenant_id, '400', p_tax_class, NULL, 'BANK', p_date);
END;
$$;

-- guard helper: the DRAFT fee entry of a READY match (journal_entries has no tier2_issue INSERT grant, and the fee
-- figures come only from the match row the caller just wrote: own tenant, own actor, READY, no entry yet)
CREATE FUNCTION ledger._l5_ar_draft_fee_entry(p_match_id uuid)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c    ledger.request_context;
  m    ledger.ar_payment_matches;
  t    ledger.bank_feed_transactions;
  fp   ledger.fiscal_periods;
  v_je uuid := ledger.gen_uuid_v7();
  v_dt date;
BEGIN
  c := ledger.l5_ctx();
  SELECT * INTO m FROM ledger.ar_payment_matches x WHERE x.tenant_id = c.tenant_id AND x.id = p_match_id FOR UPDATE;
  IF m.id IS NULL OR m.status <> 'READY_TO_COMMIT' OR m.created_by <> c.actor_user_id OR m.fee_agorot <= 0
     OR m.fee_journal_entry_id IS NOT NULL OR m.fee_gl_account_id IS NULL OR m.bank_gl_account_id IS NULL THEN
    RAISE EXCEPTION 'AR_FEE_ENTRY_NOT_ALLOWED: match % has no pending fee of this actor', p_match_id USING ERRCODE = 'L5409';
  END IF;
  SELECT * INTO t FROM ledger.bank_feed_transactions x WHERE x.tenant_id = c.tenant_id AND x.id = m.bank_feed_tx_id;
  v_dt := COALESCE(t.value_date, t.booking_date, t.tx_date);
  SELECT * INTO fp FROM ledger.fiscal_periods p
   WHERE p.tenant_id = c.tenant_id AND p.period_kind = 'REGULAR' AND v_dt BETWEEN p.start_date AND p.end_date
   ORDER BY p.start_date LIMIT 1;
  IF fp.id IS NULL THEN
    RAISE EXCEPTION 'AR_SETUP_MISSING: no fiscal period for %', v_dt USING ERRCODE = 'L5422';
  END IF;
  INSERT INTO ledger.journal_entries (id, tenant_id, fiscal_year_id, fiscal_period_id, status, sign_mode, entry_mode,
         entry_type_label, posting_date, doc_date, value_date, description, source_system, external_ref, created_by,
         created_via_api_key_id)
  VALUES (v_je, c.tenant_id, fp.fiscal_year_id, fp.id, 'DRAFT', 'POSITIVE', 'BANK_FEE_INTEREST', 'BANK_FEE', v_dt, v_dt, v_dt,
          'Bank fee on customer payment', 'L5:AR_MATCH', m.id::text, c.actor_user_id,
          CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id END);
  INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, line_memo)
  VALUES (c.tenant_id, v_je, 1, m.fee_gl_account_id, 'DEBIT', m.fee_agorot, 'Bank fee'),
         (c.tenant_id, v_je, 2, m.bank_gl_account_id, 'CREDIT', m.fee_agorot, 'Bank fee');
  UPDATE ledger.ar_payment_matches x SET fee_journal_entry_id = v_je WHERE x.tenant_id = c.tenant_id AND x.id = m.id;
  RETURN v_je;
END;
$$;

-- ---------------------------------------------------------------- canonical payload (what the human approves)
-- Integers, ASCII keys and strings only (ledger.jcs = src/layer5/jcs.ts). No doc_no, no timestamps.
CREATE FUNCTION ledger._l5_ar_payment_payload(p_tenant_id uuid, p_match_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  m  ledger.ar_payment_matches;
  t  ledger.bank_feed_transactions;
  cu ledger.customers;
  d  ledger.documents;
BEGIN
  SELECT * INTO m FROM ledger.ar_payment_matches x WHERE x.tenant_id = p_tenant_id AND x.id = p_match_id;
  SELECT * INTO t FROM ledger.bank_feed_transactions x WHERE x.tenant_id = p_tenant_id AND x.id = m.bank_feed_tx_id;
  SELECT * INTO cu FROM ledger.customers x WHERE x.tenant_id = p_tenant_id AND x.id = m.customer_id;
  SELECT * INTO d FROM ledger.documents x WHERE x.tenant_id = p_tenant_id AND x.id = m.proposed_document_id;
  IF m.id IS NULL OR d.id IS NULL OR cu.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: payment match or its proposed receipt' USING ERRCODE = 'P0002';
  END IF;
  RETURN jsonb_build_object(
    'kind', 'AR_PAYMENT_MATCH',
    'match_id', m.id::text,
    'bank_line', jsonb_build_object(
      'id', t.id::text,
      'bank_account_id', COALESCE(t.bank_account_id::text, ''),
      'value_date', COALESCE(t.value_date, t.booking_date, t.tx_date)::text,
      'direction', t.direction,
      'currency_code', t.currency_code::text,
      'amount_agorot', t.amount_minor,
      'entry_reference', COALESCE(t.entry_reference, ''),
      'counterparty', COALESCE(t.counterparty_raw, '')),
    'customer', jsonb_build_object(
      'id', cu.id::text,
      'customer_no', COALESCE(cu.customer_no, ''),
      'legal_name', COALESCE(cu.legal_name, ''),
      'gl_account_id', cu.gl_account_id::text),
    'receipt', jsonb_build_object(
      'id', d.id::text,
      'doc_type', d.doc_type::text,
      'doc_date', d.doc_date::text,
      'customer_id', d.customer_id::text,
      'currency_code', d.currency_code::text,
      'total_agorot', d.total_inc_vat_agorot,
      'withholding_tax_agorot', d.withholding_tax_agorot,
      'payments', COALESCE((
        SELECT jsonb_agg(jsonb_build_object('line_no', p.payment_line_no, 'method', p.payment_method::text,
                                            'amount_agorot', p.amount_agorot) ORDER BY p.payment_line_no)
          FROM ledger.document_payments p WHERE p.tenant_id = d.tenant_id AND p.document_id = d.id), '[]'::jsonb),
      'links', COALESCE((
        SELECT jsonb_agg(jsonb_build_object('source_doc_id', k.source_doc_id::text, 'link_kind', k.link_kind,
                                            'amount_agorot', k.linked_amount_agorot) ORDER BY k.source_doc_id)
          FROM ledger.document_line_links k WHERE k.tenant_id = d.tenant_id AND k.target_doc_id = d.id), '[]'::jsonb)),
    'allocations', m.allocations_jsonb,
    'bank_gl_account_id', COALESCE(m.bank_gl_account_id::text, ''),
    'fee', jsonb_build_object(
      'agorot', m.fee_agorot,
      'gl_account_id', COALESCE(m.fee_gl_account_id::text, ''),
      'journal_entry_id', COALESCE(m.fee_journal_entry_id::text, ''),
      'lines', COALESCE((
        SELECT jsonb_agg(jsonb_build_object('line_no', l.line_no, 'account_id', l.account_id::text, 'side', l.side,
                                            'amount_agorot', l.base_amount_agorot) ORDER BY l.line_no)
          FROM ledger.journal_lines l WHERE l.tenant_id = m.tenant_id AND l.journal_entry_id = m.fee_journal_entry_id), '[]'::jsonb)),
    'mismatches', m.mismatches_jsonb);
END;
$$;

-- ---------------------------------------------------------------- match
-- p_proposal (all optional): {"reference_hint": text, "payer_name_hint": text,
--                             "allocations": [{"document_id": uuid, "amount_agorot": int}, ...]}
CREATE FUNCTION ledger.l5_ar_payment_match(p_bank_feed_tx_id uuid, p_customer_id uuid DEFAULT NULL, p_proposal jsonb DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c          ledger.request_context;
  t          ledger.bank_feed_transactions;
  cu         ledger.customers;
  v_b        bigint;
  v_date     date;
  v_ref      text;
  v_payer    text;
  v_payer_k  text;
  v_tol      bigint := 0;
  v_fee_acct uuid;
  v_bank_gl  uuid;
  v_rule_gl  uuid;
  v_cust     uuid;
  v_ids_ref  uuid[];
  v_ids_name uuid[];
  v_all      uuid[];
  v_nsrc     integer := 0;
  v_refdocs  jsonb := '[]'::jsonb;
  v_mism     jsonb := '[]'::jsonb;
  v_alloc    jsonb := '[]'::jsonb;
  v_evid     jsonb;
  v_fee      bigint := 0;
  v_sum      bigint := 0;
  v_avail    bigint := 0;
  v_ids      uuid[];
  v_amts     bigint[];
  v_n        integer;
  v_mask     integer;
  v_k        integer;
  v_s        bigint;
  v_best     bigint;
  v_bestmask integer;
  v_ties     integer;
  v_rem      bigint;
  v_take     bigint;
  v_status   text;
  v_series   uuid;
  v_period   uuid;
  v_doc      uuid;
  v_match    uuid;
  v_fee_je   uuid;
  r          record;
  e          jsonb;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');
  IF p_proposal IS NOT NULL AND jsonb_typeof(p_proposal) <> 'object' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: proposal must be an object' USING ERRCODE = 'L5422';
  END IF;
  IF p_proposal ? 'allocations' AND jsonb_typeof(p_proposal -> 'allocations') <> 'array' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: allocations must be an array' USING ERRCODE = 'L5422';
  END IF;

  SELECT * INTO t FROM ledger.bank_feed_transactions x WHERE x.tenant_id = c.tenant_id AND x.id = p_bank_feed_tx_id;
  IF t.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: bank feed line %', p_bank_feed_tx_id USING ERRCODE = 'P0002';
  END IF;
  IF t.direction <> 'INFLOW' OR t.tx_status <> 'BOOKED' OR t.quarantined OR t.currency_code <> 'ILS'
     OR t.bank_account_id IS NULL OR t.amount_minor <= 0 OR t.overlap_status NOT IN ('UNIQUE_OK','CONFIRMED_DISTINCT') THEN
    RAISE EXCEPTION 'AR_BANK_LINE_NOT_MATCHABLE: only a booked, unquarantined ILS credit on a bank account can settle invoices'
      USING ERRCODE = 'L5422';
  END IF;
  IF t.triage_status IN ('RECONCILED','PARTIALLY_RECONCILED','IGNORED_DUPLICATE')
     OR EXISTS (SELECT 1 FROM ledger.external_recon_bank_lines eb
                  JOIN ledger.reconciliations rc ON rc.tenant_id = eb.tenant_id AND rc.id = eb.reconciliation_id
                 WHERE eb.tenant_id = c.tenant_id AND eb.bank_feed_tx_id = t.id AND rc.status = 'ACTIVE') THEN
    RAISE EXCEPTION 'AR_BANK_LINE_RECONCILED: bank line % is already reconciled', t.id USING ERRCODE = 'L5409';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.ar_payment_matches m
              WHERE m.tenant_id = c.tenant_id AND m.bank_feed_tx_id = t.id AND m.status IN ('READY_TO_COMMIT','COMMITTED')) THEN
    RAISE EXCEPTION 'AR_MATCH_EXISTS: bank line % already has a ready or committed match', t.id USING ERRCODE = 'L5409';
  END IF;
  IF p_customer_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM ledger.customers x WHERE x.tenant_id = c.tenant_id AND x.id = p_customer_id) THEN
    RAISE EXCEPTION 'NOT_FOUND: customer %', p_customer_id USING ERRCODE = 'P0002';
  END IF;

  v_b    := t.amount_minor;
  v_date := COALESCE(t.value_date, t.booking_date, t.tx_date);
  v_ref  := concat_ws(' ', p_proposal ->> 'reference_hint', t.entry_reference, t.description_raw);
  v_payer := COALESCE(NULLIF(btrim(p_proposal ->> 'payer_name_hint'), ''), t.counterparty_raw);
  v_payer_k := ledger._l5_ar_norm(v_payer);
  SELECT s.fee_tolerance_agorot, s.fee_gl_account_id INTO v_tol, v_fee_acct
    FROM ledger.ar_payment_match_settings s WHERE s.tenant_id = c.tenant_id;
  v_tol := COALESCE(v_tol, 0);

  -- ---- customer signals
  -- (a) invoice numbers in the reference / bank text (any finalized customer invoice of the tenant)
  SELECT COALESCE(jsonb_agg(jsonb_build_object('document_id', d.id::text, 'doc_no', d.doc_no, 'customer_id', d.customer_id::text)
                            ORDER BY d.doc_no), '[]'::jsonb),
         array_agg(DISTINCT d.customer_id)
    INTO v_refdocs, v_ids_ref
    FROM ledger.documents d
   WHERE d.tenant_id = c.tenant_id AND d.doc_type IN ('305','310') AND d.status = 'FINALIZED' AND d.customer_id IS NOT NULL
     AND d.doc_no IS NOT NULL AND length(d.doc_no) >= 3 AND v_ref <> ''
     AND (v_ref ~ ('(^|[^0-9A-Za-z])' || regexp_replace(d.doc_no, '([^0-9A-Za-z])', '\\\1', 'g') || '($|[^0-9A-Za-z])')
          OR regexp_replace(d.doc_no, '[^0-9]', '', 'g') IN (SELECT x[1] FROM regexp_matches(v_ref, '([0-9]{3,})', 'g') AS x));
  -- (b) payer name (exact key, or the bank text contains the customer's name key)
  IF v_payer_k IS NOT NULL THEN
    SELECT array_agg(x.id ORDER BY x.id) INTO v_ids_name
      FROM ledger.customers x
     WHERE x.tenant_id = c.tenant_id AND x.is_active
       AND ledger._l5_ar_norm(x.legal_name) IS NOT NULL
       AND (ledger._l5_ar_norm(x.legal_name) = v_payer_k
            OR (length(ledger._l5_ar_norm(x.legal_name)) >= 4 AND strpos(v_payer_k, ledger._l5_ar_norm(x.legal_name)) > 0));
  END IF;
  v_nsrc := (p_customer_id IS NOT NULL)::int + (t.identified_customer_id IS NOT NULL)::int
          + (COALESCE(cardinality(v_ids_ref), 0) > 0)::int + (COALESCE(cardinality(v_ids_name), 0) > 0)::int;
  SELECT array_agg(DISTINCT u ORDER BY u) INTO v_all
    FROM unnest(array_remove(ARRAY[p_customer_id, t.identified_customer_id] || COALESCE(v_ids_ref, '{}') || COALESCE(v_ids_name, '{}'), NULL)) u;

  IF COALESCE(cardinality(v_all), 0) = 0 THEN
    v_mism := v_mism || jsonb_build_object('code', 'CUSTOMER_UNIDENTIFIED');
  ELSIF cardinality(v_all) = 1 THEN
    v_cust := v_all[1];
  ELSIF p_customer_id IS NOT NULL OR v_nsrc > 1 THEN
    v_cust := p_customer_id;
    v_mism := v_mism || jsonb_build_object('code', 'CUSTOMER_HINT_CONFLICT', 'candidates', to_jsonb(v_all::text[]));
  ELSE
    v_mism := v_mism || jsonb_build_object('code', 'CUSTOMER_AMBIGUOUS', 'candidates', to_jsonb(v_all::text[]));
  END IF;
  v_evid := jsonb_build_object('explicit_customer_id', p_customer_id::text, 'feed_customer_id', t.identified_customer_id::text,
                               'referenced_invoices', v_refdocs, 'name_customer_ids', to_jsonb(COALESCE(v_ids_name, '{}')::text[]),
                               'payer_name', v_payer, 'fee_tolerance_agorot', v_tol);

  -- ---- allocation (only for an unambiguous customer)
  IF jsonb_array_length(v_mism) = 0 THEN
    SELECT * INTO cu FROM ledger.customers x WHERE x.tenant_id = c.tenant_id AND x.id = v_cust;
    CREATE TEMP TABLE IF NOT EXISTS _l5_ar_cand (
      document_id uuid, doc_no text, doc_type text, doc_date date, open_agorot bigint, pending_agorot bigint,
      avail_agorot bigint, referenced boolean) ON COMMIT DROP;
    DELETE FROM _l5_ar_cand;
    INSERT INTO _l5_ar_cand
    SELECT d.id, d.doc_no, d.doc_type::text, d.doc_date, COALESCE(o.open_amt, 0), COALESCE(p.pend, 0),
           COALESCE(o.open_amt, 0) - COALESCE(p.pend, 0),
           EXISTS (SELECT 1 FROM jsonb_array_elements(v_refdocs) rd WHERE rd ->> 'document_id' = d.id::text)
      FROM ledger.documents d
      LEFT JOIN LATERAL (
        SELECT sum(oi.open_signed_agorot)::bigint AS open_amt
          FROM ledger.journal_entries je
          JOIN ledger.v_open_items oi ON oi.tenant_id = je.tenant_id AND oi.journal_entry_id = je.id
         WHERE je.tenant_id = d.tenant_id AND je.source_doc_id = d.id AND je.status = 'POSTED'
           AND oi.account_id = cu.gl_account_id AND oi.open_signed_agorot > 0) o ON true
      LEFT JOIN LATERAL (
        SELECT sum((a ->> 'amount_agorot')::bigint)::bigint AS pend
          FROM ledger.ar_payment_matches m, jsonb_array_elements(m.allocations_jsonb) a
         WHERE m.tenant_id = d.tenant_id AND m.status = 'READY_TO_COMMIT' AND a ->> 'document_id' = d.id::text) p ON true
     WHERE d.tenant_id = c.tenant_id AND d.customer_id = cu.id AND d.doc_type IN ('305','310') AND d.status = 'FINALIZED';

    -- a referenced invoice of this customer that has nothing open is flagged, never silently skipped
    FOR r IN SELECT * FROM _l5_ar_cand WHERE referenced AND avail_agorot <= 0 ORDER BY doc_date, doc_no LOOP
      v_mism := v_mism || jsonb_build_object('code', 'INVOICE_NOT_OPEN', 'document_id', r.document_id::text, 'doc_no', r.doc_no);
    END LOOP;

    IF jsonb_array_length(COALESCE(p_proposal -> 'allocations', '[]'::jsonb)) > 0 THEN
      -- explicit proposal from the agent: validated line by line
      FOR e IN SELECT x FROM jsonb_array_elements(p_proposal -> 'allocations') x LOOP
        IF jsonb_typeof(e) <> 'object' OR jsonb_typeof(e -> 'document_id') <> 'string' OR jsonb_typeof(e -> 'amount_agorot') <> 'number'
           OR (e ->> 'document_id') !~ '^[0-9a-fA-F-]{36}$' OR (e ->> 'amount_agorot') !~ '^[0-9]+$' THEN
          RAISE EXCEPTION 'VALIDATION_FAILED: each allocation needs document_id (uuid) and a positive integer amount_agorot'
            USING ERRCODE = 'L5422';
        END IF;
        IF (SELECT count(*) FROM jsonb_array_elements(p_proposal -> 'allocations') y WHERE y ->> 'document_id' = e ->> 'document_id') > 1 THEN
          RAISE EXCEPTION 'VALIDATION_FAILED: document % is allocated twice', e ->> 'document_id' USING ERRCODE = 'L5422';
        END IF;
        SELECT * INTO r FROM _l5_ar_cand x WHERE x.document_id = (e ->> 'document_id')::uuid;
        IF r.document_id IS NULL OR r.avail_agorot <= 0 THEN
          v_mism := v_mism || jsonb_build_object('code', 'INVOICE_NOT_OPEN', 'document_id', e ->> 'document_id');
          CONTINUE;
        END IF;
        IF (e ->> 'amount_agorot')::bigint <= 0 OR (e ->> 'amount_agorot')::bigint > r.avail_agorot THEN
          v_mism := v_mism || jsonb_build_object('code', 'ALLOCATION_EXCEEDS_OPEN', 'document_id', r.document_id::text,
                                                 'doc_no', r.doc_no, 'expected', r.avail_agorot, 'actual', (e ->> 'amount_agorot')::bigint);
          CONTINUE;
        END IF;
        v_alloc := v_alloc || jsonb_build_object('document_id', r.document_id::text, 'doc_no', r.doc_no, 'doc_type', r.doc_type,
                                                 'open_agorot', r.avail_agorot, 'amount_agorot', (e ->> 'amount_agorot')::bigint);
        v_sum := v_sum + (e ->> 'amount_agorot')::bigint;
      END LOOP;
      IF jsonb_array_length(v_mism) = 0 THEN
        IF v_sum < v_b THEN
          v_mism := v_mism || jsonb_build_object('code', 'UNAPPLIED_AMOUNT', 'expected', v_b, 'actual', v_sum);
        ELSIF v_sum - v_b > v_tol THEN
          v_mism := v_mism || jsonb_build_object('code', 'DIFFERENCE_OUTSIDE_TOLERANCE', 'difference', v_sum - v_b, 'tolerance', v_tol);
        ELSE
          v_fee := v_sum - v_b;
        END IF;
      END IF;
    ELSIF jsonb_array_length(v_mism) = 0 THEN
      -- automatic proposal: referenced invoices if the reference names any, else every open invoice of the customer
      SELECT array_agg(document_id ORDER BY doc_date, doc_no, document_id), array_agg(avail_agorot ORDER BY doc_date, doc_no, document_id),
             COALESCE(sum(avail_agorot), 0)
        INTO v_ids, v_amts, v_avail
        FROM _l5_ar_cand
       WHERE avail_agorot > 0 AND (referenced OR NOT EXISTS (SELECT 1 FROM _l5_ar_cand z WHERE z.referenced));
      v_n := COALESCE(cardinality(v_ids), 0);
      IF v_n = 0 THEN
        v_mism := v_mism || jsonb_build_object('code', 'UNAPPLIED_AMOUNT', 'expected', v_b, 'actual', 0);
      ELSIF v_b > v_avail THEN
        v_mism := v_mism || jsonb_build_object('code', 'UNAPPLIED_AMOUNT', 'expected', v_b, 'actual', v_avail);
      ELSE
        -- the invoice set whose total exceeds the payment by the least amount, within the fee tolerance; a tie is ambiguous
        IF v_n <= 12 THEN
          FOR v_mask IN 1 .. (1 << v_n) - 1 LOOP
            v_s := 0;
            FOR v_k IN 1 .. v_n LOOP
              IF (v_mask >> (v_k - 1)) & 1 = 1 THEN
                v_s := v_s + v_amts[v_k];
              END IF;
            END LOOP;
            IF v_s >= v_b AND v_s - v_b <= v_tol THEN
              IF v_best IS NULL OR v_s - v_b < v_best THEN
                v_best := v_s - v_b; v_bestmask := v_mask; v_ties := 1;
              ELSIF v_s - v_b = v_best THEN
                v_ties := v_ties + 1;
              END IF;
            END IF;
          END LOOP;
        END IF;
        IF v_best IS NOT NULL AND v_ties = 1 THEN
          FOR v_k IN 1 .. v_n LOOP
            IF (v_bestmask >> (v_k - 1)) & 1 = 1 THEN
              SELECT * INTO r FROM _l5_ar_cand x WHERE x.document_id = v_ids[v_k];
              v_alloc := v_alloc || jsonb_build_object('document_id', r.document_id::text, 'doc_no', r.doc_no, 'doc_type', r.doc_type,
                                                       'open_agorot', r.avail_agorot, 'amount_agorot', r.avail_agorot);
            END IF;
          END LOOP;
          v_fee := v_best;
        ELSIF v_best IS NOT NULL OR (v_n > 1 AND NOT EXISTS (SELECT 1 FROM _l5_ar_cand z WHERE z.referenced)) THEN
          v_mism := v_mism || jsonb_build_object('code', 'AMBIGUOUS_ALLOCATION', 'candidate_count', v_n,
                                                 'equal_best_sets', COALESCE(v_ties, 0));
        ELSE
          -- partial payment: one candidate, or the invoices the reference names, oldest first
          v_rem := v_b;
          FOR v_k IN 1 .. v_n LOOP
            EXIT WHEN v_rem = 0;
            SELECT * INTO r FROM _l5_ar_cand x WHERE x.document_id = v_ids[v_k];
            v_take := LEAST(v_rem, r.avail_agorot);
            v_alloc := v_alloc || jsonb_build_object('document_id', r.document_id::text, 'doc_no', r.doc_no, 'doc_type', r.doc_type,
                                                     'open_agorot', r.avail_agorot, 'amount_agorot', v_take);
            v_rem := v_rem - v_take;
          END LOOP;
        END IF;
      END IF;
    END IF;

    IF v_fee > 0 AND v_fee_acct IS NULL THEN
      v_mism := v_mism || jsonb_build_object('code', 'FEE_ACCOUNT_MISSING', 'fee_agorot', v_fee);
    END IF;
    -- the receipt debits the 400 BANK rule account; the feed line sits on its bank account's GL: they must be one account
    SELECT b.gl_account_id INTO v_bank_gl FROM ledger.bank_accounts b WHERE b.tenant_id = c.tenant_id AND b.id = t.bank_account_id;
    v_rule_gl := ledger._l5_ar_receipt_bank_gl(c.tenant_id, cu.tax_classification, v_date);
    IF v_bank_gl IS DISTINCT FROM v_rule_gl THEN
      v_mism := v_mism || jsonb_build_object('code', 'BANK_GL_MISMATCH', 'expected', v_rule_gl::text, 'actual', v_bank_gl::text);
    END IF;
  END IF;

  v_status := CASE WHEN jsonb_array_length(v_mism) = 0 THEN 'READY_TO_COMMIT' ELSE 'NEEDS_REVIEW' END;
  IF v_status = 'NEEDS_REVIEW' THEN
    v_alloc := '[]'::jsonb; v_fee := 0;
  END IF;

  -- ---- drafts (READY only): receipt 400, one bank-transfer payment, PAYMENT_AGAINST per invoice
  IF v_status = 'READY_TO_COMMIT' THEN
    SELECT s.id INTO v_series FROM ledger.document_series s
     WHERE s.tenant_id = c.tenant_id AND s.doc_type = '400' AND s.is_default ORDER BY s.id LIMIT 1;
    SELECT p.id INTO v_period FROM ledger.fiscal_periods p
     WHERE p.tenant_id = c.tenant_id AND p.period_kind = 'REGULAR' AND v_date BETWEEN p.start_date AND p.end_date
     ORDER BY p.start_date LIMIT 1;
    IF v_series IS NULL OR v_period IS NULL THEN
      RAISE EXCEPTION 'AR_SETUP_MISSING: no default 400 series or no fiscal period for %', v_date USING ERRCODE = 'L5422';
    END IF;
    v_sum := (SELECT COALESCE(sum((a ->> 'amount_agorot')::bigint), 0) FROM jsonb_array_elements(v_alloc) a);
    INSERT INTO ledger.documents (tenant_id, doc_type, series_id, status, customer_id, doc_date, posting_date, value_date,
           vat_period_id, currency_code, fx_rate_unit, amount_before_discount_agorot, doc_discount_agorot,
           rounding_adjustment_agorot, amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot,
           withholding_tax_agorot, receipt_signer_exemption_kind, created_by, created_via_api_key_id)
    VALUES (c.tenant_id, '400', v_series, 'DRAFT', v_cust, v_date, v_date, v_date, v_period, 'ILS', 1, v_sum, 0, 0, v_sum, 0, v_sum,
            0, 'BANK_STANDING_ORDER', c.actor_user_id, CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id END)
    RETURNING id INTO v_doc;
    INSERT INTO ledger.document_payments (tenant_id, document_id, payment_line_no, payment_method, due_date, amount_agorot)
    VALUES (c.tenant_id, v_doc, 1, '4', v_date, v_sum);
    FOR e IN SELECT x FROM jsonb_array_elements(v_alloc) x LOOP
      INSERT INTO ledger.document_line_links (tenant_id, source_doc_id, target_doc_id, link_kind, linked_amount_agorot)
      VALUES (c.tenant_id, (e ->> 'document_id')::uuid, v_doc, 'PAYMENT_AGAINST', (e ->> 'amount_agorot')::bigint);
    END LOOP;
  END IF;

  UPDATE ledger.ar_payment_matches x SET status = 'SUPERSEDED'
   WHERE x.tenant_id = c.tenant_id AND x.bank_feed_tx_id = t.id AND x.status = 'NEEDS_REVIEW';
  INSERT INTO ledger.ar_payment_matches (tenant_id, bank_feed_tx_id, status, customer_id, bank_amount_agorot, receipt_amount_agorot,
         fee_agorot, fee_gl_account_id, bank_gl_account_id, allocations_jsonb, proposal_jsonb, evidence_jsonb, mismatches_jsonb,
         proposed_document_id, created_by, created_via_api_key_id)
  VALUES (c.tenant_id, t.id, v_status, v_cust, v_b, CASE WHEN v_status = 'READY_TO_COMMIT' THEN v_sum END, v_fee,
          CASE WHEN v_fee > 0 THEN v_fee_acct END, v_bank_gl, v_alloc, p_proposal, v_evid, v_mism, v_doc, c.actor_user_id,
          CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id END)
  RETURNING id INTO v_match;
  IF v_status = 'READY_TO_COMMIT' AND v_fee > 0 THEN
    v_fee_je := ledger._l5_ar_draft_fee_entry(v_match);
  END IF;

  RETURN jsonb_build_object('match_id', v_match::text, 'status', v_status, 'bank_feed_tx_id', t.id::text,
                            'customer_id', v_cust::text, 'bank_amount_agorot', v_b,
                            'receipt_amount_agorot', CASE WHEN v_status = 'READY_TO_COMMIT' THEN v_sum END,
                            'fee_agorot', v_fee, 'allocations', v_alloc, 'mismatches', v_mism,
                            'document_id', v_doc::text, 'fee_journal_entry_id', v_fee_je::text, 'evidence', v_evid);
END;
$$;

-- ---------------------------------------------------------------- preview (no counters, no locks beyond previews)
CREATE FUNCTION ledger.preview_ar_payment_match(p_match_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c        ledger.request_context;
  m        ledger.ar_payment_matches;
  d        ledger.documents;
  v_pl     jsonb;
  v_sha    bytea;
  v_id     uuid;
  v_fee_id uuid;
  v_exp    timestamptz := now() + INTERVAL '30 minutes';
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');
  SELECT * INTO m FROM ledger.ar_payment_matches x WHERE x.tenant_id = c.tenant_id AND x.id = p_match_id;
  IF m.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: payment match %', p_match_id USING ERRCODE = 'P0002';
  END IF;
  IF m.status <> 'READY_TO_COMMIT' OR m.proposed_document_id IS NULL THEN
    RAISE EXCEPTION 'AR_MATCH_NOT_READY: payment match is % (only READY_TO_COMMIT can be previewed)', m.status
      USING ERRCODE = 'L5409';
  END IF;
  SELECT * INTO d FROM ledger.documents x WHERE x.tenant_id = c.tenant_id AND x.id = m.proposed_document_id;
  IF d.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'AR_RECEIPT_NOT_DRAFT: proposed receipt is %', d.status USING ERRCODE = 'L5409';
  END IF;

  v_pl  := ledger._l5_ar_payment_payload(c.tenant_id, m.id);
  v_sha := ledger.jcs_sha256(v_pl);

  UPDATE ledger.approval_previews p SET status = 'SUPERSEDED'
   WHERE p.tenant_id = c.tenant_id AND p.status = 'PENDING'
     AND ((p.action_type = 'FINALIZE_DOCUMENT' AND p.target_id = d.id)
          OR (p.action_type = 'POST_ENTRY' AND p.target_id = m.fee_journal_entry_id));
  INSERT INTO ledger.approval_previews (tenant_id, environment, action_type, target_id, target_revision, payload_canonical,
         payload_sha256, requested_by, requested_via_credential_kind, requested_via_credential_id, request_id, expires_at)
  VALUES (c.tenant_id, c.environment, 'FINALIZE_DOCUMENT', d.id, d.revision, v_pl, v_sha, c.actor_user_id,
          c.credential_kind, c.credential_id, c.request_id, v_exp)
  RETURNING id INTO v_id;
  IF m.fee_journal_entry_id IS NOT NULL THEN
    -- the fee entry is a manual journal entry: the 0096 POST_ENTRY gate needs its own human approval
    INSERT INTO ledger.approval_previews (tenant_id, environment, action_type, target_id, target_revision, payload_canonical,
           payload_sha256, requested_by, requested_via_credential_kind, requested_via_credential_id, request_id, expires_at)
    VALUES (c.tenant_id, c.environment, 'POST_ENTRY', m.fee_journal_entry_id, 0, v_pl, v_sha, c.actor_user_id,
            c.credential_kind, c.credential_id, c.request_id, v_exp)
    RETURNING id INTO v_fee_id;
  END IF;

  RETURN jsonb_build_object('preview_id', v_id::text, 'action_type', 'FINALIZE_DOCUMENT', 'target_id', d.id::text,
                            'target_revision', d.revision, 'fee_preview_id', v_fee_id::text,
                            'fee_journal_entry_id', m.fee_journal_entry_id::text,
                            'payload_sha256', encode(v_sha, 'hex'), 'payload', v_pl, 'expires_at', v_exp,
                            'approval', CASE WHEN v_fee_id IS NULL THEN 'a human must approve this preview in a console session'
                                             ELSE 'a human must approve both previews (receipt and fee entry) in a console session' END);
END;
$$;

-- ---------------------------------------------------------------- commit
CREATE FUNCTION ledger.commit_ar_payment_match(p_match_id uuid, p_approval_token_id uuid,
                                               p_fee_approval_token_id uuid DEFAULT NULL,
                                               p_expected_total_agorot bigint DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c        ledger.request_context;
  m        ledger.ar_payment_matches;
  d        ledger.documents;
  cu       ledger.customers;
  t        ledger.bank_feed_transactions;
  v_sha    bytea;
  v_appr   uuid;
  v_api    uuid;
  v_date   date;
  v_lines  jsonb := '[]'::jsonb;
  v_gl     jsonb := '[]'::jsonb;
  v_rem    bigint;
  v_take   bigint;
  v_int    uuid;
  v_ext    uuid;
  v_rcpt_je uuid;
  a        jsonb;
  r        record;
BEGIN
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  IF p_approval_token_id IS NULL THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_REQUIRED: the receipt needs a human-approved FINALIZE_DOCUMENT token' USING ERRCODE = 'L5403';
  END IF;
  -- Ring 3 reconciliation binds its actor through the API-key session bridge (begin_request); a console session is not bridged
  IF c.credential_kind <> 'API_KEY' THEN
    RAISE EXCEPTION 'AR_COMMIT_API_KEY_ONLY: the bank reconciliation step needs a TIER3 API-key request' USING ERRCODE = 'L5403';
  END IF;
  SELECT * INTO m FROM ledger.ar_payment_matches x WHERE x.tenant_id = c.tenant_id AND x.id = p_match_id FOR UPDATE;
  IF m.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: payment match %', p_match_id USING ERRCODE = 'P0002';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.approval_tokens k
              WHERE k.tenant_id = c.tenant_id AND k.id IN (p_approval_token_id, p_fee_approval_token_id) AND k.consumed_at IS NOT NULL) THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_REPLAYED: token was already used' USING ERRCODE = 'L5409';
  END IF;
  IF m.status <> 'READY_TO_COMMIT' OR m.proposed_document_id IS NULL THEN
    RAISE EXCEPTION 'AR_MATCH_NOT_READY: payment match is %', m.status USING ERRCODE = 'L5409';
  END IF;
  IF m.fee_journal_entry_id IS NOT NULL AND p_fee_approval_token_id IS NULL THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_REQUIRED: the bank fee entry needs a human-approved POST_ENTRY token' USING ERRCODE = 'L5403';
  END IF;

  -- lock order: match -> Ring 4 prelock ranks -> receipt document (then the Ring 2 / Ring 3 functions take their own ranks)
  PERFORM ledger._r4a_doc_prelock(c.tenant_id, m.proposed_document_id, c.actor_user_id);
  SELECT * INTO d FROM ledger.documents x WHERE x.tenant_id = c.tenant_id AND x.id = m.proposed_document_id FOR UPDATE;
  IF d.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'AR_RECEIPT_NOT_DRAFT: proposed receipt is %', d.status USING ERRCODE = 'L5409';
  END IF;
  IF p_expected_total_agorot IS NOT NULL AND p_expected_total_agorot <> d.total_inc_vat_agorot THEN
    RAISE EXCEPTION 'TOTAL_MISMATCH: expected_total_agorot % <> receipt total %', p_expected_total_agorot, d.total_inc_vat_agorot
      USING ERRCODE = 'L5422';
  END IF;

  v_sha := ledger.jcs_sha256(ledger._l5_ar_payment_payload(c.tenant_id, m.id));
  PERFORM ledger._l5_consume_approval_token(p_approval_token_id, 'FINALIZE_DOCUMENT', d.id, d.revision, v_sha);
  IF m.fee_journal_entry_id IS NOT NULL THEN
    PERFORM ledger._l5_consume_approval_token(p_fee_approval_token_id, 'POST_ENTRY', m.fee_journal_entry_id, 0, v_sha);
  END IF;

  v_api := CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id END;
  PERFORM ledger.finalize_document(c.tenant_id, d.id, c.actor_user_id, v_api, p_approval_token_id, NULL);
  IF m.fee_journal_entry_id IS NOT NULL THEN
    PERFORM ledger.post_entry(c.tenant_id, m.fee_journal_entry_id, c.actor_user_id, v_api, NULL);
  END IF;

  SELECT * INTO cu FROM ledger.customers x WHERE x.tenant_id = c.tenant_id AND x.id = m.customer_id;
  SELECT * INTO t FROM ledger.bank_feed_transactions x WHERE x.tenant_id = c.tenant_id AND x.id = m.bank_feed_tx_id;
  v_date := COALESCE(t.value_date, t.booking_date, t.tx_date);
  SELECT je.id INTO v_rcpt_je FROM ledger.journal_entries je
   WHERE je.tenant_id = c.tenant_id AND je.source_doc_id = d.id AND je.status = 'POSTED' AND je.entry_mode = 'RECEIPT';

  -- customer AR: each invoice's open debit (oldest line first) against the receipt's credit
  FOR a IN SELECT x FROM jsonb_array_elements(m.allocations_jsonb) x LOOP
    v_rem := (a ->> 'amount_agorot')::bigint;
    FOR r IN SELECT oi.journal_line_id, oi.open_signed_agorot
               FROM ledger.journal_entries je
               JOIN ledger.v_open_items oi ON oi.tenant_id = je.tenant_id AND oi.journal_entry_id = je.id
              WHERE je.tenant_id = c.tenant_id AND je.source_doc_id = (a ->> 'document_id')::uuid AND je.status = 'POSTED'
                AND oi.account_id = cu.gl_account_id AND oi.open_signed_agorot > 0
              ORDER BY je.entry_no, oi.line_no LOOP
      EXIT WHEN v_rem = 0;
      v_take := LEAST(v_rem, r.open_signed_agorot);
      v_lines := v_lines || jsonb_build_object('journal_line_id', r.journal_line_id::text, 'allocated_signed_agorot', v_take);
      v_rem := v_rem - v_take;
    END LOOP;
    IF v_rem <> 0 THEN
      RAISE EXCEPTION 'AR_INVOICE_NO_LONGER_OPEN: invoice % has % agorot less open than approved', a ->> 'doc_no', v_rem
        USING ERRCODE = 'L5409';
    END IF;
  END LOOP;
  SELECT v_lines || jsonb_agg(jsonb_build_object('journal_line_id', l.id::text, 'allocated_signed_agorot', -l.base_amount_agorot))
    INTO v_lines
    FROM ledger.journal_lines l
   WHERE l.tenant_id = c.tenant_id AND l.journal_entry_id = v_rcpt_je AND l.account_id = cu.gl_account_id AND l.side = 'CREDIT';
  SELECT x.reconciliation_id INTO v_int
    FROM ledger.create_reconciliation(c.tenant_id, cu.gl_account_id, v_date, v_lines, c.actor_user_id, NULL, v_api) x;

  -- bank: the receipt's bank debit (+) and the fee entry's bank credit (-) against the feed line (+)
  SELECT COALESCE(jsonb_agg(jsonb_build_object('journal_line_id', l.id::text,
                   'allocated_signed_agorot', CASE l.side WHEN 'DEBIT' THEN l.base_amount_agorot ELSE -l.base_amount_agorot END)
                   ORDER BY l.id), '[]'::jsonb)
    INTO v_gl
    FROM ledger.journal_lines l
   WHERE l.tenant_id = c.tenant_id AND l.account_id = m.bank_gl_account_id
     AND l.journal_entry_id IN (v_rcpt_je, m.fee_journal_entry_id);
  SELECT x.reconciliation_id INTO v_ext
    FROM ledger.create_external_reconciliation(c.tenant_id, 'EXTERNAL_BANK', m.bank_gl_account_id, v_date, v_gl,
           jsonb_build_array(jsonb_build_object('bank_feed_tx_id', t.id::text, 'allocated_signed_agorot', t.amount_minor)), NULL) x;

  SELECT k.approved_by INTO v_appr FROM ledger.approval_tokens k WHERE k.tenant_id = c.tenant_id AND k.id = p_approval_token_id;
  UPDATE ledger.ar_payment_matches x
     SET status = 'COMMITTED', internal_reconciliation_id = v_int, external_reconciliation_id = v_ext,
         reviewed_by = v_appr, committed_at = now()
   WHERE x.tenant_id = c.tenant_id AND x.id = m.id;
  SELECT * INTO d FROM ledger.documents x WHERE x.tenant_id = c.tenant_id AND x.id = d.id;
  RETURN jsonb_build_object('match_id', m.id::text, 'status', 'COMMITTED', 'document_id', d.id::text,
                            'document_status', d.status, 'doc_no', d.doc_no, 'receipt_total_agorot', d.total_inc_vat_agorot,
                            'fee_agorot', m.fee_agorot, 'fee_journal_entry_id', m.fee_journal_entry_id::text,
                            'internal_reconciliation_id', v_int::text, 'external_reconciliation_id', v_ext::text,
                            'approval_token_id', p_approval_token_id::text, 'approved_by', v_appr::text);
END;
$$;

-- ---------------------------------------------------------------- reads (SECURITY INVOKER: grants + RLS of the tier role apply)
CREATE FUNCTION ledger.l5_ar_bank_credits_list(p_limit integer DEFAULT 50)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context;
BEGIN
  c := ledger.l5_ctx();
  RETURN COALESCE((
    SELECT jsonb_agg(x ORDER BY x ->> 'value_date', x ->> 'id')
      FROM (SELECT jsonb_build_object('id', t.id::text, 'bank_account_id', t.bank_account_id::text,
                     'value_date', COALESCE(t.value_date, t.booking_date, t.tx_date), 'amount_agorot', t.amount_minor,
                     'entry_reference', t.entry_reference, 'counterparty', t.counterparty_raw, 'description', t.description_raw,
                     'identified_customer_id', t.identified_customer_id::text, 'triage_status', t.triage_status,
                     'match_id', m.id::text, 'match_status', m.status) AS x
              FROM ledger.bank_feed_transactions t
              LEFT JOIN ledger.ar_payment_matches m
                ON m.tenant_id = t.tenant_id AND m.bank_feed_tx_id = t.id AND m.status <> 'SUPERSEDED'
             WHERE t.tenant_id = c.tenant_id AND t.direction = 'INFLOW' AND t.tx_status = 'BOOKED' AND NOT t.quarantined
               AND t.currency_code = 'ILS' AND t.bank_account_id IS NOT NULL
               AND t.triage_status IN ('OPEN','RULE_IDENTIFIED')
               AND (m.id IS NULL OR m.status <> 'COMMITTED')
             ORDER BY COALESCE(t.value_date, t.booking_date, t.tx_date), t.id
             LIMIT LEAST(GREATEST(COALESCE(p_limit, 50), 1), 200)) q), '[]'::jsonb);
END;
$$;

CREATE FUNCTION ledger.l5_ar_open_items(p_customer_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c  ledger.request_context;
  cu ledger.customers;
BEGIN
  c := ledger.l5_ctx();
  SELECT * INTO cu FROM ledger.customers x WHERE x.tenant_id = c.tenant_id AND x.id = p_customer_id;
  IF cu.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: customer %', p_customer_id USING ERRCODE = 'P0002';
  END IF;
  RETURN COALESCE((
    SELECT jsonb_agg(jsonb_build_object('document_id', d.id::text, 'doc_type', d.doc_type::text, 'doc_no', d.doc_no,
                       'doc_date', d.doc_date, 'total_agorot', d.total_inc_vat_agorot, 'open_agorot', o.open_amt,
                       'pending_agorot', COALESCE(p.pend, 0))
                     ORDER BY d.doc_date, d.doc_no)
      FROM ledger.documents d
      JOIN LATERAL (
        SELECT sum(oi.open_signed_agorot)::bigint AS open_amt
          FROM ledger.journal_entries je
          JOIN ledger.v_open_items oi ON oi.tenant_id = je.tenant_id AND oi.journal_entry_id = je.id
         WHERE je.tenant_id = d.tenant_id AND je.source_doc_id = d.id AND je.status = 'POSTED'
           AND oi.account_id = cu.gl_account_id AND oi.open_signed_agorot > 0) o ON o.open_amt > 0
      LEFT JOIN LATERAL (
        SELECT sum((a ->> 'amount_agorot')::bigint)::bigint AS pend
          FROM ledger.ar_payment_matches m, jsonb_array_elements(m.allocations_jsonb) a
         WHERE m.tenant_id = d.tenant_id AND m.status = 'READY_TO_COMMIT' AND a ->> 'document_id' = d.id::text) p ON true
     WHERE d.tenant_id = c.tenant_id AND d.customer_id = cu.id AND d.doc_type IN ('305','310') AND d.status = 'FINALIZED'),
    '[]'::jsonb);
END;
$$;

CREATE FUNCTION ledger.l5_ar_payment_match_get(p_match_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context;
  r jsonb;
BEGIN
  c := ledger.l5_ctx();
  SELECT jsonb_build_object('match_id', m.id::text, 'status', m.status, 'bank_feed_tx_id', m.bank_feed_tx_id::text,
                            'customer_id', m.customer_id::text, 'bank_amount_agorot', m.bank_amount_agorot,
                            'receipt_amount_agorot', m.receipt_amount_agorot, 'fee_agorot', m.fee_agorot,
                            'allocations', m.allocations_jsonb, 'mismatches', m.mismatches_jsonb, 'evidence', m.evidence_jsonb,
                            'document_id', m.proposed_document_id::text, 'fee_journal_entry_id', m.fee_journal_entry_id::text,
                            'internal_reconciliation_id', m.internal_reconciliation_id::text,
                            'external_reconciliation_id', m.external_reconciliation_id::text,
                            'created_at', m.created_at, 'committed_at', m.committed_at)
    INTO r
    FROM ledger.ar_payment_matches m WHERE m.tenant_id = c.tenant_id AND m.id = p_match_id;
  IF r IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: payment match %', p_match_id USING ERRCODE = 'P0002';
  END IF;
  RETURN r;
END;
$$;

-- ---------------------------------------------------------------- ownership + ACLs
DO $$
DECLARE
  f text;
BEGIN
  FOREACH f IN ARRAY ARRAY[
    'ledger._l5_ar_norm(text)',
    'ledger._l5_ar_receipt_bank_gl(uuid,text,date)',
    'ledger._l5_ar_draft_fee_entry(uuid)',
    'ledger._l5_ar_payment_payload(uuid,uuid)',
    'ledger.l5_ar_payment_match(uuid,uuid,jsonb)',
    'ledger.preview_ar_payment_match(uuid)',
    'ledger.commit_ar_payment_match(uuid,uuid,uuid,bigint)',
    'ledger.l5_ar_bank_credits_list(integer)', 'ledger.l5_ar_open_items(uuid)', 'ledger.l5_ar_payment_match_get(uuid)'
  ] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END
$$;
GRANT EXECUTE ON FUNCTION ledger._l5_ar_norm(text),
                          ledger._l5_ar_receipt_bank_gl(uuid,text,date),
                          ledger._l5_ar_draft_fee_entry(uuid),
                          ledger.l5_ar_payment_match(uuid,uuid,jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;
GRANT EXECUTE ON FUNCTION ledger.commit_ar_payment_match(uuid,uuid,uuid,bigint) TO il_erp_tier3_post;
GRANT EXECUTE ON FUNCTION ledger.l5_ar_bank_credits_list(integer), ledger.l5_ar_open_items(uuid),
                          ledger.l5_ar_payment_match_get(uuid)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;
GRANT EXECUTE ON FUNCTION ledger.preview_ar_payment_match(uuid) TO il_erp_preview;
