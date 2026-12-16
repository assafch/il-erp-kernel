-- ============================================================================
-- 0024 — Ring 3: Masav customer collections (debit runs) + Masav return import
-- ============================================================================
-- Ring 3 weakness (f): Masav debit returns were never matched, and credit returns
-- only flipped item_status (no reversal JE, no WHT reversal, 700 stayed closed).
--
--   activate_masav_mandate          PENDING_BANK -> ACTIVE by a second user (maker-checker)
--   submit_masav_debit_run          DRAFT -> SUBMITTED, totals + Masav serial server-side
--   approve_masav_debit_run         APPROVE_MASAV_DEBIT_RUN token, mandate/snapshot/day/limit checks, payload hash
--   dispatch_masav_debit_run        live re-hash; JE DR MASAV_DEBIT_CLEARING / CR customer AR
--   settle_masav_debit_run          INFLOW bank line claimed; JE DR bank / CR clearing
--   reject_masav_debit_item         return before settlement: DR AR / CR clearing;
--                                   after settlement: OUTFLOW line claimed, DR AR / CR bank;
--                                   return code 03 suspends the mandate
--   ingest_masav_return_file        SAME signature as 0016; credit returns go through
--                                   _r3_reject_payment_item, debit returns through the debit reject
--
-- Lock order (00-skeleton-design.md): _r3_prelock (1-5) -> payment_runs / items / mandates / debit runs (24)
--   -> documents (26) -> form102 (29) -> feed tx + claims (35) -> recons (38) -> tokens (50) -> JEs (51..54).
-- Debit runs post no 400 receipt document (Ring 2 document engine): the AR credit is a treasury JE.
-- ============================================================================

-- §0. Masav reference field (pos 75-94) normaliser, mirrors formatRef20() in
--     src/compliance/masav-and-bank-validator.ts: alphanumerics only, first 20,
--     'EE...' secondary id kept as is, digits left-padded to 20, anything else
--     is not representable in a Masav file (NULL). File builders refuse NULL;
--     return-file matching compares normalised values on both sides.
CREATE FUNCTION ledger.masav_ref20(p_ref TEXT)
RETURNS TEXT
LANGUAGE plpgsql IMMUTABLE
SET search_path = pg_catalog
AS $$
DECLARE
  v_c TEXT;
BEGIN
  IF p_ref IS NULL THEN
    RETURN NULL;
  END IF;
  v_c := left(upper(regexp_replace(p_ref, '[^A-Za-z0-9]', '', 'g')), 20);
  IF v_c ~ '^EE.' THEN
    RETURN v_c;
  ELSIF v_c ~ '^[0-9]+$' THEN
    RETURN lpad(v_c, 20, '0');
  END IF;
  RETURN NULL;
END;
$$;
ALTER FUNCTION ledger.masav_ref20(TEXT) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.masav_ref20(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.masav_ref20(TEXT)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_treasury_worker, il_erp_guard;

-- §1. claims may now name a debit run / debit item as their owner -------------------
ALTER TABLE ledger.bank_feed_tx_claims ADD COLUMN masav_debit_run_id UUID;
ALTER TABLE ledger.bank_feed_tx_claims ADD COLUMN masav_debit_run_item_id UUID;
ALTER TABLE ledger.bank_feed_tx_claims
  ADD CONSTRAINT fk_claim_debit_run FOREIGN KEY (tenant_id, masav_debit_run_id)
      REFERENCES ledger.masav_debit_runs(tenant_id, id) ON DELETE RESTRICT,
  ADD CONSTRAINT fk_claim_debit_item FOREIGN KEY (tenant_id, masav_debit_run_item_id)
      REFERENCES ledger.masav_debit_run_items(tenant_id, id) ON DELETE RESTRICT;
ALTER TABLE ledger.bank_feed_tx_claims DROP CONSTRAINT bank_feed_tx_claims_claim_kind_check;
ALTER TABLE ledger.bank_feed_tx_claims ADD CONSTRAINT bank_feed_tx_claims_claim_kind_check
  CHECK (claim_kind IN ('PAYMENT_RUN_SETTLEMENT','PAYMENT_ITEM_SETTLEMENT','PAYMENT_ITEM_RETURN',
                        'CARD_CYCLE','ACQUIRER_BATCH','TREASURY_SRC','TREASURY_DST','STATUTORY_PAYMENT',
                        'CHECK_MATURITY','CHECK_BOUNCE','BANK_FEE','MANUAL_GL',
                        'MASAV_DEBIT_RUN_SETTLEMENT','MASAV_DEBIT_ITEM_RETURN'));
ALTER TABLE ledger.bank_feed_tx_claims DROP CONSTRAINT ck_claim_single_owner;
ALTER TABLE ledger.bank_feed_tx_claims ADD CONSTRAINT ck_claim_single_owner
  CHECK (num_nonnulls(payment_run_id, payment_run_item_id, card_billing_cycle_id, acquirer_batch_id, treasury_transfer_id,
                      statutory_payment_id, check_id, journal_entry_id, masav_debit_run_id, masav_debit_run_item_id) = 1);
ALTER TABLE ledger.bank_feed_tx_claims DROP CONSTRAINT ck_claim_kind_owner;
ALTER TABLE ledger.bank_feed_tx_claims ADD CONSTRAINT ck_claim_kind_owner CHECK (
     (claim_kind = 'PAYMENT_RUN_SETTLEMENT' AND payment_run_id IS NOT NULL)
  OR (claim_kind IN ('PAYMENT_ITEM_SETTLEMENT','PAYMENT_ITEM_RETURN') AND payment_run_item_id IS NOT NULL)
  OR (claim_kind = 'CARD_CYCLE' AND card_billing_cycle_id IS NOT NULL)
  OR (claim_kind = 'ACQUIRER_BATCH' AND acquirer_batch_id IS NOT NULL)
  OR (claim_kind IN ('TREASURY_SRC','TREASURY_DST') AND treasury_transfer_id IS NOT NULL)
  OR (claim_kind = 'STATUTORY_PAYMENT' AND statutory_payment_id IS NOT NULL)
  OR (claim_kind IN ('CHECK_MATURITY','CHECK_BOUNCE') AND check_id IS NOT NULL)
  OR (claim_kind IN ('BANK_FEE','MANUAL_GL') AND journal_entry_id IS NOT NULL)
  OR (claim_kind = 'MASAV_DEBIT_RUN_SETTLEMENT' AND masav_debit_run_id IS NOT NULL)
  OR (claim_kind = 'MASAV_DEBIT_ITEM_RETURN' AND masav_debit_run_item_id IS NOT NULL));
DROP INDEX ledger.uq_claim_owner;
CREATE UNIQUE INDEX uq_claim_owner ON ledger.bank_feed_tx_claims (tenant_id, bank_feed_tx_id, claim_kind,
  payment_run_id, payment_run_item_id, card_billing_cycle_id, acquirer_batch_id, treasury_transfer_id,
  statutory_payment_id, check_id, journal_entry_id, masav_debit_run_id, masav_debit_run_item_id)
  NULLS NOT DISTINCT WHERE status = 'ACTIVE';

CREATE OR REPLACE FUNCTION ledger.tg_r3_claims_gate()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'R3_CLAIM_APPEND_ONLY: release a claim instead' USING ERRCODE = '42501';
  END IF;
  IF current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'R3_CLAIM_SERVER_SIDE: claims are written by the settling business function (caller=%)', current_user
      USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'UPDATE' AND (
       OLD.status <> 'ACTIVE' OR NEW.status <> 'RELEASED'
    OR (NEW.bank_feed_tx_id, NEW.claim_kind, NEW.payment_run_id, NEW.payment_run_item_id, NEW.card_billing_cycle_id,
        NEW.acquirer_batch_id, NEW.treasury_transfer_id, NEW.statutory_payment_id, NEW.check_id, NEW.journal_entry_id,
        NEW.masav_debit_run_id, NEW.masav_debit_run_item_id, NEW.claimed_signed_minor, NEW.claimed_signed_base_agorot)
       IS DISTINCT FROM
       (OLD.bank_feed_tx_id, OLD.claim_kind, OLD.payment_run_id, OLD.payment_run_item_id, OLD.card_billing_cycle_id,
        OLD.acquirer_batch_id, OLD.treasury_transfer_id, OLD.statutory_payment_id, OLD.check_id, OLD.journal_entry_id,
        OLD.masav_debit_run_id, OLD.masav_debit_run_item_id, OLD.claimed_signed_minor, OLD.claimed_signed_base_agorot)) THEN
    RAISE EXCEPTION 'R3_CLAIM_IMMUTABLE: a claim only moves ACTIVE -> RELEASED' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION ledger.tg_r3_claims_validate()
RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_tx      RECORD;
  v_other   RECORD;
  v_run     UUID;
  v_sum     BIGINT;
BEGIN
  IF TG_OP = 'UPDATE' THEN
    RETURN NEW;  -- release only (gate); the ceiling can only shrink
  END IF;
  SELECT t.* INTO v_tx FROM ledger.bank_feed_transactions t
   WHERE t.tenant_id = NEW.tenant_id AND t.id = NEW.bank_feed_tx_id FOR UPDATE;
  IF v_tx.tx_status <> 'BOOKED' OR v_tx.quarantined OR v_tx.overlap_status NOT IN ('UNIQUE_OK','CONFIRMED_DISTINCT') THEN
    RAISE EXCEPTION 'R3_CLAIM_LINE_NOT_CLEAN: feed line % is % / %', NEW.bank_feed_tx_id, v_tx.tx_status, v_tx.overlap_status
      USING ERRCODE = '23514';
  END IF;
  IF sign(NEW.claimed_signed_minor) <> sign(v_tx.signed_amount_minor) THEN
    RAISE EXCEPTION 'R3_CLAIM_SIGN: claim sign differs from the feed line' USING ERRCODE = '23514';
  END IF;
  -- one owner per line. Kinds that may share one line among several owners of the SAME kind:
  -- many checks in one deposit, several cards in one bank charge, several items of ONE payment run,
  -- several returned debits of ONE debit run.
  FOR v_other IN SELECT c.* FROM ledger.bank_feed_tx_claims c
                  WHERE c.tenant_id = NEW.tenant_id AND c.bank_feed_tx_id = NEW.bank_feed_tx_id AND c.status = 'ACTIVE'
  LOOP
    IF v_other.claim_kind <> NEW.claim_kind
       OR NEW.claim_kind NOT IN ('CHECK_MATURITY','CHECK_BOUNCE','CARD_CYCLE','PAYMENT_ITEM_SETTLEMENT','PAYMENT_ITEM_RETURN',
                                 'MASAV_DEBIT_ITEM_RETURN') THEN
      RAISE EXCEPTION 'R3_CLAIM_OWNER_CONFLICT: feed line % is already claimed by % (%)', NEW.bank_feed_tx_id, v_other.claim_kind,
        COALESCE(v_other.payment_run_id, v_other.payment_run_item_id, v_other.card_billing_cycle_id, v_other.acquirer_batch_id,
                 v_other.treasury_transfer_id, v_other.statutory_payment_id, v_other.check_id, v_other.journal_entry_id,
                 v_other.masav_debit_run_id, v_other.masav_debit_run_item_id)
        USING ERRCODE = '23505';
    END IF;
    IF NEW.claim_kind IN ('PAYMENT_ITEM_SETTLEMENT','PAYMENT_ITEM_RETURN') THEN
      SELECT i.payment_run_id INTO v_run FROM ledger.payment_run_items i
       WHERE i.tenant_id = NEW.tenant_id AND i.id = v_other.payment_run_item_id;
      IF v_run IS DISTINCT FROM (SELECT i.payment_run_id FROM ledger.payment_run_items i
                                  WHERE i.tenant_id = NEW.tenant_id AND i.id = NEW.payment_run_item_id) THEN
        RAISE EXCEPTION 'R3_CLAIM_OWNER_CONFLICT: feed line % already settles items of another payment run', NEW.bank_feed_tx_id
          USING ERRCODE = '23505';
      END IF;
    END IF;
    IF NEW.claim_kind = 'MASAV_DEBIT_ITEM_RETURN' THEN
      SELECT i.masav_debit_run_id INTO v_run FROM ledger.masav_debit_run_items i
       WHERE i.tenant_id = NEW.tenant_id AND i.id = v_other.masav_debit_run_item_id;
      IF v_run IS DISTINCT FROM (SELECT i.masav_debit_run_id FROM ledger.masav_debit_run_items i
                                  WHERE i.tenant_id = NEW.tenant_id AND i.id = NEW.masav_debit_run_item_id) THEN
        RAISE EXCEPTION 'R3_CLAIM_OWNER_CONFLICT: feed line % already returns debits of another debit run', NEW.bank_feed_tx_id
          USING ERRCODE = '23505';
      END IF;
    END IF;
  END LOOP;
  SELECT COALESCE(sum(claimed_signed_minor), 0) INTO v_sum FROM ledger.bank_feed_tx_claims
   WHERE tenant_id = NEW.tenant_id AND bank_feed_tx_id = NEW.bank_feed_tx_id AND status = 'ACTIVE';
  IF abs(v_sum + NEW.claimed_signed_minor) > v_tx.amount_minor THEN
    RAISE EXCEPTION 'R3_CLAIM_OVER_ALLOCATION: feed line % amount %, claimed %, requested %',
      NEW.bank_feed_tx_id, v_tx.amount_minor, v_sum, NEW.claimed_signed_minor USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;

-- §2. mandates: clients file them PENDING_BANK; a second user activates ---------------
CREATE FUNCTION ledger.tg_r3_mandate_gate()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF current_user = 'il_erp_guard' THEN
    RETURN NEW;
  END IF;
  IF TG_OP = 'INSERT' THEN
    IF NEW.status <> 'PENDING_BANK' OR num_nonnulls(NEW.approved_by, NEW.approved_at, NEW.revoked_at) > 0 THEN
      RAISE EXCEPTION 'R3_MANDATE_SERVER_SIDE: a mandate is filed PENDING_BANK; activate_masav_mandate() activates it'
        USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  IF (NEW.customer_id, NEW.mandate_ref, NEW.bank_code, NEW.bank_branch, NEW.bank_account, NEW.account_holder_id,
      NEW.max_single_debit_agorot, NEW.valid_from, NEW.valid_to, NEW.approved_by, NEW.approved_at, NEW.created_by)
     IS DISTINCT FROM
     (OLD.customer_id, OLD.mandate_ref, OLD.bank_code, OLD.bank_branch, OLD.bank_account, OLD.account_holder_id,
      OLD.max_single_debit_agorot, OLD.valid_from, OLD.valid_to, OLD.approved_by, OLD.approved_at, OLD.created_by)
     AND OLD.status <> 'PENDING_BANK' THEN
    RAISE EXCEPTION 'R3_MANDATE_FROZEN: mandate % is %; file a new mandate instead', OLD.mandate_ref, OLD.status
      USING ERRCODE = '42501';
  END IF;
  -- maker-checker: only the filer edits a pending mandate, so the activating user never controls its bank data alone
  IF (NEW.customer_id, NEW.bank_code, NEW.bank_branch, NEW.bank_account, NEW.account_holder_id, NEW.max_single_debit_agorot,
      NEW.valid_from, NEW.valid_to)
     IS DISTINCT FROM
     (OLD.customer_id, OLD.bank_code, OLD.bank_branch, OLD.bank_account, OLD.account_holder_id, OLD.max_single_debit_agorot,
      OLD.valid_from, OLD.valid_to)
     AND ledger._r3_actor(NEW.tenant_id) IS DISTINCT FROM OLD.created_by THEN
    RAISE EXCEPTION 'R3_MANDATE_NOT_FILER: only the user who filed mandate % may edit it before activation', OLD.mandate_ref
      USING ERRCODE = '42501';
  END IF;
  IF NEW.approved_by IS DISTINCT FROM OLD.approved_by OR NEW.approved_at IS DISTINCT FROM OLD.approved_at THEN
    RAISE EXCEPTION 'R3_MANDATE_SERVER_SIDE: approval fields are set by activate_masav_mandate()' USING ERRCODE = '42501';
  END IF;
  IF NEW.status IS DISTINCT FROM OLD.status THEN
    IF NEW.status <> 'REVOKED' OR OLD.status = 'REVOKED' THEN
      RAISE EXCEPTION 'R3_MANDATE_SERVER_SIDE: a client may only revoke a mandate (% -> %)', OLD.status, NEW.status
        USING ERRCODE = '42501';
    END IF;
    NEW.revoked_at := now();
  ELSIF NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
    RAISE EXCEPTION 'R3_MANDATE_SERVER_SIDE: revoked_at is stamped by the kernel' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r3_mandate_gate
  BEFORE INSERT OR UPDATE ON ledger.customer_masav_mandates
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_mandate_gate();
ALTER TABLE ledger.customer_masav_mandates ENABLE ALWAYS TRIGGER trg_r3_mandate_gate;

CREATE FUNCTION ledger.activate_masav_mandate(p_tenant_id UUID, p_mandate_id UUID)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  v_m     ledger.customer_masav_mandates%ROWTYPE;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  PERFORM 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = v_actor FOR SHARE;                -- 2
  SELECT * INTO v_m FROM ledger.customer_masav_mandates WHERE tenant_id = p_tenant_id AND id = p_mandate_id FOR UPDATE;  -- 24
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R3_MANDATE_NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;
  IF v_m.status <> 'PENDING_BANK' THEN
    RAISE EXCEPTION 'R3_MANDATE_NOT_PENDING: mandate % is %', v_m.mandate_ref, v_m.status USING ERRCODE = '55000';
  END IF;
  IF v_m.created_by = v_actor THEN
    RAISE EXCEPTION 'R3_SELF_APPROVAL: the user who filed mandate % cannot activate it', v_m.mandate_ref USING ERRCODE = '42501';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = v_actor
                   AND is_active AND NOT is_system AND role IN ('OWNER','BOOKKEEPER')) THEN
    RAISE EXCEPTION 'R3_APPROVER_INVALID: only an active OWNER/BOOKKEEPER activates a mandate' USING ERRCODE = '42501';
  END IF;
  UPDATE ledger.customer_masav_mandates SET status = 'ACTIVE', approved_by = v_actor, approved_at = now()
   WHERE tenant_id = p_tenant_id AND id = p_mandate_id;
END;
$$;

-- §3. debit runs ---------------------------------------------------------------------
-- run_no is a server counter at INSERT (gap-free per tenant), never the client's number
CREATE FUNCTION ledger.tg_r3_debit_run_no()
RETURNS TRIGGER
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_no BIGINT;
BEGIN
  UPDATE ledger.sequence_counters SET last_value = last_value + 1
   WHERE tenant_id = NEW.tenant_id AND scope_key = 'MASAV_DEBIT_RUN' RETURNING last_value INTO v_no;
  IF v_no IS NULL THEN
    INSERT INTO ledger.sequence_counters (tenant_id, scope_key, last_value) VALUES (NEW.tenant_id, 'MASAV_DEBIT_RUN', 1)
    ON CONFLICT (tenant_id, scope_key) DO UPDATE SET last_value = ledger.sequence_counters.last_value + 1
    RETURNING last_value INTO v_no;
  END IF;
  NEW.run_no := v_no;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r3_debit_run_no
  BEFORE INSERT ON ledger.masav_debit_runs
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_debit_run_no();
ALTER TABLE ledger.masav_debit_runs ENABLE ALWAYS TRIGGER trg_r3_debit_run_no;

-- APPROVE_MASAV_DEBIT_RUN joins the Ring 3 approver-only mint list (0015 §A2)
CREATE OR REPLACE FUNCTION ledger.tg_r3_token_mint_by_approver()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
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
  RETURN NEW;  -- field immutability after INSERT is Ring 1 tg_approval_tokens_guard
END;
$$;
-- canonical payload: header + items; p_live = mandate bank data instead of the item snapshot
CREATE FUNCTION ledger._r3_debit_payload_sha256(p_tenant_id UUID, p_run_id UUID, p_live BOOLEAN)
RETURNS BYTEA
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  RETURN (SELECT digest(convert_to(
            concat_ws('|', r.bank_account_id, r.debit_value_date, r.masav_institution_code, r.masav_sender_code, r.masav_serial_no)
            || E'\n' ||
            COALESCE((SELECT string_agg(concat_ws('|', i.id, i.customer_id, i.mandate_id, i.debit_agorot, i.payee_reference_20,
                        CASE WHEN p_live THEN m.bank_code    ELSE i.snapshot_bank_code    END,
                        CASE WHEN p_live THEN m.bank_branch  ELSE i.snapshot_bank_branch  END,
                        CASE WHEN p_live THEN m.bank_account ELSE i.snapshot_bank_account END), E'\n' ORDER BY i.item_seq)
                        FROM ledger.masav_debit_run_items i
                        JOIN ledger.customer_masav_mandates m ON m.tenant_id = i.tenant_id AND m.id = i.mandate_id
                       WHERE i.tenant_id = r.tenant_id AND i.masav_debit_run_id = r.id), ''), 'UTF8'), 'sha256')
            FROM ledger.masav_debit_runs r WHERE r.tenant_id = p_tenant_id AND r.id = p_run_id);
END;
$$;

-- every item must still be collectable on the value date (mandate, limit, bank data, 9-digit field)
CREATE FUNCTION ledger._r3_debit_items_check(p_tenant_id UUID, p_run_id UUID)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_r RECORD;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  FOR v_r IN SELECT i.item_seq, i.debit_agorot, i.snapshot_bank_code, i.snapshot_bank_branch, i.snapshot_bank_account,
                    i.payee_reference_20, m.mandate_ref, m.status, m.valid_from, m.valid_to, m.max_single_debit_agorot,
                    m.bank_code, m.bank_branch, m.bank_account, r.debit_value_date
               FROM ledger.masav_debit_run_items i
               JOIN ledger.masav_debit_runs r ON r.tenant_id = i.tenant_id AND r.id = i.masav_debit_run_id
               JOIN ledger.customer_masav_mandates m ON m.tenant_id = i.tenant_id AND m.id = i.mandate_id
              WHERE i.tenant_id = p_tenant_id AND i.masav_debit_run_id = p_run_id AND i.item_status <> 'BANK_REJECTED'
              ORDER BY i.item_seq
  LOOP
    IF v_r.status <> 'ACTIVE' THEN
      RAISE EXCEPTION 'R3_MANDATE_NOT_ACTIVE: item % mandate % is %', v_r.item_seq, v_r.mandate_ref, v_r.status USING ERRCODE = '55000';
    END IF;
    IF v_r.debit_value_date < v_r.valid_from OR (v_r.valid_to IS NOT NULL AND v_r.debit_value_date > v_r.valid_to) THEN
      RAISE EXCEPTION 'R3_MANDATE_OUT_OF_RANGE: item % mandate % is not valid on %', v_r.item_seq, v_r.mandate_ref, v_r.debit_value_date
        USING ERRCODE = '55000';
    END IF;
    IF v_r.max_single_debit_agorot IS NOT NULL AND v_r.debit_agorot > v_r.max_single_debit_agorot THEN
      RAISE EXCEPTION 'R3_MANDATE_LIMIT_EXCEEDED: item % debits %, mandate % allows %', v_r.item_seq, v_r.debit_agorot,
        v_r.mandate_ref, v_r.max_single_debit_agorot USING ERRCODE = '23514';
    END IF;
    IF (v_r.snapshot_bank_code, v_r.snapshot_bank_branch, v_r.snapshot_bank_account) IS DISTINCT FROM
       (v_r.bank_code, v_r.bank_branch, v_r.bank_account) THEN
      RAISE EXCEPTION 'R3_DEBIT_SNAPSHOT_STALE: item % bank details differ from mandate %', v_r.item_seq, v_r.mandate_ref
        USING ERRCODE = '40001';
    END IF;
    IF v_r.snapshot_bank_account !~ '^[0-9]{1,9}$' OR v_r.snapshot_bank_code !~ '^[0-9]{1,2}$' OR v_r.snapshot_bank_branch !~ '^[0-9]{1,3}$' THEN
      RAISE EXCEPTION 'R3_MASAV_ACCOUNT_TOO_LONG: item % account does not fit the 9-digit Masav field (never truncated)', v_r.item_seq
        USING ERRCODE = '23514';
    END IF;
    IF ledger.masav_ref20(v_r.payee_reference_20) IS NULL THEN
      RAISE EXCEPTION 'R3_MASAV_REFERENCE_INVALID: item % reference % is neither numeric nor an EE secondary id', v_r.item_seq,
        COALESCE(v_r.payee_reference_20, 'NULL') USING ERRCODE = '23514';
    END IF;
  END LOOP;
END;
$$;

CREATE FUNCTION ledger.submit_masav_debit_run(p_tenant_id UUID, p_run_id UUID)
RETURNS SMALLINT
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor  UUID;
  v_run    ledger.masav_debit_runs%ROWTYPE;
  v_n      INTEGER;
  v_sum    BIGINT;
  v_serial SMALLINT;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_run FROM ledger.masav_debit_runs WHERE tenant_id = p_tenant_id AND id = p_run_id FOR UPDATE;  -- 24
  IF NOT FOUND OR v_run.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'R3_DEBIT_RUN_NOT_DRAFT: debit run is %', COALESCE(v_run.status, 'missing') USING ERRCODE = '55000';
  END IF;
  PERFORM 1 FROM ledger.masav_debit_run_items WHERE tenant_id = p_tenant_id AND masav_debit_run_id = p_run_id ORDER BY id FOR UPDATE;
  SELECT count(*), COALESCE(sum(debit_agorot), 0) INTO v_n, v_sum
    FROM ledger.masav_debit_run_items WHERE tenant_id = p_tenant_id AND masav_debit_run_id = p_run_id;
  IF v_n = 0 THEN
    RAISE EXCEPTION 'R3_DEBIT_RUN_EMPTY' USING ERRCODE = '22023';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger.business_calendar WHERE day = v_run.debit_value_date AND is_bank_business_day) THEN
    RAISE EXCEPTION 'R3_MASAV_VALUE_DATE_NOT_BUSINESS_DAY: % is not a bank business day', v_run.debit_value_date USING ERRCODE = '23514';
  END IF;
  -- the Masav serial is server-side: per institution and value date, never the client's number
  PERFORM pg_advisory_xact_lock(hashtextextended('r3_masav_debit_serial:' || p_tenant_id::text || ':' || v_run.masav_institution_code
                                                 || ':' || v_run.debit_value_date::text, 0));
  SELECT COALESCE(max(masav_serial_no), 0) + 1 INTO v_serial FROM ledger.masav_debit_runs
   WHERE tenant_id = p_tenant_id AND masav_institution_code = v_run.masav_institution_code
     AND debit_value_date = v_run.debit_value_date AND status NOT IN ('DRAFT','CANCELLED');
  UPDATE ledger.masav_debit_runs SET status = 'SUBMITTED', item_count = v_n, total_debit_agorot = v_sum,
         masav_serial_no = v_serial, revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_run_id;
  RETURN v_serial;
END;
$$;

CREATE FUNCTION ledger.approve_masav_debit_run(p_tenant_id UUID, p_run_id UUID, p_token_id UUID)
RETURNS BYTEA
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor    UUID;
  v_run      ledger.masav_debit_runs%ROWTYPE;
  v_approver UUID;
  v_n        INTEGER;
  v_sum      BIGINT;
  v_sha      BYTEA;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  PERFORM 1 FROM ledger.customer_masav_mandates m                                                     -- 24 mandates
   WHERE m.tenant_id = p_tenant_id
     AND m.id IN (SELECT i.mandate_id FROM ledger.masav_debit_run_items i WHERE i.tenant_id = p_tenant_id AND i.masav_debit_run_id = p_run_id)
   ORDER BY m.id FOR SHARE;
  SELECT * INTO v_run FROM ledger.masav_debit_runs WHERE tenant_id = p_tenant_id AND id = p_run_id FOR UPDATE;  -- 24 runs
  IF NOT FOUND OR v_run.status <> 'SUBMITTED' THEN
    RAISE EXCEPTION 'R3_DEBIT_RUN_NOT_SUBMITTED: debit run is %', COALESCE(v_run.status, 'missing') USING ERRCODE = '55000';
  END IF;
  PERFORM 1 FROM ledger.masav_debit_run_items WHERE tenant_id = p_tenant_id AND masav_debit_run_id = p_run_id ORDER BY id FOR UPDATE;
  SELECT count(*), COALESCE(sum(debit_agorot), 0) INTO v_n, v_sum
    FROM ledger.masav_debit_run_items WHERE tenant_id = p_tenant_id AND masav_debit_run_id = p_run_id;
  IF v_n <> v_run.item_count OR v_sum <> v_run.total_debit_agorot THEN
    RAISE EXCEPTION 'R3_MASAV_CONTROL_MISMATCH: run says %/%, items are %/%', v_run.item_count, v_run.total_debit_agorot, v_n, v_sum
      USING ERRCODE = '23514';
  END IF;
  PERFORM ledger._r3_debit_items_check(p_tenant_id, p_run_id);
  -- maker-checker: the approver differs from the user who built the run
  v_approver := ledger._r3_consume_token(p_tenant_id, p_token_id, 'APPROVE_MASAV_DEBIT_RUN', p_run_id, v_run.created_by);  -- 50
  v_sha := ledger._r3_debit_payload_sha256(p_tenant_id, p_run_id, false);
  UPDATE ledger.masav_debit_runs
     SET status = 'APPROVED', approved_by = v_approver, approved_at = now(), approval_token_id = p_token_id,
         approved_payload_sha256 = v_sha, revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_run_id;
  RETURN v_sha;
END;
$$;

CREATE FUNCTION ledger.dispatch_masav_debit_run(p_tenant_id UUID, p_run_id UUID, p_file_sha256 BYTEA, p_storage_uri TEXT)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  v_run   ledger.masav_debit_runs%ROWTYPE;
  v_clear UUID;
  v_lines JSONB;
  v_je    UUID;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_run FROM ledger.masav_debit_runs WHERE tenant_id = p_tenant_id AND id = p_run_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R3_DEBIT_RUN_NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;
  IF p_file_sha256 IS NULL OR octet_length(p_file_sha256) <> 32 OR p_storage_uri IS NULL OR btrim(p_storage_uri) = '' THEN
    RAISE EXCEPTION 'R3_DEBIT_RUN_NO_FILE: a debit run is dispatched only with its generated file' USING ERRCODE = '55000';
  END IF;
  v_clear := ledger._r3_role_account(p_tenant_id, 'MASAV_DEBIT_CLEARING');
  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[v_run.debit_value_date],
    v_clear || ARRAY(SELECT c.gl_account_id FROM ledger.masav_debit_run_items i
                       JOIN ledger.customers c ON c.tenant_id = i.tenant_id AND c.id = i.customer_id
                      WHERE i.tenant_id = p_tenant_id AND i.masav_debit_run_id = p_run_id));
  PERFORM 1 FROM ledger.customer_masav_mandates m                                                     -- 24 mandates
   WHERE m.tenant_id = p_tenant_id
     AND m.id IN (SELECT i.mandate_id FROM ledger.masav_debit_run_items i WHERE i.tenant_id = p_tenant_id AND i.masav_debit_run_id = p_run_id)
   ORDER BY m.id FOR SHARE;
  SELECT * INTO v_run FROM ledger.masav_debit_runs WHERE tenant_id = p_tenant_id AND id = p_run_id FOR UPDATE;  -- 24 runs
  IF v_run.status <> 'APPROVED' THEN
    RAISE EXCEPTION 'R3_DEBIT_RUN_NOT_APPROVED: debit run is %', v_run.status USING ERRCODE = '55000';
  END IF;
  PERFORM 1 FROM ledger.masav_debit_run_items WHERE tenant_id = p_tenant_id AND masav_debit_run_id = p_run_id ORDER BY id FOR UPDATE;
  IF ledger._r3_debit_payload_sha256(p_tenant_id, p_run_id, false) <> v_run.approved_payload_sha256 THEN
    RAISE EXCEPTION 'R3_DEBIT_RUN_TAMPERED: the run differs from what was approved' USING ERRCODE = '40001';
  END IF;
  PERFORM ledger._r3_debit_items_check(p_tenant_id, p_run_id);   -- mandate revoked / bank changed since approval
  IF ledger._r3_debit_payload_sha256(p_tenant_id, p_run_id, true) <> v_run.approved_payload_sha256 THEN
    RAISE EXCEPTION 'R3_DEBIT_SNAPSHOT_STALE: a mandate changed after approval' USING ERRCODE = '40001';
  END IF;
  SELECT jsonb_build_array(jsonb_build_object('account_id', v_clear, 'side', 'DEBIT', 'amount', v_run.total_debit_agorot,
                                              'memo', 'Masav debit clearing'))
         || COALESCE(jsonb_agg(jsonb_build_object('account_id', x.acct, 'side', 'CREDIT', 'amount', x.amt, 'memo', 'Masav debit') ORDER BY x.acct), '[]')
    INTO v_lines
    FROM (SELECT c.gl_account_id acct, sum(i.debit_agorot) amt
            FROM ledger.masav_debit_run_items i JOIN ledger.customers c ON c.tenant_id = i.tenant_id AND c.id = i.customer_id
           WHERE i.tenant_id = p_tenant_id AND i.masav_debit_run_id = p_run_id GROUP BY c.gl_account_id) x;
  v_je := ledger._r3_post_je(p_tenant_id, v_actor, 'MASAV_SETTLEMENT', v_run.debit_value_date,
            'Masav debit run ' || v_run.run_no || ' sent', 'TREASURY:MASAV_DEBIT', 'DEBITRUN:' || p_run_id, v_lines, NULL);
  UPDATE ledger.masav_debit_run_items SET item_status = 'DISPATCHED'
   WHERE tenant_id = p_tenant_id AND masav_debit_run_id = p_run_id AND item_status = 'INCLUDED';
  UPDATE ledger.masav_debit_runs
     SET status = 'DISPATCHED', dispatched_at = now(), file_sha256 = p_file_sha256, storage_uri = p_storage_uri, revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_run_id;
  RETURN v_je;
END;
$$;

CREATE FUNCTION ledger.settle_masav_debit_run(p_tenant_id UUID, p_run_id UUID, p_feed_tx_id UUID)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  v_run   ledger.masav_debit_runs%ROWTYPE;
  v_tx    RECORD;
  v_bank  UUID;
  v_clear UUID;
  v_total BIGINT;
  v_date  DATE;
  v_je    UUID;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_run FROM ledger.masav_debit_runs WHERE tenant_id = p_tenant_id AND id = p_run_id;
  SELECT * INTO v_tx FROM ledger.bank_feed_transactions WHERE tenant_id = p_tenant_id AND id = p_feed_tx_id;
  IF v_run.id IS NULL OR v_tx.id IS NULL THEN
    RAISE EXCEPTION 'R3_SETTLE_NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;
  v_date := COALESCE(v_tx.booking_date, v_tx.tx_date);
  SELECT gl_account_id INTO v_bank FROM ledger.bank_accounts WHERE tenant_id = p_tenant_id AND id = v_run.bank_account_id;
  v_clear := ledger._r3_role_account(p_tenant_id, 'MASAV_DEBIT_CLEARING');
  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[v_date], ARRAY[v_bank, v_clear]);
  SELECT * INTO v_run FROM ledger.masav_debit_runs WHERE tenant_id = p_tenant_id AND id = p_run_id FOR UPDATE;  -- 24
  IF v_run.status <> 'DISPATCHED' THEN
    RAISE EXCEPTION 'R3_DEBIT_RUN_NOT_DISPATCHED: debit run % is %', v_run.run_no, v_run.status USING ERRCODE = '55000';
  END IF;
  PERFORM 1 FROM ledger.masav_debit_run_items WHERE tenant_id = p_tenant_id AND masav_debit_run_id = p_run_id ORDER BY id FOR UPDATE;
  SELECT COALESCE(sum(debit_agorot), 0) INTO v_total FROM ledger.masav_debit_run_items
   WHERE tenant_id = p_tenant_id AND masav_debit_run_id = p_run_id AND item_status = 'DISPATCHED';
  IF v_total = 0 THEN
    RAISE EXCEPTION 'R3_DEBIT_RUN_NOTHING_TO_SETTLE: every debit of run % was returned', v_run.run_no USING ERRCODE = '55000';
  END IF;
  IF v_tx.bank_account_id IS DISTINCT FROM v_run.bank_account_id OR v_tx.direction <> 'INFLOW' OR v_tx.currency_code <> 'ILS'
     OR v_tx.amount_minor <> v_total THEN
    RAISE EXCEPTION 'R3_SETTLE_AMOUNT_MISMATCH: debit run % collects % ILS, the bank line is % % % on another account or direction',
      v_run.run_no, v_total, v_tx.direction, v_tx.amount_minor, v_tx.currency_code USING ERRCODE = '23514';
  END IF;
  INSERT INTO ledger.bank_feed_tx_claims (tenant_id, bank_feed_tx_id, claim_kind, masav_debit_run_id,         -- 35
                                          claimed_signed_minor, claimed_signed_base_agorot)
  VALUES (p_tenant_id, p_feed_tx_id, 'MASAV_DEBIT_RUN_SETTLEMENT', p_run_id, v_total, v_total);
  v_je := ledger._r3_post_je(p_tenant_id, v_actor, 'MASAV_SETTLEMENT', v_date, 'Masav debit run ' || v_run.run_no || ' collected',
            'TREASURY:MASAV_DEBIT', 'DEBITSETTLE:' || p_run_id,
            jsonb_build_array(jsonb_build_object('account_id', v_bank, 'side', 'DEBIT', 'amount', v_total, 'memo', 'bank'),
                              jsonb_build_object('account_id', v_clear, 'side', 'CREDIT', 'amount', v_total, 'memo', 'clearing')), NULL);
  UPDATE ledger.masav_debit_run_items SET item_status = 'SETTLED'
   WHERE tenant_id = p_tenant_id AND masav_debit_run_id = p_run_id AND item_status = 'DISPATCHED';
  UPDATE ledger.masav_debit_runs SET status = 'SETTLED', revision = revision + 1 WHERE tenant_id = p_tenant_id AND id = p_run_id;
  RETURN v_je;
END;
$$;

-- a returned customer debit (#43 debit side). Return code 03 suspends the mandate.
CREATE FUNCTION ledger._r3_reject_debit_item(
  p_tenant_id UUID, p_item_id UUID, p_return_date DATE, p_reason TEXT, p_return_code TEXT, p_actor UUID, p_return_feed_tx_id UUID)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_item  ledger.masav_debit_run_items%ROWTYPE;
  v_run   ledger.masav_debit_runs%ROWTYPE;
  v_tx    RECORD;
  v_ar    UUID;
  v_bank  UUID;
  v_clear UUID;
  v_je    UUID;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  SELECT * INTO v_item FROM ledger.masav_debit_run_items WHERE tenant_id = p_tenant_id AND id = p_item_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R3_ITEM_NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;
  IF p_reason IS NULL OR btrim(p_reason) = '' THEN
    RAISE EXCEPTION 'R3_REJECT_REASON_REQUIRED' USING ERRCODE = '22023';
  END IF;
  SELECT * INTO v_run FROM ledger.masav_debit_runs WHERE tenant_id = p_tenant_id AND id = v_item.masav_debit_run_id;
  SELECT gl_account_id INTO v_ar FROM ledger.customers WHERE tenant_id = p_tenant_id AND id = v_item.customer_id;
  SELECT gl_account_id INTO v_bank FROM ledger.bank_accounts WHERE tenant_id = p_tenant_id AND id = v_run.bank_account_id;
  v_clear := ledger._r3_role_account(p_tenant_id, 'MASAV_DEBIT_CLEARING');
  PERFORM ledger._r3_prelock(p_tenant_id, p_actor, ARRAY[p_return_date], ARRAY[v_ar, v_bank, v_clear]);
  PERFORM 1 FROM ledger.customer_masav_mandates WHERE tenant_id = p_tenant_id AND id = v_item.mandate_id FOR UPDATE;  -- 24
  SELECT * INTO v_run FROM ledger.masav_debit_runs WHERE tenant_id = p_tenant_id AND id = v_item.masav_debit_run_id FOR UPDATE;
  SELECT * INTO v_item FROM ledger.masav_debit_run_items WHERE tenant_id = p_tenant_id AND id = p_item_id FOR UPDATE;
  IF v_item.item_status NOT IN ('DISPATCHED','SETTLED') THEN
    RAISE EXCEPTION 'R3_ITEM_NOT_REJECTABLE: debit item % is %', v_item.item_seq, v_item.item_status USING ERRCODE = '55000';
  END IF;
  IF v_item.item_status = 'SETTLED' THEN
    -- the money was collected: the bank takes it back on a visible OUTFLOW line, claimed here
    IF p_return_feed_tx_id IS NULL THEN
      RAISE EXCEPTION 'R3_DEBIT_RETURN_BANK_LINE_REQUIRED: debit item % was collected; name the bank line that returns it', v_item.item_seq
        USING ERRCODE = '55000';
    END IF;
    SELECT * INTO v_tx FROM ledger.bank_feed_transactions WHERE tenant_id = p_tenant_id AND id = p_return_feed_tx_id;
    IF v_tx.id IS NULL OR v_tx.bank_account_id IS DISTINCT FROM v_run.bank_account_id OR v_tx.direction <> 'OUTFLOW'
       OR v_tx.currency_code <> 'ILS' THEN
      RAISE EXCEPTION 'R3_SETTLE_AMOUNT_MISMATCH: the return line must be an ILS OUTFLOW on the collecting account' USING ERRCODE = '23514';
    END IF;
    INSERT INTO ledger.bank_feed_tx_claims (tenant_id, bank_feed_tx_id, claim_kind, masav_debit_run_item_id,     -- 35
                                            claimed_signed_minor, claimed_signed_base_agorot)
    VALUES (p_tenant_id, p_return_feed_tx_id, 'MASAV_DEBIT_ITEM_RETURN', p_item_id, -v_item.debit_agorot, -v_item.debit_agorot);
  ELSIF p_return_feed_tx_id IS NOT NULL THEN
    RAISE EXCEPTION 'R3_DEBIT_RETURN_NOT_COLLECTED: debit item % was never collected; no bank line returns it', v_item.item_seq
      USING ERRCODE = '22023';
  END IF;
  v_je := ledger._r3_post_je(p_tenant_id, p_actor, 'MASAV_SETTLEMENT', p_return_date,
            'Masav debit returned: run ' || v_run.run_no || ' item ' || v_item.item_seq, 'TREASURY:MASAV_DEBIT', 'DEBITREJ:' || p_item_id,
            jsonb_build_array(
              jsonb_build_object('account_id', v_ar, 'side', 'DEBIT', 'amount', v_item.debit_agorot, 'memo', 'customer owes again'),
              jsonb_build_object('account_id', CASE WHEN v_item.item_status = 'SETTLED' THEN v_bank ELSE v_clear END,
                                 'side', 'CREDIT', 'amount', v_item.debit_agorot,
                                 'memo', CASE WHEN v_item.item_status = 'SETTLED' THEN 'returned by bank' ELSE 'clearing' END)), NULL);
  IF p_return_code = '03' THEN
    UPDATE ledger.customer_masav_mandates SET status = 'SUSPENDED'
     WHERE tenant_id = p_tenant_id AND id = v_item.mandate_id AND status = 'ACTIVE';
  END IF;
  UPDATE ledger.masav_debit_run_items
     SET item_status = 'BANK_REJECTED', rejection_reversal_je_id = v_je,
         rejection_reason = left(COALESCE('MASAV ' || p_return_code || ': ', '') || p_reason, 100)
   WHERE tenant_id = p_tenant_id AND id = p_item_id;
  UPDATE ledger.masav_debit_runs SET revision = revision + 1 WHERE tenant_id = p_tenant_id AND id = v_run.id;
  RETURN v_je;
END;
$$;

CREATE FUNCTION ledger.reject_masav_debit_item(
  p_tenant_id UUID, p_item_id UUID, p_return_date DATE, p_reason TEXT, p_return_code TEXT DEFAULT NULL, p_return_feed_tx_id UUID DEFAULT NULL)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  RETURN ledger._r3_reject_debit_item(p_tenant_id, p_item_id, p_return_date, p_reason, p_return_code, v_actor, p_return_feed_tx_id);
END;
$$;

-- §4. Masav return files (#43): same signature as 0016; now posts every matched return ---------
CREATE OR REPLACE FUNCTION ledger.ingest_masav_return_file(
  p_tenant_id UUID, p_return_kind TEXT, p_file_sha256 BYTEA, p_storage_uri TEXT, p_institution_code TEXT,
  p_return_date DATE, p_trailer_count INTEGER, p_trailer_total_agorot BIGINT, p_items JSONB)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor     UUID;
  v_file      UUID;
  v_it        JSONB;
  v_line      INTEGER := 0;
  v_code      TEXT;
  v_item      UUID;
  v_match     UUID[] := '{}';
  v_feed      UUID[] := '{}';
  v_tx        UUID;
  v_unmatched INTEGER := 0;
  v_accts     UUID[];
  v_cands     UUID[];
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  IF p_return_kind IS NULL OR p_return_kind NOT IN ('CREDIT_RETURN','DEBIT_RETURN') THEN
    RAISE EXCEPTION 'MASAV_RETURN_KIND: % is not CREDIT_RETURN or DEBIT_RETURN', p_return_kind USING ERRCODE = '22023';
  END IF;
  IF jsonb_typeof(p_items) <> 'array' THEN
    RAISE EXCEPTION 'MASAV_RETURN_ITEMS_NOT_ARRAY' USING ERRCODE = '22023';
  END IF;
  IF jsonb_array_length(p_items) <> p_trailer_count
     OR (SELECT COALESCE(sum((x->>'amount_agorot')::bigint), 0) FROM jsonb_array_elements(p_items) x) <> p_trailer_total_agorot THEN
    RAISE EXCEPTION 'MASAV_TRAILER_TOTAL_MISMATCH: trailer %/% vs % lines', p_trailer_count, p_trailer_total_agorot, jsonb_array_length(p_items)
      USING ERRCODE = '23514';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.masav_return_files WHERE tenant_id = p_tenant_id AND file_sha256 = p_file_sha256) THEN
    RAISE EXCEPTION 'MASAV_RETURN_DUPLICATE_FILE: this return file was already ingested' USING ERRCODE = '23505';
  END IF;
  -- pass 1: code list + 1:1 match on value date + account + amount + reference (no locks yet; every reject re-checks the item status under lock)
  FOR v_it IN SELECT * FROM jsonb_array_elements(p_items) LOOP
    v_line := v_line + 1;
    v_code := v_it->>'return_code';
    IF v_code IS NULL OR v_code !~ '^[0-9]{2}$'
       OR v_code NOT IN ('00','01','02','03','04','05','06','07','08','09','10','11','12','13','14','15','99') THEN
      RAISE EXCEPTION 'MASAV_UNKNOWN_RETURN_CODE: line % has code %', v_line, COALESCE(v_code, 'NULL') USING ERRCODE = '23514';
    END IF;
    IF p_return_kind = 'CREDIT_RETURN' THEN
      SELECT array_agg(i.id ORDER BY i.id) INTO v_cands
        FROM ledger.payment_run_items i JOIN ledger.payment_runs r ON r.tenant_id = i.tenant_id AND r.id = i.payment_run_id
       WHERE i.tenant_id = p_tenant_id AND r.rail = 'MASAV_IL' AND i.item_status IN ('DISPATCHED','SETTLED')
         AND r.payment_date = (v_it->>'value_date')::date
         AND ledger.masav_ref20(i.payee_reference_20) = ledger.masav_ref20(v_it->>'payee_reference_20')
         AND i.net_payable_agorot = (v_it->>'amount_agorot')::bigint
         AND i.snapshot_bank_code::int = (v_it->>'bank_code')::int AND i.snapshot_bank_branch::int = (v_it->>'branch_no')::int
         AND ltrim(i.snapshot_bank_account, '0') = ltrim(v_it->>'account_no_norm', '0')
         AND NOT (i.id = ANY (array_remove(v_match, NULL)));
    ELSE
      SELECT array_agg(i.id ORDER BY i.id) INTO v_cands
        FROM ledger.masav_debit_run_items i JOIN ledger.masav_debit_runs r ON r.tenant_id = i.tenant_id AND r.id = i.masav_debit_run_id
       WHERE i.tenant_id = p_tenant_id AND r.masav_institution_code = p_institution_code AND i.item_status IN ('DISPATCHED','SETTLED')
         AND r.debit_value_date = (v_it->>'value_date')::date
         AND ledger.masav_ref20(i.payee_reference_20) = ledger.masav_ref20(v_it->>'payee_reference_20')
         AND i.debit_agorot = (v_it->>'amount_agorot')::bigint
         AND i.snapshot_bank_code::int = (v_it->>'bank_code')::int AND i.snapshot_bank_branch::int = (v_it->>'branch_no')::int
         AND ltrim(i.snapshot_bank_account, '0') = ltrim(v_it->>'account_no_norm', '0')
         AND NOT (i.id = ANY (array_remove(v_match, NULL)));
    END IF;
    -- exactly one candidate (same value date, account, amount, reference) or the line stays UNMATCHED
    v_item := CASE WHEN cardinality(v_cands) = 1 THEN v_cands[1] END;
    v_match := v_match || v_item;                       -- NULL keeps the line position (unmatched)
    v_feed  := v_feed || NULLIF(v_it->>'bank_feed_tx_id', '')::uuid;
    v_item  := NULL;
  END LOOP;
  -- pass 2: lock everything the rejects will touch, in rank order, before the first posting
  IF p_return_kind = 'CREDIT_RETURN' THEN
    v_accts := ARRAY(SELECT s.gl_account_id FROM ledger.payment_run_items i JOIN ledger.suppliers s ON s.tenant_id = i.tenant_id AND s.id = i.supplier_id
                      WHERE i.tenant_id = p_tenant_id AND i.id = ANY (v_match)
                     UNION SELECT b.gl_account_id FROM ledger.payment_run_items i
                       JOIN ledger.payment_runs r ON r.tenant_id = i.tenant_id AND r.id = i.payment_run_id
                       JOIN ledger.bank_accounts b ON b.tenant_id = r.tenant_id AND b.id = r.source_bank_account_id
                      WHERE i.tenant_id = p_tenant_id AND i.id = ANY (v_match)
                     UNION SELECT a.id FROM ledger.gl_accounts a
                      WHERE a.tenant_id = p_tenant_id AND a.is_active
                        AND a.system_role IN ('WHT_PAYABLE','FX_DIFF','WHT_GROSS_UP_EXPENSE','MASAV_CLEARING'));
  ELSE
    v_accts := ARRAY(SELECT c.gl_account_id FROM ledger.masav_debit_run_items i JOIN ledger.customers c ON c.tenant_id = i.tenant_id AND c.id = i.customer_id
                      WHERE i.tenant_id = p_tenant_id AND i.id = ANY (v_match)
                     UNION SELECT b.gl_account_id FROM ledger.masav_debit_run_items i
                       JOIN ledger.masav_debit_runs r ON r.tenant_id = i.tenant_id AND r.id = i.masav_debit_run_id
                       JOIN ledger.bank_accounts b ON b.tenant_id = r.tenant_id AND b.id = r.bank_account_id
                      WHERE i.tenant_id = p_tenant_id AND i.id = ANY (v_match)
                     UNION SELECT a.id FROM ledger.gl_accounts a
                      WHERE a.tenant_id = p_tenant_id AND a.is_active AND a.system_role = 'MASAV_DEBIT_CLEARING');
  END IF;
  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[p_return_date], v_accts);                     -- 1..5
  IF p_return_kind = 'CREDIT_RETURN' THEN
    PERFORM 1 FROM ledger.payment_runs r                                                               -- 24
     WHERE r.tenant_id = p_tenant_id
       AND r.id IN (SELECT i.payment_run_id FROM ledger.payment_run_items i WHERE i.tenant_id = p_tenant_id AND i.id = ANY (v_match))
     ORDER BY r.id FOR UPDATE;
    PERFORM 1 FROM ledger.payment_run_items i WHERE i.tenant_id = p_tenant_id AND i.id = ANY (v_match) ORDER BY i.id FOR UPDATE;
    PERFORM 1 FROM ledger.documents d                                                                  -- 26
     WHERE d.tenant_id = p_tenant_id
       AND d.id IN (SELECT a.supplier_document_id FROM ledger.payment_run_item_allocations a
                     WHERE a.tenant_id = p_tenant_id AND a.payment_run_item_id = ANY (v_match))
     ORDER BY d.id FOR UPDATE;
    IF EXISTS (SELECT 1 FROM ledger.withholding_tax_ledger w
                WHERE w.tenant_id = p_tenant_id AND w.source_payment_run_item_id = ANY (v_match) AND w.reverses_ledger_id IS NULL) THEN
      PERFORM ledger._r3_lock_form102_month(p_tenant_id, p_return_date);                               -- 29
    END IF;
  ELSE
    PERFORM 1 FROM ledger.customer_masav_mandates m                                                    -- 24
     WHERE m.tenant_id = p_tenant_id
       AND m.id IN (SELECT i.mandate_id FROM ledger.masav_debit_run_items i WHERE i.tenant_id = p_tenant_id AND i.id = ANY (v_match))
     ORDER BY m.id FOR UPDATE;
    PERFORM 1 FROM ledger.masav_debit_runs r
     WHERE r.tenant_id = p_tenant_id
       AND r.id IN (SELECT i.masav_debit_run_id FROM ledger.masav_debit_run_items i WHERE i.tenant_id = p_tenant_id AND i.id = ANY (v_match))
     ORDER BY r.id FOR UPDATE;
    PERFORM 1 FROM ledger.masav_debit_run_items i WHERE i.tenant_id = p_tenant_id AND i.id = ANY (v_match) ORDER BY i.id FOR UPDATE;
  END IF;
  PERFORM 1 FROM ledger.bank_feed_transactions t                                                       -- 35
   WHERE t.tenant_id = p_tenant_id AND t.id = ANY (v_feed) ORDER BY t.id FOR UPDATE;
  IF p_return_kind = 'CREDIT_RETURN' THEN                                                              -- 38
    PERFORM 1 FROM ledger.reconciliations c
     WHERE c.tenant_id = p_tenant_id
       AND c.id IN (SELECT i.internal_recon_id FROM ledger.payment_run_items i WHERE i.tenant_id = p_tenant_id AND i.id = ANY (v_match))
     ORDER BY c.id FOR UPDATE;
  END IF;
  INSERT INTO ledger.masav_return_files (tenant_id, return_kind, file_sha256, storage_uri, masav_institution_code, return_date,
                                         record_count, status, imported_by)
  VALUES (p_tenant_id, p_return_kind, p_file_sha256, p_storage_uri, p_institution_code, p_return_date, p_trailer_count, 'RECEIVED', v_actor)
  RETURNING id INTO v_file;
  -- pass 3: post each matched return, then record the line
  v_line := 0;
  FOR v_it IN SELECT * FROM jsonb_array_elements(p_items) LOOP
    v_line := v_line + 1;
    v_code := v_it->>'return_code';
    v_item := v_match[v_line];
    v_tx   := v_feed[v_line];
    IF v_item IS NOT NULL THEN
      IF p_return_kind = 'CREDIT_RETURN' THEN
        -- a cross-year WHT reversal needs a token: the whole file fails closed (reject that item by hand first)
        PERFORM ledger._r3_reject_payment_item(p_tenant_id, v_item, p_return_date,
                  'MASAV ' || v_code || ': ' || COALESCE(v_it->>'reason_he', ''), NULL, v_actor, v_tx);
      ELSE
        PERFORM ledger._r3_reject_debit_item(p_tenant_id, v_item, p_return_date, COALESCE(v_it->>'reason_he', 'Masav return'),
                  v_code, v_actor, v_tx);
      END IF;
    ELSE
      v_unmatched := v_unmatched + 1;
    END IF;
    INSERT INTO ledger.masav_return_items (tenant_id, return_file_id, line_no, masav_institution_code, value_date, bank_code, branch_no,
        account_no_norm, payee_reference_20, masav_seq, amount_agorot, masav_return_code, return_reason_he,
        payment_run_item_id, masav_debit_run_item_id, match_status, processed_at)
    VALUES (p_tenant_id, v_file, v_line, p_institution_code, (v_it->>'value_date')::date, (v_it->>'bank_code')::smallint,
        (v_it->>'branch_no')::smallint, v_it->>'account_no_norm', v_it->>'payee_reference_20', (v_it->>'masav_seq')::int,
        (v_it->>'amount_agorot')::bigint, v_code::ledger.masav_return_code_t, v_it->>'reason_he',
        CASE WHEN p_return_kind = 'CREDIT_RETURN' THEN v_item END, CASE WHEN p_return_kind = 'DEBIT_RETURN' THEN v_item END,
        CASE WHEN v_item IS NULL THEN 'UNMATCHED' ELSE 'MATCHED' END, CASE WHEN v_item IS NOT NULL THEN now() END);
  END LOOP;
  UPDATE ledger.masav_return_files SET status = CASE WHEN v_unmatched = 0 THEN 'PROCESSED' ELSE 'PARTIAL_UNMATCHED' END, processed_at = now()
   WHERE tenant_id = p_tenant_id AND id = v_file;
  PERFORM ledger.append_audit_event(p_tenant_id, 'MASAV_RETURN_INGESTED', 'masav_return_files', v_file, v_actor, NULL, NULL,
    jsonb_build_object('return_kind', p_return_kind, 'lines', p_trailer_count, 'total_agorot', p_trailer_total_agorot,
                       'matched', p_trailer_count - v_unmatched, 'unmatched', v_unmatched));
  RETURN v_file;
END;
$$;

-- ============================================================================
-- §Z. ownership, PUBLIC revoke, grants
-- ============================================================================
DO $$
DECLARE f RECORD;
BEGIN
  FOR f IN SELECT p.oid::regprocedure AS sig FROM pg_proc p
            WHERE p.pronamespace = 'ledger'::regnamespace
              AND p.proname IN ('activate_masav_mandate','tg_r3_debit_run_no','tg_r3_mandate_gate',
                                '_r3_debit_payload_sha256','_r3_debit_items_check','submit_masav_debit_run','approve_masav_debit_run',
                                'dispatch_masav_debit_run','settle_masav_debit_run','_r3_reject_debit_item','reject_masav_debit_item',
                                'ingest_masav_return_file')
  LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f.sig);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f.sig);
  END LOOP;
END
$$;
GRANT EXECUTE ON FUNCTION
  ledger._r3_debit_payload_sha256(UUID, UUID, BOOLEAN), ledger._r3_debit_items_check(UUID, UUID),
  ledger._r3_reject_debit_item(UUID, UUID, DATE, TEXT, TEXT, UUID, UUID)
TO il_erp_guard;
GRANT EXECUTE ON FUNCTION
  ledger.activate_masav_mandate(UUID, UUID), ledger.submit_masav_debit_run(UUID, UUID),
  ledger.approve_masav_debit_run(UUID, UUID, UUID), ledger.dispatch_masav_debit_run(UUID, UUID, BYTEA, TEXT),
  ledger.settle_masav_debit_run(UUID, UUID, UUID),
  ledger.reject_masav_debit_item(UUID, UUID, DATE, TEXT, TEXT, UUID),
  ledger.ingest_masav_return_file(UUID, TEXT, BYTEA, TEXT, TEXT, DATE, INTEGER, BIGINT, JSONB)
TO il_erp_tier3_post, il_erp_guard;
GRANT EXECUTE ON FUNCTION ledger.tg_r3_mandate_gate(), ledger.tg_r3_debit_run_no()
TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_treasury_worker, il_erp_guard, il_erp_owner;
