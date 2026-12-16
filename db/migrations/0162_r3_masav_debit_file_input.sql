-- ============================================================================
-- 0162  Ring 3 — Masav debit file builder input ('504', torture #41)
-- ----------------------------------------------------------------------------
-- 0026 built the credit ('006') file input from the database; the debit side
-- had no builder, so dispatch_masav_debit_run() took a file hash for a file the
-- database never described. read_masav_debit_file_input(tenant, run, creation)
-- returns the exact input of the TS byte-level builder
-- (src/compliance/masav-and-bank-validator.ts generateMasavFile, kind DEBITS):
--   header : the run's institution / sender codes (must equal the tenant's),
--            the run's value date, the server serial that submit assigned,
--            tenant legal name
--   txs    : one line per INCLUDED item: the approved item snapshot (bank /
--            branch / account), the debited account holder's Israeli id
--            (mandate.account_holder_id, else the customer's vat_id), the
--            customer name, the amount and the Masav reference (masav_ref20)
-- Fail-closed, as 0026: only an APPROVED run whose live payload (current
-- mandate bank data) still equals the approved hash, every item still
-- collectable (_r3_debit_items_check: mandate ACTIVE, in validity, limit),
-- no truncation of the account, a reference is never rewritten, a payer
-- without an Israeli id cannot be debited through Masav.
-- No existing function is replaced.
-- ============================================================================

CREATE FUNCTION ledger.read_masav_debit_file_input(p_tenant_id UUID, p_run_id UUID, p_creation_date DATE)
RETURNS JSONB
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_run    RECORD;
  v_tenant RECORD;
  v_bad    RECORD;
  v_txs    JSONB;
  v_sum    BIGINT;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  SELECT r.id, r.run_no, r.status, r.debit_value_date, r.masav_institution_code, r.masav_sender_code, r.masav_serial_no,
         r.item_count, r.total_debit_agorot, r.approved_payload_sha256
    INTO v_run FROM ledger.masav_debit_runs r WHERE r.tenant_id = p_tenant_id AND r.id = p_run_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R3_DEBIT_RUN_NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;
  IF v_run.status <> 'APPROVED' THEN
    RAISE EXCEPTION 'R3_DEBIT_RUN_NOT_APPROVED: debit run % is %', v_run.run_no, v_run.status USING ERRCODE = '55000';
  END IF;
  IF ledger._r3_debit_payload_sha256(p_tenant_id, p_run_id, true) IS DISTINCT FROM v_run.approved_payload_sha256 THEN
    RAISE EXCEPTION 'R3_DEBIT_SNAPSHOT_STALE: debit run % or a mandate changed after approval; re-approve', v_run.run_no
      USING ERRCODE = '40001';
  END IF;
  PERFORM ledger._r3_debit_items_check(p_tenant_id, p_run_id);
  IF p_creation_date IS NULL OR p_creation_date > v_run.debit_value_date THEN
    RAISE EXCEPTION 'R3_MASAV_CREATION_AFTER_VALUE_DATE: creation % is after value date %', p_creation_date, v_run.debit_value_date
      USING ERRCODE = '22023';
  END IF;
  SELECT t.masav_institution_code, t.masav_sender_code, t.legal_name INTO v_tenant
    FROM ledger.tenants t WHERE t.id = p_tenant_id;
  IF v_tenant.masav_institution_code IS NULL OR v_tenant.masav_sender_code IS NULL THEN
    RAISE EXCEPTION 'R3_MASAV_TENANT_CODES_MISSING: tenant has no Masav institution/sender code' USING ERRCODE = '55000';
  END IF;
  IF v_run.masav_institution_code IS DISTINCT FROM v_tenant.masav_institution_code
     OR v_run.masav_sender_code IS DISTINCT FROM v_tenant.masav_sender_code THEN
    RAISE EXCEPTION 'R3_MASAV_DEBIT_CODES_MISMATCH: debit run % codes %/% are not the tenant''s %/%', v_run.run_no,
      v_run.masav_institution_code, v_run.masav_sender_code, v_tenant.masav_institution_code, v_tenant.masav_sender_code
      USING ERRCODE = '23514';
  END IF;
  IF v_run.masav_serial_no IS NULL OR v_run.masav_serial_no NOT BETWEEN 1 AND 999 THEN
    RAISE EXCEPTION 'R3_MASAV_SERIAL_INVALID: debit run % serial %', v_run.run_no, v_run.masav_serial_no USING ERRCODE = '55000';
  END IF;

  -- per-item fail-closed checks (first offending item wins, by item_seq)
  SELECT i.item_seq, COALESCE(m.account_holder_id, c.vat_id) AS payer_id, i.payee_reference_20 AS ref INTO v_bad
    FROM ledger.masav_debit_run_items i
    JOIN ledger.customers c ON c.tenant_id = i.tenant_id AND c.id = i.customer_id
    JOIN ledger.customer_masav_mandates m ON m.tenant_id = i.tenant_id AND m.id = i.mandate_id
   WHERE i.tenant_id = p_tenant_id AND i.masav_debit_run_id = p_run_id AND i.item_status = 'INCLUDED'
     AND (i.snapshot_bank_account IS NULL OR i.snapshot_bank_account !~ '^[0-9]{1,9}$'
          OR i.snapshot_bank_code IS NULL OR i.snapshot_bank_code !~ '^[0-9]{1,2}$'
          OR i.snapshot_bank_branch IS NULL OR i.snapshot_bank_branch !~ '^[0-9]{1,3}$'
          OR COALESCE(m.account_holder_id, c.vat_id) IS NULL
          OR ledger.masav_ref20(i.payee_reference_20) IS NULL)
   ORDER BY i.item_seq LIMIT 1;
  IF FOUND THEN
    IF v_bad.payer_id IS NULL THEN
      RAISE EXCEPTION 'R3_MASAV_PAYEE_ID_MISSING: item % payer has no Israeli id', v_bad.item_seq USING ERRCODE = '23514';
    ELSIF ledger.masav_ref20(v_bad.ref) IS NULL THEN
      RAISE EXCEPTION 'R3_MASAV_REFERENCE_INVALID: item % reference % is neither numeric nor an EE secondary id (never rewritten)',
        v_bad.item_seq, COALESCE(v_bad.ref, 'NULL') USING ERRCODE = '23514';
    END IF;
    RAISE EXCEPTION 'R3_MASAV_ACCOUNT_TOO_LONG: item % account does not fit the 9-digit Masav field (never truncated)', v_bad.item_seq
      USING ERRCODE = '23514';
  END IF;

  SELECT jsonb_agg(jsonb_build_object(
           'itemSeq', i.item_seq,
           'bankCode', i.snapshot_bank_code::int,
           'branchNo', i.snapshot_bank_branch::int,
           'accountNo', i.snapshot_bank_account,
           'payeeVatOrId', COALESCE(m.account_holder_id, c.vat_id),
           'payeeNameHe', left(c.legal_name, 16),
           'amountAgorot', i.debit_agorot::text,
           'reference20', ledger.masav_ref20(i.payee_reference_20))
         ORDER BY i.item_seq),
         sum(i.debit_agorot)
    INTO v_txs, v_sum
    FROM ledger.masav_debit_run_items i
    JOIN ledger.customers c ON c.tenant_id = i.tenant_id AND c.id = i.customer_id
    JOIN ledger.customer_masav_mandates m ON m.tenant_id = i.tenant_id AND m.id = i.mandate_id
   WHERE i.tenant_id = p_tenant_id AND i.masav_debit_run_id = p_run_id AND i.item_status = 'INCLUDED';
  IF v_txs IS NULL THEN
    RAISE EXCEPTION 'R3_DEBIT_RUN_EMPTY: debit run % has no INCLUDED items', v_run.run_no USING ERRCODE = '22023';
  END IF;
  IF jsonb_array_length(v_txs) <> v_run.item_count OR v_sum <> v_run.total_debit_agorot THEN
    RAISE EXCEPTION 'R3_MASAV_CONTROL_MISMATCH: run says %/%, items are %/%', v_run.item_count, v_run.total_debit_agorot,
      jsonb_array_length(v_txs), v_sum USING ERRCODE = '23514';
  END IF;

  RETURN jsonb_build_object(
    'header', jsonb_build_object(
       'kind', 'DEBITS',
       'institutionCode', v_tenant.masav_institution_code,
       'paymentDateYymmdd', to_char(v_run.debit_value_date, 'YYMMDD'),
       'serialNo', lpad(v_run.masav_serial_no::text, 3, '0'),
       'creationDateYymmdd', to_char(p_creation_date, 'YYMMDD'),
       'senderCode', v_tenant.masav_sender_code,
       'institutionNameHe', left(v_tenant.legal_name, 30)),
    'txs', v_txs,
    'controlCount', jsonb_array_length(v_txs),
    'controlSumAgorot', v_sum::text);
END;
$$;

ALTER FUNCTION ledger.read_masav_debit_file_input(UUID, UUID, DATE) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.read_masav_debit_file_input(UUID, UUID, DATE) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.read_masav_debit_file_input(UUID, UUID, DATE) TO il_erp_tier3_post, il_erp_guard;
