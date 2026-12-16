-- ============================================================================
-- 0026  Ring 3 — Masav credit file builder input (torture #41)
-- ----------------------------------------------------------------------------
-- read_masav_credit_file_input(tenant, run, creation_date) returns the exact
-- input of the TS byte-level builder (src/compliance/masav-and-bank-validator.ts
-- generateMasavFile): header + one tx per run item + the REG-12 supplier
-- WHT/bookkeeping certificate checks. Every field comes from the database:
--   header  : tenants.masav_institution_code / masav_sender_code / legal_name,
--             payment_runs.payment_date, next server serial for that value day
--   txs     : the APPROVED run's frozen item snapshots (bank / branch /
--             account / reference / net payable), suppliers.vat_id / legal_name
--   certs   : supplier_withholding_certs valid on the value date
-- Fail-closed: only an APPROVED MASAV_IL run whose live payload still equals
-- the approved hash; no truncation of the account; a reference is never
-- rewritten (ledger.masav_ref20: digits or EE..., else refused); a payee without an Israeli
-- id cannot be paid through Masav. The serial shown is the one the masav_batches
-- insert trigger will assign (the trigger stays the authority).
-- ============================================================================

CREATE FUNCTION ledger.read_masav_credit_file_input(p_tenant_id UUID, p_run_id UUID, p_creation_date DATE)
RETURNS JSONB
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_run    RECORD;
  v_tenant RECORD;
  v_serial INTEGER;
  v_bad    RECORD;
  v_txs    JSONB;
  v_certs  JSONB;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  SELECT r.id, r.run_no, r.rail, r.status, r.payment_date, r.approved_payload_sha256
    INTO v_run FROM ledger.payment_runs r WHERE r.tenant_id = p_tenant_id AND r.id = p_run_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R3_RUN_NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;
  IF v_run.rail <> 'MASAV_IL' THEN
    RAISE EXCEPTION 'R3_RUN_NOT_MASAV: run % rail is %', v_run.run_no, v_run.rail USING ERRCODE = '22023';
  END IF;
  IF v_run.status <> 'APPROVED' THEN
    RAISE EXCEPTION 'R3_RUN_NOT_APPROVED: run % is %', v_run.run_no, v_run.status USING ERRCODE = '55000';
  END IF;
  IF ledger._r3_run_payload_sha256(p_tenant_id, p_run_id, true) <> v_run.approved_payload_sha256 THEN
    RAISE EXCEPTION 'R3_RUN_PAYLOAD_MISMATCH: run % changed (payee bank or items) after approval; re-approve', v_run.run_no
      USING ERRCODE = '40001';
  END IF;
  IF p_creation_date IS NULL OR p_creation_date > v_run.payment_date THEN
    RAISE EXCEPTION 'R3_MASAV_CREATION_AFTER_VALUE_DATE: creation % is after value date %', p_creation_date, v_run.payment_date
      USING ERRCODE = '22023';
  END IF;
  SELECT t.masav_institution_code, t.masav_sender_code, t.legal_name INTO v_tenant
    FROM ledger.tenants t WHERE t.id = p_tenant_id;
  IF v_tenant.masav_institution_code IS NULL OR v_tenant.masav_sender_code IS NULL THEN
    RAISE EXCEPTION 'R3_MASAV_TENANT_CODES_MISSING: tenant has no Masav institution/sender code' USING ERRCODE = '55000';
  END IF;

  -- per-item fail-closed checks (first offending item wins, by item_seq)
  SELECT i.item_seq, i.snapshot_bank_account acct, s.vat_id, i.payee_reference_20 ref INTO v_bad
    FROM ledger.payment_run_items i
    JOIN ledger.suppliers s ON s.tenant_id = i.tenant_id AND s.id = i.supplier_id
   WHERE i.tenant_id = p_tenant_id AND i.payment_run_id = p_run_id
     AND (i.snapshot_bank_account IS NULL OR i.snapshot_bank_account !~ '^[0-9]{1,9}$'
          OR i.snapshot_bank_code IS NULL OR i.snapshot_bank_code !~ '^[0-9]{1,2}$'
          OR i.snapshot_bank_branch IS NULL OR i.snapshot_bank_branch !~ '^[0-9]{1,3}$'
          OR s.vat_id IS NULL
          OR ledger.masav_ref20(i.payee_reference_20) IS NULL)
   ORDER BY i.item_seq LIMIT 1;
  IF FOUND THEN
    IF v_bad.vat_id IS NULL THEN
      RAISE EXCEPTION 'R3_MASAV_PAYEE_ID_MISSING: item % payee has no Israeli id', v_bad.item_seq USING ERRCODE = '23514';
    ELSIF ledger.masav_ref20(v_bad.ref) IS NULL THEN
      RAISE EXCEPTION 'R3_MASAV_REFERENCE_INVALID: item % reference % is neither numeric nor an EE secondary id (never rewritten)',
        v_bad.item_seq, COALESCE(v_bad.ref, 'NULL') USING ERRCODE = '23514';
    END IF;
    RAISE EXCEPTION 'R3_MASAV_ACCOUNT_TOO_LONG: item % account does not fit the 9-digit Masav field (never truncated)', v_bad.item_seq
      USING ERRCODE = '23514';
  END IF;

  SELECT COALESCE(max(b.masav_serial_no), 0) + 1 INTO v_serial FROM ledger.masav_batches b
   WHERE b.tenant_id = p_tenant_id AND b.masav_institution_code = v_tenant.masav_institution_code
     AND b.masav_value_date = v_run.payment_date AND b.file_format = 'MASAV_128_IL';
  IF v_serial > 999 THEN
    RAISE EXCEPTION 'R3_MASAV_SERIAL_EXHAUSTED: 999 files already on %', v_run.payment_date USING ERRCODE = '54000';
  END IF;

  SELECT jsonb_agg(jsonb_build_object(
           'itemSeq', i.item_seq,
           'bankCode', i.snapshot_bank_code::int,
           'branchNo', i.snapshot_bank_branch::int,
           'accountNo', i.snapshot_bank_account,
           'payeeVatOrId', s.vat_id,
           'payeeNameHe', left(s.legal_name, 16),
           'amountAgorot', i.net_payable_agorot::text,
           'reference20', ledger.masav_ref20(i.payee_reference_20))
         ORDER BY i.item_seq)
    INTO v_txs
    FROM ledger.payment_run_items i
    JOIN ledger.suppliers s ON s.tenant_id = i.tenant_id AND s.id = i.supplier_id
   WHERE i.tenant_id = p_tenant_id AND i.payment_run_id = p_run_id AND i.item_status = 'INCLUDED';
  IF v_txs IS NULL THEN
    RAISE EXCEPTION 'R3_RUN_EMPTY: run % has no INCLUDED items', v_run.run_no USING ERRCODE = '22023';
  END IF;

  -- REG-12: one check per payee; the cert valid on the value date (latest wins); none -> fail-closed downstream
  SELECT jsonb_agg(jsonb_build_object(
           'payeeTaxId', p.vat_id,
           'certValidUntil', c.wht_valid_to::text,
           'hasBookkeepingCert', COALESCE(c.has_valid_bookkeeping_cert
                                          AND (c.bookkeeping_valid_to IS NULL OR c.bookkeeping_valid_to >= v_run.payment_date), false))
         ORDER BY p.vat_id)
    INTO v_certs
    FROM (SELECT DISTINCT s.id, s.vat_id FROM ledger.payment_run_items i
            JOIN ledger.suppliers s ON s.tenant_id = i.tenant_id AND s.id = i.supplier_id
           WHERE i.tenant_id = p_tenant_id AND i.payment_run_id = p_run_id AND i.item_status = 'INCLUDED') p
    LEFT JOIN LATERAL (
      SELECT w.wht_valid_to, w.has_valid_bookkeeping_cert, w.bookkeeping_valid_to
        FROM ledger.supplier_withholding_certs w
       WHERE w.tenant_id = p_tenant_id AND w.supplier_id = p.id
         AND v_run.payment_date BETWEEN w.wht_valid_from AND w.wht_valid_to
       ORDER BY w.verified_at DESC, w.id DESC LIMIT 1) c ON true;

  RETURN jsonb_build_object(
    'header', jsonb_build_object(
       'kind', 'CREDITS',
       'institutionCode', v_tenant.masav_institution_code,
       'paymentDateYymmdd', to_char(v_run.payment_date, 'YYMMDD'),
       'serialNo', lpad(v_serial::text, 3, '0'),
       'creationDateYymmdd', to_char(p_creation_date, 'YYMMDD'),
       'senderCode', v_tenant.masav_sender_code,
       'institutionNameHe', left(v_tenant.legal_name, 30)),
    'txs', v_txs,
    'supplierWhtCertChecks', COALESCE(v_certs, '[]'::jsonb),
    'controlCount', jsonb_array_length(v_txs),
    'controlSumAgorot', (SELECT sum(i.net_payable_agorot) FROM ledger.payment_run_items i
                          WHERE i.tenant_id = p_tenant_id AND i.payment_run_id = p_run_id AND i.item_status = 'INCLUDED')::text);
END;
$$;

ALTER FUNCTION ledger.read_masav_credit_file_input(UUID, UUID, DATE) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.read_masav_credit_file_input(UUID, UUID, DATE) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.read_masav_credit_file_input(UUID, UUID, DATE) TO il_erp_tier3_post, il_erp_guard;
