-- ============================================================================
-- 0222 — Layer 6 lane E, part 3: the logged read surface (§1.1.4 L6-ADJ-02, §1.4 rings 2/4, §5.2.3).
--
--   v_suppliers_public               suppliers without bank columns, processing-restricted rows hidden
--   v_customers_public               customers with vat_id NULL for B2C_PRIVATE, processing-restricted rows hidden
--   read_supplier_bank(id)           SUPPLIER_BANK      suppliers.bank_read     subject SUPPLIER
--   read_customer_identity(id)       CUSTOMER_ID_VAT    customers.id_read       subject CUSTOMER
--   read_payroll_batches(year,limit) PAYROLL            payroll.read            (no person ids at batch level)
--   read_payroll_batch_lines(id)     PAYROLL            payroll.read            subject EMPLOYEE = the 3(t) loan card
--   read_bank_cashflow_actuals(..)   BANK_FEED          treasury.cashflow_read  wraps Ring 3 read_cashflow_actuals
--   read_bank_cashflow_forecast(..)  BANK_FEED          treasury.cashflow_read  wraps Ring 3 read_cashflow_forecast_lines
--   privacy_issue_attachment_download(ap_inbox_file_id)  DOWNLOAD, single-use grant, TTL 120 s (zero public URLs)
--   privacy_redeem_download_grant(token)                 gateway / edge only: single use, not expired
--   privacy_read_pii_access_log(..)  SECURITY_TELEMETRY security.read            (reading the log is itself logged)
-- Every read: VOLATILE SECURITY DEFINER, fail-closed permission check first, then the #33/#34 rows, then the data.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- public projections (column lists fixed at migration time)
DO $$
DECLARE v_cols text;
BEGIN
  SELECT string_agg('s.' || quote_ident(column_name), ', ' ORDER BY ordinal_position) INTO v_cols
    FROM information_schema.columns
   WHERE table_schema = 'ledger' AND table_name = 'suppliers'
     AND column_name NOT IN ('bank_code','bank_branch','bank_account','iban','bic_swift','processing_restricted_at');
  EXECUTE format('CREATE VIEW ledger.v_suppliers_public WITH (security_invoker = true, security_barrier = true) AS
                    SELECT %s FROM ledger.suppliers s WHERE s.processing_restricted_at IS NULL', v_cols);

  SELECT string_agg(CASE WHEN column_name = 'vat_id'
                         THEN 'CASE WHEN c.customer_kind = ''B2C_PRIVATE'' THEN NULL ELSE c.vat_id END AS vat_id'
                         ELSE 'c.' || quote_ident(column_name) END, ', ' ORDER BY ordinal_position) INTO v_cols
    FROM information_schema.columns
   WHERE table_schema = 'ledger' AND table_name = 'customers'
     AND column_name NOT IN ('passport_no_for_tourist','processing_restricted_at');
  EXECUTE format('CREATE VIEW ledger.v_customers_public WITH (security_invoker = true, security_barrier = true) AS
                    SELECT %s FROM ledger.customers c WHERE c.processing_restricted_at IS NULL', v_cols);
END
$$;
ALTER VIEW ledger.v_suppliers_public OWNER TO il_erp_owner;
ALTER VIEW ledger.v_customers_public OWNER TO il_erp_owner;

-- ---------------------------------------------------------------- supplier bank
CREATE FUNCTION ledger.read_supplier_bank(p_supplier_id uuid, p_purpose text DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c ledger.request_context := ledger._l6e_require('suppliers.bank_read', 'SUPPLIER_BANK', 'GET /v1/suppliers/{id}/bank', p_supplier_id);
  s RECORD;
BEGIN
  SELECT x.id, x.supplier_no, x.legal_name, x.bank_code, x.bank_branch, x.bank_account, x.iban, x.bic_swift,
         x.processing_restricted_at
    INTO s FROM ledger.suppliers x WHERE x.tenant_id = c.tenant_id AND x.id = p_supplier_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'NOT_FOUND: supplier %', p_supplier_id USING ERRCODE = 'P0002';
  END IF;
  PERFORM ledger._l6e_log_pii_access('SUPPLIER_BANK', 'READ', 'ALLOW', 'GET /v1/suppliers/{id}/bank', p_supplier_id, 1,
                                     ARRAY['SUPPLIER'], ARRAY[p_supplier_id], NULL, p_purpose);
  RETURN jsonb_build_object('supplier_id', s.id, 'supplier_no', s.supplier_no, 'legal_name', s.legal_name,
    'bank_code', s.bank_code, 'bank_branch', s.bank_branch, 'bank_account', s.bank_account, 'iban', s.iban,
    'bic_swift', s.bic_swift, 'processing_restricted_at', s.processing_restricted_at);
END;
$$;

-- ---------------------------------------------------------------- customer identity (B2C national id / passport)
CREATE FUNCTION ledger.read_customer_identity(p_customer_id uuid, p_purpose text DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c ledger.request_context := ledger._l6e_require('customers.id_read', 'CUSTOMER_ID_VAT', 'GET /v1/customers/{id}/identity', p_customer_id);
  s RECORD;
BEGIN
  SELECT x.id, x.customer_no, x.customer_kind, x.legal_name, x.vat_id, x.passport_no_for_tourist, x.processing_restricted_at
    INTO s FROM ledger.customers x WHERE x.tenant_id = c.tenant_id AND x.id = p_customer_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'NOT_FOUND: customer %', p_customer_id USING ERRCODE = 'P0002';
  END IF;
  PERFORM ledger._l6e_log_pii_access('CUSTOMER_ID_VAT', 'READ', 'ALLOW', 'GET /v1/customers/{id}/identity', p_customer_id, 1,
                                     ARRAY['CUSTOMER'], ARRAY[p_customer_id], NULL, p_purpose);
  RETURN jsonb_build_object('customer_id', s.id, 'customer_no', s.customer_no, 'customer_kind', s.customer_kind,
    'legal_name', s.legal_name, 'vat_id', s.vat_id, 'passport_no_for_tourist', s.passport_no_for_tourist,
    'processing_restricted_at', s.processing_restricted_at);
END;
$$;

-- ---------------------------------------------------------------- payroll headers (#47) and lines (#66)
CREATE FUNCTION ledger.read_payroll_batches(p_payroll_year smallint DEFAULT NULL, p_limit integer DEFAULT 100)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c      ledger.request_context := ledger._l6e_require('payroll.read', 'PAYROLL', 'GET /v1/payroll-batches');
  v_rows jsonb;
  v_n    integer;
BEGIN
  IF p_limit IS NULL OR p_limit < 1 OR p_limit > 500 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: limit must be 1..500' USING ERRCODE = 'L5422';
  END IF;
  SELECT COALESCE(jsonb_agg(to_jsonb(b) - 'tenant_id' ORDER BY b.payroll_year DESC, b.payroll_month DESC, b.batch_seq), '[]'::jsonb),
         count(*)::integer
    INTO v_rows, v_n
    FROM (SELECT * FROM ledger.payroll_batches x
           WHERE x.tenant_id = c.tenant_id AND (p_payroll_year IS NULL OR x.payroll_year = p_payroll_year)
           ORDER BY x.payroll_year DESC, x.payroll_month DESC, x.batch_seq LIMIT p_limit) b;
  PERFORM ledger._l6e_log_pii_access('PAYROLL', 'READ', 'ALLOW', 'GET /v1/payroll-batches', NULL, v_n, NULL, NULL,
                                     jsonb_build_object('payroll_year', p_payroll_year, 'limit', p_limit), NULL);
  RETURN jsonb_build_object('items', v_rows, 'count', v_n);
END;
$$;

CREATE FUNCTION ledger.read_payroll_batch_lines(p_payroll_batch_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c      ledger.request_context := ledger._l6e_require('payroll.read', 'PAYROLL', 'GET /v1/payroll-batches/{id}/lines', p_payroll_batch_id);
  v_rows jsonb;
  v_n    integer;
  v_ids  uuid[];
BEGIN
  IF NOT EXISTS (SELECT 1 FROM ledger.payroll_batches b WHERE b.tenant_id = c.tenant_id AND b.id = p_payroll_batch_id) THEN
    RAISE EXCEPTION 'NOT_FOUND: payroll batch %', p_payroll_batch_id USING ERRCODE = 'P0002';
  END IF;
  SELECT COALESCE(jsonb_agg(to_jsonb(l) - 'tenant_id' ORDER BY l.line_seq), '[]'::jsonb), count(*)::integer,
         COALESCE(array_agg(DISTINCT l.employee_loan_id) FILTER (WHERE l.employee_loan_id IS NOT NULL), '{}')
    INTO v_rows, v_n, v_ids
    FROM ledger.payroll_batch_lines l WHERE l.tenant_id = c.tenant_id AND l.payroll_batch_id = p_payroll_batch_id;
  PERFORM ledger._l6e_log_pii_access('PAYROLL', 'READ', 'ALLOW', 'GET /v1/payroll-batches/{id}/lines', p_payroll_batch_id, v_n,
                                     array_fill('EMPLOYEE'::text, ARRAY[cardinality(v_ids)]), v_ids, NULL, NULL);
  RETURN jsonb_build_object('payroll_batch_id', p_payroll_batch_id, 'lines', v_rows, 'count', v_n);
END;
$$;

-- ---------------------------------------------------------------- Ring 3 cash flow, logged (ring 3 torture #36)
CREATE FUNCTION ledger.read_bank_cashflow_actuals(p_from date, p_to date)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c      ledger.request_context := ledger._l6e_require('treasury.cashflow_read', 'BANK_FEED', 'GET /v1/treasury/cashflow/actuals');
  v_rows jsonb;
  v_n    integer;
BEGIN
  SELECT COALESCE(jsonb_agg(to_jsonb(x)), '[]'::jsonb), count(*)::integer INTO v_rows, v_n
    FROM ledger.read_cashflow_actuals(c.tenant_id, p_from, p_to) x;
  PERFORM ledger._l6e_log_pii_access('BANK_FEED', 'READ', 'ALLOW', 'GET /v1/treasury/cashflow/actuals', NULL, v_n, NULL, NULL,
                                     jsonb_build_object('from', p_from, 'to', p_to), NULL);
  RETURN jsonb_build_object('items', v_rows, 'count', v_n);
END;
$$;

CREATE FUNCTION ledger.read_bank_cashflow_forecast(p_from date, p_to date, p_scenario_id uuid DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c      ledger.request_context := ledger._l6e_require('treasury.cashflow_read', 'BANK_FEED', 'GET /v1/treasury/cashflow/forecast');
  v_rows jsonb;
  v_n    integer;
BEGIN
  SELECT COALESCE(jsonb_agg(to_jsonb(x)), '[]'::jsonb), count(*)::integer INTO v_rows, v_n
    FROM ledger.read_cashflow_forecast_lines(c.tenant_id, p_from, p_to, p_scenario_id) x;
  PERFORM ledger._l6e_log_pii_access('BANK_FEED', 'READ', 'ALLOW', 'GET /v1/treasury/cashflow/forecast', NULL, v_n, NULL, NULL,
                                     jsonb_build_object('from', p_from, 'to', p_to, 'scenario_id', p_scenario_id), NULL);
  RETURN jsonb_build_object('items', v_rows, 'count', v_n);
END;
$$;

-- ---------------------------------------------------------------- zero public URLs (reg. 14, §5.2.3)
-- The DB never returns a storage URI. It returns a single-use token that the edge signer exchanges (privacy_redeem_
-- download_grant) for a pre-signed object URL with the same <= 120 s expiry. Buckets stay "Block Public Access".
CREATE FUNCTION ledger.privacy_issue_attachment_download(p_ap_inbox_file_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c       ledger.request_context := ledger._l6e_require('attachments.download', 'AP_INBOX_DOWNLOAD',
                                                       'GET /v1/attachments/{id}/presigned-download', p_ap_inbox_file_id);
  f       jsonb;
  v_tok   bytea := public.gen_random_bytes(32);
  v_log   uuid;
  v_exp   timestamptz := now() + INTERVAL '120 seconds';
  v_sup   uuid;
BEGIN
  SELECT to_jsonb(x) INTO f FROM ledger.ap_inbox_files x WHERE x.tenant_id = c.tenant_id AND x.id = p_ap_inbox_file_id;
  IF f IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: attachment %', p_ap_inbox_file_id USING ERRCODE = 'P0002';
  END IF;
  -- lane D adds ap_inbox_files.scan_status: only a CDR-clean derivative may leave the vault
  IF f ? 'scan_status' AND f ->> 'scan_status' IS DISTINCT FROM 'CLEAN_CDR_READY' THEN
    RAISE EXCEPTION 'ATTACHMENT_NOT_CLEAN: scan status %', f ->> 'scan_status' USING ERRCODE = 'L5409';
  END IF;
  SELECT i.supplier_id INTO v_sup FROM ledger.ap_inbox_invoices i
   WHERE i.tenant_id = c.tenant_id AND i.file_id = p_ap_inbox_file_id AND i.supplier_id IS NOT NULL LIMIT 1;
  v_log := ledger._l6e_log_pii_access('AP_INBOX_DOWNLOAD', 'DOWNLOAD', 'ALLOW', 'GET /v1/attachments/{id}/presigned-download',
                                      p_ap_inbox_file_id, 1,
                                      CASE WHEN v_sup IS NULL THEN NULL ELSE ARRAY['SUPPLIER'] END,
                                      CASE WHEN v_sup IS NULL THEN NULL ELSE ARRAY[v_sup] END, NULL, NULL);
  INSERT INTO ledger.privacy_download_grants (tenant_id, source_kind, ap_inbox_file_id, token_sha256, issued_to_user_id,
                                              pii_access_log_id, issued_at, expires_at)
  VALUES (c.tenant_id, 'AP_INBOX_FILE', p_ap_inbox_file_id, public.digest(convert_to(replace(c.tenant_id::text, '-', '') || encode(v_tok, 'hex'), 'UTF8'), 'sha256'), c.actor_user_id, v_log, now(), v_exp);
  RETURN jsonb_build_object('download_token', replace(c.tenant_id::text, '-', '') || encode(v_tok, 'hex'),
                            'expires_at', v_exp, 'ttl_seconds', 120,
                            'pii_access_log_id', v_log);
END;
$$;

CREATE FUNCTION ledger.privacy_redeem_download_grant(p_token text)
RETURNS TABLE (tenant_id uuid, ap_inbox_file_id uuid, object_uri text, expires_at timestamptz)
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  g      ledger.privacy_download_grants;
  v_tid  uuid;
BEGIN
  -- token = <tenant id, 32 hex> || <256-bit random, 64 hex>; the hash covers the whole token
  IF p_token IS NULL OR p_token !~ '^[0-9a-f]{96}$' THEN
    RAISE EXCEPTION 'DOWNLOAD_FORBIDDEN: invalid token' USING ERRCODE = 'L5403';
  END IF;
  v_tid := (substr(p_token, 1, 8) || '-' || substr(p_token, 9, 4) || '-' || substr(p_token, 13, 4) || '-' ||
            substr(p_token, 17, 4) || '-' || substr(p_token, 21, 12))::uuid;
  -- the edge has no tenant context: the token names its tenant, and RLS scopes the lookup to it
  PERFORM set_config('app.tenant_id', v_tid::text, true);
  SELECT * INTO g FROM ledger.privacy_download_grants x
   WHERE x.tenant_id = v_tid AND x.token_sha256 = public.digest(convert_to(p_token, 'UTF8'), 'sha256') FOR UPDATE;
  IF NOT FOUND OR g.redeemed_at IS NOT NULL OR g.expires_at <= clock_timestamp() THEN
    RAISE EXCEPTION 'DOWNLOAD_FORBIDDEN: unknown, used or expired token' USING ERRCODE = 'L5403';
  END IF;
  UPDATE ledger.privacy_download_grants x SET redeemed_at = clock_timestamp() WHERE x.tenant_id = g.tenant_id AND x.id = g.id;
  RETURN QUERY
    SELECT g.tenant_id, g.ap_inbox_file_id, COALESCE(f.clean_uri, f.storage_uri), g.expires_at
      FROM ledger.ap_inbox_files f WHERE f.tenant_id = g.tenant_id AND f.id = g.ap_inbox_file_id;
END;
$$;

-- ---------------------------------------------------------------- reading the PII access log (security.read)
CREATE FUNCTION ledger.privacy_read_pii_access_log(
  p_subject_kind text DEFAULT NULL, p_subject_id uuid DEFAULT NULL, p_limit integer DEFAULT 100)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c      ledger.request_context := ledger._l6e_require('security.read', 'SECURITY_TELEMETRY', 'GET /v1/security/pii-access-logs');
  v_rows jsonb;
  v_n    integer;
BEGIN
  IF p_limit IS NULL OR p_limit < 1 OR p_limit > 500 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: limit must be 1..500' USING ERRCODE = 'L5422';
  END IF;
  IF (p_subject_kind IS NULL) <> (p_subject_id IS NULL) THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: subject_kind and subject_id go together' USING ERRCODE = 'L5422';
  END IF;
  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'id', l.id, 'chain_seq', l.chain_seq, 'created_at', l.created_at, 'actor_user_id', l.actor_user_id,
           'credential_kind', l.credential_kind, 'action_kind', l.action_kind, 'outcome', l.outcome,
           'dataset_kind', l.dataset_kind, 'endpoint_or_screen', l.endpoint_or_screen,
           'target_resource_id', l.target_resource_id, 'row_count', l.row_count, 'dlp_anomaly_flag', l.dlp_anomaly_flag,
           'query_purpose', l.query_purpose,
           'subjects', (SELECT COALESCE(jsonb_agg(jsonb_build_object('kind', s.subject_kind, 'id', s.subject_id)), '[]'::jsonb)
                          FROM ledger.pii_access_log_subjects s WHERE s.tenant_id = l.tenant_id AND s.log_id = l.id))
           ORDER BY l.chain_seq DESC), '[]'::jsonb), count(*)::integer
    INTO v_rows, v_n
    FROM (SELECT * FROM ledger.pii_access_logs x
           WHERE x.tenant_id = c.tenant_id
             AND (p_subject_kind IS NULL OR EXISTS (
                   SELECT 1 FROM ledger.pii_access_log_subjects s
                    WHERE s.tenant_id = x.tenant_id AND s.log_id = x.id AND s.subject_kind = p_subject_kind AND s.subject_id = p_subject_id))
           ORDER BY x.chain_seq DESC LIMIT p_limit) l;
  PERFORM ledger._l6e_log_pii_access('SECURITY_TELEMETRY', 'READ', 'ALLOW', 'GET /v1/security/pii-access-logs', NULL, v_n,
                                     NULL, NULL,
                                     jsonb_build_object('subject_kind', p_subject_kind, 'subject_id', p_subject_id, 'limit', p_limit), NULL);
  RETURN jsonb_build_object('items', v_rows, 'count', v_n);
END;
$$;
