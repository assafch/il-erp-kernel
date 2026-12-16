-- ============================================================================
-- 0691 — BH-54 + BH-55: the legacy idempotency functions and effective_wht_rate take the tenant from the authenticated
--        context on the gateway login; complete_idempotency_key never changes a COMPLETED row.
--
-- Defect. Inside a SECURITY DEFINER body owned by il_erp_guard, current_user is il_erp_guard, so ledger.current_tenant_id()
-- returns the raw setting app.tenant_id (0640 rule 1). claim_idempotency_key, complete_idempotency_key (0003) and
-- effective_wht_rate (latest 0011) only compared p_tenant_id with it and called no context guard:
--   BH-54: a valid gateway request of tenant A, SET LOCAL ROLE il_erp_tier3_post, set_config('app.tenant_id', B): both
--          calls wrote tenant B idempotency rows; the same with no request context at all. complete_idempotency_key
--          also overwrote the stored answer of a row that was already COMPLETED.
--   BH-55: the same two shapes from il_erp_tier1_ro: effective_wht_rate returned tenant B's withholding certificate.
-- Rules: 0640 header (a gateway role with no context, or with a re-pointed setting, must not read or write another
-- tenant: TENANT_CONTEXT_MISMATCH or REQUEST_CONTEXT_REQUIRED); 0299 rule 4 (fail closed); C-02 and C-07 (the
-- idempotency record must be trustworthy).
--
-- Fix.
--   ledger._l6_definer_tenant_id() (new): the tenant for a definer body. Not the gateway login: the setting (present
--   behaviour for migrations, admin, the Ring harnesses). Gateway login with a request context or a session bound by API
--   key in this transaction: its tenant; a re-pointed setting raises TENANT_CONTEXT_MISMATCH (42501). Gateway login with
--   no context: REQUEST_CONTEXT_REQUIRED (L5401) when the session runs as a request role (the setting "role" is
--   none / il_erp_gateway / a tier role / il_erp_cpa_auditor / il_erp_preview; current_user is the definer and cannot
--   tell); the setting for the worker and console roles, as 0640 keeps it for them (by design, not changed here).
--   SECURITY DEFINER, owner il_erp_guard, pinned search_path, no PUBLIC and no role grant: only kernel bodies call it.
--   The three functions read it once into v_ctx_tenant, in place of current_tenant_id(); the rest of each body is the
--   same. complete_idempotency_key updates only a row that is not COMPLETED; a COMPLETED row with another result or
--   answer raises IDEMPOTENCY_KEY_COMPLETED (L5409); the same result and answer again is a no-op (a retry).
-- Kept: signatures, owner il_erp_guard, SECURITY DEFINER, volatility, search_path and grants (CREATE OR REPLACE; started
-- from pg_get_functiondef() on a DB with all migrations through 0660). The internal callers of effective_wht_rate
-- (_post_document_to_gl, tg_wht_ledger_guard, _r3_wht_cert_gate) run inside the caller's request, bound session, worker
-- role or admin login and keep working. tests/ring1/torture.test.ts #18 still uses the idempotency functions, so their
-- grants stay.
-- tests/bughunt/bh-53-54-55-definer-tenant.test.ts
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE FUNCTION ledger._l6_definer_tenant_id()
 RETURNS uuid
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v_guc uuid := NULLIF(current_setting('app.tenant_id', true), '')::uuid;
  v_xid xid8;
  v_ctx uuid;
BEGIN
  -- 1. not the gateway login (migrations, platform admin, the Ring 1-4 harnesses): the setting, as before
  IF session_user <> 'il_erp_gateway' THEN
    RETURN v_guc;
  END IF;
  -- 2. the gateway login with an authenticated context of this transaction: its tenant, and a refusal when the setting
  --    was re-pointed (the 0640 lookup: request_context first, then a session bound by API key)
  v_xid := pg_current_xact_id_if_assigned();
  IF v_xid IS NOT NULL THEN
    SELECT rc.tenant_id INTO v_ctx FROM ledger.request_context rc WHERE rc.xid = v_xid;
    IF v_ctx IS NULL THEN
      SELECT s.tenant_id INTO v_ctx FROM ledger._session_auth_contexts s
       WHERE s.backend_pid = pg_backend_pid() AND s.tx_id = v_xid;
    END IF;
    IF v_ctx IS NOT NULL THEN
      IF v_guc IS DISTINCT FROM v_ctx THEN
        RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH: app.tenant_id does not match the authenticated request' USING ERRCODE = '42501';
      END IF;
      RETURN v_ctx;
    END IF;
  END IF;
  -- 3. no context. current_user is the definer here; the role the session runs as is the setting "role" (SET [LOCAL] ROLE;
  --    'none' = the bare gateway login). The request roles fail closed (0299 rule 4); the worker and console roles keep the
  --    setting, as current_tenant_id() does for them (0640, by design).
  IF current_setting('role', true) IN ('none', 'il_erp_gateway', 'il_erp_tier1_ro', 'il_erp_tier2_draft', 'il_erp_tier2_issue',
                                       'il_erp_tier3_post', 'il_erp_cpa_auditor', 'il_erp_preview') THEN
    RAISE EXCEPTION 'REQUEST_CONTEXT_REQUIRED: this function runs only inside a gateway request (call ledger.begin_request first)'
      USING ERRCODE = 'L5401';
  END IF;
  RETURN v_guc;
END;
$function$;
ALTER FUNCTION ledger._l6_definer_tenant_id() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._l6_definer_tenant_id() FROM PUBLIC;

CREATE OR REPLACE FUNCTION ledger.claim_idempotency_key(p_tenant_id uuid, p_api_key_id uuid, p_idem_key character varying, p_request_hash bytea, p_ttl_hours integer DEFAULT 24)
 RETURNS TABLE(acquired boolean, existing_status text, existing_result_id uuid, existing_response jsonb)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger._l6_definer_tenant_id();   -- 0691: the authenticated tenant on the gateway login
  v_inserted   INT;
  v_existing   RECORD;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  -- In READ COMMITTED, concurrent duplicate INSERT blocks on the PK index lock until Session A commits/rolls back!
  INSERT INTO ledger.idempotency_keys (
    tenant_id, api_key_id, idem_key, request_hash, status, expires_at
  ) VALUES (
    p_tenant_id, p_api_key_id, p_idem_key, p_request_hash, 'IN_PROGRESS',
    now() + make_interval(hours => p_ttl_hours)
  )
  ON CONFLICT (tenant_id, api_key_id, idem_key) DO NOTHING;

  GET DIAGNOSTICS v_inserted = ROW_COUNT;

  IF v_inserted = 1 THEN
    RETURN QUERY SELECT true, 'IN_PROGRESS'::text, NULL::uuid, NULL::jsonb;
    RETURN;
  END IF;

  SELECT status, request_hash, result_id, response_payload
    INTO v_existing
    FROM ledger.idempotency_keys
   WHERE tenant_id = p_tenant_id
     AND api_key_id = p_api_key_id
     AND idem_key = p_idem_key;

  IF v_existing.request_hash <> p_request_hash THEN
    RAISE EXCEPTION 'IDEMPOTENCY_HASH_CONFLICT: idem_key % reused with different payload', p_idem_key
      USING ERRCODE = '23505';
  END IF;

  RETURN QUERY SELECT false, v_existing.status, v_existing.result_id, v_existing.response_payload;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.complete_idempotency_key(p_tenant_id uuid, p_api_key_id uuid, p_idem_key character varying, p_result_id uuid, p_response_payload jsonb)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger._l6_definer_tenant_id();   -- 0691: the authenticated tenant on the gateway login
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  -- 0691 (BH-54): a COMPLETED row is the recorded answer of the request (C-02, C-07): it never changes. The retry that
  -- completes with the same answer is a no-op; any other answer is refused.
  UPDATE ledger.idempotency_keys
     SET status           = 'COMPLETED',
         result_id        = p_result_id,
         response_payload = p_response_payload
   WHERE tenant_id = p_tenant_id
     AND api_key_id = p_api_key_id
     AND idem_key = p_idem_key
     AND status <> 'COMPLETED';
  IF NOT FOUND AND EXISTS (
       SELECT 1 FROM ledger.idempotency_keys k
        WHERE k.tenant_id = p_tenant_id AND k.api_key_id = p_api_key_id AND k.idem_key = p_idem_key
          AND k.status = 'COMPLETED'
          AND (k.result_id IS DISTINCT FROM p_result_id OR k.response_payload IS DISTINCT FROM p_response_payload)) THEN
    RAISE EXCEPTION 'IDEMPOTENCY_KEY_COMPLETED: idem_key % already holds its final answer', p_idem_key USING ERRCODE = 'L5409';
  END IF;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.effective_wht_rate(p_tenant_id uuid, p_supplier_id uuid, p_section_no smallint, p_deduction_code character, p_payment_date date)
 RETURNS TABLE(required_rate_pct smallint, cert_id uuid, rate_reason text)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant    UUID := ledger._l6_definer_tenant_id();   -- 0691: the authenticated tenant on the gateway login
  v_cert          ledger.supplier_withholding_certs%ROWTYPE;
  v_rate_no_cert  SMALLINT;
  v_rate_bk_only  SMALLINT;
  v_bk_valid      BOOLEAN := false;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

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
    IF p_deduction_code IN ('07', '08', '24', '26') THEN
      v_rate_no_cert := 25;
      v_rate_bk_only := 25;
    ELSIF p_section_no = 6 OR p_deduction_code IN ('13', '27') THEN
      v_rate_no_cert := 35;
      v_rate_bk_only := 35;
    ELSIF p_deduction_code IN ('18', '23', '25', '28') THEN
      v_rate_no_cert := 30;
      v_rate_bk_only := 30;
    ELSE
      v_rate_no_cert := 30;
      v_rate_bk_only := 20;
    END IF;
  END IF;

  SELECT * INTO v_cert
    FROM ledger.supplier_withholding_certs
   WHERE tenant_id = p_tenant_id
     AND supplier_id = p_supplier_id
     AND system1000_section_no = p_section_no
     AND p_payment_date BETWEEN wht_valid_from AND wht_valid_to
   ORDER BY verified_at DESC, id DESC
   LIMIT 1;

  IF NOT FOUND THEN
    RETURN QUERY SELECT v_rate_no_cert, NULL::uuid, 'NO_CERT_STATUTORY_DEFAULT'::text;
    RETURN;
  END IF;

  v_bk_valid := v_cert.has_valid_bookkeeping_cert
    AND (v_cert.bookkeeping_valid_from IS NULL OR p_payment_date >= v_cert.bookkeeping_valid_from)
    AND (v_cert.bookkeeping_valid_to   IS NULL OR p_payment_date <= v_cert.bookkeeping_valid_to);

  -- Public Bodies Transactions Law: valid bookkeeping cert is MANDATORY to qualify for EXEMPT_99 or REDUCED_RATE!
  IF NOT v_bk_valid AND v_cert.cert_status IN ('EXEMPT_99', 'REDUCED_RATE') THEN
    RETURN QUERY SELECT v_rate_no_cert, v_cert.id, 'BOOKKEEPING_CERT_EXPIRED_DEFAULT'::text;
    RETURN;
  END IF;

  IF v_cert.cert_status = 'EXEMPT_99' THEN
    RETURN QUERY SELECT 0::smallint, v_cert.id, 'EXEMPT_99'::text;
    RETURN;
  ELSIF v_cert.cert_status = 'REDUCED_RATE' THEN
    RETURN QUERY SELECT v_cert.withholding_rate_pct, v_cert.id, 'REDUCED_RATE'::text;
    RETURN;
  ELSE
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
$function$;
