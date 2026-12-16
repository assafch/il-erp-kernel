-- ============================================================================
-- 0193 — Layer 6 lane B: the single permission authority (06-iam §1.1 items 3 and 5, L6-ADJ-01 / L6-ADJ-08).
--
--   iam_evaluate_access (new, guard-only)  THE decision: user active (+ lane A offboarded_at via a to_jsonb seam) ->
--                                          role active -> permission in catalog -> tier lattice -> role grant -> branch /
--                                          every warehouse / doc type / counterparty scope -> |amount| cap -> anti-smurfing
--                                          velocity (24h rolling, 30 days per counterparty). Any missing row = DENY.
--                                          Returns {allowed, code, detail, ...}; never raises for a business reason.
--   has_permission (new, guard-only)       boolean wrapper with a jsonb scope; unknown scope keys -> false (fail closed)
--   assert_permission_and_scope (new)      the gate a guard calls BEFORE its DML, for the request actor: raises
--                                          L5403 PERMISSION_DENIED / SCOPE_DENIED / OWNER_APPROVAL_REQUIRED; a passing
--                                          payment amount is written to user_scope_usage (rolled back with the caller)
--   assert_permission_and_scope (FX overload)  converts a foreign amount with GREATEST(manual, BOI_OFFICIAL) first
--   iam_mark_preview_owner_required (new, guard-only)  approval_previews.required_approver_role := 'OWNER'
--   iam_check_access (new, console read)   the permission simulator (read-only): the same decision for a user of the
--                                          caller's tenant; another user's access needs iam.read
--
-- NOT wired into the Ring 1-5 guards in this lane (INTEGRATION NEEDED, see the lane report).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE FUNCTION ledger.iam_evaluate_access(p_tenant_id uuid, p_user_id uuid, p_permission_code text,
                                           p_branch_id uuid DEFAULT NULL, p_warehouse_ids uuid[] DEFAULT NULL,
                                           p_doc_type text DEFAULT NULL, p_amount_agorot bigint DEFAULT NULL,
                                           p_counterparty_id uuid DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  u        ledger.users;
  r        ledger.tenant_roles;
  c        ledger.permission_catalog;
  v_today  date := (now() AT TIME ZONE 'Asia/Jerusalem')::date;
  v_wh     uuid;
  v_vals   text[];
  v_abs    numeric;
  v_kind   text;
  v_limit  bigint;
  v_cap    bigint;
  v_used   numeric;
  v_pay    boolean := upper(COALESCE(p_doc_type, '')) IN ('PAYMENT','PAYMENT_RUN');
  v_cp_rows boolean;
BEGIN
  IF p_tenant_id IS NULL OR p_user_id IS NULL OR p_permission_code IS NULL THEN
    RETURN jsonb_build_object('allowed', false, 'code', 'PERMISSION_DENIED', 'detail', 'missing tenant, user or permission');
  END IF;
  SELECT * INTO u FROM ledger.users x WHERE x.tenant_id = p_tenant_id AND x.id = p_user_id;
  IF u.id IS NULL OR NOT u.is_active OR (u.access_valid_until IS NOT NULL AND u.access_valid_until <= now())
     OR (to_jsonb(u) ->> 'offboarded_at') IS NOT NULL THEN
    RETURN jsonb_build_object('allowed', false, 'code', 'PERMISSION_DENIED', 'detail', 'user is unknown, inactive, expired or offboarded');
  END IF;
  SELECT * INTO r FROM ledger.tenant_roles x WHERE x.tenant_id = p_tenant_id AND x.id = u.tenant_role_id;
  IF r.id IS NULL OR NOT r.is_active THEN
    RETURN jsonb_build_object('allowed', false, 'code', 'PERMISSION_DENIED', 'detail', 'role is unknown or inactive');
  END IF;
  SELECT * INTO c FROM ledger.permission_catalog x WHERE x.permission_code = p_permission_code;
  IF c.permission_code IS NULL THEN
    RETURN jsonb_build_object('allowed', false, 'code', 'PERMISSION_DENIED', 'detail', format('unknown permission %s', p_permission_code));
  END IF;
  IF NOT (r.base_pg_tier = ANY (c.allowed_pg_tiers)) THEN
    RETURN jsonb_build_object('allowed', false, 'code', 'PERMISSION_DENIED',
                              'detail', format('tier %s is outside the lattice of %s', r.base_pg_tier, p_permission_code));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger.tenant_role_permissions p
                  WHERE p.tenant_id = p_tenant_id AND p.tenant_role_id = r.id AND p.permission_code = p_permission_code) THEN
    RETURN jsonb_build_object('allowed', false, 'code', 'PERMISSION_DENIED',
                              'detail', format('role %s does not hold %s', r.role_code, p_permission_code));
  END IF;

  -- ABAC scope (an active row: effective_from <= today <= effective_to)
  IF p_branch_id IS NOT NULL AND r.scope_branch_mode = 'RESTRICTED_LIST'
     AND NOT EXISTS (SELECT 1 FROM ledger.user_scope_limits l
                      WHERE l.tenant_id = p_tenant_id AND l.user_id = u.id AND l.scope_kind = 'BRANCH' AND l.branch_id = p_branch_id
                        AND l.effective_from <= v_today AND (l.effective_to IS NULL OR l.effective_to >= v_today)) THEN
    RETURN jsonb_build_object('allowed', false, 'code', 'SCOPE_DENIED', 'detail', format('branch %s is outside the user''s scope', p_branch_id));
  END IF;
  IF p_warehouse_ids IS NOT NULL THEN
    FOREACH v_wh IN ARRAY p_warehouse_ids LOOP   -- EVERY warehouse of a multi-warehouse document
      IF v_wh IS NULL THEN
        RETURN jsonb_build_object('allowed', false, 'code', 'SCOPE_DENIED', 'detail', 'a NULL warehouse id is never in scope');
      END IF;
      IF r.scope_warehouse_mode = 'RESTRICTED_LIST'
         AND NOT EXISTS (SELECT 1 FROM ledger.user_scope_limits l
                          WHERE l.tenant_id = p_tenant_id AND l.user_id = u.id AND l.scope_kind = 'WAREHOUSE' AND l.warehouse_id = v_wh
                            AND l.effective_from <= v_today AND (l.effective_to IS NULL OR l.effective_to >= v_today)) THEN
        RETURN jsonb_build_object('allowed', false, 'code', 'SCOPE_DENIED', 'detail', format('warehouse %s is outside the user''s scope', v_wh));
      END IF;
    END LOOP;
  END IF;
  IF p_doc_type IS NOT NULL THEN
    SELECT l.allowed_values INTO v_vals FROM ledger.user_scope_limits l
     WHERE l.tenant_id = p_tenant_id AND l.user_id = u.id AND l.scope_kind = 'ALLOWED_DOC_TYPES'
       AND l.effective_from <= v_today AND (l.effective_to IS NULL OR l.effective_to >= v_today);
    IF v_vals IS NOT NULL AND NOT (p_doc_type = ANY (v_vals)) THEN
      RETURN jsonb_build_object('allowed', false, 'code', 'SCOPE_DENIED', 'detail', format('document type %s is not allowed', p_doc_type));
    END IF;
  END IF;
  SELECT EXISTS (SELECT 1 FROM ledger.user_scope_limits l
                  WHERE l.tenant_id = p_tenant_id AND l.user_id = u.id AND l.scope_kind IN ('COUNTERPARTY_CUSTOMER','COUNTERPARTY_SUPPLIER')
                    AND l.effective_from <= v_today AND (l.effective_to IS NULL OR l.effective_to >= v_today)) INTO v_cp_rows;
  IF v_cp_rows OR r.role_code IN ('PORTAL_CUSTOMER','PORTAL_SUPPLIER') THEN
    -- counterparty-scoped user (portal roles always): only the listed counterparties, and a counterparty is required
    IF p_counterparty_id IS NULL OR NOT EXISTS (
         SELECT 1 FROM ledger.user_scope_limits l
          WHERE l.tenant_id = p_tenant_id AND l.user_id = u.id
            AND ((l.scope_kind = 'COUNTERPARTY_CUSTOMER' AND l.customer_id = p_counterparty_id
                  AND r.role_code <> 'PORTAL_SUPPLIER')
              OR (l.scope_kind = 'COUNTERPARTY_SUPPLIER' AND l.supplier_id = p_counterparty_id
                  AND r.role_code <> 'PORTAL_CUSTOMER'))
            AND l.effective_from <= v_today AND (l.effective_to IS NULL OR l.effective_to >= v_today)) THEN
      RETURN jsonb_build_object('allowed', false, 'code', 'SCOPE_DENIED', 'detail', 'counterparty is outside the user''s scope');
    END IF;
  END IF;

  -- amount caps: |amount| (a credit note / negative quantity never escapes the cap)
  IF p_amount_agorot IS NOT NULL THEN
    v_abs := abs(p_amount_agorot::numeric);
    v_kind := CASE WHEN upper(COALESCE(p_doc_type, '')) = 'JE' THEN 'MAX_JE_AGOROT'
                   WHEN v_pay THEN 'MAX_PAYMENT_RUN_AGOROT' ELSE 'MAX_DOC_AGOROT' END;
    SELECT l.max_amount_agorot INTO v_limit FROM ledger.user_scope_limits l
     WHERE l.tenant_id = p_tenant_id AND l.user_id = u.id AND l.scope_kind = v_kind
       AND l.effective_from <= v_today AND (l.effective_to IS NULL OR l.effective_to >= v_today);
    v_limit := COALESCE(v_limit, CASE v_kind WHEN 'MAX_JE_AGOROT' THEN r.default_max_je_agorot
                                             WHEN 'MAX_PAYMENT_RUN_AGOROT' THEN r.default_max_payment_run_agorot
                                             ELSE r.default_max_doc_agorot END);
    IF v_abs > v_limit THEN
      RETURN jsonb_build_object('allowed', false, 'code', 'OWNER_APPROVAL_REQUIRED', 'limit_kind', v_kind, 'limit_agorot', v_limit,
                                'amount_agorot', v_abs, 'detail', format('%s agorot exceeds %s = %s', v_abs, v_kind, v_limit));
    END IF;
    IF v_pay THEN
      -- anti-smurfing: rolling 24h across all payments of the user
      SELECT l.max_amount_agorot INTO v_cap FROM ledger.user_scope_limits l
       WHERE l.tenant_id = p_tenant_id AND l.user_id = u.id AND l.scope_kind = 'MAX_PAYMENTS_DAILY_AGOROT'
         AND l.effective_from <= v_today AND (l.effective_to IS NULL OR l.effective_to >= v_today);
      v_cap := COALESCE(v_cap, r.default_max_payments_daily_agorot);
      SELECT COALESCE(sum(s.amount_agorot), 0) INTO v_used FROM ledger.user_scope_usage s
       WHERE s.tenant_id = p_tenant_id AND s.user_id = u.id AND s.usage_kind = 'PAYMENT' AND s.created_at > now() - INTERVAL '24 hours';
      IF v_used + v_abs > v_cap THEN
        RETURN jsonb_build_object('allowed', false, 'code', 'OWNER_APPROVAL_REQUIRED', 'limit_kind', 'MAX_PAYMENTS_DAILY_AGOROT',
                                  'limit_agorot', v_cap, 'used_agorot', v_used, 'amount_agorot', v_abs,
                                  'detail', format('%s + %s agorot in 24h exceeds MAX_PAYMENTS_DAILY_AGOROT = %s', v_used, v_abs, v_cap));
      END IF;
      -- 30 days per counterparty (only when the user has such a cap; the daily cap above is always fail-closed)
      IF p_counterparty_id IS NOT NULL THEN
        v_cap := NULL;
        SELECT l.max_amount_agorot INTO v_cap FROM ledger.user_scope_limits l
         WHERE l.tenant_id = p_tenant_id AND l.user_id = u.id AND l.scope_kind = 'MAX_PAYMENTS_PER_COUNTERPARTY_30D_AGOROT'
           AND l.effective_from <= v_today AND (l.effective_to IS NULL OR l.effective_to >= v_today);
        IF v_cap IS NOT NULL THEN
          SELECT COALESCE(sum(s.amount_agorot), 0) INTO v_used FROM ledger.user_scope_usage s
           WHERE s.tenant_id = p_tenant_id AND s.user_id = u.id AND s.usage_kind = 'PAYMENT'
             AND s.counterparty_id = p_counterparty_id AND s.created_at > now() - INTERVAL '30 days';
          IF v_used + v_abs > v_cap THEN
            RETURN jsonb_build_object('allowed', false, 'code', 'OWNER_APPROVAL_REQUIRED',
                                      'limit_kind', 'MAX_PAYMENTS_PER_COUNTERPARTY_30D_AGOROT', 'limit_agorot', v_cap,
                                      'used_agorot', v_used, 'amount_agorot', v_abs,
                                      'detail', format('%s + %s agorot in 30 days to one counterparty exceeds MAX_PAYMENTS_PER_COUNTERPARTY_30D_AGOROT = %s', v_used, v_abs, v_cap));
          END IF;
        END IF;
      END IF;
    END IF;
  END IF;
  RETURN jsonb_build_object('allowed', true, 'code', 'ALLOWED', 'role_code', r.role_code, 'base_pg_tier', r.base_pg_tier);
END;
$$;

CREATE FUNCTION ledger.has_permission(p_tenant_id uuid, p_user_id uuid, p_permission_code text, p_scope jsonb DEFAULT '{}'::jsonb)
RETURNS boolean
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_s jsonb := COALESCE(p_scope, '{}'::jsonb);
  v_w uuid[];
BEGIN
  IF jsonb_typeof(v_s) <> 'object'
     OR EXISTS (SELECT 1 FROM jsonb_object_keys(v_s) k
                 WHERE k NOT IN ('branch_id','warehouse_ids','doc_type','amount_agorot','counterparty_id')) THEN
    RETURN false;   -- an unknown scope key is never silently ignored
  END IF;
  BEGIN
    IF v_s ? 'warehouse_ids' THEN
      SELECT array_agg(x::uuid) INTO v_w FROM jsonb_array_elements_text(v_s -> 'warehouse_ids') x;
      v_w := COALESCE(v_w, '{}'::uuid[]);
    END IF;
    RETURN COALESCE((ledger.iam_evaluate_access(p_tenant_id, p_user_id, p_permission_code,
             (v_s ->> 'branch_id')::uuid, v_w, v_s ->> 'doc_type', (v_s ->> 'amount_agorot')::bigint,
             (v_s ->> 'counterparty_id')::uuid) ->> 'allowed')::boolean, false);
  EXCEPTION WHEN invalid_text_representation OR numeric_value_out_of_range OR invalid_parameter_value
                 OR data_exception THEN
    RETURN false;   -- malformed scope = deny
  END;
END;
$$;

-- the gate (request actor). Raises; on success records payment usage for the velocity windows.
CREATE FUNCTION ledger.assert_permission_and_scope(p_permission_code text, p_branch_id uuid, p_warehouse_ids uuid[],
                                                   p_doc_type text, p_amount_agorot bigint, p_counterparty_id uuid)
RETURNS void
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context;
  d jsonb;
BEGIN
  c := ledger.l5_ctx();
  IF c.actor_user_id IS NULL THEN
    RAISE EXCEPTION 'PERMISSION_DENIED: % needs a user actor (credential %)', p_permission_code, c.credential_kind USING ERRCODE = 'L5403';
  END IF;
  IF p_amount_agorot IS NOT NULL AND upper(COALESCE(p_doc_type, '')) IN ('PAYMENT','PAYMENT_RUN') THEN
    -- one payment check per user at a time: the velocity check and its usage row are atomic across concurrent requests
    -- (a transaction-scoped advisory lock: outside the table rank order, released at COMMIT / ROLLBACK)
    PERFORM pg_advisory_xact_lock(hashtextextended('l6b_scope_usage:' || c.tenant_id::text || ':' || c.actor_user_id::text, 0));
  END IF;
  d := ledger.iam_evaluate_access(c.tenant_id, c.actor_user_id, p_permission_code, p_branch_id, p_warehouse_ids, p_doc_type,
                                  p_amount_agorot, p_counterparty_id);
  IF NOT (d ->> 'allowed')::boolean THEN
    RAISE EXCEPTION '%: %', d ->> 'code', d ->> 'detail' USING ERRCODE = 'L5403';
  END IF;
  IF p_amount_agorot IS NOT NULL AND upper(COALESCE(p_doc_type, '')) IN ('PAYMENT','PAYMENT_RUN') THEN
    INSERT INTO ledger.user_scope_usage (tenant_id, user_id, usage_kind, counterparty_id, amount_agorot, request_id)
    VALUES (c.tenant_id, c.actor_user_id, 'PAYMENT', p_counterparty_id, abs(p_amount_agorot), c.request_id);
  END IF;
END;
$$;

-- FX overload: the amount in ILS uses GREATEST(manual, BOI official) — a lowered manual rate never shrinks the cap check
CREATE FUNCTION ledger.assert_permission_and_scope(p_permission_code text, p_branch_id uuid, p_warehouse_ids uuid[],
                                                   p_doc_type text, p_currency char(3), p_amount_minor bigint,
                                                   p_manual_fx_rate_micros bigint, p_fx_date date, p_counterparty_id uuid)
RETURNS void
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c        ledger.request_context;
  v_boi    numeric;
  v_rate   numeric;
  v_agorot numeric;
BEGIN
  c := ledger.l5_ctx();
  IF p_currency IS NULL OR p_amount_minor IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: currency and amount are required' USING ERRCODE = 'L5422';
  END IF;
  IF p_currency = 'ILS' THEN
    v_rate := 1000000;
  ELSE
    SELECT f.rate_micros::numeric / f.rate_unit INTO v_boi FROM ledger.fx_rates f
     WHERE (f.tenant_id = c.tenant_id OR f.tenant_id IS NULL) AND f.from_currency = p_currency AND f.to_currency = 'ILS'
       AND f.source = 'BOI_OFFICIAL' AND f.rate_date <= COALESCE(p_fx_date, CURRENT_DATE)
     ORDER BY f.rate_date DESC LIMIT 1;
    IF v_boi IS NULL THEN
      RAISE EXCEPTION 'OWNER_APPROVAL_REQUIRED: no BOI official % rate on or before % (fail closed)', p_currency, p_fx_date
        USING ERRCODE = 'L5403';
    END IF;
    v_rate := GREATEST(COALESCE(p_manual_fx_rate_micros, 0)::numeric, v_boi);
  END IF;
  v_agorot := ceil(abs(p_amount_minor::numeric) * v_rate / 1000000);
  IF v_agorot > 9223372036854775807 THEN
    RAISE EXCEPTION 'OWNER_APPROVAL_REQUIRED: amount is out of range' USING ERRCODE = 'L5403';
  END IF;
  PERFORM ledger.assert_permission_and_scope(p_permission_code, p_branch_id, p_warehouse_ids, p_doc_type, v_agorot::bigint,
                                             p_counterparty_id);
END;
$$;

-- a preview of an over-limit action needs an OWNER (spec §1.1 item 5); one-way, guard-only (approval_previews trigger)
CREATE FUNCTION ledger.iam_mark_preview_owner_required(p_preview_id uuid)
RETURNS void
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_tenant uuid := ledger.current_tenant_id();
BEGIN
  UPDATE ledger.approval_previews p SET required_approver_role = 'OWNER'
   WHERE p.tenant_id = v_tenant AND p.id = p_preview_id AND p.required_approver_role IS NULL;
  IF NOT FOUND AND NOT EXISTS (SELECT 1 FROM ledger.approval_previews p WHERE p.tenant_id = v_tenant AND p.id = p_preview_id) THEN
    RAISE EXCEPTION 'NOT_FOUND: approval preview %', p_preview_id USING ERRCODE = 'P0002';
  END IF;
END;
$$;

-- console read: the permission simulator (read-only; never writes usage)
CREATE FUNCTION ledger.iam_check_access(p_user_id uuid, p_permission_code text, p_scope jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c   ledger.request_context;
  v_s jsonb := COALESCE(p_scope, '{}'::jsonb);
  v_w uuid[];
BEGIN
  c := ledger.l5_ctx();
  IF p_user_id IS DISTINCT FROM c.actor_user_id
     AND NOT COALESCE((ledger.iam_evaluate_access(c.tenant_id, c.actor_user_id, 'iam.read') ->> 'allowed')::boolean, false) THEN
    RAISE EXCEPTION 'PERMISSION_DENIED: simulating another user''s access needs iam.read' USING ERRCODE = 'L5403';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger.users u WHERE u.tenant_id = c.tenant_id AND u.id = p_user_id) THEN
    RAISE EXCEPTION 'NOT_FOUND: user %', p_user_id USING ERRCODE = 'P0002';
  END IF;
  IF jsonb_typeof(v_s) <> 'object'
     OR EXISTS (SELECT 1 FROM jsonb_object_keys(v_s) k
                 WHERE k NOT IN ('branch_id','warehouse_ids','doc_type','amount_agorot','counterparty_id')) THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: scope keys are branch_id, warehouse_ids, doc_type, amount_agorot, counterparty_id'
      USING ERRCODE = 'L5422';
  END IF;
  IF v_s ? 'warehouse_ids' THEN
    SELECT array_agg(x::uuid) INTO v_w FROM jsonb_array_elements_text(v_s -> 'warehouse_ids') x;
  END IF;
  RETURN jsonb_build_object('user_id', p_user_id, 'permission_code', p_permission_code)
      || ledger.iam_evaluate_access(c.tenant_id, p_user_id, p_permission_code, (v_s ->> 'branch_id')::uuid, v_w,
                                    v_s ->> 'doc_type', (v_s ->> 'amount_agorot')::bigint, (v_s ->> 'counterparty_id')::uuid);
END;
$$;

DO $$
DECLARE
  f regprocedure;
BEGIN
  FOREACH f IN ARRAY ARRAY[
      'ledger.iam_evaluate_access(uuid,uuid,text,uuid,uuid[],text,bigint,uuid)'::regprocedure,
      'ledger.has_permission(uuid,uuid,text,jsonb)'::regprocedure,
      'ledger.assert_permission_and_scope(text,uuid,uuid[],text,bigint,uuid)'::regprocedure,
      'ledger.assert_permission_and_scope(text,uuid,uuid[],text,char,bigint,bigint,date,uuid)'::regprocedure,
      'ledger.iam_mark_preview_owner_required(uuid)'::regprocedure,
      'ledger.iam_check_access(uuid,text,jsonb)'::regprocedure] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END $$;
-- the gate is callable by every tier role (a guard calls it before its DML; it always judges the REQUEST actor)
GRANT EXECUTE ON FUNCTION ledger.assert_permission_and_scope(text,uuid,uuid[],text,bigint,uuid)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;
GRANT EXECUTE ON FUNCTION ledger.assert_permission_and_scope(text,uuid,uuid[],text,char,bigint,bigint,date,uuid)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;
GRANT EXECUTE ON FUNCTION ledger.iam_check_access(uuid,text,jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;
