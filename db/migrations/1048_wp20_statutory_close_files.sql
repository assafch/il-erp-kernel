-- ============================================================================
-- 1048 — WP-20 (statutory-close-and-files):
--   Business calendar & tax-advance rate loaders/writers, monthly VAT close
--   with settlement (C-20, due day 23), Income Tax Ordinance s.175 monthly
--   advance accrual (due day 15), regular fiscal period close (refusing
--   pending SHAAM docs per 0930), and structured Form 6111 annual return.
--
--   All gateway functions are SECURITY DEFINER, owned by il_erp_guard,
--   REVOKE ALL FROM PUBLIC, pinned search_path, l6_guard enforced,
--   strict tenant isolation, and integer BIGINT agorot / bps ONLY (zero floats):
--     1. ledger.gw_business_calendar_upsert(jsonb)
--     2. ledger.gw_tax_advance_rate_upsert(jsonb)
--     3. ledger.gw_vat_close_settlement(jsonb)
--     4. ledger.gw_tax_advance_accrue(jsonb)
--     5. ledger.gw_fiscal_period_close(jsonb)
--     6. ledger.gw_export_form6111(jsonb)
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ============================================================================
-- 1. ledger.gw_business_calendar_upsert(jsonb)
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger.gw_business_calendar_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_days        jsonb;
  v_item        jsonb;
  v_day         date;
  v_is_bank     boolean;
  v_is_tax      boolean;
  v_holiday_he  text;
  v_count       integer := 0;
  v_min_day     date;
  v_max_day     date;
  v_api_key_id  uuid;
BEGIN
  PERFORM ledger.l6_guard('ledger.tenant_settings');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

  IF p_payload IS NULL OR jsonb_typeof(p_payload) <> 'object' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: payload must be a JSON object' USING ERRCODE = 'L5422';
  END IF;

  v_days := p_payload -> 'days';
  IF v_days IS NULL OR jsonb_typeof(v_days) <> 'array' OR jsonb_array_length(v_days) = 0 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: days must be a non-empty array' USING ERRCODE = 'L5422';
  END IF;
  IF jsonb_array_length(v_days) > 400 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: days batch cannot exceed 400 rows' USING ERRCODE = 'L5422';
  END IF;

  FOR v_item IN SELECT value FROM jsonb_array_elements(v_days) LOOP
    IF jsonb_typeof(v_item) <> 'object' THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: each calendar entry must be an object' USING ERRCODE = 'L5422';
    END IF;

    BEGIN
      v_day := NULLIF(btrim(v_item ->> 'day'), '')::date;
    EXCEPTION WHEN others THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: invalid calendar day %', COALESCE(v_item ->> 'day', '<null>')
        USING ERRCODE = 'L5422';
    END;
    IF v_day IS NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: day is required' USING ERRCODE = 'L5422';
    END IF;

    IF jsonb_typeof(v_item -> 'is_bank_business_day') <> 'boolean'
       OR jsonb_typeof(v_item -> 'is_tax_business_day') <> 'boolean' THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: is_bank_business_day and is_tax_business_day must be booleans for %', v_day
        USING ERRCODE = 'L5422';
    END IF;

    v_is_bank    := (v_item ->> 'is_bank_business_day')::boolean;
    v_is_tax     := (v_item ->> 'is_tax_business_day')::boolean;
    v_holiday_he := NULLIF(btrim(v_item ->> 'holiday_name_he'), '');
    IF v_holiday_he IS NOT NULL AND char_length(v_holiday_he) > 40 THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: holiday_name_he exceeds 40 characters for %', v_day USING ERRCODE = 'L5422';
    END IF;

    INSERT INTO ledger.business_calendar (day, is_bank_business_day, is_tax_business_day, holiday_name_he)
    VALUES (v_day, v_is_bank, v_is_tax, v_holiday_he)
    ON CONFLICT (day) DO UPDATE
      SET is_bank_business_day = EXCLUDED.is_bank_business_day,
          is_tax_business_day  = EXCLUDED.is_tax_business_day,
          holiday_name_he      = EXCLUDED.holiday_name_he;

    v_count := v_count + 1;
    IF v_min_day IS NULL OR v_day < v_min_day THEN v_min_day := v_day; END IF;
    IF v_max_day IS NULL OR v_day > v_max_day THEN v_max_day := v_day; END IF;
  END LOOP;

  v_api_key_id := CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END;
  PERFORM ledger.append_audit_event(
    c.tenant_id,
    'BUSINESS_CALENDAR_UPSERTED',
    'business_calendar',
    c.tenant_id,
    c.actor_user_id,
    NULL,
    v_api_key_id,
    jsonb_build_object(
      'upserted_count', v_count,
      'min_day', v_min_day,
      'max_day', v_max_day
    )
  );

  RETURN jsonb_build_object(
    'upserted_count', v_count,
    'min_day', v_min_day,
    'max_day', v_max_day
  );
END;
$function$;

ALTER FUNCTION ledger.gw_business_calendar_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_business_calendar_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_business_calendar_upsert(jsonb) TO il_erp_tier3_post;

-- ============================================================================
-- 2. ledger.gw_tax_advance_rate_upsert(jsonb)
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger.gw_tax_advance_rate_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                 ledger.request_context;
  v_effective_from  date;
  v_effective_to    date;
  v_advance_mode    text;
  v_rate_bps        integer;
  v_fixed_agorot    bigint;
  v_ita_notice_ref  text;
  v_existing        ledger.tenant_tax_advance_rates%ROWTYPE;
  v_row             ledger.tenant_tax_advance_rates%ROWTYPE;
  v_today_il        date := (now() AT TIME ZONE 'Asia/Jerusalem')::date;
  v_action          text;
  v_api_key_id      uuid;
BEGIN
  PERFORM ledger.l6_guard('ledger.tenant_settings');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

  IF p_payload IS NULL OR jsonb_typeof(p_payload) <> 'object' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: payload must be a JSON object' USING ERRCODE = 'L5422';
  END IF;

  BEGIN
    v_effective_from := NULLIF(btrim(p_payload ->> 'effective_from'), '')::date;
    v_effective_to   := NULLIF(btrim(p_payload ->> 'effective_to'), '')::date;
  EXCEPTION WHEN others THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: invalid effective_from or effective_to date' USING ERRCODE = 'L5422';
  END;

  v_advance_mode   := COALESCE(NULLIF(upper(btrim(p_payload ->> 'advance_mode')), ''), 'PERCENT_OF_TURNOVER');
  v_ita_notice_ref := NULLIF(btrim(p_payload ->> 'ita_notice_ref'), '');

  IF v_effective_from IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: effective_from is required' USING ERRCODE = 'L5422';
  END IF;
  IF v_effective_to IS NOT NULL AND v_effective_to < v_effective_from THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: effective_to must be >= effective_from' USING ERRCODE = 'L5422';
  END IF;
  IF v_advance_mode NOT IN ('PERCENT_OF_TURNOVER', 'FIXED_AMOUNT') THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: advance_mode must be PERCENT_OF_TURNOVER or FIXED_AMOUNT' USING ERRCODE = 'L5422';
  END IF;
  IF v_ita_notice_ref IS NULL OR char_length(v_ita_notice_ref) > 40 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: ita_notice_ref is required (1..40 chars)' USING ERRCODE = 'L5422';
  END IF;

  IF p_payload ? 'rate_bps' AND jsonb_typeof(p_payload -> 'rate_bps') <> 'null' THEN
    IF (p_payload ->> 'rate_bps') !~ '^-?[0-9]+$' THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: rate_bps must be an integer' USING ERRCODE = 'L5422';
    END IF;
    v_rate_bps := (p_payload ->> 'rate_bps')::integer;
  END IF;

  IF p_payload ? 'fixed_amount_agorot' AND jsonb_typeof(p_payload -> 'fixed_amount_agorot') <> 'null' THEN
    IF (p_payload ->> 'fixed_amount_agorot') !~ '^-?[0-9]+$' THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: fixed_amount_agorot must be an integer' USING ERRCODE = 'L5422';
    END IF;
    v_fixed_agorot := (p_payload ->> 'fixed_amount_agorot')::bigint;
  END IF;

  IF v_advance_mode = 'PERCENT_OF_TURNOVER' THEN
    IF v_rate_bps IS NULL OR v_rate_bps < 0 OR v_rate_bps > 10000 OR v_fixed_agorot IS NOT NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: PERCENT_OF_TURNOVER requires rate_bps (0..10000) and no fixed_amount_agorot'
        USING ERRCODE = 'L5422';
    END IF;
  ELSE
    IF v_fixed_agorot IS NULL OR v_fixed_agorot < 0 OR v_rate_bps IS NOT NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: FIXED_AMOUNT requires fixed_amount_agorot (>= 0) and no rate_bps'
        USING ERRCODE = 'L5422';
    END IF;
  END IF;

  SELECT * INTO v_existing
    FROM ledger.tenant_tax_advance_rates r
   WHERE r.tenant_id = c.tenant_id
     AND r.effective_from = v_effective_from
   FOR UPDATE;

  IF FOUND THEN
    IF v_existing.effective_to IS NOT DISTINCT FROM v_effective_to
       AND v_existing.advance_mode = v_advance_mode
       AND v_existing.rate_bps IS NOT DISTINCT FROM v_rate_bps
       AND v_existing.fixed_amount_agorot IS NOT DISTINCT FROM v_fixed_agorot
       AND v_existing.ita_notice_ref = v_ita_notice_ref THEN
      v_row    := v_existing;
      v_action := 'unchanged';
    ELSE
      UPDATE ledger.tenant_tax_advance_rates
         SET effective_to        = v_effective_to,
             advance_mode        = v_advance_mode,
             rate_bps            = v_rate_bps,
             fixed_amount_agorot = v_fixed_agorot,
             ita_notice_ref      = v_ita_notice_ref
       WHERE tenant_id = c.tenant_id
         AND id = v_existing.id
       RETURNING * INTO v_row;
      v_action := 'updated';
    END IF;
  ELSE
    -- Close an open-ended prior rate when the new rate starts in the future (respecting tg_r3_advance_rate_history)
    IF v_effective_from - 1 >= v_today_il THEN
      UPDATE ledger.tenant_tax_advance_rates
         SET effective_to = v_effective_from - 1
       WHERE tenant_id = c.tenant_id
         AND effective_from < v_effective_from
         AND effective_to IS NULL;
    END IF;

    INSERT INTO ledger.tenant_tax_advance_rates (
      tenant_id, effective_from, effective_to, advance_mode,
      rate_bps, fixed_amount_agorot, ita_notice_ref, created_by
    )
    VALUES (
      c.tenant_id, v_effective_from, v_effective_to, v_advance_mode,
      v_rate_bps, v_fixed_agorot, v_ita_notice_ref, c.actor_user_id
    )
    RETURNING * INTO v_row;
    v_action := 'created';
  END IF;

  IF v_action <> 'unchanged' THEN
    v_api_key_id := CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END;
    PERFORM ledger.append_audit_event(
      c.tenant_id,
      'TAX_ADVANCE_RATE_UPSERTED',
      'tenant_tax_advance_rates',
      v_row.id,
      c.actor_user_id,
      NULL,
      v_api_key_id,
      jsonb_build_object(
        'action', v_action,
        'effective_from', v_row.effective_from,
        'effective_to', v_row.effective_to,
        'advance_mode', v_row.advance_mode,
        'rate_bps', v_row.rate_bps,
        'fixed_amount_agorot', v_row.fixed_amount_agorot,
        'ita_notice_ref', v_row.ita_notice_ref
      )
    );
  END IF;

  RETURN jsonb_build_object(
    'action', v_action,
    'id', v_row.id,
    'tenant_id', v_row.tenant_id,
    'effective_from', v_row.effective_from,
    'effective_to', v_row.effective_to,
    'advance_mode', v_row.advance_mode,
    'rate_bps', v_row.rate_bps,
    'fixed_amount_agorot', v_row.fixed_amount_agorot,
    'ita_notice_ref', v_row.ita_notice_ref
  );
END;
$function$;

ALTER FUNCTION ledger.gw_tax_advance_rate_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_tax_advance_rate_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_tax_advance_rate_upsert(jsonb) TO il_erp_tier3_post;

-- ============================================================================
-- 3. ledger.gw_vat_close_settlement(jsonb)
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger.gw_vat_close_settlement(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                   ledger.request_context;
  v_report_code       char(6);
  v_raw_code          text;
  v_lock_vat          boolean;
  v_allow_stale_6m    boolean;
  v_api_key_id        uuid;
  v_unlocked_cnt      integer := 0;
  v_locked_cnt        integer := 0;
  v_payment_id        uuid;
  v_sp                ledger.statutory_tax_payments%ROWTYPE;
BEGIN
  PERFORM ledger.l6_guard_irreversible('CLOSE_VAT_PERIOD_WITH_SETTLEMENT', 'treasury.statutory');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

  IF p_payload IS NULL OR jsonb_typeof(p_payload) <> 'object' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: payload must be a JSON object' USING ERRCODE = 'L5422';
  END IF;

  v_raw_code := COALESCE(
    NULLIF(btrim(p_payload ->> 'report_period_code'), ''),
    NULLIF(btrim(p_payload ->> 'vat_report_period'), '')
  );
  IF v_raw_code IS NULL OR v_raw_code !~ '^[0-9]{4}(0[1-9]|1[0-2])$' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: report_period_code must match YYYYMM' USING ERRCODE = 'L5422';
  END IF;
  v_report_code    := v_raw_code::char(6);
  v_lock_vat       := COALESCE((p_payload ->> 'lock_vat_period')::boolean, true);
  v_allow_stale_6m := COALESCE((p_payload ->> 'allow_stale_6m')::boolean, false);
  v_api_key_id     := CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END;

  -- Lock the VAT report period first when requested and still OPEN (enforces 0930 pending SHAAM gate)
  IF v_lock_vat THEN
    SELECT count(*) FILTER (WHERE fp.vat_status <> 'LOCKED')::integer
      INTO v_unlocked_cnt
      FROM ledger.fiscal_periods fp
     WHERE fp.tenant_id = c.tenant_id
       AND fp.period_kind = 'REGULAR'
       AND fp.vat_report_period = v_report_code;

    IF v_unlocked_cnt > 0 THEN
      v_locked_cnt := ledger.lock_vat_period(
        c.tenant_id,
        v_report_code,
        c.actor_user_id,
        v_allow_stale_6m,
        v_api_key_id
      );
    END IF;
  END IF;

  v_payment_id := ledger.close_vat_period_with_settlement(c.tenant_id, v_report_code);

  SELECT * INTO v_sp
    FROM ledger.statutory_tax_payments sp
   WHERE sp.tenant_id = c.tenant_id
     AND sp.id = v_payment_id;

  RETURN jsonb_build_object(
    'statutory_payment_id', v_sp.id,
    'tax_kind', v_sp.tax_kind,
    'report_period_code', btrim(v_sp.report_period_code),
    'fiscal_period_id', v_sp.fiscal_period_id,
    'due_day_rule', v_sp.due_day_rule,
    'due_date', v_sp.due_date,
    'vat_fact_count', v_sp.vat_fact_count,
    'vat_rounding_diff_agorot', v_sp.vat_rounding_diff_agorot,
    'amount_due_agorot', v_sp.amount_due_agorot,
    'accrual_je_id', v_sp.accrual_je_id,
    'status', v_sp.status,
    'locked_periods_count', v_locked_cnt
  );
END;
$function$;

ALTER FUNCTION ledger.gw_vat_close_settlement(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_vat_close_settlement(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_vat_close_settlement(jsonb) TO il_erp_tier3_post;

-- ============================================================================
-- 4. ledger.gw_tax_advance_accrue(jsonb)
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger.gw_tax_advance_accrue(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                   ledger.request_context;
  v_raw_code          text;
  v_report_code       char(6);
  v_wht_offset_agorot bigint := 0;
  v_approval_token_id uuid;
  v_payment_id        uuid;
  v_sp                ledger.statutory_tax_payments%ROWTYPE;
BEGIN
  PERFORM ledger.l6_guard_irreversible('POST_TAX_ADVANCE_ACCRUAL', 'finance.tax_advance_post');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

  IF p_payload IS NULL OR jsonb_typeof(p_payload) <> 'object' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: payload must be a JSON object' USING ERRCODE = 'L5422';
  END IF;

  v_raw_code := COALESCE(
    NULLIF(btrim(p_payload ->> 'report_period_code'), ''),
    NULLIF(btrim(p_payload ->> 'vat_report_period'), '')
  );
  IF v_raw_code IS NULL OR v_raw_code !~ '^[0-9]{4}(0[1-9]|1[0-2])$' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: report_period_code must match YYYYMM' USING ERRCODE = 'L5422';
  END IF;
  v_report_code := v_raw_code::char(6);

  IF p_payload ? 'wht_offset_agorot' AND jsonb_typeof(p_payload -> 'wht_offset_agorot') <> 'null' THEN
    IF (p_payload ->> 'wht_offset_agorot') !~ '^-?[0-9]+$' THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: wht_offset_agorot must be an integer' USING ERRCODE = 'L5422';
    END IF;
    v_wht_offset_agorot := (p_payload ->> 'wht_offset_agorot')::bigint;
  END IF;
  IF v_wht_offset_agorot < 0 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: wht_offset_agorot must be >= 0' USING ERRCODE = 'L5422';
  END IF;

  v_approval_token_id := NULLIF(btrim(p_payload ->> 'approval_token_id'), '')::uuid;

  v_payment_id := ledger.post_tax_advance_accrual(
    c.tenant_id,
    v_report_code,
    v_wht_offset_agorot,
    v_approval_token_id
  );

  SELECT * INTO v_sp
    FROM ledger.statutory_tax_payments sp
   WHERE sp.tenant_id = c.tenant_id
     AND sp.id = v_payment_id;

  RETURN jsonb_build_object(
    'statutory_payment_id', v_sp.id,
    'tax_kind', v_sp.tax_kind,
    'report_period_code', btrim(v_sp.report_period_code),
    'fiscal_period_id', v_sp.fiscal_period_id,
    'due_day_rule', v_sp.due_day_rule,
    'due_date', v_sp.due_date,
    'calculated_turnover_base_agorot', v_sp.calculated_turnover_base_agorot,
    'rate_bps_applied', v_sp.rate_bps_applied,
    'wht_receivable_offset_agorot', v_sp.wht_receivable_offset_agorot,
    'amount_due_agorot', v_sp.amount_due_agorot,
    'accrual_je_id', v_sp.accrual_je_id,
    'status', v_sp.status
  );
END;
$function$;

ALTER FUNCTION ledger.gw_tax_advance_accrue(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_tax_advance_accrue(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_tax_advance_accrue(jsonb) TO il_erp_tier3_post;

-- ============================================================================
-- 5. ledger.gw_fiscal_period_close(jsonb)
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger.gw_fiscal_period_close(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                   ledger.request_context;
  v_fiscal_period_id  uuid;
  v_target_status     text;
  v_api_key_id        uuid;
  v_before            ledger.fiscal_periods%ROWTYPE;
  v_after             ledger.fiscal_periods%ROWTYPE;
BEGIN
  PERFORM ledger.l6_guard_irreversible('CLOSE_PERIOD', 'ledger.close_period');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

  IF p_payload IS NULL OR jsonb_typeof(p_payload) <> 'object' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: payload must be a JSON object' USING ERRCODE = 'L5422';
  END IF;

  BEGIN
    v_fiscal_period_id := NULLIF(btrim(p_payload ->> 'fiscal_period_id'), '')::uuid;
  EXCEPTION WHEN others THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: invalid fiscal_period_id' USING ERRCODE = 'L5422';
  END;
  IF v_fiscal_period_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: fiscal_period_id is required' USING ERRCODE = 'L5422';
  END IF;

  v_target_status := COALESCE(NULLIF(upper(btrim(p_payload ->> 'target_status')), ''), 'CLOSED');
  IF v_target_status NOT IN ('SOFT_CLOSED', 'CLOSED') THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: target_status must be SOFT_CLOSED or CLOSED' USING ERRCODE = 'L5422';
  END IF;

  SELECT * INTO v_before
    FROM ledger.fiscal_periods fp
   WHERE fp.tenant_id = c.tenant_id
     AND fp.id = v_fiscal_period_id
   FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'NOT_FOUND: fiscal_period %', v_fiscal_period_id USING ERRCODE = 'P0002';
  END IF;

  IF v_before.period_kind <> 'REGULAR' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: only REGULAR fiscal periods can be closed via this endpoint (got %)', v_before.period_kind
      USING ERRCODE = 'L5422';
  END IF;

  v_api_key_id := CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END;

  -- Calls ledger.close_period (audited, never lowers status per 0792, refuses pending SHAAM docs per 0930)
  PERFORM ledger.close_period(
    c.tenant_id,
    v_fiscal_period_id,
    v_target_status,
    c.actor_user_id,
    v_api_key_id
  );

  SELECT * INTO v_after
    FROM ledger.fiscal_periods fp
   WHERE fp.tenant_id = c.tenant_id
     AND fp.id = v_fiscal_period_id;

  RETURN jsonb_build_object(
    'fiscal_period_id', v_after.id,
    'period_code', v_after.period_code,
    'period_kind', v_after.period_kind,
    'previous_gl_status', v_before.gl_status,
    'gl_status', v_after.gl_status,
    'vat_status', v_after.vat_status,
    'start_date', v_after.start_date,
    'end_date', v_after.end_date
  );
END;
$function$;

ALTER FUNCTION ledger.gw_fiscal_period_close(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_fiscal_period_close(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_fiscal_period_close(jsonb) TO il_erp_tier3_post;

-- ============================================================================
-- 6. ledger.gw_export_form6111(jsonb)
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger.gw_export_form6111(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                 ledger.request_context;
  v_tax_year        integer;
  v_fiscal_year_id  uuid;
  v_fy              ledger.fiscal_years%ROWTYPE;
  v_lines           jsonb := '[]'::jsonb;
  v_flat_lines      jsonb := '[]'::jsonb;
  v_assets_total    bigint := 0;
  v_liab_eq_total   bigint := 0;
  v_pnl_profit      bigint := 0;
  v_unmapped_rows   integer := 0;
  v_balance_diff    bigint := 0;
  v_is_balanced     boolean := true;
BEGIN
  PERFORM ledger.l6_guard('reports.form_6111');
  c := ledger.l5_ctx();

  IF p_payload IS NULL OR jsonb_typeof(p_payload) <> 'object' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: payload must be a JSON object' USING ERRCODE = 'L5422';
  END IF;

  IF p_payload ? 'tax_year' AND jsonb_typeof(p_payload -> 'tax_year') <> 'null' THEN
    IF (p_payload ->> 'tax_year') !~ '^[0-9]{4}$' THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: tax_year must be a 4-digit year' USING ERRCODE = 'L5422';
    END IF;
    v_tax_year := (p_payload ->> 'tax_year')::integer;
  END IF;

  IF p_payload ? 'fiscal_year_id' AND jsonb_typeof(p_payload -> 'fiscal_year_id') <> 'null' THEN
    BEGIN
      v_fiscal_year_id := NULLIF(btrim(p_payload ->> 'fiscal_year_id'), '')::uuid;
    EXCEPTION WHEN others THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: invalid fiscal_year_id' USING ERRCODE = 'L5422';
    END;
  END IF;

  IF v_tax_year IS NULL AND v_fiscal_year_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: tax_year or fiscal_year_id is required' USING ERRCODE = 'L5422';
  END IF;

  SELECT * INTO v_fy
    FROM ledger.fiscal_years fy
   WHERE fy.tenant_id = c.tenant_id
     AND (v_fiscal_year_id IS NULL OR fy.id = v_fiscal_year_id)
     AND (v_tax_year IS NULL OR fy.tax_year = v_tax_year)
   LIMIT 1;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'NOT_FOUND: fiscal year not found' USING ERRCODE = 'P0002';
  END IF;

  IF NOT ledger.cpa_report_gate(CURRENT_USER::text) THEN
    RETURN jsonb_build_object(
      'export_type', 'FORM_6111',
      'fiscal_year_id', v_fy.id,
      'tax_year', v_fy.tax_year,
      'period_from', v_fy.start_date,
      'period_to', v_fy.end_date,
      'summary', jsonb_build_object(
        'assets_total_agorot', 0,
        'liab_equity_total_agorot', 0,
        'pnl_profit_agorot', 0,
        'unmapped_rows', 0,
        'balance_diff_agorot', 0,
        'is_balanced', true,
        'line_count', 0
      ),
      'lines', '[]'::jsonb,
      'flat_lines', '[]'::jsonb,
      'report_end_marker', '*** סוף הפלט ***'
    );
  END IF;

  SELECT COALESCE(
           jsonb_agg(
             jsonb_build_object(
               'row_no', r.row_no,
               'statement_section', r.statement_section,
               'form_6111_code', r.form_6111_code,
               'description_he', r.description_he,
               'mapping_status', r.mapping_status,
               'amount_signed_agorot', r.amount_signed_agorot,
               'accounts_count', r.accounts_count,
               'account_nos', r.account_nos
             )
             ORDER BY r.row_no
           ),
           '[]'::jsonb
         ),
         COALESCE(
           jsonb_agg(
             format(
               '%s|%s|%s|%s',
               COALESCE(r.form_6111_code, '0000'),
               r.statement_section,
               r.amount_signed_agorot::text,
               COALESCE(r.mapping_status, 'MAPPED')
             )
             ORDER BY r.row_no
           ),
           '[]'::jsonb
         ),
         COALESCE(max(r.assets_total_agorot), 0)::bigint,
         COALESCE(max(r.liab_equity_total_agorot), 0)::bigint,
         COALESCE(max(r.pnl_profit_agorot), 0)::bigint,
         COALESCE(max(r.unmapped_rows), 0)::integer,
         COALESCE(max(r.balance_diff_agorot), 0)::bigint,
         COALESCE(bool_and(r.is_balanced), true)
    INTO v_lines, v_flat_lines, v_assets_total, v_liab_eq_total, v_pnl_profit, v_unmapped_rows, v_balance_diff, v_is_balanced
    FROM ledger.v_form_6111_report r
   WHERE r.tenant_id = c.tenant_id
     AND r.tax_year = v_fy.tax_year
     AND r.row_no > 0;

  RETURN jsonb_build_object(
    'export_type', 'FORM_6111',
    'fiscal_year_id', v_fy.id,
    'tax_year', v_fy.tax_year,
    'period_from', v_fy.start_date,
    'period_to', v_fy.end_date,
    'summary', jsonb_build_object(
      'assets_total_agorot', v_assets_total,
      'liab_equity_total_agorot', v_liab_eq_total,
      'pnl_profit_agorot', v_pnl_profit,
      'unmapped_rows', v_unmapped_rows,
      'balance_diff_agorot', v_balance_diff,
      'is_balanced', v_is_balanced,
      'line_count', jsonb_array_length(v_lines)
    ),
    'lines', v_lines,
    'flat_lines', v_flat_lines,
    'report_end_marker', '*** סוף הפלט ***'
  );
END;
$function$;

ALTER FUNCTION ledger.gw_export_form6111(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_export_form6111(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_export_form6111(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;
