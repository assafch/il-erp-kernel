-- Read-only master list gateway for tenant payment terms (GET /v1/master/payment-terms).
CREATE OR REPLACE FUNCTION ledger.gw_master_payment_terms_list(p_filter jsonb DEFAULT '{}'::jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c         ledger.request_context;
  v_f       jsonb := COALESCE(p_filter, '{}'::jsonb);
  v_id      uuid := NULLIF(v_f ->> 'id', '')::uuid;
  v_code    text := NULLIF(btrim(v_f ->> 'term_code'), '');
  v_active  boolean := CASE WHEN v_f ? 'is_active' THEN (v_f ->> 'is_active')::boolean ELSE NULL END;
  v_limit   int := LEAST(GREATEST(COALESCE((v_f ->> 'limit')::int, 100), 1), 500);
  v_offset  int := GREATEST(COALESCE((v_f ->> 'offset')::int, 0), 0);
  v_rows    jsonb;
BEGIN
  PERFORM ledger.l6_guard('ledger.read');
  c := ledger.l5_ctx();

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb)
    INTO v_rows
    FROM (
      SELECT jsonb_build_object(
        'id',              pt.id::text,
        'term_code',       pt.term_code,
        'term_name',       pt.term_name,
        'basis',           pt.basis,
        'months_offset',   pt.months_offset,
        'days_offset',     pt.days_offset,
        'base_date_mode',  pt.base_date_mode,
        'term_convention', pt.term_convention,
        'is_active',       pt.is_active
      ) AS row_obj
        FROM ledger.payment_terms pt
       WHERE pt.tenant_id = c.tenant_id
         AND (v_id IS NULL OR pt.id = v_id)
         AND (v_code IS NULL OR pt.term_code = v_code)
         AND (v_active IS NULL OR pt.is_active = v_active)
       ORDER BY pt.term_code ASC, pt.id ASC
       LIMIT v_limit OFFSET v_offset
    ) sub;

  RETURN jsonb_build_object(
    'payment_terms', v_rows,
    'count',         jsonb_array_length(v_rows)
  );
END;
$function$;

ALTER FUNCTION ledger.gw_master_payment_terms_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_master_payment_terms_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_master_payment_terms_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;
