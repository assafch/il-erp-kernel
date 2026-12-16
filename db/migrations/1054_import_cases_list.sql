-- Read-only list gateway for Import Cases (GET /v1/import/cases).
CREATE OR REPLACE FUNCTION ledger.gw_import_cases_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c         ledger.request_context;
  v_f       jsonb := COALESCE(p_filter, '{}'::jsonb);
  v_status  text := NULLIF(btrim(v_f ->> 'status'), '');
  v_search  text := NULLIF(btrim(v_f ->> 'search'), '');
  v_limit   int := LEAST(GREATEST(COALESCE((v_f ->> 'limit')::int, 200), 1), 500);
  v_offset  int := GREATEST(COALESCE((v_f ->> 'offset')::int, 0), 0);
  v_rows    jsonb;
BEGIN
  PERFORM ledger.l6_guard('docs.read');
  c := ledger.l5_ctx();

  SELECT COALESCE(jsonb_agg(row_obj), '[]'::jsonb)
    INTO v_rows
    FROM (
      SELECT jsonb_build_object(
        'id',                            ic.id::text,
        'import_no',                     ic.import_no,
        'supplier_id',                   ic.supplier_id::text,
        'supplier_name',                 s.legal_name,
        'customs_broker_supplier_id',    ic.customs_broker_supplier_id::text,
        'customs_broker_name',           sb.legal_name,
        'destination_warehouse_id',      ic.destination_warehouse_id::text,
        'warehouse_code',                w.warehouse_code,
        'warehouse_name',                w.warehouse_name,
        'incoterms',                     ic.incoterms,
        'origin_country_code',           btrim(ic.origin_country_code),
        'trade_agreement',               ic.trade_agreement,
        'transport_doc_kind',            ic.transport_doc_kind,
        'transport_doc_no',              ic.transport_doc_no,
        'currency_code',                 btrim(ic.currency_code),
        'status',                        ic.status,
        'fob_total_fx_minor',            ic.fob_total_fx_minor,
        'fob_total_base_agorot',         ic.fob_total_base_agorot,
        'estimated_landed_costs_agorot', ic.estimated_landed_costs_agorot,
        'actual_landed_costs_agorot',    ic.actual_landed_costs_agorot,
        'reopen_count',                  ic.reopen_count,
        'reopen_reason',                 ic.reopen_reason,
        'created_at',                    ic.created_at::text
      ) AS row_obj
        FROM ledger.import_cases ic
        LEFT JOIN ledger.suppliers s
          ON s.tenant_id = ic.tenant_id AND s.id = ic.supplier_id
        LEFT JOIN ledger.suppliers sb
          ON sb.tenant_id = ic.tenant_id AND sb.id = ic.customs_broker_supplier_id
        LEFT JOIN ledger.warehouses w
          ON w.tenant_id = ic.tenant_id AND w.id = ic.destination_warehouse_id
       WHERE ic.tenant_id = c.tenant_id
         AND (v_status IS NULL OR ic.status = v_status)
         AND (
           v_search IS NULL
           OR ic.import_no ILIKE '%' || v_search || '%'
           OR COALESCE(s.legal_name, '') ILIKE '%' || v_search || '%'
           OR COALESCE(ic.transport_doc_no, '') ILIKE '%' || v_search || '%'
         )
       ORDER BY ic.import_no DESC, ic.id DESC
       LIMIT v_limit OFFSET v_offset
    ) sub;

  RETURN jsonb_build_object(
    'import_cases', v_rows,
    'count',        jsonb_array_length(v_rows)
  );
END;
$function$;

ALTER FUNCTION ledger.gw_import_cases_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_import_cases_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_import_cases_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;
