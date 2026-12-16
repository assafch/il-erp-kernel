-- ============================================================================
-- 0912 — BH-128: the cheque endorsement guard and four more functions use the Israeli date, not the session date.
--
-- Defect class (BH-12, BH-124): the kernel does not pin the session time zone (the server default is deployment
-- config: UTC on the usual cloud images). CURRENT_DATE, a timestamptz::date cast and extract(year FROM now()) give the
-- date or year of the session zone; near Israeli midnight they differ from the Israeli date by one day (or one year
-- on 31 December / 1 January). Every statutory date of the kernel is an Israeli date.
-- Fix: the expression (now() AT TIME ZONE 'Asia/Jerusalem'), written inline as in 0890 to 0894. Nothing else changes.
--
-- Functions (each: started from pg_get_functiondef on a DB migrated through 0894; signature, owner, SECURITY setting,
-- volatility, search_path and grants kept):
--   ledger.tg_checks_endorsement_guard (BH-128): the cash-law threshold row in force today (effective_from /
--     effective_to of ledger.cash_law_thresholds) for the endorsement limit of a cheque. Two CURRENT_DATE reads.
--   ledger._l6d_seed_kms_keys: the retention tax year of the first AP_ATTACHMENTS key of a new tenant.
--   ledger.tg_l6d_ap_inbox_files_kms_fill: the AP_ATTACHMENTS key of the current tax year for a new inbox file.
--   ledger._l6d_kms_change_payload: the default retention tax year of an AP_ATTACHMENTS key change.
--     (these three read extract(year FROM now()): the session year; a tax year is an Israeli calendar year, and the
--     retain_until default of ledger.ap_inbox_files already uses the Israeli year)
--   ledger.trace_serial: the event date of an RMA row (rma_orders.created_at::date) in the serial trace; the other
--     rows of the trace carry movement_date, an Israeli date.
--
-- Search used on every function body of the ledger schema: CURRENT_DATE, LOCALTIMESTAMP, LOCALTIME, CURRENT_TIME,
-- now()::date and the other <function>()::date / ::timestamp casts, CURRENT_TIMESTAMP::date, <column>_at::date,
-- extract(<date field> FROM now()), to_char(now(), ...), date_trunc(..., now()), and the argument defaults.
-- Reviewed and NOT changed:
--   ledger.r4_register_consumer_cancellation: inserts CURRENT_DATE only as a placeholder for the NOT NULL column
--     refund_deadline_date; the BEFORE INSERT trigger tg_consumer_cancellation_set_deadline overwrites it from
--     cancellation_received_at in Asia/Jerusalem. The session zone does not change the stored row.
--   extract(EPOCH FROM clock_timestamp()) in ledger.gen_uuid_v7, ledger.r4_standards_audit_manifest and
--     ledger.execute_recall_drill: an epoch is the same instant in every zone.
--   Views are not function bodies and are not changed here (reported to the owner): CURRENT_DATE in
--     v_ar_ap_aging (the age buckets and period_from / period_to), v_bank_unreconciled_gl_lines, v_cpa_customer_obligo,
--     v_cpa_grni_unbilled_receipts, v_cpa_unbilled_deliveries (period_from / period_to) and
--     v_blanket_order_utilization (is_past_valid_to).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE OR REPLACE FUNCTION ledger.tg_checks_endorsement_guard()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v_limit BIGINT;
BEGIN
  IF NEW.endorsement_count > 1 THEN
    RAISE EXCEPTION 'CASH_LAW_ENDORSEMENT_COUNT: Check cannot be endorsed more than once (got %)', NEW.endorsement_count
      USING ERRCODE = '23514';
  END IF;

  IF NEW.endorsement_count = 1 THEN
    SELECT COALESCE(MAX(endorsement_limit_agorot), 1000000) INTO v_limit
      FROM ledger.cash_law_thresholds
     WHERE deal_party_kind = 'DEALER_ANY'
       -- 0912 (BH-128): the row in force on the Israeli date, not on the session date
       AND (now() AT TIME ZONE 'Asia/Jerusalem')::date >= effective_from
       AND (effective_to IS NULL OR (now() AT TIME ZONE 'Asia/Jerusalem')::date <= effective_to);

    IF NEW.base_agorot > v_limit THEN
      IF NEW.endorser_name IS NULL OR NEW.endorser_id IS NULL
         OR NEW.endorsee_name IS NULL OR NEW.endorsee_id IS NULL THEN
        RAISE EXCEPTION 'CASH_LAW_ENDORSEMENT_OVER_10K: Check above % agorot requires endorser & endorsee full name and valid ID',
          v_limit
          USING ERRCODE = '23514';
      END IF;
    END IF;
  END IF;

  RETURN NEW;
END;
$function$;
ALTER FUNCTION ledger.tg_checks_endorsement_guard() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.tg_checks_endorsement_guard() FROM PUBLIC;

CREATE OR REPLACE FUNCTION ledger._l6d_seed_kms_keys(p_tenant_id uuid, p_environment text)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
BEGIN
  -- P3 (0364): MFA_SECRETS joins the tenant seed (was I3's lazy fill)
  INSERT INTO ledger.tenant_kms_keys (tenant_id, environment, key_purpose, retention_tax_year, key_version, kms_provider, kms_key_ref)
  SELECT p_tenant_id, p_environment, p.purpose,
         CASE WHEN p.purpose = 'AP_ATTACHMENTS' THEN extract(year FROM (now() AT TIME ZONE 'Asia/Jerusalem'))::smallint END,
         1, 'LOCAL_HSM_PKCS11',
         format('pkcs11:token=il-erp-local;object=%s-%s-v1', p_tenant_id, lower(p.purpose))
    FROM unnest(ARRAY['SECRETS_VAULT','OAUTH_SECRETS','AP_ATTACHMENTS','MFA_SECRETS']) AS p(purpose)
   WHERE NOT EXISTS (SELECT 1 FROM ledger.tenant_kms_keys k
                      WHERE k.tenant_id = p_tenant_id AND k.environment = p_environment
                        AND k.key_purpose = p.purpose AND k.key_version = 1);
END;
$function$;
ALTER FUNCTION ledger._l6d_seed_kms_keys(p_tenant_id uuid, p_environment text) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._l6d_seed_kms_keys(p_tenant_id uuid, p_environment text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION ledger.tg_l6d_ap_inbox_files_kms_fill()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
BEGIN
  IF NEW.kms_key_version IS NULL THEN
    -- the ACTIVE key of the current tax year first, else the newest ACTIVE AP_ATTACHMENTS key
    SELECT k.key_version INTO NEW.kms_key_version FROM ledger.tenant_kms_keys k
     WHERE k.tenant_id = NEW.tenant_id AND k.environment = NEW.environment AND k.key_purpose = 'AP_ATTACHMENTS'
       AND k.status = 'ACTIVE'
     ORDER BY (k.retention_tax_year = extract(year FROM (now() AT TIME ZONE 'Asia/Jerusalem'))::smallint) DESC, k.key_version DESC
     LIMIT 1;
  END IF;
  RETURN NEW;
END;
$function$;
ALTER FUNCTION ledger.tg_l6d_ap_inbox_files_kms_fill() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.tg_l6d_ap_inbox_files_kms_fill() FROM PUBLIC;

CREATE OR REPLACE FUNCTION ledger._l6d_kms_change_payload(t ledger.tenants, p_change jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v_op      text := p_change ->> 'op';
  v_purpose text := p_change ->> 'key_purpose';
  v_year    smallint;
  v_ver     integer;
  v_active  ledger.tenant_kms_keys;
  v_target  ledger.tenant_kms_keys;
  v_max     integer;
  v_dek     bytea;
  v_sdek    bytea;
  v_prot    date;
BEGIN
  PERFORM ledger._l6d_change_keys_check(p_change, ARRAY['op','key_purpose','retention_tax_year','key_version','kms_provider',
            'kms_key_ref','secondary_wrap_provider','secondary_key_ref','wrapped_dek_hex','secondary_wrapped_dek_hex',
            'protects_until']);
  IF v_op IS NULL OR v_op NOT IN ('PROVISION','ROTATE','RETIRE','SHRED') THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: op must be PROVISION, ROTATE, RETIRE or SHRED' USING ERRCODE = 'L5422';
  END IF;
  IF v_purpose IS NULL OR v_purpose NOT IN ('SECRETS_VAULT','OAUTH_SECRETS','MFA_SECRETS','CRM_CONSENT_HMAC','AP_ATTACHMENTS',
                                            'BACKUP_ENCRYPT') THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: unknown key_purpose %', v_purpose USING ERRCODE = 'L5422';
  END IF;
  BEGIN
    v_year := CASE WHEN v_purpose = 'AP_ATTACHMENTS'
                   THEN COALESCE((p_change ->> 'retention_tax_year')::smallint, extract(year FROM (now() AT TIME ZONE 'Asia/Jerusalem'))::smallint) END;
    v_ver  := (p_change ->> 'key_version')::integer;
    v_dek  := decode(p_change ->> 'wrapped_dek_hex', 'hex');
    v_sdek := decode(p_change ->> 'secondary_wrapped_dek_hex', 'hex');
    v_prot := (p_change ->> 'protects_until')::date;
  EXCEPTION WHEN others THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: retention_tax_year / key_version are integers, protects_until a date, DEKs hex'
      USING ERRCODE = 'L5422';
  END;
  IF v_purpose <> 'AP_ATTACHMENTS' AND p_change ? 'retention_tax_year' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: retention_tax_year is only for AP_ATTACHMENTS keys' USING ERRCODE = 'L5422';
  END IF;

  SELECT * INTO v_active FROM ledger.tenant_kms_keys k
   WHERE k.tenant_id = t.id AND k.environment = t.environment AND k.key_purpose = v_purpose
     AND COALESCE(k.retention_tax_year, 0) = COALESCE(v_year, 0) AND k.status = 'ACTIVE';
  SELECT max(k.key_version) INTO v_max FROM ledger.tenant_kms_keys k
   WHERE k.tenant_id = t.id AND k.environment = t.environment AND k.key_purpose = v_purpose;

  IF v_op IN ('PROVISION','ROTATE') THEN
    IF v_ver IS NOT NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: the server picks the new key_version' USING ERRCODE = 'L5422';
    END IF;
    IF (p_change ->> 'kms_provider') IS NULL OR (p_change ->> 'kms_key_ref') IS NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: kms_provider and kms_key_ref are required' USING ERRCODE = 'L5422';
    END IF;
    IF v_op = 'PROVISION' AND v_active.id IS NOT NULL THEN
      RAISE EXCEPTION 'KMS_KEY_EXISTS: % already has ACTIVE version % (use ROTATE)', v_purpose, v_active.key_version
        USING ERRCODE = 'L5409';
    END IF;
    IF v_op = 'ROTATE' AND v_active.id IS NULL THEN
      RAISE EXCEPTION 'KMS_NO_ACTIVE_KEY: % has no ACTIVE key to rotate (use PROVISION)', v_purpose USING ERRCODE = 'L5409';
    END IF;
    IF v_op = 'ROTATE' AND EXISTS (SELECT 1 FROM ledger.tenant_kms_keys k
                                    WHERE k.tenant_id = t.id AND k.environment = t.environment AND k.key_purpose = v_purpose
                                      AND COALESCE(k.retention_tax_year, 0) = COALESCE(v_year, 0) AND k.status = 'ROTATING') THEN
      RAISE EXCEPTION 'KMS_ROTATION_IN_PROGRESS: retire the ROTATING % key (after re-wrapping) before the next rotation', v_purpose
        USING ERRCODE = 'L5409';
    END IF;
    RETURN jsonb_strip_nulls(jsonb_build_object(
      'action', 'ROTATE_KMS_KEY', 'tenant_id', t.id::text, 'environment', t.environment, 'op', v_op,
      'key_purpose', v_purpose, 'retention_tax_year', v_year,
      'from_version', v_active.key_version, 'new_version', COALESCE(v_max, 0) + 1,
      'kms_provider', p_change ->> 'kms_provider', 'kms_key_ref', p_change ->> 'kms_key_ref',
      'secondary_wrap_provider', p_change ->> 'secondary_wrap_provider', 'secondary_key_ref', p_change ->> 'secondary_key_ref',
      'wrapped_dek_hex', encode(v_dek, 'hex'), 'secondary_wrapped_dek_hex', encode(v_sdek, 'hex'),
      'protects_until', v_prot::text));
  END IF;

  -- RETIRE / SHRED name one existing version
  IF v_ver IS NULL OR (p_change - 'op' - 'key_purpose' - 'key_version' - 'retention_tax_year') <> '{}'::jsonb THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: % takes key_purpose, key_version (and retention_tax_year for AP_ATTACHMENTS) only', v_op
      USING ERRCODE = 'L5422';
  END IF;
  SELECT * INTO v_target FROM ledger.tenant_kms_keys k
   WHERE k.tenant_id = t.id AND k.environment = t.environment AND k.key_purpose = v_purpose AND k.key_version = v_ver;
  IF v_target.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: % key version %', v_purpose, v_ver USING ERRCODE = 'P0002';
  END IF;
  IF v_op = 'RETIRE' AND v_target.status <> 'ROTATING' THEN
    RAISE EXCEPTION 'KMS_LIFECYCLE: only a ROTATING key is retired (version % is %)', v_ver, v_target.status USING ERRCODE = 'L5409';
  END IF;
  IF v_op = 'SHRED' AND v_target.status <> 'RETIRED' THEN
    RAISE EXCEPTION 'KMS_LIFECYCLE: only a RETIRED key is shredded (version % is %)', v_ver, v_target.status USING ERRCODE = 'L5409';
  END IF;
  RETURN jsonb_strip_nulls(jsonb_build_object(
    'action', 'ROTATE_KMS_KEY', 'tenant_id', t.id::text, 'environment', t.environment, 'op', v_op,
    'key_purpose', v_purpose, 'retention_tax_year', v_target.retention_tax_year, 'key_version', v_ver,
    'kms_key_id', v_target.id::text, 'kms_provider', v_target.kms_provider, 'kms_key_ref', v_target.kms_key_ref,
    'from_status', v_target.status));
END;
$function$;
ALTER FUNCTION ledger._l6d_kms_change_payload(t ledger.tenants, p_change jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._l6d_kms_change_payload(t ledger.tenants, p_change jsonb) FROM PUBLIC;

CREATE OR REPLACE FUNCTION ledger.trace_serial(p_tenant_id uuid, p_item_id uuid, p_serial_no text)
 RETURNS TABLE(seq bigint, event_date date, event_kind text, document_id uuid, doc_type text, doc_no character varying, document_line_id uuid, movement_id uuid, warehouse_id uuid, qty_delta_scaled4 bigint, rma_id uuid, rma_no character varying, rma_status text, current_status text)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'inventory.read');   -- L6 S3 (0320): READ
  PERFORM ledger.require_tenant(p_tenant_id);
  RETURN QUERY
  WITH ev AS (
    SELECT m.movement_date AS ed, m.movement_seq AS ms, m.movement_kind::text AS ek, d.id AS did, d.doc_type::text AS dt, d.doc_no AS dn,
           dl.id AS lid, m.id AS mid, m.warehouse_id AS wid, m.qty_delta_scaled4 AS q,
           NULL::uuid AS rid, NULL::varchar(20) AS rno, NULL::text AS rst
      FROM ledger.document_lines dl
      JOIN ledger.documents d ON d.tenant_id = dl.tenant_id AND d.id = dl.document_id AND d.status = 'FINALIZED'
      JOIN ledger.inventory_movements m ON m.tenant_id = dl.tenant_id AND m.source_document_line_id = dl.id
     WHERE dl.tenant_id = p_tenant_id AND dl.item_id = p_item_id AND NULLIF(btrim(dl.serial_number), '') = p_serial_no
    UNION ALL
    SELECT (r.created_at AT TIME ZONE 'Asia/Jerusalem')::date, NULL::bigint, 'RMA_' || r.rma_kind, r.return_doc_id, NULL, NULL, r.source_line_id, NULL, r.warehouse_id, NULL,
           r.id, r.rma_no, r.status
      FROM ledger.rma_orders r
     WHERE r.tenant_id = p_tenant_id AND r.item_id = p_item_id AND r.serial_no = p_serial_no)
  SELECT row_number() OVER (ORDER BY ev.ed, ev.ms NULLS LAST, ev.rid)::bigint, ev.ed, ev.ek, ev.did, ev.dt, ev.dn, ev.lid, ev.mid, ev.wid, ev.q,
         ev.rid, ev.rno, ev.rst,
         (SELECT s.status FROM ledger.inventory_serials s WHERE s.tenant_id = p_tenant_id AND s.item_id = p_item_id AND s.serial_no = p_serial_no)
    FROM ev
   ORDER BY 1;
END;
$function$;
ALTER FUNCTION ledger.trace_serial(p_tenant_id uuid, p_item_id uuid, p_serial_no text) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.trace_serial(p_tenant_id uuid, p_item_id uuid, p_serial_no text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.trace_serial(p_tenant_id uuid, p_item_id uuid, p_serial_no text) TO il_erp_tier1_ro;
GRANT EXECUTE ON FUNCTION ledger.trace_serial(p_tenant_id uuid, p_item_id uuid, p_serial_no text) TO il_erp_tier2_draft;
GRANT EXECUTE ON FUNCTION ledger.trace_serial(p_tenant_id uuid, p_item_id uuid, p_serial_no text) TO il_erp_tier2_issue;
GRANT EXECUTE ON FUNCTION ledger.trace_serial(p_tenant_id uuid, p_item_id uuid, p_serial_no text) TO il_erp_tier3_post;
GRANT EXECUTE ON FUNCTION ledger.trace_serial(p_tenant_id uuid, p_item_id uuid, p_serial_no text) TO il_erp_cpa_auditor;
