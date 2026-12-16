-- ============================================================================
-- il-erp-kernel | Layer 5 infrastructure lane
-- Migration 0112: ENABLE + FORCE RLS (same p_tenant_iso policy as Rings 1-4),
--                 BEFORE TRUNCATE blocks, and row guards:
--   * #4  backup_verification_runs: written only inside il_erp_guard functions;
--         sealed (no UPDATE / DELETE by anyone) once VERIFIED or FAILED.
--   * #15 tenant results, #16 statutory notices: append-only (no UPDATE/DELETE).
--   * #1, #19, #10, #11, #12: written only inside il_erp_guard functions;
--         identity columns immutable; deliveries deletable only after retain_until.
-- Guards are SECURITY INVOKER: current_user = 'il_erp_guard' is reachable only
-- from inside an il_erp_guard SECURITY DEFINER function (Ring 1 pattern).
-- ============================================================================

SET LOCAL ROLE il_erp_owner;

-- ----------------------------------------------------------------------------
-- 1. RLS + TRUNCATE block on the 6 tenant tables
-- ----------------------------------------------------------------------------
DO $$
DECLARE
  v_tbl TEXT;
BEGIN
  FOREACH v_tbl IN ARRAY ARRAY[
    'backup_verification_tenant_results','tenant_statutory_notices','tenant_accessibility_settings',
    'webhook_endpoints','webhook_endpoint_secrets','webhook_deliveries'
  ] LOOP
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ROW LEVEL SECURITY;', v_tbl);
    EXECUTE format('ALTER TABLE ledger.%I FORCE  ROW LEVEL SECURITY;', v_tbl);
    EXECUTE format(
      'CREATE POLICY p_tenant_iso ON ledger.%I FOR ALL
         USING      (tenant_id = ledger.current_tenant_id())
         WITH CHECK (tenant_id = ledger.current_tenant_id());',
      v_tbl
    );
  END LOOP;

  -- TRUNCATE is blocked on every table of this lane, cluster tables included
  FOREACH v_tbl IN ARRAY ARRAY[
    'kernel_vendor_identity','backup_verification_runs',
    'backup_verification_tenant_results','tenant_statutory_notices','tenant_accessibility_settings',
    'webhook_endpoints','webhook_endpoint_secrets','webhook_deliveries'
  ] LOOP
    EXECUTE format(
      'CREATE TRIGGER trg_%I_no_truncate BEFORE TRUNCATE ON ledger.%I
         FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate();',
      v_tbl, v_tbl
    );
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ALWAYS TRIGGER trg_%I_no_truncate;', v_tbl, v_tbl);
  END LOOP;
END
$$;

-- ----------------------------------------------------------------------------
-- 2. Append-only tables (#15, #16): INSERT only inside il_erp_guard functions,
--    UPDATE / DELETE refused for everyone (the guard included).
-- ----------------------------------------------------------------------------
CREATE FUNCTION ledger.tg_l5i_append_only()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF current_user <> 'il_erp_guard' THEN
      RAISE EXCEPTION 'L5I_GUARDED_WRITE: % rows are written only by the kernel functions (caller=%)', TG_TABLE_NAME, current_user
        USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'L5I_APPEND_ONLY: % is append-only (% refused)', TG_TABLE_NAME, TG_OP
    USING ERRCODE = '42501';
END;
$$;

CREATE TRIGGER trg_bvtr_append_only BEFORE INSERT OR UPDATE OR DELETE ON ledger.backup_verification_tenant_results
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l5i_append_only();
ALTER TABLE ledger.backup_verification_tenant_results ENABLE ALWAYS TRIGGER trg_bvtr_append_only;

CREATE TRIGGER trg_tsn_append_only BEFORE INSERT OR UPDATE OR DELETE ON ledger.tenant_statutory_notices
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l5i_append_only();
ALTER TABLE ledger.tenant_statutory_notices ENABLE ALWAYS TRIGGER trg_tsn_append_only;

-- #15 rows may only attach to a run that is still RUNNING
CREATE FUNCTION ledger.tg_l5i_bvtr_run_open()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_status TEXT;
BEGIN
  SELECT status INTO v_status FROM ledger.backup_verification_runs WHERE id = NEW.backup_run_id;
  IF v_status IS DISTINCT FROM 'RUNNING' THEN
    RAISE EXCEPTION 'L5I_BACKUP_RUN_SEALED: run % is % — tenant results attach only to a RUNNING run',
      NEW.backup_run_id, COALESCE(v_status, 'MISSING') USING ERRCODE = '55000';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_bvtr_run_open BEFORE INSERT ON ledger.backup_verification_tenant_results
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l5i_bvtr_run_open();
ALTER TABLE ledger.backup_verification_tenant_results ENABLE ALWAYS TRIGGER trg_bvtr_run_open;

-- ----------------------------------------------------------------------------
-- 3. #4 backup_verification_runs: guard-only writes, sealed after VERIFIED/FAILED
-- ----------------------------------------------------------------------------
CREATE FUNCTION ledger.tg_l5i_bvr_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'L5I_BACKUP_RUN_IMMUTABLE: backup_verification_runs rows are never deleted (run %, %)', OLD.id, OLD.status
      USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'UPDATE' AND OLD.status IN ('VERIFIED','FAILED') THEN
    RAISE EXCEPTION 'L5I_BACKUP_RUN_SEALED: run % is % and can no longer change', OLD.id, OLD.status
      USING ERRCODE = '42501';
  END IF;
  IF current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'L5I_GUARDED_WRITE: backup_verification_runs is written only by the backup functions (caller=%)', current_user
      USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'INSERT' THEN
    IF NEW.status <> 'RUNNING' THEN
      RAISE EXCEPTION 'L5I_BACKUP_RUN_STATE: a run starts as RUNNING' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
  END IF;
  IF (NEW.id, NEW.cluster_id, NEW.backup_kind, NEW.quarter_code, NEW.is_within_first_week_of_quarter,
      NEW.primary_region, NEW.secondary_region, NEW.physical_anchor_location_ref,
      NEW.verifier_service_id, NEW.triggered_by_user_id, NEW.started_at)
     IS DISTINCT FROM
     (OLD.id, OLD.cluster_id, OLD.backup_kind, OLD.quarter_code, OLD.is_within_first_week_of_quarter,
      OLD.primary_region, OLD.secondary_region, OLD.physical_anchor_location_ref,
      OLD.verifier_service_id, OLD.triggered_by_user_id, OLD.started_at) THEN
    RAISE EXCEPTION 'L5I_BACKUP_RUN_IDENTITY: run identity columns are immutable' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_bvr_guard BEFORE INSERT OR UPDATE OR DELETE ON ledger.backup_verification_runs
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l5i_bvr_guard();
ALTER TABLE ledger.backup_verification_runs ENABLE ALWAYS TRIGGER trg_bvr_guard;

-- ----------------------------------------------------------------------------
-- 4. Guard-only mutable tables (#1, #19, #10, #11, #12)
--    TG_ARGV[0] = 'no_delete' | 'delete_after_retention'
-- ----------------------------------------------------------------------------
CREATE FUNCTION ledger.tg_l5i_guarded_write()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'L5I_GUARDED_WRITE: % is written only by the kernel functions (caller=%, op=%)',
      TG_TABLE_NAME, current_user, TG_OP USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'DELETE' THEN
    -- nested IF: plpgsql would resolve OLD.retain_until even when TG_ARGV[0] says no_delete
    IF TG_ARGV[0] = 'delete_after_retention' THEN
      IF OLD.retain_until < now() THEN
        RETURN OLD;
      END IF;
    END IF;
    RAISE EXCEPTION 'L5I_NO_DELETE: % rows are not deleted (%)', TG_TABLE_NAME, TG_ARGV[0] USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_kvi_guarded BEFORE INSERT OR UPDATE OR DELETE ON ledger.kernel_vendor_identity
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l5i_guarded_write('no_delete');
ALTER TABLE ledger.kernel_vendor_identity ENABLE ALWAYS TRIGGER trg_kvi_guarded;

CREATE TRIGGER trg_tas_guarded BEFORE INSERT OR UPDATE OR DELETE ON ledger.tenant_accessibility_settings
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l5i_guarded_write('no_delete');
ALTER TABLE ledger.tenant_accessibility_settings ENABLE ALWAYS TRIGGER trg_tas_guarded;

CREATE TRIGGER trg_whe_guarded BEFORE INSERT OR UPDATE OR DELETE ON ledger.webhook_endpoints
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l5i_guarded_write('no_delete');
ALTER TABLE ledger.webhook_endpoints ENABLE ALWAYS TRIGGER trg_whe_guarded;

CREATE TRIGGER trg_whs_guarded BEFORE INSERT OR UPDATE OR DELETE ON ledger.webhook_endpoint_secrets
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l5i_guarded_write('no_delete');
ALTER TABLE ledger.webhook_endpoint_secrets ENABLE ALWAYS TRIGGER trg_whs_guarded;

CREATE TRIGGER trg_whd_guarded BEFORE INSERT OR UPDATE OR DELETE ON ledger.webhook_deliveries
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l5i_guarded_write('delete_after_retention');
ALTER TABLE ledger.webhook_deliveries ENABLE ALWAYS TRIGGER trg_whd_guarded;

-- Identity / registration columns never change after INSERT
CREATE FUNCTION ledger.tg_l5i_webhook_identity()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_TABLE_NAME = 'webhook_endpoints' THEN
    IF (NEW.id, NEW.tenant_id, NEW.environment, NEW.endpoint_url, NEW.subscribed_events,
        NEW.approval_token_id, NEW.created_by, NEW.created_at)
       IS DISTINCT FROM
       (OLD.id, OLD.tenant_id, OLD.environment, OLD.endpoint_url, OLD.subscribed_events,
        OLD.approval_token_id, OLD.created_by, OLD.created_at) THEN
      RAISE EXCEPTION 'L5I_WEBHOOK_ENDPOINT_IMMUTABLE: URL, events and approval of an endpoint are fixed; register a new endpoint'
        USING ERRCODE = '42501';
    END IF;
  ELSIF TG_TABLE_NAME = 'webhook_endpoint_secrets' THEN
    IF (NEW.id, NEW.tenant_id, NEW.environment, NEW.endpoint_id)
       IS DISTINCT FROM (OLD.id, OLD.tenant_id, OLD.environment, OLD.endpoint_id) THEN
      RAISE EXCEPTION 'L5I_WEBHOOK_SECRET_IDENTITY: secret row identity is fixed' USING ERRCODE = '42501';
    END IF;
  ELSIF TG_TABLE_NAME = 'webhook_deliveries' THEN
    IF OLD.status IN ('DELIVERED','DEAD_LETTER') THEN
      RAISE EXCEPTION 'L5I_WEBHOOK_DELIVERY_TERMINAL: delivery % is % and can no longer change', OLD.id, OLD.status
        USING ERRCODE = '42501';
    END IF;
    IF (NEW.id, NEW.tenant_id, NEW.environment, NEW.endpoint_id, NEW.event_id, NEW.event_type,
        NEW.payload_jsonb, NEW.max_attempts, NEW.retain_until, NEW.created_at)
       IS DISTINCT FROM
       (OLD.id, OLD.tenant_id, OLD.environment, OLD.endpoint_id, OLD.event_id, OLD.event_type,
        OLD.payload_jsonb, OLD.max_attempts, OLD.retain_until, OLD.created_at)
       OR NEW.attempt_count < OLD.attempt_count THEN
      RAISE EXCEPTION 'L5I_WEBHOOK_DELIVERY_IDENTITY: event, payload and retention of a delivery are fixed' USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_whe_identity BEFORE UPDATE ON ledger.webhook_endpoints
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l5i_webhook_identity();
ALTER TABLE ledger.webhook_endpoints ENABLE ALWAYS TRIGGER trg_whe_identity;
CREATE TRIGGER trg_whs_identity BEFORE UPDATE ON ledger.webhook_endpoint_secrets
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l5i_webhook_identity();
ALTER TABLE ledger.webhook_endpoint_secrets ENABLE ALWAYS TRIGGER trg_whs_identity;
CREATE TRIGGER trg_whd_identity BEFORE UPDATE ON ledger.webhook_deliveries
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l5i_webhook_identity();
ALTER TABLE ledger.webhook_deliveries ENABLE ALWAYS TRIGGER trg_whd_identity;

RESET ROLE;
