-- ============================================================================
-- 0252 — Layer 6 integration lane I3 (part 3): lane E permission checks go through lane B; break-glass PII reads are
-- logged; the privacy-officer resolver.
--
--   _l6e_role_allows(permission, role)   REPLACED (pg_get_functiondef of main, then edited; owner il_erp_guard,
--                                        SECURITY DEFINER, ACL il_erp_guard only, all unchanged). Now BOTH must say yes:
--                                        1. lane E's own permission -> users.role map (unchanged), and
--                                        2. lane B's assert_permission_and_scope for the mapped catalog code, for the
--                                           request's actor (l5_ctx). Any error in lane B = false (fail-closed).
--                                        DEVIATION: volatility IMMUTABLE -> VOLATILE. Lane B reads tables and the request
--                                        context, so IMMUTABLE would let the planner cache a wrong answer.
--                                        Map: payroll.read -> payroll.read, treasury.cashflow_read -> treasury.read,
--                                        security.read -> security.read_events. Codes with no catalog entry yet
--                                        (suppliers.bank_read, customers.id_read, attachments.download, privacy.*) use
--                                        the lane E map only: INTEGRATION NEEDED (lane B catalog codes).
--   _l6e_require(...)                    REPLACED (same rules). Changes:
--                                        + a live break-glass session (TENANT_READ_ONLY / TENANT_EMERGENCY_WRITE, on this
--                                          tenant) may use the READ permissions; the read functions log it in
--                                          pii_access_logs with credential BREAK_GLASS + break_glass_id, and a
--                                          BREAK_GLASS_READ security event is staged (spec §2.3: a break-glass session
--                                          logs every action). Revoked / expired = lane C's _sec_bg_assert_live error.
--                                        + the refusal carries DETAIL {"l6_durable":"PII_READ_REFUSED",...} so the TS layer
--                                          can re-record the refusal after the rollback (l6e_record_refusal, 0251).
--   read_* (six lane E dataset reads)    + EXECUTE to il_erp_break_glass (grant only, bodies unchanged).
--   l6e_resolve_privacy_officer(tenant)  NEW. The tenant's active privacy officer, else the platform DPO, else NULL.
--                                        For lane C break-glass notices (DbPrivacyOfficerResolver in TS; the platform
--                                        tool that calls openBreakGlass passes it: INTEGRATION NEEDED, no caller in src).
--                                        NOTE: the platform-DPO fallback means a tenant with no own officer no longer
--                                        blocks its break-glass grant (lane C's earlier rule) when a platform DPO exists.
--                                        Lane C incidents: the DPO_REVIEWED transition still takes an explicit dpo_id;
--                                        the 0250 FK + scope trigger make sure it is a real, in-scope, active officer.
--                                        A resolver default there needs lane C's _sec_incident_transition: INTEGRATION
--                                        NEEDED.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- lane E map AND lane B
CREATE OR REPLACE FUNCTION ledger._l6e_role_allows(p_permission text, p_role text)
 RETURNS boolean
 LANGUAGE plpgsql
 VOLATILE SECURITY DEFINER
 SET search_path TO 'pg_catalog'
AS $function$
DECLARE
  v_code text;
BEGIN
  IF NOT COALESCE(CASE p_permission
    WHEN 'payroll.read'           THEN p_role IN ('OWNER','BOOKKEEPER')
    WHEN 'suppliers.bank_read'    THEN p_role IN ('OWNER','BOOKKEEPER')
    WHEN 'customers.id_read'      THEN p_role IN ('OWNER','BOOKKEEPER')
    WHEN 'treasury.cashflow_read' THEN p_role IN ('OWNER','BOOKKEEPER','CPA_AUDITOR')
    WHEN 'attachments.download'   THEN p_role IN ('OWNER','BOOKKEEPER','OPERATOR')
    WHEN 'security.read'          THEN p_role IN ('OWNER')
    WHEN 'privacy.read'           THEN p_role IN ('OWNER','BOOKKEEPER','CPA_AUDITOR')
    WHEN 'privacy.manage'         THEN p_role IN ('OWNER')
    WHEN 'privacy.dsar_manage'    THEN p_role IN ('OWNER','BOOKKEEPER')
    ELSE false
  END, false) THEN
    RETURN false;
  END IF;
  v_code := CASE p_permission
              WHEN 'payroll.read'           THEN 'payroll.read'
              WHEN 'treasury.cashflow_read' THEN 'treasury.read'
              WHEN 'security.read'          THEN 'security.read_events'
            END;
  IF v_code IS NULL THEN
    RETURN true;   -- no lane B catalog code yet (INTEGRATION NEEDED): the lane E map decides alone
  END IF;
  BEGIN
    PERFORM ledger.assert_permission_and_scope(v_code, NULL, NULL, NULL, NULL, NULL);
  EXCEPTION WHEN OTHERS THEN
    RETURN false;   -- fail-closed: a refusal or any lane B error denies
  END;
  RETURN true;
END;
$function$;

-- ---------------------------------------------------------------- the gate of every lane E function
CREATE OR REPLACE FUNCTION ledger._l6e_require(p_permission text, p_dataset_kind text, p_endpoint text, p_target uuid DEFAULT NULL::uuid)
 RETURNS ledger.request_context
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c      ledger.request_context := ledger.l5_ctx();
  v_role text;
  b      ledger.break_glass_access_logs;
BEGIN
  IF c.credential_kind = 'BREAK_GLASS' THEN
    b := ledger._sec_bg_assert_live();   -- revoked / expired: lane C's error, nothing is read
    IF c.tenant_id IS NULL THEN
      -- a platform-scope session (PLATFORM_CLUSTER_MAINT) has no tenant: no tenant PII, and no tenant log to write.
      -- withBreakGlassSession records the refusal itself (recordBreakGlassRefusal, own transaction).
      RAISE EXCEPTION 'PERMISSION_DENIED: % is not a platform break-glass permission', p_permission USING ERRCODE = 'L5403';
    END IF;
    IF b.scope_kind IN ('TENANT_READ_ONLY','TENANT_EMERGENCY_WRITE') AND b.target_tenant_id = c.tenant_id
       AND p_dataset_kind IS NOT NULL
       AND p_permission IN ('payroll.read','suppliers.bank_read','customers.id_read','treasury.cashflow_read') THEN
      PERFORM ledger._sec_stage('TENANT', c.tenant_id, 'BREAK_GLASS_READ', 'WARN',
                               jsonb_build_object('break_glass_id', b.id, 'dataset', p_dataset_kind, 'route', left(p_endpoint, 80),
                                                  'request_id', c.request_id),
                               c.client_ip, NULL, NULL, b.id);
      RETURN c;   -- the read function logs the read itself (pii_access_logs, credential BREAK_GLASS)
    END IF;
  ELSE
    SELECT u.role INTO v_role FROM ledger.users u
     WHERE u.tenant_id = c.tenant_id AND u.id = c.actor_user_id AND u.is_active;
    IF v_role IS NOT NULL AND ledger._l6e_role_allows(p_permission, v_role) THEN
      RETURN c;
    END IF;
  END IF;
  IF p_dataset_kind IS NULL THEN
    RAISE EXCEPTION 'PERMISSION_DENIED: % is required', p_permission USING ERRCODE = 'L5403';
  END IF;
  PERFORM ledger._l6e_log_pii_access(p_dataset_kind, 'READ', 'DENY', p_endpoint, p_target, 0, NULL, NULL, NULL,
                                     'denied: ' || p_permission);
  -- DETAIL is for the TS security writer only (src/layer5/errors.ts never shows it): the DENY row above rolls back
  -- with the request, so the writer records it again in its own transaction
  RAISE EXCEPTION 'PERMISSION_DENIED: % is required', p_permission USING ERRCODE = 'L5403',
    DETAIL = jsonb_build_object('l6_durable', 'PII_READ_REFUSED', 'permission', p_permission,
                                'dataset_kind', p_dataset_kind, 'endpoint', left(p_endpoint, 80), 'target', p_target)::text;
END;
$function$;

-- ---------------------------------------------------------------- break-glass sessions may call the dataset reads
GRANT EXECUTE ON FUNCTION ledger.read_supplier_bank(uuid, text)                      TO il_erp_break_glass;
GRANT EXECUTE ON FUNCTION ledger.read_customer_identity(uuid, text)                  TO il_erp_break_glass;
GRANT EXECUTE ON FUNCTION ledger.read_payroll_batches(smallint, integer)            TO il_erp_break_glass;
GRANT EXECUTE ON FUNCTION ledger.read_payroll_batch_lines(uuid)                     TO il_erp_break_glass;
GRANT EXECUTE ON FUNCTION ledger.read_bank_cashflow_actuals(date, date)             TO il_erp_break_glass;
GRANT EXECUTE ON FUNCTION ledger.read_bank_cashflow_forecast(date, date, uuid)      TO il_erp_break_glass;

-- ---------------------------------------------------------------- privacy-officer resolver (lane E -> lane C)
CREATE FUNCTION ledger.l6e_resolve_privacy_officer(p_tenant_id uuid)
RETURNS uuid
LANGUAGE sql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
  SELECT o.id FROM ledger.privacy_officers o
   WHERE (o.tenant_id = p_tenant_id OR o.tenant_id IS NULL)
     AND o.appointed_at <= now() AND (o.ended_at IS NULL OR o.ended_at > now())
   ORDER BY (o.tenant_id IS NULL), o.appointed_at DESC, o.id
   LIMIT 1
$$;
ALTER FUNCTION ledger.l6e_resolve_privacy_officer(uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.l6e_resolve_privacy_officer(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.l6e_resolve_privacy_officer(uuid) TO il_erp_guard, il_erp_break_glass_admin, il_erp_security_writer;
