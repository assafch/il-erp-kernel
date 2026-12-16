-- ============================================================================
-- 0130 — Layer 5 console lane: access gate for the 9 certified CPA reports (spec 05 §6, §1.1.2)
--
--   ledger.cpa_report_gate(p_invoker text) -> boolean   STABLE SECURITY DEFINER, owner il_erp_guard
--
-- Every §6 report view (0131) is WITH (security_invoker = true): the invoker's own grants and tenant RLS apply to the
-- base tables. On top of that each view joins the tenant header through this gate, so a row is returned only when:
--   * no gateway request (no request_context row): the invoker is NOT il_erp_cpa_auditor. A CPA role outside an
--     authenticated request sees nothing (it would otherwise read through app.tenant_id alone).
--   * inside a gateway request: app.tenant_id still equals the request's tenant, and when the actor is a CPA
--     (users.role = 'CPA_AUDITOR', effective tier CPA_AUDITOR, or the invoker role il_erp_cpa_auditor) there is an
--     active cpa_engagements row for that actor right now (not revoked, starts_at <= now() < ends_at) whose
--     allowed_scopes contains 'REPORTS'. begin_request() checks only that SOME engagement is active; the REPORTS
--     scope and the live window (an engagement that ends mid-session) are enforced here.
-- The caller passes current_user from the view (inside a SECURITY DEFINER body current_user is the definer).
-- Passing another role name only changes the boolean answer for the caller's own request; it grants nothing.
-- No existing object is changed.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE FUNCTION ledger.cpa_report_gate(p_invoker text)
RETURNS boolean
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c      ledger.request_context;
  v_role text;
  v_cpa  boolean;
BEGIN
  c := ledger.l5_current_context();
  IF c.xid IS NULL THEN
    RETURN p_invoker IS DISTINCT FROM 'il_erp_cpa_auditor';
  END IF;
  IF ledger.current_tenant_id() IS DISTINCT FROM c.tenant_id THEN
    RETURN false;
  END IF;
  SELECT u.role INTO v_role FROM ledger.users u WHERE u.tenant_id = c.tenant_id AND u.id = c.actor_user_id;
  v_cpa := p_invoker = 'il_erp_cpa_auditor' OR c.effective_tier = 'CPA_AUDITOR' OR v_role = 'CPA_AUDITOR';
  IF NOT v_cpa THEN
    RETURN true;
  END IF;
  RETURN EXISTS (
    SELECT 1 FROM ledger.cpa_engagements e
     WHERE e.tenant_id = c.tenant_id AND e.user_id = c.actor_user_id AND e.revoked_at IS NULL
       AND now() >= e.starts_at AND now() < e.ends_at
       AND 'REPORTS' = ANY (e.allowed_scopes));
END;
$$;

ALTER FUNCTION ledger.cpa_report_gate(text) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.cpa_report_gate(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.cpa_report_gate(text)
  TO il_erp_guard, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;
