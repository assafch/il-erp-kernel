-- ============================================================================
-- 0360 — Layer 6 phase 2 lane P3 (part 1): catalog codes for the lane C/D approvals and the lane E reads; lane E
-- permission checks rely on the lane B catalog for every code.
--
--   permission_catalog                   INSERT only (no existing row changes).
--     Approver codes (approves_action_types). Before 0360 no catalog row listed these action types, so
--     _approval_approver_permitted (0240) let ANY approver pass. Now the approver must hold the code:
--       iam.approve_mfa_recovery        {ENROLL_MFA_RECOVERY}
--       kms.rotate_key                  {ROTATE_KMS_KEY}
--       security.manage_ip_allowlist    {MANAGE_IP_ALLOWLIST}
--       security.declare_incident       {DECLARE_SECURITY_INCIDENT}
--       iam.owner_stepup_self_approval  {OWNER_STEPUP_SELF_APPROVAL}
--     All TIER3_POST: the OWNER and BOOKKEEPER system roles get them at tenant seed. The approval registry still
--     limits ROTATE_KMS_KEY, MANAGE_IP_ALLOWLIST, DECLARE_SECURITY_INCIDENT and OWNER_STEPUP_SELF_APPROVAL to OWNER;
--     ENROLL_MFA_RECOVERY stays OWNER or BOOKKEEPER (registry NULL).
--     Lane E read codes:
--       suppliers.bank_read             {TIER3_POST}                          pii
--       customers.id_read               {TIER3_POST}                          pii
--       attachments.download            {TIER2_DRAFT, TIER2_ISSUE, TIER3_POST}
--       privacy.read                    {TIER3_POST, CPA_AUDITOR}
--       privacy.manage                  {TIER3_POST}
--       privacy.dsar_manage             {TIER3_POST}                          pii
--       privacy.break_glass_approve     {TIER3_POST}                          (0361: officer approval of a
--                                                                               break-glass PII grant)
--   _l6e_role_allows(permission, role)   REPLACED (pg_get_functiondef of main, then edited; owner il_erp_guard,
--                                        VOLATILE SECURITY DEFINER, ACL il_erp_guard only: all unchanged).
--                                        Both must say yes for EVERY code: lane E's map (unchanged) AND lane B's
--                                        assert_permission_and_scope for the catalog code. 0252 skipped lane B for
--                                        codes with no catalog row; 0360 adds those rows, so the skip is gone.
--                                        Code map: security.read -> security.read_events,
--                                        treasury.cashflow_read -> treasury.read, all others the same code.
--
-- INTEGRATION NEEDED: iam_seed_system_role_permissions runs once per tenant (at tenant INSERT). Tenants that exist
-- before 0360 do not get the new codes, and lane B's guards (system roles immutable, BOOTSTRAP_SEED at most twice)
-- block a backfill from this lane. A lane B "catalog grant backfill" path is needed before 0360 reaches a database
-- with live tenants.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

INSERT INTO ledger.permission_catalog (permission_code, domain_ring, allowed_pg_tiers, approves_action_types, is_sensitive_pii,
                                       requires_approval_token, description_he) VALUES
  ('iam.approve_mfa_recovery',       6, ARRAY['TIER3_POST'], ARRAY['ENROLL_MFA_RECOVERY'], false, true, 'אישור שחזור אימות דו-שלבי'),
  ('kms.rotate_key',                 6, ARRAY['TIER3_POST'], ARRAY['ROTATE_KMS_KEY'], false, true, 'אישור החלפת מפתח הצפנה'),
  ('security.manage_ip_allowlist',   6, ARRAY['TIER3_POST'], ARRAY['MANAGE_IP_ALLOWLIST'], false, true, 'אישור רשימת כתובות IP מורשות'),
  ('security.declare_incident',      6, ARRAY['TIER3_POST'], ARRAY['DECLARE_SECURITY_INCIDENT'], false, true, 'אישור הכרזה על אירוע אבטחה'),
  ('iam.owner_stepup_self_approval', 6, ARRAY['TIER3_POST'], ARRAY['OWNER_STEPUP_SELF_APPROVAL'], false, true, 'אישור עצמי של בעלים יחיד'),
  ('suppliers.bank_read',            6, ARRAY['TIER3_POST'], '{}', true, false, 'צפייה בפרטי בנק של ספקים'),
  ('customers.id_read',              6, ARRAY['TIER3_POST'], '{}', true, false, 'צפייה במספרי זהות של לקוחות'),
  ('attachments.download',           6, ARRAY['TIER2_DRAFT','TIER2_ISSUE','TIER3_POST'], '{}', false, false, 'הורדת קבצים מצורפים'),
  ('privacy.read',                   6, ARRAY['TIER3_POST','CPA_AUDITOR'], '{}', false, false, 'צפייה במרשמי פרטיות'),
  ('privacy.manage',                 6, ARRAY['TIER3_POST'], '{}', false, false, 'ניהול מרשמי פרטיות'),
  ('privacy.dsar_manage',            6, ARRAY['TIER3_POST'], '{}', true, false, 'טיפול בבקשות עיון במידע'),
  ('privacy.break_glass_approve',    6, ARRAY['TIER3_POST'], '{}', true, false, 'אישור ממונה הפרטיות לגישת חירום למידע רגיש');

-- ---------------------------------------------------------------- lane E map AND lane B, for every code
CREATE OR REPLACE FUNCTION ledger._l6e_role_allows(p_permission text, p_role text)
 RETURNS boolean
 LANGUAGE plpgsql
 SECURITY DEFINER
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
    WHEN 'privacy.break_glass_approve' THEN p_role IN ('OWNER','BOOKKEEPER')
    ELSE false
  END, false) THEN
    RETURN false;
  END IF;
  -- P3 (0360): every lane E permission has a lane B catalog code now; no code skips lane B.
  v_code := CASE p_permission
              WHEN 'treasury.cashflow_read' THEN 'treasury.read'
              WHEN 'security.read'          THEN 'security.read_events'
              ELSE p_permission
            END;
  IF NOT EXISTS (SELECT 1 FROM ledger.permission_catalog c WHERE c.permission_code = v_code) THEN
    RETURN false;   -- fail-closed: an unknown code never passes
  END IF;
  BEGIN
    PERFORM ledger.assert_permission_and_scope(v_code, NULL, NULL, NULL, NULL, NULL);
  EXCEPTION WHEN OTHERS THEN
    RETURN false;   -- fail-closed: a refusal or any lane B error denies
  END;
  RETURN true;
END;
$function$;
