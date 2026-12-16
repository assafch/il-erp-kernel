-- ============================================================================
-- 0361 — Layer 6 phase 2 lane P3 (part 2), owner decision 1: a break-glass session does NOT read payroll, supplier
-- bank details or ID numbers by default. Access opens only for one named incident, after the tenant's own privacy
-- officer approves it.
--
--   privacy_break_glass_pii_grants       NEW tenant table. One row = the officer's approval for ONE break-glass session
--                                        (break_glass_id), ONE security incident of the tenant (incident_id) and a
--                                        list of dataset kinds (PAYROLL, SUPPLIER_BANK, CUSTOMER_ID_VAT).
--                                        expires_at <= the session's expires_at (the grant dies with the session).
--                                        Append-only, FORCE RLS, BEFORE TRUNCATE block, guard-only grants.
--   l6e_tenant_privacy_officer(tenant)   NEW. The tenant's OWN active privacy officer, else NULL (no platform fallback).
--   privacy_break_glass_pii_grant_approve(break_glass_id, incident_id, dataset_kinds, reason, valid_seconds)
--                                        NEW. Console session only (a break-glass session is refused by _l6e_require).
--                                        Needs privacy.break_glass_approve AND the tenant's own active officer:
--                                        - no own officer -> DPO_MISSING (the platform DPO cannot approve);
--                                        - officer linked to a user -> only that user approves;
--                                        - officer with no linked user (external) -> a holder of
--                                          privacy.break_glass_approve records the officer's approval in the
--                                          officer's name (approved_by_user_id = that holder).
--                                        The session must be live and target this tenant; the incident must belong to
--                                        the tenant and not be RESOLVED or CLOSED. Stages BREAK_GLASS_PII_GRANT_APPROVED.
--                                        EXECUTE: il_erp_tier3_post only.
--   _l6e_require(...)                    REPLACED (pg_get_functiondef of main, then edited; owner il_erp_guard,
--                                        SECURITY DEFINER, VOLATILE, ACL unchanged). Break-glass branch:
--                                        payroll.read / suppliers.bank_read / customers.id_read need a live grant row:
--                                        same break_glass_id, dataset kind listed, grant not expired, incident not
--                                        RESOLVED or CLOSED. Otherwise the refusal is BREAK_GLASS_PII_GRANT_REQUIRED
--                                        (L5403, same DENY log + DETAIL as other refusals). treasury.cashflow_read stays
--                                        open to a tenant break-glass session (not a named dataset of the decision).
--                                        BREAK_GLASS_READ details now carry incident_id.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- table
CREATE TABLE ledger.privacy_break_glass_pii_grants (
  id                     uuid        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id              uuid        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  break_glass_id         uuid        NOT NULL REFERENCES ledger.break_glass_access_logs(id) ON DELETE RESTRICT,
  incident_id            uuid        NOT NULL,
  dataset_kinds          text[]      NOT NULL,
  approved_by_officer_id uuid        NOT NULL,
  approved_by_user_id    uuid        NOT NULL,
  reason                 text        NOT NULL CHECK (length(btrim(reason)) >= 15),
  approved_at            timestamptz NOT NULL DEFAULT now(),
  expires_at             timestamptz NOT NULL,
  UNIQUE (tenant_id, id),
  CONSTRAINT ck_pbgpg_datasets CHECK (cardinality(dataset_kinds) BETWEEN 1 AND 3
                                      AND dataset_kinds <@ ARRAY['PAYROLL','SUPPLIER_BANK','CUSTOMER_ID_VAT']::text[]),
  CONSTRAINT ck_pbgpg_expiry CHECK (expires_at > approved_at AND expires_at <= approved_at + interval '1 hour'),
  CONSTRAINT fk_p3_pbgpg_incident FOREIGN KEY (tenant_id, incident_id)
    REFERENCES ledger.security_incidents(tenant_id, id) ON DELETE RESTRICT,
  -- composite with tenant_id: the platform DPO (tenant_id NULL) can never be the approving officer
  CONSTRAINT fk_p3_pbgpg_officer FOREIGN KEY (tenant_id, approved_by_officer_id)
    REFERENCES ledger.privacy_officers(tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT fk_p3_pbgpg_user FOREIGN KEY (tenant_id, approved_by_user_id)
    REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);
CREATE INDEX ix_p3_pbgpg_session ON ledger.privacy_break_glass_pii_grants (break_glass_id);
COMMENT ON TABLE ledger.privacy_break_glass_pii_grants IS
  'P3 (0361), owner decision 1: the tenant privacy officer''s approval that ONE break-glass session may read the listed '
  'PII datasets for ONE named security incident. Written only by privacy_break_glass_pii_grant_approve(). Append-only.';

ALTER TABLE ledger.privacy_break_glass_pii_grants OWNER TO il_erp_owner;
ALTER TABLE ledger.privacy_break_glass_pii_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.privacy_break_glass_pii_grants FORCE ROW LEVEL SECURITY;
CREATE POLICY p_tenant_iso ON ledger.privacy_break_glass_pii_grants FOR ALL
  USING (tenant_id = ledger.current_tenant_id()) WITH CHECK (tenant_id = ledger.current_tenant_id());
CREATE TRIGGER trg_privacy_break_glass_pii_grants_no_truncate BEFORE TRUNCATE ON ledger.privacy_break_glass_pii_grants
  FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate();
ALTER TABLE ledger.privacy_break_glass_pii_grants ENABLE ALWAYS TRIGGER trg_privacy_break_glass_pii_grants_no_truncate;
CREATE TRIGGER trg_p3_pbgpg_immutable BEFORE UPDATE OR DELETE ON ledger.privacy_break_glass_pii_grants
  FOR EACH ROW EXECUTE FUNCTION ledger._l6e_tg_immutable();
ALTER TABLE ledger.privacy_break_glass_pii_grants ENABLE ALWAYS TRIGGER trg_p3_pbgpg_immutable;
REVOKE ALL ON ledger.privacy_break_glass_pii_grants FROM PUBLIC;
GRANT SELECT, INSERT ON ledger.privacy_break_glass_pii_grants TO il_erp_guard;

-- ---------------------------------------------------------------- own officer only (decision 2 uses it too)
CREATE FUNCTION ledger.l6e_tenant_privacy_officer(p_tenant_id uuid)
RETURNS uuid
LANGUAGE sql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
  SELECT o.id FROM ledger.privacy_officers o
   WHERE o.tenant_id = p_tenant_id
     AND o.appointed_at <= now() AND (o.ended_at IS NULL OR o.ended_at > now())
   ORDER BY o.appointed_at DESC, o.id
   LIMIT 1
$$;

-- ---------------------------------------------------------------- the officer's approval
CREATE FUNCTION ledger.privacy_break_glass_pii_grant_approve(p_break_glass_id uuid, p_incident_id uuid, p_dataset_kinds text[],
                                                             p_reason text, p_valid_seconds integer DEFAULT NULL)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  c       ledger.request_context := ledger._l6e_require('privacy.break_glass_approve', NULL,
                                                        'POST /v1/privacy/break-glass-grants');
  v_off   uuid;
  o       ledger.privacy_officers;
  b       ledger.break_glass_access_logs;
  v_inc   text;
  v_kinds text[];
  v_exp   timestamptz;
  g       ledger.privacy_break_glass_pii_grants;
BEGIN
  IF c.credential_kind = 'BREAK_GLASS' OR c.actor_user_id IS NULL THEN
    RAISE EXCEPTION 'PERMISSION_DENIED: a break-glass PII grant is approved from a tenant console session' USING ERRCODE = 'L5403';
  END IF;
  v_off := ledger.l6e_tenant_privacy_officer(c.tenant_id);
  IF v_off IS NULL THEN
    RAISE EXCEPTION 'DPO_MISSING: this tenant has no active privacy officer of its own; the platform privacy officer '
                    'receives notices only and cannot approve break-glass PII access' USING ERRCODE = 'L5403';
  END IF;
  SELECT * INTO o FROM ledger.privacy_officers x WHERE x.id = v_off;
  IF o.linked_user_id IS NOT NULL AND o.linked_user_id <> c.actor_user_id THEN
    RAISE EXCEPTION 'DPO_APPROVAL_REQUIRED: only the tenant''s privacy officer approves break-glass PII access'
      USING ERRCODE = 'L5403';
  END IF;

  SELECT * INTO b FROM ledger.break_glass_access_logs x WHERE x.id = p_break_glass_id;
  IF b.id IS NULL OR b.target_tenant_id IS DISTINCT FROM c.tenant_id
     OR b.scope_kind NOT IN ('TENANT_READ_ONLY','TENANT_EMERGENCY_WRITE') THEN
    RAISE EXCEPTION 'NOT_FOUND: break-glass session % of this tenant', p_break_glass_id USING ERRCODE = 'L5404';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.break_glass_revocations r WHERE r.break_glass_id = b.id)
     OR b.expires_at <= clock_timestamp() THEN
    RAISE EXCEPTION 'BREAK_GLASS_NOT_LIVE: break-glass session % is revoked or expired', b.id USING ERRCODE = 'L5409';
  END IF;

  SELECT i.status INTO v_inc FROM ledger.security_incidents i WHERE i.tenant_id = c.tenant_id AND i.id = p_incident_id;
  IF v_inc IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: security incident % of this tenant', p_incident_id USING ERRCODE = 'L5404';
  END IF;
  IF v_inc IN ('RESOLVED','CLOSED') THEN
    RAISE EXCEPTION 'INCIDENT_TERMINAL: security incident % is %', p_incident_id, v_inc USING ERRCODE = 'L5409';
  END IF;

  SELECT array_agg(DISTINCT k ORDER BY k) INTO v_kinds FROM unnest(p_dataset_kinds) k;
  IF v_kinds IS NULL OR NOT (v_kinds <@ ARRAY['PAYROLL','SUPPLIER_BANK','CUSTOMER_ID_VAT']::text[]) THEN
    RAISE EXCEPTION 'VALIDATION: dataset_kinds is a non-empty subset of PAYROLL, SUPPLIER_BANK, CUSTOMER_ID_VAT'
      USING ERRCODE = 'L5422';
  END IF;
  IF p_valid_seconds IS NOT NULL AND (p_valid_seconds < 1 OR p_valid_seconds > 3600) THEN
    RAISE EXCEPTION 'VALIDATION: valid_seconds is 1..3600' USING ERRCODE = 'L5422';
  END IF;
  v_exp := b.expires_at;
  IF p_valid_seconds IS NOT NULL THEN
    v_exp := LEAST(v_exp, now() + make_interval(secs => p_valid_seconds));
  END IF;

  INSERT INTO ledger.privacy_break_glass_pii_grants (tenant_id, break_glass_id, incident_id, dataset_kinds,
         approved_by_officer_id, approved_by_user_id, reason, approved_at, expires_at)
  VALUES (c.tenant_id, b.id, p_incident_id, v_kinds, o.id, c.actor_user_id, p_reason, now(), v_exp)
  RETURNING * INTO g;

  PERFORM ledger._sec_stage('TENANT', c.tenant_id, 'BREAK_GLASS_PII_GRANT_APPROVED', 'HIGH',
                           jsonb_build_object('break_glass_id', b.id, 'incident_id', p_incident_id,
                                              'dataset', array_to_string(v_kinds, ','), 'count', cardinality(v_kinds),
                                              'request_id', c.request_id),
                           c.client_ip, c.actor_user_id, NULL, b.id);
  RETURN jsonb_build_object('grant_id', g.id, 'break_glass_id', g.break_glass_id, 'incident_id', g.incident_id,
                            'dataset_kinds', to_jsonb(g.dataset_kinds), 'approved_by_officer_id', g.approved_by_officer_id,
                            'approved_by_user_id', g.approved_by_user_id, 'officer_attested', o.linked_user_id IS NULL,
                            'approved_at', g.approved_at, 'expires_at', g.expires_at);
END;
$$;

-- ---------------------------------------------------------------- _l6e_require: grant-gated break-glass PII reads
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
  v_inc  uuid;
  v_msg  text := 'PERMISSION_DENIED: ' || p_permission || ' is required';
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
      IF p_permission IN ('payroll.read','suppliers.bank_read','customers.id_read') THEN
        -- P3 (0361), owner decision 1: only with the tenant privacy officer's grant for this session + dataset,
        -- while the grant and its incident are live
        SELECT g.incident_id INTO v_inc
          FROM ledger.privacy_break_glass_pii_grants g
          JOIN ledger.security_incidents i ON i.tenant_id = g.tenant_id AND i.id = g.incident_id
         WHERE g.tenant_id = c.tenant_id AND g.break_glass_id = b.id
           AND p_dataset_kind = ANY (g.dataset_kinds)
           AND g.expires_at > clock_timestamp()
           AND i.status NOT IN ('RESOLVED','CLOSED')
         ORDER BY g.approved_at DESC, g.id
         LIMIT 1;
        IF v_inc IS NULL THEN
          v_msg := 'BREAK_GLASS_PII_GRANT_REQUIRED: ' || p_permission || ' (' || p_dataset_kind
                   || ') needs the tenant privacy officer''s grant for this break-glass session and a named open incident';
        END IF;
      END IF;
      IF v_inc IS NOT NULL OR p_permission = 'treasury.cashflow_read' THEN
        PERFORM ledger._sec_stage('TENANT', c.tenant_id, 'BREAK_GLASS_READ', 'WARN',
                                 jsonb_build_object('break_glass_id', b.id, 'dataset', p_dataset_kind, 'route', left(p_endpoint, 80),
                                                    'request_id', c.request_id, 'incident_id', v_inc),
                                 c.client_ip, NULL, NULL, b.id);
        RETURN c;   -- the read function logs the read itself (pii_access_logs, credential BREAK_GLASS)
      END IF;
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
  RAISE EXCEPTION '%', v_msg USING ERRCODE = 'L5403',
    DETAIL = jsonb_build_object('l6_durable', 'PII_READ_REFUSED', 'permission', p_permission,
                                'dataset_kind', p_dataset_kind, 'endpoint', left(p_endpoint, 80), 'target', p_target)::text;
END;
$function$;

-- ---------------------------------------------------------------- ownership and grants (new functions)
DO $$
DECLARE
  f regprocedure;
BEGIN
  FOREACH f IN ARRAY ARRAY[
      'ledger.l6e_tenant_privacy_officer(uuid)'::regprocedure,
      'ledger.privacy_break_glass_pii_grant_approve(uuid,uuid,text[],text,integer)'::regprocedure
  ] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END
$$;
GRANT EXECUTE ON FUNCTION ledger.l6e_tenant_privacy_officer(uuid) TO il_erp_break_glass_admin, il_erp_security_writer;
GRANT EXECUTE ON FUNCTION ledger.privacy_break_glass_pii_grant_approve(uuid,uuid,text[],text,integer) TO il_erp_tier3_post;
