-- ============================================================================
-- 0611 — BH-22: an approval token cannot be forged on the gateway login, and reopen_period takes only a console approval.
--
-- Defect: on the il_erp_gateway login with no begin_request(), SET LOCAL ROLE il_erp_tier3_post and a self-set
-- app.tenant_id, a direct INSERT into ledger.approval_tokens (REOPEN_PERIOD, approved_by = the acting OWNER) passed:
-- tg_l5_approval_token_insert_gate took its "legacy, no request context" branch for every session user. A normal request
-- then called reopen_period with that token. reopen_period checked only action, target, expiry and consumption, so a
-- CLOSED period opened with no console approval, approved by the acting user itself.
-- Rules: 0299 header rule 4 (a context-less call from session user il_erp_gateway is a bug or an injection: fail
-- closed); 0096 header (approval tokens are minted only by mint_approval_token() from a console session).
--
-- 1. ledger.tg_l5_approval_token_insert_gate(): a context-less INSERT from session user il_erp_gateway is refused
--    (APPROVAL_TOKEN_FORGERY_BLOCKED), also in a session bound by bind_authenticated_session. The gateway always opens
--    a request first, and inside a request only mint_approval_token() from a console session may insert (unchanged).
--    The legacy no-context branch stays for the one other login, the admin login (postgres: migrations, the platform
--    admin, scripts/load-history.ts bootstrap, the test harnesses that mint Ring 1-4 tokens). The cluster has no other
--    login role (il_erp_gateway and postgres only; every il_erp_* tier / worker role is NOLOGIN).
-- 2. ledger.reopen_period_approval_preview(fiscal_period_id): a legacy preview (as 0440 preview_pack_action) for REOPEN_PERIOD.
--    Guard ledger.reopen_period, TIER3_POST request. Target: the period; payload {fiscal_period_id, period_code,
--    from_status}. A human approves it in the console (mint_approval_token): DUAL, or SOLO_OWNER_STEPUP for the OWNER
--    of a solo tenant with a fresh WebAuthn step-up (0440 / 0441). Before 0611 no console path for REOPEN_PERIOD existed.
--    Named <action>_approval_preview (as 0242 supplier_bank_change_approval_preview): it is not a Layer 5 manifest
--    operation, and the ledger.preview_* name space holds manifest operations only (tests/layer5/contract.test.ts #43).
-- 3. ledger.reopen_period(): the token must be a REOPEN_PERIOD token minted in the console (preview_id and
--    approved_via_console_session_id set: only mint_approval_token writes them, see 1.), and it is consumed by
--    ledger._r3_consume_token with the bound TIER3_POST actor (_r3_actor): approver <> actor, or the solo-owner rule of
--    0440 (console SOLO_OWNER_STEPUP token of the active OWNER, session not revoked); the approver is an active OWNER /
--    BOOKKEEPER that holds a permission approving REOPEN_PERIOD. Everything else in reopen_period is unchanged.
--    A token inserted on the admin login (no preview, no console session) does not reopen a period.
-- Token consumers not changed here (other owners or the finalize / post core): see the BH-22 report.
-- Every CREATE OR REPLACE starts from pg_get_functiondef on a freshly migrated DB (0551 state); owner, grants,
-- SECURITY setting and search_path stay.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- 1. the insert gate --------------------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.tg_l5_approval_token_insert_gate()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c ledger.request_context;
BEGIN
  c := ledger.l5_current_context();
  IF c.xid IS NULL THEN
    IF NEW.preview_id IS NOT NULL OR NEW.approved_via_console_session_id IS NOT NULL THEN
      RAISE EXCEPTION 'APPROVAL_TOKEN_FORGERY_BLOCKED: console-approval tokens are minted only by ledger.mint_approval_token()'
        USING ERRCODE = '42501';
    END IF;
    -- 0611 (BH-22): the gateway login always opens a request first; a context-less insert from it (raw, or in a session
    -- bound by bind_authenticated_session) is a bug or an injection (0299 rule 4): fail closed.
    IF session_user = 'il_erp_gateway' THEN
      RAISE EXCEPTION 'APPROVAL_TOKEN_FORGERY_BLOCKED: the gateway login mints approval tokens only inside a request, from a console session via ledger.mint_approval_token()'
        USING ERRCODE = '42501';
    END IF;
    RETURN NEW;   -- legacy Ring 1-4 path of the admin login (migrations, platform admin, test harness): unchanged
  END IF;
  IF current_user <> 'il_erp_guard' OR c.credential_kind <> 'CONSOLE_SESSION' OR NEW.preview_id IS NULL
     OR NEW.approved_via_console_session_id IS DISTINCT FROM c.credential_id OR NEW.approved_by IS DISTINCT FROM c.actor_user_id THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_FORGERY_BLOCKED: inside a gateway request approval tokens are minted only from a console session via ledger.mint_approval_token()'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$function$;

-- 2. the console preview of a period reopen ----------------------------------------------------------------------------
CREATE FUNCTION ledger.reopen_period_approval_preview(p_fiscal_period_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c     ledger.request_context;
  v_fp  RECORD;
  v_pl  jsonb;
  v_sha bytea;
  v_id  uuid;
  v_exp timestamptz := now() + INTERVAL '30 minutes';
BEGIN
  PERFORM ledger.l6_guard('ledger.reopen_period');   -- the permission of the commit function
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  SELECT fp.id, fp.period_code, fp.gl_status INTO v_fp
    FROM ledger.fiscal_periods fp
   WHERE fp.tenant_id = c.tenant_id AND fp.id = p_fiscal_period_id;
  IF v_fp.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: fiscal period %', p_fiscal_period_id USING ERRCODE = 'P0002';
  END IF;
  IF v_fp.gl_status = 'OPEN' THEN
    RAISE EXCEPTION 'PERIOD_ALREADY_OPEN: fiscal period % is OPEN', v_fp.period_code USING ERRCODE = 'L5409';
  END IF;
  v_pl := jsonb_build_object('fiscal_period_id', v_fp.id::text, 'period_code', v_fp.period_code, 'from_status', v_fp.gl_status);
  v_sha := ledger.jcs_sha256(v_pl);

  UPDATE ledger.approval_previews p SET status = 'SUPERSEDED'
   WHERE p.tenant_id = c.tenant_id AND p.action_type = 'REOPEN_PERIOD' AND p.target_id = v_fp.id AND p.status = 'PENDING';
  INSERT INTO ledger.approval_previews (tenant_id, environment, action_type, target_id, target_revision, payload_canonical,
         payload_sha256, requested_by, requested_via_credential_kind, requested_via_credential_id, request_id, expires_at)
  VALUES (c.tenant_id, c.environment, 'REOPEN_PERIOD', v_fp.id, 0, v_pl, v_sha, c.actor_user_id,
          c.credential_kind, c.credential_id, c.request_id, v_exp)
  RETURNING id INTO v_id;
  PERFORM ledger._approvals_mark_legacy_preview_owner(v_id, 'REOPEN_PERIOD', NULL);

  RETURN jsonb_build_object('preview_id', v_id::text, 'action_type', 'REOPEN_PERIOD', 'target_id', v_fp.id::text,
                            'target_revision', 0, 'payload_sha256', encode(v_sha, 'hex'), 'payload', v_pl,
                            'expires_at', v_exp, 'approval', 'a human must approve this preview in a console session');
END;
$function$;
ALTER FUNCTION ledger.reopen_period_approval_preview(uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.reopen_period_approval_preview(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.reopen_period_approval_preview(uuid) TO il_erp_preview, il_erp_tier3_post;

-- 3. reopen_period: a console-approved token, consumed with the approver rule of the tenant mode -----------------------
CREATE OR REPLACE FUNCTION ledger.reopen_period(p_tenant_id uuid, p_fiscal_period_id uuid, p_actor_user_id uuid, p_approval_token_id uuid, p_api_key_id uuid DEFAULT NULL::uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_fp         RECORD;
  v_fy_status  TEXT;
  v_token      RECORD;
  v_actor      UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible('REOPEN_PERIOD', 'ledger.reopen_period');   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  PERFORM 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Actor user % missing or inactive', p_actor_user_id USING ERRCODE = '42501';
  END IF;

  SELECT fiscal_year_id, gl_status, period_kind
    INTO v_fp
    FROM ledger.fiscal_periods
   WHERE tenant_id = p_tenant_id AND id = p_fiscal_period_id;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'fiscal_period % not found', p_fiscal_period_id USING ERRCODE = 'P0002';
  END IF;

  SELECT status INTO v_fy_status
    FROM ledger.fiscal_years
   WHERE tenant_id = p_tenant_id AND id = v_fp.fiscal_year_id
   FOR SHARE;

  IF v_fy_status = 'CLOSED' AND v_fp.period_kind <> 'ADJUSTMENT' THEN
    RAISE EXCEPTION 'Cannot reopen non-adjustment period of a CLOSED fiscal year'
      USING ERRCODE = '42501';
  END IF;

  PERFORM 1 FROM ledger.fiscal_periods
   WHERE tenant_id = p_tenant_id AND id = p_fiscal_period_id
   FOR UPDATE;

  SELECT * INTO v_token
    FROM ledger.approval_tokens
   WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
   FOR UPDATE;

  IF NOT FOUND OR v_token.action_type <> 'REOPEN_PERIOD' OR v_token.target_id <> p_fiscal_period_id
     OR v_token.consumed_at IS NOT NULL OR v_token.expires_at <= now() THEN
    RAISE EXCEPTION 'Invalid/expired/consumed approval_token for REOPEN_PERIOD'
      USING ERRCODE = '42501';
  END IF;

  -- 0611 (BH-22): only a human console approval reopens a period. preview_id and the console session are written only
  -- by mint_approval_token() (tg_l5_approval_token_insert_gate); a token inserted on another path carries neither.
  IF v_token.preview_id IS NULL OR v_token.approved_via_console_session_id IS NULL THEN
    RAISE EXCEPTION 'REOPEN_PERIOD_CONSOLE_APPROVAL_REQUIRED: the approval token was not minted in a console session (ledger.reopen_period_approval_preview -> console approval)'
      USING ERRCODE = '42501';
  END IF;
  -- the approver rule of the tenant mode (DUAL: approver <> actor; solo: the OWNER's console SOLO_OWNER_STEPUP token),
  -- an active approver that still holds a permission approving REOPEN_PERIOD; marks the token consumed
  v_actor := ledger._r3_actor(p_tenant_id);
  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'REOPEN_PERIOD', p_fiscal_period_id, v_actor);

  UPDATE ledger.fiscal_periods
     SET gl_status = 'OPEN'
   WHERE tenant_id = p_tenant_id AND id = p_fiscal_period_id;

  PERFORM ledger.append_audit_event(
    p_tenant_id,
    'PERIOD_REOPENED',
    'fiscal_periods',
    p_fiscal_period_id,
    p_actor_user_id,
    NULL,
    p_api_key_id,
    jsonb_build_object('from_status', v_fp.gl_status, 'to_status', 'OPEN')
  );
END;
$function$;
