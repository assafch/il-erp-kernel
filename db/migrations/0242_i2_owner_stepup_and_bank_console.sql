-- ============================================================================
-- 0242 — Layer 6 integration lane I2: owner step-up self-approval (item 8) and the console path for supplier bank
--        change approval (item 9).
--
-- Item 8 — SOLO_OWNER_STEPUP for OWNER-only security actions. ROTATE_KMS_KEY and MANAGE_IP_ALLOWLIST are approved
--   only by an OWNER (lane D registry rows). In a DUAL tenant with ONE active OWNER, that OWNER cannot act alone (an
--   emergency key rotation or allowlist fix then waits for a second person to open the preview). The step-up path:
--     1. iam_owner_stepup_preview(action, reason) (new)  opens an OWNER_STEPUP_SELF_APPROVAL preview (target = tenant).
--     2. mint_approval_token on it (same OWNER)          the GRANT token: the sole active OWNER, a fresh (5 min)
--                                                        WebAuthn step-up with an unrevoked WEBAUTHN_ROAMING_HW factor,
--                                                        at most ONE grant per tenant per 24 h (cooldown, counted from
--                                                        approval_tokens rows), security event OWNER_STEPUP_GRANTED.
--     3. mint_approval_token on the action's preview      the same OWNER self-approves (approval_mode SOLO_OWNER_STEPUP)
--                                                        with a fresh hardware step-up again; the grant is consumed here
--                                                        (single use, TTL <= 15 min); security event
--                                                        OWNER_STEPUP_SELF_APPROVAL.
--   Registry (recipe of 0175): new action type OWNER_STEPUP_SELF_APPROVAL (guarded superset rebuild of
--   approval_tokens_action_type_check), resolver iam_resolve_owner_stepup (target = the tenant), registry row
--   console_only, allowed_approver_roles {OWNER}. The eligible actions live in _iam_owner_stepup_actions() (no registry
--   column). The legacy Ring 3 type SOLO_OWNER_STEPUP is NOT registered: it stays ungoverned (Ring 3 keeps its rules).
--
-- Item 9 — supplier bank change approval through the console mint.
--   supplier_bank_change_approval_preview(request) (new)  preview of APPROVE_SUPPLIER_BANK_CHANGE (legacy, ungoverned type):
--                                                        target_revision = request.revision, payload = the request.
--   mint_approval_token (replaced)                       branch APPROVE_SUPPLIER_BANK_CHANGE: revision check, creator =
--                                                        the request's requester (never its approver in DUAL mode).
--   approve_supplier_bank_change_console(request, token) (new)  console commit: money gates, the request locked, the
--                                                        console token consumed by _l5_consume_console_token (revision,
--                                                        payload, approver, session), then the same writes as
--                                                        approve_supplier_bank_change. The Ring 3 path is unchanged (it still
--                                                        fails L6A_HW_KEY_REQUIRED once the approver has a factor: lane A #17).
--   l6a_tg_approval_token_mint_checks (replaced)        the recovery cooldown applies on every path: without an approving
--                                                        session, every unrevoked factor of the approver and every open MFA
--                                                        recovery request block the mint (L6A_MINT_COOLDOWN).
--
-- Lock order: tenants 1 -> supplier_bank_change_requests 15 -> approval_previews 49 -> approval_tokens 50 -> suppliers
-- (as in approve_supplier_bank_change). Security events are staged with _sec_stage (in-request outbox, no chain lock).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- approval_tokens.action_type: superset re-add
DO $$
DECLARE
  v_def  text;
  v_vals text[];
  v_old  text[];
  v_new  text;
BEGIN
  SELECT pg_get_constraintdef(oid) INTO v_def FROM pg_constraint
   WHERE conrelid = 'ledger.approval_tokens'::regclass AND conname = 'approval_tokens_action_type_check';
  IF v_def ~ '''\{[A-Z0-9_,]+\}''' THEN
    v_vals := string_to_array((regexp_match(v_def, '''\{([A-Z0-9_,]+)\}'''))[1], ',');
  ELSE
    SELECT array_agg(m[1] ORDER BY ord) INTO v_vals
      FROM regexp_matches(v_def, '''([A-Z0-9_]+)''', 'g') WITH ORDINALITY AS x(m, ord);
  END IF;
  IF v_vals IS NULL OR cardinality(v_vals) < 80 OR NOT ('MANAGE_IAM' = ANY (v_vals)) THEN
    RAISE EXCEPTION '0242: could not read approval_tokens_action_type_check (%).', v_def;
  END IF;
  v_old := v_vals;
  FOREACH v_new IN ARRAY ARRAY['OWNER_STEPUP_SELF_APPROVAL'] LOOP
    IF NOT v_new = ANY (v_vals) THEN
      v_vals := v_vals || v_new;
    END IF;
  END LOOP;
  IF NOT (v_old <@ v_vals) THEN
    RAISE EXCEPTION '0242: the rebuilt action list would drop values';
  END IF;
  ALTER TABLE ledger.approval_tokens DROP CONSTRAINT approval_tokens_action_type_check;
  EXECUTE format('ALTER TABLE ledger.approval_tokens ADD CONSTRAINT approval_tokens_action_type_check CHECK (action_type = ANY (%L::text[]))',
                 v_vals);
END
$$;

-- ---------------------------------------------------------------- item 8: resolver (registry recipe step 2, exact shape)
CREATE FUNCTION ledger.iam_resolve_owner_stepup(p_tenant_id uuid, p_target_id uuid,
                                                OUT target_revision bigint, OUT created_by uuid)
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  -- the grant targets the tenant itself; nobody "created" it, so only the requester rule applies
  IF p_target_id IS DISTINCT FROM p_tenant_id OR NOT EXISTS (SELECT 1 FROM ledger.tenants t WHERE t.id = p_tenant_id) THEN
    RAISE EXCEPTION 'NOT_FOUND: owner step-up target %', p_target_id USING ERRCODE = 'P0002';
  END IF;
  target_revision := 0;
  created_by := NULL;
END $$;
ALTER FUNCTION ledger.iam_resolve_owner_stepup(uuid,uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.iam_resolve_owner_stepup(uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.iam_resolve_owner_stepup(uuid,uuid) TO il_erp_guard;

-- registry recipe step 3
INSERT INTO ledger.approval_action_registry (action_type, resolver, console_only, allowed_approver_roles, registered_in_migration)
VALUES ('OWNER_STEPUP_SELF_APPROVAL', 'ledger.iam_resolve_owner_stepup(uuid,uuid)', true, '{OWNER}',
        '0242_i2_owner_stepup_and_bank_console.sql');

-- ---------------------------------------------------------------- item 8: eligibility and checks
CREATE FUNCTION ledger._iam_owner_stepup_actions()
RETURNS text[]
LANGUAGE sql
IMMUTABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$ SELECT ARRAY['ROTATE_KMS_KEY','MANAGE_IP_ALLOWLIST']::text[] $$;

CREATE FUNCTION ledger._iam_owner_stepup_assert(p_tenant_id uuid, u ledger.users, s ledger.console_sessions, p_grant boolean)
RETURNS void
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_owners integer;
  v_kind   text;
  v_last   timestamptz;
BEGIN
  IF u.id IS NULL OR NOT u.is_active OR u.role <> 'OWNER' OR u.offboarded_at IS NOT NULL THEN
    RAISE EXCEPTION 'APPROVAL_APPROVER_INVALID: an owner step-up needs an active OWNER' USING ERRCODE = 'L5403';
  END IF;
  SELECT count(*) INTO v_owners FROM ledger.users x
   WHERE x.tenant_id = p_tenant_id AND x.role = 'OWNER' AND x.is_active AND x.offboarded_at IS NULL AND NOT x.is_system;
  IF v_owners <> 1 THEN
    RAISE EXCEPTION 'OWNER_STEPUP_NOT_SOLE_OWNER: another active OWNER can approve this (% active owners)', v_owners
      USING ERRCODE = 'L5403';
  END IF;
  SELECT f.factor_kind INTO v_kind FROM ledger.user_mfa_factors f
   WHERE f.tenant_id = p_tenant_id AND f.id = s.stepup_factor_id AND f.user_id = u.id AND f.revoked_at IS NULL;
  IF NOT COALESCE(s.user_id = u.id AND s.revoked_at IS NULL AND s.stepup_method = 'WEBAUTHN'
                  AND s.stepup_verified_at > now() - INTERVAL '5 minutes' AND v_kind = 'WEBAUTHN_ROAMING_HW', false) THEN
    RAISE EXCEPTION 'OWNER_STEPUP_HW_KEY_REQUIRED: an owner step-up needs a hardware security key step-up from the last 5 minutes'
      USING ERRCODE = 'L5403';
  END IF;
  IF p_grant THEN
    SELECT max(t.created_at) INTO v_last FROM ledger.approval_tokens t
     WHERE t.tenant_id = p_tenant_id AND t.action_type = 'OWNER_STEPUP_SELF_APPROVAL';
    IF v_last > now() - INTERVAL '24 hours' THEN
      RAISE EXCEPTION 'OWNER_STEPUP_COOLDOWN: the next owner step-up grant is possible after %', v_last + INTERVAL '24 hours'
        USING ERRCODE = 'L5403';
    END IF;
  END IF;
END $$;

CREATE FUNCTION ledger.iam_owner_stepup_preview(p_action_type text, p_reason text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  s ledger.console_sessions := ledger.l6a_console_ctx();
  u ledger.users;
BEGIN
  IF p_action_type IS NULL OR NOT (p_action_type = ANY (ledger._iam_owner_stepup_actions())) THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: an owner step-up serves only %', ledger._iam_owner_stepup_actions() USING ERRCODE = 'L5422';
  END IF;
  IF p_reason IS NULL OR length(btrim(p_reason)) < 10 THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: an owner step-up reason of at least 10 characters' USING ERRCODE = 'L5422';
  END IF;
  SELECT * INTO u FROM ledger.users x WHERE x.tenant_id = s.tenant_id AND x.id = s.user_id;
  IF u.id IS NULL OR NOT u.is_active OR u.role <> 'OWNER' THEN
    RAISE EXCEPTION 'APPROVAL_APPROVER_INVALID: an owner step-up is requested by an active OWNER' USING ERRCODE = 'L5403';
  END IF;
  RETURN ledger.approval_preview_open('OWNER_STEPUP_SELF_APPROVAL', s.tenant_id,
           jsonb_build_object('for_action_type', p_action_type, 'reason', btrim(p_reason)), 60);
END $$;

-- ---------------------------------------------------------------- item 9: supplier bank change console path
CREATE FUNCTION ledger._sbc_approval_payload(p_tenant_id uuid, p_request_id uuid)
RETURNS jsonb
LANGUAGE sql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
  SELECT jsonb_build_object('request_id', b.id, 'supplier_id', b.supplier_id, 'old_bank', b.old_bank_snapshot,
           'new_bank_code', b.new_bank_code, 'new_bank_branch', b.new_bank_branch, 'new_bank_account', b.new_bank_account,
           'new_iban', b.new_iban, 'new_bic_swift', b.new_bic_swift, 'verification_evidence_ref', b.verification_evidence_ref,
           'requested_by', b.requested_by, 'revision', b.revision)
    FROM ledger.supplier_bank_change_requests b WHERE b.tenant_id = p_tenant_id AND b.id = p_request_id
$$;

CREATE FUNCTION ledger.supplier_bank_change_approval_preview(p_request_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  s       ledger.console_sessions := ledger.l6a_console_ctx();
  c       ledger.request_context := ledger.l5_ctx();
  b       ledger.supplier_bank_change_requests;
  v_pay   jsonb;
  v_sha   bytea;
  v_id    uuid;
  v_exp   timestamptz := now() + INTERVAL '30 minutes';
BEGIN
  IF NOT COALESCE((ledger.iam_evaluate_access(s.tenant_id, s.user_id, 'treasury.supplier_bank_change') ->> 'allowed')::boolean, false) THEN
    RAISE EXCEPTION 'PERMISSION_DENIED: a supplier bank change preview needs treasury.supplier_bank_change' USING ERRCODE = 'L5403';
  END IF;
  SELECT * INTO b FROM ledger.supplier_bank_change_requests x
   WHERE x.tenant_id = s.tenant_id AND x.id = p_request_id FOR SHARE;                   -- rank 15
  IF b.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: supplier bank change request %', p_request_id USING ERRCODE = 'P0002';
  END IF;
  IF b.status <> 'PENDING_APPROVAL' THEN
    RAISE EXCEPTION 'R3_SBCR_NOT_PENDING: the request is %', b.status USING ERRCODE = '55000';
  END IF;
  v_pay := ledger._sbc_approval_payload(s.tenant_id, b.id);
  v_sha := ledger.jcs_sha256(v_pay);
  UPDATE ledger.approval_previews p SET status = 'SUPERSEDED'                           -- rank 49
   WHERE p.tenant_id = s.tenant_id AND p.action_type = 'APPROVE_SUPPLIER_BANK_CHANGE' AND p.target_id = b.id
     AND p.status = 'PENDING';
  INSERT INTO ledger.approval_previews (tenant_id, environment, action_type, target_id, target_revision, payload_canonical,
         payload_sha256, requested_by, requested_via_credential_kind, requested_via_credential_id, request_id, expires_at)
  VALUES (s.tenant_id, c.environment, 'APPROVE_SUPPLIER_BANK_CHANGE', b.id, b.revision, v_pay, v_sha, s.user_id,
          c.credential_kind, c.credential_id, c.request_id, v_exp)
  RETURNING id INTO v_id;
  RETURN jsonb_build_object('preview_id', v_id::text, 'action_type', 'APPROVE_SUPPLIER_BANK_CHANGE', 'target_id', b.id::text,
                            'target_revision', b.revision, 'payload_sha256', encode(v_sha, 'hex'), 'payload', v_pay,
                            'expires_at', v_exp, 'console_only', true,
                            'approval', 'a human other than the preview requester and the bank change requester approves in a console session with a hardware key');
END $$;

CREATE FUNCTION ledger.approve_supplier_bank_change_console(p_request_id uuid, p_approval_token_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  s          ledger.console_sessions := ledger.l6a_console_ctx();
  v_req      ledger.supplier_bank_change_requests%ROWTYPE;
  v_approver uuid;
  v_solo     boolean;
BEGIN
  IF NOT COALESCE((ledger.iam_evaluate_access(s.tenant_id, s.user_id, 'treasury.supplier_bank_change') ->> 'allowed')::boolean, false) THEN
    RAISE EXCEPTION 'PERMISSION_DENIED: a supplier bank change commit needs treasury.supplier_bank_change' USING ERRCODE = 'L5403';
  END IF;
  PERFORM ledger.l6a_money_gate(s.tenant_id, ARRAY[s.user_id]);                         -- rank 1 before the rank-15 lock
  SELECT * INTO v_req FROM ledger.supplier_bank_change_requests
   WHERE tenant_id = s.tenant_id AND id = p_request_id FOR UPDATE;                       -- rank 15
  IF NOT FOUND OR v_req.status <> 'PENDING_APPROVAL' THEN
    RAISE EXCEPTION 'R3_SBCR_NOT_PENDING' USING ERRCODE = '55000';
  END IF;
  PERFORM ledger.l6a_money_actors_active(s.tenant_id, ARRAY[v_req.requested_by]);
  PERFORM ledger._l5_consume_console_token(s.tenant_id, p_approval_token_id, 'APPROVE_SUPPLIER_BANK_CHANGE', p_request_id,
            v_req.revision, ledger.jcs_sha256(ledger._sbc_approval_payload(s.tenant_id, p_request_id)), s.user_id);   -- rank 50
  SELECT t.approved_by INTO v_approver FROM ledger.approval_tokens t WHERE t.tenant_id = s.tenant_id AND t.id = p_approval_token_id;
  SELECT solo_owner_mode INTO v_solo FROM ledger.tenants WHERE id = s.tenant_id;
  IF NOT v_solo AND v_approver = v_req.requested_by THEN
    RAISE EXCEPTION 'R3_SELF_APPROVAL: the requester cannot approve its own bank change' USING ERRCODE = '42501';
  END IF;
  PERFORM 1 FROM ledger.suppliers WHERE tenant_id = s.tenant_id AND id = v_req.supplier_id FOR UPDATE;
  UPDATE ledger.suppliers
     SET bank_code = v_req.new_bank_code, bank_branch = v_req.new_bank_branch, bank_account = v_req.new_bank_account,
         iban = v_req.new_iban, bic_swift = v_req.new_bic_swift
   WHERE tenant_id = s.tenant_id AND id = v_req.supplier_id;
  UPDATE ledger.supplier_bank_change_requests
     SET status = 'APPROVED', approved_by = v_approver, approval_token_id = p_approval_token_id, decided_at = now(),
         revision = revision + 1
   WHERE tenant_id = s.tenant_id AND id = p_request_id;
  RETURN jsonb_build_object('ok', true, 'request_id', p_request_id, 'approved_by', v_approver, 'status', 'APPROVED');
END $$;

DO $$
DECLARE
  f regprocedure;
BEGIN
  FOREACH f IN ARRAY ARRAY[
      'ledger._iam_owner_stepup_actions()'::regprocedure,
      'ledger._iam_owner_stepup_assert(uuid,ledger.users,ledger.console_sessions,boolean)'::regprocedure,
      'ledger.iam_owner_stepup_preview(text,text)'::regprocedure,
      'ledger._sbc_approval_payload(uuid,uuid)'::regprocedure,
      'ledger.supplier_bank_change_approval_preview(uuid)'::regprocedure,
      'ledger.approve_supplier_bank_change_console(uuid,uuid)'::regprocedure] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END $$;
GRANT EXECUTE ON FUNCTION ledger.iam_owner_stepup_preview(text,text) TO il_erp_preview;
GRANT EXECUTE ON FUNCTION ledger.supplier_bank_change_approval_preview(uuid) TO il_erp_preview;
GRANT EXECUTE ON FUNCTION ledger.approve_supplier_bank_change_console(uuid,uuid) TO il_erp_tier3_post;

-- ---------------------------------------------------------------- mint_approval_token (items 8 and 9)
CREATE OR REPLACE FUNCTION ledger.mint_approval_token(p_preview_id uuid, p_ttl_seconds integer DEFAULT 600)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c        ledger.request_context;
  s        ledger.console_sessions;
  u        ledger.users;
  p        ledger.approval_previews;
  r        ledger.approval_action_registry;
  v_rev    bigint;
  v_creat  uuid;
  v_solo   boolean;
  v_mode   text;
  v_fresh  boolean;
  v_ttl    integer := LEAST(GREATEST(COALESCE(p_ttl_seconds, 600), 60), 900);
  v_tok    uuid;
  v_exp    timestamptz;
  v_grant  ledger.approval_tokens;
  v_event  text;
BEGIN
  c := ledger.l5_ctx();
  IF c.credential_kind <> 'CONSOLE_SESSION' THEN
    RAISE EXCEPTION 'APPROVAL_MINT_CONSOLE_ONLY: approval tokens are minted only from a human console session (got %)',
      c.credential_kind USING ERRCODE = 'L5403';
  END IF;
  SELECT * INTO s FROM ledger.console_sessions x WHERE x.tenant_id = c.tenant_id AND x.id = c.credential_id FOR SHARE;
  v_fresh := (s.stepup_method = 'WEBAUTHN' AND s.stepup_verified_at > now() - INTERVAL '15 minutes')
          OR (s.mfa_method = 'WEBAUTHN' AND s.mfa_verified_at > now() - INTERVAL '15 minutes');
  IF NOT COALESCE(v_fresh, false) THEN
    RAISE EXCEPTION 'APPROVAL_MFA_INSUFFICIENT: minting needs a WebAuthn assertion from the last 15 minutes (TOTP is not enough)'
      USING ERRCODE = 'L5403';
  END IF;
  SELECT * INTO u FROM ledger.users x WHERE x.tenant_id = c.tenant_id AND x.id = c.actor_user_id;
  IF u.id IS NULL OR NOT u.is_active OR u.role NOT IN ('OWNER','BOOKKEEPER') THEN
    RAISE EXCEPTION 'APPROVAL_APPROVER_INVALID: only an active OWNER or BOOKKEEPER may approve' USING ERRCODE = 'L5403';
  END IF;

  SELECT * INTO p FROM ledger.approval_previews x WHERE x.tenant_id = c.tenant_id AND x.id = p_preview_id FOR UPDATE;
  IF p.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: approval preview %', p_preview_id USING ERRCODE = 'P0002';
  END IF;
  IF p.status <> 'PENDING' OR p.expires_at <= now() THEN
    RAISE EXCEPTION 'APPROVAL_PREVIEW_NOT_PENDING: preview is % (expires %)', p.status, p.expires_at USING ERRCODE = 'L5409';
  END IF;
  IF p.action_type = 'FINALIZE_DOCUMENT' THEN
    SELECT d.revision, d.created_by INTO v_rev, v_creat FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = p.target_id;
    IF v_rev IS DISTINCT FROM p.target_revision THEN
      RAISE EXCEPTION 'REVISION_CONFLICT: document changed after the preview (preview rev %, now %)', p.target_revision, v_rev
        USING ERRCODE = 'L5409';
    END IF;
  ELSIF p.action_type = 'MATCH_AR_PAYMENT' THEN
    SELECT d.revision, d.created_by INTO v_rev, v_creat
      FROM ledger.ar_payment_matches m
      JOIN ledger.documents d ON d.tenant_id = m.tenant_id AND d.id = m.proposed_document_id
     WHERE m.tenant_id = c.tenant_id AND m.id = p.target_id;
    IF v_rev IS DISTINCT FROM p.target_revision THEN
      RAISE EXCEPTION 'REVISION_CONFLICT: the draft receipt changed after the preview (preview rev %, now %)', p.target_revision, v_rev
        USING ERRCODE = 'L5409';
    END IF;
  ELSIF p.action_type = 'POST_LOAN_DRAWDOWN' THEN
    SELECT l.revision, l.created_by INTO v_rev, v_creat FROM ledger.loans l WHERE l.tenant_id = c.tenant_id AND l.id = p.target_id;
    IF v_rev IS DISTINCT FROM p.target_revision THEN
      RAISE EXCEPTION 'REVISION_CONFLICT: the loan changed after the preview (preview rev %, now %)', p.target_revision, v_rev
        USING ERRCODE = 'L5409';
    END IF;
  ELSIF p.action_type = 'APPROVE_SUPPLIER_BANK_CHANGE' THEN
    -- I2 item 9: the console path for a supplier bank change (preview: supplier_bank_change_approval_preview). Revision and
    -- creator come from the request, so the requester of the bank change never approves it in DUAL mode.
    SELECT b.revision, b.requested_by INTO v_rev, v_creat FROM ledger.supplier_bank_change_requests b
     WHERE b.tenant_id = c.tenant_id AND b.id = p.target_id;
    IF v_rev IS DISTINCT FROM p.target_revision THEN
      RAISE EXCEPTION 'REVISION_CONFLICT: the supplier bank change request changed after the preview (preview rev %, now %)',
        p.target_revision, v_rev USING ERRCODE = 'L5409';
    END IF;
  ELSIF COALESCE(ledger._approval_action_governed(p.action_type), false) THEN
    -- 0176: registry-governed types (Layer 6+). Not registered -> refused. Revision and creator come from the resolver.
    r := ledger._approval_registry_gate(p.action_type);
    IF r.allowed_approver_roles IS NOT NULL AND NOT (u.role = ANY (r.allowed_approver_roles)) THEN
      RAISE EXCEPTION 'APPROVAL_APPROVER_INVALID: % may be approved only by %', p.action_type, r.allowed_approver_roles
        USING ERRCODE = 'L5403';
    END IF;
    SELECT x.target_revision, x.created_by INTO v_rev, v_creat
      FROM ledger._approval_registry_resolve(p.action_type, c.tenant_id, p.target_id) x;
    IF v_rev IS DISTINCT FROM p.target_revision THEN
      RAISE EXCEPTION 'REVISION_CONFLICT: % target changed after the preview (preview rev %, now %)', p.action_type,
        p.target_revision, v_rev USING ERRCODE = 'L5409';
    END IF;
  END IF;

  SELECT t.solo_owner_mode INTO v_solo FROM ledger.tenants t WHERE t.id = c.tenant_id;
  IF p.action_type = 'OWNER_STEPUP_SELF_APPROVAL' THEN
    -- I2 item 8, step 1: the sole OWNER grants itself ONE self-approval (fresh hardware key, 24 h cooldown, security event)
    IF u.id <> p.requested_by THEN
      RAISE EXCEPTION 'APPROVAL_APPROVER_INVALID: an owner step-up grant is approved only by the OWNER who requested it'
        USING ERRCODE = 'L5403';
    END IF;
    PERFORM ledger._iam_owner_stepup_assert(c.tenant_id, u, s, true);
    v_mode := 'SOLO_OWNER_STEPUP';
    v_event := 'OWNER_STEPUP_GRANTED';
  ELSIF u.id <> p.requested_by AND u.id IS DISTINCT FROM v_creat THEN
    v_mode := 'DUAL';
  ELSIF v_solo AND u.role = 'OWNER' AND s.stepup_method = 'WEBAUTHN' AND s.stepup_verified_at > now() - INTERVAL '15 minutes' THEN
    v_mode := 'SOLO_OWNER_STEPUP';
  ELSIF p.action_type = ANY (ledger._iam_owner_stepup_actions()) THEN
    -- I2 item 8, step 2: the same OWNER self-approves an OWNER-only security action with its unused grant (consumed here).
    -- Without a grant the answer stays the plain dual-control refusal.
    SELECT g.* INTO v_grant FROM ledger.approval_tokens g
      JOIN ledger.approval_previews gp ON gp.tenant_id = g.tenant_id AND gp.id = g.preview_id
     WHERE g.tenant_id = c.tenant_id AND g.action_type = 'OWNER_STEPUP_SELF_APPROVAL' AND g.approved_by = u.id
       AND g.consumed_at IS NULL AND g.revoked_at IS NULL AND g.expires_at > now()
       AND gp.payload_canonical ->> 'for_action_type' = p.action_type
     ORDER BY g.id LIMIT 1 FOR UPDATE OF g;                                             -- rank 50
    IF v_grant.id IS NULL THEN
      RAISE EXCEPTION 'APPROVAL_DUAL_CONTROL_VIOLATION: the approver requested this change and holds no owner step-up grant for %',
        p.action_type USING ERRCODE = 'L5403';
    END IF;
    PERFORM ledger._iam_owner_stepup_assert(c.tenant_id, u, s, false);
    UPDATE ledger.approval_tokens x SET consumed_at = now(), consumed_in_xid = pg_current_xact_id(), consumed_by = u.id
     WHERE x.tenant_id = c.tenant_id AND x.id = v_grant.id;
    v_mode := 'SOLO_OWNER_STEPUP';
    v_event := 'OWNER_STEPUP_SELF_APPROVAL';
  ELSE
    RAISE EXCEPTION 'APPROVAL_DUAL_CONTROL_VIOLATION: the approver requested or created this change' USING ERRCODE = 'L5403';
  END IF;

  v_exp := now() + make_interval(secs => v_ttl);
  INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at, preview_id,
         target_revision, requested_by, approved_via_console_session_id, approval_mode, mfa_challenge_sha256)
  VALUES (c.tenant_id, p.action_type, p.target_id, p.payload_sha256, u.id, v_exp, p.id, p.target_revision, p.requested_by,
          s.id, v_mode,
          public.digest(convert_to(c.tenant_id::text || p.id::text, 'UTF8') || p.payload_sha256 || public.gen_random_bytes(32), 'sha256'))
  RETURNING id INTO v_tok;
  UPDATE ledger.approval_previews x SET status = 'APPROVED' WHERE x.tenant_id = c.tenant_id AND x.id = p.id;
  IF v_event IS NOT NULL THEN
    PERFORM ledger._sec_stage('TENANT', c.tenant_id, v_event, 'HIGH',
      jsonb_build_object('action_type', p.action_type, 'target_id', p.target_id, 'preview_id', p.id, 'approval_token_id', v_tok,
                         'grant_token_id', v_grant.id, 'console_session_id', s.id, 'stepup_factor_id', s.stepup_factor_id),
      NULL, u.id);
  END IF;

  RETURN jsonb_build_object('approval_token_id', v_tok::text, 'preview_id', p.id::text, 'action_type', p.action_type,
                            'target_id', p.target_id::text, 'approval_mode', v_mode, 'expires_at', v_exp,
                            'security_event', v_event);
END;
$function$;

-- ---------------------------------------------------------------- item 9: cooldown on every mint path
CREATE OR REPLACE FUNCTION ledger.l6a_tg_approval_token_mint_checks()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c       ledger.request_context;
  s       ledger.console_sessions;
  v_sid   uuid;
  v_fresh uuid;
  v_kind  text;
  v_until timestamptz;
  v_gi_r  uuid;
  v_gi_a  uuid;
  v_grace timestamptz;
BEGIN
  -- #38 (server created_at on approval_tokens) belongs to lane B: this trigger does not touch created_at.
  -- the approving session: the minting console session (0176 mint), else the console session of the current request
  -- (a Ring 3 token inserted inside a console request). A Ring 3 bound-actor insert has no session.
  c := ledger.l5_current_context();
  v_sid := COALESCE(NEW.approved_via_console_session_id,
                    CASE WHEN c.credential_kind = 'CONSOLE_SESSION' AND c.actor_user_id = NEW.approved_by THEN c.credential_id END);
  IF v_sid IS NOT NULL THEN
    SELECT * INTO s FROM ledger.console_sessions x WHERE x.tenant_id = NEW.tenant_id AND x.id = v_sid;
  END IF;
  -- #19: a factor enrolled through MFA recovery cannot approve before mint_eligible_after
  SELECT max(f.mint_eligible_after) INTO v_until FROM ledger.user_mfa_factors f
   WHERE f.tenant_id = NEW.tenant_id AND f.id IN (s.mfa_factor_id, s.stepup_factor_id);
  IF v_until > now() THEN
    RAISE EXCEPTION 'L6A_MINT_COOLDOWN: a factor enrolled through MFA recovery cannot approve before %', v_until
      USING ERRCODE = 'L5403';
  END IF;
  -- I2 item 9: the recovery cooldown applies on every mint path. Without an approving session (a Ring 3 bound actor, a
  -- guard insert) every unrevoked factor of the approver counts, and an open MFA recovery request blocks too.
  IF v_sid IS NULL THEN
    SELECT max(f.mint_eligible_after) INTO v_until FROM ledger.user_mfa_factors f
     WHERE f.tenant_id = NEW.tenant_id AND f.user_id = NEW.approved_by AND f.revoked_at IS NULL;
    IF v_until > now() THEN
      RAISE EXCEPTION 'L6A_MINT_COOLDOWN: a factor enrolled through MFA recovery cannot approve before %', v_until
        USING ERRCODE = 'L5403';
    END IF;
    IF EXISTS (SELECT 1 FROM ledger.mfa_recovery_requests r WHERE r.tenant_id = NEW.tenant_id AND r.user_id = NEW.approved_by
                  AND r.status IN ('PENDING_COOLDOWN','READY_TO_ENROLL')) THEN
      RAISE EXCEPTION 'L6A_MINT_COOLDOWN: the approver has an open MFA recovery request' USING ERRCODE = 'L5403';
    END IF;
  END IF;
  -- #12: two user rows of one person never make a DUAL approval
  IF NEW.approval_mode = 'DUAL' AND NEW.requested_by IS NOT NULL THEN
    SELECT u.global_identity_id INTO v_gi_r FROM ledger.users u WHERE u.tenant_id = NEW.tenant_id AND u.id = NEW.requested_by;
    SELECT u.global_identity_id INTO v_gi_a FROM ledger.users u WHERE u.tenant_id = NEW.tenant_id AND u.id = NEW.approved_by;
    IF v_gi_r IS NOT NULL AND v_gi_r = v_gi_a THEN
      RAISE EXCEPTION 'L6A_SAME_IDENTITY_DUAL: requester and approver are the same person' USING ERRCODE = 'L5403';
    END IF;
  END IF;
  -- #17: supplier bank changes are approved with a verified hardware key
  IF NEW.action_type IN ('APPROVE_SUPPLIER_BANK_CHANGE','REVERIFY_SUPPLIER_BANK_CHANGE') THEN
    SELECT t.mfa_rollout_grace_until INTO v_grace FROM ledger.tenants t WHERE t.id = NEW.tenant_id;
    IF EXISTS (SELECT 1 FROM ledger.user_mfa_factors f WHERE f.tenant_id = NEW.tenant_id AND f.user_id = NEW.approved_by
                 AND f.revoked_at IS NULL)
       OR (v_grace IS NOT NULL AND v_grace <= now()) THEN
      -- no session (Ring 3 bound actor) -> v_fresh stays NULL -> refused: fail closed
      v_fresh := CASE WHEN s.stepup_method = 'WEBAUTHN' AND s.stepup_verified_at > now() - INTERVAL '15 minutes'
                       AND s.stepup_factor_id IS NOT NULL THEN s.stepup_factor_id ELSE s.mfa_factor_id END;
      SELECT f.factor_kind INTO v_kind FROM ledger.user_mfa_factors f
       WHERE f.tenant_id = NEW.tenant_id AND f.id = v_fresh AND f.revoked_at IS NULL;
      IF v_kind IS DISTINCT FROM 'WEBAUTHN_ROAMING_HW' THEN
        RAISE EXCEPTION 'L6A_HW_KEY_REQUIRED: a supplier bank change is approved only with a verified hardware security key'
          USING ERRCODE = 'L5403';
      END IF;
    END IF;
  END IF;
  RETURN NEW;
END;
$function$;
