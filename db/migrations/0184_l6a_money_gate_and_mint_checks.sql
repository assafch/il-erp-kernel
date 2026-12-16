-- ============================================================================
-- 0184 — Layer 6 lane A (identity) part 5: the money freeze / active-actor gate in the Ring 3 money functions, and the
--        lane-A mint checks on approval_tokens.
--
--   l6a_money_gate(tenant, actors[])        locks tenants FOR NO KEY UPDATE (rank 1; the same lock _r3_prelock takes),
--                                           refuses while tenants.money_freeze_until > now() (L6A_MONEY_FROZEN, 423), and
--                                           refuses when a named actor is inactive or offboarded (L6A_ACTOR_OFFBOARDED, 409)
--   l6a_money_actors_active(tenant, actors[]) the actor half only (no lock), for use after a higher-rank lock
--
--   Replaced (pg_get_functiondef of the live function + ONE injected line at a unique anchor; owner, ACL, SECURITY
--   DEFINER, volatility and search_path are asserted unchanged afterwards):
--     dispatch_payment_run(uuid,uuid)            gate after _r3_prelock: actor, run.created_by, run.approved_by  (#8 #9)
--     approve_supplier_bank_change(uuid,uuid,uuid) gate right after v_actor (before the rank-15 lock) + requester check (#9)
--     start_treasury_transfer(uuid,uuid,uuid)    gate after _r3_prelock: actor, transfer.created_by              (#9)
--   Not gated, on purpose: settle_* / cancel_* (they close money that already moved or remove risk) and the Masav
--   return-file ingest (bank facts).
--
--   trg_l6a_approval_token_mint_checks (new, BEFORE INSERT on approval_tokens, ENABLE ALWAYS):
--     (#38 server created_at on approval_tokens is lane B's trigger; not touched here)
--     #19  a session whose login or step-up factor has mint_eligible_after > now() cannot mint
--     #12  DUAL: requester and approver can never be the same global identity
--     #17  APPROVE / REVERIFY_SUPPLIER_BANK_CHANGE needs a WEBAUTHN_ROAMING_HW factor in the fresh assertion, as soon as
--          the approver has enrolled any factor or the tenant MFA rollout grace has ended. Legacy approvers without
--          factors inside the grace keep the pre-L6 rule (reported as PARTIAL).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE FUNCTION ledger.l6a_money_actors_active(p_tenant_id uuid, p_actors uuid[])
RETURNS void
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_bad uuid;
BEGIN
  SELECT u.id INTO v_bad FROM ledger.users u
   WHERE u.tenant_id = p_tenant_id AND u.id = ANY (p_actors) AND (NOT u.is_active OR u.offboarded_at IS NOT NULL)
   ORDER BY u.id LIMIT 1;
  IF v_bad IS NOT NULL THEN
    RAISE EXCEPTION 'L6A_ACTOR_OFFBOARDED: user % who created, approved or runs this money movement is no longer active', v_bad
      USING ERRCODE = 'L5409';
  END IF;
END;
$$;

CREATE FUNCTION ledger.l6a_money_gate(p_tenant_id uuid, p_actors uuid[])
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_until timestamptz;
BEGIN
  SELECT t.money_freeze_until INTO v_until FROM ledger.tenants t WHERE t.id = p_tenant_id FOR NO KEY UPDATE;   -- rank 1
  IF v_until > now() THEN
    RAISE EXCEPTION 'L6A_MONEY_FROZEN: money movement is frozen until %', v_until USING ERRCODE = 'L5423';
  END IF;
  PERFORM ledger.l6a_money_actors_active(p_tenant_id, p_actors);
END;
$$;

DO $$
DECLARE
  f text;
BEGIN
  FOREACH f IN ARRAY ARRAY['ledger.l6a_money_actors_active(uuid,uuid[])', 'ledger.l6a_money_gate(uuid,uuid[])'] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END $$;

-- ---------------------------------------------------------------- replace the three money functions (one line each)
CREATE FUNCTION ledger.l6a_inject_after(p_fn regprocedure, p_anchor text, p_line text)
RETURNS void
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_def   text;
  v_new   text;
  v_n     integer;
  b_owner oid; b_acl text; b_secdef boolean; b_vol "char"; b_cfg text[];
  a_owner oid; a_acl text; a_secdef boolean; a_vol "char"; a_cfg text[];
BEGIN
  SELECT p.proowner, p.proacl::text, p.prosecdef, p.provolatile, p.proconfig
    INTO b_owner, b_acl, b_secdef, b_vol, b_cfg FROM pg_proc p WHERE p.oid = p_fn;
  v_def := pg_get_functiondef(p_fn);
  v_n := (length(v_def) - length(replace(v_def, p_anchor, ''))) / length(p_anchor);
  IF v_n <> 1 THEN
    RAISE EXCEPTION '0184: anchor found % times in % (expected exactly 1)', v_n, p_fn;
  END IF;
  IF position('L6 lane A money gate' IN v_def) > 0 THEN
    RAISE EXCEPTION '0184: % already carries the lane-A gate', p_fn;
  END IF;
  v_new := replace(v_def, p_anchor, p_anchor || p_line);
  EXECUTE v_new;
  SELECT p.proowner, p.proacl::text, p.prosecdef, p.provolatile, p.proconfig
    INTO a_owner, a_acl, a_secdef, a_vol, a_cfg FROM pg_proc p WHERE p.oid = p_fn;
  IF (a_owner, a_acl, a_secdef, a_vol, a_cfg) IS DISTINCT FROM (b_owner, b_acl, b_secdef, b_vol, b_cfg) THEN
    RAISE EXCEPTION '0184: % changed owner / grants / security / volatility / config', p_fn;
  END IF;
END;
$$;
REVOKE ALL ON FUNCTION ledger.l6a_inject_after(regprocedure,text,text) FROM PUBLIC;

SELECT ledger.l6a_inject_after('ledger.dispatch_payment_run(uuid,uuid)'::regprocedure,
  E'  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, v_dates, v_accts);\n',
  E'  PERFORM ledger.l6a_money_gate(p_tenant_id, ARRAY[v_actor, v_run.created_by, v_run.approved_by]);  -- L6 lane A money gate (#8 #9)\n');

SELECT ledger.l6a_inject_after('ledger.start_treasury_transfer(uuid,uuid,uuid)'::regprocedure,
  E'  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[v_date], ARRAY[v_src, v_cit]);\n',
  E'  PERFORM ledger.l6a_money_gate(p_tenant_id, ARRAY[v_actor, v_tt.created_by]);  -- L6 lane A money gate (#9)\n');

SELECT ledger.l6a_inject_after('ledger.approve_supplier_bank_change(uuid,uuid,uuid)'::regprocedure,
  E'  v_actor := ledger._r3_actor(p_tenant_id);\n',
  E'  PERFORM ledger.l6a_money_gate(p_tenant_id, ARRAY[v_actor]);  -- L6 lane A money gate (#9), rank 1 before the rank-15 lock\n');

-- second line in approve_supplier_bank_change: the requester must still be active (marker checked only once above)
DO $$
DECLARE
  v_def text;
  v_anchor text := E'  SELECT solo_owner_mode INTO v_solo FROM ledger.tenants WHERE id = p_tenant_id;\n';
  v_n integer;
BEGIN
  v_def := pg_get_functiondef('ledger.approve_supplier_bank_change(uuid,uuid,uuid)'::regprocedure);
  v_n := (length(v_def) - length(replace(v_def, v_anchor, ''))) / length(v_anchor);
  IF v_n <> 1 THEN
    RAISE EXCEPTION '0184: requester anchor found % times', v_n;
  END IF;
  EXECUTE replace(v_def, v_anchor,
    E'  PERFORM ledger.l6a_money_actors_active(p_tenant_id, ARRAY[v_req.requested_by]);  -- L6 lane A (#7)\n' || v_anchor);
END $$;

DROP FUNCTION ledger.l6a_inject_after(regprocedure,text,text);   -- migration-local helper created above (not an existing object)

-- ---------------------------------------------------------------- mint checks on approval_tokens
CREATE FUNCTION ledger.l6a_tg_approval_token_mint_checks()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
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
$$;
ALTER FUNCTION ledger.l6a_tg_approval_token_mint_checks() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.l6a_tg_approval_token_mint_checks() FROM PUBLIC;
CREATE TRIGGER trg_l6a_approval_token_mint_checks BEFORE INSERT ON ledger.approval_tokens
  FOR EACH ROW EXECUTE FUNCTION ledger.l6a_tg_approval_token_mint_checks();
ALTER TABLE ledger.approval_tokens ENABLE ALWAYS TRIGGER trg_l6a_approval_token_mint_checks;

-- user_invitations / webauthn_challenges / user_offboardings already force created_at / offboarded_at (0181, #38)
