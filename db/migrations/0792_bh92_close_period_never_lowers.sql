-- ============================================================================
-- 0792 — BH-92: ledger.close_period never lowers a period status; only ledger.reopen_period reopens.
--
-- close_period (0301) read the old gl_status only for its audit row. close_period(..., 'SOFT_CLOSED') on a CLOSED period
-- set it back to SOFT_CLOSED, and _post_entry_internal then accepted ADJUSTING entries in it. No REOPEN_PERIOD approval
-- was needed, while reopen_period demands a console-minted approval (0611, BH-22). Leaving CLOSED is a reopen.
--
-- 1. ledger.close_period: the order is OPEN < SOFT_CLOSED < CLOSED. A target below the current status is refused with
--    PERIOD_STATUS_REGRESSION (P0001, a 422 at the gateway); nothing changes and no audit row is written.
--    OPEN -> SOFT_CLOSED, SOFT_CLOSED -> CLOSED and OPEN -> CLOSED work as before. A call with the current status works
--    as before (same status, a PERIOD_CLOSED audit row).
-- 2. Trigger trg_fiscal_periods_gl_status_order (BEFORE UPDATE OF gl_status) on ledger.fiscal_periods. A change to a lower
--    gl_status passes only for:
--      - ledger.reopen_period: target OPEN, and a REOPEN_PERIOD approval token for this period was consumed in this
--        transaction (consumed_at = now(), set by ledger._r3_consume_token);
--      - ledger.close_fiscal_year: a re-close moves the CLOSING period (seq 14) CLOSED -> SOFT_CLOSED and back to CLOSED
--        in the same call;
--      - the table owner (il_erp_owner) and superusers: migrations and test fixtures.
--    Every other role (every client tier role; il_erp_guard in any other function) is refused with
--    PERIOD_STATUS_LOWER_REFUSED (42501). The client tier roles also have no UPDATE on fiscal_periods (0551).
--    The function is SECURITY INVOKER: it reads current_user, which is il_erp_guard inside the SECURITY DEFINER writers.
-- Owner, grants, SECURITY DEFINER, volatility and search_path of close_period are kept; they are set again below.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------------------- 1. close_period
CREATE OR REPLACE FUNCTION ledger.close_period(p_tenant_id uuid, p_fiscal_period_id uuid, p_target_status text, p_actor_user_id uuid, p_api_key_id uuid DEFAULT NULL::uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_old_status TEXT;
BEGIN
  PERFORM ledger.l6_guard_irreversible('CLOSE_PERIOD', 'ledger.close_period');   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  IF p_target_status NOT IN ('SOFT_CLOSED', 'CLOSED') THEN
    RAISE EXCEPTION 'target_status must be SOFT_CLOSED or CLOSED' USING ERRCODE = '22023';
  END IF;

  PERFORM 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Actor user % missing or inactive', p_actor_user_id USING ERRCODE = '42501';
  END IF;

  SELECT gl_status INTO v_old_status
    FROM ledger.fiscal_periods
   WHERE tenant_id = p_tenant_id AND id = p_fiscal_period_id
   FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'fiscal_period % not found', p_fiscal_period_id USING ERRCODE = 'P0002';
  END IF;

  -- 0792 (BH-92): close_period only closes further. CLOSED -> SOFT_CLOSED is a reopen: ledger.reopen_period with a
  -- console-minted REOPEN_PERIOD approval (0611).
  IF array_position(ARRAY['OPEN', 'SOFT_CLOSED', 'CLOSED'], p_target_status)
     < array_position(ARRAY['OPEN', 'SOFT_CLOSED', 'CLOSED'], v_old_status) THEN
    RAISE EXCEPTION 'PERIOD_STATUS_REGRESSION: period % is %, close_period cannot move it back to %; leaving CLOSED needs ledger.reopen_period with a console approval',
      p_fiscal_period_id, v_old_status, p_target_status USING ERRCODE = 'P0001';
  END IF;

  UPDATE ledger.fiscal_periods
     SET gl_status = p_target_status
   WHERE tenant_id = p_tenant_id AND id = p_fiscal_period_id;

  PERFORM ledger.append_audit_event(
    p_tenant_id,
    'PERIOD_CLOSED',
    'fiscal_periods',
    p_fiscal_period_id,
    p_actor_user_id,
    NULL,
    p_api_key_id,
    jsonb_build_object('from_status', v_old_status, 'to_status', p_target_status)
  );
END;
$function$;
ALTER FUNCTION ledger.close_period(uuid, uuid, text, uuid, uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.close_period(uuid, uuid, text, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.close_period(uuid, uuid, text, uuid, uuid) TO il_erp_tier3_post;

-- ---------------------------------------------------------------------------- 2. table guard: no lowering but a reopen
CREATE FUNCTION ledger.tg_fiscal_periods_gl_status_order()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
BEGIN
  IF array_position(ARRAY['OPEN', 'SOFT_CLOSED', 'CLOSED'], NEW.gl_status)
     >= array_position(ARRAY['OPEN', 'SOFT_CLOSED', 'CLOSED'], OLD.gl_status) THEN
    RETURN NEW;
  END IF;
  -- migrations and test fixtures (the table owner, a superuser)
  IF current_user = 'il_erp_owner' OR EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname = current_user AND r.rolsuper) THEN
    RETURN NEW;
  END IF;
  IF current_user = 'il_erp_guard' THEN
    -- ledger.reopen_period: the REOPEN_PERIOD approval of this period was consumed in this transaction
    IF NEW.gl_status = 'OPEN' AND EXISTS (
         SELECT 1 FROM ledger.approval_tokens t
          WHERE t.tenant_id = NEW.tenant_id AND t.action_type = 'REOPEN_PERIOD' AND t.target_id = NEW.id
            AND t.consumed_at = now()) THEN
      RETURN NEW;
    END IF;
    -- ledger.close_fiscal_year: a re-close lowers the CLOSING period to SOFT_CLOSED and closes it again in the same call
    IF OLD.period_kind = 'CLOSING' AND OLD.gl_status = 'CLOSED' AND NEW.gl_status = 'SOFT_CLOSED' THEN
      RETURN NEW;
    END IF;
  END IF;
  RAISE EXCEPTION 'PERIOD_STATUS_LOWER_REFUSED: fiscal period % goes from % to %; only ledger.reopen_period with a console approval reopens a period',
    OLD.period_code, OLD.gl_status, NEW.gl_status USING ERRCODE = '42501';
END;
$function$;
ALTER FUNCTION ledger.tg_fiscal_periods_gl_status_order() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.tg_fiscal_periods_gl_status_order() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.tg_fiscal_periods_gl_status_order() TO il_erp_guard;

CREATE TRIGGER trg_fiscal_periods_gl_status_order
  BEFORE UPDATE OF gl_status ON ledger.fiscal_periods
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_fiscal_periods_gl_status_order();
