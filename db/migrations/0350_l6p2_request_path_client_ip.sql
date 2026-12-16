-- ============================================================================
-- 0350 — Layer 6 phase 2, lane P2 (identity and request leftovers), task 1: every request carries the client address.
--
--   ledger.begin_request(text,uuid,uuid,text,text,text)   DROPPED (the 6-argument overload of 0096 / 0230). Every
--                                                          caller (gateway, console, tests) uses the 7-argument form.
--                                                          Owner decision in docs/layer6-phase2-plan.md (P2 owns
--                                                          begin_request, all overloads). The 7-argument form and the
--                                                          shared body ledger._l6i_begin_request_core are unchanged.
--   request_context.ck_rc_client_ip                       REBUILT from the live definition without the LEGACY_6ARG
--                                                          clause: CHECK (channel = 'WORKER' OR client_ip IS NOT NULL)
--                                                          (06-iam spec §1.4 item 5). Guarded: the live text must be the
--                                                          0200 text with that one clause; anything else stops the
--                                                          migration. The new constraint is added NOT VALID and then
--                                                          validated when no stale LEGACY row is left (request_context is
--                                                          UNLOGGED housekeeping data, older than 1 hour is deleted by
--                                                          every begin_request; no row is deleted here).
--   request_context.client_ip_source DEFAULT              'LEGACY_6ARG' -> 'GATEWAY'. The value CHECK keeps
--                                                          LEGACY_6ARG as an allowed value (never remove a value); a row
--                                                          that names it still needs client_ip now.
--
-- Lock order: DDL only (ACCESS EXCLUSIVE on request_context for the constraint swap).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- the 6-argument overload
DO $$
BEGIN
  IF to_regprocedure('ledger.begin_request(text,uuid,uuid,text,text,text)') IS NOT NULL THEN
    DROP FUNCTION ledger.begin_request(text,uuid,uuid,text,text,text);
  END IF;
  IF to_regprocedure('ledger.begin_request(text,uuid,uuid,text,text,text,inet)') IS NULL THEN
    RAISE EXCEPTION '0350: the 7-argument begin_request is missing';
  END IF;
END $$;

-- ---------------------------------------------------------------- ck_rc_client_ip without LEGACY_6ARG
DO $$
DECLARE
  v_def  text;
  v_new  text := 'CHECK (((channel = ''WORKER''::text) OR (client_ip IS NOT NULL)))';
  v_left integer;
BEGIN
  SELECT pg_get_constraintdef(c.oid) INTO v_def FROM pg_constraint c
   WHERE c.conrelid = 'ledger.request_context'::regclass AND c.conname = 'ck_rc_client_ip';
  IF v_def IS NULL THEN
    RAISE EXCEPTION '0350: ck_rc_client_ip not found';
  END IF;
  IF v_def = v_new THEN
    RETURN;                                                                              -- already rebuilt
  END IF;
  IF v_def <> 'CHECK (((channel = ''WORKER''::text) OR (client_ip IS NOT NULL) OR (client_ip_source = ''LEGACY_6ARG''::text)))' THEN
    RAISE EXCEPTION '0350: ck_rc_client_ip has an unexpected live definition: %', v_def;
  END IF;
  ALTER TABLE ledger.request_context DROP CONSTRAINT ck_rc_client_ip;
  ALTER TABLE ledger.request_context
    ADD CONSTRAINT ck_rc_client_ip CHECK (channel = 'WORKER' OR client_ip IS NOT NULL) NOT VALID;
  SELECT count(*) INTO v_left FROM ledger.request_context rc WHERE rc.channel <> 'WORKER' AND rc.client_ip IS NULL;
  IF v_left = 0 THEN
    ALTER TABLE ledger.request_context VALIDATE CONSTRAINT ck_rc_client_ip;
  ELSE
    RAISE NOTICE '0350: % stale request_context rows without client_ip; ck_rc_client_ip stays NOT VALID until housekeeping removes them', v_left;
  END IF;
END $$;

ALTER TABLE ledger.request_context ALTER COLUMN client_ip_source SET DEFAULT 'GATEWAY';

COMMENT ON COLUMN ledger.request_context.client_ip_source IS
  '0200 / 0230 / 0350: GATEWAY = the 7-argument begin_request() (every REST, MCP and CONSOLE request). BREAK_GLASS = '
  'a break-glass session. WORKER = a worker row (no address). LEGACY_6ARG is a retired value: the 6-argument '
  'begin_request() was dropped in 0350 and ck_rc_client_ip needs client_ip on every non-WORKER row.';
COMMENT ON CONSTRAINT ck_rc_client_ip ON ledger.request_context IS
  '06-iam spec §1.4 item 5 (0350): a request row carries the edge-derived client address unless the channel is WORKER.';
