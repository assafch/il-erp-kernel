-- ============================================================================
-- 0019 — Ring 1 approval-token mint patch (Ring 3 weakness d)
-- ============================================================================
-- DEVIATION from "Ring 1/2 changes only as additive ALTERs" (same pattern as 0017):
-- ledger.tg_approval_tokens_guard is re-created with CREATE OR REPLACE (same
-- signature, owner and ACL kept). Body = pg_get_functiondef from a database
-- migrated through 0018, with ONE change marked "R3 weakness (d)":
--   whenever the session is bound to a verified API key, approved_by must be
--   that bound actor — for every action type, not only the three Ring 1 types.
-- Residual (reported): an UNBOUND session (no API key binding, e.g. the gateway's
-- internal path or the Ring 1/2 test harness) can still name any active
-- OWNER/BOOKKEEPER as approver for Ring 1/2 action types. Ring 3 action types are
-- already refused there by trg_r3_token_mint_by_approver (_r3_actor raises).
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger.tg_approval_tokens_guard()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v_role          TEXT;
  v_active        BOOLEAN;
  v_session_actor UUID;
BEGIN
  IF TG_OP = 'INSERT' THEN
    SELECT role, is_active INTO v_role, v_active
      FROM ledger.users
     WHERE tenant_id = NEW.tenant_id AND id = NEW.approved_by;

    IF NOT FOUND OR NOT v_active OR v_role NOT IN ('OWNER', 'BOOKKEEPER') THEN
      RAISE EXCEPTION 'approval_tokens.approved_by must be an active OWNER or BOOKKEEPER'
        USING ERRCODE = '42501';
    END IF;
    IF NEW.consumed_at IS NOT NULL THEN
      RAISE EXCEPTION 'approval_tokens must be created unconsumed'
        USING ERRCODE = '23514';
    END IF;
    v_session_actor := ledger.current_verified_session_actor(NEW.tenant_id);
    -- R3 weakness (d): a session bound to a verified API key may mint a token ONLY in its own
    -- actor's name, for EVERY action type (Ring 1/2 types included). Before this patch a TIER3
    -- key could mint OWNER-approved Ring 1/2 tokens for itself.
    IF v_session_actor IS NOT NULL AND v_session_actor <> NEW.approved_by THEN
      RAISE EXCEPTION 'APPROVAL_TOKEN_SESSION_ACTOR_MISMATCH: a bound session (actor %) may only mint tokens approved by itself, not by %',
        v_session_actor, NEW.approved_by
        USING ERRCODE = '42501';
    END IF;
    IF NEW.action_type IN ('FILE_ANNUAL_RETURN_S131', 'RESIDENCY_EXCEPTION_130A2', 'AUTHORIZE_PAPER_DESTRUCTION') THEN
      IF v_session_actor IS NULL OR v_session_actor <> NEW.approved_by THEN
        RAISE EXCEPTION 'APPROVAL_TOKEN_SESSION_ACTOR_MISMATCH: Minting % requires guard-verified session actor matching approved_by (%)',
          NEW.action_type, NEW.approved_by
          USING ERRCODE = '42501';
      END IF;
    END IF;
    RETURN NEW;
  END IF;

  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'approval_tokens cannot be deleted'
      USING ERRCODE = '42501';
  END IF;

  IF OLD.consumed_at IS NOT NULL THEN
    RAISE EXCEPTION 'approval_token already consumed and is immutable'
      USING ERRCODE = '42501';
  END IF;

  IF NEW.action_type <> OLD.action_type
     OR NEW.target_id <> OLD.target_id
     OR NEW.payload_sha256 <> OLD.payload_sha256
     OR NEW.approved_by <> OLD.approved_by
     OR NEW.expires_at <> OLD.expires_at THEN
    RAISE EXCEPTION 'approval_tokens fields are immutable'
      USING ERRCODE = '42501';
  END IF;

  IF NEW.consumed_at IS NOT NULL AND current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'approval_tokens may only be consumed by il_erp_guard (caller=%)', current_user
      USING ERRCODE = '42501';
  END IF;

  RETURN NEW;
END;
$function$;
