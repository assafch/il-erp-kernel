-- ============================================================================
-- 0098 — Layer 5: AGENT keys cannot act through the legacy (no request_context) paths
--
-- Ring 3/4 guards read the verified actor from ledger._session_auth_contexts, which ledger.bind_authenticated_session()
-- fills from an API-key plaintext. Without a request_context row the Layer 5 gates (0096) stand aside for legacy callers,
-- so an AGENT key bound that way would finalize documents with no human approval. This trigger closes that path:
--   * no request_context in this transaction  -> the bridge may not carry an AGENT key (AGENT_KEY_GATEWAY_ONLY)
--   * a request_context exists                -> the bridge may only carry the request's own API key, for the same
--                                                tenant and actor (SESSION_BRIDGE_MISMATCH); a console request carries none
-- begin_request() inserts request_context before it writes the bridge, so the gateway path is unaffected.
-- The same rule covers an AGENT key id passed as a plain parameter with no request context and no bind at all:
--   documents       DRAFT -> *       with finalized_via_api_key_id of an AGENT key and no request_context -> refused
--   journal_entries DRAFT -> POSTED  with posted_via_api_key_id    of an AGENT key and no request_context -> refused
-- Residual (pre-existing trust model): a caller holding the gateway's own database credentials who names no API key
-- at all is still a legacy caller. The agent never holds those credentials; only the gateway process does.
-- No existing function is replaced; bind_authenticated_session(), finalize_document() and post_entry() are untouched.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE FUNCTION ledger.tg_l5_session_bridge_guard()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c       ledger.request_context;
  v_class text;
BEGIN
  c := ledger.l5_current_context();
  IF c.xid IS NULL THEN
    SELECT k.key_class INTO v_class FROM ledger.api_keys k WHERE k.id = NEW.api_key_id;
    IF v_class = 'AGENT' THEN
      RAISE EXCEPTION 'AGENT_KEY_GATEWAY_ONLY: AGENT keys authenticate only through the MCP gateway (begin_request)'
        USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  IF c.credential_kind <> 'API_KEY'
     OR NEW.api_key_id IS DISTINCT FROM c.credential_id
     OR NEW.tenant_id IS DISTINCT FROM c.tenant_id
     OR NEW.actor_user_id IS DISTINCT FROM c.actor_user_id
     OR NEW.tx_id IS DISTINCT FROM c.xid THEN
    RAISE EXCEPTION 'SESSION_BRIDGE_MISMATCH: the session bridge must carry the authenticated request''s own key'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_l5_session_bridge_guard
  BEFORE INSERT OR UPDATE ON ledger._session_auth_contexts
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l5_session_bridge_guard();
ALTER TABLE ledger._session_auth_contexts ENABLE ALWAYS TRIGGER trg_l5_session_bridge_guard;

ALTER FUNCTION ledger.tg_l5_session_bridge_guard() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.tg_l5_session_bridge_guard() FROM PUBLIC;

-- ---------------------------------------------------------------- AGENT key id named outside a gateway request
CREATE FUNCTION ledger.tg_l5_agent_key_outside_gateway()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_key   uuid;
  v_class text;
BEGIN
  IF (ledger.l5_current_context()).xid IS NOT NULL THEN
    RETURN NEW;               -- inside a gateway request the 0096 gates decide
  END IF;
  -- to_jsonb keeps the field lookup valid for both row types (a plpgsql CASE would resolve both NEW fields)
  v_key := (to_jsonb(NEW) ->> CASE TG_TABLE_NAME WHEN 'documents' THEN 'finalized_via_api_key_id'
                                                 ELSE 'posted_via_api_key_id' END)::uuid;
  IF v_key IS NOT NULL THEN
    SELECT k.key_class INTO v_class FROM ledger.api_keys k WHERE k.id = v_key;
    IF v_class = 'AGENT' THEN
      RAISE EXCEPTION 'AGENT_KEY_GATEWAY_ONLY: an AGENT key acts only inside an MCP gateway request'
        USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_l5_doc_agent_key_outside_gateway
  BEFORE UPDATE OF status ON ledger.documents
  FOR EACH ROW WHEN (OLD.status = 'DRAFT' AND NEW.status <> 'DRAFT')
  EXECUTE FUNCTION ledger.tg_l5_agent_key_outside_gateway();
ALTER TABLE ledger.documents ENABLE ALWAYS TRIGGER trg_l5_doc_agent_key_outside_gateway;

CREATE TRIGGER trg_l5_je_agent_key_outside_gateway
  BEFORE UPDATE OF status ON ledger.journal_entries
  FOR EACH ROW WHEN (OLD.status = 'DRAFT' AND NEW.status = 'POSTED')
  EXECUTE FUNCTION ledger.tg_l5_agent_key_outside_gateway();
ALTER TABLE ledger.journal_entries ENABLE ALWAYS TRIGGER trg_l5_je_agent_key_outside_gateway;

ALTER FUNCTION ledger.tg_l5_agent_key_outside_gateway() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.tg_l5_agent_key_outside_gateway() FROM PUBLIC;
