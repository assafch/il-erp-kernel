-- ============================================================================
-- 0027  Ring 3 — Open Banking consent expiry alerts 30/14/7 days (torture #44)
-- ----------------------------------------------------------------------------
-- run_consent_expiry_alerts(tenant) is the worker job. For every connection
-- that is not DISCONNECTED and whose consent ends in (0, 30d] it raises one
-- alert for the tightest band reached (7 / 14 / 30 days) unless that band was
-- already stamped, stamps it, and writes an OPEN_BANKING_CONSENT_EXPIRING audit
-- event. Bands that were skipped (first seen at 10 days -> the 30-day band) are
-- never sent later: only the current band is ever checked, and time only moves
-- forward. Clock = transaction time (no caller-supplied "now").
-- tg_r3_ob_consent_alert_gate: the stamps are server-side only; a client
-- cannot pre-stamp or clear them. Extending consent_valid_until (a renewed
-- consent) clears all three stamps so the next cycle alerts again.
-- ============================================================================

CREATE FUNCTION ledger.tg_r3_ob_consent_alert_gate()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'UPDATE' AND NEW.consent_valid_until IS DISTINCT FROM OLD.consent_valid_until
     AND (OLD.consent_valid_until IS NULL OR NEW.consent_valid_until > OLD.consent_valid_until) THEN
    -- renewed consent: a new alert cycle starts (applies to the guard too)
    NEW.consent_alert_30d_sent_at := NULL;
    NEW.consent_alert_14d_sent_at := NULL;
    NEW.consent_alert_7d_sent_at  := NULL;
    RETURN NEW;
  END IF;
  IF current_user = 'il_erp_guard' THEN
    RETURN NEW;
  END IF;
  IF TG_OP = 'INSERT' THEN
    IF num_nonnulls(NEW.consent_alert_30d_sent_at, NEW.consent_alert_14d_sent_at, NEW.consent_alert_7d_sent_at) > 0 THEN
      RAISE EXCEPTION 'R3_CONSENT_ALERT_SERVER_SIDE: consent alert stamps are written by run_consent_expiry_alerts() only'
        USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  IF (NEW.consent_alert_30d_sent_at, NEW.consent_alert_14d_sent_at, NEW.consent_alert_7d_sent_at)
     IS DISTINCT FROM (OLD.consent_alert_30d_sent_at, OLD.consent_alert_14d_sent_at, OLD.consent_alert_7d_sent_at) THEN
    RAISE EXCEPTION 'R3_CONSENT_ALERT_SERVER_SIDE: consent alert stamps are written by run_consent_expiry_alerts() only'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_r3_ob_consent_alert_gate
  BEFORE INSERT OR UPDATE ON ledger.open_banking_connections
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_r3_ob_consent_alert_gate();
ALTER TABLE ledger.open_banking_connections ENABLE ALWAYS TRIGGER trg_r3_ob_consent_alert_gate;

CREATE FUNCTION ledger.run_consent_expiry_alerts(p_tenant_id UUID)
RETURNS TABLE (connection_id UUID, alert_days SMALLINT, consent_valid_until TIMESTAMPTZ)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_c    RECORD;
  v_band SMALLINT;
  v_left INTERVAL;
  v_actor UUID;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);  -- the worker's bound key owner signs the audit events
  FOR v_c IN
    SELECT c.id, c.consent_valid_until cvu, c.institution_code,
           c.consent_alert_30d_sent_at a30, c.consent_alert_14d_sent_at a14, c.consent_alert_7d_sent_at a7
      FROM ledger.open_banking_connections c
     WHERE c.tenant_id = p_tenant_id AND c.connection_status <> 'DISCONNECTED'
       AND c.consent_valid_until IS NOT NULL
       AND c.consent_valid_until > now() AND c.consent_valid_until <= now() + interval '30 days'
     ORDER BY c.id
       FOR UPDATE
  LOOP
    v_left := v_c.cvu - now();
    v_band := CASE WHEN v_left <= interval '7 days' THEN 7 WHEN v_left <= interval '14 days' THEN 14 ELSE 30 END;
    CONTINUE WHEN (v_band = 7 AND v_c.a7 IS NOT NULL) OR (v_band = 14 AND v_c.a14 IS NOT NULL) OR (v_band = 30 AND v_c.a30 IS NOT NULL);
    UPDATE ledger.open_banking_connections c
       SET consent_alert_30d_sent_at = CASE WHEN v_band = 30 THEN now() ELSE c.consent_alert_30d_sent_at END,
           consent_alert_14d_sent_at = CASE WHEN v_band = 14 THEN now() ELSE c.consent_alert_14d_sent_at END,
           consent_alert_7d_sent_at  = CASE WHEN v_band = 7  THEN now() ELSE c.consent_alert_7d_sent_at  END,
           updated_at = now()
     WHERE c.tenant_id = p_tenant_id AND c.id = v_c.id;
    PERFORM ledger.append_audit_event(p_tenant_id, 'OPEN_BANKING_CONSENT_EXPIRING', 'open_banking_connections', v_c.id, v_actor, NULL, NULL,
      jsonb_build_object('alert_days', v_band, 'consent_valid_until', v_c.cvu, 'institution_code', v_c.institution_code));
    connection_id := v_c.id; alert_days := v_band; consent_valid_until := v_c.cvu;
    RETURN NEXT;
  END LOOP;
END;
$$;

ALTER FUNCTION ledger.run_consent_expiry_alerts(UUID) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.run_consent_expiry_alerts(UUID) FROM PUBLIC;
REVOKE ALL ON FUNCTION ledger.tg_r3_ob_consent_alert_gate() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.run_consent_expiry_alerts(UUID) TO il_erp_treasury_worker, il_erp_tier3_post, il_erp_guard;
GRANT EXECUTE ON FUNCTION ledger.tg_r3_ob_consent_alert_gate()
TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_treasury_worker, il_erp_guard, il_erp_owner;
