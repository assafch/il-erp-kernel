-- ============================================================================
-- 0891 — BH-125: the privacy officer lookups compare the officer's dates with the Israeli date.
--
-- Defect: ledger.privacy_officer_appoint stores appointed_at (a DATE) as the Israeli date. ledger.l6e_tenant_privacy_officer
-- and ledger.l6e_resolve_privacy_officer tested appointed_at <= now() AND (ended_at IS NULL OR ended_at > now()): the
-- DATE is cast to midnight of the SESSION time zone. On a session west of Israel (UTC is the usual cloud default) a new
-- officer was not found for the hours after Israeli midnight: DPO_MISSING on incident review, on break-glass approval
-- and in the compliance overview. On a session east of Israel an officer whose end date is tomorrow (Israeli) was
-- already gone. ledger._l6e_tg_dpo_scope compared ended_at with CURRENT_DATE (the session date).
-- Rule: research/05-schema/06-iam-cybersecurity-privacy-spec.md section 3 and C-25; every statutory date of the kernel
-- is an Israeli date (BH-12).
-- Fix: the three functions compare the DATE columns with v_today = (now() AT TIME ZONE 'Asia/Jerusalem')::date:
--   l6e_tenant_privacy_officer, l6e_resolve_privacy_officer:
--     appointed_at <= v_today AND (ended_at IS NULL OR ended_at > v_today)
--   _l6e_tg_dpo_scope: ended_at < v_today  -> DPO_ENDED
-- Each function keeps its present meaning of the end date (owner question OQ-47, not decided here):
--   * the two lookups: an officer whose end date is today is NOT active today (the old "ended_at > now()" was false from
--     midnight of the end date on);
--   * _l6e_tg_dpo_scope: an officer whose end date is today may still be named on a row today (only an end date before
--     today raises DPO_ENDED), as before;
--   * ledger.privacy_compliance_overview (not changed: it already uses the Israeli date) counts an officer whose end
--     date is today as active (ended_at >= v_today) and does not test appointed_at.
-- The three readings of "end date today" differ; OQ-47 asks the owner which one is the rule.
--
-- Function ownership (bug hunt round 6, task 5): the privacy officer functions are task 5's. Each keeps its signature,
-- owner il_erp_guard, ACL, SECURITY setting (the two lookups DEFINER, the trigger function INVOKER), volatility and
-- search_path: started from pg_get_functiondef on a DB migrated through 0831; only the date comparison changed. The
-- trigger function runs with the caller's rights, so the date is the inline expression, not a helper function.
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger.l6e_tenant_privacy_officer(p_tenant_id uuid)
 RETURNS uuid
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
  SELECT o.id FROM ledger.privacy_officers o
   WHERE o.tenant_id = p_tenant_id
     AND o.appointed_at <= (now() AT TIME ZONE 'Asia/Jerusalem')::date
     -- OQ-47: an officer whose end date is today (Israeli date) is not active today
     AND (o.ended_at IS NULL OR o.ended_at > (now() AT TIME ZONE 'Asia/Jerusalem')::date)
   ORDER BY o.appointed_at DESC, o.id
   LIMIT 1
$function$;

CREATE OR REPLACE FUNCTION ledger.l6e_resolve_privacy_officer(p_tenant_id uuid)
 RETURNS uuid
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
  SELECT o.id FROM ledger.privacy_officers o
   WHERE (o.tenant_id = p_tenant_id OR o.tenant_id IS NULL)
     AND o.appointed_at <= (now() AT TIME ZONE 'Asia/Jerusalem')::date
     -- OQ-47: an officer whose end date is today (Israeli date) is not active today
     AND (o.ended_at IS NULL OR o.ended_at > (now() AT TIME ZONE 'Asia/Jerusalem')::date)
   ORDER BY (o.tenant_id IS NULL), o.appointed_at DESC, o.id
   LIMIT 1
$function$;

CREATE OR REPLACE FUNCTION ledger._l6e_tg_dpo_scope()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE o RECORD;
BEGIN
  IF NEW.dpo_id IS NULL THEN RETURN NEW; END IF;
  IF TG_OP = 'UPDATE' AND NEW.dpo_id IS NOT DISTINCT FROM OLD.dpo_id THEN RETURN NEW; END IF;
  SELECT p.tenant_id, p.ended_at INTO o FROM ledger.privacy_officers p WHERE p.id = NEW.dpo_id;
  IF NOT FOUND OR (o.tenant_id IS NOT NULL AND o.tenant_id <> NEW.tenant_id) THEN
    RAISE EXCEPTION 'DPO_NOT_FOUND: privacy officer % is not this tenant''s or the platform''s', NEW.dpo_id USING ERRCODE = 'L5422';
  END IF;
  IF o.tenant_id IS NULL AND TG_TABLE_NAME <> 'ppa_database_notices' THEN
    RAISE EXCEPTION 'DPO_TENANT_OFFICER_REQUIRED: the platform DPO handles notices only; % needs the tenant''s own privacy officer', TG_TABLE_NAME
      USING ERRCODE = 'L5422';
  END IF;
  -- OQ-47: an end date before today (Israeli date) is ended; an end date of today is still accepted here
  IF o.ended_at IS NOT NULL AND o.ended_at < (now() AT TIME ZONE 'Asia/Jerusalem')::date THEN
    RAISE EXCEPTION 'DPO_ENDED: privacy officer % ended on %', NEW.dpo_id, o.ended_at USING ERRCODE = 'L5409';
  END IF;
  RETURN NEW;
END;
$function$;
