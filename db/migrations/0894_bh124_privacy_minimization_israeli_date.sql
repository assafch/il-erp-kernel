-- ============================================================================
-- 0894 — BH-124 / BH-125 class: the yearly privacy minimization review compares an AP inbox file's retain_until (a DATE)
-- with the Israeli date.
--
-- Defect: ledger.privacy_minimization_review_run listed AP inbox files with x.retain_until < now(). retain_until is a DATE
-- (its default is the Israeli date, 0892); the comparison cast it to midnight of the SESSION time zone. On a session east
-- or west of Israel the list of files past retention moved by a day near midnight. Found by the catalog test of the
-- IAM and privacy areas (tests/bughunt/bh-124-125-israeli-date.test.ts): no function of these areas reads CURRENT_DATE or
-- compares a DATE column with now().
-- Rule: every statutory date of the kernel is an Israeli date (BH-12); research/05-schema/06-iam-cybersecurity-privacy-spec.md.
-- Fix: x.retain_until <= v_today, where v_today = (now() AT TIME ZONE 'Asia/Jerusalem')::date is already declared in the
-- function. The meaning is kept: before, on an Israeli session, a file whose retain_until is today was listed (midnight
-- of today < now()); it is still listed. Only the session time zone no longer changes the list.
--
-- Function ownership (bug hunt round 6, task 5: the privacy area; no other task owns this function). It keeps its
-- signature, owner, ACL, SECURITY DEFINER, volatility and search_path: started from pg_get_functiondef on a DB migrated
-- through 0831; only the one comparison changed.
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger.privacy_minimization_review_run(p_review_year smallint)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c      ledger.request_context := ledger._l6e_require('privacy.manage', NULL, 'POST /v1/privacy/minimization-reviews');
  v_cust uuid[];
  v_supp uuid[];
  v_user uuid[];
  v_esig uuid[];
  v_file uuid[];
  v_chk  uuid[];
  v_f    jsonb;
  v_n    integer;
  m      ledger.privacy_minimization_reviews;
  v_today date := (now() AT TIME ZONE 'Asia/Jerusalem')::date;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('l6e_reg:' || c.tenant_id::text));
  SELECT COALESCE(array_agg(x.id ORDER BY x.id), '{}') INTO v_cust FROM ledger.customers x
   WHERE x.tenant_id = c.tenant_id AND NOT x.is_active AND x.processing_restricted_at IS NULL
     AND (x.phone IS NOT NULL OR x.email IS NOT NULL)
     AND NOT (ledger._l6e_retention_facts(c.tenant_id, 'CUSTOMER', x.id)->>'blocks_erasure')::boolean;
  SELECT COALESCE(array_agg(x.id ORDER BY x.id), '{}') INTO v_supp FROM ledger.suppliers x
   WHERE x.tenant_id = c.tenant_id AND NOT x.is_active AND x.processing_restricted_at IS NULL
     AND (x.bank_account IS NOT NULL OR x.iban IS NOT NULL)
     AND NOT (ledger._l6e_retention_facts(c.tenant_id, 'SUPPLIER', x.id)->>'blocks_erasure')::boolean;
  SELECT COALESCE(array_agg(x.id ORDER BY x.id), '{}') INTO v_user FROM ledger.users x
   WHERE x.tenant_id = c.tenant_id AND NOT x.is_active AND NOT x.is_system AND x.national_id IS NOT NULL;
  SELECT COALESCE(array_agg(x.id ORDER BY x.id), '{}') INTO v_esig FROM ledger.customer_esign_consents x
   WHERE x.tenant_id = c.tenant_id AND x.retention_until < v_today;
  -- BH-124 class (0894): retain_until is a DATE; compared with the Israeli date, not with now() (session-zone midnight)
  SELECT COALESCE(array_agg(x.id ORDER BY x.id), '{}') INTO v_file FROM ledger.ap_inbox_files x
   WHERE x.tenant_id = c.tenant_id AND x.retain_until <= v_today AND NOT COALESCE(x.legal_hold, false);
  SELECT COALESCE(array_agg(x.id ORDER BY x.id), '{}') INTO v_chk FROM ledger.checks x
   WHERE x.tenant_id = c.tenant_id AND (make_date(extract(year FROM x.due_date)::integer, 12, 31) + INTERVAL '7 years')::date < v_today;

  v_n := cardinality(v_cust) + cardinality(v_supp) + cardinality(v_user) + cardinality(v_esig) + cardinality(v_file) + cardinality(v_chk);
  v_f := jsonb_build_object(
    'customers_inactive_with_contact', jsonb_build_object('count', cardinality(v_cust), 'ids', to_jsonb(v_cust[1:20])),
    'suppliers_inactive_with_bank',    jsonb_build_object('count', cardinality(v_supp), 'ids', to_jsonb(v_supp[1:20])),
    'users_inactive_with_national_id', jsonb_build_object('count', cardinality(v_user), 'ids', to_jsonb(v_user[1:20])),
    'esign_consents_past_retention',   jsonb_build_object('count', cardinality(v_esig), 'ids', to_jsonb(v_esig[1:20])),
    'ap_inbox_files_past_retention',   jsonb_build_object('count', cardinality(v_file), 'ids', to_jsonb(v_file[1:20])),
    'checks_past_retention',           jsonb_build_object('count', cardinality(v_chk),  'ids', to_jsonb(v_chk[1:20])),
    'scanned_at', now());

  SELECT * INTO m FROM ledger.privacy_minimization_reviews x
   WHERE x.tenant_id = c.tenant_id AND x.review_year = p_review_year FOR UPDATE;
  IF FOUND THEN
    IF m.remediation_status = 'SIGNED_OFF' THEN
      RAISE EXCEPTION 'REVIEW_SIGNED_OFF: the % review is signed off', p_review_year USING ERRCODE = 'L5409';
    END IF;
    UPDATE ledger.privacy_minimization_reviews x SET excess_records_found = v_n, findings_jsonb = v_f, remediation_status = 'OPEN'
     WHERE x.tenant_id = m.tenant_id AND x.id = m.id RETURNING * INTO m;
  ELSE
    INSERT INTO ledger.privacy_minimization_reviews (tenant_id, review_year, excess_records_found, findings_jsonb)
    VALUES (c.tenant_id, p_review_year, v_n, v_f) RETURNING * INTO m;
  END IF;
  RETURN to_jsonb(m);
END;
$function$;
