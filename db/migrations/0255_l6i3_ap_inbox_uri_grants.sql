-- ============================================================================
-- 0255 — Layer 6 integration lane I3 (part 6): object URIs of AP inbox files leave the tier roles' SELECT.
--
--   ap_inbox_files: the table-level SELECT of il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue,
--   il_erp_tier3_post and il_erp_cpa_auditor is REVOKED and re-granted per column, WITHOUT
--     storage_uri, quarantine_uri, clean_uri   (named by the integration plan)
--     original_worm_uri                        (the untouched original: same risk as the quarantine object)
--   A tier role reads a file only through l6d_attachment_servable (lane D) or lane E's logged download grant.
--   Unchanged: INSERT (tier 2/3), tier 3's column UPDATE (writes need no SELECT on the written column), and the
--   platform workers' table SELECT (sig_verifier, shaam_worker, backup_verifier).
--
--   l6d_attachment_servable(uuid)     REPLACED (pg_get_functiondef of main, then edited; owner il_erp_guard, SECURITY
--                                     DEFINER, STABLE, grants unchanged). A legacy row (CLEAN_CDR_READY, clean_uri NULL)
--                                     now raises ATTACHMENT_RESCAN_REQUIRED (same SQLSTATE L5409, so callers see the same
--                                     refusal class); the cdr worker re-queues it (l6d_legacy_rescan_claim, 0254).
--                                     It never falls back to storage_uri.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

DO $$
DECLARE
  r    text;
  cols text;
BEGIN
  SELECT string_agg(quote_ident(a.attname), ', ' ORDER BY a.attnum) INTO cols
    FROM pg_attribute a
   WHERE a.attrelid = 'ledger.ap_inbox_files'::regclass AND a.attnum > 0 AND NOT a.attisdropped
     AND a.attname NOT IN ('storage_uri','quarantine_uri','clean_uri','original_worm_uri');
  FOREACH r IN ARRAY ARRAY['il_erp_tier1_ro','il_erp_tier2_draft','il_erp_tier2_issue','il_erp_tier3_post',
                           'il_erp_cpa_auditor'] LOOP
    EXECUTE format('REVOKE SELECT ON ledger.ap_inbox_files FROM %I', r);
    EXECUTE format('GRANT SELECT (%s) ON ledger.ap_inbox_files TO %I', cols, r);
  END LOOP;
END
$$;

CREATE OR REPLACE FUNCTION ledger.l6d_attachment_servable(p_ap_inbox_file_id uuid)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  f ledger.ap_inbox_files;
BEGIN
  SELECT * INTO f FROM ledger.ap_inbox_files x
   WHERE x.tenant_id = ledger.current_tenant_id() AND x.id = p_ap_inbox_file_id;
  IF f.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: AP inbox file %', p_ap_inbox_file_id USING ERRCODE = 'P0002';
  END IF;
  -- I3: a legacy "clean" row without a CDR-clean derivative is not clean; fail closed, the cdr worker re-scans it
  IF f.scan_status = 'CLEAN_CDR_READY' AND f.clean_uri IS NULL THEN
    RAISE EXCEPTION 'ATTACHMENT_RESCAN_REQUIRED: file % has no CDR-clean derivative; it is re-queued for scanning', f.id
      USING ERRCODE = 'L5409';
  END IF;
  IF f.scan_status <> 'CLEAN_CDR_READY' OR f.clean_uri IS NULL THEN
    RAISE EXCEPTION 'ATTACHMENT_NOT_SERVABLE: file % is % (only a CDR-clean derivative is ever served or OCR-ed)', f.id,
      f.scan_status USING ERRCODE = 'L5409';
  END IF;
  RETURN jsonb_build_object('ap_inbox_file_id', f.id::text, 'scan_status', f.scan_status, 'clean_uri', f.clean_uri);
END;
$function$;

-- ---------------------------------------------------------------- lane E's download grant follows the same rule
-- privacy_issue_attachment_download (lane E) checks scan_status only, and privacy_redeem_download_grant returns
-- COALESCE(clean_uri, storage_uri): for a legacy row that would hand out the RAW object. This NEW trigger (no lane E
-- body is replaced) refuses the grant row unless the file is CDR-clean with a clean derivative.
CREATE FUNCTION ledger.tg_l6i3_download_grant_servable()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_status text;
  v_clean  text;
BEGIN
  IF NEW.ap_inbox_file_id IS NOT NULL THEN
    SELECT f.scan_status, f.clean_uri INTO v_status, v_clean FROM ledger.ap_inbox_files f
     WHERE f.tenant_id = NEW.tenant_id AND f.id = NEW.ap_inbox_file_id;
    IF v_status = 'CLEAN_CDR_READY' AND v_clean IS NULL THEN
      RAISE EXCEPTION 'ATTACHMENT_RESCAN_REQUIRED: file % has no CDR-clean derivative; it is re-queued for scanning',
        NEW.ap_inbox_file_id USING ERRCODE = 'L5409';
    END IF;
    IF v_status IS DISTINCT FROM 'CLEAN_CDR_READY' THEN
      RAISE EXCEPTION 'ATTACHMENT_NOT_SERVABLE: file % is %', NEW.ap_inbox_file_id, COALESCE(v_status, 'unknown')
        USING ERRCODE = 'L5409';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_l6i3_download_grant_servable() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.tg_l6i3_download_grant_servable() FROM PUBLIC;
CREATE TRIGGER trg_l6i3_download_grant_servable BEFORE INSERT ON ledger.privacy_download_grants
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l6i3_download_grant_servable();
ALTER TABLE ledger.privacy_download_grants ENABLE ALWAYS TRIGGER trg_l6i3_download_grant_servable;
