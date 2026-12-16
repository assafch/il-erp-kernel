-- ============================================================================
-- 0892 — BH-124 (review): the other kernel functions and column defaults that used the session date (CURRENT_DATE)
--        against an Israeli-date rule now use the Israeli date.
--
-- Defect class: CURRENT_DATE is the date of the session time zone. The kernel does not pin it (the server default is
-- deployment config: UTC on the usual cloud images). Near Israeli midnight the session date differs from the Israeli
-- date by one day, and a check against a statutory or business date ("valid today", "retained until", "the posting date
-- is today") gives the wrong answer for those hours.
-- Rule: every statutory date of the kernel is an Israeli date (BH-12; C-25 for the IAM / privacy area).
-- Fix: CURRENT_DATE -> (now() AT TIME ZONE 'Asia/Jerusalem')::date, in the body or in the argument default, nothing else.
-- The expression is written inline: several of these are INVOKER trigger functions or column defaults (they run with
-- the caller's rights), and an inline expression needs no EXECUTE grant.
--
-- Functions (each replaced once; signature, owner, ACL, SECURITY setting, volatility and search_path kept; started from
-- pg_get_functiondef on a DB migrated through 0831):
--   ledger.allocate_fefo_lots: argument default p_as_of_date: FEFO skips lots whose expiry_date is before the as-of date
--   ledger.assert_permission_and_scope: the BOI official rate on or before the FX date (no FX date: today) for the amount cap
--   ledger.check_importer_authorization_expiry_alerts: argument default p_as_of: days to the expiry of an importer authorization
--   ledger.check_poison_permit_headroom: the ACTIVE poison permit that covers today (valid_from..valid_until)
--   ledger.check_software_cert_expiry_alerts: argument default p_as_of: days to the expiry of the software registration
--   ledger.close_import_case_landed_cost: argument default p_posting_date: the posting date (and VAT / fiscal period) of the JE
--   ledger.post_estimated_landed_cost: argument default p_posting_date: the posting date (and VAT / fiscal period) of the JE
--   ledger.post_supplementary_import_cost: argument default p_posting_date: the posting date (and VAT / fiscal period) of the JE
--   ledger.r4_check_compliance_readiness: argument default p_as_of: a compliance record valid today
--   ledger.r4_check_cosmetic_compliance: argument default p_as_of: a cosmetic notification / responsible person valid today
--   ledger.reverse_payroll_batch: the period lock date when the payroll JE has no posting date
--   ledger.tg_items_shrinkflation_guard: no "new" claim until shrinkflation_disclosure_until (inclusive)
--   ledger.tg_l6d_attachment_scan_jobs_guard: scan-job evidence kept until retain_until; customs evidence at least 7 years
--   ledger.tg_l6d_tenant_kms_keys_guard: no shred inside the 7-year retention window or before protects_until
--   ledger.tg_product_compliance_active_lab_guard: the code-65 route is closed until standards_breach_of_trust_until (inclusive)
--   ledger.tg_r4r_consumer_label_guard: the FRONT shrinkflation banner until shrinkflation_disclosure_until (inclusive)
--   ledger.tg_r4r_import_case_readiness_gate: compliance readiness of each import-case item as of today
--   ledger.tg_retention_delete_block: no delete before retain_until (Instruction 25)
-- Column defaults:
--   ledger.customer_esign_consents.retention_until
--   ledger.ap_inbox_files.retain_until
--   ledger.statutory_exports.retain_until
--   ledger.business_bank_accounts.opened_on
--   ledger.customer_family_discounts.effective_from
--   ledger.item_components.effective_from
--
-- Reviewed and NOT changed here:
--   ledger.tg_checks_endorsement_guard: compares cash_law_thresholds.effective_from / effective_to with CURRENT_DATE
--     (the endorsement threshold in force "today"). It belongs to the cheque area of task 2 in this round; reported to
--     the owner, not replaced (a second replacement would erase task 2's fix).
--   ledger.r4_register_consumer_cancellation: inserts CURRENT_DATE only as a placeholder that the BEFORE INSERT trigger
--     tg_consumer_cancellation_set_deadline overwrites (refund_deadline_date from cancellation_received_at in
--     Asia/Jerusalem): the session zone does not change the stored result.
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger.allocate_fefo_lots(p_tenant_id uuid, p_item_id uuid, p_warehouse_id uuid, p_qty_scaled4 bigint, p_as_of_date date DEFAULT (now() AT TIME ZONE 'Asia/Jerusalem')::date)
 RETURNS TABLE(lot_id uuid, lot_no text, expiry_date date, allocated_qty_scaled4 bigint)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE r RECORD; v_left BIGINT := p_qty_scaled4;
BEGIN
  PERFORM ledger.l6_guard('inventory.read', p_warehouse_ids => ARRAY[p_warehouse_id]);  -- L6 phase 2 (S4)
  PERFORM ledger.require_tenant(p_tenant_id);
  IF p_qty_scaled4 IS NULL OR p_qty_scaled4 <= 0 THEN
    RAISE EXCEPTION 'FEFO_QTY_INVALID: %', p_qty_scaled4 USING ERRCODE = '22023';
  END IF;
  FOR r IN SELECT l.id, l.lot_no::text AS lot_no, l.expiry_date AS exp,
                  sum(b.on_hand_qty_scaled4 - COALESCE(b.reserved_qty_scaled4, 0))::bigint AS free
             FROM ledger.inventory_lots l
             JOIN ledger.inventory_stock_balances b ON b.tenant_id = l.tenant_id AND b.lot_id = l.id AND b.warehouse_id = p_warehouse_id
            WHERE l.tenant_id = p_tenant_id AND l.item_id = p_item_id AND l.qc_status = 'RELEASED'
              AND (l.expiry_date IS NULL OR l.expiry_date >= p_as_of_date)
              AND NOT ledger._r4r_lot_in_open_recall(p_tenant_id, l.id)
            GROUP BY l.id, l.lot_no, l.expiry_date
           HAVING sum(b.on_hand_qty_scaled4 - COALESCE(b.reserved_qty_scaled4, 0)) > 0
            ORDER BY l.expiry_date NULLS LAST, l.lot_no, l.id LOOP
    EXIT WHEN v_left <= 0;
    lot_id := r.id; lot_no := r.lot_no; expiry_date := r.exp; allocated_qty_scaled4 := LEAST(r.free, v_left);
    v_left := v_left - allocated_qty_scaled4;
    RETURN NEXT;
  END LOOP;
  IF v_left > 0 THEN
    RAISE EXCEPTION 'FEFO_SHORTFALL: % of % (scaled4) cannot be allocated from released, unexpired, non-recalled lots', v_left, p_qty_scaled4
      USING ERRCODE = '23514';
  END IF;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.assert_permission_and_scope(p_permission_code text, p_branch_id uuid, p_warehouse_ids uuid[], p_doc_type text, p_currency character, p_amount_minor bigint, p_manual_fx_rate_micros bigint, p_fx_date date, p_counterparty_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c        ledger.request_context;
  v_boi    numeric;
  v_rate   numeric;
  v_agorot numeric;
BEGIN
  c := ledger.l5_ctx();
  IF p_currency IS NULL OR p_amount_minor IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: currency and amount are required' USING ERRCODE = 'L5422';
  END IF;
  IF p_currency = 'ILS' THEN
    v_rate := 1000000;
  ELSE
    SELECT f.rate_micros::numeric / f.rate_unit INTO v_boi FROM ledger.fx_rates f
     WHERE (f.tenant_id = c.tenant_id OR f.tenant_id IS NULL) AND f.from_currency = p_currency AND f.to_currency = 'ILS'
       AND f.source = 'BOI_OFFICIAL' AND f.rate_date <= COALESCE(p_fx_date, (now() AT TIME ZONE 'Asia/Jerusalem')::date)
     ORDER BY f.rate_date DESC LIMIT 1;
    IF v_boi IS NULL THEN
      RAISE EXCEPTION 'OWNER_APPROVAL_REQUIRED: no BOI official % rate on or before % (fail closed)', p_currency, p_fx_date
        USING ERRCODE = 'L5403';
    END IF;
    v_rate := GREATEST(COALESCE(p_manual_fx_rate_micros, 0)::numeric, v_boi);
  END IF;
  v_agorot := ceil(abs(p_amount_minor::numeric) * v_rate / 1000000);
  IF v_agorot > 9223372036854775807 THEN
    RAISE EXCEPTION 'OWNER_APPROVAL_REQUIRED: amount is out of range' USING ERRCODE = 'L5403';
  END IF;
  PERFORM ledger.assert_permission_and_scope(p_permission_code, p_branch_id, p_warehouse_ids, p_doc_type, v_agorot::bigint,
                                             p_counterparty_id);
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.check_importer_authorization_expiry_alerts(p_tenant_id uuid, p_as_of date DEFAULT (now() AT TIME ZONE 'Asia/Jerusalem')::date)
 RETURNS TABLE(authorization_id uuid, auth_kind text, days_remaining integer, alert_tier text, new_status text)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  r       RECORD;
  v_days  INTEGER;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'importer.manage');   -- L6 S3 (0320): WRITE
  PERFORM ledger.require_tenant(p_tenant_id);
  -- spec text says "PERFORM ledger.pack_enabled(...)" (a discarded boolean); the gate must refuse, so require_pack
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_IMPORT_LANDED_COST');
  v_actor := ledger._r3_actor(p_tenant_id);
  PERFORM set_config('ledger.r4r_importer_alert_job', p_tenant_id::text, true);
  FOR r IN SELECT ia.id, ia.auth_kind, ia.valid_to, ia.alert_30d_sent_at, ia.alert_7d_sent_at
             FROM ledger.importer_authorizations ia
            WHERE ia.tenant_id = p_tenant_id AND ia.status = 'ACTIVE'
            ORDER BY ia.id
              FOR UPDATE LOOP
    v_days := r.valid_to - p_as_of;
    authorization_id := r.id; auth_kind := r.auth_kind; days_remaining := v_days;
    IF r.valid_to < p_as_of THEN
      UPDATE ledger.importer_authorizations ia SET status = 'EXPIRED' WHERE ia.tenant_id = p_tenant_id AND ia.id = r.id;
      PERFORM ledger.append_audit_event(p_tenant_id, 'IMPORTER_AUTHORIZATION_EXPIRED', 'importer_authorizations', r.id, v_actor,
        NULL, NULL, jsonb_build_object('auth_kind', r.auth_kind, 'valid_to', r.valid_to, 'as_of', p_as_of));
      alert_tier := 'EXPIRED'; new_status := 'EXPIRED';
      RETURN NEXT;
    ELSIF v_days BETWEEN 0 AND 7 AND r.alert_7d_sent_at IS NULL THEN
      UPDATE ledger.importer_authorizations ia
         SET alert_7d_sent_at = now(), alert_30d_sent_at = COALESCE(ia.alert_30d_sent_at, now())
       WHERE ia.tenant_id = p_tenant_id AND ia.id = r.id;
      PERFORM ledger.append_audit_event(p_tenant_id, 'IMPORTER_AUTHORIZATION_EXPIRING', 'importer_authorizations', r.id, v_actor,
        NULL, NULL, jsonb_build_object('tier', 'DAYS_7', 'days_remaining', v_days, 'valid_to', r.valid_to));
      alert_tier := 'DAYS_7'; new_status := 'ACTIVE';
      RETURN NEXT;
    ELSIF v_days BETWEEN 8 AND 30 AND r.alert_30d_sent_at IS NULL THEN
      UPDATE ledger.importer_authorizations ia SET alert_30d_sent_at = now()
       WHERE ia.tenant_id = p_tenant_id AND ia.id = r.id;
      PERFORM ledger.append_audit_event(p_tenant_id, 'IMPORTER_AUTHORIZATION_EXPIRING', 'importer_authorizations', r.id, v_actor,
        NULL, NULL, jsonb_build_object('tier', 'DAYS_30', 'days_remaining', v_days, 'valid_to', r.valid_to));
      alert_tier := 'DAYS_30'; new_status := 'ACTIVE';
      RETURN NEXT;
    END IF;
  END LOOP;
  PERFORM set_config('ledger.r4r_importer_alert_job', '', true);
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.check_poison_permit_headroom(p_tenant_id uuid, p_item_id uuid, p_delta_kg numeric)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c RECORD; v_permit RECORD; v_max NUMERIC; v_alert SMALLINT := 80; v_on_hand NUMERIC; v_open_po NUMERIC; v_transit NUMERIC;
  v_total NUMERIC; v_pct NUMERIC; v_sku TEXT;
BEGIN
  IF pg_trigger_depth() = 0 THEN PERFORM ledger.l6_guard('chemicals.read'); END IF;  -- L6 phase 2 (S4): a direct call is guarded; the document-finalize trigger path is covered by the DML that fires it
  PERFORM ledger.require_tenant(p_tenant_id);
  SELECT * INTO c FROM ledger.item_chemical_compliance WHERE tenant_id = p_tenant_id AND item_id = p_item_id;
  IF NOT FOUND OR NOT c.poison_permit_required THEN
    RETURN jsonb_build_object('item_id', p_item_id, 'poison_permit_required', false);
  END IF;
  SELECT internal_sku INTO v_sku FROM ledger.items WHERE tenant_id = p_tenant_id AND id = p_item_id;
  SELECT * INTO v_permit FROM ledger.tenant_poison_permits
   WHERE tenant_id = p_tenant_id AND status = 'ACTIVE' AND (now() AT TIME ZONE 'Asia/Jerusalem')::date BETWEEN valid_from AND valid_until
   ORDER BY valid_until DESC LIMIT 1;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'POISON_TENANT_PERMIT_MISSING: no ACTIVE poison permit covers today for %', v_sku USING ERRCODE = '23514';
  END IF;
  SELECT l.max_warehouse_qty_kg, l.alert_threshold_pct INTO v_max, v_alert FROM ledger.tenant_poison_permit_limits l
   WHERE l.tenant_id = p_tenant_id AND l.permit_id = v_permit.id
     AND (l.item_id = p_item_id OR (l.item_id IS NULL AND l.un_number IS NOT NULL AND l.un_number = c.un_number))
   ORDER BY l.max_warehouse_qty_kg LIMIT 1;
  IF c.max_warehouse_qty_kg IS NOT NULL AND (v_max IS NULL OR c.max_warehouse_qty_kg < v_max) THEN
    v_max := c.max_warehouse_qty_kg; v_alert := COALESCE(v_alert, 80);
  END IF;
  IF v_max IS NULL THEN
    RAISE EXCEPTION 'POISON_PERMIT_LIMIT_MISSING: permit % has no quantity limit for % (UN %)', v_permit.permit_no, v_sku, c.un_number
      USING ERRCODE = '23514';
  END IF;
  SELECT COALESCE(sum(on_hand_qty_scaled4), 0) INTO v_on_hand FROM ledger.inventory_stock_balances
   WHERE tenant_id = p_tenant_id AND item_id = p_item_id;
  -- open purchase orders: finalized 500 lines not yet fulfilled by a linked 600/700, outside an in-transit import case
  SELECT COALESCE(sum(GREATEST(COALESCE(l.base_qty_scaled4, l.quantity_scaled4)
           - COALESCE((SELECT sum(k.linked_qty_scaled4) FROM ledger.document_line_links k
                        WHERE k.tenant_id = l.tenant_id AND k.source_line_id = l.id), 0), 0)), 0)
    INTO v_open_po
    FROM ledger.document_lines l JOIN ledger.documents d ON d.tenant_id = l.tenant_id AND d.id = l.document_id
   WHERE l.tenant_id = p_tenant_id AND l.item_id = p_item_id AND d.doc_type = '500' AND d.status = 'FINALIZED'
     AND NOT EXISTS (SELECT 1 FROM ledger.import_cases ic WHERE ic.tenant_id = l.tenant_id AND ic.id = l.import_case_id
                        AND ic.status IN ('IN_TRANSIT', 'BONDED_STORED'));
  -- in transit / bonded: per case the supplier-invoice quantity, else the PO quantity
  SELECT COALESCE(sum(q), 0) INTO v_transit FROM (
    SELECT COALESCE(NULLIF(sum(COALESCE(l.base_qty_scaled4, l.quantity_scaled4)) FILTER (WHERE d.doc_type = '700'), 0),
                    sum(COALESCE(l.base_qty_scaled4, l.quantity_scaled4)) FILTER (WHERE d.doc_type = '500'), 0) AS q
      FROM ledger.import_cases ic
      JOIN ledger.document_lines l ON l.tenant_id = ic.tenant_id AND l.import_case_id = ic.id AND l.item_id = p_item_id
      JOIN ledger.documents d ON d.tenant_id = l.tenant_id AND d.id = l.document_id AND d.status = 'FINALIZED' AND d.doc_type IN ('500', '700')
     WHERE ic.tenant_id = p_tenant_id AND ic.status IN ('IN_TRANSIT', 'BONDED_STORED')
     GROUP BY ic.id) x;
  v_total := ledger._r4r_item_kg(p_tenant_id, p_item_id, v_on_hand + v_open_po + v_transit) + COALESCE(p_delta_kg, 0);
  v_pct := round(100 * v_total / v_max, 2);
  IF v_total > v_max THEN
    RAISE EXCEPTION 'POISON_PERMIT_HEADROOM_EXCEEDED: % would reach % kg (on hand + open POs + in transit + %) over the % kg cap of permit %',
      v_sku, v_total, COALESCE(p_delta_kg, 0), v_max, v_permit.permit_no USING ERRCODE = '23514';
  END IF;
  RETURN jsonb_build_object('item_id', p_item_id, 'poison_permit_required', true, 'permit_no', v_permit.permit_no,
    'licensing_regime', v_permit.licensing_regime, 'un_number', c.un_number,
    'on_hand_kg', ledger._r4r_item_kg(p_tenant_id, p_item_id, v_on_hand), 'open_po_kg', ledger._r4r_item_kg(p_tenant_id, p_item_id, v_open_po),
    'in_transit_kg', ledger._r4r_item_kg(p_tenant_id, p_item_id, v_transit), 'delta_kg', COALESCE(p_delta_kg, 0),
    'on_hand_plus_in_transit_kg', v_total, 'max_warehouse_qty_kg', v_max, 'utilization_pct', v_pct,
    'severity', CASE WHEN v_pct >= v_alert THEN 'WARN_THRESHOLD_BREACHED' ELSE 'OK' END);
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.check_software_cert_expiry_alerts(p_as_of date DEFAULT (now() AT TIME ZONE 'Asia/Jerusalem')::date)
 RETURNS TABLE(registration_cert_no character, days_remaining integer, alert_tier text)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_meta ledger.software_release_metadata%ROWTYPE;
  v_days INTEGER;
  v_tier TEXT := NULL;
BEGIN
  PERFORM ledger.l6_guard('shaam.monitor');   -- L6 phase 2 (S1): WRITE
  SELECT * INTO v_meta FROM ledger.software_release_metadata WHERE id = true FOR UPDATE;
  IF NOT FOUND OR v_meta.cert_valid_until IS NULL THEN
    RETURN;
  END IF;

  v_days := (v_meta.cert_valid_until - p_as_of);
  IF v_days <= 30 AND v_meta.alert_30d_sent_at IS NULL THEN
    v_tier := 'CERT_30D_CRITICAL';
    UPDATE ledger.software_release_metadata SET alert_30d_sent_at = now() WHERE id = true;
  ELSIF v_days <= 60 AND v_meta.alert_60d_sent_at IS NULL THEN
    v_tier := 'CERT_60D_WARNING';
    UPDATE ledger.software_release_metadata SET alert_60d_sent_at = now() WHERE id = true;
  ELSIF v_days <= 120 AND v_meta.alert_120d_sent_at IS NULL THEN
    v_tier := 'CERT_120D_NOTICE';
    UPDATE ledger.software_release_metadata SET alert_120d_sent_at = now() WHERE id = true;
  END IF;

  IF v_tier IS NOT NULL THEN
    RETURN QUERY SELECT v_meta.registration_cert_no, v_days, v_tier;
  END IF;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.close_import_case_landed_cost(p_tenant_id uuid, p_import_case_id uuid, p_approval_token_id uuid, p_posting_date date DEFAULT (now() AT TIME ZONE 'Asia/Jerusalem')::date)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  c       ledger.import_cases%ROWTYPE;
  v_lines JSONB;
  v_est   BIGINT;
  v_act   BIGINT;
  v_res   JSONB;
  v_je    UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible('CLOSE_IMPORT_CASE', 'import.post_landed_cost');  -- L6 phase 2 (S4)
  v_actor := ledger._r3_actor(p_tenant_id);  -- L6 phase 2 (S4): moved from DECLARE so the guard runs first
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_IMPORT_LANDED_COST', ARRAY[p_posting_date], ledger._r4b_accounts(p_tenant_id, NULL));
  PERFORM ledger._r4b_lock_case_items(p_tenant_id, p_import_case_id);                                              -- 18, 19
  SELECT * INTO c FROM ledger.import_cases WHERE tenant_id = p_tenant_id AND id = p_import_case_id FOR UPDATE;     -- 20
  IF NOT FOUND THEN
    RAISE EXCEPTION 'IMPORT_CASE_NOT_FOUND: %', p_import_case_id USING ERRCODE = 'P0002';
  END IF;
  IF ledger._r4b_is_closed(c.status) THEN
    RAISE EXCEPTION 'IMPORT_CASE_CLOSED: import case % is already %', c.id, c.status USING ERRCODE = '23514';
  END IF;
  IF c.status NOT IN ('CLEARED_PROVISIONAL','BONDED_STORED') THEN
    RAISE EXCEPTION 'IMPORT_CASE_NOT_CLOSABLE: case % is %', c.id, c.status USING ERRCODE = '23514';
  END IF;
  PERFORM 1 FROM ledger.customs_declarations WHERE tenant_id = p_tenant_id AND import_case_id = c.id ORDER BY id FOR SHARE;   -- 21
  IF EXISTS (SELECT 1 FROM ledger.customs_declarations WHERE tenant_id = p_tenant_id AND import_case_id = c.id AND status = 'DRAFT') THEN
    RAISE EXCEPTION 'IMPORT_CASE_DECL_DRAFT: case % has unposted customs declarations', c.id USING ERRCODE = '23514';
  END IF;
  PERFORM 1 FROM ledger.bonded_warehouse_releases WHERE tenant_id = p_tenant_id AND import_case_id = c.id ORDER BY id FOR SHARE; -- 22
  IF EXISTS (SELECT 1 FROM ledger.bonded_warehouse_releases WHERE tenant_id = p_tenant_id AND import_case_id = c.id AND status = 'DRAFT') THEN
    RAISE EXCEPTION 'IMPORT_CASE_RELEASE_DRAFT: case % has unreleased bonded releases', c.id USING ERRCODE = '23514';
  END IF;
  PERFORM ledger._r4b_lock_case_layers(p_tenant_id, c.id);                                                         -- 32
  PERFORM 1 FROM ledger.import_case_cost_lines WHERE tenant_id = p_tenant_id AND import_case_id = c.id ORDER BY id FOR UPDATE;
  IF EXISTS (SELECT 1 FROM ledger.import_case_cost_lines WHERE tenant_id = p_tenant_id AND import_case_id = c.id
                AND cost_stage = 'ESTIMATED_ACCRUAL' AND accrual_je_id IS NULL) THEN
    RAISE EXCEPTION 'IMPORT_CASE_ESTIMATES_UNPOSTED: post the estimates of case % first', c.id USING ERRCODE = '23514';
  END IF;
  SELECT COALESCE(sum(amount_ex_vat_agorot) FILTER (WHERE cost_stage = 'ESTIMATED_ACCRUAL'), 0),
         COALESCE(sum(amount_ex_vat_agorot) FILTER (WHERE cost_stage = 'ACTUAL_INVOICED'), 0),
         jsonb_agg(jsonb_build_object('cost_line_id', id,
                     'amount', CASE cost_stage WHEN 'ESTIMATED_ACCRUAL' THEN -amount_ex_vat_agorot ELSE amount_ex_vat_agorot END)
                   ORDER BY id) FILTER (WHERE cost_stage IN ('ESTIMATED_ACCRUAL','ACTUAL_INVOICED'))
    INTO v_est, v_act, v_lines
    FROM ledger.import_case_cost_lines WHERE tenant_id = p_tenant_id AND import_case_id = c.id;
  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'CLOSE_IMPORT_CASE', c.id, v_actor);           -- 50
  IF v_lines IS NOT NULL THEN
    v_res := ledger._r4b_emit_landed_cost_adjustments(p_tenant_id, c.id, 'FINAL_TRUEUP', v_lines, p_posting_date, v_actor,
               'CLOSE:' || c.id::text);
    v_je := (v_res->>'je_id')::uuid;
  END IF;
  UPDATE ledger.import_cases
     SET status = 'CLOSED_FINAL', estimated_landed_costs_agorot = GREATEST(v_est, 0), actual_landed_costs_agorot = GREATEST(v_act, 0),
         landed_cost_trueup_je_id = v_je, closed_by = v_actor, closed_at = now(), approval_token_id = p_approval_token_id,
         revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = c.id;
  RETURN v_je;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.post_estimated_landed_cost(p_tenant_id uuid, p_import_case_id uuid, p_approval_token_id uuid, p_posting_date date DEFAULT (now() AT TIME ZONE 'Asia/Jerusalem')::date)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  c       ledger.import_cases%ROWTYPE;
  v_lines JSONB;
  v_ids   UUID[];
  v_res   JSONB;
BEGIN
  PERFORM ledger.l6_guard_irreversible('POST_ESTIMATED_LANDED_COST', 'import.post_landed_cost');  -- L6 phase 2 (S4)
  v_actor := ledger._r3_actor(p_tenant_id);  -- L6 phase 2 (S4): moved from DECLARE so the guard runs first
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_IMPORT_LANDED_COST', ARRAY[p_posting_date], ledger._r4b_accounts(p_tenant_id, NULL));
  PERFORM ledger._r4b_lock_case_items(p_tenant_id, p_import_case_id);                                              -- 18, 19
  SELECT * INTO c FROM ledger.import_cases WHERE tenant_id = p_tenant_id AND id = p_import_case_id FOR UPDATE;     -- 20
  IF NOT FOUND THEN
    RAISE EXCEPTION 'IMPORT_CASE_NOT_FOUND: %', p_import_case_id USING ERRCODE = 'P0002';
  END IF;
  IF ledger._r4b_is_closed(c.status) THEN
    RAISE EXCEPTION 'IMPORT_CASE_CLOSED: import case % is %', c.id, c.status USING ERRCODE = '23514';
  END IF;
  PERFORM ledger._r4b_lock_case_layers(p_tenant_id, p_import_case_id);                                             -- 32
  SELECT array_agg(l.id ORDER BY l.id), jsonb_agg(jsonb_build_object('cost_line_id', l.id, 'amount', l.amount_ex_vat_agorot) ORDER BY l.id)
    INTO v_ids, v_lines
    FROM ledger.import_case_cost_lines l
   WHERE l.tenant_id = p_tenant_id AND l.import_case_id = p_import_case_id AND l.cost_stage = 'ESTIMATED_ACCRUAL' AND l.accrual_je_id IS NULL;
  IF v_ids IS NULL THEN
    RAISE EXCEPTION 'IMPORT_NO_ESTIMATES_TO_POST: case % has no unposted estimates', p_import_case_id USING ERRCODE = '23514';
  END IF;
  PERFORM 1 FROM ledger.import_case_cost_lines WHERE tenant_id = p_tenant_id AND id = ANY (v_ids) ORDER BY id FOR UPDATE;
  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'POST_ESTIMATED_LANDED_COST', p_import_case_id, v_actor);
  v_res := ledger._r4b_emit_landed_cost_adjustments(p_tenant_id, p_import_case_id, 'ESTIMATED', v_lines, p_posting_date, v_actor,
             'EST:' || v_ids[1]::text);
  UPDATE ledger.import_case_cost_lines SET accrual_je_id = (v_res->>'je_id')::uuid
   WHERE tenant_id = p_tenant_id AND id = ANY (v_ids);
  UPDATE ledger.import_cases SET estimated_landed_costs_agorot = estimated_landed_costs_agorot
           + (SELECT sum(amount_ex_vat_agorot) FROM ledger.import_case_cost_lines WHERE tenant_id = p_tenant_id AND id = ANY (v_ids)),
         revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_import_case_id;
  RETURN (v_res->>'je_id')::uuid;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.post_supplementary_import_cost(p_tenant_id uuid, p_cost_line_id uuid, p_approval_token_id uuid, p_posting_date date DEFAULT (now() AT TIME ZONE 'Asia/Jerusalem')::date)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  l       ledger.import_case_cost_lines%ROWTYPE;
  c       ledger.import_cases%ROWTYPE;
  v_res   JSONB;
BEGIN
  PERFORM ledger.l6_guard_irreversible('POST_SUPPLEMENTARY_IMPORT_COST', 'import.post_landed_cost');  -- L6 phase 2 (S4)
  v_actor := ledger._r3_actor(p_tenant_id);  -- L6 phase 2 (S4): moved from DECLARE so the guard runs first
  SELECT * INTO l FROM ledger.import_case_cost_lines WHERE tenant_id = p_tenant_id AND id = p_cost_line_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'IMPORT_COST_LINE_NOT_FOUND: %', p_cost_line_id USING ERRCODE = 'P0002';
  END IF;
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_IMPORT_LANDED_COST', ARRAY[p_posting_date], ledger._r4b_accounts(p_tenant_id, NULL));
  PERFORM ledger._r4b_lock_case_items(p_tenant_id, l.import_case_id);
  SELECT * INTO c FROM ledger.import_cases WHERE tenant_id = p_tenant_id AND id = l.import_case_id FOR UPDATE;
  IF c.status NOT IN ('CLOSED_FINAL','CLOSED_SUPPLEMENTED') THEN
    RAISE EXCEPTION 'IMPORT_COST_SUPPLEMENTARY_NEEDS_CLOSED_CASE: case % is %', c.id, c.status USING ERRCODE = '23514';
  END IF;
  PERFORM ledger._r4b_lock_case_layers(p_tenant_id, c.id);
  SELECT * INTO l FROM ledger.import_case_cost_lines WHERE tenant_id = p_tenant_id AND id = p_cost_line_id FOR UPDATE;
  IF l.cost_stage <> 'SUPPLEMENTARY_ACTUAL' THEN
    RAISE EXCEPTION 'IMPORT_COST_NOT_SUPPLEMENTARY: cost line % is %', l.id, l.cost_stage USING ERRCODE = '23514';
  END IF;
  IF l.accrual_je_id IS NOT NULL THEN
    RETURN l.accrual_je_id;
  END IF;
  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'POST_SUPPLEMENTARY_IMPORT_COST', l.id, v_actor);
  v_res := ledger._r4b_emit_landed_cost_adjustments(p_tenant_id, c.id, 'SUPPLEMENTARY',
             jsonb_build_array(jsonb_build_object('cost_line_id', l.id, 'amount', l.amount_ex_vat_agorot)), p_posting_date, v_actor,
             'SUPP:' || l.id::text);
  UPDATE ledger.import_case_cost_lines SET accrual_je_id = (v_res->>'je_id')::uuid, supplementary_approval_token_id = p_approval_token_id
   WHERE tenant_id = p_tenant_id AND id = l.id;
  UPDATE ledger.import_cases SET status = 'CLOSED_SUPPLEMENTED',
         actual_landed_costs_agorot = GREATEST(actual_landed_costs_agorot + l.amount_ex_vat_agorot, 0), revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = c.id;
  RETURN (v_res->>'je_id')::uuid;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.r4_check_compliance_readiness(p_tenant_id uuid, p_item_id uuid, p_as_of date DEFAULT (now() AT TIME ZONE 'Asia/Jerusalem')::date)
 RETURNS uuid
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v_id UUID; v_status TEXT; v_sku TEXT;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  SELECT p.id INTO v_id FROM ledger.product_compliance_files p
   WHERE p.tenant_id = p_tenant_id AND p.item_id = p_item_id AND p.status = 'ACTIVE'
     AND p.valid_from <= p_as_of AND (p.valid_until IS NULL OR p.valid_until >= p_as_of)
   ORDER BY p.valid_from DESC LIMIT 1;
  IF v_id IS NULL THEN
    SELECT i.internal_sku INTO v_sku FROM ledger.items i WHERE i.tenant_id = p_tenant_id AND i.id = p_item_id;
    SELECT string_agg(DISTINCT p.status, ',') INTO v_status FROM ledger.product_compliance_files p
     WHERE p.tenant_id = p_tenant_id AND p.item_id = p_item_id;
    RAISE EXCEPTION 'STANDARDS_COMPLIANCE_NOT_READY: item % has no ACTIVE compliance file valid on % (files: %)', v_sku, p_as_of,
      COALESCE(v_status, 'none') USING ERRCODE = '23514';
  END IF;
  RETURN v_id;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.r4_check_cosmetic_compliance(p_tenant_id uuid, p_item_id uuid, p_as_of date DEFAULT (now() AT TIME ZONE 'Asia/Jerusalem')::date)
 RETURNS void
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$ BEGIN PERFORM ledger.l6_guard('quality.read'); /* L6 phase 2 (S4) */ PERFORM ledger.require_tenant(p_tenant_id); PERFORM ledger._r4r_cosmetic_gate(p_tenant_id, p_item_id, p_as_of); END; $function$;

CREATE OR REPLACE FUNCTION ledger.reverse_payroll_batch(p_tenant_id uuid, p_batch_id uuid, p_token_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_b     ledger.payroll_batches%ROWTYPE;
  v_je    ledger.journal_entries%ROWTYPE;
  v_st    UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible('REVERSE_PAYROLL_BATCH', 'finance.payroll_post');  -- L6 phase 2 (S4)
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FINANCE_OPS');
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_b FROM ledger.payroll_batches WHERE tenant_id = p_tenant_id AND id = p_batch_id;
  IF v_b.id IS NULL THEN
    RAISE EXCEPTION 'R4D_PAYROLL_NOT_FOUND: %', p_batch_id USING ERRCODE = 'P0002';
  END IF;
  SELECT * INTO v_je FROM ledger.journal_entries WHERE tenant_id = p_tenant_id AND id = v_b.payroll_je_id;
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_FINANCE_OPS', ARRAY[COALESCE(v_je.posting_date, (now() AT TIME ZONE 'Asia/Jerusalem')::date)],
    ARRAY(SELECT DISTINCT account_id FROM ledger.journal_lines WHERE tenant_id = p_tenant_id AND journal_entry_id = v_b.payroll_je_id));
  SELECT * INTO v_b FROM ledger.payroll_batches WHERE tenant_id = p_tenant_id AND id = p_batch_id FOR NO KEY UPDATE;
  IF v_b.status <> 'POSTED' THEN
    RAISE EXCEPTION 'R4D_PAYROLL_NOT_POSTED: batch is %', v_b.status USING ERRCODE = '55000';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.bank_feed_tx_claims
              WHERE tenant_id = p_tenant_id AND payroll_batch_id = p_batch_id AND status = 'ACTIVE') THEN
    RAISE EXCEPTION 'R4D_PAYROLL_HAS_ACTIVE_CLAIM: wages of this batch were already matched to the bank; release the claims first'
      USING ERRCODE = '55000';
  END IF;
  PERFORM ledger._r4cd_consume_token(p_tenant_id, p_token_id, 'REVERSE_PAYROLL_BATCH', p_batch_id, v_actor);
  SELECT r.storno_je_id INTO v_st
    FROM ledger._reverse_journal_entry_internal(p_tenant_id, v_je.id, v_je.fiscal_period_id, v_je.posting_date, v_actor, NULL, true, NULL) r;
  UPDATE ledger.payroll_batches
     SET status = 'REVERSED', reversal_je_id = v_st, reversal_approval_token_id = p_token_id,
         reversed_by = v_actor, reversed_at = now()
   WHERE tenant_id = p_tenant_id AND id = p_batch_id;
  PERFORM ledger._r4d_recompute_form102_payroll(p_tenant_id, v_b.payroll_year, v_b.payroll_month);
  RETURN v_st;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.tg_items_shrinkflation_guard()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE b RECORD; s RECORD; v_fmd DATE; v_until DATE;
BEGIN
  b := ledger._r4r_shrink_base(NEW, CASE WHEN TG_OP = 'UPDATE' THEN OLD END, TG_OP);
  s := ledger._r4r_shrink_of(NEW.tenant_id, b.old_val, b.old_unit, NEW.net_content_value, NEW.net_content_unit);
  IF s.old_s4 IS NOT NULL THEN
    v_fmd := NULLIF((CASE WHEN pg_has_role(current_user, 'il_erp_guard', 'MEMBER') THEN current_setting('ledger.r4r_first_market_date', true) END), '')::date;
    IF v_fmd IS NULL THEN
      RAISE EXCEPTION 'SHRINKFLATION_FIRST_MARKET_DATE_REQUIRED: reducing % from % % to % % needs the market-launch date (ledger.r4_record_net_content_change)',
        NEW.internal_sku, b.old_val, b.old_unit, NEW.net_content_value, NEW.net_content_unit USING ERRCODE = '23514';
    END IF;
    v_until := (v_fmd + INTERVAL '6 months')::date;
    NEW.previous_net_content_value := b.old_val;
    NEW.shrinkflation_disclosure_until := GREATEST(COALESCE(NEW.shrinkflation_disclosure_until, v_until), v_until);
  END IF;
  IF NEW.shrinkflation_disclosure_until IS NOT NULL AND (now() AT TIME ZONE 'Asia/Jerusalem')::date <= NEW.shrinkflation_disclosure_until
     AND ledger._r4r_has_new_claim(array_to_string(NEW.label_marketing_claims, ' ')) THEN
    RAISE EXCEPTION 'SHRINKFLATION_NEW_CLAIM_FORBIDDEN: % may not claim "חדש" until %', NEW.internal_sku, NEW.shrinkflation_disclosure_until
      USING ERRCODE = '23514';
  END IF;
  IF TG_OP = 'UPDATE' AND OLD.shrinkflation_disclosure_until IS NOT NULL
     AND (NEW.shrinkflation_disclosure_until IS NULL OR NEW.shrinkflation_disclosure_until < OLD.shrinkflation_disclosure_until) THEN
    RAISE EXCEPTION 'SHRINKFLATION_WINDOW_SHORTENED: % disclosure window cannot move back from %', NEW.internal_sku, OLD.shrinkflation_disclosure_until
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.tg_l6d_attachment_scan_jobs_guard()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
BEGIN
  IF TG_OP = 'DELETE' THEN
    IF OLD.retain_until IS NULL OR (now() AT TIME ZONE 'Asia/Jerusalem')::date <= OLD.retain_until THEN
      RAISE EXCEPTION 'SCAN_JOB_RETAINED: scan job evidence is kept until % (statutory WORM anchor)',
        COALESCE(OLD.retain_until::text, 'PERMANENT') USING ERRCODE = '42501';
    END IF;
    RETURN OLD;
  END IF;
  IF TG_OP = 'INSERT' THEN
    NEW.created_at := now();
    NEW.updated_at := now();
    IF NEW.scan_status <> 'QUARANTINED' OR NEW.attempt_count <> 0 OR NEW.scanned_at IS NOT NULL OR NEW.lease_owner IS NOT NULL
       OR NEW.clean_storage_uri IS NOT NULL OR NEW.cdr_clean_sha256 IS NOT NULL OR NEW.original_worm_uri IS NOT NULL THEN
      RAISE EXCEPTION 'SCAN_JOB_LIFECYCLE: a scan job starts QUARANTINED with no results' USING ERRCODE = '23514';
    END IF;
    IF NEW.source_kind = 'CUSTOMS_DECLARATION' AND NEW.retain_until < ((now() AT TIME ZONE 'Asia/Jerusalem')::date + INTERVAL '7 years')::date THEN
      RAISE EXCEPTION 'SCAN_JOB_RETAINED: customs evidence (BL/AWB, EUR.1) is retained for at least 7 years' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
  END IF;
  -- UPDATE
  IF (NEW.tenant_id, NEW.environment, NEW.source_kind, NEW.quarantine_storage_uri, NEW.quarantine_object_version_id,
      NEW.original_sha256, NEW.file_size_bytes, NEW.created_at)
       IS DISTINCT FROM (OLD.tenant_id, OLD.environment, OLD.source_kind, OLD.quarantine_storage_uri,
                         OLD.quarantine_object_version_id, OLD.original_sha256, OLD.file_size_bytes, OLD.created_at)
     OR NEW.ap_inbox_file_id IS DISTINCT FROM OLD.ap_inbox_file_id THEN
    RAISE EXCEPTION 'SCAN_JOB_IMMUTABLE: the quarantined object a job scans never changes' USING ERRCODE = '42501';
  END IF;
  IF OLD.retain_until IS NOT NULL AND (NEW.retain_until IS NULL OR NEW.retain_until < OLD.retain_until) THEN
    RAISE EXCEPTION 'SCAN_JOB_RETAINED: retain_until cannot be shortened or cleared' USING ERRCODE = '42501';
  END IF;
  IF OLD.scan_status IN ('CLEAN_CDR_READY','MALWARE_BLOCKED','SCAN_FAILED') THEN
    IF NEW.scan_status <> OLD.scan_status OR NEW.clean_storage_uri IS DISTINCT FROM OLD.clean_storage_uri
       OR NEW.original_worm_uri IS DISTINCT FROM OLD.original_worm_uri OR NEW.cdr_clean_sha256 IS DISTINCT FROM OLD.cdr_clean_sha256 THEN
      RAISE EXCEPTION 'SCAN_JOB_TERMINAL: a % job never changes its outcome', OLD.scan_status USING ERRCODE = '42501';
    END IF;
  ELSIF NOT ((OLD.scan_status = 'QUARANTINED' AND NEW.scan_status IN ('QUARANTINED','SCANNING'))
          OR (OLD.scan_status = 'SCANNING' AND NEW.scan_status IN ('SCANNING','QUARANTINED','CLEAN_CDR_READY','MALWARE_BLOCKED',
                                                                   'SCAN_FAILED'))) THEN
    RAISE EXCEPTION 'SCAN_JOB_LIFECYCLE: % -> % is not allowed', OLD.scan_status, NEW.scan_status USING ERRCODE = '23514';
  END IF;
  IF NEW.attempt_count < OLD.attempt_count THEN
    RAISE EXCEPTION 'SCAN_JOB_LIFECYCLE: attempt_count never decreases' USING ERRCODE = '23514';
  END IF;
  NEW.updated_at := now();
  RETURN NEW;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.tg_l6d_tenant_kms_keys_guard()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v_rank_old int;
  v_rank_new int;
  v_acct     text;
  v_allowed  text[];
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'KMS_KEY_IMMUTABLE: tenant_kms_keys rows are never deleted (shred instead)' USING ERRCODE = '42501';
  END IF;

  IF TG_OP = 'INSERT' THEN
    NEW.created_at   := now();
    NEW.activated_at := now();
    IF NEW.status <> 'ACTIVE' OR NEW.retired_at IS NOT NULL OR NEW.shredded_at IS NOT NULL THEN
      RAISE EXCEPTION 'KMS_KEY_LIFECYCLE: a new key version starts ACTIVE' USING ERRCODE = '23514';
    END IF;
  ELSE
    IF NEW.tenant_id <> OLD.tenant_id OR NEW.environment <> OLD.environment OR NEW.key_purpose <> OLD.key_purpose
       OR NEW.key_version <> OLD.key_version OR NEW.kms_provider <> OLD.kms_provider OR NEW.kms_key_ref <> OLD.kms_key_ref
       OR NEW.retention_tax_year IS DISTINCT FROM OLD.retention_tax_year
       OR NEW.secondary_wrap_provider IS DISTINCT FROM OLD.secondary_wrap_provider
       OR NEW.secondary_key_ref IS DISTINCT FROM OLD.secondary_key_ref
       OR NEW.created_at <> OLD.created_at OR NEW.activated_at <> OLD.activated_at THEN
      RAISE EXCEPTION 'KMS_KEY_IMMUTABLE: key identity, provider, reference and timestamps never change' USING ERRCODE = '42501';
    END IF;
    IF NEW.protects_until IS DISTINCT FROM OLD.protects_until
       AND (NEW.protects_until IS NULL OR (OLD.protects_until IS NOT NULL AND NEW.protects_until < OLD.protects_until)) THEN
      RAISE EXCEPTION 'KMS_KEY_IMMUTABLE: protects_until can only be extended' USING ERRCODE = '42501';
    END IF;
    v_rank_old := array_position(ARRAY['ACTIVE','ROTATING','RETIRED','SHREDDED'], OLD.status);
    v_rank_new := array_position(ARRAY['ACTIVE','ROTATING','RETIRED','SHREDDED'], NEW.status);
    IF v_rank_new < v_rank_old OR v_rank_new > v_rank_old + 1 THEN
      RAISE EXCEPTION 'KMS_KEY_LIFECYCLE: % -> % is not allowed (ACTIVE -> ROTATING -> RETIRED -> SHREDDED, one step at a time)',
        OLD.status, NEW.status USING ERRCODE = '23514';
    END IF;
    IF OLD.status = 'ROTATING' AND NEW.status = 'RETIRED' THEN
      NEW.retired_at := now();
    ELSE
      NEW.retired_at := OLD.retired_at;
    END IF;
    IF NEW.status = 'SHREDDED' AND OLD.status = 'RETIRED' THEN
      IF NEW.key_purpose NOT IN ('SECRETS_VAULT','AP_ATTACHMENTS') THEN
        RAISE EXCEPTION 'KMS_SHRED_FORBIDDEN: % keys are never crypto-shredded (only SECRETS_VAULT and AP_ATTACHMENTS)',
          NEW.key_purpose USING ERRCODE = '23514';
      END IF;
      IF NEW.key_purpose = 'AP_ATTACHMENTS' THEN
        IF (now() AT TIME ZONE 'Asia/Jerusalem')::date <= make_date(NEW.retention_tax_year + 7, 12, 31) THEN
          RAISE EXCEPTION 'KMS_SHRED_FORBIDDEN: AP_ATTACHMENTS key for tax year % is inside its 7-year retention window',
            NEW.retention_tax_year USING ERRCODE = '23514';
        END IF;
        IF NEW.protects_until IS NOT NULL AND (now() AT TIME ZONE 'Asia/Jerusalem')::date <= NEW.protects_until THEN
          RAISE EXCEPTION 'KMS_SHRED_FORBIDDEN: key protects data until %', NEW.protects_until USING ERRCODE = '23514';
        END IF;
        IF EXISTS (SELECT 1 FROM ledger.ap_inbox_files f
                    WHERE f.tenant_id = NEW.tenant_id AND f.environment = NEW.environment AND f.legal_hold
                      AND (to_jsonb(f) ->> 'kms_key_version')::int = NEW.key_version) THEN
          RAISE EXCEPTION 'KMS_SHRED_FORBIDDEN: a file encrypted under this key is under legal hold' USING ERRCODE = '23514';
        END IF;
      END IF;
      NEW.shredded_at := now();
      NEW.wrapped_dek := NULL;
      NEW.secondary_wrapped_dek := NULL;
    ELSE
      NEW.shredded_at := OLD.shredded_at;
      -- wrapped DEKs are set once (lazy provisioning) and dropped only by a shred
      IF OLD.wrapped_dek IS NOT NULL AND NEW.wrapped_dek IS DISTINCT FROM OLD.wrapped_dek THEN
        RAISE EXCEPTION 'KMS_KEY_IMMUTABLE: wrapped_dek is set once' USING ERRCODE = '42501';
      END IF;
      IF OLD.secondary_wrapped_dek IS NOT NULL AND NEW.secondary_wrapped_dek IS DISTINCT FROM OLD.secondary_wrapped_dek THEN
        RAISE EXCEPTION 'KMS_KEY_IMMUTABLE: secondary_wrapped_dek is set once' USING ERRCODE = '42501';
      END IF;
      IF NEW.status IN ('RETIRED') AND OLD.wrapped_dek IS NULL AND NEW.wrapped_dek IS NOT NULL THEN
        RAISE EXCEPTION 'KMS_KEY_LIFECYCLE: a RETIRED key gets no new data key' USING ERRCODE = '23514';
      END IF;
    END IF;
  END IF;

  -- AWS account pinning (kernel_vendor_identity.allowed_kms_account_ids)
  IF NEW.kms_provider = 'AWS_KMS_IL' OR NEW.secondary_wrap_provider = 'AWS_KMS_IL' THEN
    SELECT k.allowed_kms_account_ids INTO v_allowed FROM ledger.kernel_vendor_identity k WHERE k.id;
    FOREACH v_acct IN ARRAY ARRAY[
        CASE WHEN NEW.kms_provider = 'AWS_KMS_IL' THEN split_part(NEW.kms_key_ref, ':', 5) END,
        CASE WHEN NEW.secondary_wrap_provider = 'AWS_KMS_IL' THEN split_part(NEW.secondary_key_ref, ':', 5) END] LOOP
      IF v_acct IS NOT NULL AND NOT (v_acct = ANY (COALESCE(v_allowed, '{}'::text[]))) THEN
        RAISE EXCEPTION 'KMS_ACCOUNT_NOT_ALLOWED: AWS account % is not in kernel_vendor_identity.allowed_kms_account_ids', v_acct
          USING ERRCODE = '23514';
      END IF;
    END LOOP;
  END IF;
  RETURN NEW;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.tg_product_compliance_active_lab_guard()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v_lab RECORD; v_breach DATE; v_code65 BOOLEAN;
BEGIN
  -- (ב) a formulation / standard change invalidates the evidence: back to NEEDS_RENEWAL, out of the audit package
  IF TG_OP = 'UPDATE' AND (NEW.formulation_version IS DISTINCT FROM OLD.formulation_version
                           OR NEW.official_standard_no IS DISTINCT FROM OLD.official_standard_no) THEN
    IF OLD.status = 'ACTIVE' AND NEW.status = 'ACTIVE' THEN NEW.status := 'NEEDS_RENEWAL'; END IF;
    NEW.audit_ready := false;
  END IF;
  v_code65 := COALESCE(NEW.eu_code_65_used, false) OR NEW.customs_exemption_code IS NOT DISTINCT FROM '65';
  -- (1) group 1 can never use code 65 (the CHECK says the same; the trigger names the rule first)
  IF NEW.import_group = 1 AND v_code65 THEN
    RAISE EXCEPTION 'STANDARDS_GROUP1_CODE65_FORBIDDEN: group 1 products cannot be released under customs code 65' USING ERRCODE = '23514';
  END IF;
  -- (ד) breach of trust closes code 65 for groups 2-3 as well
  IF v_code65 AND NEW.status IN ('ACTIVE', 'NEEDS_RENEWAL') THEN
    SELECT standards_breach_of_trust_until INTO v_breach FROM ledger.tenants WHERE id = NEW.tenant_id;
    IF v_breach IS NOT NULL AND v_breach >= (now() AT TIME ZONE 'Asia/Jerusalem')::date THEN
      RAISE EXCEPTION 'STANDARDS_BREACH_OF_TRUST_BLOCKED: the code-65 route is closed to this importer until %', v_breach
        USING ERRCODE = '23514';
    END IF;
  END IF;
  IF NEW.status IS DISTINCT FROM 'ACTIVE' AND NOT COALESCE(NEW.audit_ready, false) THEN RETURN NEW; END IF;

  IF NEW.compliance_route IN ('ISRAELI', 'CASSIS')
     AND (NEW.importer_declaration_kind IS NULL OR NEW.importer_declaration_kind NOT IN ('2V_A', '2V_B')
          OR NEW.importer_declaration_attachment_id IS NULL OR NEW.israeli_or_cassis_test_cert_id IS NULL) THEN
    RAISE EXCEPTION 'STANDARDS_IMPORTER_DECLARATION_INVALID: % route needs a 2V_A / 2V_B declaration, its attachment and the test certificate (got %)',
      NEW.compliance_route, NEW.importer_declaration_kind USING ERRCODE = '23514';
  END IF;
  IF NEW.compliance_route = 'EU' AND (NEW.importer_declaration_kind IS DISTINCT FROM '2V_B1' OR NEW.importer_declaration_attachment_id IS NULL) THEN
    RAISE EXCEPTION 'STANDARDS_IMPORTER_DECLARATION_INVALID: EU route needs a 2V_B1 declaration and its attachment (got %)', NEW.importer_declaration_kind
      USING ERRCODE = '23514';
  END IF;
  IF NEW.import_group = 1 AND NEW.compliance_route IN ('ISRAELI', 'CASSIS', 'EU') AND ledger._r4r_is_blank(NEW.matam_approval_ref) THEN
    RAISE EXCEPTION 'STANDARDS_MATAM_REF_REQUIRED: group 1 needs a non-blank matam approval reference' USING ERRCODE = '23514';
  END IF;
  -- (א) group 1 EU_NO_CODE_65: the lab must exist, be active and carry the same approver code
  IF NEW.import_group = 1 AND NEW.compliance_route = 'EU' THEN
    IF NEW.lab_test_cert_attachment_id IS NULL THEN
      RAISE EXCEPTION 'STANDARDS_LAB_CERT_REQUIRED: group 1 EU route needs the lab test certificate' USING ERRCODE = '23514';
    END IF;
    SELECT is_active, approver_code INTO v_lab FROM ledger.approved_standards_labs WHERE id = NEW.approved_lab_id;
    IF NOT FOUND OR NOT COALESCE(v_lab.is_active, false) OR v_lab.approver_code IS DISTINCT FROM NEW.eu_group1_approver_code THEN
      RAISE EXCEPTION 'STANDARDS_LAB_INACTIVE_OR_CODE_MISMATCH: lab % (active %, approver %) vs file approver %', NEW.approved_lab_id,
        v_lab.is_active, v_lab.approver_code, NEW.eu_group1_approver_code USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEW;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.tg_r4r_consumer_label_guard()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_item RECORD;
  v_storage BOOLEAN;
  e TEXT[];
BEGIN
  SELECT net_content_value, net_content_unit, unit_price_basis, shrinkflation_disclosure_until INTO v_item
    FROM ledger.items WHERE tenant_id = NEW.tenant_id AND id = NEW.item_id;
  v_storage := EXISTS (SELECT 1 FROM ledger.item_chemical_compliance c WHERE c.tenant_id = NEW.tenant_id AND c.item_id = NEW.item_id)
            OR EXISTS (SELECT 1 FROM ledger.item_cosmetic_compliance c WHERE c.tenant_id = NEW.tenant_id AND c.item_id = NEW.item_id);
  e := ledger.r4_validate_consumer_label(NEW.hebrew_label_payload, v_storage);
  IF v_item.net_content_unit IS NOT NULL AND (NEW.hebrew_label_payload->>'net_content_unit' IS DISTINCT FROM v_item.net_content_unit
       OR (NEW.hebrew_label_payload->>'net_content_value')::numeric IS DISTINCT FROM v_item.net_content_value
       OR NEW.hebrew_label_payload->>'unit_price_basis' IS DISTINCT FROM v_item.unit_price_basis) THEN
    e := e || format('$.net_content_*: label %s %s / %s differs from the item master %s %s / %s',
                     NEW.hebrew_label_payload->>'net_content_value', NEW.hebrew_label_payload->>'net_content_unit',
                     NEW.hebrew_label_payload->>'unit_price_basis', v_item.net_content_value, v_item.net_content_unit, v_item.unit_price_basis);
  END IF;
  IF v_item.shrinkflation_disclosure_until IS NOT NULL AND (now() AT TIME ZONE 'Asia/Jerusalem')::date <= v_item.shrinkflation_disclosure_until THEN
    IF jsonb_typeof(NEW.hebrew_label_payload->'shrinkflation_banner_he') IS DISTINCT FROM 'string' THEN
      e := e || format('$.shrinkflation_banner_he: FRONT disclosure required until %s', v_item.shrinkflation_disclosure_until);
    END IF;
    IF ledger._r4r_has_new_claim(NEW.hebrew_label_payload::text) THEN
      e := e || format('$: the claim "חדש" is forbidden until %s (shrinkflation window)', v_item.shrinkflation_disclosure_until);
    END IF;
  END IF;
  IF cardinality(e) > 0 THEN
    RAISE EXCEPTION 'CONSUMER_LABEL_SCHEMA_INVALID: %', array_to_string(e, '; ') USING ERRCODE = '23514';
  END IF;
  NEW.updated_at := now();
  RETURN NEW;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.tg_r4r_import_case_readiness_gate()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE r RECORD;
BEGIN
  -- spec §5.2 #3: transition_import_case_status('IN_TRANSIT'|'CLEARED_PROVISIONAL') enforces an ACTIVE compliance file
  -- per goods item; Pack B import is also where a cosmetic needs a valid responsible person (REG-18). Read-only.
  FOR r IN SELECT * FROM ledger._r4r_import_case_items(NEW.tenant_id, NEW.id) LOOP
    PERFORM ledger.r4_check_compliance_readiness(NEW.tenant_id, r.item_id, (now() AT TIME ZONE 'Asia/Jerusalem')::date);
    PERFORM ledger._r4r_cosmetic_gate(NEW.tenant_id, r.item_id, (now() AT TIME ZONE 'Asia/Jerusalem')::date);
  END LOOP;
  RETURN NEW;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.tg_retention_delete_block()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v_years   SMALLINT := 10;
  v_fy_end  DATE;
  v_floor   DATE;
BEGIN
  IF TG_OP = 'INSERT' THEN
    v_years := ledger._get_tenant_retention_years(NEW.tenant_id);
    v_fy_end := make_date(
      EXTRACT(YEAR FROM COALESCE(
        (to_jsonb(NEW)->>'created_at')::timestamptz,
        (to_jsonb(NEW)->>'exported_at')::timestamptz,
        now()
      ))::int,
      12, 31
    );
    v_floor := ledger.calculate_statutory_retain_until('ACCOUNTING', v_fy_end, NULL, v_years);
    IF NEW.retain_until IS NULL OR NEW.retain_until < v_floor THEN
      NEW.retain_until := v_floor;
    END IF;
    RETURN NEW;
  END IF;

  IF TG_OP = 'UPDATE' THEN
    IF NEW.retain_until IS NULL OR NEW.retain_until < OLD.retain_until THEN
      RAISE EXCEPTION 'RETENTION_LOCK_IMMUTABLE: retain_until cannot be lowered or cleared (old=%, new=%)',
        OLD.retain_until, NEW.retain_until
        USING ERRCODE = '42501';
    END IF;
    IF OLD.legal_hold = true AND NEW.legal_hold = false AND current_user <> 'il_erp_guard' THEN
      RAISE EXCEPTION 'RETENTION_LEGAL_HOLD_IMMUTABLE: legal_hold can only be lifted via ledger.set_record_legal_hold() with LIFT_LEGAL_HOLD token (caller=%)', current_user
        USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;

  IF OLD.legal_hold = true THEN
    RAISE EXCEPTION 'RETENTION_LEGAL_HOLD_ACTIVE: Record cannot be deleted while legal_hold is true'
      USING ERRCODE = '42501';
  END IF;
  IF OLD.retain_until IS NULL OR (now() AT TIME ZONE 'Asia/Jerusalem')::date < OLD.retain_until THEN
    RAISE EXCEPTION 'RETENTION_LOCK_ACTIVE: Record protected under Instruction 25 until %', COALESCE(OLD.retain_until::text, 'PERMANENT')
      USING ERRCODE = '42501';
  END IF;
  RETURN OLD;
END;
$function$;

ALTER TABLE ledger.customer_esign_consents ALTER COLUMN retention_until SET DEFAULT (((now() AT TIME ZONE 'Asia/Jerusalem')::date + '8 years'::interval))::date;  -- was ((CURRENT_DATE + '8 years'::interval))::date
ALTER TABLE ledger.ap_inbox_files ALTER COLUMN retain_until SET DEFAULT ((make_date((EXTRACT(year FROM (now() AT TIME ZONE 'Asia/Jerusalem')::date))::integer, 12, 31) + '10 years'::interval))::date;  -- was ((make_date((EXTRACT(year FROM CURRENT_DATE))::integer, 12, 31) + '10 years'::interval))::date
ALTER TABLE ledger.statutory_exports ALTER COLUMN retain_until SET DEFAULT ((make_date((EXTRACT(year FROM (now() AT TIME ZONE 'Asia/Jerusalem')::date))::integer, 12, 31) + '10 years'::interval))::date;  -- was ((make_date((EXTRACT(year FROM CURRENT_DATE))::integer, 12, 31) + '10 years'::interval))::date
ALTER TABLE ledger.business_bank_accounts ALTER COLUMN opened_on SET DEFAULT ((now() AT TIME ZONE 'Asia/Jerusalem')::date);  -- was CURRENT_DATE
ALTER TABLE ledger.customer_family_discounts ALTER COLUMN effective_from SET DEFAULT ((now() AT TIME ZONE 'Asia/Jerusalem')::date);  -- was CURRENT_DATE
ALTER TABLE ledger.item_components ALTER COLUMN effective_from SET DEFAULT ((now() AT TIME ZONE 'Asia/Jerusalem')::date);  -- was CURRENT_DATE
