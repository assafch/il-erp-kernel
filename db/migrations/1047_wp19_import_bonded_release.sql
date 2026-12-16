-- ============================================================================
-- 1047 — WP-19 (`import-and-bonded-release`):
--   Pack B import cases, landed-cost lines & dry-run allocation preview
--   (VALUE/WEIGHT/VOLUME/QUANTITY/CUSTOMS_DUTY), customs declarations (14->9
--   digit PCN874 R reference), bonded warehouse releases, 5 Pack B approval
--   previews, controlled case reopen & remaining-bonded-stock close guard,
--   and landed-cost case report.
--
--   1. Schema extensions:
--        - `ledger.import_case_cost_lines`: FX cost fields (`fx_currency_code`,
--          `fx_amount_minor`, `fx_rate_micros`) converting to base ILS agorot
--          in exact integer BIGINT math.
--        - `ledger.import_cases`: controlled reopen audit columns
--          (`reopened_at`, `reopened_by`, `reopen_reason`, `reopen_count`).
--   2. `ledger.reopen_import_case(uuid, uuid, text, text)` — controlled reopen
--      from CLOSED_FINAL / CLOSED_SUPPLEMENTED (audited in `audit_events`),
--      plus re-close safety in `ledger.close_import_case_landed_cost`.
--   3. Extend `_posting_approval_payload` & `_posting_approval_preview_open`
--      with all 5 Pack B posting actions:
--        `POST_ESTIMATED_LANDED_COST` (alias `POST_IMPORT_ESTIMATE`),
--        `POST_IMPORT_VAT`,
--        `RELEASE_BONDED_WAREHOUSE`   (alias `POST_BONDED_RELEASE`),
--        `CLOSE_IMPORT_CASE`,
--        `POST_SUPPLEMENTARY_IMPORT_COST` (alias `POST_IMPORT_SUPPLEMENTARY`).
--   4. 9 Gateway `SECURITY DEFINER` functions (owned by `il_erp_guard`,
--      `REVOKE ALL FROM PUBLIC`, pinned `search_path`, `l6_guard`,
--      `require_pack(..., 'PACK_IMPORT_LANDED_COST')`):
--        - `ledger.gw_import_case_upsert(jsonb)`
--        - `ledger.gw_import_cost_line_upsert(jsonb)`
--        - `ledger.gw_import_allocation_preview(jsonb)` (STABLE, read-only)
--        - `ledger.gw_import_declaration_upsert(jsonb)`
--        - `ledger.gw_bonded_release_upsert(jsonb)`
--        - `ledger.gw_import_action_preview(jsonb)`
--        - `ledger.gw_import_action_post(jsonb)`
--        - `ledger.gw_import_case_reopen(jsonb)`
--        - `ledger.gw_import_case_report(jsonb)` (STABLE, read-only)
--
-- Security & Compliance Invariants:
--   * Zero IEEE-754 floats anywhere in money/FX/allocation math (BIGINT only).
--   * Tenant & actor come exclusively from `ledger.l5_ctx()` after `l6_guard`.
--   * All Pack B actions require `PACK_IMPORT_LANDED_COST` enabled.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ============================================================================
-- PART 1: Schema Extensions (FX Cost Lines + Controlled Case Reopen Columns)
-- ============================================================================

SET LOCAL ROLE il_erp_owner;

ALTER TABLE ledger.import_case_cost_lines
  ADD COLUMN IF NOT EXISTS fx_currency_code CHAR(3) REFERENCES ledger.currencies(code) ON DELETE RESTRICT,
  ADD COLUMN IF NOT EXISTS fx_amount_minor  BIGINT,
  ADD COLUMN IF NOT EXISTS fx_rate_micros   BIGINT;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'ledger.import_case_cost_lines'::regclass
       AND conname = 'ck_import_cost_lines_fx_tuple'
  ) THEN
    ALTER TABLE ledger.import_case_cost_lines
      ADD CONSTRAINT ck_import_cost_lines_fx_tuple CHECK (
        (fx_currency_code IS NULL AND fx_amount_minor IS NULL AND fx_rate_micros IS NULL)
        OR (
          fx_currency_code IS NOT NULL
          AND fx_currency_code <> 'ILS'
          AND fx_amount_minor IS NOT NULL AND fx_amount_minor <> 0
          AND fx_rate_micros IS NOT NULL AND fx_rate_micros > 0
        )
      );
  END IF;
END
$$;

ALTER TABLE ledger.import_cases
  ADD COLUMN IF NOT EXISTS reopened_at   TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS reopened_by   UUID,
  ADD COLUMN IF NOT EXISTS reopen_reason VARCHAR(200),
  ADD COLUMN IF NOT EXISTS reopen_count  INTEGER NOT NULL DEFAULT 0;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'ledger.import_cases'::regclass
       AND conname = 'fk_import_cases_reopened_by'
  ) THEN
    ALTER TABLE ledger.import_cases
      ADD CONSTRAINT fk_import_cases_reopened_by
      FOREIGN KEY (tenant_id, reopened_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT;
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'ledger.import_cases'::regclass
       AND conname = 'ck_import_cases_reopen_state'
  ) THEN
    ALTER TABLE ledger.import_cases
      ADD CONSTRAINT ck_import_cases_reopen_state CHECK (
        reopen_count >= 0
        AND (reopened_at IS NULL) = (reopened_by IS NULL)
        AND (reopen_count = 0 OR (reopened_at IS NOT NULL AND reopen_reason IS NOT NULL))
      );
  END IF;
END
$$;

RESET ROLE;

-- ============================================================================
-- PART 2: Small Immutable Normalization Helpers
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger._wp19_normalize_alloc_method(p_raw TEXT)
RETURNS TEXT
LANGUAGE plpgsql
IMMUTABLE
SET search_path = pg_catalog
AS $$
BEGIN
  RETURN CASE upper(btrim(COALESCE(p_raw, '')))
    WHEN 'VALUE'          THEN 'BY_FOB_VALUE'
    WHEN 'BY_FOB_VALUE'   THEN 'BY_FOB_VALUE'
    WHEN 'WEIGHT'         THEN 'BY_WEIGHT'
    WHEN 'BY_WEIGHT'      THEN 'BY_WEIGHT'
    WHEN 'VOLUME'         THEN 'BY_VOLUME'
    WHEN 'BY_VOLUME'      THEN 'BY_VOLUME'
    WHEN 'QUANTITY'       THEN 'BY_QUANTITY'
    WHEN 'QTY'            THEN 'BY_QUANTITY'
    WHEN 'BY_QUANTITY'    THEN 'BY_QUANTITY'
    WHEN 'CUSTOMS_DUTY'   THEN 'BY_TARIFF_DUTY'
    WHEN 'CUSTOMS'        THEN 'BY_TARIFF_DUTY'
    WHEN 'BY_TARIFF_DUTY' THEN 'BY_TARIFF_DUTY'
    ELSE NULL
  END;
END;
$$;

ALTER FUNCTION ledger._wp19_normalize_alloc_method(text) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._wp19_normalize_alloc_method(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger._wp19_normalize_alloc_method(text) TO il_erp_guard;

CREATE OR REPLACE FUNCTION ledger._wp19_normalize_action(p_raw TEXT)
RETURNS TEXT
LANGUAGE plpgsql
IMMUTABLE
SET search_path = pg_catalog
AS $$
BEGIN
  RETURN CASE upper(btrim(COALESCE(p_raw, '')))
    WHEN 'POST_IMPORT_ESTIMATE'          THEN 'POST_ESTIMATED_LANDED_COST'
    WHEN 'POST_ESTIMATED_LANDED_COST'    THEN 'POST_ESTIMATED_LANDED_COST'
    WHEN 'POST_IMPORT_VAT'               THEN 'POST_IMPORT_VAT'
    WHEN 'POST_BONDED_RELEASE'           THEN 'RELEASE_BONDED_WAREHOUSE'
    WHEN 'RELEASE_BONDED_WAREHOUSE'      THEN 'RELEASE_BONDED_WAREHOUSE'
    WHEN 'CLOSE_IMPORT_CASE'             THEN 'CLOSE_IMPORT_CASE'
    WHEN 'POST_IMPORT_SUPPLEMENTARY'     THEN 'POST_SUPPLEMENTARY_IMPORT_COST'
    WHEN 'POST_SUPPLEMENTARY_IMPORT_COST' THEN 'POST_SUPPLEMENTARY_IMPORT_COST'
    ELSE NULL
  END;
END;
$$;

ALTER FUNCTION ledger._wp19_normalize_action(text) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._wp19_normalize_action(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger._wp19_normalize_action(text) TO il_erp_guard;

CREATE OR REPLACE FUNCTION ledger._wp19_case_bonded_remaining(
  p_tenant_id UUID,
  p_case_id   UUID,
  OUT remaining_qty_scaled4  BIGINT,
  OUT remaining_value_agorot BIGINT
)
LANGUAGE sql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
  SELECT COALESCE(sum(l.remaining_qty_scaled4), 0)::bigint,
         COALESCE(sum(CASE WHEN l.remaining_qty_scaled4 > 0
                           THEN ledger._r4b_layer_value(p_tenant_id, l.id)
                           ELSE 0 END), 0)::bigint
    FROM ledger.inventory_cost_layers l
   WHERE l.tenant_id = p_tenant_id
     AND l.import_case_id = p_case_id
     AND l.valuation_pool = 'BONDED'
     AND l.remaining_qty_scaled4 > 0;
$$;

ALTER FUNCTION ledger._wp19_case_bonded_remaining(uuid,uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._wp19_case_bonded_remaining(uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger._wp19_case_bonded_remaining(uuid,uuid) TO il_erp_guard;

-- ============================================================================
-- PART 3: Controlled Reopen & Re-close Safe close_import_case_landed_cost
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger.reopen_import_case(
  p_tenant_id     UUID,
  p_case_id       UUID,
  p_reason        TEXT,
  p_target_status TEXT DEFAULT NULL
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor      UUID;
  v_api_key_id UUID;
  c            ledger.import_cases%ROWTYPE;
  v_wkind      TEXT;
  v_target     TEXT;
  v_bqty       BIGINT;
  v_bval       BIGINT;
BEGIN
  PERFORM ledger.l6_guard('import.post_landed_cost');
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_IMPORT_LANDED_COST');
  v_actor := ledger._r3_actor(p_tenant_id);

  BEGIN
    v_api_key_id := NULLIF(current_setting('app.api_key_id', true), '')::uuid;
  EXCEPTION WHEN OTHERS THEN
    v_api_key_id := NULL;
  END;

  IF p_reason IS NULL OR length(btrim(p_reason)) < 3 OR length(p_reason) > 200 THEN
    RAISE EXCEPTION 'IMPORT_REOPEN_REASON_REQUIRED: reason must be 3..200 non-blank characters'
      USING ERRCODE = 'L5400';
  END IF;

  SELECT * INTO c
    FROM ledger.import_cases
   WHERE tenant_id = p_tenant_id AND id = p_case_id
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'IMPORT_CASE_NOT_FOUND: %', p_case_id USING ERRCODE = 'P0002';
  END IF;

  IF c.status NOT IN ('CLOSED_FINAL', 'CLOSED_SUPPLEMENTED') THEN
    RAISE EXCEPTION 'IMPORT_CASE_NOT_CLOSED: import case % is %, only CLOSED_FINAL or CLOSED_SUPPLEMENTED cases may be reopened',
      c.import_no, c.status USING ERRCODE = 'L5409';
  END IF;

  SELECT w.warehouse_kind INTO v_wkind
    FROM ledger.warehouses w
   WHERE w.tenant_id = p_tenant_id AND w.id = c.destination_warehouse_id;

  SELECT b.remaining_qty_scaled4, b.remaining_value_agorot
    INTO v_bqty, v_bval
    FROM ledger._wp19_case_bonded_remaining(p_tenant_id, c.id) b;

  IF p_target_status IS NOT NULL THEN
    v_target := upper(btrim(p_target_status));
    IF v_target NOT IN ('BONDED_STORED', 'CLEARED_PROVISIONAL') THEN
      RAISE EXCEPTION 'IMPORT_REOPEN_TARGET_INVALID: target_status must be BONDED_STORED or CLEARED_PROVISIONAL (got %)',
        p_target_status USING ERRCODE = 'L5400';
    END IF;
    IF v_target = 'BONDED_STORED' AND v_wkind IS DISTINCT FROM 'BONDED' THEN
      RAISE EXCEPTION 'IMPORT_CASE_NOT_BONDED: BONDED_STORED needs a BONDED destination warehouse'
        USING ERRCODE = 'L5409';
    END IF;
  ELSE
    v_target := CASE WHEN v_wkind = 'BONDED' THEN 'BONDED_STORED' ELSE 'CLEARED_PROVISIONAL' END;
  END IF;

  UPDATE ledger.import_cases
     SET status        = v_target,
         reopened_at   = now(),
         reopened_by   = v_actor,
         reopen_reason = btrim(p_reason),
         reopen_count  = reopen_count + 1,
         revision      = revision + 1
   WHERE tenant_id = p_tenant_id AND id = c.id;

  PERFORM ledger.append_audit_event(
    p_tenant_id,
    'IMPORT_CASE_REOPENED',
    'import_cases',
    c.id,
    v_actor,
    NULL,
    v_api_key_id,
    jsonb_build_object(
      'import_no', c.import_no,
      'previous_status', c.status,
      'new_status', v_target,
      'reason', btrim(p_reason),
      'reopen_count', c.reopen_count + 1,
      'bonded_remaining_qty_scaled4', v_bqty,
      'bonded_remaining_value_agorot', v_bval
    )
  );

  RETURN jsonb_build_object(
    'import_case_id', c.id::text,
    'import_no', c.import_no,
    'previous_status', c.status,
    'status', v_target,
    'reopen_count', c.reopen_count + 1,
    'reopen_reason', btrim(p_reason),
    'reopened_by', v_actor::text,
    'bonded_remaining_qty_scaled4', v_bqty,
    'bonded_remaining_value_agorot', v_bval
  );
END;
$$;

ALTER FUNCTION ledger.reopen_import_case(uuid,uuid,text,text) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.reopen_import_case(uuid,uuid,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.reopen_import_case(uuid,uuid,text,text) TO il_erp_guard, il_erp_tier3_post;

-- Update close_import_case_landed_cost so reopened cases can be re-closed cleanly
-- without re-allocating already-finalized lines or colliding on external_ref.
CREATE OR REPLACE FUNCTION ledger.close_import_case_landed_cost(
  p_tenant_id         uuid,
  p_import_case_id    uuid,
  p_approval_token_id uuid,
  p_posting_date      date DEFAULT (now() AT TIME ZONE 'Asia/Jerusalem')::date
)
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
  v_ref   TEXT;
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
  SELECT COALESCE(sum(cl.amount_ex_vat_agorot) FILTER (WHERE cl.cost_stage = 'ESTIMATED_ACCRUAL'), 0),
         COALESCE(sum(cl.amount_ex_vat_agorot) FILTER (WHERE cl.cost_stage = 'ACTUAL_INVOICED'), 0),
         jsonb_agg(jsonb_build_object('cost_line_id', cl.id,
                     'amount', CASE cl.cost_stage WHEN 'ESTIMATED_ACCRUAL' THEN -cl.amount_ex_vat_agorot ELSE cl.amount_ex_vat_agorot END)
                   ORDER BY cl.id)
           FILTER (WHERE cl.cost_stage IN ('ESTIMATED_ACCRUAL','ACTUAL_INVOICED')
                     AND (c.reopen_count = 0 OR NOT EXISTS (
                           SELECT 1 FROM ledger.import_cost_allocations a
                            WHERE a.tenant_id = cl.tenant_id AND a.cost_line_id = cl.id AND a.allocation_stage = 'FINAL_TRUEUP')))
    INTO v_est, v_act, v_lines
    FROM ledger.import_case_cost_lines cl WHERE cl.tenant_id = p_tenant_id AND cl.import_case_id = c.id;
  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'CLOSE_IMPORT_CASE', c.id, v_actor);           -- 50
  v_ref := CASE WHEN c.reopen_count > 0 THEN 'CLOSE:' || c.id::text || ':R' || c.reopen_count::text
                ELSE 'CLOSE:' || c.id::text END;
  IF v_lines IS NOT NULL THEN
    v_res := ledger._r4b_emit_landed_cost_adjustments(p_tenant_id, c.id, 'FINAL_TRUEUP', v_lines, p_posting_date, v_actor, v_ref);
    v_je := (v_res->>'je_id')::uuid;
  ELSE
    v_je := c.landed_cost_trueup_je_id;
  END IF;
  UPDATE ledger.import_cases
     SET status = 'CLOSED_FINAL', estimated_landed_costs_agorot = GREATEST(v_est, 0), actual_landed_costs_agorot = GREATEST(v_act, 0),
         landed_cost_trueup_je_id = v_je, closed_by = v_actor, closed_at = now(), approval_token_id = p_approval_token_id,
         revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = c.id;
  RETURN v_je;
END;
$function$;

-- ============================================================================
-- PART 4: Extend _posting_approval_payload & _posting_approval_preview_open
--         with all 5 Pack B posting actions (preserving all 1041 actions)
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger._posting_approval_payload(
  p_tenant_id uuid,
  p_action_type text,
  p_target_id uuid,
  p_params jsonb DEFAULT NULL::jsonb
)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v jsonb;
BEGIN
  IF p_action_type = 'POST_IMPORT_VAT' THEN
    SELECT jsonb_build_object(
             'action_type', 'POST_IMPORT_VAT', 'declaration_id', d.id, 'declaration_no', d.declaration_no,
             'declaration_kind', d.declaration_kind, 'declaration_date', d.declaration_date,
             'posting_date', COALESCE((p_params ->> 'posting_date')::date, d.declaration_date),
             'import_case_id', d.import_case_id, 'importer_vat_id', d.importer_vat_id, 'settlement_mode', d.settlement_mode,
             'broker_supplier_id', d.broker_supplier_id, 'customs_taxable_base_agorot', d.customs_taxable_base_agorot,
             'duty_agorot', d.duty_agorot, 'purchase_tax_agorot', d.purchase_tax_agorot,
             'import_vat_agorot', d.import_vat_agorot, 'import_vat_rule_id', d.import_vat_rule_id,
             'input_category', d.input_category, 'line_count', l.n, 'lines_sha256', l.sha)
      INTO v
      FROM ledger.customs_declarations d
      CROSS JOIN LATERAL (
        SELECT count(*) AS n,
               encode(ledger.jcs_sha256(COALESCE(jsonb_agg(jsonb_build_array(x.line_no, x.item_id, x.hs_code,
                        x.customs_value_agorot, x.duty_agorot, x.purchase_tax_agorot, x.vat_agorot) ORDER BY x.line_no),
                        '[]'::jsonb)), 'hex') AS sha
          FROM ledger.customs_declaration_lines x
         WHERE x.tenant_id = d.tenant_id AND x.customs_declaration_id = d.id) l
     WHERE d.tenant_id = p_tenant_id AND d.id = p_target_id;

  ELSIF p_action_type = 'POST_ESTIMATED_LANDED_COST' THEN
    SELECT jsonb_build_object(
             'action_type', 'POST_ESTIMATED_LANDED_COST',
             'import_case_id', ic.id,
             'import_no', ic.import_no,
             'posting_date', COALESCE((p_params ->> 'posting_date')::date, (now() AT TIME ZONE 'Asia/Jerusalem')::date),
             'line_count', l.n,
             'total_estimated_agorot', l.tot,
             'lines_sha256', l.sha)
      INTO v
      FROM ledger.import_cases ic
      CROSS JOIN LATERAL (
        SELECT count(*)::integer AS n,
               COALESCE(sum(x.amount_ex_vat_agorot), 0)::bigint AS tot,
               encode(ledger.jcs_sha256(COALESCE(jsonb_agg(jsonb_build_array(
                        x.id, x.cost_category, x.allocation_method, x.amount_ex_vat_agorot) ORDER BY x.id),
                        '[]'::jsonb)), 'hex') AS sha
          FROM ledger.import_case_cost_lines x
         WHERE x.tenant_id = ic.tenant_id AND x.import_case_id = ic.id
           AND x.cost_stage = 'ESTIMATED_ACCRUAL' AND x.accrual_je_id IS NULL) l
     WHERE ic.tenant_id = p_tenant_id AND ic.id = p_target_id;

  ELSIF p_action_type = 'RELEASE_BONDED_WAREHOUSE' THEN
    SELECT jsonb_build_object(
             'action_type', 'RELEASE_BONDED_WAREHOUSE',
             'bonded_release_id', r.id,
             'release_no', r.release_no,
             'import_case_id', r.import_case_id,
             'release_date', r.release_date,
             'from_warehouse_id', r.from_warehouse_id,
             'to_warehouse_id', r.to_warehouse_id,
             'duty_settlement_mode', r.duty_settlement_mode,
             'broker_supplier_id', r.broker_supplier_id,
             'duty_paid_agorot', r.duty_paid_agorot,
             'purchase_tax_paid_agorot', r.purchase_tax_paid_agorot,
             'other_release_costs_agorot', r.other_release_costs_agorot,
             'line_count', l.n,
             'lines_sha256', l.sha)
      INTO v
      FROM ledger.bonded_warehouse_releases r
      CROSS JOIN LATERAL (
        SELECT count(*)::integer AS n,
               encode(ledger.jcs_sha256(COALESCE(jsonb_agg(jsonb_build_array(
                        x.line_no, x.item_id, x.lot_id, x.source_cost_layer_id, x.released_qty_scaled4,
                        x.allocated_duty_agorot, x.allocated_purchase_tax_agorot,
                        x.allocated_other_release_costs_agorot) ORDER BY x.line_no),
                        '[]'::jsonb)), 'hex') AS sha
          FROM ledger.bonded_warehouse_release_lines x
         WHERE x.tenant_id = r.tenant_id AND x.bonded_release_id = r.id) l
     WHERE r.tenant_id = p_tenant_id AND r.id = p_target_id;

  ELSIF p_action_type = 'CLOSE_IMPORT_CASE' THEN
    SELECT jsonb_build_object(
             'action_type', 'CLOSE_IMPORT_CASE',
             'import_case_id', ic.id,
             'import_no', ic.import_no,
             'posting_date', COALESCE((p_params ->> 'posting_date')::date, (now() AT TIME ZONE 'Asia/Jerusalem')::date),
             'reopen_count', ic.reopen_count,
             'estimated_agorot', l.est_tot,
             'actual_agorot', l.act_tot,
             'bonded_remaining_qty_scaled4', b.remaining_qty_scaled4,
             'acknowledge_remaining_bonded', COALESCE((p_params ->> 'acknowledge_remaining_bonded')::boolean, false),
             'cost_lines_sha256', l.sha)
      INTO v
      FROM ledger.import_cases ic
      CROSS JOIN LATERAL ledger._wp19_case_bonded_remaining(ic.tenant_id, ic.id) b
      CROSS JOIN LATERAL (
        SELECT COALESCE(sum(x.amount_ex_vat_agorot) FILTER (WHERE x.cost_stage = 'ESTIMATED_ACCRUAL'), 0)::bigint AS est_tot,
               COALESCE(sum(x.amount_ex_vat_agorot) FILTER (WHERE x.cost_stage = 'ACTUAL_INVOICED'), 0)::bigint AS act_tot,
               encode(ledger.jcs_sha256(COALESCE(jsonb_agg(jsonb_build_array(
                        x.id, x.cost_stage, x.cost_category, x.allocation_method, x.amount_ex_vat_agorot) ORDER BY x.id),
                        '[]'::jsonb)), 'hex') AS sha
          FROM ledger.import_case_cost_lines x
         WHERE x.tenant_id = ic.tenant_id AND x.import_case_id = ic.id
           AND x.cost_stage IN ('ESTIMATED_ACCRUAL', 'ACTUAL_INVOICED')) l
     WHERE ic.tenant_id = p_tenant_id AND ic.id = p_target_id;

  ELSIF p_action_type = 'POST_SUPPLEMENTARY_IMPORT_COST' THEN
    SELECT jsonb_build_object(
             'action_type', 'POST_SUPPLEMENTARY_IMPORT_COST',
             'cost_line_id', cl.id,
             'import_case_id', cl.import_case_id,
             'cost_category', cl.cost_category,
             'allocation_method', cl.allocation_method,
             'amount_ex_vat_agorot', cl.amount_ex_vat_agorot,
             'posting_date', COALESCE((p_params ->> 'posting_date')::date, (now() AT TIME ZONE 'Asia/Jerusalem')::date))
      INTO v
      FROM ledger.import_case_cost_lines cl
     WHERE cl.tenant_id = p_tenant_id AND cl.id = p_target_id;

  ELSIF p_action_type = 'POST_STOCK_COUNT' THEN
    SELECT jsonb_build_object(
             'action_type', 'POST_STOCK_COUNT', 'stock_count_id', s.id, 'count_no', s.count_no, 'count_kind', s.count_kind,
             'warehouse_id', s.warehouse_id, 'fiscal_year_id', s.fiscal_year_id, 'balance_sheet_date', s.balance_sheet_date,
             'count_date', s.count_date, 'counted_by', s.counted_by, 'verified_by', s.verified_by,
             'variance_lines', r.n, 'variance_qty_scaled4', r.q, 'variance_value_agorot', r.v, 'reconciliation_sha256', r.sha)
      INTO v
      FROM ledger.stock_counts s
      CROSS JOIN LATERAL (
        SELECT count(*) FILTER (WHERE x.ownership_kind = 'OWNED' AND x.variance_qty_scaled4 <> 0) AS n,
               COALESCE(sum(x.variance_qty_scaled4) FILTER (WHERE x.ownership_kind = 'OWNED'), 0) AS q,
               COALESCE(sum(x.variance_value_agorot) FILTER (WHERE x.ownership_kind = 'OWNED'), 0) AS v,
               encode(ledger.jcs_sha256(COALESCE(jsonb_agg(jsonb_build_array(x.item_id, x.lot_id, x.ownership_kind,
                        x.total_counted_qty_scaled4, x.system_qty_at_cutoff_scaled4, x.variance_qty_scaled4,
                        x.server_unit_cost_micros, x.variance_value_agorot)
                        ORDER BY x.item_id, x.lot_id NULLS FIRST, x.ownership_kind, x.id), '[]'::jsonb)), 'hex') AS sha
          FROM ledger.stock_count_reconciliations x
         WHERE x.tenant_id = s.tenant_id AND x.stock_count_id = s.id) r
     WHERE s.tenant_id = p_tenant_id AND s.id = p_target_id;

  ELSIF p_action_type = 'POST_PERIODIC_CLOSE' THEN
    SELECT jsonb_build_object(
             'action_type', 'POST_PERIODIC_CLOSE', 'fiscal_year_id', fy.id, 'tax_year', fy.tax_year,
             'end_date', fy.end_date, 'closing_inventory_agorot', (p_params ->> 'closing_inventory_agorot')::bigint)
      INTO v
      FROM ledger.fiscal_years fy
     WHERE fy.tenant_id = p_tenant_id AND fy.id = p_target_id;

  ELSIF p_action_type = 'COMPLETE_ASSEMBLY' THEN
    SELECT jsonb_build_object(
             'action_type', 'COMPLETE_ASSEMBLY', 'assembly_id', wa.id, 'assembly_no', wa.assembly_no,
             'kit_item_id', wa.kit_item_id, 'warehouse_id', wa.warehouse_id, 'assembly_date', wa.assembly_date,
             'planned_qty_scaled4', wa.planned_qty_scaled4,
             'actual_qty_scaled4', COALESCE((p_params ->> 'actual_qty_scaled4')::bigint, wa.planned_qty_scaled4),
             'output_lot_id', wa.output_lot_id, 'line_count', l.n, 'lines_sha256', l.sha)
      INTO v
      FROM ledger.warehouse_assemblies wa
      CROSS JOIN LATERAL (
        SELECT count(*)::integer AS n,
               encode(ledger.jcs_sha256(COALESCE(jsonb_agg(jsonb_build_array(
                        x.line_no, x.component_item_id, x.lot_id, x.planned_qty_scaled4,
                        x.actual_consumed_qty_scaled4) ORDER BY x.line_no), '[]'::jsonb)), 'hex') AS sha
          FROM ledger.warehouse_assembly_lines x
         WHERE x.tenant_id = wa.tenant_id AND x.assembly_id = wa.id) l
     WHERE wa.tenant_id = p_tenant_id AND wa.id = p_target_id;

  ELSIF p_action_type = 'SHAAM_DECISION' THEN
    SELECT jsonb_build_object(
             'action_type', 'SHAAM_DECISION', 'document_id', d.id, 'doc_type', d.doc_type, 'doc_no', d.doc_no,
             'status', d.status, 'customer_id', d.customer_id, 'vat_amount_agorot', d.vat_amount_agorot,
             'total_inc_vat_agorot', d.total_inc_vat_agorot, 'outcome', p_params ->> 'outcome',
             'refusal', (SELECT jsonb_build_object('attempt_no', a.attempt_no, 'status', a.status,
                                                   'error_code', a.shaam_error_code)
                           FROM ledger.shaam_allocations a
                          WHERE a.tenant_id = d.tenant_id AND a.document_id = d.id
                            AND a.status IN ('REFUSED_460', 'REFUSED_461')
                          ORDER BY a.attempt_no DESC LIMIT 1))
      INTO v
      FROM ledger.documents d
     WHERE d.tenant_id = p_tenant_id AND d.id = p_target_id;

  -- OQ-45: daily operational approval payloads
  ELSIF p_action_type = 'OVERRIDE_NEGATIVE_STOCK' THEN
    SELECT jsonb_build_object(
             'action_type', 'OVERRIDE_NEGATIVE_STOCK', 'document_id', d.id, 'doc_type', btrim(d.doc_type),
             'status', d.status, 'customer_id', d.customer_id, 'supplier_id', d.supplier_id,
             'total_inc_vat_agorot', d.total_inc_vat_agorot, 'line_count', l.n, 'lines_sha256', l.sha)
      INTO v
      FROM ledger.documents d
      CROSS JOIN LATERAL (
        SELECT count(*) AS n,
               encode(ledger.jcs_sha256(COALESCE(jsonb_agg(jsonb_build_array(
                        x.line_no, x.item_id, x.warehouse_id, x.quantity_scaled4) ORDER BY x.line_no),
                        '[]'::jsonb)), 'hex') AS sha
          FROM ledger.document_lines x
         WHERE x.tenant_id = d.tenant_id AND x.document_id = d.id) l
     WHERE d.tenant_id = p_tenant_id AND d.id = p_target_id;

  ELSIF p_action_type = 'OVERRIDE_BELOW_COST' THEN
    SELECT jsonb_build_object(
             'action_type', 'OVERRIDE_BELOW_COST', 'document_id', d.id, 'doc_type', btrim(d.doc_type),
             'status', d.status, 'customer_id', d.customer_id,
             'total_inc_vat_agorot', d.total_inc_vat_agorot, 'line_count', l.n, 'lines_sha256', l.sha)
      INTO v
      FROM ledger.documents d
      CROSS JOIN LATERAL (
        SELECT count(*) AS n,
               encode(ledger.jcs_sha256(COALESCE(jsonb_agg(jsonb_build_array(
                        x.line_no, x.item_id, x.quantity_scaled4, x.line_total_ex_vat_agorot,
                        x.line_doc_discount_alloc_agorot) ORDER BY x.line_no),
                        '[]'::jsonb)), 'hex') AS sha
          FROM ledger.document_lines x
         WHERE x.tenant_id = d.tenant_id AND x.document_id = d.id) l
     WHERE d.tenant_id = p_tenant_id AND d.id = p_target_id;

  ELSIF p_action_type = 'MANUAL_BANK_MATCH_OVERRIDE' THEN
    SELECT jsonb_build_object(
             'action_type', 'MANUAL_BANK_MATCH_OVERRIDE',
             'first_bank_feed_tx_id', p_target_id,
             'scope', p_params ->> 'scope',
             'account_id', p_params ->> 'account_id',
             'recon_date', p_params ->> 'recon_date',
             'bank_lines_sha256', encode(ledger.jcs_sha256(COALESCE(p_params -> 'bank_lines', '[]'::jsonb)), 'hex'),
             'gl_lines_sha256', encode(ledger.jcs_sha256(COALESCE(p_params -> 'gl_lines', '[]'::jsonb)), 'hex'))
      INTO v
      FROM ledger.bank_feed_transactions b
     WHERE b.tenant_id = p_tenant_id AND b.id = p_target_id;

  ELSIF p_action_type = 'APPROVE_FX_REVAL' THEN
    SELECT jsonb_build_object(
             'action_type', 'APPROVE_FX_REVAL', 'fiscal_period_id', fp.id, 'period_code', fp.period_code,
             'as_of_date', fp.end_date, 'source', COALESCE(p_params ->> 'source', 'MANUAL_OVERRIDE'))
      INTO v
      FROM ledger.fiscal_periods fp
     WHERE fp.tenant_id = p_tenant_id AND fp.id = p_target_id;

  ELSIF p_action_type = 'VOID_FX_REVAL' THEN
    SELECT jsonb_build_object(
             'action_type', 'VOID_FX_REVAL', 'run_id', r.id, 'fiscal_period_id', r.fiscal_period_id,
             'as_of_date', r.as_of_date, 'auto_reverse_on_date', r.auto_reverse_on_date,
             'reval_je_id', r.reval_je_id, 'auto_reverse_je_id', r.auto_reverse_je_id, 'status', r.status)
      INTO v
      FROM ledger.fx_revaluation_runs r
     WHERE r.tenant_id = p_tenant_id AND r.id = p_target_id;

  ELSIF p_action_type = 'APPROVE_PAYMENT_RUN' THEN
    SELECT jsonb_build_object(
             'action_type', 'APPROVE_PAYMENT_RUN', 'run_id', r.id, 'status', r.status,
             'created_by', r.created_by,
             'item_count', (SELECT count(*)::integer FROM ledger.payment_run_items i
                             WHERE i.tenant_id = r.tenant_id AND i.payment_run_id = r.id),
             'total_net_payable_agorot', (SELECT COALESCE(sum(i.net_payable_agorot), 0)::bigint
                                            FROM ledger.payment_run_items i
                                           WHERE i.tenant_id = r.tenant_id AND i.payment_run_id = r.id),
             'payload_sha256', encode(ledger._r3_run_payload_sha256(p_tenant_id, r.id, false), 'hex'))
      INTO v
      FROM ledger.payment_runs r
     WHERE r.tenant_id = p_tenant_id AND r.id = p_target_id;

  ELSIF p_action_type = 'APPROVE_MASAV_DEBIT_RUN' THEN
    SELECT jsonb_build_object(
             'action_type', 'APPROVE_MASAV_DEBIT_RUN', 'run_id', r.id, 'status', r.status,
             'created_by', r.created_by, 'item_count', r.item_count,
             'total_debit_agorot', r.total_debit_agorot,
             'payload_sha256', encode(ledger._r3_debit_payload_sha256(p_tenant_id, r.id, false), 'hex'))
      INTO v
      FROM ledger.masav_debit_runs r
     WHERE r.tenant_id = p_tenant_id AND r.id = p_target_id;

  -- WP-06: daily operations & statutory overrides
  ELSIF p_action_type = 'FINALIZE_DOCUMENT' THEN
    SELECT jsonb_build_object(
             'action_type', 'FINALIZE_DOCUMENT', 'document_id', d.id, 'doc_type', btrim(d.doc_type),
             'status', d.status, 'doc_date', d.doc_date, 'customer_id', d.customer_id, 'supplier_id', d.supplier_id,
             'amount_after_discount_agorot', d.amount_after_discount_agorot,
             'vat_amount_agorot', d.vat_amount_agorot, 'total_inc_vat_agorot', d.total_inc_vat_agorot,
             'revision', d.revision, 'line_count', l.n, 'lines_sha256', l.sha)
      INTO v
      FROM ledger.documents d
      CROSS JOIN LATERAL (
        SELECT count(*)::integer AS n,
               encode(ledger.jcs_sha256(COALESCE(jsonb_agg(jsonb_build_array(
                        x.line_no, x.item_id, x.quantity_scaled4, x.line_total_ex_vat_agorot,
                        x.line_vat_agorot) ORDER BY x.line_no), '[]'::jsonb)), 'hex') AS sha
          FROM ledger.document_lines x
         WHERE x.tenant_id = d.tenant_id AND x.document_id = d.id) l
     WHERE d.tenant_id = p_tenant_id AND d.id = p_target_id;

  ELSIF p_action_type = 'POST_ENTRY' THEN
    SELECT jsonb_build_object(
             'action_type', 'POST_ENTRY', 'journal_entry_id', je.id, 'status', je.status,
             'entry_mode', je.entry_mode, 'posting_date', je.posting_date, 'doc_date', je.doc_date,
             'value_date', je.value_date, 'fiscal_period_id', je.fiscal_period_id,
             'total_debit_agorot', l.dr, 'total_credit_agorot', l.cr,
             'line_count', l.n, 'lines_sha256', l.sha)
      INTO v
      FROM ledger.journal_entries je
      CROSS JOIN LATERAL (
        SELECT count(*)::integer AS n,
               COALESCE(sum(x.base_amount_agorot) FILTER (WHERE x.side = 'DEBIT'), 0)::bigint AS dr,
               COALESCE(sum(x.base_amount_agorot) FILTER (WHERE x.side = 'CREDIT'), 0)::bigint AS cr,
               encode(ledger.jcs_sha256(COALESCE(jsonb_agg(jsonb_build_array(
                        x.line_no, x.account_id, x.side, x.base_amount_agorot) ORDER BY x.line_no),
                        '[]'::jsonb)), 'hex') AS sha
          FROM ledger.journal_lines x
         WHERE x.tenant_id = je.tenant_id AND x.journal_entry_id = je.id) l
     WHERE je.tenant_id = p_tenant_id AND je.id = p_target_id;

  ELSIF p_action_type = 'VOID_ORDER' THEN
    SELECT jsonb_build_object(
             'action_type', 'VOID_ORDER', 'document_id', d.id, 'doc_type', btrim(d.doc_type),
             'doc_no', d.doc_no, 'status', d.status, 'customer_id', d.customer_id,
             'supplier_id', d.supplier_id, 'total_inc_vat_agorot', d.total_inc_vat_agorot)
      INTO v
      FROM ledger.documents d
     WHERE d.tenant_id = p_tenant_id AND d.id = p_target_id;

  ELSIF p_action_type = 'CLOSE_ORDER_BALANCE' THEN
    SELECT jsonb_build_object(
             'action_type', 'CLOSE_ORDER_BALANCE', 'document_id', d.id, 'doc_type', btrim(d.doc_type),
             'doc_no', d.doc_no, 'status', d.status,
             'document_line_id', NULLIF(p_params ->> 'document_line_id', ''),
             'closed_qty_scaled4', (p_params ->> 'closed_qty_scaled4')::bigint,
             'reason', NULLIF(p_params ->> 'reason', ''))
      INTO v
      FROM ledger.documents d
     WHERE d.tenant_id = p_tenant_id AND d.id = p_target_id;

  ELSIF p_action_type = 'REVERSE_JOURNAL' THEN
    SELECT jsonb_build_object(
             'action_type', 'REVERSE_JOURNAL', 'journal_entry_id', je.id, 'entry_no', je.entry_no,
             'status', je.status, 'orig_posting_date', je.posting_date,
             'reversal_posting_date', COALESCE(NULLIF(p_params ->> 'posting_date', '')::date, je.posting_date),
             'total_debit_agorot', COALESCE((SELECT sum(jl.base_amount_agorot)::bigint
                                               FROM ledger.journal_lines jl
                                              WHERE jl.tenant_id = je.tenant_id AND jl.journal_entry_id = je.id
                                                AND jl.side = 'DEBIT'), 0))
      INTO v
      FROM ledger.journal_entries je
     WHERE je.tenant_id = p_tenant_id AND je.id = p_target_id;

  ELSIF p_action_type = 'OVERRIDE_INV_TIMING_14D' THEN
    SELECT jsonb_build_object(
             'action_type', 'OVERRIDE_INV_TIMING_14D', 'document_id', d.id, 'doc_type', btrim(d.doc_type),
             'status', d.status, 'doc_date', d.doc_date, 'tax_point_date', d.tax_point_date,
             'customer_id', d.customer_id, 'total_inc_vat_agorot', d.total_inc_vat_agorot,
             'reason', COALESCE(NULLIF(p_params ->> 'reason', ''), d.tax_point_override_reason))
      INTO v
      FROM ledger.documents d
     WHERE d.tenant_id = p_tenant_id AND d.id = p_target_id;

  ELSIF p_action_type = 'OVERRIDE_AP_UNVERIFIED' THEN
    SELECT jsonb_build_object(
             'action_type', 'OVERRIDE_AP_UNVERIFIED', 'document_id', d.id, 'doc_type', btrim(d.doc_type),
             'status', d.status, 'supplier_id', d.supplier_id, 'supplier_doc_no', d.supplier_doc_no,
             'vat_amount_agorot', d.vat_amount_agorot, 'total_inc_vat_agorot', d.total_inc_vat_agorot)
      INTO v
      FROM ledger.documents d
     WHERE d.tenant_id = p_tenant_id AND d.id = p_target_id;

  ELSIF p_action_type = 'OVERRIDE_WHT_RATE' THEN
    SELECT jsonb_build_object(
             'action_type', 'OVERRIDE_WHT_RATE', 'target_id', d.id, 'target_kind', 'DOCUMENT',
             'doc_type', btrim(d.doc_type), 'supplier_id', d.supplier_id,
             'total_inc_vat_agorot', d.total_inc_vat_agorot,
             'applied_rate_pct', (p_params ->> 'applied_rate_pct')::integer,
             'reason', NULLIF(p_params ->> 'reason', ''))
      INTO v
      FROM ledger.documents d
     WHERE d.tenant_id = p_tenant_id AND d.id = p_target_id;
    IF v IS NULL THEN
      SELECT jsonb_build_object(
               'action_type', 'OVERRIDE_WHT_RATE', 'target_id', s.id, 'target_kind', 'SUPPLIER',
               'supplier_id', s.id, 'supplier_vat_id', s.vat_id,
               'applied_rate_pct', (p_params ->> 'applied_rate_pct')::integer,
               'reason', NULLIF(p_params ->> 'reason', ''))
        INTO v
        FROM ledger.suppliers s
       WHERE s.tenant_id = p_tenant_id AND s.id = p_target_id;
    END IF;

  ELSIF p_action_type IN ('OVERRIDE_CASH_UNLINKED', 'OVERRIDE_CASH_DEAL_KIND') THEN
    SELECT jsonb_build_object(
             'action_type', p_action_type, 'document_id', d.id, 'doc_type', btrim(d.doc_type),
             'status', d.status, 'customer_id', d.customer_id, 'supplier_id', d.supplier_id,
             'total_inc_vat_agorot', d.total_inc_vat_agorot,
             'cash_deal_kind', COALESCE(NULLIF(p_params ->> 'cash_deal_kind', ''), d.cash_deal_kind),
             'reason', NULLIF(p_params ->> 'reason', ''))
      INTO v
      FROM ledger.documents d
     WHERE d.tenant_id = p_tenant_id AND d.id = p_target_id;

  ELSE
    RAISE EXCEPTION 'POSTING_APPROVAL_ACTION_UNKNOWN: %', p_action_type USING ERRCODE = 'L5422';
  END IF;
  RETURN v;
END;
$function$;

ALTER FUNCTION ledger._posting_approval_payload(uuid,text,uuid,jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._posting_approval_payload(uuid,text,uuid,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger._posting_approval_payload(uuid,text,uuid,jsonb) TO il_erp_guard;

CREATE OR REPLACE FUNCTION ledger._posting_approval_preview_open(
  p_action_type text,
  p_target_id uuid,
  p_payload jsonb,
  p_amount_agorot bigint,
  p_info jsonb
)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c     ledger.request_context;
  v_sha bytea;
  v_id  uuid;
  v_rev bigint := 0;
  v_exp timestamptz := now() + INTERVAL '30 minutes';
BEGIN
  IF p_action_type IS NULL
     OR p_action_type NOT IN (
       'POST_IMPORT_VAT', 'POST_ESTIMATED_LANDED_COST', 'RELEASE_BONDED_WAREHOUSE',
       'CLOSE_IMPORT_CASE', 'POST_SUPPLEMENTARY_IMPORT_COST',
       'POST_STOCK_COUNT', 'POST_PERIODIC_CLOSE', 'COMPLETE_ASSEMBLY', 'SHAAM_DECISION',
       'OVERRIDE_NEGATIVE_STOCK', 'OVERRIDE_BELOW_COST', 'MANUAL_BANK_MATCH_OVERRIDE',
       'APPROVE_FX_REVAL', 'VOID_FX_REVAL', 'APPROVE_PAYMENT_RUN', 'APPROVE_MASAV_DEBIT_RUN',
       'FINALIZE_DOCUMENT', 'POST_ENTRY', 'VOID_ORDER', 'CLOSE_ORDER_BALANCE', 'REVERSE_JOURNAL',
       'OVERRIDE_INV_TIMING_14D', 'OVERRIDE_AP_UNVERIFIED', 'OVERRIDE_WHT_RATE',
       'OVERRIDE_CASH_UNLINKED', 'OVERRIDE_CASH_DEAL_KIND'
     ) THEN
    RAISE EXCEPTION 'POSTING_APPROVAL_ACTION_UNKNOWN: %', p_action_type USING ERRCODE = 'L5422';
  END IF;
  IF p_target_id IS NULL OR p_payload IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: % target %', p_action_type, p_target_id USING ERRCODE = 'P0002';
  END IF;
  c := ledger.l5_ctx();

  IF p_action_type = 'FINALIZE_DOCUMENT' THEN
    SELECT COALESCE(d.revision, 0) INTO v_rev
      FROM ledger.documents d
     WHERE d.tenant_id = c.tenant_id AND d.id = p_target_id;
  END IF;

  v_sha := ledger.jcs_sha256(p_payload);

  UPDATE ledger.approval_previews p SET status = 'SUPERSEDED'
   WHERE p.tenant_id = c.tenant_id AND p.action_type = p_action_type
     AND p.target_id = p_target_id AND p.status = 'PENDING';

  INSERT INTO ledger.approval_previews (
    tenant_id, environment, action_type, target_id, target_revision, payload_canonical,
    payload_sha256, requested_by, requested_via_credential_kind, requested_via_credential_id,
    request_id, expires_at
  )
  VALUES (
    c.tenant_id, c.environment, p_action_type, p_target_id, v_rev, p_payload,
    v_sha, c.actor_user_id, c.credential_kind, c.credential_id,
    c.request_id, v_exp
  )
  RETURNING id INTO v_id;

  PERFORM ledger._approvals_mark_legacy_preview_owner(v_id, p_action_type, p_amount_agorot);

  RETURN jsonb_build_object(
    'preview_id', v_id::text,
    'action_type', p_action_type,
    'target_id', p_target_id::text,
    'target_revision', v_rev,
    'payload_sha256', encode(v_sha, 'hex'),
    'payload', p_payload,
    'info', COALESCE(p_info, '{}'::jsonb),
    'expires_at', v_exp,
    'approval', 'a human must approve this preview in a console session'
  );
END;
$function$;

ALTER FUNCTION ledger._posting_approval_preview_open(text,uuid,jsonb,bigint,jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._posting_approval_preview_open(text,uuid,jsonb,bigint,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger._posting_approval_preview_open(text,uuid,jsonb,bigint,jsonb) TO il_erp_guard;

-- ============================================================================
-- PART 5: 9 Gateway Functions (SECURITY DEFINER, il_erp_guard)
-- ============================================================================

-- ----------------------------------------------------------------------------
-- 1. ledger.gw_import_case_upsert(jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_import_case_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_id          UUID;
  v_cur         ledger.import_cases%ROWTYPE;
  v_target_st   TEXT;
  v_wkind       TEXT;
  v_is_new      BOOLEAN := false;
  v_doc_id      UUID;
  v_doc_rec     RECORD;
  v_link        JSONB;
  v_link_role   TEXT;
  v_linked_cnt  INTEGER := 0;
BEGIN
  PERFORM ledger.l6_guard('import.manage');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_IMPORT_LANDED_COST');

  v_id := NULLIF(p_payload ->> 'id', '')::uuid;
  v_target_st := NULLIF(upper(btrim(COALESCE(p_payload ->> 'status', ''))), '');

  IF v_target_st IN ('CLOSED_FINAL', 'CLOSED_SUPPLEMENTED') THEN
    RAISE EXCEPTION 'IMPORT_CASE_CLOSE_VIA_RPC: closing status must go through CLOSE_IMPORT_CASE action'
      USING ERRCODE = 'L5409';
  END IF;

  IF v_id IS NULL THEN
    v_is_new := true;
    INSERT INTO ledger.import_cases (
      tenant_id, import_no, supplier_id, customs_broker_supplier_id, incoterms,
      origin_country_code, trade_agreement, transport_doc_kind, transport_doc_no,
      bl_awb_attachment_id, origin_proof_attachment_id, currency_code,
      destination_warehouse_id, fob_total_fx_minor, fob_total_base_agorot, created_by
    )
    VALUES (
      c.tenant_id,
      btrim(p_payload ->> 'import_no'),
      (p_payload ->> 'supplier_id')::uuid,
      NULLIF(p_payload ->> 'customs_broker_supplier_id', '')::uuid,
      upper(btrim(p_payload ->> 'incoterms')),
      upper(btrim(p_payload ->> 'origin_country_code')),
      COALESCE(NULLIF(upper(btrim(COALESCE(p_payload ->> 'trade_agreement', ''))), ''), 'NONE'),
      NULLIF(upper(btrim(COALESCE(p_payload ->> 'transport_doc_kind', ''))), ''),
      NULLIF(btrim(COALESCE(p_payload ->> 'transport_doc_no', '')), ''),
      NULLIF(p_payload ->> 'bl_awb_attachment_id', '')::uuid,
      NULLIF(p_payload ->> 'origin_proof_attachment_id', '')::uuid,
      upper(btrim(p_payload ->> 'currency_code')),
      (p_payload ->> 'destination_warehouse_id')::uuid,
      COALESCE((p_payload ->> 'fob_total_fx_minor')::bigint, 0),
      COALESCE((p_payload ->> 'fob_total_base_agorot')::bigint, 0),
      c.actor_user_id
    )
    RETURNING * INTO v_cur;
    v_id := v_cur.id;

    IF v_target_st IS NOT NULL AND v_target_st <> 'DRAFT' THEN
      IF v_target_st = 'BONDED_STORED' THEN
        SELECT warehouse_kind INTO v_wkind FROM ledger.warehouses
         WHERE tenant_id = c.tenant_id AND id = v_cur.destination_warehouse_id;
        IF v_wkind IS DISTINCT FROM 'BONDED' THEN
          RAISE EXCEPTION 'IMPORT_CASE_NOT_BONDED: BONDED_STORED needs a BONDED destination warehouse'
            USING ERRCODE = 'L5409';
        END IF;
      ELSIF v_target_st NOT IN ('IN_TRANSIT', 'CLEARED_PROVISIONAL', 'CANCELLED') THEN
        RAISE EXCEPTION 'IMPORT_CASE_STATUS_TRANSITION: DRAFT -> % is not allowed', v_target_st
          USING ERRCODE = 'L5409';
      END IF;
      UPDATE ledger.import_cases
         SET status = v_target_st, revision = revision + 1
       WHERE tenant_id = c.tenant_id AND id = v_id
       RETURNING * INTO v_cur;
    END IF;
  ELSE
    SELECT * INTO v_cur FROM ledger.import_cases
     WHERE tenant_id = c.tenant_id AND id = v_id FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'IMPORT_CASE_NOT_FOUND: %', v_id USING ERRCODE = 'P0002';
    END IF;
    IF ledger._r4b_is_closed(v_cur.status) THEN
      RAISE EXCEPTION 'IMPORT_CASE_CLOSED: import case % is % and frozen', v_cur.id, v_cur.status
        USING ERRCODE = 'L5409';
    END IF;

    IF v_target_st IS NOT NULL AND v_target_st <> v_cur.status THEN
      IF NOT (
        (v_cur.status, v_target_st) IN (
          ('DRAFT','IN_TRANSIT'), ('IN_TRANSIT','BONDED_STORED'), ('IN_TRANSIT','CLEARED_PROVISIONAL'),
          ('DRAFT','CLEARED_PROVISIONAL'), ('DRAFT','BONDED_STORED'), ('BONDED_STORED','CLEARED_PROVISIONAL')
        ) OR v_target_st = 'CANCELLED'
      ) THEN
        RAISE EXCEPTION 'IMPORT_CASE_STATUS_TRANSITION: % -> % is not allowed', v_cur.status, v_target_st
          USING ERRCODE = 'L5409';
      END IF;
      IF v_target_st = 'BONDED_STORED' THEN
        SELECT warehouse_kind INTO v_wkind FROM ledger.warehouses
         WHERE tenant_id = c.tenant_id
           AND id = COALESCE(NULLIF(p_payload ->> 'destination_warehouse_id', '')::uuid, v_cur.destination_warehouse_id);
        IF v_wkind IS DISTINCT FROM 'BONDED' THEN
          RAISE EXCEPTION 'IMPORT_CASE_NOT_BONDED: BONDED_STORED needs a BONDED destination warehouse'
            USING ERRCODE = 'L5409';
        END IF;
      END IF;
      IF v_target_st = 'CANCELLED' AND (
           EXISTS (SELECT 1 FROM ledger.customs_declarations d WHERE d.tenant_id = c.tenant_id AND d.import_case_id = v_id AND d.status = 'POSTED')
        OR EXISTS (SELECT 1 FROM ledger.import_cost_allocations a WHERE a.tenant_id = c.tenant_id AND a.import_case_id = v_id)
        OR EXISTS (SELECT 1 FROM ledger.bonded_warehouse_releases r WHERE r.tenant_id = c.tenant_id AND r.import_case_id = v_id AND r.status = 'RELEASED')
      ) THEN
        RAISE EXCEPTION 'IMPORT_CASE_HAS_POSTINGS: import case % has posted declarations, allocations or releases', v_id
          USING ERRCODE = 'L5409';
      END IF;
    END IF;

    UPDATE ledger.import_cases
       SET customs_broker_supplier_id = CASE WHEN p_payload ? 'customs_broker_supplier_id'
                                             THEN NULLIF(p_payload ->> 'customs_broker_supplier_id', '')::uuid
                                             ELSE customs_broker_supplier_id END,
           incoterms                  = COALESCE(NULLIF(upper(btrim(COALESCE(p_payload ->> 'incoterms', ''))), ''), incoterms),
           origin_country_code        = COALESCE(NULLIF(upper(btrim(COALESCE(p_payload ->> 'origin_country_code', ''))), ''), origin_country_code),
           trade_agreement            = COALESCE(NULLIF(upper(btrim(COALESCE(p_payload ->> 'trade_agreement', ''))), ''), trade_agreement),
           transport_doc_kind         = CASE WHEN p_payload ? 'transport_doc_kind'
                                             THEN NULLIF(upper(btrim(COALESCE(p_payload ->> 'transport_doc_kind', ''))), '')
                                             ELSE transport_doc_kind END,
           transport_doc_no           = CASE WHEN p_payload ? 'transport_doc_no'
                                             THEN NULLIF(btrim(COALESCE(p_payload ->> 'transport_doc_no', '')), '')
                                             ELSE transport_doc_no END,
           bl_awb_attachment_id       = CASE WHEN p_payload ? 'bl_awb_attachment_id'
                                             THEN NULLIF(p_payload ->> 'bl_awb_attachment_id', '')::uuid
                                             ELSE bl_awb_attachment_id END,
           origin_proof_attachment_id = CASE WHEN p_payload ? 'origin_proof_attachment_id'
                                             THEN NULLIF(p_payload ->> 'origin_proof_attachment_id', '')::uuid
                                             ELSE origin_proof_attachment_id END,
           destination_warehouse_id   = COALESCE(NULLIF(p_payload ->> 'destination_warehouse_id', '')::uuid, destination_warehouse_id),
           fob_total_fx_minor         = COALESCE((p_payload ->> 'fob_total_fx_minor')::bigint, fob_total_fx_minor),
           fob_total_base_agorot      = COALESCE((p_payload ->> 'fob_total_base_agorot')::bigint, fob_total_base_agorot),
           status                     = COALESCE(v_target_st, status),
           revision                   = revision + 1
     WHERE tenant_id = c.tenant_id AND id = v_id
     RETURNING * INTO v_cur;
  END IF;

  -- Link optional 600 GRN documents
  IF jsonb_typeof(p_payload -> 'grn_document_ids') = 'array' THEN
    FOR v_doc_id IN SELECT (e #>> '{}')::uuid FROM jsonb_array_elements(p_payload -> 'grn_document_ids') e LOOP
      SELECT id, btrim(doc_type) AS doc_type, status INTO v_doc_rec
        FROM ledger.documents
       WHERE tenant_id = c.tenant_id AND id = v_doc_id;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'DOCUMENT_NOT_FOUND: GRN document % not found', v_doc_id USING ERRCODE = 'P0002';
      END IF;
      IF v_doc_rec.doc_type <> '600' THEN
        RAISE EXCEPTION 'IMPORT_GRN_DOC_TYPE_INVALID: document % is type % (expected 600)', v_doc_id, v_doc_rec.doc_type
          USING ERRCODE = 'L5422';
      END IF;
      INSERT INTO ledger.import_case_documents (tenant_id, import_case_id, document_id, link_role, linked_by)
      VALUES (c.tenant_id, v_id, v_doc_id, 'GOODS_RECEIPT', c.actor_user_id)
      ON CONFLICT DO NOTHING;
      IF v_doc_rec.status = 'DRAFT' THEN
        UPDATE ledger.document_lines
           SET import_case_id = v_id
         WHERE tenant_id = c.tenant_id AND document_id = v_doc_id AND import_case_id IS NULL;
      END IF;
      v_linked_cnt := v_linked_cnt + 1;
    END LOOP;
  END IF;

  -- Link arbitrary case documents (PO / GRN / SUPPLIER_INVOICE / BROKER_BILL / FREIGHT_BILL)
  IF jsonb_typeof(p_payload -> 'link_documents') = 'array' THEN
    FOR v_link IN SELECT x FROM jsonb_array_elements(p_payload -> 'link_documents') x LOOP
      v_doc_id    := (v_link ->> 'document_id')::uuid;
      v_link_role := upper(btrim(v_link ->> 'link_role'));
      IF NOT EXISTS (SELECT 1 FROM ledger.documents WHERE tenant_id = c.tenant_id AND id = v_doc_id) THEN
        RAISE EXCEPTION 'DOCUMENT_NOT_FOUND: document % not found', v_doc_id USING ERRCODE = 'P0002';
      END IF;
      INSERT INTO ledger.import_case_documents (tenant_id, import_case_id, document_id, link_role, linked_by)
      VALUES (c.tenant_id, v_id, v_doc_id, v_link_role, c.actor_user_id)
      ON CONFLICT DO NOTHING;
      v_linked_cnt := v_linked_cnt + 1;
    END LOOP;
  END IF;

  PERFORM ledger.append_audit_event(
    c.tenant_id,
    CASE WHEN v_is_new THEN 'IMPORT_CASE_CREATED' ELSE 'IMPORT_CASE_UPDATED' END,
    'import_cases',
    v_id,
    c.actor_user_id,
    NULL,
    c.credential_id,
    jsonb_build_object(
      'import_no', v_cur.import_no,
      'status', v_cur.status,
      'revision', v_cur.revision,
      'linked_documents_added', v_linked_cnt
    )
  );

  RETURN jsonb_build_object(
    'import_case_id', v_cur.id::text,
    'import_no', v_cur.import_no,
    'status', v_cur.status,
    'incoterms', v_cur.incoterms,
    'origin_country_code', v_cur.origin_country_code,
    'currency_code', v_cur.currency_code,
    'destination_warehouse_id', v_cur.destination_warehouse_id::text,
    'fob_total_fx_minor', v_cur.fob_total_fx_minor,
    'fob_total_base_agorot', v_cur.fob_total_base_agorot,
    'revision', v_cur.revision,
    'linked_documents', COALESCE((
      SELECT jsonb_agg(jsonb_build_object('document_id', d.document_id::text, 'link_role', d.link_role) ORDER BY d.linked_at)
        FROM ledger.import_case_documents d
       WHERE d.tenant_id = c.tenant_id AND d.import_case_id = v_id
    ), '[]'::jsonb)
  );
END;
$function$;

ALTER FUNCTION ledger.gw_import_case_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_import_case_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_import_case_upsert(jsonb) TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 2. ledger.gw_import_cost_line_upsert(jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_import_cost_line_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_case_id     UUID;
  v_line_id     UUID;
  v_method      TEXT;
  v_stage       TEXT;
  v_category    TEXT;
  v_fx_ccy      TEXT;
  v_fx_minor    BIGINT;
  v_fx_rate     BIGINT;
  v_ccy_digits  SMALLINT;
  v_amount_ils  BIGINT;
  v_row         ledger.import_case_cost_lines%ROWTYPE;
  v_old         ledger.import_case_cost_lines%ROWTYPE;
BEGIN
  PERFORM ledger.l6_guard('import.manage');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_IMPORT_LANDED_COST');

  v_case_id  := NULLIF(p_payload ->> 'import_case_id', '')::uuid;
  v_line_id  := NULLIF(p_payload ->> 'id', '')::uuid;
  v_category := upper(btrim(COALESCE(p_payload ->> 'cost_category', '')));
  v_stage    := COALESCE(NULLIF(upper(btrim(COALESCE(p_payload ->> 'cost_stage', ''))), ''), 'ESTIMATED_ACCRUAL');
  v_method   := ledger._wp19_normalize_alloc_method(COALESCE(p_payload ->> 'allocation_method', 'BY_FOB_VALUE'));

  IF v_case_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: import_case_id is required' USING ERRCODE = 'L5400';
  END IF;
  IF v_method IS NULL THEN
    RAISE EXCEPTION 'IMPORT_ALLOC_METHOD_UNKNOWN: %', COALESCE(p_payload ->> 'allocation_method', 'NULL')
      USING ERRCODE = 'L5400';
  END IF;

  v_fx_ccy := NULLIF(upper(btrim(COALESCE(p_payload ->> 'fx_currency_code', ''))), '');
  IF v_fx_ccy IS NOT NULL AND v_fx_ccy <> 'ILS' THEN
    v_fx_minor := (p_payload ->> 'fx_amount_minor')::bigint;
    v_fx_rate  := (p_payload ->> 'fx_rate_micros')::bigint;
    IF v_fx_minor IS NULL OR v_fx_minor = 0 OR v_fx_rate IS NULL OR v_fx_rate <= 0 THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: FX cost line requires non-zero fx_amount_minor and positive fx_rate_micros'
        USING ERRCODE = 'L5400';
    END IF;
    SELECT cur.minor_units INTO v_ccy_digits FROM ledger.currencies cur WHERE cur.code = v_fx_ccy;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'CURRENCY_NOT_FOUND: unknown fx_currency_code %', v_fx_ccy USING ERRCODE = 'L5400';
    END IF;
    v_amount_ils := ledger.convert_fx_to_base(v_fx_minor, v_fx_rate, 1, v_ccy_digits, 2::smallint);
    IF v_amount_ils = 0 THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: converted ILS amount rounds to 0 agorot' USING ERRCODE = 'L5400';
    END IF;
  ELSE
    v_fx_ccy     := NULL;
    v_fx_minor   := NULL;
    v_fx_rate    := NULL;
    v_amount_ils := (p_payload ->> 'amount_ex_vat_agorot')::bigint;
    IF v_amount_ils IS NULL OR v_amount_ils = 0 THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: amount_ex_vat_agorot must be non-zero for ILS cost lines'
        USING ERRCODE = 'L5400';
    END IF;
  END IF;

  IF v_line_id IS NULL THEN
    INSERT INTO ledger.import_case_cost_lines (
      tenant_id, import_case_id, cost_category, cost_stage, allocation_method,
      supplier_document_id, supplier_document_line_id, customs_declaration_id,
      amount_ex_vat_agorot, fx_currency_code, fx_amount_minor, fx_rate_micros,
      notes, created_by
    )
    VALUES (
      c.tenant_id,
      v_case_id,
      v_category,
      v_stage,
      v_method,
      NULLIF(p_payload ->> 'supplier_document_id', '')::uuid,
      NULLIF(p_payload ->> 'supplier_document_line_id', '')::uuid,
      NULLIF(p_payload ->> 'customs_declaration_id', '')::uuid,
      v_amount_ils,
      v_fx_ccy,
      v_fx_minor,
      v_fx_rate,
      NULLIF(btrim(COALESCE(p_payload ->> 'notes', '')), ''),
      c.actor_user_id
    )
    RETURNING * INTO v_row;
  ELSE
    SELECT * INTO v_old
      FROM ledger.import_case_cost_lines
     WHERE tenant_id = c.tenant_id AND id = v_line_id FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'IMPORT_COST_LINE_NOT_FOUND: %', v_line_id USING ERRCODE = 'P0002';
    END IF;
    IF v_old.import_case_id <> v_case_id THEN
      RAISE EXCEPTION 'IMPORT_COST_LINE_NOT_IN_CASE: cost line % does not belong to case %', v_line_id, v_case_id
        USING ERRCODE = 'L5409';
    END IF;
    IF v_old.accrual_je_id IS NOT NULL OR v_old.supplementary_approval_token_id IS NOT NULL
       OR EXISTS (SELECT 1 FROM ledger.import_cost_allocations a WHERE a.tenant_id = c.tenant_id AND a.cost_line_id = v_line_id) THEN
      RAISE EXCEPTION 'IMPORT_COST_LINE_POSTED_IMMUTABLE: cost line % is already posted', v_line_id
        USING ERRCODE = 'L5409';
    END IF;

    UPDATE ledger.import_case_cost_lines
       SET cost_category             = COALESCE(NULLIF(v_category, ''), cost_category),
           cost_stage                = v_stage,
           allocation_method         = v_method,
           supplier_document_id      = CASE WHEN p_payload ? 'supplier_document_id'
                                            THEN NULLIF(p_payload ->> 'supplier_document_id', '')::uuid
                                            ELSE supplier_document_id END,
           supplier_document_line_id = CASE WHEN p_payload ? 'supplier_document_line_id'
                                            THEN NULLIF(p_payload ->> 'supplier_document_line_id', '')::uuid
                                            ELSE supplier_document_line_id END,
           customs_declaration_id    = CASE WHEN p_payload ? 'customs_declaration_id'
                                            THEN NULLIF(p_payload ->> 'customs_declaration_id', '')::uuid
                                            ELSE customs_declaration_id END,
           amount_ex_vat_agorot      = v_amount_ils,
           fx_currency_code          = v_fx_ccy,
           fx_amount_minor           = v_fx_minor,
           fx_rate_micros            = v_fx_rate,
           notes                     = CASE WHEN p_payload ? 'notes'
                                            THEN NULLIF(btrim(COALESCE(p_payload ->> 'notes', '')), '')
                                            ELSE notes END
     WHERE tenant_id = c.tenant_id AND id = v_line_id
     RETURNING * INTO v_row;

    -- Explicitly enforce Pack B cost line checks on UPDATE (trigger skips _r4b_cost_line_checks for il_erp_guard UPDATEs)
    PERFORM ledger._r4b_cost_line_checks(v_row, true);
  END IF;

  PERFORM ledger.append_audit_event(
    c.tenant_id,
    'IMPORT_COST_LINE_UPSERTED',
    'import_case_cost_lines',
    v_row.id,
    c.actor_user_id,
    NULL,
    c.credential_id,
    jsonb_build_object(
      'import_case_id', v_row.import_case_id::text,
      'cost_category', v_row.cost_category,
      'cost_stage', v_row.cost_stage,
      'allocation_method', v_row.allocation_method,
      'amount_ex_vat_agorot', v_row.amount_ex_vat_agorot,
      'fx_currency_code', v_row.fx_currency_code,
      'fx_amount_minor', v_row.fx_amount_minor,
      'fx_rate_micros', v_row.fx_rate_micros
    )
  );

  RETURN jsonb_build_object(
    'cost_line_id', v_row.id::text,
    'import_case_id', v_row.import_case_id::text,
    'cost_category', v_row.cost_category,
    'cost_stage', v_row.cost_stage,
    'allocation_method', v_row.allocation_method,
    'amount_ex_vat_agorot', v_row.amount_ex_vat_agorot,
    'fx_currency_code', v_row.fx_currency_code,
    'fx_amount_minor', v_row.fx_amount_minor,
    'fx_rate_micros', v_row.fx_rate_micros,
    'supplier_document_id', v_row.supplier_document_id::text,
    'supplier_document_line_id', v_row.supplier_document_line_id::text,
    'customs_declaration_id', v_row.customs_declaration_id::text,
    'notes', v_row.notes
  );
END;
$function$;

ALTER FUNCTION ledger.gw_import_cost_line_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_import_cost_line_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_import_cost_line_upsert(jsonb) TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 3. ledger.gw_import_allocation_preview(jsonb)  — READ-ONLY (STABLE)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_import_allocation_preview(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_case_id     UUID;
  v_case        ledger.import_cases%ROWTYPE;
  v_stage_filt  TEXT;
  v_override    TEXT;
  v_line_ids    UUID[];
  ln            RECORD;
  v_method      TEXT;
  v_basis_src   TEXT;
  v_line_allocs JSONB;
  v_by_line     JSONB := '[]'::jsonb;
  v_totals      JSONB := '{}'::jsonb;
  v_total_cost  BIGINT := 0;
  v_total_alloc BIGINT := 0;
  v_line_count  INTEGER := 0;
  v_has_posted  BOOLEAN;
  v_items       UUID[];
  v_iw          NUMERIC[];
  v_ipart       BIGINT[];
  v_tl          UUID[];
  v_tp          TEXT[];
  v_tw          NUMERIC[];
  v_lpart       BIGINT[];
  v_tkey        TEXT;
  i             INTEGER;
  j             INTEGER;
  tg            RECORD;
  v_by_target   JSONB := '[]'::jsonb;
  v_alloc_sum   BIGINT;
  v_landed_tot  BIGINT;
  v_unit_micros BIGINT;
BEGIN
  PERFORM ledger.l6_guard('customs.read');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER1_READ', 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST', 'CPA_AUDITOR');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_IMPORT_LANDED_COST');

  v_case_id := NULLIF(p_payload ->> 'import_case_id', '')::uuid;
  IF v_case_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: import_case_id is required' USING ERRCODE = 'L5400';
  END IF;

  SELECT * INTO v_case FROM ledger.import_cases
   WHERE tenant_id = c.tenant_id AND id = v_case_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'IMPORT_CASE_NOT_FOUND: %', v_case_id USING ERRCODE = 'P0002';
  END IF;

  IF NOT EXISTS (SELECT 1 FROM ledger._r4b_case_targets(c.tenant_id, v_case_id)) THEN
    RAISE EXCEPTION 'IMPORT_CASE_NO_STOCK_LAYERS: import case % has no received stock to allocate landed cost', v_case_id
      USING ERRCODE = 'L5409';
  END IF;

  v_stage_filt := NULLIF(upper(btrim(COALESCE(p_payload ->> 'cost_stage', ''))), '');
  IF p_payload ? 'override_allocation_method' AND NULLIF(p_payload ->> 'override_allocation_method', '') IS NOT NULL THEN
    v_override := ledger._wp19_normalize_alloc_method(p_payload ->> 'override_allocation_method');
    IF v_override IS NULL THEN
      RAISE EXCEPTION 'IMPORT_ALLOC_METHOD_UNKNOWN: %', p_payload ->> 'override_allocation_method'
        USING ERRCODE = 'L5400';
    END IF;
  END IF;

  IF jsonb_typeof(p_payload -> 'cost_line_ids') = 'array' THEN
    SELECT array_agg((x #>> '{}')::uuid) INTO v_line_ids
      FROM jsonb_array_elements(p_payload -> 'cost_line_ids') x;
  END IF;

  FOR ln IN
    SELECT cl.*
      FROM ledger.import_case_cost_lines cl
     WHERE cl.tenant_id = c.tenant_id
       AND cl.import_case_id = v_case_id
       AND (v_stage_filt IS NULL OR v_stage_filt = 'ALL' OR cl.cost_stage = v_stage_filt)
       AND (v_line_ids IS NULL OR cl.id = ANY (v_line_ids))
     ORDER BY cl.created_at, cl.id
  LOOP
    v_line_count := v_line_count + 1;
    v_total_cost := v_total_cost + ln.amount_ex_vat_agorot;
    v_method     := COALESCE(v_override, ln.allocation_method);
    v_line_allocs := '[]'::jsonb;
    v_basis_src   := 'PACK_B_ENGINE';

    IF v_method = 'BY_TARIFF_DUTY' THEN
      SELECT EXISTS (
        SELECT 1
          FROM ledger.customs_declaration_lines cdl
          JOIN ledger.customs_declarations cd ON cd.tenant_id = cdl.tenant_id AND cd.id = cdl.customs_declaration_id
         WHERE cdl.tenant_id = c.tenant_id AND cd.import_case_id = v_case_id AND cd.status = 'POSTED'
           AND (ln.customs_declaration_id IS NULL OR cd.id = ln.customs_declaration_id)
           AND (CASE WHEN ln.cost_category = 'PURCHASE_TAX' THEN cdl.purchase_tax_agorot
                     WHEN ln.cost_category = 'CUSTOMS_DUTY' THEN cdl.duty_agorot
                     ELSE cdl.duty_agorot + cdl.purchase_tax_agorot END) > 0
      ) INTO v_has_posted;

      IF v_has_posted THEN
        v_basis_src := 'POSTED_DECLARATION';
        FOR tg IN
          SELECT a.cost_layer_id, a.avg_item_id, a.avg_pool, a.weight, a.share,
                 COALESCE(l.item_id, a.avg_item_id) AS item_id,
                 COALESCE(l.valuation_pool, a.avg_pool) AS pool
            FROM ledger._r4b_allocate_cost_line(c.tenant_id, v_case_id, ln.id, ln.amount_ex_vat_agorot, v_method) a
            LEFT JOIN ledger.inventory_cost_layers l ON l.tenant_id = c.tenant_id AND l.id = a.cost_layer_id
        LOOP
          v_total_alloc := v_total_alloc + tg.share;
          v_tkey := COALESCE(tg.cost_layer_id::text, tg.item_id::text || ':' || tg.pool);
          v_totals := v_totals || jsonb_build_object(v_tkey, COALESCE((v_totals ->> v_tkey)::bigint, 0) + tg.share);
          v_line_allocs := v_line_allocs || jsonb_build_array(jsonb_build_object(
            'cost_layer_id', tg.cost_layer_id::text,
            'item_id', tg.item_id::text,
            'valuation_pool', tg.pool,
            'allocated_agorot', tg.share
          ));
        END LOOP;
      ELSE
        -- Dry-run fallback: allow previewing BY_TARIFF_DUTY against DRAFT declarations before posting
        v_basis_src := 'DRAFT_DECLARATION';
        SELECT array_agg(d.item_id ORDER BY d.item_id), array_agg(d.w ORDER BY d.item_id)
          INTO v_items, v_iw
          FROM (
            SELECT cdl.item_id,
                   sum(CASE WHEN ln.cost_category = 'PURCHASE_TAX' THEN cdl.purchase_tax_agorot
                            WHEN ln.cost_category = 'CUSTOMS_DUTY' THEN cdl.duty_agorot
                            ELSE cdl.duty_agorot + cdl.purchase_tax_agorot END)::numeric AS w
              FROM ledger.customs_declaration_lines cdl
              JOIN ledger.customs_declarations cd ON cd.tenant_id = cdl.tenant_id AND cd.id = cdl.customs_declaration_id
             WHERE cdl.tenant_id = c.tenant_id AND cd.import_case_id = v_case_id AND cd.status IN ('POSTED', 'DRAFT')
               AND (ln.customs_declaration_id IS NULL OR cd.id = ln.customs_declaration_id)
             GROUP BY cdl.item_id
          ) d
         WHERE d.w > 0;
        IF v_items IS NULL THEN
          RAISE EXCEPTION 'IMPORT_ALLOC_TARIFF_BASIS_MISSING: cost line % has no declared duty to weight by', ln.id
            USING ERRCODE = 'L5422';
        END IF;
        v_ipart := ledger._r4b_lr_split(ln.amount_ex_vat_agorot, v_iw);
        FOR i IN 1..array_length(v_items, 1) LOOP
          SELECT array_agg(t.t_layer ORDER BY t.t_layer, t.t_pool),
                 array_agg(t.t_pool ORDER BY t.t_layer, t.t_pool),
                 array_agg(t.t_qty ORDER BY t.t_layer, t.t_pool)
            INTO v_tl, v_tp, v_tw
            FROM ledger._r4b_case_targets(c.tenant_id, v_case_id) t
           WHERE t.t_item = v_items[i];
          IF v_tw IS NULL THEN
            RAISE EXCEPTION 'IMPORT_ALLOC_TARGET_MISSING: declared item % has no received stock in case %', v_items[i], v_case_id
              USING ERRCODE = 'L5422';
          END IF;
          v_lpart := ledger._r4b_lr_split(v_ipart[i], v_tw);
          FOR j IN 1..array_length(v_tw, 1) LOOP
            v_total_alloc := v_total_alloc + v_lpart[j];
            v_tkey := COALESCE(v_tl[j]::text, v_items[i]::text || ':' || v_tp[j]);
            v_totals := v_totals || jsonb_build_object(v_tkey, COALESCE((v_totals ->> v_tkey)::bigint, 0) + v_lpart[j]);
            v_line_allocs := v_line_allocs || jsonb_build_array(jsonb_build_object(
              'cost_layer_id', v_tl[j]::text,
              'item_id', v_items[i]::text,
              'valuation_pool', v_tp[j],
              'allocated_agorot', v_lpart[j]
            ));
          END LOOP;
        END LOOP;
      END IF;
    ELSE
      FOR tg IN
        SELECT a.cost_layer_id, a.avg_item_id, a.avg_pool, a.weight, a.share,
               COALESCE(l.item_id, a.avg_item_id) AS item_id,
               COALESCE(l.valuation_pool, a.avg_pool) AS pool
          FROM ledger._r4b_allocate_cost_line(c.tenant_id, v_case_id, ln.id, ln.amount_ex_vat_agorot, v_method) a
          LEFT JOIN ledger.inventory_cost_layers l ON l.tenant_id = c.tenant_id AND l.id = a.cost_layer_id
      LOOP
        v_total_alloc := v_total_alloc + tg.share;
        v_tkey := COALESCE(tg.cost_layer_id::text, tg.item_id::text || ':' || tg.pool);
        v_totals := v_totals || jsonb_build_object(v_tkey, COALESCE((v_totals ->> v_tkey)::bigint, 0) + tg.share);
        v_line_allocs := v_line_allocs || jsonb_build_array(jsonb_build_object(
          'cost_layer_id', tg.cost_layer_id::text,
          'item_id', tg.item_id::text,
          'valuation_pool', tg.pool,
          'allocated_agorot', tg.share
        ));
      END LOOP;
    END IF;

    v_by_line := v_by_line || jsonb_build_array(jsonb_build_object(
      'cost_line_id', ln.id::text,
      'cost_category', ln.cost_category,
      'cost_stage', ln.cost_stage,
      'allocation_method', v_method,
      'basis_source', v_basis_src,
      'amount_ex_vat_agorot', ln.amount_ex_vat_agorot,
      'allocations', v_line_allocs
    ));
  END LOOP;

  FOR tg IN
    SELECT t.t_layer, t.t_item, t.t_pool, t.t_qty::bigint AS qty_scaled4,
           t.t_value::bigint AS fob_agorot,
           it.internal_sku, it.item_name, it.unit_weight_grams, it.unit_volume_cm3
      FROM ledger._r4b_case_targets(c.tenant_id, v_case_id) t
      JOIN ledger.items it ON it.tenant_id = c.tenant_id AND it.id = t.t_item
     ORDER BY t.t_layer NULLS LAST, t.t_item, t.t_pool
  LOOP
    v_tkey        := COALESCE(tg.t_layer::text, tg.t_item::text || ':' || tg.t_pool);
    v_alloc_sum   := COALESCE((v_totals ->> v_tkey)::bigint, 0);
    v_landed_tot  := tg.fob_agorot + v_alloc_sum;
    v_unit_micros := CASE WHEN tg.qty_scaled4 > 0
                          THEN ledger.round_half_up_div(v_landed_tot::numeric * 1000000::numeric, tg.qty_scaled4::numeric)::bigint
                          ELSE 0 END;
    v_by_target := v_by_target || jsonb_build_array(jsonb_build_object(
      'cost_layer_id', tg.t_layer::text,
      'item_id', tg.t_item::text,
      'internal_sku', tg.internal_sku,
      'item_name', tg.item_name,
      'valuation_pool', tg.t_pool,
      'qty_scaled4', tg.qty_scaled4,
      'unit_weight_grams', tg.unit_weight_grams,
      'unit_volume_cm3', tg.unit_volume_cm3,
      'fob_value_agorot', tg.fob_agorot,
      'allocated_total_agorot', v_alloc_sum,
      'landed_total_agorot', v_landed_tot,
      'landed_unit_cost_micros', v_unit_micros
    ));
  END LOOP;

  RETURN jsonb_build_object(
    'import_case_id', v_case.id::text,
    'import_no', v_case.import_no,
    'read_only', true,
    'override_allocation_method', v_override,
    'cost_line_count', v_line_count,
    'total_cost_agorot', v_total_cost,
    'total_allocated_agorot', v_total_alloc,
    'rounding_diff_agorot', v_total_cost - v_total_alloc,
    'by_cost_line', v_by_line,
    'by_target', v_by_target
  );
END;
$function$;

ALTER FUNCTION ledger.gw_import_allocation_preview(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_import_allocation_preview(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_import_allocation_preview(jsonb) TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- 4. ledger.gw_import_declaration_upsert(jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_import_declaration_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c               ledger.request_context;
  v_case_id       UUID;
  v_decl_id       UUID;
  v_case          ledger.import_cases%ROWTYPE;
  v_decl          ledger.customs_declarations%ROWTYPE;
  v_kind          TEXT;
  v_decl_no       TEXT;
  v_decl_date     DATE;
  v_importer_vat  TEXT;
  v_retain_until  DATE;
  v_settle_mode   TEXT;
  v_broker_id     UUID;
  v_base          BIGINT;
  v_duty          BIGINT;
  v_ptax          BIGINT;
  v_vat           BIGINT;
  v_ln            JSONB;
  v_lno           INTEGER := 0;
  v_line_cnt      INTEGER := 0;
  v_sum_base      BIGINT := 0;
  v_sum_duty      BIGINT := 0;
  v_sum_ptax      BIGINT := 0;
  v_sum_vat       BIGINT := 0;
BEGIN
  PERFORM ledger.l6_guard('import.manage');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_IMPORT_LANDED_COST');

  v_case_id := NULLIF(p_payload ->> 'import_case_id', '')::uuid;
  v_decl_id := NULLIF(p_payload ->> 'id', '')::uuid;
  IF v_case_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: import_case_id is required' USING ERRCODE = 'L5400';
  END IF;

  SELECT * INTO v_case FROM ledger.import_cases
   WHERE tenant_id = c.tenant_id AND id = v_case_id FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'IMPORT_CASE_NOT_FOUND: %', v_case_id USING ERRCODE = 'P0002';
  END IF;
  IF ledger._r4b_is_closed(v_case.status) THEN
    RAISE EXCEPTION 'IMPORT_CASE_CLOSED: import case % is %', v_case.id, v_case.status USING ERRCODE = 'L5409';
  END IF;

  v_kind := CASE upper(btrim(COALESCE(p_payload ->> 'declaration_kind', '')))
              WHEN 'REGULAR'         THEN 'HOME_USE'
              WHEN 'HOME_USE'        THEN 'HOME_USE'
              WHEN 'BOND_ENTRY'      THEN 'BOND_ENTRY'
              WHEN 'EX_BOND_RELEASE' THEN 'EX_BOND_RELEASE'
              ELSE NULL
            END;

  -- Pre-sum lines if provided so header totals default cleanly when omitted
  IF jsonb_typeof(p_payload -> 'lines') = 'array' THEN
    SELECT count(*)::integer,
           COALESCE(sum((x ->> 'customs_value_agorot')::bigint), 0)::bigint,
           COALESCE(sum(COALESCE((x ->> 'duty_agorot')::bigint, 0)), 0)::bigint,
           COALESCE(sum(COALESCE((x ->> 'purchase_tax_agorot')::bigint, 0)), 0)::bigint,
           COALESCE(sum(COALESCE((x ->> 'vat_agorot')::bigint, 0)), 0)::bigint
      INTO v_line_cnt, v_sum_base, v_sum_duty, v_sum_ptax, v_sum_vat
      FROM jsonb_array_elements(p_payload -> 'lines') x;
  END IF;

  v_base := COALESCE((p_payload ->> 'customs_taxable_base_agorot')::bigint, v_sum_base);
  v_duty := COALESCE((p_payload ->> 'duty_agorot')::bigint, v_sum_duty);
  v_ptax := COALESCE((p_payload ->> 'purchase_tax_agorot')::bigint, v_sum_ptax);
  v_vat  := COALESCE((p_payload ->> 'import_vat_agorot')::bigint, v_sum_vat);

  IF v_decl_id IS NULL THEN
    IF v_kind IS NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: declaration_kind must be REGULAR/HOME_USE, BOND_ENTRY, or EX_BOND_RELEASE'
        USING ERRCODE = 'L5400';
    END IF;
    v_decl_no := btrim(COALESCE(p_payload ->> 'declaration_no', ''));
    IF NOT ledger.il_customs_decl_ok(v_decl_no) THEN
      RAISE EXCEPTION 'CUSTOMS_DECL_NO_INVALID: declaration_no % must be a valid 14-digit Sha''ar Olami number', v_decl_no
        USING ERRCODE = 'L5400';
    END IF;
    v_decl_date := (p_payload ->> 'declaration_date')::date;
    IF v_decl_date IS NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: declaration_date is required' USING ERRCODE = 'L5400';
    END IF;

    SELECT t.vat_id INTO v_importer_vat FROM ledger.tenants t WHERE t.id = c.tenant_id;
    v_importer_vat := COALESCE(NULLIF(btrim(COALESCE(p_payload ->> 'importer_vat_id', '')), ''), v_importer_vat);
    v_retain_until := COALESCE(
      NULLIF(p_payload ->> 'retain_until', '')::date,
      (make_date(EXTRACT(YEAR FROM v_decl_date)::int, 12, 31) + INTERVAL '7 years')::date
    );
    v_settle_mode := COALESCE(NULLIF(upper(btrim(COALESCE(p_payload ->> 'settlement_mode', ''))), ''), 'DIRECT_CUSTOMS_PAYABLE');
    v_broker_id   := COALESCE(NULLIF(p_payload ->> 'broker_supplier_id', '')::uuid, v_case.customs_broker_supplier_id);

    INSERT INTO ledger.customs_declarations (
      tenant_id, declaration_no, declaration_kind, importer_vat_id, declaration_date,
      import_case_id, trade_agreement, transport_doc_kind, transport_doc_no,
      bl_awb_attachment_id, origin_proof_attachment_id, bonded_release_id,
      customs_exchange_rate_micros, customs_taxable_base_agorot, duty_agorot,
      purchase_tax_agorot, import_vat_agorot, import_vat_rule_id, input_category,
      settlement_mode, broker_supplier_id, attachment_scan_job_id, retain_until
    )
    VALUES (
      c.tenant_id,
      v_decl_no,
      v_kind,
      v_importer_vat,
      v_decl_date,
      v_case_id,
      COALESCE(NULLIF(upper(btrim(COALESCE(p_payload ->> 'trade_agreement', ''))), ''), v_case.trade_agreement),
      COALESCE(NULLIF(upper(btrim(COALESCE(p_payload ->> 'transport_doc_kind', ''))), ''), v_case.transport_doc_kind, 'BL'),
      COALESCE(NULLIF(btrim(COALESCE(p_payload ->> 'transport_doc_no', '')), ''), v_case.transport_doc_no, 'BL-' || v_case.import_no),
      COALESCE(NULLIF(p_payload ->> 'bl_awb_attachment_id', '')::uuid, v_case.bl_awb_attachment_id, gen_random_uuid()),
      COALESCE(NULLIF(p_payload ->> 'origin_proof_attachment_id', '')::uuid, v_case.origin_proof_attachment_id),
      NULLIF(p_payload ->> 'bonded_release_id', '')::uuid,
      (p_payload ->> 'customs_exchange_rate_micros')::bigint,
      v_base,
      v_duty,
      v_ptax,
      v_vat,
      NULLIF(p_payload ->> 'import_vat_rule_id', '')::uuid,
      COALESCE(NULLIF(upper(btrim(COALESCE(p_payload ->> 'input_category', ''))), ''), 'OTHER'),
      v_settle_mode,
      CASE WHEN v_settle_mode = 'CUSTOMS_BROKER_AP' THEN v_broker_id ELSE NULLIF(p_payload ->> 'broker_supplier_id', '')::uuid END,
      COALESCE(NULLIF(p_payload ->> 'attachment_scan_job_id', '')::uuid, gen_random_uuid()),
      v_retain_until
    )
    RETURNING * INTO v_decl;
    v_decl_id := v_decl.id;
  ELSE
    SELECT * INTO v_decl FROM ledger.customs_declarations
     WHERE tenant_id = c.tenant_id AND id = v_decl_id FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'CUSTOMS_DECL_NOT_FOUND: %', v_decl_id USING ERRCODE = 'P0002';
    END IF;
    IF v_decl.import_case_id <> v_case_id THEN
      RAISE EXCEPTION 'CUSTOMS_DECL_OTHER_CASE: declaration % belongs to another case', v_decl_id USING ERRCODE = 'L5409';
    END IF;
    IF v_decl.status <> 'DRAFT' THEN
      RAISE EXCEPTION 'CUSTOMS_DECL_POSTED_IMMUTABLE: declaration % is %', v_decl_id, v_decl.status USING ERRCODE = 'L5409';
    END IF;

    UPDATE ledger.customs_declarations
       SET declaration_date             = COALESCE(NULLIF(p_payload ->> 'declaration_date', '')::date, declaration_date),
           customs_exchange_rate_micros = COALESCE((p_payload ->> 'customs_exchange_rate_micros')::bigint, customs_exchange_rate_micros),
           customs_taxable_base_agorot  = CASE WHEN p_payload ? 'customs_taxable_base_agorot' OR jsonb_typeof(p_payload -> 'lines') = 'array'
                                               THEN v_base ELSE customs_taxable_base_agorot END,
           duty_agorot                  = CASE WHEN p_payload ? 'duty_agorot' OR jsonb_typeof(p_payload -> 'lines') = 'array'
                                               THEN v_duty ELSE duty_agorot END,
           purchase_tax_agorot          = CASE WHEN p_payload ? 'purchase_tax_agorot' OR jsonb_typeof(p_payload -> 'lines') = 'array'
                                               THEN v_ptax ELSE purchase_tax_agorot END,
           import_vat_agorot            = CASE WHEN p_payload ? 'import_vat_agorot' OR jsonb_typeof(p_payload -> 'lines') = 'array'
                                               THEN v_vat ELSE import_vat_agorot END,
           import_vat_rule_id           = CASE WHEN p_payload ? 'import_vat_rule_id'
                                               THEN NULLIF(p_payload ->> 'import_vat_rule_id', '')::uuid
                                               ELSE import_vat_rule_id END,
           input_category               = COALESCE(NULLIF(upper(btrim(COALESCE(p_payload ->> 'input_category', ''))), ''), input_category),
           revision                     = revision + 1
     WHERE tenant_id = c.tenant_id AND id = v_decl_id
     RETURNING * INTO v_decl;
  END IF;

  IF jsonb_typeof(p_payload -> 'lines') = 'array' THEN
    DELETE FROM ledger.customs_declaration_lines
     WHERE tenant_id = c.tenant_id AND customs_declaration_id = v_decl_id;
    v_lno := 0;
    FOR v_ln IN SELECT x FROM jsonb_array_elements(p_payload -> 'lines') x LOOP
      v_lno := COALESCE((v_ln ->> 'line_no')::integer, v_lno + 1);
      INSERT INTO ledger.customs_declaration_lines (
        tenant_id, customs_declaration_id, line_no, item_id, hs_code,
        customs_value_agorot, duty_agorot, purchase_tax_agorot, vat_agorot
      )
      VALUES (
        c.tenant_id,
        v_decl_id,
        v_lno,
        (v_ln ->> 'item_id')::uuid,
        btrim(v_ln ->> 'hs_code'),
        (v_ln ->> 'customs_value_agorot')::bigint,
        COALESCE((v_ln ->> 'duty_agorot')::bigint, 0),
        COALESCE((v_ln ->> 'purchase_tax_agorot')::bigint, 0),
        COALESCE((v_ln ->> 'vat_agorot')::bigint, 0)
      );
    END LOOP;
  END IF;

  SELECT count(*)::integer INTO v_line_cnt
    FROM ledger.customs_declaration_lines
   WHERE tenant_id = c.tenant_id AND customs_declaration_id = v_decl_id;

  PERFORM ledger.append_audit_event(
    c.tenant_id,
    'IMPORT_DECLARATION_UPSERTED',
    'customs_declarations',
    v_decl_id,
    c.actor_user_id,
    NULL,
    c.credential_id,
    jsonb_build_object(
      'import_case_id', v_case_id::text,
      'declaration_no', v_decl.declaration_no,
      'declaration_no_9', v_decl.declaration_no_9,
      'declaration_kind', v_decl.declaration_kind,
      'import_vat_agorot', v_decl.import_vat_agorot,
      'line_count', v_line_cnt
    )
  );

  RETURN jsonb_build_object(
    'declaration_id', v_decl.id::text,
    'import_case_id', v_decl.import_case_id::text,
    'declaration_no', v_decl.declaration_no,
    'declaration_no_9', v_decl.declaration_no_9,
    'declaration_kind', v_decl.declaration_kind,
    'declaration_date', v_decl.declaration_date,
    'bonded_release_id', v_decl.bonded_release_id::text,
    'customs_taxable_base_agorot', v_decl.customs_taxable_base_agorot,
    'duty_agorot', v_decl.duty_agorot,
    'purchase_tax_agorot', v_decl.purchase_tax_agorot,
    'import_vat_agorot', v_decl.import_vat_agorot,
    'status', v_decl.status,
    'line_count', v_line_cnt
  );
END;
$function$;

ALTER FUNCTION ledger.gw_import_declaration_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_import_declaration_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_import_declaration_upsert(jsonb) TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 5. ledger.gw_bonded_release_upsert(jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_bonded_release_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c          ledger.request_context;
  v_case_id  UUID;
  v_rel_id   UUID;
  v_case     ledger.import_cases%ROWTYPE;
  v_rel      ledger.bonded_warehouse_releases%ROWTYPE;
  v_settle   TEXT;
  v_broker   UUID;
  v_ln       JSONB;
  v_lno      INTEGER := 0;
  v_layer_id UUID;
  v_item_id  UUID;
  v_line_cnt INTEGER := 0;
BEGIN
  PERFORM ledger.l6_guard('import.manage');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_IMPORT_LANDED_COST');

  v_case_id := NULLIF(p_payload ->> 'import_case_id', '')::uuid;
  v_rel_id  := NULLIF(p_payload ->> 'id', '')::uuid;
  IF v_case_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: import_case_id is required' USING ERRCODE = 'L5400';
  END IF;

  SELECT * INTO v_case FROM ledger.import_cases
   WHERE tenant_id = c.tenant_id AND id = v_case_id FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'IMPORT_CASE_NOT_FOUND: %', v_case_id USING ERRCODE = 'P0002';
  END IF;
  IF ledger._r4b_is_closed(v_case.status) THEN
    RAISE EXCEPTION 'IMPORT_CASE_CLOSED: import case % is %', v_case.id, v_case.status USING ERRCODE = 'L5409';
  END IF;

  v_settle := COALESCE(NULLIF(upper(btrim(COALESCE(p_payload ->> 'duty_settlement_mode', ''))), ''), 'DIRECT_CUSTOMS_PAYABLE');
  v_broker := COALESCE(NULLIF(p_payload ->> 'broker_supplier_id', '')::uuid, v_case.customs_broker_supplier_id);

  IF v_rel_id IS NULL THEN
    INSERT INTO ledger.bonded_warehouse_releases (
      tenant_id, import_case_id, release_no, release_date,
      from_warehouse_id, to_warehouse_id, duty_settlement_mode, broker_supplier_id,
      duty_paid_agorot, purchase_tax_paid_agorot, other_release_costs_agorot
    )
    VALUES (
      c.tenant_id,
      v_case_id,
      btrim(p_payload ->> 'release_no'),
      (p_payload ->> 'release_date')::date,
      COALESCE(NULLIF(p_payload ->> 'from_warehouse_id', '')::uuid, v_case.destination_warehouse_id),
      (p_payload ->> 'to_warehouse_id')::uuid,
      v_settle,
      CASE WHEN v_settle = 'CUSTOMS_BROKER_AP' THEN v_broker ELSE NULLIF(p_payload ->> 'broker_supplier_id', '')::uuid END,
      COALESCE((p_payload ->> 'duty_paid_agorot')::bigint, 0),
      COALESCE((p_payload ->> 'purchase_tax_paid_agorot')::bigint, 0),
      COALESCE((p_payload ->> 'other_release_costs_agorot')::bigint, 0)
    )
    RETURNING * INTO v_rel;
    v_rel_id := v_rel.id;
  ELSE
    SELECT * INTO v_rel FROM ledger.bonded_warehouse_releases
     WHERE tenant_id = c.tenant_id AND id = v_rel_id FOR UPDATE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'IMPORT_RELEASE_NOT_FOUND: %', v_rel_id USING ERRCODE = 'P0002';
    END IF;
    IF v_rel.import_case_id <> v_case_id THEN
      RAISE EXCEPTION 'IMPORT_RELEASE_OTHER_CASE: release % belongs to another case', v_rel_id USING ERRCODE = 'L5409';
    END IF;
    IF v_rel.status <> 'DRAFT' THEN
      RAISE EXCEPTION 'IMPORT_RELEASE_IMMUTABLE: release % is %', v_rel_id, v_rel.status USING ERRCODE = 'L5409';
    END IF;

    UPDATE ledger.bonded_warehouse_releases
       SET release_date               = COALESCE(NULLIF(p_payload ->> 'release_date', '')::date, release_date),
           from_warehouse_id          = COALESCE(NULLIF(p_payload ->> 'from_warehouse_id', '')::uuid, from_warehouse_id),
           to_warehouse_id            = COALESCE(NULLIF(p_payload ->> 'to_warehouse_id', '')::uuid, to_warehouse_id),
           duty_paid_agorot           = COALESCE((p_payload ->> 'duty_paid_agorot')::bigint, duty_paid_agorot),
           purchase_tax_paid_agorot   = COALESCE((p_payload ->> 'purchase_tax_paid_agorot')::bigint, purchase_tax_paid_agorot),
           other_release_costs_agorot = COALESCE((p_payload ->> 'other_release_costs_agorot')::bigint, other_release_costs_agorot),
           revision                   = revision + 1
     WHERE tenant_id = c.tenant_id AND id = v_rel_id
     RETURNING * INTO v_rel;
  END IF;

  IF jsonb_typeof(p_payload -> 'lines') = 'array' THEN
    DELETE FROM ledger.bonded_warehouse_release_lines
     WHERE tenant_id = c.tenant_id AND bonded_release_id = v_rel_id;
    v_lno := 0;
    FOR v_ln IN SELECT x FROM jsonb_array_elements(p_payload -> 'lines') x LOOP
      v_lno      := COALESCE((v_ln ->> 'line_no')::integer, v_lno + 1);
      v_item_id  := (v_ln ->> 'item_id')::uuid;
      v_layer_id := NULLIF(v_ln ->> 'source_cost_layer_id', '')::uuid;

      IF v_layer_id IS NULL THEN
        SELECT l.id INTO v_layer_id
          FROM ledger.inventory_cost_layers l
         WHERE l.tenant_id = c.tenant_id AND l.import_case_id = v_case_id
           AND l.item_id = v_item_id AND l.valuation_pool = 'BONDED'
           AND l.remaining_qty_scaled4 > 0
         ORDER BY l.layer_date, l.layer_seq, l.id
         LIMIT 1;
      END IF;

      INSERT INTO ledger.bonded_warehouse_release_lines (
        tenant_id, bonded_release_id, import_case_id, line_no, item_id, lot_id,
        source_cost_layer_id, released_qty_scaled4,
        allocated_duty_agorot, allocated_purchase_tax_agorot, allocated_other_release_costs_agorot
      )
      VALUES (
        c.tenant_id,
        v_rel_id,
        v_case_id,
        v_lno::smallint,
        v_item_id,
        NULLIF(v_ln ->> 'lot_id', '')::uuid,
        v_layer_id,
        (v_ln ->> 'released_qty_scaled4')::bigint,
        COALESCE((v_ln ->> 'allocated_duty_agorot')::bigint, 0),
        COALESCE((v_ln ->> 'allocated_purchase_tax_agorot')::bigint, 0),
        COALESCE((v_ln ->> 'allocated_other_release_costs_agorot')::bigint, 0)
      );
    END LOOP;
  END IF;

  SELECT count(*)::integer INTO v_line_cnt
    FROM ledger.bonded_warehouse_release_lines
   WHERE tenant_id = c.tenant_id AND bonded_release_id = v_rel_id;

  PERFORM ledger.append_audit_event(
    c.tenant_id,
    'BONDED_RELEASE_UPSERTED',
    'bonded_warehouse_releases',
    v_rel_id,
    c.actor_user_id,
    NULL,
    c.credential_id,
    jsonb_build_object(
      'import_case_id', v_case_id::text,
      'release_no', v_rel.release_no,
      'duty_paid_agorot', v_rel.duty_paid_agorot,
      'purchase_tax_paid_agorot', v_rel.purchase_tax_paid_agorot,
      'line_count', v_line_cnt
    )
  );

  RETURN jsonb_build_object(
    'bonded_release_id', v_rel.id::text,
    'import_case_id', v_rel.import_case_id::text,
    'release_no', v_rel.release_no,
    'release_date', v_rel.release_date,
    'from_warehouse_id', v_rel.from_warehouse_id::text,
    'to_warehouse_id', v_rel.to_warehouse_id::text,
    'duty_paid_agorot', v_rel.duty_paid_agorot,
    'purchase_tax_paid_agorot', v_rel.purchase_tax_paid_agorot,
    'other_release_costs_agorot', v_rel.other_release_costs_agorot,
    'status', v_rel.status,
    'line_count', v_line_cnt
  );
END;
$function$;

ALTER FUNCTION ledger.gw_bonded_release_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_bonded_release_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_bonded_release_upsert(jsonb) TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 6. ledger.gw_import_action_preview(jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_import_action_preview(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_action      TEXT;
  v_case_id     UUID;
  v_target_id   UUID;
  v_posting_dt  DATE;
  v_ack_bonded  BOOLEAN;
  v_case        ledger.import_cases%ROWTYPE;
  v_rel         ledger.bonded_warehouse_releases%ROWTYPE;
  v_decl        ledger.customs_declarations%ROWTYPE;
  v_cl          ledger.import_case_cost_lines%ROWTYPE;
  v_bqty        BIGINT;
  v_bval        BIGINT;
  v_amt         BIGINT;
  v_cnt         INTEGER;
  v_pl          JSONB;
  v_info        JSONB;
BEGIN
  v_action  := ledger._wp19_normalize_action(p_payload ->> 'action_type');
  v_case_id := NULLIF(p_payload ->> 'import_case_id', '')::uuid;

  IF v_action IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: unsupported action_type %', COALESCE(p_payload ->> 'action_type', 'NULL')
      USING ERRCODE = 'L5400';
  END IF;
  IF v_case_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: import_case_id is required' USING ERRCODE = 'L5400';
  END IF;

  IF v_action = 'POST_IMPORT_VAT' THEN
    PERFORM ledger.l6_guard('customs.post_declaration');
  ELSIF v_action = 'RELEASE_BONDED_WAREHOUSE' THEN
    PERFORM ledger.l6_guard('customs.release_bonded');
  ELSE
    PERFORM ledger.l6_guard('import.post_landed_cost');
  END IF;

  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_IMPORT_LANDED_COST');

  SELECT * INTO v_case FROM ledger.import_cases WHERE tenant_id = c.tenant_id AND id = v_case_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'IMPORT_CASE_NOT_FOUND: %', v_case_id USING ERRCODE = 'P0002';
  END IF;

  v_posting_dt := COALESCE(
    NULLIF(p_payload ->> 'posting_date', '')::date,
    (now() AT TIME ZONE 'Asia/Jerusalem')::date
  );

  IF v_action = 'POST_IMPORT_VAT' THEN
    v_target_id := NULLIF(COALESCE(p_payload ->> 'declaration_id', p_payload ->> 'target_id'), '')::uuid;
    IF v_target_id IS NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: declaration_id is required for POST_IMPORT_VAT' USING ERRCODE = 'L5400';
    END IF;
    SELECT * INTO v_decl FROM ledger.customs_declarations
     WHERE tenant_id = c.tenant_id AND id = v_target_id;
    IF NOT FOUND OR v_decl.import_case_id <> v_case_id THEN
      RAISE EXCEPTION 'NOT_FOUND: customs declaration % in case %', v_target_id, v_case_id USING ERRCODE = 'P0002';
    END IF;
    RETURN ledger.import_vat_approval_preview(v_target_id, NULLIF(p_payload ->> 'posting_date', '')::date);

  ELSIF v_action = 'POST_ESTIMATED_LANDED_COST' THEN
    IF ledger._r4b_is_closed(v_case.status) THEN
      RAISE EXCEPTION 'IMPORT_CASE_CLOSED: import case % is %', v_case.id, v_case.status USING ERRCODE = 'L5409';
    END IF;
    SELECT count(*)::integer, COALESCE(sum(amount_ex_vat_agorot), 0)::bigint
      INTO v_cnt, v_amt
      FROM ledger.import_case_cost_lines
     WHERE tenant_id = c.tenant_id AND import_case_id = v_case_id
       AND cost_stage = 'ESTIMATED_ACCRUAL' AND accrual_je_id IS NULL;
    IF v_cnt = 0 THEN
      RAISE EXCEPTION 'IMPORT_NO_ESTIMATES_TO_POST: case % has no unposted estimates', v_case_id USING ERRCODE = 'L5409';
    END IF;
    v_pl := ledger._posting_approval_payload(
      c.tenant_id, v_action, v_case_id, jsonb_build_object('posting_date', v_posting_dt)
    );
    RETURN ledger._posting_approval_preview_open(
      v_action, v_case_id, v_pl, abs(v_amt),
      jsonb_build_object('import_no', v_case.import_no, 'posting_date', v_posting_dt,
                         'line_count', v_cnt, 'total_estimated_agorot', v_amt)
    );

  ELSIF v_action = 'RELEASE_BONDED_WAREHOUSE' THEN
    v_target_id := NULLIF(COALESCE(p_payload ->> 'bonded_release_id', p_payload ->> 'target_id'), '')::uuid;
    IF v_target_id IS NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: bonded_release_id is required for RELEASE_BONDED_WAREHOUSE' USING ERRCODE = 'L5400';
    END IF;
    SELECT * INTO v_rel FROM ledger.bonded_warehouse_releases
     WHERE tenant_id = c.tenant_id AND id = v_target_id;
    IF NOT FOUND OR v_rel.import_case_id <> v_case_id THEN
      RAISE EXCEPTION 'IMPORT_RELEASE_NOT_FOUND: %', v_target_id USING ERRCODE = 'P0002';
    END IF;
    IF v_rel.status <> 'DRAFT' THEN
      RAISE EXCEPTION 'IMPORT_RELEASE_NOT_DRAFT: release % is %', v_rel.release_no, v_rel.status USING ERRCODE = 'L5409';
    END IF;
    IF ledger._r4b_is_closed(v_case.status) THEN
      RAISE EXCEPTION 'IMPORT_CASE_CLOSED: import case % is %', v_case.id, v_case.status USING ERRCODE = 'L5409';
    END IF;
    IF NOT EXISTS (
      SELECT 1 FROM ledger.customs_declarations d
       WHERE d.tenant_id = c.tenant_id AND d.bonded_release_id = v_rel.id AND d.status <> 'CANCELLED'
    ) THEN
      RAISE EXCEPTION 'IMPORT_RELEASE_DECL_MISSING: release % has no EX_BOND_RELEASE declaration', v_rel.id
        USING ERRCODE = 'L5409';
    END IF;
    SELECT count(*)::integer INTO v_cnt FROM ledger.bonded_warehouse_release_lines
     WHERE tenant_id = c.tenant_id AND bonded_release_id = v_rel.id;
    IF v_cnt = 0 THEN
      RAISE EXCEPTION 'IMPORT_RELEASE_NO_LINES: release % has no lines', v_rel.id USING ERRCODE = 'L5422';
    END IF;
    v_amt := v_rel.duty_paid_agorot + v_rel.purchase_tax_paid_agorot + v_rel.other_release_costs_agorot;
    v_pl  := ledger._posting_approval_payload(c.tenant_id, v_action, v_rel.id, NULL);
    RETURN ledger._posting_approval_preview_open(
      v_action, v_rel.id, v_pl, v_amt,
      jsonb_build_object('import_no', v_case.import_no, 'release_no', v_rel.release_no,
                         'release_date', v_rel.release_date, 'line_count', v_cnt,
                         'total_release_costs_agorot', v_amt)
    );

  ELSIF v_action = 'CLOSE_IMPORT_CASE' THEN
    IF ledger._r4b_is_closed(v_case.status) THEN
      RAISE EXCEPTION 'IMPORT_CASE_CLOSED: import case % is already %', v_case.id, v_case.status USING ERRCODE = 'L5409';
    END IF;
    IF v_case.status NOT IN ('CLEARED_PROVISIONAL', 'BONDED_STORED') THEN
      RAISE EXCEPTION 'IMPORT_CASE_NOT_CLOSABLE: case % is %', v_case.id, v_case.status USING ERRCODE = 'L5409';
    END IF;
    IF EXISTS (SELECT 1 FROM ledger.customs_declarations WHERE tenant_id = c.tenant_id AND import_case_id = v_case_id AND status = 'DRAFT') THEN
      RAISE EXCEPTION 'IMPORT_CASE_DECL_DRAFT: case % has unposted customs declarations', v_case_id USING ERRCODE = 'L5409';
    END IF;
    IF EXISTS (SELECT 1 FROM ledger.bonded_warehouse_releases WHERE tenant_id = c.tenant_id AND import_case_id = v_case_id AND status = 'DRAFT') THEN
      RAISE EXCEPTION 'IMPORT_CASE_RELEASE_DRAFT: case % has unreleased bonded releases', v_case_id USING ERRCODE = 'L5409';
    END IF;
    IF EXISTS (SELECT 1 FROM ledger.import_case_cost_lines WHERE tenant_id = c.tenant_id AND import_case_id = v_case_id
                  AND cost_stage = 'ESTIMATED_ACCRUAL' AND accrual_je_id IS NULL) THEN
      RAISE EXCEPTION 'IMPORT_CASE_ESTIMATES_UNPOSTED: post the estimates of case % first', v_case_id USING ERRCODE = 'L5409';
    END IF;

    v_ack_bonded := COALESCE((p_payload ->> 'acknowledge_remaining_bonded')::boolean, false);
    SELECT b.remaining_qty_scaled4, b.remaining_value_agorot
      INTO v_bqty, v_bval
      FROM ledger._wp19_case_bonded_remaining(c.tenant_id, v_case_id) b;
    IF v_bqty > 0 AND NOT v_ack_bonded THEN
      RAISE EXCEPTION 'IMPORT_CASE_BONDED_STOCK_REMAINING: import case % still has % scaled4 units (% agorot) in BONDED pool; release bonded stock or pass acknowledge_remaining_bonded=true',
        v_case.import_no, v_bqty, v_bval USING ERRCODE = 'L5409';
    END IF;

    SELECT COALESCE(sum(abs(amount_ex_vat_agorot)), 0)::bigint INTO v_amt
      FROM ledger.import_case_cost_lines
     WHERE tenant_id = c.tenant_id AND import_case_id = v_case_id
       AND cost_stage IN ('ESTIMATED_ACCRUAL', 'ACTUAL_INVOICED');

    v_pl := ledger._posting_approval_payload(
      c.tenant_id, v_action, v_case_id,
      jsonb_build_object('posting_date', v_posting_dt, 'acknowledge_remaining_bonded', v_ack_bonded)
    );
    v_info := jsonb_build_object(
      'import_no', v_case.import_no,
      'posting_date', v_posting_dt,
      'bonded_remaining_qty_scaled4', v_bqty,
      'bonded_remaining_value_agorot', v_bval,
      'acknowledge_remaining_bonded', v_ack_bonded
    );
    IF v_bqty > 0 THEN
      v_info := v_info || jsonb_build_object('warning', 'BONDED_STOCK_REMAINING_ACKNOWLEDGED');
    END IF;
    RETURN ledger._posting_approval_preview_open(v_action, v_case_id, v_pl, v_amt, v_info);

  ELSIF v_action = 'POST_SUPPLEMENTARY_IMPORT_COST' THEN
    v_target_id := NULLIF(COALESCE(p_payload ->> 'cost_line_id', p_payload ->> 'target_id'), '')::uuid;
    IF v_target_id IS NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: cost_line_id is required for POST_SUPPLEMENTARY_IMPORT_COST' USING ERRCODE = 'L5400';
    END IF;
    SELECT * INTO v_cl FROM ledger.import_case_cost_lines
     WHERE tenant_id = c.tenant_id AND id = v_target_id;
    IF NOT FOUND OR v_cl.import_case_id <> v_case_id THEN
      RAISE EXCEPTION 'IMPORT_COST_LINE_NOT_FOUND: %', v_target_id USING ERRCODE = 'P0002';
    END IF;
    IF v_case.status NOT IN ('CLOSED_FINAL', 'CLOSED_SUPPLEMENTED') THEN
      RAISE EXCEPTION 'IMPORT_COST_SUPPLEMENTARY_NEEDS_CLOSED_CASE: case % is %', v_case.id, v_case.status USING ERRCODE = 'L5409';
    END IF;
    IF v_cl.cost_stage <> 'SUPPLEMENTARY_ACTUAL' THEN
      RAISE EXCEPTION 'IMPORT_COST_NOT_SUPPLEMENTARY: cost line % is %', v_cl.id, v_cl.cost_stage USING ERRCODE = 'L5409';
    END IF;
    IF v_cl.accrual_je_id IS NOT NULL THEN
      RAISE EXCEPTION 'IMPORT_COST_LINE_ALREADY_POSTED: cost line % is already posted', v_cl.id USING ERRCODE = 'L5409';
    END IF;
    v_pl := ledger._posting_approval_payload(
      c.tenant_id, v_action, v_cl.id, jsonb_build_object('posting_date', v_posting_dt)
    );
    RETURN ledger._posting_approval_preview_open(
      v_action, v_cl.id, v_pl, abs(v_cl.amount_ex_vat_agorot),
      jsonb_build_object('import_no', v_case.import_no, 'cost_line_id', v_cl.id::text,
                         'posting_date', v_posting_dt, 'amount_ex_vat_agorot', v_cl.amount_ex_vat_agorot)
    );
  END IF;

  RAISE EXCEPTION 'POSTING_APPROVAL_ACTION_UNKNOWN: %', v_action USING ERRCODE = 'L5422';
END;
$function$;

ALTER FUNCTION ledger.gw_import_action_preview(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_import_action_preview(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_import_action_preview(jsonb) TO il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 7. ledger.gw_import_action_post(jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_import_action_post(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_action      TEXT;
  v_case_id     UUID;
  v_tok_id      UUID;
  v_target_id   UUID;
  v_posting_dt  DATE;
  v_ack_bonded  BOOLEAN;
  v_bqty        BIGINT;
  v_bval        BIGINT;
  v_je_id       UUID;
  v_status      TEXT;
BEGIN
  v_action  := ledger._wp19_normalize_action(p_payload ->> 'action_type');
  v_case_id := NULLIF(p_payload ->> 'import_case_id', '')::uuid;
  v_tok_id  := NULLIF(p_payload ->> 'approval_token_id', '')::uuid;

  IF v_action IS NULL OR v_case_id IS NULL OR v_tok_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: action_type, import_case_id, and approval_token_id are required'
      USING ERRCODE = 'L5400';
  END IF;

  IF v_action = 'POST_IMPORT_VAT' THEN
    PERFORM ledger.l6_guard('customs.post_declaration');
  ELSIF v_action = 'RELEASE_BONDED_WAREHOUSE' THEN
    PERFORM ledger.l6_guard('customs.release_bonded');
  ELSE
    PERFORM ledger.l6_guard('import.post_landed_cost');
  END IF;

  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_IMPORT_LANDED_COST');

  v_posting_dt := COALESCE(
    NULLIF(p_payload ->> 'posting_date', '')::date,
    (now() AT TIME ZONE 'Asia/Jerusalem')::date
  );

  IF v_action = 'POST_IMPORT_VAT' THEN
    v_target_id := NULLIF(COALESCE(p_payload ->> 'declaration_id', p_payload ->> 'target_id'), '')::uuid;
    IF v_target_id IS NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: declaration_id is required for POST_IMPORT_VAT' USING ERRCODE = 'L5400';
    END IF;
    v_je_id := ledger.post_import_vat_declaration(
      c.tenant_id, v_target_id, v_tok_id, NULLIF(p_payload ->> 'posting_date', '')::date
    );
    SELECT status INTO v_status FROM ledger.customs_declarations
     WHERE tenant_id = c.tenant_id AND id = v_target_id;

  ELSIF v_action = 'POST_ESTIMATED_LANDED_COST' THEN
    v_target_id := v_case_id;
    PERFORM ledger._posting_token_payload_assert(
      c.tenant_id, v_tok_id, v_action, v_target_id,
      ledger._posting_approval_payload(c.tenant_id, v_action, v_target_id, jsonb_build_object('posting_date', v_posting_dt))
    );
    v_je_id := ledger.post_estimated_landed_cost(c.tenant_id, v_case_id, v_tok_id, v_posting_dt);
    SELECT status INTO v_status FROM ledger.import_cases WHERE tenant_id = c.tenant_id AND id = v_case_id;

  ELSIF v_action = 'RELEASE_BONDED_WAREHOUSE' THEN
    v_target_id := NULLIF(COALESCE(p_payload ->> 'bonded_release_id', p_payload ->> 'target_id'), '')::uuid;
    IF v_target_id IS NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: bonded_release_id is required for RELEASE_BONDED_WAREHOUSE' USING ERRCODE = 'L5400';
    END IF;
    PERFORM ledger._posting_token_payload_assert(
      c.tenant_id, v_tok_id, v_action, v_target_id,
      ledger._posting_approval_payload(c.tenant_id, v_action, v_target_id, NULL)
    );
    v_je_id := ledger.release_from_bonded_warehouse(c.tenant_id, v_target_id, v_tok_id);
    SELECT status INTO v_status FROM ledger.bonded_warehouse_releases
     WHERE tenant_id = c.tenant_id AND id = v_target_id;

  ELSIF v_action = 'CLOSE_IMPORT_CASE' THEN
    v_target_id  := v_case_id;
    v_ack_bonded := COALESCE((p_payload ->> 'acknowledge_remaining_bonded')::boolean, false);
    SELECT b.remaining_qty_scaled4, b.remaining_value_agorot
      INTO v_bqty, v_bval
      FROM ledger._wp19_case_bonded_remaining(c.tenant_id, v_case_id) b;
    IF v_bqty > 0 AND NOT v_ack_bonded THEN
      RAISE EXCEPTION 'IMPORT_CASE_BONDED_STOCK_REMAINING: import case % still has % scaled4 units (% agorot) in BONDED pool; pass acknowledge_remaining_bonded=true to close',
        v_case_id, v_bqty, v_bval USING ERRCODE = 'L5409';
    END IF;
    PERFORM ledger._posting_token_payload_assert(
      c.tenant_id, v_tok_id, v_action, v_target_id,
      ledger._posting_approval_payload(
        c.tenant_id, v_action, v_target_id,
        jsonb_build_object('posting_date', v_posting_dt, 'acknowledge_remaining_bonded', v_ack_bonded)
      )
    );
    v_je_id := ledger.close_import_case_landed_cost(c.tenant_id, v_case_id, v_tok_id, v_posting_dt);
    SELECT status INTO v_status FROM ledger.import_cases WHERE tenant_id = c.tenant_id AND id = v_case_id;

  ELSIF v_action = 'POST_SUPPLEMENTARY_IMPORT_COST' THEN
    v_target_id := NULLIF(COALESCE(p_payload ->> 'cost_line_id', p_payload ->> 'target_id'), '')::uuid;
    IF v_target_id IS NULL THEN
      RAISE EXCEPTION 'VALIDATION_FAILED: cost_line_id is required for POST_SUPPLEMENTARY_IMPORT_COST' USING ERRCODE = 'L5400';
    END IF;
    PERFORM ledger._posting_token_payload_assert(
      c.tenant_id, v_tok_id, v_action, v_target_id,
      ledger._posting_approval_payload(c.tenant_id, v_action, v_target_id, jsonb_build_object('posting_date', v_posting_dt))
    );
    v_je_id := ledger.post_supplementary_import_cost(c.tenant_id, v_target_id, v_tok_id, v_posting_dt);
    SELECT status INTO v_status FROM ledger.import_cases WHERE tenant_id = c.tenant_id AND id = v_case_id;
  END IF;

  RETURN jsonb_build_object(
    'action_type', v_action,
    'import_case_id', v_case_id::text,
    'target_id', v_target_id::text,
    'journal_entry_id', v_je_id::text,
    'status', v_status
  );
END;
$function$;

ALTER FUNCTION ledger.gw_import_action_post(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_import_action_post(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_import_action_post(jsonb) TO il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 8. ledger.gw_import_case_reopen(jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_import_case_reopen(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c         ledger.request_context;
  v_case_id UUID;
BEGIN
  PERFORM ledger.l6_guard('import.post_landed_cost');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_IMPORT_LANDED_COST');

  v_case_id := NULLIF(p_payload ->> 'import_case_id', '')::uuid;
  IF v_case_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: import_case_id is required' USING ERRCODE = 'L5400';
  END IF;

  RETURN ledger.reopen_import_case(
    c.tenant_id,
    v_case_id,
    p_payload ->> 'reason',
    NULLIF(p_payload ->> 'target_status', '')
  );
END;
$function$;

ALTER FUNCTION ledger.gw_import_case_reopen(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_import_case_reopen(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_import_case_reopen(jsonb) TO il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 9. ledger.gw_import_case_report(jsonb)  — READ-ONLY (STABLE)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_import_case_report(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c           ledger.request_context;
  v_case_id   UUID;
  v_case      ledger.import_cases%ROWTYPE;
  v_bqty      BIGINT;
  v_bval      BIGINT;
  v_nbqty     BIGINT;
  v_nbval     BIGINT;
  v_fob_tot   BIGINT;
  v_est_tot   BIGINT;
  v_act_tot   BIGINT;
  v_supp_tot  BIGINT;
  v_alloc_tot BIGINT;
  v_cap_tot   BIGINT;
  v_cogs_tot  BIGINT;
  v_oth_tot   BIGINT;
BEGIN
  PERFORM ledger.l6_guard('customs.read');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER1_READ', 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST', 'CPA_AUDITOR');
  PERFORM ledger.require_pack(c.tenant_id, 'PACK_IMPORT_LANDED_COST');

  v_case_id := NULLIF(p_payload ->> 'import_case_id', '')::uuid;
  IF v_case_id IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: import_case_id is required' USING ERRCODE = 'L5400';
  END IF;

  SELECT * INTO v_case FROM ledger.import_cases
   WHERE tenant_id = c.tenant_id AND id = v_case_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'IMPORT_CASE_NOT_FOUND: %', v_case_id USING ERRCODE = 'P0002';
  END IF;

  SELECT b.remaining_qty_scaled4, b.remaining_value_agorot
    INTO v_bqty, v_bval
    FROM ledger._wp19_case_bonded_remaining(c.tenant_id, v_case_id) b;

  SELECT COALESCE(sum(l.remaining_qty_scaled4), 0)::bigint,
         COALESCE(sum(CASE WHEN l.remaining_qty_scaled4 > 0
                           THEN ledger._r4b_layer_value(c.tenant_id, l.id)
                           ELSE 0 END), 0)::bigint
    INTO v_nbqty, v_nbval
    FROM ledger.inventory_cost_layers l
   WHERE l.tenant_id = c.tenant_id
     AND l.import_case_id = v_case_id
     AND l.valuation_pool = 'NON_BONDED'
     AND l.remaining_qty_scaled4 > 0;

  SELECT COALESCE(sum(l.original_value_agorot), 0)::bigint INTO v_fob_tot
    FROM ledger.inventory_cost_layers l
   WHERE l.tenant_id = c.tenant_id AND l.import_case_id = v_case_id
     AND l.parent_outbound_movement_id IS NULL AND l.assembly_order_id IS NULL;

  SELECT COALESCE(sum(amount_ex_vat_agorot) FILTER (WHERE cost_stage = 'ESTIMATED_ACCRUAL'), 0)::bigint,
         COALESCE(sum(amount_ex_vat_agorot) FILTER (WHERE cost_stage = 'ACTUAL_INVOICED'), 0)::bigint,
         COALESCE(sum(amount_ex_vat_agorot) FILTER (WHERE cost_stage = 'SUPPLEMENTARY_ACTUAL'), 0)::bigint
    INTO v_est_tot, v_act_tot, v_supp_tot
    FROM ledger.import_case_cost_lines
   WHERE tenant_id = c.tenant_id AND import_case_id = v_case_id;

  SELECT COALESCE(sum(allocated_agorot), 0)::bigint,
         COALESCE(sum(capitalized_to_inventory_agorot), 0)::bigint,
         COALESCE(sum(expensed_to_cogs_agorot), 0)::bigint,
         COALESCE(sum(expensed_to_other_agorot), 0)::bigint
    INTO v_alloc_tot, v_cap_tot, v_cogs_tot, v_oth_tot
    FROM ledger.import_cost_allocations
   WHERE tenant_id = c.tenant_id AND import_case_id = v_case_id;

  RETURN jsonb_build_object(
    'case', jsonb_build_object(
      'import_case_id', v_case.id::text,
      'import_no', v_case.import_no,
      'status', v_case.status,
      'supplier_id', v_case.supplier_id::text,
      'customs_broker_supplier_id', v_case.customs_broker_supplier_id::text,
      'incoterms', v_case.incoterms,
      'origin_country_code', v_case.origin_country_code,
      'trade_agreement', v_case.trade_agreement,
      'currency_code', v_case.currency_code,
      'destination_warehouse_id', v_case.destination_warehouse_id::text,
      'fob_total_fx_minor', v_case.fob_total_fx_minor,
      'fob_total_base_agorot', v_case.fob_total_base_agorot,
      'estimated_landed_costs_agorot', v_case.estimated_landed_costs_agorot,
      'actual_landed_costs_agorot', v_case.actual_landed_costs_agorot,
      'landed_cost_trueup_je_id', v_case.landed_cost_trueup_je_id::text,
      'closed_at', v_case.closed_at,
      'reopen_count', v_case.reopen_count,
      'reopen_reason', v_case.reopen_reason,
      'reopened_at', v_case.reopened_at,
      'revision', v_case.revision
    ),
    'linked_documents', COALESCE((
      SELECT jsonb_agg(jsonb_build_object(
               'document_id', icd.document_id::text,
               'link_role', icd.link_role,
               'doc_type', btrim(d.doc_type),
               'doc_no', d.doc_no,
               'status', d.status,
               'doc_date', d.doc_date,
               'total_inc_vat_agorot', d.total_inc_vat_agorot
             ) ORDER BY icd.linked_at)
        FROM ledger.import_case_documents icd
        JOIN ledger.documents d ON d.tenant_id = icd.tenant_id AND d.id = icd.document_id
       WHERE icd.tenant_id = c.tenant_id AND icd.import_case_id = v_case_id
    ), '[]'::jsonb),
    'grn_layers', COALESCE((
      SELECT jsonb_agg(jsonb_build_object(
               'cost_layer_id', l.id::text,
               'item_id', l.item_id::text,
               'internal_sku', it.internal_sku,
               'item_name', it.item_name,
               'valuation_pool', l.valuation_pool,
               'layer_date', l.layer_date,
               'original_qty_scaled4', l.original_qty_scaled4,
               'remaining_qty_scaled4', l.remaining_qty_scaled4,
               'original_value_agorot', l.original_value_agorot,
               'current_value_agorot', ledger._r4b_layer_value(c.tenant_id, l.id)
             ) ORDER BY l.layer_date, l.layer_seq, l.id)
        FROM ledger.inventory_cost_layers l
        JOIN ledger.items it ON it.tenant_id = l.tenant_id AND it.id = l.item_id
       WHERE l.tenant_id = c.tenant_id AND l.import_case_id = v_case_id
    ), '[]'::jsonb),
    'cost_lines', COALESCE((
      SELECT jsonb_agg(jsonb_build_object(
               'cost_line_id', cl.id::text,
               'cost_category', cl.cost_category,
               'cost_stage', cl.cost_stage,
               'allocation_method', cl.allocation_method,
               'amount_ex_vat_agorot', cl.amount_ex_vat_agorot,
               'fx_currency_code', cl.fx_currency_code,
               'fx_amount_minor', cl.fx_amount_minor,
               'fx_rate_micros', cl.fx_rate_micros,
               'accrual_je_id', cl.accrual_je_id::text,
               'notes', cl.notes
             ) ORDER BY cl.created_at, cl.id)
        FROM ledger.import_case_cost_lines cl
       WHERE cl.tenant_id = c.tenant_id AND cl.import_case_id = v_case_id
    ), '[]'::jsonb),
    'allocations', COALESCE((
      SELECT jsonb_agg(jsonb_build_object(
               'allocation_id', a.id::text,
               'cost_line_id', a.cost_line_id::text,
               'allocation_stage', a.allocation_stage,
               'cost_layer_id', a.cost_layer_id::text,
               'avg_item_id', a.avg_item_id::text,
               'avg_valuation_pool', a.avg_valuation_pool,
               'allocated_agorot', a.allocated_agorot,
               'capitalized_to_inventory_agorot', a.capitalized_to_inventory_agorot,
               'expensed_to_cogs_agorot', a.expensed_to_cogs_agorot,
               'expensed_to_other_agorot', a.expensed_to_other_agorot
             ) ORDER BY a.id)
        FROM ledger.import_cost_allocations a
       WHERE a.tenant_id = c.tenant_id AND a.import_case_id = v_case_id
    ), '[]'::jsonb),
    'declarations', COALESCE((
      SELECT jsonb_agg(jsonb_build_object(
               'declaration_id', d.id::text,
               'declaration_no', d.declaration_no,
               'declaration_no_9', d.declaration_no_9,
               'declaration_kind', d.declaration_kind,
               'declaration_date', d.declaration_date,
               'status', d.status,
               'bonded_release_id', d.bonded_release_id::text,
               'customs_taxable_base_agorot', d.customs_taxable_base_agorot,
               'duty_agorot', d.duty_agorot,
               'purchase_tax_agorot', d.purchase_tax_agorot,
               'import_vat_agorot', d.import_vat_agorot,
               'import_vat_je_id', d.import_vat_je_id::text
             ) ORDER BY d.declaration_date, d.id)
        FROM ledger.customs_declarations d
       WHERE d.tenant_id = c.tenant_id AND d.import_case_id = v_case_id
    ), '[]'::jsonb),
    'bonded_releases', COALESCE((
      SELECT jsonb_agg(jsonb_build_object(
               'bonded_release_id', r.id::text,
               'release_no', r.release_no,
               'release_date', r.release_date,
               'status', r.status,
               'from_warehouse_id', r.from_warehouse_id::text,
               'to_warehouse_id', r.to_warehouse_id::text,
               'duty_paid_agorot', r.duty_paid_agorot,
               'purchase_tax_paid_agorot', r.purchase_tax_paid_agorot,
               'other_release_costs_agorot', r.other_release_costs_agorot,
               'release_je_id', r.release_je_id::text,
               'line_count', (SELECT count(*)::integer FROM ledger.bonded_warehouse_release_lines rl
                               WHERE rl.tenant_id = r.tenant_id AND rl.bonded_release_id = r.id)
             ) ORDER BY r.release_date, r.id)
        FROM ledger.bonded_warehouse_releases r
       WHERE r.tenant_id = c.tenant_id AND r.import_case_id = v_case_id
    ), '[]'::jsonb),
    'bonded_balance', jsonb_build_object(
      'bonded_remaining_qty_scaled4', v_bqty,
      'bonded_remaining_value_agorot', v_bval,
      'non_bonded_remaining_qty_scaled4', v_nbqty,
      'non_bonded_remaining_value_agorot', v_nbval
    ),
    'totals', jsonb_build_object(
      'total_fob_agorot', v_fob_tot,
      'total_estimated_cost_agorot', v_est_tot,
      'total_actual_cost_agorot', v_act_tot,
      'total_supplementary_cost_agorot', v_supp_tot,
      'total_allocated_agorot', v_alloc_tot,
      'total_capitalized_agorot', v_cap_tot,
      'total_expensed_cogs_agorot', v_cogs_tot,
      'total_expensed_other_agorot', v_oth_tot
    )
  );
END;
$function$;

ALTER FUNCTION ledger.gw_import_case_report(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_import_case_report(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_import_case_report(jsonb) TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;
