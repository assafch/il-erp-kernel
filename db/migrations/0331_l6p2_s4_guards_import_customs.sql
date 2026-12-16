-- 0331  Layer 6 phase 2, lane S4: permission guards on Ring 4 pack B (import files, landed cost, customs declarations, bonded release).
--
-- Each body below is pg_get_functiondef() from a fresh full migrate of main (through 0299), with ONE change: the
-- first statement is ledger.l6_guard(...) (READ / WRITE) or ledger.l6_guard_irreversible(...) (posting, approval,
-- payment, reconciliation, reversal, statutory filing). CREATE OR REPLACE keeps owner, ACL, SECURITY DEFINER,
-- volatility and search_path. Codes: 0330. Classification table: tests/layer6-s4/SWEEP.md.
--
--   calc_customs_duty                    READ         customs.read
--   post_estimated_landed_cost           IRREVERSIBLE import.post_landed_cost / POST_ESTIMATED_LANDED_COST
--   post_supplementary_import_cost       IRREVERSIBLE import.post_landed_cost / POST_SUPPLEMENTARY_IMPORT_COST
--   close_import_case_landed_cost        IRREVERSIBLE import.post_landed_cost / CLOSE_IMPORT_CASE
--   release_from_bonded_warehouse        IRREVERSIBLE customs.release_bonded / RELEASE_BONDED_WAREHOUSE
--   post_import_vat_declaration          IRREVERSIBLE customs.post_declaration / POST_IMPORT_VAT
--   post_broker_import_settlement        IRREVERSIBLE customs.post_declaration / POST_BROKER_IMPORT_SETTLEMENT

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE OR REPLACE FUNCTION ledger.calc_customs_duty(p_tenant_id uuid, p_hs_code text, p_trade_agreement text, p_on_date date, p_customs_value_agorot bigint, p_qty_scaled4 bigint, OUT duty_agorot bigint, OUT purchase_tax_agorot bigint, OUT applied_rate_source text)
 RETURNS record
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE t ledger.customs_tariffs%ROWTYPE; f ledger.customs_tariff_fta_rates%ROWTYPE; v_bps INTEGER; v_spec BIGINT;
BEGIN
  PERFORM ledger.l6_guard('customs.read');  -- L6 phase 2 (S4)
  PERFORM ledger.require_tenant(p_tenant_id);
  SELECT * INTO t FROM ledger.customs_tariffs WHERE tenant_id = p_tenant_id AND hs_code = p_hs_code AND is_active;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'CUSTOMS_TARIFF_MISSING: no active tariff for HS %', p_hs_code USING ERRCODE = 'P0002';
  END IF;
  v_bps := t.general_duty_bps; v_spec := t.specific_duty_agorot_per_unit; applied_rate_source := 'GENERAL';
  IF COALESCE(p_trade_agreement, 'NONE') <> 'NONE' THEN
    SELECT * INTO f FROM ledger.customs_tariff_fta_rates
     WHERE tenant_id = p_tenant_id AND customs_tariff_id = t.id AND trade_agreement = p_trade_agreement
       AND p_on_date >= effective_from AND (effective_to IS NULL OR p_on_date <= effective_to);
    IF FOUND THEN
      v_bps := f.duty_bps; v_spec := f.specific_duty_agorot_per_unit; applied_rate_source := p_trade_agreement;
    END IF;
  END IF;
  duty_agorot := ledger.round_half_up_div(p_customs_value_agorot::numeric * v_bps, 10000)::bigint
               + ledger.round_half_up_div(v_spec::numeric * p_qty_scaled4, 10000)::bigint;
  purchase_tax_agorot := ledger.round_half_up_div((p_customs_value_agorot + duty_agorot)::numeric * t.purchase_tax_bps, 10000)::bigint;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.post_estimated_landed_cost(p_tenant_id uuid, p_import_case_id uuid, p_approval_token_id uuid, p_posting_date date DEFAULT CURRENT_DATE)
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

CREATE OR REPLACE FUNCTION ledger.post_supplementary_import_cost(p_tenant_id uuid, p_cost_line_id uuid, p_approval_token_id uuid, p_posting_date date DEFAULT CURRENT_DATE)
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

CREATE OR REPLACE FUNCTION ledger.close_import_case_landed_cost(p_tenant_id uuid, p_import_case_id uuid, p_approval_token_id uuid, p_posting_date date DEFAULT CURRENT_DATE)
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

CREATE OR REPLACE FUNCTION ledger.release_from_bonded_warehouse(p_tenant_id uuid, p_release_id uuid, p_approval_token_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor  UUID;
  r        ledger.bonded_warehouse_releases%ROWTYPE;
  d        ledger.customs_declarations%ROWTYPE;
  c        ledger.import_cases%ROWTYPE;
  ln       RECORD;
  v_items  UUID[];
  v_lots   UUID[];
  v_keys   JSONB;
  v_q      BIGINT[];
  v_dut    BIGINT[];
  v_pt     BIGINT[];
  v_oth    BIGINT[];
  v_ids    UUID[];
  v_open   JSONB := '{}'::jsonb;   -- layer -> [qty, value] still open
  v_oq     BIGINT;
  v_ov     BIGINT;
  v_tv     BIGINT;
  v_transf BIGINT := 0;
  v_adj    JSONB := '[]'::jsonb;
  v_jl     JSONB;
  v_je     UUID;
  v_cap    BIGINT;
  i        INTEGER;
BEGIN
  PERFORM ledger.l6_guard_irreversible('RELEASE_BONDED_WAREHOUSE', 'customs.release_bonded');  -- L6 phase 2 (S4)
  v_actor := ledger._r3_actor(p_tenant_id);  -- L6 phase 2 (S4): moved from DECLARE so the guard runs first
  SELECT * INTO r FROM ledger.bonded_warehouse_releases WHERE tenant_id = p_tenant_id AND id = p_release_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'IMPORT_RELEASE_NOT_FOUND: %', p_release_id USING ERRCODE = 'P0002';
  END IF;
  IF r.status = 'RELEASED' THEN RETURN r.release_je_id; END IF;
  SELECT * INTO d FROM ledger.customs_declarations
   WHERE tenant_id = p_tenant_id AND bonded_release_id = p_release_id AND status <> 'CANCELLED';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'IMPORT_RELEASE_DECL_MISSING: release % has no EX_BOND_RELEASE declaration', p_release_id USING ERRCODE = '23514';
  END IF;
  SELECT array_agg(DISTINCT item_id), array_agg(DISTINCT lot_id) FILTER (WHERE lot_id IS NOT NULL) INTO v_items, v_lots
    FROM ledger.bonded_warehouse_release_lines WHERE tenant_id = p_tenant_id AND bonded_release_id = p_release_id;
  IF v_items IS NULL THEN
    RAISE EXCEPTION 'IMPORT_RELEASE_NO_LINES: release % has no lines', p_release_id USING ERRCODE = '23514';
  END IF;

  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_IMPORT_LANDED_COST', ARRAY[r.release_date, d.declaration_date],
    ledger._r4b_accounts(p_tenant_id, ARRAY[r.broker_supplier_id, d.broker_supplier_id]));
  PERFORM ledger.r4_lock_inventory_pools(p_tenant_id, v_items || v_items,
    array_fill('NON_BONDED'::text, ARRAY[array_length(v_items, 1)]) || array_fill('BONDED'::text, ARRAY[array_length(v_items, 1)]));   -- 18
  PERFORM ledger.r4_lock_inventory_master(p_tenant_id, v_items, ARRAY[r.from_warehouse_id, r.to_warehouse_id], NULL, v_lots);          -- 19
  SELECT * INTO c FROM ledger.import_cases WHERE tenant_id = p_tenant_id AND id = r.import_case_id FOR UPDATE;                          -- 20
  IF ledger._r4b_is_closed(c.status) THEN
    RAISE EXCEPTION 'IMPORT_CASE_CLOSED: import case % is %', c.id, c.status USING ERRCODE = '23514';
  END IF;
  IF c.status NOT IN ('BONDED_STORED','CLEARED_PROVISIONAL') THEN
    RAISE EXCEPTION 'IMPORT_CASE_NOT_BONDED: case % is % (needs BONDED_STORED)', c.id, c.status USING ERRCODE = '23514';
  END IF;
  SELECT * INTO d FROM ledger.customs_declarations WHERE tenant_id = p_tenant_id AND id = d.id FOR UPDATE;                               -- 21
  SELECT * INTO r FROM ledger.bonded_warehouse_releases WHERE tenant_id = p_tenant_id AND id = p_release_id FOR UPDATE;                  -- 22
  IF r.status = 'RELEASED' THEN RETURN r.release_je_id; END IF;
  IF r.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'IMPORT_RELEASE_NOT_DRAFT: release % is %', r.id, r.status USING ERRCODE = '23514';
  END IF;
  IF d.duty_agorot <> r.duty_paid_agorot OR d.purchase_tax_agorot <> r.purchase_tax_paid_agorot THEN
    RAISE EXCEPTION 'IMPORT_RELEASE_DECL_MISMATCH: release duty/purchase tax (%/%) <> ex-bond declaration (%/%)',
      r.duty_paid_agorot, r.purchase_tax_paid_agorot, d.duty_agorot, d.purchase_tax_agorot USING ERRCODE = '23514';
  END IF;
  SELECT array_agg(id ORDER BY line_no), array_agg(released_qty_scaled4 ORDER BY line_no),
         array_agg(allocated_duty_agorot ORDER BY line_no), array_agg(allocated_purchase_tax_agorot ORDER BY line_no),
         array_agg(allocated_other_release_costs_agorot ORDER BY line_no),
         jsonb_agg(DISTINCT jsonb_build_object('item_id', item_id, 'warehouse_id', r.from_warehouse_id, 'lot_id', lot_id))
           || jsonb_agg(DISTINCT jsonb_build_object('item_id', item_id, 'warehouse_id', r.to_warehouse_id, 'lot_id', lot_id))
    INTO v_ids, v_q, v_dut, v_pt, v_oth, v_keys
    FROM (SELECT * FROM ledger.bonded_warehouse_release_lines
           WHERE tenant_id = p_tenant_id AND bonded_release_id = r.id ORDER BY line_no FOR UPDATE) l;
  PERFORM ledger.r4_lock_stock_balances(p_tenant_id, v_keys);                                                                           -- 30
  PERFORM 1 FROM ledger.inventory_cost_layers WHERE tenant_id = p_tenant_id
     AND id IN (SELECT source_cost_layer_id FROM ledger.bonded_warehouse_release_lines WHERE tenant_id = p_tenant_id AND bonded_release_id = r.id)
   ORDER BY id FOR SHARE;                                                                                                                -- 32

  -- duty / purchase tax / other: given per line (must add up) or split here by released qty
  IF (SELECT sum(x) FROM unnest(v_dut) x) = 0 AND (SELECT sum(x) FROM unnest(v_pt) x) = 0 AND (SELECT sum(x) FROM unnest(v_oth) x) = 0 THEN
    v_dut := ledger._r4b_lr_split(r.duty_paid_agorot, v_q::numeric[]);
    v_pt  := ledger._r4b_lr_split(r.purchase_tax_paid_agorot, v_q::numeric[]);
    v_oth := ledger._r4b_lr_split(r.other_release_costs_agorot, v_q::numeric[]);
    FOR i IN 1..array_length(v_ids, 1) LOOP
      UPDATE ledger.bonded_warehouse_release_lines
         SET allocated_duty_agorot = v_dut[i], allocated_purchase_tax_agorot = v_pt[i], allocated_other_release_costs_agorot = v_oth[i]
       WHERE tenant_id = p_tenant_id AND id = v_ids[i];
    END LOOP;
  ELSIF (SELECT sum(x) FROM unnest(v_dut) x) <> r.duty_paid_agorot OR (SELECT sum(x) FROM unnest(v_pt) x) <> r.purchase_tax_paid_agorot
     OR (SELECT sum(x) FROM unnest(v_oth) x) <> r.other_release_costs_agorot THEN
    RAISE EXCEPTION 'IMPORT_RELEASE_ALLOC_MISMATCH: line allocations do not add up to the release header' USING ERRCODE = '23514';
  END IF;

  i := 0;
  FOR ln IN SELECT l.*, cl.import_case_id AS layer_case, cl.item_id AS layer_item
              FROM ledger.bonded_warehouse_release_lines l
              LEFT JOIN ledger.inventory_cost_layers cl ON cl.tenant_id = l.tenant_id AND cl.id = l.source_cost_layer_id
             WHERE l.tenant_id = p_tenant_id AND l.bonded_release_id = r.id ORDER BY l.line_no
  LOOP
    i := i + 1;
    IF ln.source_cost_layer_id IS NULL THEN
      RAISE EXCEPTION 'IMPORT_RELEASE_SOURCE_LAYER_REQUIRED: release line % names no bonded cost layer', ln.line_no USING ERRCODE = '23514';
    END IF;
    IF ln.layer_case IS DISTINCT FROM r.import_case_id THEN
      RAISE EXCEPTION 'IMPORT_RELEASE_LAYER_NOT_IN_CASE: layer % is not stock of case %', ln.source_cost_layer_id, r.import_case_id
        USING ERRCODE = '23514';
    END IF;
    IF v_open ? ln.source_cost_layer_id::text THEN
      v_oq := (v_open->ln.source_cost_layer_id::text->>0)::bigint; v_ov := (v_open->ln.source_cost_layer_id::text->>1)::bigint;
    ELSE
      SELECT o.qty, o.val INTO v_oq, v_ov FROM ledger._r4b_layer_open(p_tenant_id, ln.source_cost_layer_id) o;
    END IF;
    IF ln.released_qty_scaled4 > v_oq THEN
      RAISE EXCEPTION 'IMPORT_RELEASE_QTY_EXCEEDS_LAYER: line % releases % but layer % holds %', ln.line_no, ln.released_qty_scaled4,
        ln.source_cost_layer_id, v_oq USING ERRCODE = '23514';
    END IF;
    v_tv := CASE WHEN ln.released_qty_scaled4 = v_oq THEN v_ov
                 ELSE ledger.round_half_up_div(v_ov::numeric * ln.released_qty_scaled4, v_oq)::bigint END;
    v_open := v_open || jsonb_build_object(ln.source_cost_layer_id::text, jsonb_build_array(v_oq - ln.released_qty_scaled4, v_ov - v_tv));
    v_transf := v_transf + v_tv;
    v_adj := v_adj || jsonb_build_array(jsonb_build_object('kind', 'BONDED_RELEASE', 'bonded_release_id', r.id,
               'bonded_release_line_id', ln.id, 'source_cost_layer_id', ln.source_cost_layer_id, 'item_id', ln.item_id,
               'lot_id', ln.lot_id, 'from_warehouse_id', r.from_warehouse_id, 'to_warehouse_id', r.to_warehouse_id,
               'qty_scaled4', ln.released_qty_scaled4, 'transferred_value_agorot', v_tv,
               'capitalized_agorot', v_dut[i] + v_pt[i] + v_oth[i]));
  END LOOP;

  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'RELEASE_BONDED_WAREHOUSE', p_release_id, v_actor);           -- 50
  IF d.status = 'DRAFT' THEN
    PERFORM ledger._r4b_post_import_vat(p_tenant_id, d.id, v_actor, NULL, NULL);    -- the ex-bond VAT, once
  END IF;

  v_cap := r.duty_paid_agorot + r.purchase_tax_paid_agorot + r.other_release_costs_agorot;
  v_jl := jsonb_build_array(
    jsonb_build_object('account_id', ledger._r3_role_account(p_tenant_id, 'INVENTORY_NON_BONDED'), 'side', 'DEBIT',
                       'amount', v_transf + v_cap, 'memo', 'שחרור מפיקוח ' || r.release_no));
  IF v_transf > 0 THEN
    v_jl := v_jl || jsonb_build_array(jsonb_build_object('account_id', ledger._r3_role_account(p_tenant_id, 'INVENTORY_BONDED'),
              'side', 'CREDIT', 'amount', v_transf, 'memo', 'מלאי במחסן ערובה'));
  END IF;
  IF r.duty_settlement_mode = 'CUSTOMS_BROKER_AP' THEN
    IF v_cap > 0 THEN
      v_jl := v_jl || jsonb_build_array(jsonb_build_object('account_id', ledger._r4b_broker_ap(p_tenant_id, r.broker_supplier_id),
                'side', 'CREDIT', 'amount', v_cap, 'memo', 'עמיל מכס ' || r.release_no));
    END IF;
  ELSE
    IF v_cap > 0 THEN
      v_jl := v_jl || jsonb_build_array(jsonb_build_object('account_id', ledger._r3_role_account(p_tenant_id, 'CUSTOMS_AUTHORITY_PAYABLE'),
                'side', 'CREDIT', 'amount', v_cap, 'memo', 'רשות המכס ' || r.release_no));
    END IF;
  END IF;
  IF v_transf + v_cap > 0 THEN
    v_je := ledger.post_entry_from_pack(p_tenant_id, jsonb_build_object('entry_mode', 'BONDED_RELEASE', 'posting_date', r.release_date,
              'description', left('שחרור מפיקוח ' || r.release_no, 50), 'actor_user_id', v_actor, 'lines', v_jl),
            'PACK_IMPORT_LANDED_COST', 'bonded_warehouse_releases', 'BREL:' || r.id::text);
  END IF;
  PERFORM ledger.r4_apply_stock_cost_adjustment(p_tenant_id, jsonb_build_object('batch_ref', 'BREL:' || r.id::text,
    'import_case_id', r.import_case_id, 'je_id', v_je, 'effective_date', r.release_date, 'actor_user_id', v_actor, 'adjustments', v_adj));
  UPDATE ledger.bonded_warehouse_releases
     SET status = 'RELEASED', release_je_id = v_je, approval_token_id = p_approval_token_id,
         released_by = v_actor, released_at = now(), revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = r.id;
  RETURN v_je;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.post_import_vat_declaration(p_tenant_id uuid, p_declaration_id uuid, p_approval_token_id uuid, p_posting_date date DEFAULT NULL::date)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  d       RECORD;
BEGIN
  PERFORM ledger.l6_guard_irreversible('POST_IMPORT_VAT', 'customs.post_declaration');  -- L6 phase 2 (S4)
  v_actor := ledger._r3_actor(p_tenant_id);  -- L6 phase 2 (S4): moved from DECLARE so the guard runs first
  SELECT id, import_case_id, declaration_date, broker_supplier_id, status, import_vat_je_id INTO d
    FROM ledger.customs_declarations WHERE tenant_id = p_tenant_id AND id = p_declaration_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'CUSTOMS_DECL_NOT_FOUND: %', p_declaration_id USING ERRCODE = 'P0002';
  END IF;
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_IMPORT_LANDED_COST',
    ARRAY[COALESCE(p_posting_date, d.declaration_date)], ledger._r4b_accounts(p_tenant_id, ARRAY[d.broker_supplier_id]));
  PERFORM 1 FROM ledger.import_cases WHERE tenant_id = p_tenant_id AND id = d.import_case_id FOR UPDATE;          -- rank 20
  SELECT status, import_vat_je_id INTO d.status, d.import_vat_je_id
    FROM ledger.customs_declarations WHERE tenant_id = p_tenant_id AND id = p_declaration_id FOR UPDATE;           -- rank 21
  IF d.status = 'POSTED' THEN
    RETURN d.import_vat_je_id;   -- replay: idempotent, no second token
  END IF;
  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'POST_IMPORT_VAT', p_declaration_id, v_actor);   -- rank 50
  RETURN ledger._r4b_post_import_vat(p_tenant_id, p_declaration_id, v_actor, p_approval_token_id, p_posting_date);
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.post_broker_import_settlement(p_tenant_id uuid, p_declaration_id uuid, p_broker_document_id uuid, p_approval_token_id uuid, p_posting_date date DEFAULT NULL::date)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  d       ledger.customs_declarations%ROWTYPE;
  v_doc   RECORD;
  v_je    UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible('POST_BROKER_IMPORT_SETTLEMENT', 'customs.post_declaration');  -- L6 phase 2 (S4)
  v_actor := ledger._r3_actor(p_tenant_id);  -- L6 phase 2 (S4): moved from DECLARE so the guard runs first
  SELECT * INTO d FROM ledger.customs_declarations WHERE tenant_id = p_tenant_id AND id = p_declaration_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'CUSTOMS_DECL_NOT_FOUND: %', p_declaration_id USING ERRCODE = 'P0002';
  END IF;
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_IMPORT_LANDED_COST',
    ARRAY[COALESCE(p_posting_date, d.declaration_date)], ledger._r4b_accounts(p_tenant_id, ARRAY[d.broker_supplier_id]));
  PERFORM 1 FROM ledger.import_cases WHERE tenant_id = p_tenant_id AND id = d.import_case_id FOR UPDATE;          -- rank 20
  SELECT * INTO d FROM ledger.customs_declarations WHERE tenant_id = p_tenant_id AND id = p_declaration_id FOR UPDATE;   -- rank 21
  IF d.settlement_mode <> 'CUSTOMS_BROKER_AP' THEN
    RAISE EXCEPTION 'IMPORT_BROKER_SETTLEMENT_MODE: declaration % is settled %', d.id, d.settlement_mode USING ERRCODE = '23514';
  END IF;
  SELECT doc_type, status, supplier_id INTO v_doc FROM ledger.documents
   WHERE tenant_id = p_tenant_id AND id = p_broker_document_id FOR SHARE;                                           -- rank 26
  IF NOT FOUND OR v_doc.doc_type <> '700' OR v_doc.status <> 'FINALIZED' OR v_doc.supplier_id IS DISTINCT FROM d.broker_supplier_id THEN
    RAISE EXCEPTION 'IMPORT_BROKER_DOC_INVALID: broker settlement needs the broker''s FINALIZED 700' USING ERRCODE = '23514';
  END IF;
  IF d.linked_broker_document_id IS NOT NULL AND d.linked_broker_document_id <> p_broker_document_id THEN
    RAISE EXCEPTION 'IMPORT_BROKER_DOC_MISMATCH: declaration % is settled by another broker document', d.id USING ERRCODE = '23514';
  END IF;
  IF d.status = 'DRAFT' THEN
    PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'POST_BROKER_IMPORT_SETTLEMENT', p_declaration_id, v_actor);
    UPDATE ledger.customs_declarations SET linked_broker_document_id = p_broker_document_id
     WHERE tenant_id = p_tenant_id AND id = d.id;
    v_je := ledger._r4b_post_import_vat(p_tenant_id, d.id, v_actor, NULL, p_posting_date);
  ELSIF d.status = 'POSTED' THEN
    v_je := d.import_vat_je_id;
  ELSE
    RAISE EXCEPTION 'CUSTOMS_DECL_NOT_DRAFT: declaration % is %', d.id, d.status USING ERRCODE = '23514';
  END IF;
  INSERT INTO ledger.import_case_documents (tenant_id, import_case_id, document_id, link_role, linked_by)
  VALUES (p_tenant_id, d.import_case_id, p_broker_document_id, 'BROKER_BILL', v_actor)
  ON CONFLICT DO NOTHING;
  RETURN v_je;
END;
$function$;
