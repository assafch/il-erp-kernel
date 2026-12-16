-- ============================================================================
-- 0320 - Layer 6 phase 2, lane S3: enforce user permissions on the Ring 4 pack A functions (inventory, catalog, pricing,
--        counts, blanket orders, RMA, serials) and the v1.4 regulatory functions (REG-13 payroll import, REG-15 importer
--        authorizations, REG-16 standards, REG-19 consumer, REG-20 Tamir packaging).
--
-- Scope: ONLY the 90 functions of docs/layer6-phase2-manifest.tsv with lane = S3. Classification: tests/layer6-s3/SWEEP.md.
--   READ / WRITE         first statement = PERFORM ledger.l6_guard(code, scope...)
--   IRREVERSIBLE         first statement = PERFORM ledger.l6_guard_irreversible(action, code, scope...)
--                        (break-glass block + the same permission check)
--   INTERNAL             unchanged (helpers, trigger bodies, pure calculations, nested validators)
-- Scope arguments are non-locking subqueries inside the guard call, so the guard stays the first statement and the
-- canonical lock order of each body is unchanged. Warehouse arrays never hold NULL (a missing row passes a NULL array).
-- No amount is passed with doc type PAYMENT / PAYMENT_RUN (no user_scope_usage rows are written by this lane).
--
-- Bodies: pg_get_functiondef() on a fresh full migrate of main (0001-0299). Only the guard line is added; owner,
-- SECURITY DEFINER, volatility, search_path and grants are kept (CREATE OR REPLACE keeps owner and ACL).
-- Permission catalog: INSERT only (12 new codes, domain_ring 4). Reused: inventory.read, inventory.move, payroll.read,
-- docs.finalize_invoice (lane S1 prefix, existing row).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

INSERT INTO ledger.permission_catalog (permission_code, domain_ring, allowed_pg_tiers, approves_action_types, is_sensitive_pii,
                                       requires_approval_token, description_he) VALUES
  ('inventory.post_stock', 4, ARRAY['TIER2_ISSUE','TIER3_POST'], '{}'::text[], false, true, 'רישום ספירת מלאי והרכבה במחסן'),
  ('inventory.post_valuation', 4, ARRAY['TIER3_POST'], '{}'::text[], false, true, 'רישום הפחתת שווי מלאי ומלאי סגירה תקופתי'),
  ('inventory.manage_settings', 4, ARRAY['TIER3_POST'], '{}'::text[], false, true, 'הפעלת חבילות והגדרות מלאי'),
  ('pricing.read', 4, ARRAY['TIER1_READ','TIER2_DRAFT','TIER2_ISSUE','TIER3_POST','CPA_AUDITOR'], '{}'::text[], false, false, 'צפייה במחירים ובמחירונים'),
  ('sales.blanket_orders', 4, ARRAY['TIER2_DRAFT','TIER2_ISSUE','TIER3_POST'], '{}'::text[], false, false, 'הזמנות מסגרת'),
  ('sales.rma', 4, ARRAY['TIER2_DRAFT','TIER2_ISSUE','TIER3_POST'], '{}'::text[], false, false, 'החזרות ותיקונים (RMA)'),
  ('consumer.manage', 4, ARRAY['TIER2_DRAFT','TIER2_ISSUE','TIER3_POST'], '{}'::text[], false, false, 'הגנת הצרכן: מחירים, ביטולי עסקה ותכולה נטו'),
  ('packaging.manage', 4, ARRAY['TIER2_DRAFT','TIER2_ISSUE','TIER3_POST'], '{}'::text[], false, false, 'אריזות (תמיר): גיליונות, פרופיל ודוח'),
  ('packaging.file', 4, ARRAY['TIER3_POST'], '{}'::text[], false, false, 'הגשת דוח אריזות (תמיר)'),
  ('standards.read', 4, ARRAY['TIER1_READ','TIER2_DRAFT','TIER2_ISSUE','TIER3_POST','CPA_AUDITOR'], '{}'::text[], false, false, 'צפייה בתיק תקינה ובערוצי הפצה'),
  ('importer.manage', 4, ARRAY['TIER2_ISSUE','TIER3_POST'], '{}'::text[], false, false, 'הרשאות יבואן ויפויי כוח לעמיל מכס'),
  ('payroll.manage', 4, ARRAY['TIER3_POST'], '{}'::text[], true, false, 'קליטת קובצי שכר ומועדי תשלום סטטוטוריים');

-- accrue_payroll_statutory_due_dates: WRITE payroll.manage
CREATE OR REPLACE FUNCTION ledger.accrue_payroll_statutory_due_dates(p_tenant_id uuid, p_report_code character, p_due_day smallint)
 RETURNS TABLE(tax_kind text, amount_due_agorot bigint, due_date date)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_y     SMALLINT := substr(p_report_code, 1, 4)::smallint;
  v_m     SMALLINT := substr(p_report_code, 5, 2)::smallint;
  v_fp    ledger.fiscal_periods%ROWTYPE;
  v_tax   BIGINT;
  v_ss    BIGINT;
  v_due   DATE;
  v_k     RECORD;
  v_old   ledger.statutory_tax_payments%ROWTYPE;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'payroll.manage');   -- L6 S3 (0320): WRITE
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FINANCE_OPS');
  v_actor := ledger._r3_actor(p_tenant_id);
  IF p_due_day IS NULL OR p_due_day NOT IN (15, 16, 19) THEN
    RAISE EXCEPTION 'R4D_PAYROLL_DUE_DAY: payroll withholding is due on the 15th, 16th or 19th (got %)', p_due_day USING ERRCODE = '22023';
  END IF;
  v_fp := ledger._r3_period(p_tenant_id, make_date(v_y, v_m, 1));
  PERFORM 1 FROM ledger.payroll_batches WHERE tenant_id = p_tenant_id AND payroll_year = v_y AND payroll_month = v_m ORDER BY id FOR SHARE;
  SELECT COALESCE(sum(employee_income_tax_102_agorot), 0),
         COALESCE(sum(employer_ni_agorot + employee_ni_agorot + employee_health_agorot), 0) INTO v_tax, v_ss
    FROM ledger.payroll_batches WHERE tenant_id = p_tenant_id AND payroll_year = v_y AND payroll_month = v_m AND status = 'POSTED';
  v_due := ledger._r3_tax_due_date(p_tenant_id, p_report_code, p_due_day);
  FOR v_k IN SELECT * FROM (VALUES ('WHT_102_PAYROLL', v_tax), ('SOCIAL_SECURITY', v_ss)) x(kind, amt) LOOP
    SELECT * INTO v_old FROM ledger.statutory_tax_payments s
     WHERE s.tenant_id = p_tenant_id AND s.tax_kind = v_k.kind AND s.report_period_code = p_report_code FOR UPDATE;
    IF v_old.id IS NULL THEN
      INSERT INTO ledger.statutory_tax_payments (tenant_id, tax_kind, report_period_code, fiscal_period_id, due_day_rule, due_date,
        amount_due_agorot, status, created_by)
      VALUES (p_tenant_id, v_k.kind, p_report_code, v_fp.id, p_due_day, v_due, v_k.amt, 'ACCRUED', v_actor);
    ELSIF v_old.status IN ('PAID_RECONCILED','CARRIED_FORWARD') THEN
      IF v_old.amount_due_agorot <> v_k.amt THEN
        RAISE EXCEPTION 'R4D_PAYROLL_STATUTORY_PAID: % % is % at % agorot; payroll now gives %', v_k.kind, p_report_code, v_old.status,
          v_old.amount_due_agorot, v_k.amt USING ERRCODE = '55000';
      END IF;
    ELSE
      UPDATE ledger.statutory_tax_payments s
         SET amount_due_agorot = v_k.amt, due_day_rule = p_due_day, due_date = v_due, status = 'ACCRUED', revision = s.revision + 1
       WHERE s.tenant_id = p_tenant_id AND s.id = v_old.id;
    END IF;
    tax_kind := v_k.kind; amount_due_agorot := v_k.amt; due_date := v_due;
    RETURN NEXT;
  END LOOP;
END;
$function$;

-- activate_blanket_order: WRITE sales.blanket_orders
CREATE OR REPLACE FUNCTION ledger.activate_blanket_order(p_tenant_id uuid, p_blanket_order_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v_actor UUID; bo RECORD;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'sales.blanket_orders',
    p_counterparty_id => (SELECT COALESCE(l6g_b.customer_id, l6g_b.supplier_id) FROM ledger.blanket_orders l6g_b WHERE l6g_b.tenant_id = ledger.current_tenant_id() AND l6g_b.id = p_blanket_order_id));   -- L6 S3 (0320): WRITE
  v_actor := ledger._r3_actor(p_tenant_id);
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_INVENTORY_COMMERCE', ARRAY[]::date[], ARRAY[]::uuid[]);
  PERFORM ledger._r4a_blanket_lock(p_tenant_id, p_blanket_order_id, false);
  SELECT * INTO bo FROM ledger.blanket_orders WHERE tenant_id = p_tenant_id AND id = p_blanket_order_id;
  IF bo.id IS NULL THEN RAISE EXCEPTION 'BLANKET_REF_INVALID: %', p_blanket_order_id USING ERRCODE = '23503'; END IF;
  IF bo.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'BLANKET_STATE: blanket order % is %, only DRAFT orders are activated', bo.blanket_no, bo.status USING ERRCODE = '23514';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger.blanket_order_lines WHERE tenant_id = p_tenant_id AND blanket_order_id = p_blanket_order_id) THEN
    RAISE EXCEPTION 'BLANKET_NO_LINES: blanket order % has no lines', bo.blanket_no USING ERRCODE = '23514';
  END IF;
  UPDATE ledger.blanket_orders SET status = 'ACTIVE' WHERE tenant_id = p_tenant_id AND id = p_blanket_order_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'BLANKET_ORDER_ACTIVATED', 'blanket_orders', p_blanket_order_id, v_actor, NULL, NULL,
    jsonb_build_object('blanket_no', bo.blanket_no));
END;
$function$;

-- advance_rma_status: WRITE sales.rma
CREATE OR REPLACE FUNCTION ledger.advance_rma_status(p_tenant_id uuid, p_rma_id uuid, p_new_status text)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v_actor UUID; r RECORD; v_ok BOOLEAN; v_docst TEXT;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'sales.rma',
    p_warehouse_ids => (SELECT CASE WHEN l6g_r.warehouse_id IS NULL THEN NULL ELSE ARRAY[l6g_r.warehouse_id] END FROM ledger.rma_orders l6g_r WHERE l6g_r.tenant_id = ledger.current_tenant_id() AND l6g_r.id = p_rma_id),
    p_counterparty_id => (SELECT l6g_r.customer_id FROM ledger.rma_orders l6g_r WHERE l6g_r.tenant_id = ledger.current_tenant_id() AND l6g_r.id = p_rma_id));   -- L6 S3 (0320): WRITE
  v_actor := ledger._r3_actor(p_tenant_id);
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_INVENTORY_COMMERCE', ARRAY[]::date[], ARRAY[]::uuid[]);
  SELECT * INTO r FROM ledger.rma_orders WHERE tenant_id = p_tenant_id AND id = p_rma_id FOR NO KEY UPDATE;          -- 23
  IF r.id IS NULL THEN RAISE EXCEPTION 'RMA_UNKNOWN: %', p_rma_id USING ERRCODE = '23503'; END IF;
  v_ok := CASE
    -- authorization withdrawn before any goods came back
    WHEN r.status = 'RECEIVED' AND p_new_status = 'CLOSED' THEN r.goods_received_at IS NULL OR r.rma_kind = 'REPAIR_CUSTOMER_OWNED'
    WHEN r.rma_kind = 'REPAIR_CUSTOMER_OWNED' THEN (r.status, p_new_status) IN
         (('RECEIVED','IN_DIAGNOSIS'), ('IN_DIAGNOSIS','REPAIRED'), ('REPAIRED','SHIPPED_BACK'), ('SHIPPED_BACK','CLOSED'))
    WHEN r.rma_kind = 'WARRANTY_REPLACE' THEN (r.status, p_new_status) IN
         (('IN_DIAGNOSIS','REPAIRED'), ('REPAIRED','SHIPPED_BACK'), ('SHIPPED_BACK','CLOSED'))
    WHEN r.rma_kind = 'RETURN_CREDIT' THEN (r.status, p_new_status) IN (('CREDITED','CLOSED'))
    ELSE false END;
  IF NOT COALESCE(v_ok, false) THEN
    RAISE EXCEPTION 'RMA_TRANSITION: % RMA % cannot go % -> %', r.rma_kind, r.rma_no, r.status, p_new_status USING ERRCODE = '23514';
  END IF;
  IF r.status = 'RECEIVED' AND p_new_status = 'CLOSED' AND r.return_doc_id IS NOT NULL THEN
    SELECT status INTO v_docst FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = r.return_doc_id;
    IF v_docst NOT IN ('DRAFT','CANCELLED_BEFORE_ISSUE') THEN
      RAISE EXCEPTION 'RMA_TRANSITION: return document % is %; finish or cancel it first', r.return_doc_id, v_docst USING ERRCODE = '23514';
    END IF;
  END IF;
  UPDATE ledger.rma_orders SET status = p_new_status,
         return_doc_id = CASE WHEN r.status = 'RECEIVED' AND p_new_status = 'CLOSED' AND r.rma_kind <> 'REPAIR_CUSTOMER_OWNED'
                              THEN NULL ELSE return_doc_id END
   WHERE tenant_id = p_tenant_id AND id = p_rma_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'RMA_STATUS_CHANGED', 'rma_orders', p_rma_id, v_actor, NULL, NULL,
    jsonb_build_object('rma_no', r.rma_no, 'from', r.status, 'to', p_new_status));
END;
$function$;

-- attach_rma_return_document: WRITE sales.rma
CREATE OR REPLACE FUNCTION ledger.attach_rma_return_document(p_tenant_id uuid, p_rma_id uuid, p_document_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v_actor UUID; r RECORD; d RECORD; v_cur TEXT;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'sales.rma',
    p_warehouse_ids => (SELECT CASE WHEN l6g_r.warehouse_id IS NULL THEN NULL ELSE ARRAY[l6g_r.warehouse_id] END FROM ledger.rma_orders l6g_r WHERE l6g_r.tenant_id = ledger.current_tenant_id() AND l6g_r.id = p_rma_id),
    p_counterparty_id => (SELECT l6g_r.customer_id FROM ledger.rma_orders l6g_r WHERE l6g_r.tenant_id = ledger.current_tenant_id() AND l6g_r.id = p_rma_id));   -- L6 S3 (0320): WRITE
  v_actor := ledger._r3_actor(p_tenant_id);
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_INVENTORY_COMMERCE', ARRAY[]::date[], ARRAY[]::uuid[]);
  SELECT * INTO r FROM ledger.rma_orders WHERE tenant_id = p_tenant_id AND id = p_rma_id FOR NO KEY UPDATE;          -- 23
  IF r.id IS NULL THEN RAISE EXCEPTION 'RMA_UNKNOWN: %', p_rma_id USING ERRCODE = '23503'; END IF;
  SELECT * INTO d FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_document_id FOR NO KEY UPDATE;      -- 26
  IF d.id IS NULL THEN RAISE EXCEPTION 'RMA_DOC_UNKNOWN: %', p_document_id USING ERRCODE = '23503'; END IF;
  IF r.rma_kind = 'REPAIR_CUSTOMER_OWNED' THEN
    RAISE EXCEPTION 'RMA_KIND_NO_RETURN_DOC: customer-owned repairs do not move our stock' USING ERRCODE = '23514';
  END IF;
  IF r.status <> 'RECEIVED' OR r.goods_received_at IS NOT NULL THEN
    RAISE EXCEPTION 'RMA_STATE: RMA % is % (goods received %); a return document is attached only while authorized',
      r.rma_no, r.status, r.goods_received_at USING ERRCODE = '23514';
  END IF;
  IF r.return_doc_id IS NOT NULL AND r.return_doc_id <> p_document_id THEN
    SELECT status INTO v_cur FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = r.return_doc_id;
    IF v_cur NOT IN ('DRAFT','CANCELLED_BEFORE_ISSUE') THEN
      RAISE EXCEPTION 'RMA_DOC_ALREADY_ATTACHED: RMA % already has return document % (%)', r.rma_no, r.return_doc_id, v_cur
        USING ERRCODE = '23505';
    END IF;
  END IF;
  IF d.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'RMA_DOC_NOT_DRAFT: attach the return document before finalizing it (it is %)', d.status USING ERRCODE = '23514';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.rma_orders WHERE tenant_id = p_tenant_id AND return_doc_id = p_document_id AND id <> p_rma_id) THEN
    RAISE EXCEPTION 'RMA_DOC_ALREADY_ATTACHED: document % returns another RMA', p_document_id USING ERRCODE = '23505';
  END IF;
  PERFORM ledger._r4a_rma_check_doc(p_tenant_id, p_rma_id, p_document_id);
  UPDATE ledger.rma_orders SET return_doc_id = p_document_id WHERE tenant_id = p_tenant_id AND id = p_rma_id;
END;
$function$;

-- authorize_rma: WRITE sales.rma
CREATE OR REPLACE FUNCTION ledger.authorize_rma(p_tenant_id uuid, p_rma_no character varying, p_rma_kind text, p_customer_id uuid, p_item_id uuid, p_qty_scaled4 bigint, p_warehouse_id uuid, p_source_line_id uuid DEFAULT NULL::uuid, p_serial_no text DEFAULT NULL::text, p_notes text DEFAULT NULL::text)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor  UUID;
  v_whkind TEXT;
  v_ser    BOOLEAN;
  sl       RECORD;
  s        RECORD;
  v_open   BIGINT;
  v_serial TEXT := NULLIF(btrim(p_serial_no), '');
  v_srcdoc UUID;
  v_srcser TEXT;
  v_shipq  BIGINT := 0;
  v_shipdocs UUID[] := '{}';
  v_id     UUID;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'sales.rma',
    p_warehouse_ids => CASE WHEN p_warehouse_id IS NULL THEN NULL ELSE ARRAY[p_warehouse_id] END,
    p_counterparty_id => p_customer_id);   -- L6 S3 (0320): WRITE
  v_actor := ledger._r3_actor(p_tenant_id);
  IF p_rma_kind IS NULL OR p_rma_kind NOT IN ('REPAIR_CUSTOMER_OWNED','WARRANTY_REPLACE','RETURN_CREDIT') THEN
    RAISE EXCEPTION 'RMA_KIND_UNKNOWN: %', p_rma_kind USING ERRCODE = '22023';
  END IF;
  IF p_qty_scaled4 IS NULL OR p_qty_scaled4 <= 0 THEN
    RAISE EXCEPTION 'RMA_QTY_POSITIVE: quantity must be positive' USING ERRCODE = '22023';
  END IF;
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_INVENTORY_COMMERCE', ARRAY[]::date[], ARRAY[]::uuid[]);
  SELECT track_serials INTO v_ser FROM ledger.items WHERE tenant_id = p_tenant_id AND id = p_item_id FOR SHARE;       -- 19
  IF v_ser IS NULL THEN RAISE EXCEPTION 'RMA_ITEM_UNKNOWN: %', p_item_id USING ERRCODE = '23503'; END IF;
  SELECT warehouse_kind INTO v_whkind FROM ledger.warehouses WHERE tenant_id = p_tenant_id AND id = p_warehouse_id AND is_active FOR SHARE;
  IF v_whkind IS NULL THEN RAISE EXCEPTION 'RMA_WAREHOUSE_UNKNOWN: %', p_warehouse_id USING ERRCODE = '23503'; END IF;
  IF v_ser AND v_serial IS NOT NULL THEN
    PERFORM 1 FROM ledger.inventory_serials WHERE tenant_id = p_tenant_id AND item_id = p_item_id AND serial_no = v_serial
       FOR NO KEY UPDATE;                                                                                          -- 19 (serials after items / warehouses)
  END IF;
  IF (p_rma_kind = 'REPAIR_CUSTOMER_OWNED') <> (v_whkind = 'CUSTOMER_REWORK')
     OR (p_rma_kind <> 'REPAIR_CUSTOMER_OWNED' AND v_whkind NOT IN ('REGULAR','QUARANTINE_DAMAGED')) THEN
    RAISE EXCEPTION 'RMA_WAREHOUSE_KIND: % goes to a % warehouse, not %',
      p_rma_kind, CASE WHEN p_rma_kind = 'REPAIR_CUSTOMER_OWNED' THEN 'CUSTOMER_REWORK' ELSE 'REGULAR / QUARANTINE_DAMAGED' END, v_whkind
      USING ERRCODE = '23514';
  END IF;

  IF p_rma_kind <> 'REPAIR_CUSTOMER_OWNED' AND p_source_line_id IS NULL THEN
    RAISE EXCEPTION 'RMA_SOURCE_REQUIRED: % needs the sold document line it returns', p_rma_kind USING ERRCODE = '23514';
  END IF;
  IF p_source_line_id IS NOT NULL THEN
    SELECT dl.*, d.doc_type, d.status AS doc_status, d.customer_id AS doc_customer INTO sl
      FROM ledger.document_lines dl JOIN ledger.documents d ON d.tenant_id = dl.tenant_id AND d.id = dl.document_id
     WHERE dl.tenant_id = p_tenant_id AND dl.id = p_source_line_id;
    -- shipped by the line itself, or (a 305 / 320 billing a delivery note) by the FINALIZED 200 / 205 lines it bills:
    -- those notes are already billed, so a credit note links to the invoice line, never to the note
    IF sl.id IS NOT NULL THEN
      v_shipq := COALESCE(sl.inventory_moved_qty_scaled4, 0);
      v_shipdocs := ARRAY[sl.document_id];
      IF sl.doc_type IN ('305','320') THEN
        SELECT v_shipq + COALESCE(sum(COALESCE(k.linked_qty_scaled4, 0)), 0), v_shipdocs || COALESCE(array_agg(DISTINCT sd.id), '{}')
          INTO v_shipq, v_shipdocs
          FROM ledger.document_line_links k
          JOIN ledger.documents sd ON sd.tenant_id = k.tenant_id AND sd.id = k.source_doc_id
         WHERE k.tenant_id = p_tenant_id AND k.target_line_id = p_source_line_id AND k.link_kind = 'FULFILLMENT'
           AND sd.doc_type IN ('200','205') AND sd.status = 'FINALIZED';
      END IF;
    END IF;
    IF sl.id IS NULL OR sl.doc_status <> 'FINALIZED' OR sl.doc_type NOT IN ('200','205','305','320')
       OR sl.item_id IS DISTINCT FROM p_item_id OR v_shipq <= 0
       OR NOT ledger._r4a_same_customer(p_tenant_id, sl.doc_customer, p_customer_id) THEN
      RAISE EXCEPTION 'RMA_SOURCE_INVALID: the source must be a finalized 200/205/305/320 line of this customer that shipped this item'
        USING ERRCODE = '23514';
    END IF;
    v_srcdoc := sl.document_id;
    v_srcser := NULLIF(btrim(sl.serial_number), '');
    -- 23; concurrent authorizations of one line are also serialised by rank 1 (tenants FOR NO KEY UPDATE in r4_prelock)
    PERFORM 1 FROM ledger.rma_orders WHERE tenant_id = p_tenant_id AND source_line_id = p_source_line_id ORDER BY id FOR NO KEY UPDATE;
    SELECT COALESCE(sum(qty_scaled4), 0) INTO v_open FROM ledger.rma_orders
     WHERE tenant_id = p_tenant_id AND source_line_id = p_source_line_id
       AND NOT (status = 'CLOSED' AND goods_received_at IS NULL);
    IF v_open + p_qty_scaled4 > v_shipq THEN
      RAISE EXCEPTION 'RMA_QTY_EXCEEDS_SOLD: % already authorized of % shipped on the source line; % more refused',
        v_open, v_shipq, p_qty_scaled4 USING ERRCODE = '23514';
    END IF;
  END IF;

  IF v_ser AND p_rma_kind <> 'REPAIR_CUSTOMER_OWNED' THEN
    IF v_serial IS NULL OR p_qty_scaled4 <> 10000 THEN
      RAISE EXCEPTION 'RMA_SERIAL_REQUIRED: a serialized item is authorized one unit at a time, with its serial' USING ERRCODE = '23514';
    END IF;
    SELECT * INTO s FROM ledger.inventory_serials WHERE tenant_id = p_tenant_id AND item_id = p_item_id AND serial_no = v_serial;  -- locked above
    IF s.id IS NULL OR s.status <> 'SHIPPED' OR NOT (s.shipped_document_id = ANY (v_shipdocs))
       OR (v_srcser IS NOT NULL AND v_srcser <> v_serial) THEN
      RAISE EXCEPTION 'RMA_SERIAL_NOT_SHIPPED_ON_SOURCE: serial % was not shipped by the source document', v_serial USING ERRCODE = '23514';
    END IF;
    IF EXISTS (SELECT 1 FROM ledger.rma_orders WHERE tenant_id = p_tenant_id AND item_id = p_item_id AND serial_no = v_serial
                 AND status <> 'CLOSED') THEN
      RAISE EXCEPTION 'RMA_SERIAL_ALREADY_OPEN: serial % already has an open RMA', v_serial USING ERRCODE = '23505';
    END IF;
  END IF;

  INSERT INTO ledger.rma_orders (tenant_id, rma_no, customer_id, warehouse_id, item_id, serial_no, qty_scaled4, rma_kind, status,
    source_doc_id, source_line_id, notes, created_by, authorized_by, authorized_at, goods_received_at)
  VALUES (p_tenant_id, p_rma_no, p_customer_id, p_warehouse_id, p_item_id, v_serial, p_qty_scaled4, p_rma_kind, 'RECEIVED',
    v_srcdoc, p_source_line_id, p_notes, v_actor, v_actor, now(),
    CASE WHEN p_rma_kind = 'REPAIR_CUSTOMER_OWNED' THEN now() END)
  RETURNING id INTO v_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'RMA_AUTHORIZED', 'rma_orders', v_id, v_actor, NULL, NULL,
    jsonb_build_object('rma_no', p_rma_no, 'kind', p_rma_kind, 'qty_scaled4', p_qty_scaled4, 'serial_no', v_serial, 'source_line_id', p_source_line_id));
  RETURN v_id;
END;
$function$;

-- change_inventory_gl_mode_fy_start: IRREVERSIBLE inventory.manage_settings
CREATE OR REPLACE FUNCTION ledger.change_inventory_gl_mode_fy_start(p_tenant_id uuid, p_fiscal_year_id uuid, p_settings jsonb, p_approval_token_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_fy    ledger.fiscal_years%ROWTYPE;
  v_pack  ledger.tenant_enabled_packs%ROWTYPE;
  v_key   TEXT;
BEGIN
  PERFORM ledger.l6_guard_irreversible(
    p_action => 'CHANGE_INVENTORY_GL_MODE',
    p_permission_code => 'inventory.manage_settings');   -- L6 S3 (0320): IRREVERSIBLE
  v_actor := ledger._r3_actor(p_tenant_id);
  IF p_settings IS NULL OR jsonb_typeof(p_settings) <> 'object' OR p_settings = '{}'::jsonb THEN
    RAISE EXCEPTION 'INV_GL_MODE_CHANGE_KEYS: pass inventory_costing_method and/or inventory_gl_mode' USING ERRCODE = '22023';
  END IF;
  FOR v_key IN SELECT jsonb_object_keys(p_settings) LOOP
    IF v_key NOT IN ('inventory_costing_method', 'inventory_gl_mode') THEN
      RAISE EXCEPTION 'INV_GL_MODE_CHANGE_KEYS: only inventory_costing_method / inventory_gl_mode change here (got %)', v_key
        USING ERRCODE = '22023';
    END IF;
  END LOOP;
  SELECT * INTO v_fy FROM ledger.fiscal_years WHERE tenant_id = p_tenant_id AND id = p_fiscal_year_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'INV_FY_UNKNOWN: %', p_fiscal_year_id USING ERRCODE = '23503';
  END IF;
  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[v_fy.start_date], ledger._r4a_pack_accounts(p_tenant_id));  -- 1-5
  SELECT * INTO v_pack FROM ledger.tenant_enabled_packs
   WHERE tenant_id = p_tenant_id AND pack_code = 'PACK_INVENTORY_COMMERCE' AND disabled_at IS NULL FOR UPDATE;      -- 17
  IF NOT FOUND THEN
    RAISE EXCEPTION 'PACK_NOT_ENABLED: PACK_INVENTORY_COMMERCE is not enabled for tenant %', p_tenant_id USING ERRCODE = '42501';
  END IF;
  SELECT * INTO v_fy FROM ledger.fiscal_years WHERE tenant_id = p_tenant_id AND id = p_fiscal_year_id;
  IF v_fy.status <> 'OPEN' THEN
    RAISE EXCEPTION 'INV_FY_NOT_OPEN: fiscal year % is %', v_fy.tax_year, v_fy.status USING ERRCODE = '23514';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.inventory_movements m WHERE m.tenant_id = p_tenant_id AND m.movement_date >= v_fy.start_date) THEN
    RAISE EXCEPTION 'INV_GL_MODE_CHANGE_TOO_LATE: fiscal year % already has inventory movements; the change applies only from the first day of a year with none', v_fy.tax_year
      USING ERRCODE = '23514';
  END IF;
  IF p_settings ? 'inventory_costing_method'
     AND p_settings->>'inventory_costing_method' IS DISTINCT FROM v_pack.inventory_costing_method
     AND EXISTS (SELECT 1 FROM ledger.inventory_movements m WHERE m.tenant_id = p_tenant_id
                  GROUP BY m.item_id, m.valuation_pool HAVING sum(m.qty_delta_scaled4) <> 0) THEN
    RAISE EXCEPTION 'INV_COSTING_CHANGE_WITH_STOCK: switching FIFO <-> MOVING_AVERAGE needs every pool at zero quantity'
      USING ERRCODE = '23514';
  END IF;
  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'CHANGE_INVENTORY_GL_MODE', p_fiscal_year_id, v_actor);  -- 50
  PERFORM ledger._r4_apply_pack_settings(v_pack.id, p_settings, true);
END;
$function$;

-- check_importer_authorization_expiry_alerts: WRITE importer.manage
CREATE OR REPLACE FUNCTION ledger.check_importer_authorization_expiry_alerts(p_tenant_id uuid, p_as_of date DEFAULT CURRENT_DATE)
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

-- close_blanket_order: WRITE sales.blanket_orders
CREATE OR REPLACE FUNCTION ledger.close_blanket_order(p_tenant_id uuid, p_blanket_order_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v_actor UUID; bo RECORD;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'sales.blanket_orders',
    p_counterparty_id => (SELECT COALESCE(l6g_b.customer_id, l6g_b.supplier_id) FROM ledger.blanket_orders l6g_b WHERE l6g_b.tenant_id = ledger.current_tenant_id() AND l6g_b.id = p_blanket_order_id));   -- L6 S3 (0320): WRITE
  v_actor := ledger._r3_actor(p_tenant_id);
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_INVENTORY_COMMERCE', ARRAY[]::date[], ARRAY[]::uuid[]);
  PERFORM ledger._r4a_blanket_lock(p_tenant_id, p_blanket_order_id, false);
  SELECT * INTO bo FROM ledger.blanket_orders WHERE tenant_id = p_tenant_id AND id = p_blanket_order_id;
  IF bo.id IS NULL THEN RAISE EXCEPTION 'BLANKET_REF_INVALID: %', p_blanket_order_id USING ERRCODE = '23503'; END IF;
  IF bo.status = 'CLOSED' THEN RETURN; END IF;
  UPDATE ledger.blanket_orders SET status = 'CLOSED' WHERE tenant_id = p_tenant_id AND id = p_blanket_order_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'BLANKET_ORDER_CLOSED', 'blanket_orders', p_blanket_order_id, v_actor, NULL, NULL,
    jsonb_build_object('blanket_no', bo.blanket_no, 'previous_status', bo.status));
END;
$function$;

-- complete_warehouse_assembly: IRREVERSIBLE inventory.post_stock
CREATE OR REPLACE FUNCTION ledger.complete_warehouse_assembly(p_tenant_id uuid, p_assembly_id uuid, p_actual_qty_scaled4 bigint, p_approval_token_id uuid)
 RETURNS bigint
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  wa      ledger.warehouse_assemblies%ROWTYPE;
  v_pool  TEXT;
  v_items UUID[];
  v_lots  UUID[];
  v_keys  JSONB;
  l       RECORD;
  mv      RECORD;
  v_q     BIGINT;
  v_tot   BIGINT := 0;
  v_trueup BIGINT := 0;
  v_je    UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible(
    p_action => 'COMPLETE_WAREHOUSE_ASSEMBLY',
    p_permission_code => 'inventory.post_stock',
    p_warehouse_ids => (SELECT array_agg(l6g_x.warehouse_id) FROM ledger.warehouse_assemblies l6g_x WHERE l6g_x.tenant_id = ledger.current_tenant_id() AND l6g_x.id = p_assembly_id AND l6g_x.warehouse_id IS NOT NULL));   -- L6 S3 (0320): IRREVERSIBLE
  v_actor := ledger._r3_actor(p_tenant_id);
  PERFORM ledger._r4a_cfg(p_tenant_id);
  IF p_actual_qty_scaled4 IS NULL OR p_actual_qty_scaled4 <= 0 THEN
    RAISE EXCEPTION 'INV_ASSEMBLY_QTY: the assembled quantity must be positive' USING ERRCODE = '22023';
  END IF;
  SELECT * INTO wa FROM ledger.warehouse_assemblies WHERE tenant_id = p_tenant_id AND id = p_assembly_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'INV_ASSEMBLY_UNKNOWN: %', p_assembly_id USING ERRCODE = '23503';
  END IF;
  SELECT valuation_pool INTO v_pool FROM ledger.warehouses WHERE tenant_id = p_tenant_id AND id = wa.warehouse_id;
  SELECT array_agg(DISTINCT z.i ORDER BY z.i) INTO v_items
    FROM (SELECT wa.kit_item_id AS i UNION SELECT al.component_item_id FROM ledger.warehouse_assembly_lines al
           WHERE al.tenant_id = p_tenant_id AND al.assembly_id = wa.id) z;
  SELECT array_agg(DISTINCT z.lot) INTO v_lots
    FROM (SELECT wa.output_lot_id AS lot UNION SELECT al.lot_id FROM ledger.warehouse_assembly_lines al
           WHERE al.tenant_id = p_tenant_id AND al.assembly_id = wa.id) z WHERE z.lot IS NOT NULL;
  PERFORM ledger._r4a_rpc_lock(p_tenant_id, v_actor, ARRAY[wa.assembly_date], v_items,
                               array_fill(v_pool, ARRAY[cardinality(v_items)]), ARRAY[wa.warehouse_id], v_lots);
  SELECT * INTO wa FROM ledger.warehouse_assemblies WHERE tenant_id = p_tenant_id AND id = p_assembly_id FOR NO KEY UPDATE;   -- 23
  IF wa.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'INV_ASSEMBLY_STATE: assembly % is %', wa.assembly_no, wa.status USING ERRCODE = '55000';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger.warehouse_assembly_lines al WHERE al.tenant_id = p_tenant_id AND al.assembly_id = wa.id) THEN
    RAISE EXCEPTION 'INV_ASSEMBLY_NO_LINES: assembly % has no components', wa.assembly_no USING ERRCODE = '23514';
  END IF;
  SELECT jsonb_agg(jsonb_build_object('item_id', z.i, 'warehouse_id', wa.warehouse_id, 'lot_id', z.lot)) INTO v_keys
    FROM (SELECT wa.kit_item_id AS i, wa.output_lot_id AS lot
          UNION SELECT al.component_item_id, al.lot_id FROM ledger.warehouse_assembly_lines al
                 WHERE al.tenant_id = p_tenant_id AND al.assembly_id = wa.id) z;
  PERFORM ledger.r4_lock_stock_balances(p_tenant_id, v_keys);                                        -- 30

  FOR l IN SELECT al.* FROM ledger.warehouse_assembly_lines al
            WHERE al.tenant_id = p_tenant_id AND al.assembly_id = wa.id ORDER BY al.line_no LOOP
    v_q := COALESCE(l.actual_consumed_qty_scaled4,
                    ledger._r4a_rdiv(l.planned_qty_scaled4::numeric * p_actual_qty_scaled4, wa.planned_qty_scaled4));
    IF v_q <= 0 THEN
      RAISE EXCEPTION 'INV_ASSEMBLY_QTY: line % consumes nothing', l.line_no USING ERRCODE = '22023';
    END IF;
    SELECT * INTO mv FROM ledger._r4a_move(p_tenant_id, v_actor, wa.assembly_date, 'ASSEMBLY_OUT_910', l.component_item_id,
      wa.warehouse_id, l.lot_id, -v_q, NULL, NULL, NULL, p_assembly => wa.id, p_reason => 'assembly ' || wa.assembly_no);
    UPDATE ledger.warehouse_assembly_lines
       SET actual_consumed_qty_scaled4 = v_q, consumed_cost_agorot = -mv.value_delta, out_movement_id = mv.movement_id
     WHERE tenant_id = p_tenant_id AND id = l.id;
    v_tot := v_tot - mv.value_delta;
  END LOOP;
  SELECT * INTO mv FROM ledger._r4a_move(p_tenant_id, v_actor, wa.assembly_date, 'ASSEMBLY_IN_900', wa.kit_item_id, wa.warehouse_id,
    wa.output_lot_id, p_actual_qty_scaled4, v_tot, NULL, NULL, p_assembly => wa.id, p_reason => 'assembly ' || wa.assembly_no);
  v_trueup := COALESCE(mv.cogs_trueup, 0);

  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'COMPLETE_ASSEMBLY', wa.id, v_actor);  -- 50
  -- components and kit share the warehouse's pool account, so the stock legs net to zero; a WAREHOUSE_ASSEMBLY entry is
  -- posted only when the kit receipt settles an open kit shortfall (provisional COGS true-up)
  IF v_trueup <> 0 AND (ledger._r4a_cfg(p_tenant_id)).inventory_gl_mode = 'PERPETUAL' THEN
    v_je := (ledger._r4a_post_gl(p_tenant_id, v_actor, wa.assembly_date, NULL, 'ASM:' || wa.id::text, 'Assembly ' || wa.assembly_no,
               ARRAY['WAREHOUSE_ASSEMBLY', 'WAREHOUSE_ASSEMBLY'],
               ARRAY[ledger._r4a_role(p_tenant_id, 'COGS_DEFAULT'), ledger._r4a_inventory_account(p_tenant_id, v_pool)],
               ARRAY[v_trueup, -v_trueup], 'warehouse_assemblies') ->> 'WAREHOUSE_ASSEMBLY')::uuid;
  END IF;
  UPDATE ledger.warehouse_assemblies
     SET status = 'COMPLETED', actual_qty_scaled4 = p_actual_qty_scaled4, total_components_cost_agorot = v_tot, assembly_je_id = v_je,
         approval_token_id = p_approval_token_id, completed_by = v_actor, completed_at = now(), revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = wa.id;
  RETURN v_tot;
END;
$function$;

-- disable_pack: IRREVERSIBLE inventory.manage_settings
CREATE OR REPLACE FUNCTION ledger.disable_pack(p_tenant_id uuid, p_pack_code text, p_approval_token_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_id    UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible(
    p_action => 'DISABLE_PACK',
    p_permission_code => 'inventory.manage_settings');   -- L6 S3 (0320): IRREVERSIBLE
  v_actor := ledger._r4_pack_admin_prelude(p_tenant_id, p_pack_code);
  SELECT id INTO v_id FROM ledger.tenant_enabled_packs
   WHERE tenant_id = p_tenant_id AND pack_code = p_pack_code AND disabled_at IS NULL;
  IF v_id IS NULL THEN
    RAISE EXCEPTION 'PACK_NOT_ENABLED: %', p_pack_code USING ERRCODE = '42501';
  END IF;
  IF p_pack_code = 'PACK_INVENTORY_COMMERCE' AND ledger.pack_enabled(p_tenant_id, 'PACK_IMPORT_LANDED_COST') THEN
    RAISE EXCEPTION 'PACK_DEPENDENCY_ACTIVE: disable PACK_IMPORT_LANDED_COST first' USING ERRCODE = '42501';
  END IF;
  PERFORM ledger.r4_before_disable_pack(p_tenant_id, p_pack_code);   -- pack hook (0036 stub; packs refuse open work)
  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'DISABLE_PACK',
                                   ledger.pack_token_target(p_tenant_id, p_pack_code), v_actor);
  UPDATE ledger.tenant_enabled_packs SET disabled_at = now(), disabled_by = v_actor WHERE id = v_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'PACK_DISABLED', 'tenant_enabled_packs', v_id, v_actor, NULL, NULL,
    jsonb_build_object('pack_code', p_pack_code, 'approval_token_id', p_approval_token_id));
END;
$function$;

-- edi_price_check: READ pricing.read
CREATE OR REPLACE FUNCTION ledger.edi_price_check(p_tenant_id uuid, p_customer_id uuid, p_customer_sku text, p_unit_price_micros bigint, p_date date, p_qty_scaled4 bigint DEFAULT 10000)
 RETURNS TABLE(item_id uuid, expected_unit_price_micros bigint, expected_source text, deviation_bps bigint, tolerance_bps integer, is_price_exception boolean)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  ci    RECORD;
  v_exp BIGINT;
  v_src TEXT;
  v_tol INTEGER;
  v_dif NUMERIC;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'pricing.read',
    p_counterparty_id => p_customer_id);   -- L6 S3 (0320): READ
  PERFORM ledger.require_tenant(p_tenant_id);
  IF p_unit_price_micros IS NULL OR p_unit_price_micros < 0 THEN
    RAISE EXCEPTION 'EDI_BAD_PRICE: %', p_unit_price_micros USING ERRCODE = '22023';
  END IF;
  SELECT c.* INTO ci FROM ledger.customer_item_codes c
   WHERE c.tenant_id = p_tenant_id AND c.customer_id = p_customer_id AND c.is_active
     AND (c.customer_sku = p_customer_sku OR c.customer_barcode = p_customer_sku)
   ORDER BY (c.customer_sku = p_customer_sku) DESC, c.id LIMIT 1;
  IF ci.id IS NULL THEN
    RAISE EXCEPTION 'EDI_SKU_UNKNOWN: customer % code %', p_customer_id, p_customer_sku USING ERRCODE = '23503';
  END IF;
  v_tol := COALESCE(ci.price_tolerance_bps, 0);
  IF ci.expected_unit_price_micros IS NOT NULL THEN
    v_exp := ci.expected_unit_price_micros; v_src := 'CUSTOMER_ITEM_CODE';
  ELSE
    SELECT r.unit_price_micros, r.price_source INTO v_exp, v_src
      FROM ledger.resolve_item_price(p_tenant_id, p_customer_id, ci.item_id, p_date, p_qty_scaled4, ci.uom_name) r;
  END IF;
  IF v_exp IS NULL THEN
    RETURN QUERY SELECT ci.item_id, NULL::bigint, 'NONE'::text, NULL::bigint, v_tol, true;
    RETURN;
  END IF;
  v_dif := abs(p_unit_price_micros::numeric - v_exp);
  RETURN QUERY SELECT ci.item_id, v_exp, v_src,
    CASE WHEN v_exp = 0 THEN NULL ELSE ledger._r4a_rdiv(v_dif * 10000, v_exp) END,
    v_tol, v_dif * 10000 > v_tol::numeric * v_exp;
END;
$function$;

-- enable_pack: IRREVERSIBLE inventory.manage_settings
CREATE OR REPLACE FUNCTION ledger.enable_pack(p_tenant_id uuid, p_pack_code text, p_settings jsonb, p_approval_token_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_row   ledger.tenant_enabled_packs%ROWTYPE;
BEGIN
  PERFORM ledger.l6_guard_irreversible(
    p_action => 'ENABLE_PACK',
    p_permission_code => 'inventory.manage_settings');   -- L6 S3 (0320): IRREVERSIBLE
  v_actor := ledger._r4_pack_admin_prelude(p_tenant_id, p_pack_code);
  SELECT * INTO v_row FROM ledger.tenant_enabled_packs WHERE tenant_id = p_tenant_id AND pack_code = p_pack_code;
  IF FOUND AND v_row.disabled_at IS NULL THEN
    RAISE EXCEPTION 'PACK_ALREADY_ENABLED: %', p_pack_code USING ERRCODE = '23505';
  END IF;
  IF p_pack_code = 'PACK_IMPORT_LANDED_COST' AND NOT ledger.pack_enabled(p_tenant_id, 'PACK_INVENTORY_COMMERCE') THEN
    RAISE EXCEPTION 'PACK_DEPENDENCY_MISSING: PACK_IMPORT_LANDED_COST requires PACK_INVENTORY_COMMERCE' USING ERRCODE = '42501';
  END IF;
  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'ENABLE_PACK',
                                   ledger.pack_token_target(p_tenant_id, p_pack_code), v_actor);        -- rank 50
  IF v_row.id IS NULL THEN
    PERFORM ledger._r4_apply_pack_settings(NULL, p_settings, true);   -- key validation only
    INSERT INTO ledger.tenant_enabled_packs (tenant_id, pack_code, enabled_by, approval_token_id,
      inventory_costing_method, inventory_gl_mode, import_receipt_rate_source,
      depreciation_proration_mode, disposal_vat_policy, allow_negative_stock)
    VALUES (p_tenant_id, p_pack_code, v_actor, p_approval_token_id,
      CASE WHEN p_pack_code = 'PACK_INVENTORY_COMMERCE' THEN COALESCE(p_settings->>'inventory_costing_method', 'MOVING_AVERAGE') END,
      CASE WHEN p_pack_code = 'PACK_INVENTORY_COMMERCE' THEN COALESCE(p_settings->>'inventory_gl_mode', 'PERPETUAL') END,
      p_settings->>'import_receipt_rate_source', p_settings->>'depreciation_proration_mode',
      p_settings->>'disposal_vat_policy', COALESCE((p_settings->>'allow_negative_stock')::boolean, false))
    RETURNING * INTO v_row;
  ELSE
    UPDATE ledger.tenant_enabled_packs
       SET enabled_by = v_actor, approval_token_id = p_approval_token_id, enabled_at = now(),
           disabled_at = NULL, disabled_by = NULL
     WHERE id = v_row.id;
    PERFORM ledger._r4_apply_pack_settings(v_row.id, p_settings, true);
  END IF;
  PERFORM ledger.append_audit_event(p_tenant_id, 'PACK_ENABLED', 'tenant_enabled_packs', v_row.id, v_actor, NULL, NULL,
    jsonb_build_object('pack_code', p_pack_code, 'settings', COALESCE(p_settings, '{}'::jsonb), 'approval_token_id', p_approval_token_id));
  RETURN v_row.id;
END;
$function$;

-- expire_blanket_orders: WRITE sales.blanket_orders
CREATE OR REPLACE FUNCTION ledger.expire_blanket_orders(p_tenant_id uuid, p_as_of date)
 RETURNS integer
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v_actor UUID; r RECORD; v_n INT := 0;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'sales.blanket_orders');   -- L6 S3 (0320): WRITE
  v_actor := ledger._r3_actor(p_tenant_id);
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_INVENTORY_COMMERCE', ARRAY[]::date[], ARRAY[]::uuid[]);
  FOR r IN SELECT id FROM ledger.blanket_orders
            WHERE tenant_id = p_tenant_id AND status = 'ACTIVE' AND valid_to < p_as_of ORDER BY id FOR NO KEY UPDATE LOOP   -- 23
    UPDATE ledger.blanket_orders SET status = 'EXPIRED' WHERE tenant_id = p_tenant_id AND id = r.id;
    PERFORM ledger.append_audit_event(p_tenant_id, 'BLANKET_ORDER_EXPIRED', 'blanket_orders', r.id, v_actor, NULL, NULL,
      jsonb_build_object('as_of', p_as_of));
    v_n := v_n + 1;
  END LOOP;
  RETURN v_n;
END;
$function$;

-- finalize_document: IRREVERSIBLE docs.finalize_invoice
CREATE OR REPLACE FUNCTION ledger.finalize_document(p_tenant_id uuid, p_doc_id uuid, p_actor_user_id uuid, p_api_key_id uuid DEFAULT NULL::uuid, p_approval_token_id uuid DEFAULT NULL::uuid, p_override_token_id uuid DEFAULT NULL::uuid)
 RETURNS TABLE(final_status text, doc_no character varying, journal_entry_no bigint, shaam_allocation_id uuid)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_core_override UUID := p_override_token_id;
BEGIN
  PERFORM ledger.l6_guard_irreversible(
    p_action => 'FINALIZE_DOCUMENT',
    p_permission_code => 'docs.finalize_invoice',
    p_branch_id => (SELECT l6g_d.branch_id FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_doc_id),
    p_warehouse_ids => (SELECT array_agg(DISTINCT l6g_z.w ORDER BY l6g_z.w) FROM (SELECT l6g_l.warehouse_id AS w FROM ledger.document_lines l6g_l WHERE l6g_l.tenant_id = ledger.current_tenant_id() AND l6g_l.document_id = p_doc_id UNION SELECT l6g_l.to_warehouse_id FROM ledger.document_lines l6g_l WHERE l6g_l.tenant_id = ledger.current_tenant_id() AND l6g_l.document_id = p_doc_id) l6g_z WHERE l6g_z.w IS NOT NULL),
    p_doc_type => (SELECT l6g_d.doc_type::text FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_doc_id),
    p_amount_agorot => (SELECT l6g_d.total_inc_vat_agorot FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_doc_id),
    p_counterparty_id => (SELECT COALESCE(l6g_d.customer_id, l6g_d.supplier_id) FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_doc_id));   -- L6 S3 (0320): IRREVERSIBLE
  -- Pack A: canonical ranks 1..19 before the core touches series (25) / documents (26)
  IF ledger._r4a_doc_prelock(p_tenant_id, p_doc_id, p_actor_user_id) THEN
    -- hand the actor and an OVERRIDE_NEGATIVE_STOCK token to the stock hooks (transaction-local);
    -- that token kind means nothing to the core, so the core does not see it
    PERFORM set_config('r4a.actor', p_actor_user_id::text, true);
    IF p_override_token_id IS NOT NULL AND EXISTS (
         SELECT 1 FROM ledger.approval_tokens WHERE tenant_id = p_tenant_id AND id = p_override_token_id
            AND action_type = 'OVERRIDE_NEGATIVE_STOCK') THEN
      PERFORM 1 FROM ledger.users u JOIN ledger.approval_tokens t ON t.tenant_id = u.tenant_id AND t.approved_by = u.id
       WHERE t.tenant_id = p_tenant_id AND t.id = p_override_token_id FOR SHARE OF u;                     -- rank 2 (approver)
      PERFORM set_config('r4a.override_token', p_override_token_id::text, true);
      v_core_override := NULL;
    -- 0151: an OVERRIDE_BELOW_COST token goes to the below-cost guard (#56), also hidden from the core
    ELSIF p_override_token_id IS NOT NULL AND EXISTS (
         SELECT 1 FROM ledger.approval_tokens WHERE tenant_id = p_tenant_id AND id = p_override_token_id
            AND action_type = 'OVERRIDE_BELOW_COST') THEN
      PERFORM 1 FROM ledger.users u JOIN ledger.approval_tokens t ON t.tenant_id = u.tenant_id AND t.approved_by = u.id
       WHERE t.tenant_id = p_tenant_id AND t.id = p_override_token_id FOR SHARE OF u;                     -- rank 2 (approver)
      PERFORM set_config('r4a.below_cost_token', p_override_token_id::text, true);
      v_core_override := NULL;
    END IF;
  END IF;
  RETURN QUERY SELECT * FROM ledger._r2_finalize_document_core(
    p_tenant_id, p_doc_id, p_actor_user_id, p_api_key_id, p_approval_token_id, v_core_override);
  PERFORM set_config('r4a.override_token', '', true);
  PERFORM set_config('r4a.below_cost_token', '', true);   -- 0151
END;
$function$;

-- inventory_valuation_asof: READ inventory.read
CREATE OR REPLACE FUNCTION ledger.inventory_valuation_asof(p_tenant_id uuid, p_as_of date)
 RETURNS TABLE(item_id uuid, valuation_pool text, qty_scaled4 bigint, total_value_agorot bigint, unit_cost_micros bigint)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'inventory.read');   -- L6 S3 (0320): READ
  PERFORM ledger.require_tenant(p_tenant_id);
  RETURN QUERY
  SELECT k.item_id, k.valuation_pool, s.qty, s.value,
         CASE WHEN s.qty > 0 AND s.value > 0 THEN ledger._r4a_rdiv(s.value::numeric * 100000000, s.qty) ELSE 0 END
    FROM (SELECT DISTINCT m.item_id, m.valuation_pool FROM ledger.inventory_movements m
           WHERE m.tenant_id = p_tenant_id AND m.valuation_pool IN ('NON_BONDED', 'BONDED') AND m.movement_date <= p_as_of) k
    CROSS JOIN LATERAL ledger._r4a_pool_state_asof(p_tenant_id, k.item_id, k.valuation_pool, p_as_of) s
   ORDER BY k.item_id, k.valuation_pool;
END;
$function$;

-- link_blanket_release: WRITE sales.blanket_orders
CREATE OR REPLACE FUNCTION ledger.link_blanket_release(p_tenant_id uuid, p_document_line_id uuid, p_blanket_order_line_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v_actor UUID; bl RECORD; d RECORD; v_id UUID;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'sales.blanket_orders',
    p_counterparty_id => (SELECT COALESCE(l6g_b.customer_id, l6g_b.supplier_id) FROM ledger.blanket_orders l6g_b WHERE l6g_b.tenant_id = ledger.current_tenant_id() AND l6g_b.id = (SELECT l6g_bl.blanket_order_id FROM ledger.blanket_order_lines l6g_bl WHERE l6g_bl.tenant_id = ledger.current_tenant_id() AND l6g_bl.id = p_blanket_order_line_id)));   -- L6 S3 (0320): WRITE
  v_actor := ledger._r3_actor(p_tenant_id);
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_INVENTORY_COMMERCE', ARRAY[]::date[], ARRAY[]::uuid[]);
  SELECT * INTO bl FROM ledger.blanket_order_lines WHERE tenant_id = p_tenant_id AND id = p_blanket_order_line_id;
  IF bl.id IS NULL THEN RAISE EXCEPTION 'BLANKET_REF_INVALID: blanket line % not found', p_blanket_order_line_id USING ERRCODE = '23503'; END IF;
  PERFORM ledger._r4a_blanket_lock(p_tenant_id, bl.blanket_order_id, false);                                       -- 23
  SELECT dd.* INTO d FROM ledger.documents dd JOIN ledger.document_lines dl ON dl.tenant_id = dd.tenant_id AND dl.document_id = dd.id
   WHERE dl.tenant_id = p_tenant_id AND dl.id = p_document_line_id FOR NO KEY UPDATE OF dd;                       -- 26
  IF d.id IS NULL THEN RAISE EXCEPTION 'BLANKET_REF_INVALID: document line % not found', p_document_line_id USING ERRCODE = '23503'; END IF;
  IF d.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'BLANKET_DOC_NOT_DRAFT: only DRAFT document lines are linked (document is %)', d.status USING ERRCODE = '23514';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.r4a_blanket_releases WHERE tenant_id = p_tenant_id AND document_line_id = p_document_line_id) THEN
    RAISE EXCEPTION 'BLANKET_LINE_ALREADY_LINKED: document line % already calls off a blanket line', p_document_line_id USING ERRCODE = '23505';
  END IF;
  PERFORM 1 FROM ledger._r4a_blanket_validate(p_tenant_id, NULL, p_document_line_id, p_blanket_order_line_id, false);
  INSERT INTO ledger.r4a_blanket_releases (tenant_id, blanket_order_id, blanket_order_line_id, document_id, document_line_id, linked_by)
  VALUES (p_tenant_id, bl.blanket_order_id, p_blanket_order_line_id, d.id, p_document_line_id, v_actor)
  RETURNING id INTO v_id;
  RETURN v_id;
END;
$function$;

-- lock_stock_count_for_review: WRITE inventory.move
CREATE OR REPLACE FUNCTION ledger.lock_stock_count_for_review(p_tenant_id uuid, p_stock_count_id uuid)
 RETURNS integer
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  sc      ledger.stock_counts%ROWTYPE;
  v_pool  TEXT;
  v_items UUID[];
  v_cut   BIGINT;
  v_n     INTEGER;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'inventory.move',
    p_warehouse_ids => (SELECT array_agg(l6g_x.warehouse_id) FROM ledger.stock_counts l6g_x WHERE l6g_x.tenant_id = ledger.current_tenant_id() AND l6g_x.id = p_stock_count_id AND l6g_x.warehouse_id IS NOT NULL));   -- L6 S3 (0320): WRITE
  v_actor := ledger._r3_actor(p_tenant_id);
  PERFORM ledger._r4a_cfg(p_tenant_id);
  SELECT * INTO sc FROM ledger.stock_counts WHERE tenant_id = p_tenant_id AND id = p_stock_count_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'INV_COUNT_UNKNOWN: %', p_stock_count_id USING ERRCODE = '23503';
  END IF;
  SELECT valuation_pool INTO v_pool FROM ledger.warehouses WHERE tenant_id = p_tenant_id AND id = sc.warehouse_id;
  SELECT array_agg(DISTINCT z.i ORDER BY z.i) INTO v_items
    FROM (SELECT m.item_id AS i FROM ledger.inventory_movements m WHERE m.tenant_id = p_tenant_id AND m.warehouse_id = sc.warehouse_id
          UNION SELECT l.item_id FROM ledger.stock_count_lines l WHERE l.tenant_id = p_tenant_id AND l.stock_count_id = sc.id) z;
  v_items := COALESCE(v_items, '{}');
  PERFORM ledger._r4a_rpc_lock(p_tenant_id, v_actor, ARRAY[sc.count_date], v_items,
                               array_fill(v_pool, ARRAY[cardinality(v_items)]), ARRAY[sc.warehouse_id], NULL);
  SELECT * INTO sc FROM ledger.stock_counts WHERE tenant_id = p_tenant_id AND id = p_stock_count_id FOR NO KEY UPDATE;   -- 23
  IF sc.status NOT IN ('DRAFT', 'COUNTING') THEN
    RAISE EXCEPTION 'INV_COUNT_STATE: count % is %', sc.count_no, sc.status USING ERRCODE = '55000';
  END IF;
  v_cut := COALESCE((SELECT max(m.movement_seq) FROM ledger.inventory_movements m WHERE m.tenant_id = p_tenant_id), 0);

  DELETE FROM ledger.stock_count_reconciliations WHERE tenant_id = p_tenant_id AND stock_count_id = sc.id;
  -- owned stock: sheets consolidated per (item, lot); an ANNUAL_YEAR_END count also lists every item the system holds
  -- at cutoff, counted or not (counted = 0). Cycle / ad-hoc counts cover only what was counted.
  INSERT INTO ledger.stock_count_reconciliations (tenant_id, stock_count_id, item_id, lot_id, ownership_kind,
    total_counted_qty_scaled4, system_qty_at_cutoff_scaled4, roll_delta_to_bs_date_scaled4, server_unit_cost_micros,
    variance_value_agorot, explanation)
  WITH counted AS (
         SELECT l.item_id, l.lot_id, sum(l.counted_qty_scaled4)::bigint AS q
           FROM ledger.stock_count_lines l JOIN ledger.items i ON i.tenant_id = l.tenant_id AND i.id = l.item_id
          WHERE l.tenant_id = p_tenant_id AND l.stock_count_id = sc.id
            AND COALESCE(l.condition_code, 'GOOD') <> 'CONSIGNMENT_THIRD_PARTY'
            AND i.item_kind IN ('STOCK', 'PRE_ASSEMBLED_KIT')
          GROUP BY l.item_id, l.lot_id),
       sys AS (
         SELECT m.item_id, m.lot_id, sum(m.qty_delta_scaled4)::bigint AS q,
                sum(CASE WHEN m.movement_date > sc.balance_sheet_date THEN m.qty_delta_scaled4 ELSE 0 END)::bigint AS after_bs
           FROM ledger.inventory_movements m
          WHERE m.tenant_id = p_tenant_id AND m.warehouse_id = sc.warehouse_id AND m.movement_seq <= v_cut
          GROUP BY m.item_id, m.lot_id),
       keys AS (SELECT item_id, lot_id FROM counted
                UNION SELECT item_id, lot_id FROM sys WHERE q <> 0 AND sc.count_kind = 'ANNUAL_YEAR_END')
  SELECT p_tenant_id, sc.id, k.item_id, k.lot_id, 'OWNED', COALESCE(c.q, 0), COALESCE(s.q, 0), -COALESCE(s.after_bs, 0),
         u.unit, ledger._r4a_rdiv(u.unit::numeric * (COALESCE(c.q, 0) - COALESCE(s.q, 0)), 100000000),
         CASE WHEN c.item_id IS NULL THEN 'AUTO: on no count sheet, counted as 0'
              WHEN COALESCE(c.q, 0) <> COALESCE(s.q, 0) THEN 'AUTO: variance against cutoff ' || v_cut END
    FROM keys k
    LEFT JOIN counted c ON c.item_id = k.item_id AND c.lot_id IS NOT DISTINCT FROM k.lot_id
    LEFT JOIN sys s ON s.item_id = k.item_id AND s.lot_id IS NOT DISTINCT FROM k.lot_id
    CROSS JOIN LATERAL (SELECT CASE WHEN ps.qty > 0 AND ps.value >= 0 THEN ledger._r4a_rdiv(ps.value::numeric * 100000000, ps.qty)
                                    ELSE ledger._r4a_last_unit_cost(p_tenant_id, k.item_id, v_pool) END AS unit
                          FROM ledger._r4a_pool_state(p_tenant_id, k.item_id, v_pool) ps) u;
  -- third-party consignment: recorded, never valued, never adjusted
  INSERT INTO ledger.stock_count_reconciliations (tenant_id, stock_count_id, item_id, lot_id, ownership_kind,
    total_counted_qty_scaled4, system_qty_at_cutoff_scaled4, roll_delta_to_bs_date_scaled4, server_unit_cost_micros,
    variance_value_agorot, explanation)
  SELECT p_tenant_id, sc.id, l.item_id, l.lot_id, 'CONSIGNMENT_THIRD_PARTY', sum(l.counted_qty_scaled4), 0, 0, 0, 0,
         left('Held for ' || max(l.consignment_owner_name), 100)
    FROM ledger.stock_count_lines l
   WHERE l.tenant_id = p_tenant_id AND l.stock_count_id = sc.id AND l.condition_code = 'CONSIGNMENT_THIRD_PARTY'
   GROUP BY l.item_id, l.lot_id;

  SELECT count(*) INTO v_n FROM ledger.stock_count_reconciliations WHERE tenant_id = p_tenant_id AND stock_count_id = sc.id;
  UPDATE ledger.stock_counts SET status = 'LOCKED_FOR_REVIEW', cutoff_movement_seq = v_cut
   WHERE tenant_id = p_tenant_id AND id = sc.id;
  RETURN v_n;
END;
$function$;

-- m100_inventory_rows: READ inventory.read
CREATE OR REPLACE FUNCTION ledger.m100_inventory_rows(p_tenant_id uuid, p_fiscal_year_id uuid)
 RETURNS TABLE(item_id uuid, internal_sku text, item_name text, valuation_pool text, qty_scaled4 bigint, unit_cost_agorot bigint, total_value_agorot bigint)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v_start DATE; v_end DATE; r RECORD;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'inventory.read');   -- L6 S3 (0320): READ
  PERFORM ledger.require_tenant(p_tenant_id);
  SELECT start_date, end_date INTO v_start, v_end FROM ledger.fiscal_years WHERE tenant_id = p_tenant_id AND id = p_fiscal_year_id;
  IF v_end IS NULL THEN
    RAISE EXCEPTION 'M100_FY_UNKNOWN: %', p_fiscal_year_id USING ERRCODE = '23503';
  END IF;
  -- pre-flight: nothing is returned if any field overflows
  SELECT v.item_id, v.total_value_agorot INTO r FROM ledger.inventory_valuation_asof(p_tenant_id, v_end) v
   WHERE abs(v.total_value_agorot) > 9999999999 OR v.unit_cost_micros / 10000 > 9999999999 LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'M100_FIELD_OVERFLOW: item % value % agorot exceeds the 9(8)v99 field', r.item_id, r.total_value_agorot
      USING ERRCODE = '22003';
  END IF;
  RETURN QUERY
  SELECT x.item_id, x.internal_sku, x.item_name, x.valuation_pool, x.qty_scaled4, x.unit_cost_agorot, x.total_value_agorot FROM (
    SELECT v.item_id, i.internal_sku::text AS internal_sku, i.item_name::text AS item_name, v.valuation_pool, v.qty_scaled4,
           CASE WHEN v.qty_scaled4 > 0 THEN ledger._r4a_rdiv(v.total_value_agorot::numeric * 10000, v.qty_scaled4) ELSE 0 END AS unit_cost_agorot,
           v.total_value_agorot
      FROM ledger.inventory_valuation_asof(p_tenant_id, v_end) v
      JOIN ledger.items i ON i.tenant_id = p_tenant_id AND i.id = v.item_id
    UNION ALL
    SELECT i.id, i.internal_sku::text, i.item_name::text, 'NON_BONDED'::text, 0::bigint, 0::bigint, 0::bigint
      FROM ledger.items i
     WHERE i.tenant_id = p_tenant_id AND i.item_kind = 'VIRTUAL_KIT'
       AND EXISTS (SELECT 1 FROM ledger.document_lines dl JOIN ledger.documents d ON d.tenant_id = dl.tenant_id AND d.id = dl.document_id
                    WHERE dl.tenant_id = p_tenant_id AND dl.item_id = i.id AND d.status = 'FINALIZED'
                      AND d.doc_date BETWEEN v_start AND v_end)) x
   ORDER BY x.internal_sku, x.valuation_pool;
END;
$function$;

-- post_inventory_nrv_writedown: IRREVERSIBLE inventory.post_valuation
CREATE OR REPLACE FUNCTION ledger.post_inventory_nrv_writedown(p_tenant_id uuid, p_item_id uuid, p_valuation_pool text, p_as_of_date date, p_net_realizable_value_agorot bigint, p_evidence_reason text, p_approval_token_id uuid, p_stock_count_id uuid DEFAULT NULL::uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  c       ledger.tenant_enabled_packs%ROWTYPE;
  v_id    UUID := ledger.gen_uuid_v7();
  st      RECORD;
  v_wd    BIGINT;
  v_tot   BIGINT;
  v_alloc BIGINT := 0;
  v_part  BIGINT;
  ly      RECORD;
  v_je    UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible(
    p_action => 'POST_INVENTORY_NRV_WRITEDOWN',
    p_permission_code => 'inventory.post_valuation');   -- L6 S3 (0320): IRREVERSIBLE
  v_actor := ledger._r3_actor(p_tenant_id);
  c := ledger._r4a_cfg(p_tenant_id);
  IF p_valuation_pool IS NULL OR p_valuation_pool NOT IN ('NON_BONDED', 'BONDED') THEN
    RAISE EXCEPTION 'INV_POOL_UNKNOWN: %', p_valuation_pool USING ERRCODE = '22023';
  END IF;
  PERFORM ledger._r4a_rpc_lock(p_tenant_id, v_actor, ARRAY[p_as_of_date], ARRAY[p_item_id], ARRAY[p_valuation_pool], NULL, NULL);
  IF EXISTS (SELECT 1 FROM ledger.inventory_movements m WHERE m.tenant_id = p_tenant_id AND m.item_id = p_item_id
                AND m.valuation_pool = p_valuation_pool AND m.movement_date > p_as_of_date) THEN
    RAISE EXCEPTION 'INV_NRV_BACKDATED: the pool moved after %', p_as_of_date USING ERRCODE = '23514';
  END IF;
  SELECT * INTO st FROM ledger._r4a_pool_state(p_tenant_id, p_item_id, p_valuation_pool);
  IF st.qty <= 0 THEN
    RAISE EXCEPTION 'INV_NRV_NO_STOCK: nothing on hand to write down' USING ERRCODE = '23514';
  END IF;
  IF p_net_realizable_value_agorot IS NULL OR p_net_realizable_value_agorot < 0 OR p_net_realizable_value_agorot >= st.value THEN
    RAISE EXCEPTION 'INV_NRV_NOT_BELOW_BOOK: NRV % must be at least 0 and below book value %', p_net_realizable_value_agorot, st.value
      USING ERRCODE = '23514';
  END IF;
  v_wd := st.value - p_net_realizable_value_agorot;
  INSERT INTO ledger.inventory_nrv_writedowns (id, tenant_id, writedown_no, fiscal_period_id, as_of_date, stock_count_id, item_id,
    valuation_pool, cost_layer_id, book_value_agorot, net_realizable_value_agorot, evidence_reason, approval_token_id, posted_by, posted_at)
  VALUES (v_id, p_tenant_id, 'NRV-' || upper(substr(replace(v_id::text, '-', ''), 21, 12)),
    (ledger._r3_period(p_tenant_id, p_as_of_date)).id, p_as_of_date, p_stock_count_id, p_item_id, p_valuation_pool, NULL,
    st.value, p_net_realizable_value_agorot, p_evidence_reason, p_approval_token_id, v_actor, now());
  -- spread the write-down over the open layers by value; the newest layer takes the rounding remainder
  SELECT COALESCE(sum(ledger._r4a_layer_value_asof(p_tenant_id, l.id, 'infinity'::date)), 0) INTO v_tot
    FROM ledger.inventory_cost_layers l
   WHERE l.tenant_id = p_tenant_id AND l.item_id = p_item_id AND l.valuation_pool = p_valuation_pool AND l.remaining_qty_scaled4 > 0;
  IF v_tot < v_wd THEN
    RAISE EXCEPTION 'INV_NRV_LAYERS_SHORT: open layers hold % but the write-down is %', v_tot, v_wd USING ERRCODE = '23514';
  END IF;
  FOR ly IN SELECT l.id, ledger._r4a_layer_value_asof(p_tenant_id, l.id, 'infinity'::date) AS v,
                   row_number() OVER (ORDER BY l.layer_date DESC, l.layer_seq DESC, l.id DESC) AS rn
              FROM ledger.inventory_cost_layers l
             WHERE l.tenant_id = p_tenant_id AND l.item_id = p_item_id AND l.valuation_pool = p_valuation_pool
               AND l.remaining_qty_scaled4 > 0
             ORDER BY l.layer_date, l.layer_seq, l.id LOOP
    v_part := CASE WHEN ly.rn = 1 THEN v_wd - v_alloc ELSE ledger._r4a_rdiv(v_wd::numeric * ly.v, v_tot) END;
    IF v_part <> 0 THEN
      PERFORM ledger._r4a_apply_cost_adjustment(p_tenant_id, ly.id, p_as_of_date, 'NRV', -v_part, v_actor, NULL, v_id, NULL, NULL);  -- 32
    END IF;
    v_alloc := v_alloc + v_part;
  END LOOP;
  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'POST_INVENTORY_NRV', p_item_id, v_actor);   -- 50
  IF c.inventory_gl_mode = 'PERPETUAL' THEN
    v_je := (ledger._r4a_post_gl(p_tenant_id, v_actor, p_as_of_date, NULL, 'NRV:' || v_id::text, 'Inventory NRV write-down',
               ARRAY['INVENTORY_NRV', 'INVENTORY_NRV'],
               ARRAY[ledger._r4a_role(p_tenant_id, 'INVENTORY_NRV_WRITEDOWN'), ledger._r4a_inventory_account(p_tenant_id, p_valuation_pool)],
               ARRAY[v_wd, -v_wd], 'inventory_nrv_writedowns') ->> 'INVENTORY_NRV')::uuid;
    UPDATE ledger.inventory_nrv_writedowns SET writedown_je_id = v_je WHERE tenant_id = p_tenant_id AND id = v_id;
  END IF;
  RETURN v_id;
END;
$function$;

-- post_periodic_closing_inventory: IRREVERSIBLE inventory.post_valuation
CREATE OR REPLACE FUNCTION ledger.post_periodic_closing_inventory(p_tenant_id uuid, p_fiscal_year_id uuid, p_closing_inventory_agorot bigint, p_approval_token_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  c       ledger.tenant_enabled_packs%ROWTYPE;
  fy      ledger.fiscal_years%ROWTYPE;
  v_next  ledger.fiscal_years%ROWTYPE;
  v_id    UUID := ledger.gen_uuid_v7();
  v_inv   UUID;
  v_open  BIGINT;
  v_close BIGINT;
  v_delta BIGINT;
  v_acr   BIGINT := 0;
  v_grni  UUID;
  l       RECORD;
  v_val   BIGINT;
  am      TEXT[] := '{}';
  aa      UUID[] := '{}';
  av      BIGINT[] := '{}';
  v_cl    UUID;
  v_ac    UUID;
  v_rv    UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible(
    p_action => 'POST_PERIODIC_CLOSING_INVENTORY',
    p_permission_code => 'inventory.post_valuation');   -- L6 S3 (0320): IRREVERSIBLE
  v_actor := ledger._r3_actor(p_tenant_id);
  c := ledger._r4a_cfg(p_tenant_id);
  IF c.inventory_gl_mode <> 'PERIODIC' THEN
    RAISE EXCEPTION 'INV_NOT_PERIODIC: the tenant keeps a perpetual inventory' USING ERRCODE = '23514';
  END IF;
  SELECT * INTO fy FROM ledger.fiscal_years WHERE tenant_id = p_tenant_id AND id = p_fiscal_year_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'INV_FY_UNKNOWN: %', p_fiscal_year_id USING ERRCODE = '23503';
  END IF;
  SELECT * INTO v_next FROM ledger.fiscal_years WHERE tenant_id = p_tenant_id AND start_date = fy.end_date + 1;
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_INVENTORY_COMMERCE',
    CASE WHEN v_next.id IS NULL THEN ARRAY[fy.end_date] ELSE ARRAY[fy.end_date, v_next.start_date] END,
    ledger._r4a_pack_accounts(p_tenant_id));                                                           -- 1-5, 17
  PERFORM pg_advisory_xact_lock(hashtextextended('INVPIC:' || p_tenant_id::text, 0));                   -- 18 (tenant-wide closing slot)
  IF EXISTS (SELECT 1 FROM ledger.periodic_inventory_closings pc
              WHERE pc.tenant_id = p_tenant_id AND pc.fiscal_year_id = fy.id AND pc.status IN ('POSTED', 'DRAFT')) THEN
    RAISE EXCEPTION 'INV_PERIODIC_ALREADY_CLOSED: fiscal year % already has a closing', fy.tax_year USING ERRCODE = '23505';
  END IF;
  v_inv := ledger._r4a_inventory_account(p_tenant_id, 'NON_BONDED');
  v_close := COALESCE(p_closing_inventory_agorot,
    (SELECT COALESCE(sum(s.value), 0) FROM (SELECT DISTINCT m.item_id, m.valuation_pool FROM ledger.inventory_movements m
                                              WHERE m.tenant_id = p_tenant_id AND m.valuation_pool IN ('NON_BONDED', 'BONDED')
                                                AND m.movement_date <= fy.end_date) k
       CROSS JOIN LATERAL ledger._r4a_pool_state_asof(p_tenant_id, k.item_id, k.valuation_pool, fy.end_date) s));
  IF v_close < 0 THEN
    RAISE EXCEPTION 'INV_PERIODIC_NEGATIVE: closing inventory % is negative', v_close USING ERRCODE = '23514';
  END IF;
  v_open := ledger._r4a_gl_balance(p_tenant_id, v_inv, fy.end_date);     -- what the books already carry
  IF v_open < 0 THEN
    RAISE EXCEPTION 'INV_PERIODIC_NEGATIVE: the inventory account carries %', v_open USING ERRCODE = '23514';
  END IF;
  v_delta := v_close - v_open;

  -- year-end GRNI accrual: finalized 600 lines not yet invoiced by a finalized 700 of the same year
  v_grni := ledger._r4a_role(p_tenant_id, 'GRNI_CLEARING');
  FOR l IN SELECT dl.id, dl.base_qty_scaled4,
                  abs(dl.line_total_ex_vat_agorot - COALESCE(dl.line_doc_discount_alloc_agorot, 0)) AS val,
                  abs(dl.base_qty_scaled4) - COALESCE((
                    SELECT sum(COALESCE(lk.linked_qty_scaled4, abs(tl.base_qty_scaled4)))
                      FROM ledger.document_line_links lk
                      JOIN ledger.document_lines tl ON tl.tenant_id = lk.tenant_id
                       AND tl.id = CASE WHEN lk.source_line_id = dl.id THEN lk.target_line_id ELSE lk.source_line_id END
                      JOIN ledger.documents td ON td.tenant_id = tl.tenant_id AND td.id = tl.document_id
                     WHERE lk.tenant_id = p_tenant_id AND (lk.source_line_id = dl.id OR lk.target_line_id = dl.id)
                       AND lk.link_kind = 'FULFILLMENT' AND td.doc_type = '700' AND td.status = 'FINALIZED'
                       AND td.posting_date <= fy.end_date), 0) AS open_qty
             FROM ledger.document_lines dl
             JOIN ledger.documents d ON d.tenant_id = dl.tenant_id AND d.id = dl.document_id
             JOIN ledger.items i ON i.tenant_id = dl.tenant_id AND i.id = dl.item_id
            WHERE dl.tenant_id = p_tenant_id AND d.doc_type = '600' AND d.status = 'FINALIZED' AND d.posting_date <= fy.end_date
              AND i.item_kind IN ('STOCK', 'PRE_ASSEMBLED_KIT') AND dl.base_qty_scaled4 <> 0
            ORDER BY dl.id LOOP
    CONTINUE WHEN l.open_qty <= 0;
    v_val := ledger._r4a_rdiv(l.val::numeric * LEAST(l.open_qty, abs(l.base_qty_scaled4)), abs(l.base_qty_scaled4));
    CONTINUE WHEN v_val = 0;
    am := am || 'PERIODIC_INVENTORY_CLOSE'::text || 'PERIODIC_INVENTORY_CLOSE'::text;
    aa := aa || ledger._r4a_purchase_line_account(p_tenant_id, l.id) || v_grni;
    av := av || v_val || (-v_val);
    v_acr := v_acr + v_val;
  END LOOP;
  IF v_acr > 0 AND v_next.id IS NULL THEN
    RAISE EXCEPTION 'INV_NEXT_FY_MISSING: the GRNI accrual reverses on %, open that fiscal year first', fy.end_date + 1 USING ERRCODE = '23514';
  END IF;

  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'POST_PERIODIC_CLOSE', fy.id, v_actor);   -- 50
  IF v_delta <> 0 THEN
    v_cl := (ledger._r4a_post_gl(p_tenant_id, v_actor, fy.end_date, NULL, 'PIC:' || v_id::text, 'Periodic inventory close',
              ARRAY['PERIODIC_INVENTORY_CLOSE', 'PERIODIC_INVENTORY_CLOSE'],
              ARRAY[v_inv, ledger._r4a_role(p_tenant_id, 'INVENTORY_CHANGE_PERIODIC')], ARRAY[v_delta, -v_delta],
              'periodic_inventory_closings') ->> 'PERIODIC_INVENTORY_CLOSE')::uuid;
  END IF;
  IF v_acr > 0 THEN
    v_ac := (ledger._r4a_post_gl(p_tenant_id, v_actor, fy.end_date, NULL, 'PIA:' || v_id::text, 'Year-end GRNI accrual',
              am, aa, av, 'periodic_inventory_closings') ->> 'PERIODIC_INVENTORY_CLOSE')::uuid;
    v_rv := (ledger._r4a_post_gl(p_tenant_id, v_actor, v_next.start_date, NULL, 'PIR:' || v_id::text, 'GRNI accrual reversal',
              am, aa, (SELECT array_agg(-x ORDER BY o) FROM unnest(av) WITH ORDINALITY u(x, o)),
              'periodic_inventory_closings') ->> 'PERIODIC_INVENTORY_CLOSE')::uuid;
  END IF;
  -- a year whose inventory did not change has nothing to post; it is recorded DRAFT with its token (the FY gate accepts it)
  INSERT INTO ledger.periodic_inventory_closings (id, tenant_id, fiscal_year_id, fiscal_period_id, closing_date, opening_inventory_agorot,
    closing_inventory_agorot, year_end_grni_accrual_agorot, closing_je_id, grni_accrual_je_id, grni_reversal_je_id, approval_token_id,
    status, posted_by, posted_at)
  VALUES (v_id, p_tenant_id, fy.id, (ledger._r3_period(p_tenant_id, fy.end_date)).id, fy.end_date, v_open, v_close, v_acr,
    v_cl, v_ac, v_rv, p_approval_token_id, CASE WHEN v_cl IS NULL THEN 'DRAFT' ELSE 'POSTED' END,
    CASE WHEN v_cl IS NULL THEN NULL ELSE v_actor END, CASE WHEN v_cl IS NULL THEN NULL ELSE now() END);
  RETURN v_id;
END;
$function$;

-- post_stock_count: IRREVERSIBLE inventory.post_stock
CREATE OR REPLACE FUNCTION ledger.post_stock_count(p_tenant_id uuid, p_stock_count_id uuid, p_approval_token_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  c       ledger.tenant_enabled_packs%ROWTYPE;
  sc      ledger.stock_counts%ROWTYPE;
  v_pool  TEXT;
  v_items UUID[];
  v_lots  UUID[];
  v_keys  JSONB;
  r       RECORD;
  mv      RECORD;
  v_modes TEXT[] := '{}';
  v_accs  UUID[] := '{}';
  v_amts  BIGINT[] := '{}';
  v_je    UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible(
    p_action => 'POST_STOCK_COUNT',
    p_permission_code => 'inventory.post_stock',
    p_warehouse_ids => (SELECT array_agg(l6g_x.warehouse_id) FROM ledger.stock_counts l6g_x WHERE l6g_x.tenant_id = ledger.current_tenant_id() AND l6g_x.id = p_stock_count_id AND l6g_x.warehouse_id IS NOT NULL));   -- L6 S3 (0320): IRREVERSIBLE
  v_actor := ledger._r3_actor(p_tenant_id);
  c := ledger._r4a_cfg(p_tenant_id);
  SELECT * INTO sc FROM ledger.stock_counts WHERE tenant_id = p_tenant_id AND id = p_stock_count_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'INV_COUNT_UNKNOWN: %', p_stock_count_id USING ERRCODE = '23503';
  END IF;
  SELECT valuation_pool INTO v_pool FROM ledger.warehouses WHERE tenant_id = p_tenant_id AND id = sc.warehouse_id;
  SELECT array_agg(DISTINCT r2.item_id ORDER BY r2.item_id), array_agg(DISTINCT r2.lot_id) FILTER (WHERE r2.lot_id IS NOT NULL)
    INTO v_items, v_lots
    FROM ledger.stock_count_reconciliations r2
   WHERE r2.tenant_id = p_tenant_id AND r2.stock_count_id = sc.id AND r2.ownership_kind = 'OWNED' AND r2.variance_qty_scaled4 <> 0;
  v_items := COALESCE(v_items, '{}');
  PERFORM ledger._r4a_rpc_lock(p_tenant_id, v_actor, ARRAY[sc.count_date], v_items,
                               array_fill(v_pool, ARRAY[cardinality(v_items)]), ARRAY[sc.warehouse_id], v_lots);
  SELECT * INTO sc FROM ledger.stock_counts WHERE tenant_id = p_tenant_id AND id = p_stock_count_id FOR NO KEY UPDATE;   -- 23
  IF sc.status <> 'LOCKED_FOR_REVIEW' THEN
    RAISE EXCEPTION 'INV_COUNT_STATE: count % is %, post needs LOCKED_FOR_REVIEW', sc.count_no, sc.status USING ERRCODE = '55000';
  END IF;
  IF sc.verified_by IS NULL THEN
    RAISE EXCEPTION 'INV_COUNT_VERIFIER_REQUIRED: a count is posted only after verification' USING ERRCODE = '23514';
  END IF;
  IF sc.verified_by = sc.counted_by AND NOT COALESCE((SELECT t.solo_owner_mode FROM ledger.tenants t WHERE t.id = p_tenant_id), false) THEN
    RAISE EXCEPTION 'INV_COUNT_SAME_VERIFIER: the verifier must differ from the counter' USING ERRCODE = '42501';
  END IF;
  SELECT COALESCE(jsonb_agg(jsonb_build_object('item_id', r2.item_id, 'warehouse_id', sc.warehouse_id, 'lot_id', r2.lot_id)), '[]')
    INTO v_keys FROM ledger.stock_count_reconciliations r2
   WHERE r2.tenant_id = p_tenant_id AND r2.stock_count_id = sc.id AND r2.ownership_kind = 'OWNED' AND r2.variance_qty_scaled4 <> 0;
  PERFORM ledger.r4_lock_stock_balances(p_tenant_id, v_keys);                                        -- 30

  FOR r IN SELECT r2.* FROM ledger.stock_count_reconciliations r2
            WHERE r2.tenant_id = p_tenant_id AND r2.stock_count_id = sc.id AND r2.ownership_kind = 'OWNED' AND r2.variance_qty_scaled4 <> 0
            ORDER BY r2.item_id, r2.lot_id NULLS FIRST LOOP
    SELECT * INTO mv FROM ledger._r4a_move(p_tenant_id, v_actor, sc.count_date, 'STOCK_COUNT_ADJ_840', r.item_id, sc.warehouse_id,
      r.lot_id, r.variance_qty_scaled4, CASE WHEN r.variance_qty_scaled4 > 0 THEN COALESCE(r.variance_value_agorot, 0) END, NULL, NULL,
      p_count => sc.id, p_reason => COALESCE(r.explanation, 'stock count ' || sc.count_no));
    IF mv.value_delta <> 0 THEN
      v_modes := v_modes || 'INVENTORY_ADJUSTMENT'::text || 'INVENTORY_ADJUSTMENT'::text;
      v_accs := v_accs || ledger._r4a_inventory_account(p_tenant_id, v_pool) || ledger._r4a_role(p_tenant_id, 'INVENTORY_SHRINKAGE_ADJ');
      v_amts := v_amts || mv.value_delta || (-mv.value_delta);
    END IF;
    IF COALESCE(mv.cogs_trueup, 0) <> 0 THEN          -- a count-in that settles a shortfall trues up its provisional COGS
      v_modes := v_modes || 'INVENTORY_ADJUSTMENT'::text || 'INVENTORY_ADJUSTMENT'::text;
      v_accs := v_accs || ledger._r4a_role(p_tenant_id, 'COGS_DEFAULT') || ledger._r4a_inventory_account(p_tenant_id, v_pool);
      v_amts := v_amts || mv.cogs_trueup || (-mv.cogs_trueup);
    END IF;
  END LOOP;

  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'POST_STOCK_COUNT', sc.id, v_actor);   -- 50
  IF c.inventory_gl_mode = 'PERPETUAL' AND cardinality(v_modes) > 0 THEN
    v_je := (ledger._r4a_post_gl(p_tenant_id, v_actor, sc.count_date, NULL, 'CNT:' || sc.id::text, 'Stock count ' || sc.count_no,
                                 v_modes, v_accs, v_amts, 'stock_counts') ->> 'INVENTORY_ADJUSTMENT')::uuid;
    UPDATE ledger.inventory_movements SET cogs_je_id = v_je
     WHERE tenant_id = p_tenant_id AND stock_count_id = sc.id AND v_je IS NOT NULL;
  END IF;
  UPDATE ledger.stock_counts SET status = 'POSTED', adjustment_je_id = v_je, approval_token_id = p_approval_token_id, signed_at = now()
   WHERE tenant_id = p_tenant_id AND id = sc.id;
  RETURN v_je;
END;
$function$;

-- r4_advance_tamir_filing: IRREVERSIBLE packaging.file
CREATE OR REPLACE FUNCTION ledger.r4_advance_tamir_filing(p_tenant_id uuid, p_filing_id uuid, p_status text, p_cpa jsonb DEFAULT NULL::jsonb)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v_actor UUID; v_old TEXT;
BEGIN
  PERFORM ledger.l6_guard_irreversible(
    p_action => 'ADVANCE_TAMIR_FILING',
    p_permission_code => 'packaging.file');   -- L6 S3 (0320): IRREVERSIBLE
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT status INTO v_old FROM ledger.tamir_filings WHERE tenant_id = p_tenant_id AND id = p_filing_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'TAMIR_FILING_NOT_FOUND: %', p_filing_id USING ERRCODE = 'P0002';
  END IF;
  UPDATE ledger.tamir_filings
     SET status = p_status,
         cpa_auditor_user_id = COALESCE((p_cpa->>'cpa_auditor_user_id')::uuid, cpa_auditor_user_id),
         cpa_license_no = COALESCE(p_cpa->>'cpa_license_no', cpa_license_no),
         cpa_opinion_attachment_id = COALESCE((p_cpa->>'cpa_opinion_attachment_id')::uuid, cpa_opinion_attachment_id),
         cpa_signed_at = CASE WHEN p_cpa ? 'cpa_license_no' THEN COALESCE(cpa_signed_at, now()) ELSE cpa_signed_at END
   WHERE tenant_id = p_tenant_id AND id = p_filing_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'TAMIR_FILING_STATUS', 'tamir_filings', p_filing_id, v_actor, NULL, NULL,
    jsonb_build_object('from', v_old, 'to', p_status));
END;
$function$;

-- r4_decide_consumer_cancellation: WRITE consumer.manage
CREATE OR REPLACE FUNCTION ledger.r4_decide_consumer_cancellation(p_tenant_id uuid, p_cancellation_id uuid, p_status text, p_payload jsonb DEFAULT '{}'::jsonb)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v_actor UUID; v_old TEXT;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'consumer.manage',
    p_counterparty_id => (SELECT l6g_cc.customer_id FROM ledger.consumer_cancellation_requests l6g_cc WHERE l6g_cc.tenant_id = ledger.current_tenant_id() AND l6g_cc.id = p_cancellation_id));   -- L6 S3 (0320): WRITE
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT status INTO v_old FROM ledger.consumer_cancellation_requests WHERE tenant_id = p_tenant_id AND id = p_cancellation_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'CONSUMER_CANCEL_NOT_FOUND: %', p_cancellation_id USING ERRCODE = 'P0002';
  END IF;
  UPDATE ledger.consumer_cancellation_requests
     SET status = p_status,
         cancellation_fee_agorot = COALESCE((p_payload->>'cancellation_fee_agorot')::bigint, cancellation_fee_agorot),
         refund_amount_agorot = COALESCE((p_payload->>'refund_amount_agorot')::bigint, refund_amount_agorot),
         non_cancellable_exception = COALESCE(p_payload->>'non_cancellable_exception', non_cancellable_exception),
         product_statutory_cancel_exception_kind = COALESCE(p_payload->>'product_statutory_cancel_exception_kind', product_statutory_cancel_exception_kind),
         exception_evidence_ref = COALESCE(p_payload->>'exception_evidence_ref', exception_evidence_ref),
         refund_doc_id = COALESCE((p_payload->>'refund_doc_id')::uuid, refund_doc_id),
         refund_payment_ref = COALESCE(p_payload->>'refund_payment_ref', refund_payment_ref),
         refunded_at = COALESCE((p_payload->>'refunded_at')::timestamptz, refunded_at)
   WHERE tenant_id = p_tenant_id AND id = p_cancellation_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'CONSUMER_CANCELLATION_DECIDED', 'consumer_cancellation_requests', p_cancellation_id, v_actor,
    NULL, NULL, jsonb_build_object('from', v_old, 'to', p_status));
END;
$function$;

-- r4_import_payroll_file: WRITE payroll.manage
CREATE OR REPLACE FUNCTION ledger.r4_import_payroll_file(p_tenant_id uuid, p_template_code text, p_header jsonb, p_file_text text DEFAULT NULL::text, p_xlsx_rows jsonb DEFAULT NULL::jsonb)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor  UUID;
  v_tpl    ledger.payroll_import_templates%ROWTYPE;
  v_map    jsonb;
  v_err    text[];
  v_sha    bytea;
  v_year   int;
  v_month  int;
  v_fp     ledger.fiscal_periods%ROWTYPE;
  r        RECORD;
  v_comp   text;
  v_gl     uuid;
  v_glno   text;
  v_dim    uuid;
  v_loan   uuid;
  v_lines  jsonb := '[]'::jsonb;
  v_seq    int := 0;
  v_dr     jsonb := '{}'::jsonb;   -- component -> debit sum
  v_cr     jsonb := '{}'::jsonb;   -- component -> credit sum
  v_tdr    bigint := 0;
  v_tcr    bigint := 0;
  c        text;
  d        bigint;
  cr       bigint;
  v_other  bigint;
  v_other_gl uuid;
  v_batch  jsonb;
  v_n      int;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'payroll.manage');   -- L6 S3 (0320): WRITE
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FINANCE_OPS');
  v_actor := ledger._r3_actor(p_tenant_id);

  SELECT * INTO v_tpl FROM ledger.payroll_import_templates
   WHERE tenant_id = p_tenant_id AND template_code = p_template_code;
  IF NOT FOUND OR NOT v_tpl.is_active THEN
    RAISE EXCEPTION 'PAYROLL_TEMPLATE_UNKNOWN: no active template % for this tenant', p_template_code USING ERRCODE = '22023';
  END IF;
  v_map := v_tpl.column_map_jsonb;
  v_err := ledger.r4_validate_payroll_column_map(v_map);       -- defence in depth (the row trigger already validated)
  IF cardinality(v_err) > 0 THEN
    RAISE EXCEPTION 'PAYROLL_COLUMN_MAP_INVALID: %', array_to_string(v_err, '; ') USING ERRCODE = '23514';
  END IF;

  -- header
  IF COALESCE(p_header->>'file_sha256_hex', '') !~ '^[0-9a-fA-F]{64}$' THEN
    RAISE EXCEPTION 'PAYROLL_FILE_SHA256_REQUIRED: file_sha256_hex must be 64 hex characters' USING ERRCODE = '22023';
  END IF;
  v_sha := decode(p_header->>'file_sha256_hex', 'hex');
  v_year := (p_header->>'payroll_year')::int;
  v_month := (p_header->>'payroll_month')::int;
  IF v_year IS NULL OR v_month IS NULL OR v_month NOT BETWEEN 1 AND 12
     OR COALESCE((p_header->>'employee_count')::int, -1) < 0 THEN
    RAISE EXCEPTION 'PAYROLL_HEADER_INVALID: payroll_year, payroll_month (1..12) and employee_count (>= 0) are required'
      USING ERRCODE = '22023';
  END IF;
  SELECT * INTO v_fp FROM ledger.fiscal_periods
   WHERE tenant_id = p_tenant_id AND id = (p_header->>'fiscal_period_id')::uuid;
  IF NOT FOUND OR v_fp.period_kind <> 'REGULAR' OR make_date(v_year, v_month, 1) NOT BETWEEN v_fp.start_date AND v_fp.end_date THEN
    RAISE EXCEPTION 'PAYROLL_PERIOD_MISMATCH: fiscal period does not cover %-%', v_year, lpad(v_month::text, 2, '0')
      USING ERRCODE = '22023';
  END IF;
  -- every import now lands in #47, so a live (non-REVERSED) batch is the one duplicate test; a reversed file may be re-imported
  IF EXISTS (SELECT 1 FROM ledger.payroll_batches b WHERE b.tenant_id = p_tenant_id AND b.file_sha256 = v_sha AND b.status <> 'REVERSED') THEN
    RAISE EXCEPTION 'PAYROLL_IMPORT_DUPLICATE_FILE: this file (sha256 %) was already imported', p_header->>'file_sha256_hex'
      USING ERRCODE = '23505';
  END IF;

  -- parse + map + resolve
  FOR r IN SELECT * FROM ledger._r4r_payroll_parse(v_map, p_file_text, p_xlsx_rows) ORDER BY row_no LOOP
    v_comp := v_map->'component_code_map'->>r.component_key;
    IF v_comp IS NULL THEN
      RAISE EXCEPTION 'PAYROLL_UNKNOWN_COMPONENT_KEY: row %: key "%" is not in the template component_code_map', r.row_no, r.component_key
        USING ERRCODE = '23514';
    END IF;
    IF r.line_date IS NOT NULL AND date_trunc('month', r.line_date) <> make_date(v_year, v_month, 1) THEN
      RAISE EXCEPTION 'PAYROLL_LINE_DATE_OUT_OF_PERIOD: row % is dated %, outside %-%', r.row_no, r.line_date, v_year, lpad(v_month::text, 2, '0')
        USING ERRCODE = '23514';
    END IF;
    -- GL: the file's account code first (leading zeros ignored), else the template's component_gl_map_jsonb
    v_glno := COALESCE(r.gl_code, v_tpl.component_gl_map_jsonb->v_comp->>r.side);
    IF v_glno IS NULL THEN
      RAISE EXCEPTION 'PAYROLL_GL_UNRESOLVED: row %: no account code in the file and no % fallback for % in the template', r.row_no, r.side, v_comp
        USING ERRCODE = '23514';
    END IF;
    SELECT count(*), min(a.id::text)::uuid INTO v_n, v_gl FROM ledger.gl_accounts a
     WHERE a.tenant_id = p_tenant_id AND a.is_active
       AND NULLIF(ltrim(a.account_no, '0'), '') IS NOT DISTINCT FROM NULLIF(ltrim(v_glno, '0'), '');
    IF v_n <> 1 THEN
      RAISE EXCEPTION 'PAYROLL_GL_UNRESOLVED: row %: account code "%" matches % active accounts', r.row_no, v_glno, v_n
        USING ERRCODE = '23514';
    END IF;
    v_dim := NULL;
    IF r.dimension_code IS NOT NULL THEN
      SELECT CASE WHEN count(*) = 1 THEN min(dv.id::text)::uuid END INTO v_dim FROM ledger.dimension_values dv
       WHERE dv.tenant_id = p_tenant_id AND dv.is_active AND dv.value_code = r.dimension_code;
    END IF;
    v_loan := NULL;
    IF v_comp = 'EMPLOYEE_LOAN_3T' THEN
      v_loan := NULLIF(p_header->'employee_loan_id_by_gl_account'->>v_glno, '')::uuid;
      IF v_loan IS NULL THEN
        SELECT CASE WHEN count(*) = 1 THEN min(l.id::text)::uuid END INTO v_loan FROM ledger.loans l
         WHERE l.tenant_id = p_tenant_id AND l.principal_gl_account_id = v_gl AND l.status = 'ACTIVE'
           AND l.loan_kind = 'EMPLOYEE_LOAN_3T';
      ELSIF NOT EXISTS (SELECT 1 FROM ledger.loans l WHERE l.tenant_id = p_tenant_id AND l.id = v_loan AND l.principal_gl_account_id = v_gl
                        AND l.loan_kind = 'EMPLOYEE_LOAN_3T' AND l.status = 'ACTIVE') THEN
        RAISE EXCEPTION 'PAYROLL_LOAN_3T_UNRESOLVED: row %: loan % is not this tenant''s loan on account %', r.row_no, v_loan, v_glno
          USING ERRCODE = '23514';
      END IF;
      IF v_loan IS NULL THEN
        RAISE EXCEPTION 'PAYROLL_LOAN_3T_UNRESOLVED: row %: no single active employee loan on account %', r.row_no, v_glno
          USING ERRCODE = '23514';
      END IF;
    END IF;
    v_seq := v_seq + 1;
    v_lines := v_lines || jsonb_build_object(
      'line_seq', v_seq, 'payroll_component', v_comp, 'gl_account_id', v_gl, 'dimension_value_id', v_dim,
      'employee_loan_id', v_loan, 'side', r.side, 'amount_agorot', r.amount_agorot,
      'description', left(r.description, 60), 'source_row_no', r.row_no, 'source_component_key', r.component_key,
      'source_gl_code', r.gl_code, 'source_dimension_code', r.dimension_code);
    IF r.side = 'DEBIT' THEN
      v_dr := jsonb_set(v_dr, ARRAY[v_comp], to_jsonb(COALESCE((v_dr->>v_comp)::bigint, 0) + r.amount_agorot));
      v_tdr := v_tdr + r.amount_agorot;
    ELSE
      v_cr := jsonb_set(v_cr, ARRAY[v_comp], to_jsonb(COALESCE((v_cr->>v_comp)::bigint, 0) + r.amount_agorot));
      v_tcr := v_tcr + r.amount_agorot;
    END IF;
    IF v_comp = 'OTHER_DEDUCTION' THEN
      IF v_other_gl IS NOT NULL AND v_other_gl <> v_gl THEN
        RAISE EXCEPTION 'PAYROLL_IMPORT_SIDE_INVALID: OTHER_DEDUCTION lines must share one GL account (#47 has one other_deductions_gl_account_id)'
          USING ERRCODE = '23514';
      END IF;
      v_other_gl := v_gl;
    END IF;
  END LOOP;
  IF v_seq = 0 THEN
    RAISE EXCEPTION 'PAYROLL_FILE_EMPTY: no payroll movement in the file' USING ERRCODE = '22023';
  END IF;

  -- side-aware reconciliation (same rules as Pack D's trg_payroll_batch_lines_balance_and_header_reconcile)
  FOREACH c IN ARRAY ARRAY['GROSS_WAGES','NET_WAGES','EMPLOYER_NI','EMPLOYEE_NI','EMPLOYEE_HEALTH','INCOME_TAX_102','EMPLOYER_PENSION',
                           'EMPLOYEE_PENSION','EMPLOYER_SEVERANCE','EMPLOYEE_STUDY_FUND','EMPLOYER_STUDY_FUND','EMPLOYEE_LOAN_3T','OTHER_DEDUCTION'] LOOP
    d := COALESCE((v_dr->>c)::bigint, 0);
    cr := COALESCE((v_cr->>c)::bigint, 0);
    IF c = 'GROSS_WAGES' AND cr <> 0 THEN
      RAISE EXCEPTION 'PAYROLL_IMPORT_SIDE_INVALID: GROSS_WAGES is debit-only (credit % agorot)', cr USING ERRCODE = '23514';
    ELSIF c LIKE 'EMPLOYER\_%' AND d <> cr THEN
      RAISE EXCEPTION 'PAYROLL_IMPORT_EMPLOYER_SIDE_MISMATCH: % expense DR % <> liability CR % agorot', c, d, cr USING ERRCODE = '23514';
    ELSIF (c LIKE 'EMPLOYEE\_%' OR c IN ('INCOME_TAX_102','NET_WAGES')) AND d <> 0 THEN
      RAISE EXCEPTION 'PAYROLL_IMPORT_SIDE_INVALID: % is credit-only (debit % agorot)', c, d USING ERRCODE = '23514';
    ELSIF c = 'OTHER_DEDUCTION' AND d <> 0 AND cr <> 0 THEN
      RAISE EXCEPTION 'PAYROLL_IMPORT_SIDE_INVALID: OTHER_DEDUCTION must be all-credit (deduction) or all-debit (negative deduction)'
        USING ERRCODE = '23514';
    END IF;
  END LOOP;
  IF COALESCE((v_dr->>'GROSS_WAGES')::bigint, 0) = 0 THEN
    RAISE EXCEPTION 'PAYROLL_IMPORT_NO_GROSS: the file has no GROSS_WAGES debit' USING ERRCODE = '23514';
  END IF;
  IF v_tdr <> v_tcr THEN
    RAISE EXCEPTION 'PAYROLL_IMPORT_UNBALANCED: debits % <> credits % agorot', v_tdr, v_tcr USING ERRCODE = '23514';
  END IF;
  v_other := COALESCE((v_cr->>'OTHER_DEDUCTION')::bigint, 0) - COALESCE((v_dr->>'OTHER_DEDUCTION')::bigint, 0);

  v_batch := jsonb_build_object(
    'fiscal_period_id', v_fp.id, 'payroll_year', v_year, 'payroll_month', v_month,
    'batch_kind', COALESCE(p_header->>'batch_kind', 'REGULAR'), 'batch_seq', COALESCE((p_header->>'batch_seq')::int,
                  (SELECT COALESCE(max(pb.batch_seq), 0) + 1 FROM ledger.payroll_batches pb
                    WHERE pb.tenant_id = p_tenant_id AND pb.payroll_year = v_year AND pb.payroll_month = v_month
                      AND pb.batch_kind = COALESCE(p_header->>'batch_kind', 'REGULAR'))),
    'source_payroll_system', v_tpl.vendor_name, 'employee_count', (p_header->>'employee_count')::int,
    'gross_wages_agorot',             COALESCE((v_dr->>'GROSS_WAGES')::bigint, 0),
    'employer_ni_agorot',             COALESCE((v_dr->>'EMPLOYER_NI')::bigint, 0),
    'employee_ni_agorot',             COALESCE((v_cr->>'EMPLOYEE_NI')::bigint, 0),
    'employee_health_agorot',         COALESCE((v_cr->>'EMPLOYEE_HEALTH')::bigint, 0),
    'employee_income_tax_102_agorot', COALESCE((v_cr->>'INCOME_TAX_102')::bigint, 0),
    'employer_pension_agorot',        COALESCE((v_dr->>'EMPLOYER_PENSION')::bigint, 0),
    'employee_pension_agorot',        COALESCE((v_cr->>'EMPLOYEE_PENSION')::bigint, 0),
    'employer_severance_agorot',      COALESCE((v_dr->>'EMPLOYER_SEVERANCE')::bigint, 0),
    'employee_study_fund_agorot',     COALESCE((v_cr->>'EMPLOYEE_STUDY_FUND')::bigint, 0),
    'employer_study_fund_agorot',     COALESCE((v_dr->>'EMPLOYER_STUDY_FUND')::bigint, 0),
    'employee_loan_3t_agorot',        COALESCE((v_cr->>'EMPLOYEE_LOAN_3T')::bigint, 0),
    'other_deductions_agorot',        v_other,
    'other_deductions_gl_account_id', CASE WHEN v_other <> 0 THEN v_other_gl END,
    'net_wages_payable_agorot',       COALESCE((v_cr->>'NET_WAGES')::bigint, 0),
    'created_by', v_actor);

  -- #47 CHECK, evaluated here so the hand-off can never carry an unbalanced header
  IF (v_batch->>'gross_wages_agorot')::bigint - (v_batch->>'employee_income_tax_102_agorot')::bigint
     - (v_batch->>'employee_ni_agorot')::bigint - (v_batch->>'employee_health_agorot')::bigint
     - (v_batch->>'employee_pension_agorot')::bigint - (v_batch->>'employee_study_fund_agorot')::bigint
     - (v_batch->>'employee_loan_3t_agorot')::bigint - v_other <> (v_batch->>'net_wages_payable_agorot')::bigint THEN
    RAISE EXCEPTION 'PAYROLL_IMPORT_HEADER_MISMATCH: gross - employee deductions <> net wages payable' USING ERRCODE = '23514';
  END IF;
  IF (v_batch->>'net_wages_payable_agorot')::bigint < 0 THEN
    RAISE EXCEPTION 'PAYROLL_IMPORT_HEADER_MISMATCH: net wages payable is negative' USING ERRCODE = '23514';
  END IF;

  RETURN ledger.r4_payroll_import_handoff(p_tenant_id, jsonb_build_object(
    'payload_version', 'R4_PAYROLL_IMPORT_V1',
    'template_id', v_tpl.id, 'template_code', v_tpl.template_code, 'vendor', v_tpl.vendor_name,
    'file_format', v_tpl.file_format, 'file_sha256_hex', lower(p_header->>'file_sha256_hex'),
    'batch', v_batch, 'lines', v_lines,
    'totals', jsonb_build_object('debit_agorot', v_tdr, 'credit_agorot', v_tcr, 'line_count', v_seq)));
END;
$function$;

-- r4_prepare_tamir_filing: WRITE packaging.manage
CREATE OR REPLACE FUNCTION ledger.r4_prepare_tamir_filing(p_tenant_id uuid, p_reporting_year integer, p_filing_period text)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v_actor UUID; v_rep JSONB; v_id UUID; v_from DATE; v_to DATE;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'packaging.manage');   -- L6 S3 (0320): WRITE
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  v_actor := ledger._r3_actor(p_tenant_id);
  v_from := CASE p_filing_period WHEN 'H2' THEN make_date(p_reporting_year, 7, 1) ELSE make_date(p_reporting_year, 1, 1) END;
  v_to   := CASE p_filing_period WHEN 'H1' THEN make_date(p_reporting_year, 6, 30) ELSE make_date(p_reporting_year, 12, 31) END;
  IF p_filing_period IS NULL OR p_filing_period NOT IN ('H1', 'H2', 'ANNUAL_AUDITED') THEN
    RAISE EXCEPTION 'TAMIR_REPORT_PERIOD_INVALID: filing period %', p_filing_period USING ERRCODE = '22023';
  END IF;
  v_rep := ledger.v_tamir_packaging_report(p_tenant_id, v_from, v_to, p_filing_period);
  INSERT INTO ledger.tamir_filings (tenant_id, reporting_year, filing_period, status, summary_jsonb, file_sha256)
  VALUES (p_tenant_id, p_reporting_year, p_filing_period, 'DRAFT', v_rep,
          decode(v_rep #>> '{sheets,01_Summary,workbook_sha256}', 'hex'))
  ON CONFLICT (tenant_id, reporting_year, filing_period) DO UPDATE
     SET summary_jsonb = EXCLUDED.summary_jsonb, file_sha256 = EXCLUDED.file_sha256
  RETURNING id INTO v_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'TAMIR_FILING_PREPARED', 'tamir_filings', v_id, v_actor, NULL, NULL,
    jsonb_build_object('reporting_year', p_reporting_year, 'filing_period', p_filing_period,
                       'workbook_sha256', v_rep #>> '{sheets,01_Summary,workbook_sha256}'));
  RETURN v_id;
END;
$function$;

-- r4_record_consumer_price: WRITE consumer.manage
CREATE OR REPLACE FUNCTION ledger.r4_record_consumer_price(p_tenant_id uuid, p_payload jsonb)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v_actor UUID; v_id UUID;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'consumer.manage');   -- L6 S3 (0320): WRITE
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  v_actor := ledger._r3_actor(p_tenant_id);
  INSERT INTO ledger.consumer_price_history (tenant_id, item_id, price_list_id, price_kind, price_inc_vat_agorot, effective_from, effective_to,
                                             promo_campaign_id, recorded_by)
  VALUES (p_tenant_id, (p_payload->>'item_id')::uuid, (p_payload->>'price_list_id')::uuid, p_payload->>'price_kind',
          (p_payload->>'price_inc_vat_agorot')::bigint, (p_payload->>'effective_from')::timestamptz, (p_payload->>'effective_to')::timestamptz,
          (p_payload->>'promo_campaign_id')::uuid, v_actor)
  RETURNING id INTO v_id;
  RETURN v_id;
END;
$function$;

-- r4_record_net_content_change: WRITE consumer.manage
CREATE OR REPLACE FUNCTION ledger.r4_record_net_content_change(p_tenant_id uuid, p_item_id uuid, p_new_value numeric, p_first_market_date date, p_disclosure_text_he text DEFAULT NULL::text)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v_actor UUID; v_ev UUID;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'consumer.manage');   -- L6 S3 (0320): WRITE
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  v_actor := ledger._r3_actor(p_tenant_id);
  IF p_first_market_date IS NULL THEN
    RAISE EXCEPTION 'SHRINKFLATION_FIRST_MARKET_DATE_REQUIRED: market-launch date of the reduced pack' USING ERRCODE = '23514';
  END IF;
  PERFORM set_config('ledger.r4r_first_market_date', p_first_market_date::text, true);
  PERFORM set_config('ledger.r4r_shrink_text', COALESCE(p_disclosure_text_he, ''), true);
  UPDATE ledger.items SET net_content_value = p_new_value WHERE tenant_id = p_tenant_id AND id = p_item_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ITEM_NOT_FOUND: %', p_item_id USING ERRCODE = 'P0002';
  END IF;
  PERFORM set_config('ledger.r4r_first_market_date', '', true);
  PERFORM set_config('ledger.r4r_shrink_text', '', true);
  SELECT id INTO v_ev FROM ledger.item_shrinkflation_events WHERE tenant_id = p_tenant_id AND item_id = p_item_id
   ORDER BY detected_at DESC, id DESC LIMIT 1;
  PERFORM ledger.append_audit_event(p_tenant_id, 'ITEM_NET_CONTENT_CHANGED', 'items', p_item_id, v_actor, NULL, NULL,
    jsonb_build_object('new_value', p_new_value, 'first_market_date', p_first_market_date, 'shrinkflation_event_id', v_ev));
  RETURN v_ev;
END;
$function$;

-- r4_refresh_packaging_exemption: WRITE packaging.manage
CREATE OR REPLACE FUNCTION ledger.r4_refresh_packaging_exemption(p_tenant_id uuid, p_tax_year integer, p_as_of date DEFAULT NULL::date)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor   UUID;
  v_prof    RECORD;
  v_from    DATE := make_date(p_tax_year, 1, 1);
  v_to      DATE := LEAST(COALESCE(p_as_of, make_date(p_tax_year, 12, 31)), make_date(p_tax_year, 12, 31));
  v_gross   BIGINT; v_ded BIGINT;
  v_cross   DATE;
  v_old     RECORD;
  v_cross_at TIMESTAMPTZ;
  v_prior_obligated BOOLEAN;
  v_status  TEXT;
  v_last    UUID;
  v_id      UUID;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'packaging.manage');   -- L6 S3 (0320): WRITE
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  v_actor := ledger._r3_actor(p_tenant_id);
  IF v_to < v_from THEN
    RAISE EXCEPTION 'TAMIR_REPORT_PERIOD_INVALID: as_of % is before %', p_as_of, v_from USING ERRCODE = '22023';
  END IF;
  SELECT * INTO v_prof FROM ledger.tenant_tamir_profiles WHERE tenant_id = p_tenant_id AND reporting_year = p_tax_year;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'TAMIR_PROFILE_MISSING: no tenant_tamir_profiles row for %', p_tax_year USING ERRCODE = '23514';
  END IF;
  PERFORM ledger._r4r_tamir_assert_movements(p_tenant_id, v_from, v_to, v_prof.household_method);

  WITH m AS (SELECT * FROM ledger._r4r_tamir_movements(p_tenant_id, v_from, v_to, v_prof.household_method)),
       daily AS (SELECT m.doc_date, sum(CASE WHEN m.move_kind = 'SALE' THEN m.line_grams ELSE -m.line_grams END) AS net
                   FROM m GROUP BY m.doc_date),
       run AS (SELECT d.doc_date, sum(d.net) OVER (ORDER BY d.doc_date) AS cum FROM daily d)
  SELECT COALESCE((SELECT sum(line_grams) FROM m WHERE move_kind = 'SALE'), 0),
         COALESCE((SELECT sum(line_grams) FROM m WHERE move_kind <> 'SALE'), 0),
         (SELECT min(r.doc_date) FROM run r WHERE r.cum > 1000000),
         (SELECT m.document_id FROM m ORDER BY m.doc_date DESC, m.document_id DESC LIMIT 1)
    INTO v_gross, v_ded, v_cross, v_last;

  SELECT * INTO v_old FROM ledger.packaging_exemption_tracking WHERE tenant_id = p_tenant_id AND tax_year = p_tax_year;
  v_cross_at := COALESCE(v_old.threshold_crossed_at, (v_cross::timestamp AT TIME ZONE 'Asia/Jerusalem'));
  v_prior_obligated := COALESCE(v_prof.prior_year_packaging_tons >= 1, false)
                    OR EXISTS (SELECT 1 FROM ledger.packaging_exemption_tracking pe
                                WHERE pe.tenant_id = p_tenant_id AND pe.tax_year = p_tax_year - 1
                                  AND pe.exemption_status <> 'EXEMPT_UNDER_1000KG');
  v_status := CASE WHEN v_cross_at IS NULL AND GREATEST(0, v_gross - v_ded) <= 1000000 THEN 'EXEMPT_UNDER_1000KG'
                   WHEN v_prior_obligated THEN 'OBLIGATED_FULL'
                   ELSE 'OBLIGATED_MID_YEAR_CROSSING' END;
  IF v_status <> 'EXEMPT_UNDER_1000KG' AND v_cross_at IS NULL THEN
    v_cross_at := (v_to::timestamp AT TIME ZONE 'Asia/Jerusalem');
  END IF;

  PERFORM set_config('ledger.r4r_tamir_refresh', p_tenant_id::text, true);
  INSERT INTO ledger.packaging_exemption_tracking (tenant_id, tax_year, as_of_date, gross_packaging_grams, returns_exports_deduction_grams,
                                                   threshold_crossed_at, exemption_status, last_source_doc_id, updated_at)
  VALUES (p_tenant_id, p_tax_year, v_to, v_gross, v_ded, v_cross_at, v_status, v_last, now())
  ON CONFLICT (tenant_id, tax_year) DO UPDATE
     SET as_of_date = EXCLUDED.as_of_date, gross_packaging_grams = EXCLUDED.gross_packaging_grams,
         returns_exports_deduction_grams = EXCLUDED.returns_exports_deduction_grams,
         threshold_crossed_at = EXCLUDED.threshold_crossed_at, exemption_status = EXCLUDED.exemption_status,
         last_source_doc_id = EXCLUDED.last_source_doc_id, updated_at = now()
  RETURNING id INTO v_id;
  PERFORM set_config('ledger.r4r_tamir_refresh', '', true);

  IF v_old.threshold_crossed_at IS NULL AND v_cross_at IS NOT NULL THEN
    PERFORM ledger.append_audit_event(p_tenant_id, 'TAMIR_EXEMPTION_THRESHOLD_CROSSED', 'packaging_exemption_tracking', v_id, v_actor, NULL, NULL,
      jsonb_build_object('tax_year', p_tax_year, 'crossed_at', v_cross_at, 'status', v_status,
                         'net_grams', GREATEST(0, v_gross - v_ded), 'obligation_retroactive_from', v_from));
  END IF;
  RETURN v_id;
END;
$function$;

-- r4_register_consumer_cancellation: WRITE consumer.manage
CREATE OR REPLACE FUNCTION ledger.r4_register_consumer_cancellation(p_tenant_id uuid, p_payload jsonb)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v_actor UUID; v_id UUID; r ledger.consumer_cancellation_requests;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'consumer.manage',
    p_counterparty_id => (p_payload->>'customer_id')::uuid);   -- L6 S3 (0320): WRITE
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  v_actor := ledger._r3_actor(p_tenant_id);
  r := jsonb_populate_record(NULL::ledger.consumer_cancellation_requests, p_payload);
  INSERT INTO ledger.consumer_cancellation_requests (tenant_id, cancellation_no, source_document_id, source_sale_line_id, customer_id, sale_date,
      cancellation_window_kind, extended_eligibility_class, conversation_evidence_ref, eligibility_proof_attachment_id, aliyah_date,
      delivery_or_disclosure_date, statutory_cancel_deadline, cancellation_received_at, cancellation_reason_kind, non_cancellable_exception,
      product_statutory_cancel_exception_kind, exception_evidence_ref, deal_total_inc_vat_agorot, cancellation_fee_agorot,
      refund_amount_agorot, refund_deadline_date, status, created_by)
  VALUES (p_tenant_id, r.cancellation_no, r.source_document_id, r.source_sale_line_id, r.customer_id, r.sale_date,
      COALESCE(r.cancellation_window_kind, 'STANDARD_14D'), r.extended_eligibility_class, r.conversation_evidence_ref,
      r.eligibility_proof_attachment_id, r.aliyah_date, r.delivery_or_disclosure_date, r.statutory_cancel_deadline,
      r.cancellation_received_at, r.cancellation_reason_kind, r.non_cancellable_exception, r.product_statutory_cancel_exception_kind,
      r.exception_evidence_ref, r.deal_total_inc_vat_agorot, COALESCE(r.cancellation_fee_agorot, 0), r.refund_amount_agorot,
      CURRENT_DATE /* replaced by tg_consumer_cancellation_set_deadline */, COALESCE(r.status, 'RECEIVED'), v_actor)
  RETURNING id INTO v_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'CONSUMER_CANCELLATION_RECEIVED', 'consumer_cancellation_requests', v_id, v_actor, NULL, NULL,
    jsonb_build_object('cancellation_no', r.cancellation_no, 'status', COALESCE(r.status, 'RECEIVED')));
  RETURN v_id;
END;
$function$;

-- r4_register_importer_authorization: WRITE importer.manage
CREATE OR REPLACE FUNCTION ledger.r4_register_importer_authorization(p_tenant_id uuid, p_payload jsonb)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_id    UUID;
  v_to    DATE := (p_payload->>'valid_to')::date;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'importer.manage',
    p_counterparty_id => (p_payload->>'customs_broker_supplier_id')::uuid);   -- L6 S3 (0320): WRITE
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_IMPORT_LANDED_COST');
  v_actor := ledger._r3_actor(p_tenant_id);
  INSERT INTO ledger.importer_authorizations (tenant_id, auth_kind, customs_broker_supplier_id, auth_ref_no, smart_card_cert_ref,
                                              valid_from, valid_to, attachment_scan_job_id, retain_until)
  VALUES (p_tenant_id, p_payload->>'auth_kind', (p_payload->>'customs_broker_supplier_id')::uuid, p_payload->>'auth_ref_no',
          p_payload->>'smart_card_cert_ref', (p_payload->>'valid_from')::date, v_to,
          (p_payload->>'attachment_scan_job_id')::uuid,
          GREATEST(COALESCE((p_payload->>'retain_until')::date, ledger._r4r_fy_end_plus_7y(v_to)), ledger._r4r_fy_end_plus_7y(v_to)))
  RETURNING id INTO v_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'IMPORTER_AUTHORIZATION_REGISTERED', 'importer_authorizations', v_id, v_actor, NULL, NULL,
    jsonb_build_object('auth_kind', p_payload->>'auth_kind', 'valid_to', v_to));
  RETURN v_id;
END;
$function$;

-- r4_register_packaging_sheet: WRITE packaging.manage
CREATE OR REPLACE FUNCTION ledger.r4_register_packaging_sheet(p_tenant_id uuid, p_payload jsonb)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v_actor UUID; v_id UUID;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'packaging.manage');   -- L6 S3 (0320): WRITE
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  v_actor := ledger._r3_actor(p_tenant_id);
  INSERT INTO ledger.item_packaging_sheets (tenant_id, item_id, stream, tmir_family_code, level, material_type, eco_modulation_category,
                                            recyclability_grade, recycled_content_pct, is_reusable, disposable_weight_grams,
                                            effective_from, effective_to)
  VALUES (p_tenant_id, (p_payload->>'item_id')::uuid, p_payload->>'stream', p_payload->>'tmir_family_code', p_payload->>'level',
          p_payload->>'material_type', COALESCE(p_payload->>'eco_modulation_category', 'STANDARD'),
          COALESCE(p_payload->>'recyclability_grade', 'B'), COALESCE((p_payload->>'recycled_content_pct')::smallint, 0),
          COALESCE((p_payload->>'is_reusable')::boolean, false), (p_payload->>'disposable_weight_grams')::numeric,
          (p_payload->>'effective_from')::date, (p_payload->>'effective_to')::date)
  RETURNING id INTO v_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'TAMIR_PACKAGING_SHEET_REGISTERED', 'item_packaging_sheets', v_id, v_actor, NULL, NULL, p_payload);
  RETURN v_id;
END;
$function$;

-- r4_register_reduced_conversion_factor: WRITE packaging.manage
CREATE OR REPLACE FUNCTION ledger.r4_register_reduced_conversion_factor(p_tenant_id uuid, p_payload jsonb)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v_actor UUID; v_id UUID;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'packaging.manage');   -- L6 S3 (0320): WRITE
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  v_actor := ledger._r3_actor(p_tenant_id);
  INSERT INTO ledger.packaging_reduced_conversion_factors (tenant_id, family_code, unit_kind, packaging_material, grams_per_unit_scaled4,
                                                           valid_from, valid_to)
  VALUES (p_tenant_id, p_payload->>'family_code', p_payload->>'unit_kind', p_payload->>'packaging_material',
          (p_payload->>'grams_per_unit_scaled4')::numeric, (p_payload->>'valid_from')::date, (p_payload->>'valid_to')::date)
  RETURNING id INTO v_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'TAMIR_REDUCED_FACTOR_REGISTERED', 'packaging_reduced_conversion_factors', v_id, v_actor,
    NULL, NULL, p_payload);
  RETURN v_id;
END;
$function$;

-- r4_register_replacement_item: WRITE consumer.manage
CREATE OR REPLACE FUNCTION ledger.r4_register_replacement_item(p_tenant_id uuid, p_payload jsonb, p_first_market_date date, p_disclosure_text_he text DEFAULT NULL::text)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v_actor UUID; v_id UUID;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'consumer.manage');   -- L6 S3 (0320): WRITE
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  v_actor := ledger._r3_actor(p_tenant_id);
  IF p_first_market_date IS NULL THEN
    RAISE EXCEPTION 'SHRINKFLATION_FIRST_MARKET_DATE_REQUIRED: market-launch date of the replacement pack' USING ERRCODE = '23514';
  END IF;
  IF (p_payload->>'replaces_item_id') IS NULL THEN
    RAISE EXCEPTION 'REPLACEMENT_ITEM_REQUIRED: payload.replaces_item_id' USING ERRCODE = '23514';
  END IF;
  PERFORM set_config('ledger.r4r_first_market_date', p_first_market_date::text, true);
  PERFORM set_config('ledger.r4r_shrink_text', COALESCE(p_disclosure_text_he, ''), true);
  INSERT INTO ledger.items (tenant_id, internal_sku, item_name, item_kind, net_content_value, net_content_unit, unit_price_basis, replaces_item_id)
  VALUES (p_tenant_id, p_payload->>'internal_sku', p_payload->>'item_name', COALESCE(p_payload->>'item_kind', 'STOCK'),
          (p_payload->>'net_content_value')::numeric, p_payload->>'net_content_unit', p_payload->>'unit_price_basis',
          (p_payload->>'replaces_item_id')::uuid)
  RETURNING id INTO v_id;
  PERFORM set_config('ledger.r4r_first_market_date', '', true);
  PERFORM set_config('ledger.r4r_shrink_text', '', true);
  PERFORM ledger.append_audit_event(p_tenant_id, 'ITEM_REPLACEMENT_REGISTERED', 'items', v_id, v_actor, NULL, NULL,
    jsonb_build_object('replaces_item_id', p_payload->>'replaces_item_id', 'first_market_date', p_first_market_date));
  RETURN v_id;
END;
$function$;

-- r4_renew_importer_authorization: WRITE importer.manage
CREATE OR REPLACE FUNCTION ledger.r4_renew_importer_authorization(p_tenant_id uuid, p_authorization_id uuid, p_new_valid_to date, p_new_smart_card_cert_ref text DEFAULT NULL::text)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_old   ledger.importer_authorizations%ROWTYPE;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'importer.manage',
    p_counterparty_id => (SELECT l6g_ia.customs_broker_supplier_id FROM ledger.importer_authorizations l6g_ia WHERE l6g_ia.tenant_id = ledger.current_tenant_id() AND l6g_ia.id = p_authorization_id));   -- L6 S3 (0320): WRITE
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_IMPORT_LANDED_COST');
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_old FROM ledger.importer_authorizations
   WHERE tenant_id = p_tenant_id AND id = p_authorization_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'IMPORTER_AUTH_NOT_FOUND: %', p_authorization_id USING ERRCODE = 'P0002';
  END IF;
  IF p_new_valid_to IS NULL OR p_new_valid_to <= v_old.valid_to THEN
    RAISE EXCEPTION 'IMPORTER_AUTH_RENEWAL_INVALID: a renewal extends valid_to beyond %', v_old.valid_to USING ERRCODE = '22023';
  END IF;
  UPDATE ledger.importer_authorizations
     SET valid_to = p_new_valid_to,
         smart_card_cert_ref = COALESCE(p_new_smart_card_cert_ref, smart_card_cert_ref),
         retain_until = GREATEST(retain_until, ledger._r4r_fy_end_plus_7y(p_new_valid_to))
   WHERE tenant_id = p_tenant_id AND id = p_authorization_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'IMPORTER_AUTHORIZATION_RENEWED', 'importer_authorizations', p_authorization_id, v_actor,
    NULL, NULL, jsonb_build_object('old_valid_to', v_old.valid_to, 'new_valid_to', p_new_valid_to));
END;
$function$;

-- r4_revoke_importer_authorization: WRITE importer.manage
CREATE OR REPLACE FUNCTION ledger.r4_revoke_importer_authorization(p_tenant_id uuid, p_authorization_id uuid, p_reason text)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'importer.manage',
    p_counterparty_id => (SELECT l6g_ia.customs_broker_supplier_id FROM ledger.importer_authorizations l6g_ia WHERE l6g_ia.tenant_id = ledger.current_tenant_id() AND l6g_ia.id = p_authorization_id));   -- L6 S3 (0320): WRITE
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_IMPORT_LANDED_COST');
  v_actor := ledger._r3_actor(p_tenant_id);
  IF ledger._r4r_is_blank(p_reason) THEN
    RAISE EXCEPTION 'IMPORTER_AUTH_REASON_REQUIRED' USING ERRCODE = '22023';
  END IF;
  UPDATE ledger.importer_authorizations SET status = 'REVOKED'
   WHERE tenant_id = p_tenant_id AND id = p_authorization_id AND status = 'ACTIVE';
  IF NOT FOUND THEN
    RAISE EXCEPTION 'IMPORTER_AUTH_NOT_FOUND: no ACTIVE authorization %', p_authorization_id USING ERRCODE = 'P0002';
  END IF;
  PERFORM ledger.append_audit_event(p_tenant_id, 'IMPORTER_AUTHORIZATION_REVOKED', 'importer_authorizations', p_authorization_id, v_actor,
    NULL, NULL, jsonb_build_object('reason', p_reason));
END;
$function$;

-- r4_seed_payroll_import_templates: WRITE payroll.manage
CREATE OR REPLACE FUNCTION ledger.r4_seed_payroll_import_templates(p_tenant_id uuid)
 RETURNS integer
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_n INTEGER;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'payroll.manage');   -- L6 S3 (0320): WRITE
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FINANCE_OPS');
  INSERT INTO ledger.payroll_import_templates (tenant_id, template_code, vendor_name, file_format, encoding,
                                               column_map_jsonb, component_gl_map_jsonb)
  SELECT p_tenant_id, t.template_code, t.vendor_name, t.file_format, t.encoding, t.column_map, '{}'::jsonb
    FROM ledger._r4r_payroll_builtin_templates() t
  ON CONFLICT (tenant_id, template_code) DO NOTHING;
  GET DIAGNOSTICS v_n = ROW_COUNT;
  RETURN v_n;
END;
$function$;

-- r4_set_tamir_profile: WRITE packaging.manage
CREATE OR REPLACE FUNCTION ledger.r4_set_tamir_profile(p_tenant_id uuid, p_payload jsonb)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v_actor UUID; v_id UUID;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'packaging.manage');   -- L6 S3 (0320): WRITE
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  v_actor := ledger._r3_actor(p_tenant_id);
  INSERT INTO ledger.tenant_tamir_profiles (tenant_id, reporting_year, first_reporting_year, household_method, local_turnover_agorot,
                                            prior_year_packaging_tons, commercial_tr_enabled)
  VALUES (p_tenant_id, (p_payload->>'reporting_year')::smallint, (p_payload->>'first_reporting_year')::smallint,
          p_payload->>'household_method', (p_payload->>'local_turnover_agorot')::bigint,
          COALESCE((p_payload->>'prior_year_packaging_tons')::numeric, 0), COALESCE((p_payload->>'commercial_tr_enabled')::boolean, true))
  ON CONFLICT (tenant_id, reporting_year) DO UPDATE
     SET first_reporting_year = EXCLUDED.first_reporting_year, household_method = EXCLUDED.household_method,
         local_turnover_agorot = EXCLUDED.local_turnover_agorot, prior_year_packaging_tons = EXCLUDED.prior_year_packaging_tons,
         commercial_tr_enabled = EXCLUDED.commercial_tr_enabled
  RETURNING id INTO v_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'TAMIR_PROFILE_SET', 'tenant_tamir_profiles', v_id, v_actor, NULL, NULL, p_payload);
  RETURN v_id;
END;
$function$;

-- r4_standards_audit_manifest: READ standards.read
CREATE OR REPLACE FUNCTION ledger.r4_standards_audit_manifest(p_tenant_id uuid, p_item_id uuid, p_import_case_id uuid, p_from date, p_to date)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_t0 TIMESTAMPTZ := clock_timestamp();
  f RECORD;
  v_missing TEXT[] := '{}';
  v_files JSONB := '[]'; v_ship JSONB; v_letters JSONB; v_dist JSONB;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'standards.read');   -- L6 S3 (0320): READ
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_IMPORT_LANDED_COST');
  SELECT * INTO f FROM ledger.product_compliance_files p
   WHERE p.tenant_id = p_tenant_id AND p.item_id = p_item_id AND p.status = 'ACTIVE' AND p.audit_ready
   ORDER BY p.valid_from DESC LIMIT 1;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'STANDARDS_AUDIT_PACKAGE_INCOMPLETE: no ACTIVE audit_ready compliance file for item %', p_item_id USING ERRCODE = '23514';
  END IF;
  -- attachments of the file (label photo, conformity evidence, Hebrew label are CHECK-guaranteed by audit_ready)
  SELECT COALESCE(jsonb_agg(jsonb_build_object('path', x.path, 'attachment_id', x.att) ORDER BY x.path), '[]') INTO v_files
    FROM (VALUES ('compliance/product_label_photo', f.product_label_photo_attachment_id),
                 ('compliance/conformity_evidence', f.conformity_evidence_attachment_id),
                 ('compliance/hebrew_label', f.hebrew_label_attachment_id),
                 ('compliance/lab_test_certificate', f.lab_test_cert_attachment_id),
                 ('compliance/importer_declaration', f.importer_declaration_attachment_id),
                 ('compliance/doc_or_alternative', f.doc_or_alternative_attachment_id),
                 ('compliance/eu_free_circulation_evidence', f.eu_free_circulation_evidence_attachment_id),
                 ('compliance/eu_doc', f.doc_file_attachment_id),
                 ('compliance/producer_declaration', f.producer_declaration_attachment_id)) x(path, att)
   WHERE x.att IS NOT NULL;
  IF f.import_group = 1 AND f.compliance_route = 'EU' AND f.lab_test_cert_attachment_id IS NULL THEN v_missing := v_missing || text 'lab_test_certificate'; END IF;
  IF f.compliance_route IN ('ISRAELI','CASSIS','EU','TRADITIONAL_DECLARATION') AND f.importer_declaration_attachment_id IS NULL THEN
    v_missing := v_missing || text 'importer_declaration';
  END IF;
  IF f.import_group = 2 AND f.compliance_route = 'EU' AND f.doc_or_alternative_attachment_id IS NULL THEN v_missing := v_missing || text 'doc_or_alternative'; END IF;

  SELECT COALESCE(jsonb_agg(jsonb_build_object('import_case_id', s.import_case_id, 'import_no', ic.import_no,
           'commercial_invoice_attachment_id', s.commercial_invoice_attachment_id, 'bl_awb_attachment_id', s.bl_awb_attachment_id,
           'import_declaration_attachment_id', s.import_declaration_attachment_id) ORDER BY ic.import_no), '[]')
    INTO v_ship
    FROM ledger.product_compliance_shipments s
    JOIN ledger.import_cases ic ON ic.tenant_id = s.tenant_id AND ic.id = s.import_case_id
   WHERE s.tenant_id = p_tenant_id AND s.compliance_file_id = f.id AND (p_import_case_id IS NULL OR s.import_case_id = p_import_case_id);
  IF jsonb_array_length(v_ship) = 0 THEN v_missing := v_missing || text 'shipments'; END IF;

  SELECT COALESCE(jsonb_agg(jsonb_build_object('letter_id', l.id, 'customer_id', l.customer_id, 'signed_pdf_storage_uri', l.signed_pdf_storage_uri,
           'purchase_source_docs', (SELECT jsonb_agg(jsonb_build_object('path', 'purchase_source_docs/' || x.doc_type || '-' || x.doc_no,
                                                                        'document_id', x.id) ORDER BY x.doc_no)
                                      FROM ledger.documents x WHERE x.tenant_id = l.tenant_id AND x.id = ANY (l.purchase_source_doc_ids)))
           ORDER BY l.issued_at), '[]')
    INTO v_letters
    FROM ledger.importer_commitment_letters l
   WHERE l.tenant_id = p_tenant_id AND l.status = 'ISSUED' AND f.id = ANY (l.compliance_file_ids);

  SELECT COALESCE(jsonb_agg(to_jsonb(dc)), '[]') INTO v_dist FROM ledger.v_standards_distribution_channels(p_item_id, p_import_case_id, p_from, p_to) dc;
  IF EXISTS (SELECT 1 FROM jsonb_array_elements(v_dist) x WHERE x->>'customer_kind' NOT IN ('B2C_PRIVATE','TOURIST'))
     AND jsonb_array_length(v_letters) = 0 THEN
    v_missing := v_missing || text 'commitment_letters';   -- sold to a business customer without a #72 letter
  END IF;

  IF cardinality(v_missing) > 0 THEN
    RAISE EXCEPTION 'STANDARDS_AUDIT_PACKAGE_INCOMPLETE: %', array_to_string(v_missing, ', ') USING ERRCODE = '23514';
  END IF;
  RETURN jsonb_build_object('item_id', p_item_id, 'compliance_file_id', f.id, 'model_family_code', f.model_family_code,
    'import_group', f.import_group, 'compliance_route', f.compliance_route, 'files', v_files, 'shipments', v_ship,
    'commitment_letters', v_letters, 'distribution_channels', v_dist,
    'build_ms', round(EXTRACT(EPOCH FROM clock_timestamp() - v_t0) * 1000));
END;
$function$;

-- reconcile_payroll_statutory_due_dates: READ payroll.read
CREATE OR REPLACE FUNCTION ledger.reconcile_payroll_statutory_due_dates(p_tenant_id uuid, p_tax_year integer, p_tax_month integer)
 RETURNS TABLE(tax_kind text, statutory_payment_id uuid, due_day_rule smallint, expected_due_date date, recorded_due_date date, reconcile_status text)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_code CHAR(6);
  k      TEXT;
  r      RECORD;
  v_found boolean;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'payroll.read');   -- L6 S3 (0320): READ
  PERFORM ledger.require_tenant(p_tenant_id);
  IF p_tax_month NOT BETWEEN 1 AND 12 OR p_tax_year NOT BETWEEN 2000 AND 2100 THEN
    RAISE EXCEPTION 'PAYROLL_HEADER_INVALID: tax year/month out of range' USING ERRCODE = '22023';
  END IF;
  v_code := lpad(p_tax_year::text, 4, '0') || lpad(p_tax_month::text, 2, '0');
  FOREACH k IN ARRAY ARRAY['WHT_102_PAYROLL','SOCIAL_SECURITY'] LOOP
    v_found := false;
    FOR r IN SELECT stp.id, stp.due_day_rule, stp.due_date FROM ledger.statutory_tax_payments stp
              WHERE stp.tenant_id = p_tenant_id AND stp.tax_kind = k AND stp.report_period_code = v_code ORDER BY stp.id LOOP
      v_found := true;
      tax_kind := k; statutory_payment_id := r.id; due_day_rule := r.due_day_rule; recorded_due_date := r.due_date;
      IF r.due_day_rule NOT IN (15, 16, 19) THEN
        expected_due_date := NULL; reconcile_status := 'RULE_NOT_PAYROLL';
      ELSE
        expected_due_date := ledger._r3_tax_due_date(p_tenant_id, v_code, r.due_day_rule);
        reconcile_status := CASE WHEN expected_due_date = r.due_date THEN 'MATCH' ELSE 'MISMATCH' END;
      END IF;
      RETURN NEXT;
    END LOOP;
    IF NOT v_found THEN
      tax_kind := k; statutory_payment_id := NULL; due_day_rule := 15; recorded_due_date := NULL;
      expected_due_date := ledger._r3_tax_due_date(p_tenant_id, v_code, 15::smallint);
      reconcile_status := 'MISSING';
      RETURN NEXT;
    END IF;
  END LOOP;
END;
$function$;

-- record_shaam_outcome: IRREVERSIBLE docs.finalize_invoice
CREATE OR REPLACE FUNCTION ledger.record_shaam_outcome(p_tenant_id uuid, p_doc_id uuid, p_outcome_status text, p_transport_outcome text, p_actor_user_id uuid, p_alloc_no character varying DEFAULT NULL::character varying, p_error_code character varying DEFAULT NULL::character varying, p_error_msg text DEFAULT NULL::text, p_response_payload jsonb DEFAULT NULL::jsonb, p_approval_token_id uuid DEFAULT NULL::uuid)
 RETURNS TABLE(new_doc_status text, journal_entry_no bigint, allocation_no_9 character)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
BEGIN
  PERFORM ledger.l6_guard_irreversible(
    p_action => 'RECORD_SHAAM_OUTCOME',
    p_permission_code => 'docs.finalize_invoice',
    p_branch_id => (SELECT l6g_d.branch_id FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_doc_id),
    p_warehouse_ids => (SELECT array_agg(DISTINCT l6g_z.w ORDER BY l6g_z.w) FROM (SELECT l6g_l.warehouse_id AS w FROM ledger.document_lines l6g_l WHERE l6g_l.tenant_id = ledger.current_tenant_id() AND l6g_l.document_id = p_doc_id UNION SELECT l6g_l.to_warehouse_id FROM ledger.document_lines l6g_l WHERE l6g_l.tenant_id = ledger.current_tenant_id() AND l6g_l.document_id = p_doc_id) l6g_z WHERE l6g_z.w IS NOT NULL),
    p_doc_type => (SELECT l6g_d.doc_type::text FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_doc_id),
    p_amount_agorot => (SELECT l6g_d.total_inc_vat_agorot FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_doc_id),
    p_counterparty_id => (SELECT COALESCE(l6g_d.customer_id, l6g_d.supplier_id) FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_doc_id));   -- L6 S3 (0320): IRREVERSIBLE
  IF ledger._r4a_doc_prelock(p_tenant_id, p_doc_id, p_actor_user_id) THEN
    PERFORM set_config('r4a.actor', p_actor_user_id::text, true);
  END IF;
  RETURN QUERY SELECT * FROM ledger._r2_record_shaam_outcome_core(
    p_tenant_id, p_doc_id, p_outcome_status, p_transport_outcome, p_actor_user_id,
    p_alloc_no, p_error_code, p_error_msg, p_response_payload, p_approval_token_id);
END;
$function$;

-- resolve_item_price: READ pricing.read
CREATE OR REPLACE FUNCTION ledger.resolve_item_price(p_tenant_id uuid, p_customer_id uuid, p_item_id uuid, p_date date, p_qty_scaled4 bigint DEFAULT 10000, p_uom_name text DEFAULT NULL::text)
 RETURNS TABLE(unit_price_micros bigint, list_price_micros bigint, discount_bps integer, price_source text, source_id uuid, price_list_id uuid, currency_code character)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  it   RECORD;
  cu   RECORD;
  sp   RECORD;
  pl   RECORD;
  pli  RECORD;
  pr   RECORD;
  fd   RECORD;
  v_uom TEXT;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'pricing.read',
    p_counterparty_id => p_customer_id);   -- L6 S3 (0320): READ
  PERFORM ledger.require_tenant(p_tenant_id);
  IF p_date IS NULL OR p_qty_scaled4 IS NULL OR p_qty_scaled4 <= 0 THEN
    RAISE EXCEPTION 'PRICE_BAD_ARGS: date and a positive quantity are required' USING ERRCODE = '22023';
  END IF;
  SELECT i.id, i.family_id, i.base_uom INTO it FROM ledger.items i WHERE i.tenant_id = p_tenant_id AND i.id = p_item_id;
  IF it.id IS NULL THEN
    RAISE EXCEPTION 'PRICE_ITEM_UNKNOWN: %', p_item_id USING ERRCODE = '23503';
  END IF;
  SELECT NULL::uuid AS id, NULL::text AS default_price_list_code, NULL::integer AS default_discount_bps INTO cu;
  IF p_customer_id IS NOT NULL THEN
    SELECT c.id, c.default_price_list_code, c.default_discount_bps INTO cu
      FROM ledger.customers c WHERE c.tenant_id = p_tenant_id AND c.id = p_customer_id;
    IF cu.id IS NULL THEN
      RAISE EXCEPTION 'PRICE_CUSTOMER_UNKNOWN: %', p_customer_id USING ERRCODE = '23503';
    END IF;
  END IF;
  v_uom := COALESCE(p_uom_name, it.base_uom);
  -- give every optional record its shape (all NULL) before branches read it
  SELECT s.* INTO sp FROM ledger.customer_special_prices s WHERE false;
  SELECT NULL::uuid AS id, NULL::char(3) AS currency_code INTO pl;
  SELECT NULL::bigint AS unit_price_micros, NULL::integer AS discount_bps INTO pli;

  -- 1 / 2: customer special price
  IF p_customer_id IS NOT NULL THEN
    SELECT s.* INTO sp FROM ledger.customer_special_prices s
     WHERE s.tenant_id = p_tenant_id AND s.customer_id = p_customer_id AND s.item_id = p_item_id
       AND s.uom_name = v_uom AND s.is_active AND s.min_qty_scaled4 <= p_qty_scaled4
       AND s.effective_from <= p_date AND (s.effective_to IS NULL OR s.effective_to >= p_date)
     ORDER BY s.min_qty_scaled4 DESC, s.effective_from DESC, s.id LIMIT 1;
  END IF;

  -- base: the customer's SALES list
  IF cu.default_price_list_code IS NOT NULL THEN
    SELECT l.id, l.currency_code INTO pl FROM ledger.price_lists l
     WHERE l.tenant_id = p_tenant_id AND l.price_list_code = cu.default_price_list_code AND l.list_kind = 'SALES'
       AND l.is_active AND l.effective_from <= p_date AND (l.effective_to IS NULL OR l.effective_to >= p_date)
     ORDER BY l.effective_from DESC, l.id LIMIT 1;
    IF pl.id IS NOT NULL THEN
      SELECT x.unit_price_micros, x.discount_bps INTO pli FROM ledger.price_list_items x
       WHERE x.tenant_id = p_tenant_id AND x.price_list_id = pl.id AND x.item_id = p_item_id AND x.uom_name = v_uom
         AND x.min_qty_scaled4 <= p_qty_scaled4
       ORDER BY x.min_qty_scaled4 DESC, x.id LIMIT 1;
    END IF;
  END IF;

  IF sp.id IS NOT NULL AND sp.special_unit_price_micros IS NOT NULL THEN
    RETURN QUERY SELECT sp.special_unit_price_micros, pli.unit_price_micros, 0, 'SPECIAL_PRICE'::text, sp.id, pl.id, sp.currency_code;
    RETURN;
  END IF;
  IF pli.unit_price_micros IS NULL THEN
    RETURN QUERY SELECT NULL::bigint, NULL::bigint, NULL::integer, 'NONE'::text, NULL::uuid, pl.id, pl.currency_code;
    RETURN;
  END IF;

  IF sp.id IS NOT NULL THEN
    RETURN QUERY SELECT ledger._r4a_rdiv(pli.unit_price_micros::numeric * (10000 - sp.special_discount_bps), 10000),
      pli.unit_price_micros, sp.special_discount_bps, 'SPECIAL_DISCOUNT'::text, sp.id, pl.id, pl.currency_code;
    RETURN;
  END IF;

  -- 3: promotions on the item or any ancestor family
  SELECT p.id, p.discount_bps INTO pr FROM ledger.promotional_campaigns p
   WHERE p.tenant_id = p_tenant_id AND p.is_active AND p.customer_segment_code IS NULL
     AND p.min_qty_scaled4 <= p_qty_scaled4 AND p.effective_from <= p_date AND p.effective_to >= p_date
     AND (p.target_item_id = p_item_id OR p.target_family_id IN (
           WITH RECURSIVE up(fid, depth) AS (
             SELECT it.family_id, 0 WHERE it.family_id IS NOT NULL
             UNION ALL
             SELECT f.parent_family_id, up.depth + 1 FROM up JOIN ledger.item_families f ON f.tenant_id = p_tenant_id AND f.id = up.fid
              WHERE f.parent_family_id IS NOT NULL AND up.depth < 64)
           SELECT fid FROM up))
   ORDER BY p.priority, p.discount_bps DESC, p.promo_code LIMIT 1;
  IF pr.id IS NOT NULL THEN
    RETURN QUERY SELECT ledger._r4a_rdiv(pli.unit_price_micros::numeric * (10000 - pr.discount_bps), 10000),
      pli.unit_price_micros, pr.discount_bps, 'PROMOTION'::text, pr.id, pl.id, pl.currency_code;
    RETURN;
  END IF;

  -- 4: customer family discount, nearest ancestor first
  IF p_customer_id IS NOT NULL AND it.family_id IS NOT NULL THEN
    WITH RECURSIVE up(fid, depth) AS (
      SELECT it.family_id, 0
      UNION ALL
      SELECT f.parent_family_id, up.depth + 1 FROM up JOIN ledger.item_families f ON f.tenant_id = p_tenant_id AND f.id = up.fid
       WHERE f.parent_family_id IS NOT NULL AND up.depth < 64)
    SELECT d.id, d.discount_bps INTO fd FROM up JOIN ledger.customer_family_discounts d
        ON d.tenant_id = p_tenant_id AND d.customer_id = p_customer_id AND d.family_id = up.fid
     WHERE d.is_active AND d.effective_from <= p_date AND (d.effective_to IS NULL OR d.effective_to >= p_date)
     ORDER BY up.depth, d.effective_from DESC, d.id LIMIT 1;
    IF fd.id IS NOT NULL THEN
      RETURN QUERY SELECT ledger._r4a_rdiv(pli.unit_price_micros::numeric * (10000 - fd.discount_bps), 10000),
        pli.unit_price_micros, fd.discount_bps, 'FAMILY_DISCOUNT'::text, fd.id, pl.id, pl.currency_code;
      RETURN;
    END IF;
  END IF;

  -- 5 / 6
  IF COALESCE(pli.discount_bps, 0) > 0 THEN
    RETURN QUERY SELECT ledger._r4a_rdiv(pli.unit_price_micros::numeric * (10000 - pli.discount_bps), 10000),
      pli.unit_price_micros, pli.discount_bps, 'PRICE_LIST_DISCOUNT'::text, pl.id, pl.id, pl.currency_code;
    RETURN;
  END IF;
  IF COALESCE(cu.default_discount_bps, 0) > 0 THEN
    RETURN QUERY SELECT ledger._r4a_rdiv(pli.unit_price_micros::numeric * (10000 - cu.default_discount_bps), 10000),
      pli.unit_price_micros, cu.default_discount_bps, 'CUSTOMER_DISCOUNT'::text, cu.id, pl.id, pl.currency_code;
    RETURN;
  END IF;
  RETURN QUERY SELECT pli.unit_price_micros, pli.unit_price_micros, 0, 'PRICE_LIST'::text, pl.id, pl.id, pl.currency_code;
END;
$function$;

-- restock_returned_serial: WRITE inventory.move
CREATE OR REPLACE FUNCTION ledger.restock_returned_serial(p_tenant_id uuid, p_serial_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v_actor UUID; s RECORD;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'inventory.move',
    p_warehouse_ids => (SELECT array_agg(l6g_x.warehouse_id) FROM ledger.inventory_serials l6g_x WHERE l6g_x.tenant_id = ledger.current_tenant_id() AND l6g_x.id = p_serial_id AND l6g_x.warehouse_id IS NOT NULL));   -- L6 S3 (0320): WRITE
  v_actor := ledger._r3_actor(p_tenant_id);
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_INVENTORY_COMMERCE', ARRAY[]::date[], ARRAY[]::uuid[]);
  SELECT * INTO s FROM ledger.inventory_serials WHERE tenant_id = p_tenant_id AND id = p_serial_id FOR NO KEY UPDATE;   -- 19
  IF NOT FOUND THEN RAISE EXCEPTION 'INV_SERIAL_UNKNOWN: %', p_serial_id USING ERRCODE = '23514'; END IF;
  IF s.status <> 'RETURNED' THEN
    RAISE EXCEPTION 'INV_SERIAL_STATE: serial % is %, only RETURNED units are restocked', s.serial_no, s.status USING ERRCODE = '23514';
  END IF;
  UPDATE ledger.inventory_serials SET status = 'IN_STOCK', shipped_document_id = NULL WHERE tenant_id = p_tenant_id AND id = p_serial_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'INV_SERIAL_RESTOCKED', 'inventory_serials', p_serial_id, v_actor, NULL, NULL,
    jsonb_build_object('serial_no', s.serial_no));
END;
$function$;

-- set_inventory_guardrails: IRREVERSIBLE inventory.manage_settings
CREATE OR REPLACE FUNCTION ledger.set_inventory_guardrails(p_tenant_id uuid, p_below_cost_sale_mode text, p_min_margin_bps integer, p_enforce_serial_on_delivery boolean, p_duplicate_sku_in_order_mode text, p_approval_token_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v_actor UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible(
    p_action => 'SET_INVENTORY_GUARDRAILS',
    p_permission_code => 'inventory.manage_settings');   -- L6 S3 (0320): IRREVERSIBLE
  v_actor := ledger._r3_actor(p_tenant_id);
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_INVENTORY_COMMERCE', ARRAY[]::date[], ARRAY[]::uuid[]);
  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'UPDATE_PACK_SETTINGS',
                                   ledger.pack_token_target(p_tenant_id, 'PACK_INVENTORY_COMMERCE'), v_actor);  -- 50
  INSERT INTO ledger.tenant_inventory_guardrails (tenant_id, duplicate_sku_in_order_mode, below_cost_sale_mode, min_margin_bps,
    enforce_serial_on_delivery, updated_by, updated_at)
  VALUES (p_tenant_id, COALESCE(p_duplicate_sku_in_order_mode, 'WARN'), COALESCE(p_below_cost_sale_mode, 'WARN'), p_min_margin_bps,
    COALESCE(p_enforce_serial_on_delivery, true), v_actor, now())
  ON CONFLICT (tenant_id) DO UPDATE SET
    duplicate_sku_in_order_mode = EXCLUDED.duplicate_sku_in_order_mode, below_cost_sale_mode = EXCLUDED.below_cost_sale_mode,
    min_margin_bps = EXCLUDED.min_margin_bps, enforce_serial_on_delivery = EXCLUDED.enforce_serial_on_delivery,
    updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at;
  PERFORM ledger.append_audit_event(p_tenant_id, 'INV_GUARDRAILS_UPDATED', 'tenant_inventory_guardrails', p_tenant_id, v_actor, NULL, NULL,
    jsonb_build_object('below_cost_sale_mode', p_below_cost_sale_mode, 'min_margin_bps', p_min_margin_bps,
                       'enforce_serial_on_delivery', p_enforce_serial_on_delivery, 'approval_token_id', p_approval_token_id));
END;
$function$;

-- trace_serial: READ inventory.read
CREATE OR REPLACE FUNCTION ledger.trace_serial(p_tenant_id uuid, p_item_id uuid, p_serial_no text)
 RETURNS TABLE(seq bigint, event_date date, event_kind text, document_id uuid, doc_type text, doc_no character varying, document_line_id uuid, movement_id uuid, warehouse_id uuid, qty_delta_scaled4 bigint, rma_id uuid, rma_no character varying, rma_status text, current_status text)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'inventory.read');   -- L6 S3 (0320): READ
  PERFORM ledger.require_tenant(p_tenant_id);
  RETURN QUERY
  WITH ev AS (
    SELECT m.movement_date AS ed, m.movement_seq AS ms, m.movement_kind::text AS ek, d.id AS did, d.doc_type::text AS dt, d.doc_no AS dn,
           dl.id AS lid, m.id AS mid, m.warehouse_id AS wid, m.qty_delta_scaled4 AS q,
           NULL::uuid AS rid, NULL::varchar(20) AS rno, NULL::text AS rst
      FROM ledger.document_lines dl
      JOIN ledger.documents d ON d.tenant_id = dl.tenant_id AND d.id = dl.document_id AND d.status = 'FINALIZED'
      JOIN ledger.inventory_movements m ON m.tenant_id = dl.tenant_id AND m.source_document_line_id = dl.id
     WHERE dl.tenant_id = p_tenant_id AND dl.item_id = p_item_id AND NULLIF(btrim(dl.serial_number), '') = p_serial_no
    UNION ALL
    SELECT r.created_at::date, NULL::bigint, 'RMA_' || r.rma_kind, r.return_doc_id, NULL, NULL, r.source_line_id, NULL, r.warehouse_id, NULL,
           r.id, r.rma_no, r.status
      FROM ledger.rma_orders r
     WHERE r.tenant_id = p_tenant_id AND r.item_id = p_item_id AND r.serial_no = p_serial_no)
  SELECT row_number() OVER (ORDER BY ev.ed, ev.ms NULLS LAST, ev.rid)::bigint, ev.ed, ev.ek, ev.did, ev.dt, ev.dn, ev.lid, ev.mid, ev.wid, ev.q,
         ev.rid, ev.rno, ev.rst,
         (SELECT s.status FROM ledger.inventory_serials s WHERE s.tenant_id = p_tenant_id AND s.item_id = p_item_id AND s.serial_no = p_serial_no)
    FROM ev
   ORDER BY 1;
END;
$function$;

-- unlink_blanket_release: WRITE sales.blanket_orders
CREATE OR REPLACE FUNCTION ledger.unlink_blanket_release(p_tenant_id uuid, p_document_line_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v_actor UUID; r RECORD;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'sales.blanket_orders',
    p_counterparty_id => (SELECT COALESCE(l6g_b.customer_id, l6g_b.supplier_id) FROM ledger.blanket_orders l6g_b WHERE l6g_b.tenant_id = ledger.current_tenant_id() AND l6g_b.id = (SELECT l6g_br.blanket_order_id FROM ledger.r4a_blanket_releases l6g_br WHERE l6g_br.tenant_id = ledger.current_tenant_id() AND l6g_br.document_line_id = p_document_line_id)));   -- L6 S3 (0320): WRITE
  v_actor := ledger._r3_actor(p_tenant_id);
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_INVENTORY_COMMERCE', ARRAY[]::date[], ARRAY[]::uuid[]);
  SELECT * INTO r FROM ledger.r4a_blanket_releases WHERE tenant_id = p_tenant_id AND document_line_id = p_document_line_id;
  IF r.id IS NULL THEN RETURN; END IF;
  PERFORM ledger._r4a_blanket_lock(p_tenant_id, r.blanket_order_id, false);                                        -- 23
  PERFORM 1 FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = r.document_id FOR NO KEY UPDATE;          -- 26
  SELECT r0.*, d.status AS doc_status INTO r FROM ledger.r4a_blanket_releases r0
    JOIN ledger.documents d ON d.tenant_id = r0.tenant_id AND d.id = r0.document_id
   WHERE r0.tenant_id = p_tenant_id AND r0.id = r.id;
  IF r.status <> 'LINKED' OR r.doc_status <> 'DRAFT' THEN
    RAISE EXCEPTION 'BLANKET_DOC_NOT_DRAFT: a consumed call-off is undone only by cancelling its document' USING ERRCODE = '23514';
  END IF;
  DELETE FROM ledger.r4a_blanket_releases WHERE tenant_id = p_tenant_id AND id = r.id AND status = 'LINKED';
END;
$function$;

-- update_pack_settings: IRREVERSIBLE inventory.manage_settings
CREATE OR REPLACE FUNCTION ledger.update_pack_settings(p_tenant_id uuid, p_pack_code text, p_settings jsonb, p_approval_token_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_id    UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible(
    p_action => 'UPDATE_PACK_SETTINGS',
    p_permission_code => 'inventory.manage_settings');   -- L6 S3 (0320): IRREVERSIBLE
  v_actor := ledger._r4_pack_admin_prelude(p_tenant_id, p_pack_code);
  SELECT id INTO v_id FROM ledger.tenant_enabled_packs
   WHERE tenant_id = p_tenant_id AND pack_code = p_pack_code AND disabled_at IS NULL;
  IF v_id IS NULL THEN
    RAISE EXCEPTION 'PACK_NOT_ENABLED: %', p_pack_code USING ERRCODE = '42501';
  END IF;
  PERFORM ledger._r3_consume_token(p_tenant_id, p_approval_token_id, 'UPDATE_PACK_SETTINGS',
                                   ledger.pack_token_target(p_tenant_id, p_pack_code), v_actor);
  PERFORM ledger._r4_apply_pack_settings(v_id, p_settings, false);
  PERFORM ledger.append_audit_event(p_tenant_id, 'PACK_SETTINGS_UPDATED', 'tenant_enabled_packs', v_id, v_actor, NULL, NULL,
    jsonb_build_object('pack_code', p_pack_code, 'settings', COALESCE(p_settings, '{}'::jsonb), 'approval_token_id', p_approval_token_id));
END;
$function$;

-- v_b2c_catalog_prices: READ pricing.read
CREATE OR REPLACE FUNCTION ledger.v_b2c_catalog_prices(p_tenant_id uuid, p_as_of timestamp with time zone DEFAULT now())
 RETURNS TABLE(item_id uuid, internal_sku text, price_list_id uuid, price_source text, price_kind text, price_inc_vat_agorot bigint, net_content_value numeric, net_content_unit text, unit_price_basis text, unit_price_agorot bigint, prior_30d_lowest_regular_agorot bigint, promo_is_lawful boolean)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'pricing.read');   -- L6 S3 (0320): READ
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  RETURN QUERY
  WITH lists AS (
    SELECT pl.id FROM ledger.price_lists pl
     WHERE pl.tenant_id = p_tenant_id AND pl.is_b2c_consumer AND COALESCE(pl.is_active, true)
       AND pl.effective_from <= p_as_of::date AND (pl.effective_to IS NULL OR pl.effective_to >= p_as_of::date)
  ), hist AS (
    SELECT DISTINCT ON (h.item_id, h.price_list_id) h.item_id, h.price_list_id, h.price_kind, h.price_inc_vat_agorot,
           h.prior_30d_lowest_regular_agorot
      FROM ledger.consumer_price_history h JOIN lists l ON l.id = h.price_list_id
     WHERE h.tenant_id = p_tenant_id AND h.effective_from <= p_as_of AND (h.effective_to IS NULL OR h.effective_to > p_as_of)
     ORDER BY h.item_id, h.price_list_id, (h.price_kind = 'SALE_PROMO') DESC, h.effective_from DESC, h.created_at DESC
  ), base AS (
    SELECT pli.item_id, pli.price_list_id, ledger.round_half_up_div(pli.unit_price_micros::numeric, 10000) AS agorot
      FROM ledger.price_list_items pli JOIN lists l ON l.id = pli.price_list_id
     WHERE pli.tenant_id = p_tenant_id AND COALESCE(pli.min_qty_scaled4, 0) <= 10000
  ), priced AS (
    SELECT COALESCE(h.item_id, b.item_id) AS item_id, COALESCE(h.price_list_id, b.price_list_id) AS price_list_id,
           CASE WHEN h.item_id IS NOT NULL THEN 'PRICE_HISTORY' ELSE 'PRICE_LIST' END AS src,
           COALESCE(h.price_kind, 'REGULAR') AS kind, COALESCE(h.price_inc_vat_agorot, b.agorot) AS agorot,
           h.prior_30d_lowest_regular_agorot AS low
      FROM hist h FULL JOIN (SELECT DISTINCT ON (base.item_id, base.price_list_id) * FROM base) b
        ON b.item_id = h.item_id AND b.price_list_id = h.price_list_id
  )
  SELECT p.item_id, i.internal_sku::text, p.price_list_id, p.src, p.kind, p.agorot, i.net_content_value, i.net_content_unit, i.unit_price_basis,
         CASE WHEN i.net_content_value IS NULL THEN NULL
              ELSE ledger.round_half_up_div(p.agorot::numeric * CASE i.unit_price_basis WHEN 'PER_100ML' THEN 100 WHEN 'PER_100G' THEN 100
                                                                                          WHEN 'PER_1L' THEN 1000 WHEN 'PER_1KG' THEN 1000 ELSE 1 END,
                                            ledger._r4r_net_content_base(i.net_content_value, i.net_content_unit)) END,
         p.low,
         CASE WHEN p.kind = 'SALE_PROMO' THEN p.low IS NOT NULL AND p.agorot < p.low ELSE NULL END
    FROM priced p JOIN ledger.items i ON i.tenant_id = p_tenant_id AND i.id = p.item_id
   ORDER BY i.internal_sku, p.price_list_id;
END;
$function$;

-- v_standards_distribution_channels: READ standards.read
CREATE OR REPLACE FUNCTION ledger.v_standards_distribution_channels(p_item_id uuid, p_import_case_id uuid, p_from date, p_to date)
 RETURNS TABLE(document_id uuid, doc_type text, doc_no text, doc_date date, customer_id uuid, customer_name text, customer_kind text, address_he text, quantity numeric)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE v_t UUID := NULLIF(current_setting('app.tenant_id', true), '')::uuid;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'standards.read');   -- L6 S3 (0320): READ
  PERFORM ledger.require_tenant(v_t);
  RETURN QUERY
  SELECT d.id, d.doc_type::text, d.doc_no::text, d.doc_date, d.customer_id, COALESCE(d.snapshot_name, c.legal_name)::text, c.customer_kind,
         concat_ws(', ', NULLIF(concat_ws(' ', COALESCE(d.snapshot_street, a.street), COALESCE(d.snapshot_house_no, a.house_no)), ''),
                   COALESCE(d.snapshot_city, a.city))::text,
         sum(COALESCE(l.base_qty_scaled4, l.quantity_scaled4))::numeric / 10000
    FROM ledger.documents d
    JOIN ledger.document_lines l ON l.tenant_id = d.tenant_id AND l.document_id = d.id
    LEFT JOIN ledger.customers c ON c.tenant_id = d.tenant_id AND c.id = d.customer_id
    LEFT JOIN LATERAL (SELECT * FROM ledger.customer_addresses ca WHERE ca.tenant_id = d.tenant_id AND ca.customer_id = d.customer_id
                        ORDER BY ca.is_default DESC NULLS LAST, ca.id LIMIT 1) a ON true
   WHERE d.tenant_id = v_t AND d.status = 'FINALIZED' AND d.doc_type IN ('200', '205', '305', '310', '320')
     AND d.doc_date BETWEEN p_from AND p_to AND l.item_id = p_item_id
     AND (p_import_case_id IS NULL OR l.import_case_id = p_import_case_id)
   GROUP BY d.id, d.doc_type, d.doc_no, d.doc_date, d.customer_id, d.snapshot_name, c.legal_name, c.customer_kind,
            d.snapshot_street, d.snapshot_house_no, d.snapshot_city, a.street, a.house_no, a.city
   ORDER BY d.doc_date, d.doc_no;
END;
$function$;

-- v_tamir_packaging_report: WRITE packaging.manage
CREATE OR REPLACE FUNCTION ledger.v_tamir_packaging_report(p_tenant_id uuid, p_from date, p_to date, p_filing_period text DEFAULT NULL::text)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_year   INTEGER := EXTRACT(YEAR FROM p_from)::int;
  v_period TEXT;
  v_prof   RECORD;
  v_ex     RECORD;
  v_vat    TEXT;
  v_hh     JSONB; v_co JSONB; v_ded JSONB; v_fee JSONB; v_sum JSONB;
  v_g NUMERIC; v_h NUMERIC; v_i NUMERIC; v_j BIGINT; v_l BIGINT; v_l05 BIGINT;
  v_turnover_kg NUMERIC;
BEGIN
  PERFORM ledger.l6_guard(
    p_permission_code => 'packaging.manage');   -- L6 S3 (0320): WRITE
  PERFORM ledger.require_tenant(p_tenant_id);
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_INVENTORY_COMMERCE');
  PERFORM ledger._r3_actor(p_tenant_id);
  IF p_from IS NULL OR p_to IS NULL OR p_to < p_from OR EXTRACT(YEAR FROM p_to)::int <> v_year THEN
    RAISE EXCEPTION 'TAMIR_REPORT_PERIOD_INVALID: % .. % must be one calendar year', p_from, p_to USING ERRCODE = '22023';
  END IF;
  v_period := COALESCE(p_filing_period,
                CASE WHEN p_from = make_date(v_year, 1, 1) AND p_to = make_date(v_year, 6, 30) THEN 'H1'
                     WHEN p_from = make_date(v_year, 7, 1) AND p_to = make_date(v_year, 12, 31) THEN 'H2'
                     WHEN p_from = make_date(v_year, 1, 1) AND p_to = make_date(v_year, 12, 31) THEN 'ANNUAL_AUDITED' END);
  IF v_period IS NULL OR v_period NOT IN ('H1', 'H2', 'ANNUAL_AUDITED') THEN
    RAISE EXCEPTION 'TAMIR_REPORT_PERIOD_INVALID: % .. % is not H1 / H2 / ANNUAL_AUDITED', p_from, p_to USING ERRCODE = '22023';
  END IF;
  SELECT * INTO v_prof FROM ledger.tenant_tamir_profiles WHERE tenant_id = p_tenant_id AND reporting_year = v_year;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'TAMIR_PROFILE_MISSING: no tenant_tamir_profiles row for %', v_year USING ERRCODE = '23514';
  END IF;
  -- defence in depth (the #87 CHECKs + trigger already refuse these rows)
  IF v_prof.household_method = 'TURNOVER' AND v_prof.reporting_year = v_prof.first_reporting_year THEN
    RAISE EXCEPTION 'TAMIR_FIRST_YEAR_TURNOVER_BLOCKED: %', v_year USING ERRCODE = '23514';
  END IF;
  IF v_prof.household_method = 'TURNOVER' AND v_prof.is_five_year_detailed_reset_year THEN
    RAISE EXCEPTION 'TAMIR_RESET_YEAR_TURNOVER_BLOCKED: %', v_year USING ERRCODE = '23514';
  END IF;
  PERFORM ledger._r4r_tamir_assert_movements(p_tenant_id, p_from, p_to, v_prof.household_method);

  CREATE TEMP TABLE _r4r_tamir_m ON COMMIT DROP AS
    SELECT * FROM ledger._r4r_tamir_movements(p_tenant_id, p_from, p_to, v_prof.household_method);

  IF v_prof.household_method = 'TURNOVER' THEN
    SELECT COALESCE(sum(line_grams), 0) / 1000.0 INTO v_turnover_kg FROM _r4r_tamir_m WHERE billing_stream = 'HOUSEHOLD';
    IF v_turnover_kg <> 0 THEN
      DROP TABLE _r4r_tamir_m;
      RAISE EXCEPTION 'TAMIR_TURNOVER_FORMULA_NOT_SPECIFIED: the turnover-method household fee has no formula in spec §5.2 #7 (% kg)', v_turnover_kg
        USING ERRCODE = '0A000';
    END IF;
  END IF;

  -- 02 / 03: one row per (item, sheet [, #96 factor], per-unit grams); units net of every deduction
  CREATE TEMP TABLE _r4r_tamir_rows ON COMMIT DROP AS
    SELECT m.billing_stream, m.item_id, m.internal_sku, m.item_name_he, m.sheet_id, m.factor_id, m.tmir_family_code, m.packaging_level,
           m.material_type, m.eco_modulation_category, m.recyclability_grade, m.recycled_content_pct, m.unit_grams,
           sum(CASE WHEN m.move_kind = 'SALE' THEN m.units ELSE -m.units END) AS units_net,
           count(DISTINCT m.document_id) AS docs
      FROM _r4r_tamir_m m
     GROUP BY 1,2,3,4,5,6,7,8,9,10,11,12,13;

  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'internal_sku', r.internal_sku, 'item_name_he', left(r.item_name_he, 50), 'tmir_family_code', r.tmir_family_code,
           'packaging_level', r.packaging_level, 'material_type', r.material_type, 'eco_modulation_category', r.eco_modulation_category,
           'recyclability_grade', r.recyclability_grade, 'recycled_content_pct', r.recycled_content_pct,
           'units_sold_net', round(r.units_net, 4), 'unit_packaging_grams', round(r.unit_grams, 4),
           'total_weight_kg', round(r.units_net * r.unit_grams / 1000, 3), 'source_doc_count', r.docs)
           ORDER BY r.internal_sku, r.packaging_level, r.material_type, r.sheet_id), '[]'::jsonb),
         COALESCE(sum(round(r.units_net * r.unit_grams / 1000, 3)), 0)
    INTO v_hh, v_g FROM _r4r_tamir_rows r WHERE r.billing_stream = 'HOUSEHOLD';

  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'internal_sku', r.internal_sku, 'item_name_he', left(r.item_name_he, 50), 'tmir_family_code', r.tmir_family_code,
           'packaging_level', r.packaging_level, 'material_type', r.material_type, 'eco_modulation_category', r.eco_modulation_category,
           'recyclability_grade', r.recyclability_grade, 'units_sold_net', round(r.units_net, 4),
           'unit_packaging_grams', round(r.unit_grams, 3), 'total_weight_kg', round(r.units_net * r.unit_grams / 1000, 3))
           ORDER BY r.internal_sku, r.packaging_level, r.material_type, r.sheet_id), '[]'::jsonb),
         COALESCE(sum(round(r.units_net * r.unit_grams / 1000, 3)), 0)
    INTO v_co, v_h FROM _r4r_tamir_rows r WHERE r.billing_stream = 'COMMERCIAL' AND v_prof.commercial_tr_enabled;
  IF NOT v_prof.commercial_tr_enabled THEN DELETE FROM _r4r_tamir_rows WHERE billing_stream = 'COMMERCIAL'; END IF;

  -- 04: one row per deduction movement
  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'deduction_kind', m.move_kind, 'document_no', m.document_no, 'doc_date', to_char(m.doc_date, 'YYYY-MM-DD'),
           'internal_sku', m.internal_sku, 'stream', m.billing_stream, 'material_type', m.material_type,
           'deducted_units', round(m.units, 4), 'deducted_weight_kg', round(m.line_grams / 1000.0, 3))
           ORDER BY m.doc_date, m.document_no, m.internal_sku, m.move_kind, m.material_type), '[]'::jsonb),
         COALESCE(sum(m.line_grams), 0) / 1000.0
    INTO v_ded, v_i FROM _r4r_tamir_m m WHERE m.move_kind <> 'SALE';

  -- 05: fee per (stream, family, material, eco category, grade, recycled %), tariff of the reporting year
  CREATE TEMP TABLE _r4r_tamir_fee ON COMMIT DROP AS
    SELECT g.*, t.tariff_id, t.base_tariff_agorot_per_kg AS base, t.eco_bonus_malus_bps AS bps,
           (round(GREATEST(g.kg, 0), 3) * 1000) AS grams
      FROM (SELECT r.billing_stream, r.tmir_family_code, r.material_type, r.eco_modulation_category, r.recyclability_grade,
                   r.recycled_content_pct, sum(round(r.units_net * r.unit_grams / 1000, 3)) AS kg
              FROM _r4r_tamir_rows r GROUP BY 1,2,3,4,5,6) g
      CROSS JOIN LATERAL ledger.r4_resolve_tamir_tariff(v_year,
                  CASE WHEN g.billing_stream = 'HOUSEHOLD' AND v_prof.household_method = 'REDUCED' THEN 'REDUCED' ELSE 'DETAILED' END,
                  g.tmir_family_code, g.billing_stream, g.material_type, g.eco_modulation_category, g.recyclability_grade,
                  g.recycled_content_pct) t;

  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'stream', f.billing_stream, 'tmir_family_code', f.tmir_family_code, 'material_type', f.material_type,
           'eco_modulation_category', f.eco_modulation_category, 'recyclability_grade', f.recyclability_grade,
           'recycled_content_pct', f.recycled_content_pct, 'net_weight_kg', round(f.grams / 1000, 3),
           'base_tariff_ils_per_kg', round(f.base / 100.0, 4), 'eco_bonus_malus_bps', f.bps,
           'base_fee_ils', round(ledger.r4_tamir_fee_agorot(f.grams, f.base, 0) / 100.0, 2),
           'ecomod_delta_ils', round((ledger.r4_tamir_fee_agorot(f.grams, f.base, f.bps) - ledger.r4_tamir_fee_agorot(f.grams, f.base, 0)) / 100.0, 2),
           'final_fee_ils', round(ledger.r4_tamir_fee_agorot(f.grams, f.base, f.bps) / 100.0, 2))
           ORDER BY f.billing_stream DESC, f.tmir_family_code, f.material_type, f.eco_modulation_category, f.recyclability_grade,
                    f.recycled_content_pct), '[]'::jsonb),
         COALESCE(sum(ledger.r4_tamir_fee_agorot(f.grams, f.base, 0)), 0),
         COALESCE(sum(ledger.r4_tamir_fee_agorot(f.grams, f.base, f.bps)), 0)
    INTO v_fee, v_j, v_l FROM _r4r_tamir_fee f;
  SELECT COALESCE(sum(round((x->>'final_fee_ils')::numeric * 100)), 0) INTO v_l05 FROM jsonb_array_elements(v_fee) x;

  -- #94 (year to date as of p_to) and the 04 <-> #94 reconciliation (exact when the period starts on 1 January)
  PERFORM ledger.r4_refresh_packaging_exemption(p_tenant_id, v_year, p_to);
  SELECT * INTO v_ex FROM ledger.packaging_exemption_tracking WHERE tenant_id = p_tenant_id AND tax_year = v_year;
  IF p_from = make_date(v_year, 1, 1) AND round(v_i * 1000) <> v_ex.returns_exports_deduction_grams THEN
    RAISE EXCEPTION 'TAMIR_EXEMPT_THRESHOLD_MISMATCH: sheet 04 deducts % g, #94 holds % g', round(v_i * 1000), v_ex.returns_exports_deduction_grams
      USING ERRCODE = '23514';
  END IF;
  IF v_l <> v_l05 OR v_g <> (SELECT COALESCE(sum((x->>'total_weight_kg')::numeric), 0) FROM jsonb_array_elements(v_hh) x)
     OR v_h <> (SELECT COALESCE(sum((x->>'total_weight_kg')::numeric), 0) FROM jsonb_array_elements(v_co) x) THEN
    RAISE EXCEPTION 'TAMIR_WORKBOOK_TOTAL_MISMATCH: L % vs SUM(05) %, G %, H %', v_l, v_l05, v_g, v_h USING ERRCODE = 'XX000';
  END IF;

  SELECT vat_id INTO v_vat FROM ledger.tenants WHERE id = p_tenant_id;
  v_sum := jsonb_build_object(
    'reporting_year', v_year, 'filing_period', v_period, 'tenant_vat_id', v_vat, 'household_method', v_prof.household_method,
    'exemption_status', v_ex.exemption_status, 'cumulative_packaging_kg', round(v_ex.cumulative_packaging_grams / 1000.0, 3),
    'total_household_kg', round(v_g, 3), 'total_commercial_kg', round(v_h, 3), 'total_deductions_kg', round(v_i, 3),
    'total_base_fee_ils', round(v_j / 100.0, 2), 'total_ecomod_adj_ils', round((v_l - v_j) / 100.0, 2),
    'total_payable_fee_ils', round(v_l / 100.0, 2), 'cpa_signoff_required', v_period = 'ANNUAL_AUDITED');
  v_sum := v_sum || jsonb_build_object('workbook_sha256', encode(sha256(convert_to(
             jsonb_build_object('01', v_sum, '02', v_hh, '03', v_co, '04', v_ded, '05', v_fee)::text, 'UTF8')), 'hex'));

  DROP TABLE _r4r_tamir_m; DROP TABLE _r4r_tamir_rows; DROP TABLE _r4r_tamir_fee;
  RETURN jsonb_build_object('template_id', 'TAMIR_RECOGNIZED_BODY_XLSX_V2026_1', 'sheets', jsonb_build_object(
    '01_Summary', v_sum, '02_Household_BOM_Sales', v_hh, '03_Industrial_Commercial', v_co,
    '04_Returns_Exports_Deductions', v_ded, '05_EcoModulation_FeeCalc', v_fee));
END;
$function$;

