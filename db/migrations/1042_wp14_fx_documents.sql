-- ============================================================================
-- 1042 — WP-14: Foreign-Currency Documents, Daily FX Rates, Open FX Balances
--        & Realized FX Difference Posting
--
-- Builds cleanly on top of 1039 (WP-11) without dropping ANY WP-05 or WP-11
-- fields or behavior:
--   1. Extends `ledger._gw_recalc_draft_doc(uuid, uuid)` to maintain
--      `documents.fx_total_minor` for non-ILS documents from line FX totals
--      plus FX VAT in exact integer arithmetic (`BIGINT` only, zero floats).
--   2. Extends `ledger.gw_doc_create_draft(jsonb)`,
--      `ledger.gw_doc_upsert_line(uuid, jsonb)`, and `ledger.gw_doc_get(uuid)`:
--      * When `currency_code <> 'ILS'`, requires `fx_rate_micros > 0` or
--        auto-looks up the latest rate from `ledger.fx_rates` for
--        `(currency_code, 'ILS', rate_date <= doc_date)`.
--      * Accepts `fx_rate_unit` (1, 100, 1000) on the header and optional
--        `fx_unit_price_micros` / `unit_price_fx_micros` /
--        `line_discount_fx_minor` on lines.
--      * Computes exact `line_total_fx_minor`, base ILS `line_total_ex_vat_agorot`
--        via `ledger.convert_fx_to_base(...)`, and `documents.fx_total_minor`
--        so `documents_check8` ALWAYS passes on non-ILS documents.
--   3. Adds `BEFORE UPDATE OF status` trigger `trg_wp14_documents_fx_finalize_check`
--      on `ledger.documents` verifying FX total consistency on DRAFT -> FINALIZED
--      / PENDING_SHAAM transitions for non-ILS documents.
--   4. Adds Layer 5 gateway `SECURITY DEFINER` functions (owned by
--      `il_erp_guard`, `REVOKE ALL FROM PUBLIC`, pinned `search_path`,
--      `l6_guard` + `l5_ctx` + `_l5_require_tier`):
--      * `ledger.gw_fx_rate_upsert(jsonb)`
--      * `ledger.gw_fx_rate_list(jsonb)`
--      * `ledger.gw_fx_open_balances(jsonb)`
--      * `ledger.gw_fx_realized_diff_post(jsonb)`
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ----------------------------------------------------------------------------
-- 1. Extended ledger._gw_recalc_draft_doc(uuid, uuid) — maintains fx_total_minor
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger._gw_recalc_draft_doc(p_tenant_id uuid, p_doc_id uuid)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_doc           ledger.documents%ROWTYPE;
  v_before        bigint := 0;
  v_after         bigint := 0;
  v_vat           bigint := 0;
  v_rem           bigint;
  v_n             integer;
  v_i             integer := 0;
  v_alloc         bigint;
  v_lvat          bigint;
  v_fx_minor      smallint := 2;
  v_fx_before     bigint := 0;
  v_fx_vat        bigint := 0;
  v_fx_disc_total bigint := 0;
  v_fx_total      bigint := NULL;
  r               record;
BEGIN
  SELECT * INTO v_doc FROM ledger.documents d
   WHERE d.tenant_id = p_tenant_id AND d.id = p_doc_id FOR UPDATE;
  IF v_doc.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: document %', p_doc_id USING ERRCODE = 'P0002';
  END IF;
  IF v_doc.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'DOCUMENT_NOT_DRAFT: document % is %', p_doc_id, v_doc.status USING ERRCODE = 'L5409';
  END IF;

  SELECT COALESCE(sum(line_total_ex_vat_agorot), 0)::bigint, count(*)::integer
    INTO v_before, v_n
    FROM ledger.document_lines
   WHERE tenant_id = p_tenant_id AND document_id = p_doc_id;

  IF v_doc.doc_discount_agorot > 0 AND v_before > 0 THEN
    v_rem := v_doc.doc_discount_agorot;
    FOR r IN
      SELECT id, line_total_ex_vat_agorot, vat_rate_bps_snapshot
        FROM ledger.document_lines
       WHERE tenant_id = p_tenant_id AND document_id = p_doc_id
       ORDER BY line_no
    LOOP
      v_i := v_i + 1;
      IF v_i = v_n THEN
        v_alloc := v_rem;
      ELSE
        v_alloc := ledger.round_half_up_div((v_doc.doc_discount_agorot::numeric * r.line_total_ex_vat_agorot::numeric), v_before::numeric);
        v_rem := v_rem - v_alloc;
      END IF;
      v_lvat := ledger.round_half_up_div(((r.line_total_ex_vat_agorot - v_alloc)::numeric * r.vat_rate_bps_snapshot::numeric), 10000::numeric);
      UPDATE ledger.document_lines
         SET line_doc_discount_alloc_agorot = v_alloc, line_vat_agorot = v_lvat
       WHERE tenant_id = p_tenant_id AND id = r.id;
      v_vat := v_vat + v_lvat;
    END LOOP;
  ELSE
    UPDATE ledger.document_lines
       SET line_doc_discount_alloc_agorot = 0,
           line_vat_agorot = ledger.round_half_up_div((line_total_ex_vat_agorot::numeric * vat_rate_bps_snapshot::numeric), 10000::numeric)
     WHERE tenant_id = p_tenant_id AND document_id = p_doc_id;
    SELECT COALESCE(sum(line_vat_agorot), 0)::bigint INTO v_vat
      FROM ledger.document_lines
     WHERE tenant_id = p_tenant_id AND document_id = p_doc_id;
  END IF;

  v_after := v_before - v_doc.doc_discount_agorot;

  IF btrim(v_doc.currency_code) <> 'ILS' THEN
    SELECT cu.minor_units INTO v_fx_minor
      FROM ledger.currencies cu
     WHERE cu.code = v_doc.currency_code;
    v_fx_minor := COALESCE(v_fx_minor, 2);

    IF v_n = 0 THEN
      v_fx_total := 0;
    ELSE
      IF v_doc.doc_discount_agorot > 0 AND v_doc.fx_rate_micros IS NOT NULL AND v_doc.fx_rate_micros > 0 THEN
        v_fx_disc_total := ledger.round_half_up_div(
          v_doc.doc_discount_agorot::numeric * 1000000::numeric * v_doc.fx_rate_unit::numeric
            * (10::numeric ^ GREATEST(v_fx_minor - 2, 0)),
          v_doc.fx_rate_micros::numeric * (10::numeric ^ GREATEST(2 - v_fx_minor, 0))
        );
      ELSE
        v_fx_disc_total := 0;
      END IF;

      SELECT COALESCE(sum(COALESCE(dl.line_total_fx_minor, 0)), 0)::bigint,
             COALESCE(sum(
               ledger.round_half_up_div(
                 COALESCE(dl.line_total_fx_minor, 0)::numeric * dl.vat_rate_bps_snapshot::numeric,
                 10000::numeric
               )
             ), 0)::bigint
        INTO v_fx_before, v_fx_vat
        FROM ledger.document_lines dl
       WHERE dl.tenant_id = p_tenant_id AND dl.document_id = p_doc_id;

      IF v_fx_disc_total > 0 AND v_fx_before > 0 THEN
        -- Recompute FX VAT after proportional header discount
        SELECT COALESCE(sum(
                 ledger.round_half_up_div(
                   (COALESCE(dl.line_total_fx_minor, 0)
                    - ledger.round_half_up_div(v_fx_disc_total::numeric * COALESCE(dl.line_total_fx_minor, 0)::numeric, v_fx_before::numeric)
                   )::numeric * dl.vat_rate_bps_snapshot::numeric,
                   10000::numeric
                 )
               ), 0)::bigint
          INTO v_fx_vat
          FROM ledger.document_lines dl
         WHERE dl.tenant_id = p_tenant_id AND dl.document_id = p_doc_id;
      END IF;

      v_fx_total := (v_fx_before - v_fx_disc_total) + v_fx_vat;
    END IF;
  END IF;

  UPDATE ledger.documents
     SET amount_before_discount_agorot = v_before,
         amount_after_discount_agorot = v_after,
         vat_amount_agorot = v_vat,
         total_inc_vat_agorot = v_after + v_vat,
         fx_total_minor = CASE WHEN btrim(currency_code) <> 'ILS' THEN v_fx_total ELSE NULL END
   WHERE tenant_id = p_tenant_id AND id = p_doc_id;
END;
$function$;

ALTER FUNCTION ledger._gw_recalc_draft_doc(uuid, uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._gw_recalc_draft_doc(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger._gw_recalc_draft_doc(uuid, uuid) TO il_erp_guard;

-- ----------------------------------------------------------------------------
-- 2. Finalize FX consistency check trigger on ledger.documents
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.tg_documents_fx_finalize_check()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_line_count    integer := 0;
  v_fx_line_count integer := 0;
  v_fx_minor      smallint := 2;
  v_fx_before     bigint := 0;
  v_fx_vat        bigint := 0;
  v_fx_disc       bigint := 0;
  v_expected_fx   bigint := 0;
  v_expected_base bigint := 0;
  v_tol_fx        bigint := 0;
  v_tol_base      bigint := 0;
BEGIN
  IF btrim(NEW.currency_code) = 'ILS' THEN
    RETURN NEW;
  END IF;

  IF NEW.fx_rate_micros IS NULL OR NEW.fx_rate_micros <= 0 THEN
    RAISE EXCEPTION 'FX_FINALIZE_RATE_REQUIRED: non-ILS document % requires fx_rate_micros > 0', NEW.id
      USING ERRCODE = '23514';
  END IF;
  IF NEW.fx_total_minor IS NULL THEN
    RAISE EXCEPTION 'FX_FINALIZE_TOTAL_REQUIRED: non-ILS document % requires fx_total_minor', NEW.id
      USING ERRCODE = '23514';
  END IF;

  SELECT count(*)::integer,
         count(line_total_fx_minor)::integer
    INTO v_line_count, v_fx_line_count
    FROM ledger.document_lines dl
   WHERE dl.tenant_id = NEW.tenant_id AND dl.document_id = NEW.id;

  -- Only enforce line-sum consistency when lines carry line_total_fx_minor
  -- (preserves compatibility with legacy SQL fixtures that only populate documents.fx_total_minor)
  IF v_line_count > 0 AND v_fx_line_count = v_line_count THEN
    SELECT COALESCE(cu.minor_units, 2) INTO v_fx_minor
      FROM ledger.currencies cu
     WHERE cu.code = NEW.currency_code;

    IF NEW.doc_discount_agorot > 0 THEN
      v_fx_disc := ledger.round_half_up_div(
        NEW.doc_discount_agorot::numeric * 1000000::numeric * NEW.fx_rate_unit::numeric
          * (10::numeric ^ GREATEST(v_fx_minor - 2, 0)),
        NEW.fx_rate_micros::numeric * (10::numeric ^ GREATEST(2 - v_fx_minor, 0))
      );
    END IF;

    SELECT COALESCE(sum(dl.line_total_fx_minor), 0)::bigint,
           COALESCE(sum(
             ledger.round_half_up_div(
               (CASE WHEN v_fx_disc > 0 AND sum_fx.tot > 0
                     THEN dl.line_total_fx_minor - ledger.round_half_up_div(v_fx_disc::numeric * dl.line_total_fx_minor::numeric, sum_fx.tot::numeric)
                     ELSE dl.line_total_fx_minor END)::numeric * dl.vat_rate_bps_snapshot::numeric,
               10000::numeric
             )
           ), 0)::bigint
      INTO v_fx_before, v_fx_vat
      FROM ledger.document_lines dl
      CROSS JOIN (
        SELECT COALESCE(sum(x.line_total_fx_minor), 0)::bigint AS tot
          FROM ledger.document_lines x
         WHERE x.tenant_id = NEW.tenant_id AND x.document_id = NEW.id
      ) sum_fx
     WHERE dl.tenant_id = NEW.tenant_id AND dl.document_id = NEW.id;

    v_expected_fx := (v_fx_before - v_fx_disc) + v_fx_vat;
    v_tol_fx := CASE WHEN NEW.doc_discount_agorot > 0 THEN GREATEST(1, v_line_count) ELSE 0 END;

    IF abs(NEW.fx_total_minor - v_expected_fx) > v_tol_fx THEN
      RAISE EXCEPTION 'FX_FINALIZE_TOTAL_MISMATCH: document % fx_total_minor=% does not match line FX total=%',
        NEW.id, NEW.fx_total_minor, v_expected_fx
        USING ERRCODE = '23514';
    END IF;

    v_expected_base := ledger.convert_fx_to_base(
      NEW.fx_total_minor, NEW.fx_rate_micros, NEW.fx_rate_unit, v_fx_minor, 2::smallint
    );
    v_tol_base := GREATEST(5, v_line_count * 2);
    IF abs(NEW.total_inc_vat_agorot - v_expected_base) > v_tol_base THEN
      RAISE EXCEPTION 'FX_FINALIZE_BASE_MISMATCH: document % total_inc_vat_agorot=% inconsistent with fx_total_minor=% at rate=%/% (expected %)',
        NEW.id, NEW.total_inc_vat_agorot, NEW.fx_total_minor, NEW.fx_rate_micros, NEW.fx_rate_unit, v_expected_base
        USING ERRCODE = '23514';
    END IF;
  END IF;

  RETURN NEW;
END;
$function$;

ALTER FUNCTION ledger.tg_documents_fx_finalize_check() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.tg_documents_fx_finalize_check() FROM PUBLIC;

DROP TRIGGER IF EXISTS trg_wp14_documents_fx_finalize_check ON ledger.documents;
CREATE TRIGGER trg_wp14_documents_fx_finalize_check
  BEFORE UPDATE OF status ON ledger.documents
  FOR EACH ROW
  WHEN (OLD.status = 'DRAFT' AND NEW.status IN ('FINALIZED', 'PENDING_SHAAM'))
  EXECUTE FUNCTION ledger.tg_documents_fx_finalize_check();

-- ----------------------------------------------------------------------------
-- 3. Extended ledger.gw_doc_create_draft(jsonb) — WP-05 + WP-11 + WP-14 FX
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_doc_create_draft(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                 ledger.request_context;
  v_doc_type        char(3);
  v_is_stock_doc    boolean;
  v_doc_date        date;
  v_post_date       date;
  v_val_date        date;
  v_due_date        date;
  v_customer_id     uuid;
  v_supplier_id     uuid;
  v_payment_term_id uuid;
  v_terms_days      integer;
  v_pt              ledger.payment_terms%ROWTYPE;
  v_series_id       uuid;
  v_vat_fp_id       uuid;
  v_doc_id          uuid;
  v_hdr_fin_credit  boolean;
  v_decl_no         text;
  v_alloc_no        text;
  v_currency        char(3);
  v_is_fx           boolean;
  v_fx_minor_units  smallint := 2;
  v_fx_rate_micros  bigint;
  v_fx_rate_unit    integer;
  v_fx_lookup       RECORD;
  v_line            jsonb;
  v_line_no         integer := 0;
  v_line_id         uuid;
  v_item_id         uuid;
  v_item_fam_code   text;
  v_uom_in          text;
  v_qty             bigint;
  v_unit_micros     bigint;
  v_unit_fx_micros  bigint;
  v_disc_fx_minor   bigint;
  v_line_fx_gross   bigint;
  v_line_fx_net     bigint;
  v_disc            bigint;
  v_disc_in         bigint;
  v_gross_agorot    bigint;
  v_resolved        RECORD;
  v_line_net        bigint;
  v_vat_rule_id     uuid;
  v_bps             integer;
  v_line_vat        bigint;
  v_gl_override_id  uuid;
  v_fin_credit_only boolean;
  v_orig_cost       bigint;
  v_src_line_id     uuid;
  v_src_doc_id      uuid;
  v_link_kind       text;
  v_linked_qty      bigint;
  v_linked_amt      bigint;
  v_doc_row         ledger.documents%ROWTYPE;
BEGIN
  v_customer_id := NULLIF(p_payload ->> 'customer_id', '')::uuid;
  v_supplier_id := NULLIF(p_payload ->> 'supplier_id', '')::uuid;

  PERFORM ledger.l6_guard('docs.draft_invoice',
    NULLIF(p_payload ->> 'branch_id', '')::uuid,
    NULL,
    p_payload ->> 'doc_type',
    NULL,
    COALESCE(v_customer_id, v_supplier_id));
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');

  v_doc_type := (p_payload ->> 'doc_type')::char(3);
  v_is_stock_doc := (btrim(v_doc_type) >= '800');
  v_doc_date := (p_payload ->> 'doc_date')::date;
  v_post_date := COALESCE(NULLIF(p_payload ->> 'posting_date', '')::date, v_doc_date);
  v_val_date := COALESCE(NULLIF(p_payload ->> 'value_date', '')::date, v_doc_date);

  v_payment_term_id := NULLIF(p_payload ->> 'payment_term_id', '')::uuid;
  v_terms_days := NULLIF(p_payload ->> 'payment_terms_days', '')::integer;
  v_due_date := NULLIF(p_payload ->> 'due_date', '')::date;

  IF v_due_date IS NULL AND v_terms_days IS NOT NULL THEN
    IF v_terms_days < 0 OR v_terms_days > 3650 THEN
      RAISE EXCEPTION 'INVALID_PAYMENT_TERMS_DAYS: payment_terms_days must be between 0 and 3650'
        USING ERRCODE = 'L5400';
    END IF;
    v_due_date := v_doc_date + v_terms_days;
  ELSIF v_due_date IS NULL AND v_payment_term_id IS NOT NULL THEN
    SELECT * INTO v_pt
      FROM ledger.payment_terms pt
     WHERE pt.tenant_id = c.tenant_id AND pt.id = v_payment_term_id;
    IF v_pt.id IS NOT NULL THEN
      IF v_pt.basis = 'IMMEDIATE' THEN
        v_due_date := v_doc_date;
      ELSIF v_pt.basis = 'NET_DAYS' THEN
        v_due_date := v_doc_date + v_pt.days_offset;
      ELSIF v_pt.basis = 'EOM_PLUS_DAYS' THEN
        v_due_date := ((date_trunc('month', v_doc_date) + interval '1 month - 1 day')::date
                       + make_interval(months => v_pt.months_offset, days => v_pt.days_offset))::date;
      END IF;
    END IF;
  END IF;

  v_series_id := NULLIF(p_payload ->> 'series_id', '')::uuid;
  IF v_series_id IS NULL THEN
    SELECT ds.id INTO v_series_id
      FROM ledger.document_series ds
     WHERE ds.tenant_id = c.tenant_id AND ds.doc_type = v_doc_type AND ds.is_default = true AND ds.is_active = true
     LIMIT 1;
  END IF;

  v_vat_fp_id := NULLIF(p_payload ->> 'vat_period_id', '')::uuid;
  IF v_vat_fp_id IS NULL THEN
    SELECT fp.id INTO v_vat_fp_id
      FROM ledger.fiscal_periods fp
     WHERE fp.tenant_id = c.tenant_id AND fp.period_kind = 'REGULAR'
       AND v_post_date BETWEEN fp.start_date AND fp.end_date
     LIMIT 1;
  END IF;

  v_decl_no := COALESCE(
    NULLIF(p_payload ->> 'customs_declaration_no', ''),
    NULLIF(p_payload ->> 'declaration_number', '')
  );
  v_alloc_no := COALESCE(
    NULLIF(p_payload ->> 'supplier_allocation_number_full', ''),
    NULLIF(p_payload ->> 'allocation_number', '')
  );
  v_hdr_fin_credit := COALESCE(
    (p_payload ->> 'is_financial_credit')::boolean,
    (p_payload ->> 'is_financial_credit_only')::boolean
  );

  -- WP-14: Foreign-currency resolution & rate auto-lookup
  v_currency := COALESCE(NULLIF(p_payload ->> 'currency_code', ''), 'ILS')::char(3);
  v_is_fx := (btrim(v_currency) <> 'ILS');
  v_fx_rate_micros := NULLIF(p_payload ->> 'fx_rate_micros', '')::bigint;
  v_fx_rate_unit := NULLIF(p_payload ->> 'fx_rate_unit', '')::integer;

  IF v_is_fx THEN
    SELECT cu.minor_units INTO v_fx_minor_units
      FROM ledger.currencies cu
     WHERE cu.code = v_currency;
    IF v_fx_minor_units IS NULL THEN
      RAISE EXCEPTION 'UNKNOWN_CURRENCY: currency_code % is not supported', btrim(v_currency)
        USING ERRCODE = 'L5400';
    END IF;

    IF v_fx_rate_micros IS NULL THEN
      SELECT r.rate_micros, r.rate_unit INTO v_fx_lookup
        FROM ledger.fx_rates r
       WHERE r.tenant_id = c.tenant_id
         AND r.from_currency = v_currency
         AND r.to_currency = 'ILS'
         AND r.rate_date <= v_doc_date
       ORDER BY r.rate_date DESC, CASE r.source WHEN 'BOI_OFFICIAL' THEN 0 ELSE 1 END ASC
       LIMIT 1;
      IF v_fx_lookup.rate_micros IS NULL THEN
        RAISE EXCEPTION 'FX_RATE_REQUIRED: fx_rate_micros or an active fx_rates entry on or before % is required for %',
          v_doc_date, btrim(v_currency)
          USING ERRCODE = 'L5400';
      END IF;
      v_fx_rate_micros := v_fx_lookup.rate_micros;
      v_fx_rate_unit := COALESCE(v_fx_rate_unit, v_fx_lookup.rate_unit);
    END IF;

    IF v_fx_rate_micros <= 0 THEN
      RAISE EXCEPTION 'INVALID_FX_RATE: fx_rate_micros must be > 0' USING ERRCODE = 'L5400';
    END IF;
    v_fx_rate_unit := COALESCE(v_fx_rate_unit, 1);
    IF v_fx_rate_unit NOT IN (1, 100, 1000) THEN
      RAISE EXCEPTION 'INVALID_FX_RATE_UNIT: fx_rate_unit must be 1, 100, or 1000' USING ERRCODE = 'L5400';
    END IF;
  ELSE
    v_fx_rate_micros := NULL;
    v_fx_rate_unit := 1;
  END IF;

  INSERT INTO ledger.documents (
    tenant_id, doc_type, series_id, branch_id, status,
    customer_id, supplier_id, supplier_doc_no,
    shipping_address_id, payment_term_id, incoterms,
    original_document_id, credit_reason, credit_return_evidence_ref,
    tax_point_date, tax_point_override_reason,
    customs_declaration_no, supplier_allocation_number_full,
    doc_date, posting_date, value_date, due_date, vat_period_id,
    dispatch_timestamp, currency_code, fx_rate_micros, fx_rate_unit, fx_total_minor,
    doc_discount_agorot, notes, source_system, external_ref,
    created_by, created_via_api_key_id
  )
  VALUES (
    c.tenant_id, v_doc_type, v_series_id, NULLIF(p_payload ->> 'branch_id', '')::uuid, 'DRAFT',
    v_customer_id, v_supplier_id,
    NULLIF(p_payload ->> 'supplier_doc_no', ''),
    NULLIF(p_payload ->> 'shipping_address_id', '')::uuid,
    v_payment_term_id,
    NULLIF(p_payload ->> 'incoterms', ''),
    NULLIF(p_payload ->> 'original_document_id', '')::uuid,
    NULLIF(p_payload ->> 'credit_reason', ''),
    NULLIF(p_payload ->> 'credit_return_evidence_ref', ''),
    NULLIF(p_payload ->> 'tax_point_date', '')::date,
    NULLIF(p_payload ->> 'tax_point_override_reason', ''),
    v_decl_no,
    v_alloc_no,
    v_doc_date, v_post_date, v_val_date, v_due_date, v_vat_fp_id,
    COALESCE(NULLIF(p_payload ->> 'dispatch_timestamp', '')::timestamptz,
             CASE WHEN btrim(v_doc_type) IN ('200', '205') THEN now() ELSE NULL END),
    v_currency,
    v_fx_rate_micros,
    v_fx_rate_unit,
    CASE WHEN v_is_fx THEN 0 ELSE NULL END,
    COALESCE(NULLIF(p_payload ->> 'doc_discount_agorot', '')::bigint, 0),
    NULLIF(p_payload ->> 'notes', ''),
    'GATEWAY',
    NULLIF(p_payload ->> 'external_ref', ''),
    c.actor_user_id,
    CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END
  )
  RETURNING id INTO v_doc_id;

  IF p_payload ? 'lines' AND jsonb_typeof(p_payload -> 'lines') = 'array' THEN
    FOR v_line IN SELECT value FROM jsonb_array_elements(p_payload -> 'lines') LOOP
      v_line_no := v_line_no + 1;
      v_item_id := NULLIF(v_line ->> 'item_id', '')::uuid;
      v_uom_in  := NULLIF(btrim(v_line ->> 'trans_uom_desc'), '');
      v_qty     := (v_line ->> 'quantity_scaled4')::bigint;
      v_unit_micros := NULLIF(v_line ->> 'unit_price_ex_vat_micros', '')::bigint;
      v_unit_fx_micros := COALESCE(
        NULLIF(v_line ->> 'fx_unit_price_micros', '')::bigint,
        NULLIF(v_line ->> 'unit_price_fx_micros', '')::bigint
      );
      v_disc_fx_minor := COALESCE(NULLIF(v_line ->> 'line_discount_fx_minor', '')::bigint, 0);
      v_disc_in := NULLIF(v_line ->> 'line_discount_agorot', '')::bigint;
      v_disc    := COALESCE(v_disc_in, 0);
      v_vat_rule_id := NULLIF(v_line ->> 'vat_rule_id', '')::uuid;
      v_line_fx_net := NULL;

      IF v_is_fx AND v_unit_fx_micros IS NOT NULL THEN
        -- Exact integer FX -> base ILS conversion
        v_line_fx_gross := ledger.round_half_up_div(
          v_qty::numeric * v_unit_fx_micros::numeric,
          (10::numeric ^ (10 - v_fx_minor_units))
        );
        v_line_fx_net := v_line_fx_gross - v_disc_fx_minor;
        v_unit_micros := ledger.round_half_up_div(
          v_unit_fx_micros::numeric * v_fx_rate_micros::numeric,
          1000000::numeric * v_fx_rate_unit::numeric
        );
        IF v_disc_in IS NULL THEN
          v_disc := ledger.convert_fx_to_base(
            v_disc_fx_minor, v_fx_rate_micros, v_fx_rate_unit, v_fx_minor_units, 2::smallint
          );
        END IF;
        v_line_net := ledger.convert_fx_to_base(
          v_line_fx_net, v_fx_rate_micros, v_fx_rate_unit, v_fx_minor_units, 2::smallint
        );
      ELSE
        -- WP-11: Auto-resolve price from price list + family/customer discount when unit_price_ex_vat_micros is omitted
        IF v_unit_micros IS NULL THEN
          IF v_is_stock_doc OR v_item_id IS NULL THEN
            RAISE EXCEPTION 'UNIT_PRICE_REQUIRED: unit_price_ex_vat_micros is required when item_id is omitted or on stock documents'
              USING ERRCODE = 'L5400';
          END IF;
          SELECT * INTO v_resolved
            FROM ledger.resolve_item_price(c.tenant_id, v_customer_id, v_item_id, v_doc_date, abs(v_qty), v_uom_in);
          IF v_resolved.price_source = 'NONE' OR v_resolved.unit_price_micros IS NULL THEN
            RAISE EXCEPTION 'PRICE_NOT_RESOLVED: no active price found for item % on %', v_item_id, v_doc_date
              USING ERRCODE = 'L5422';
          END IF;
          IF v_qty > 0 AND v_resolved.list_price_micros IS NOT NULL AND COALESCE(v_resolved.discount_bps, 0) > 0 THEN
            v_unit_micros := v_resolved.list_price_micros;
            IF v_disc_in IS NULL THEN
              v_gross_agorot := ledger.round_half_up_div((v_qty::numeric * v_unit_micros::numeric), 100000000::numeric);
              v_disc := ledger.round_half_up_div((v_gross_agorot::numeric * v_resolved.discount_bps::numeric), 10000::numeric);
            END IF;
          ELSE
            v_unit_micros := v_resolved.unit_price_micros;
          END IF;
        END IF;

        v_line_net := ledger.round_half_up_div((v_qty::numeric * v_unit_micros::numeric), 100000000::numeric) - v_disc;

        IF v_is_fx THEN
          v_unit_fx_micros := ledger.round_half_up_div(
            v_unit_micros::numeric * 1000000::numeric * v_fx_rate_unit::numeric,
            v_fx_rate_micros::numeric
          );
          v_disc_fx_minor := ledger.round_half_up_div(
            v_disc::numeric * 1000000::numeric * v_fx_rate_unit::numeric * (10::numeric ^ GREATEST(v_fx_minor_units - 2, 0)),
            v_fx_rate_micros::numeric * (10::numeric ^ GREATEST(2 - v_fx_minor_units, 0))
          );
          v_line_fx_net := ledger.round_half_up_div(
            v_line_net::numeric * 1000000::numeric * v_fx_rate_unit::numeric * (10::numeric ^ GREATEST(v_fx_minor_units - 2, 0)),
            v_fx_rate_micros::numeric * (10::numeric ^ GREATEST(2 - v_fx_minor_units, 0))
          );
        ELSE
          v_unit_fx_micros := NULL;
          v_disc_fx_minor := 0;
          v_line_fx_net := NULL;
        END IF;
      END IF;

      -- Auto-populate item_family_code from item's family if omitted
      v_item_fam_code := NULLIF(v_line ->> 'item_family_code', '');
      IF v_item_fam_code IS NULL AND v_item_id IS NOT NULL THEN
        SELECT f.family_code INTO v_item_fam_code
          FROM ledger.items i
          JOIN ledger.item_families f ON f.tenant_id = i.tenant_id AND f.id = i.family_id
         WHERE i.tenant_id = c.tenant_id AND i.id = v_item_id;
      END IF;

      IF v_is_stock_doc THEN
        IF v_vat_rule_id IS NOT NULL THEN
          RAISE EXCEPTION 'STOCK_DOCUMENT_LINE_HAS_VAT: doc_type % lines carry no VAT rule and no VAT', btrim(v_doc_type)
            USING ERRCODE = '23514';
        END IF;
        v_bps := 0;
        v_line_vat := 0;
      ELSE
        IF v_vat_rule_id IS NULL THEN
          RAISE EXCEPTION 'DOCUMENT_LINE_VAT_RULE_REQUIRED: doc_type % line needs vat_rule_id', btrim(v_doc_type)
            USING ERRCODE = '23502';
        END IF;
        SELECT vr.statutory_rate_bps INTO v_bps
          FROM ledger.vat_rules vr
         WHERE vr.tenant_id = c.tenant_id AND vr.id = v_vat_rule_id;
        IF v_bps IS NULL THEN
          RAISE EXCEPTION 'NOT_FOUND: vat_rule %', v_vat_rule_id USING ERRCODE = 'P0002';
        END IF;
        v_line_vat := ledger.round_half_up_div((v_line_net::numeric * v_bps::numeric), 10000::numeric);
      END IF;

      v_gl_override_id := COALESCE(
        NULLIF(v_line ->> 'gl_account_override_id', '')::uuid,
        NULLIF(v_line ->> 'line_account_id', '')::uuid
      );
      v_fin_credit_only := COALESCE(
        (v_line ->> 'is_financial_credit_only')::boolean,
        (v_line ->> 'is_financial_credit')::boolean,
        v_hdr_fin_credit,
        false
      );
      v_orig_cost := NULLIF(v_line ->> 'original_unit_cost_micros', '')::bigint;

      INSERT INTO ledger.document_lines (
        tenant_id, document_id, line_no, transaction_type, item_id, item_family_code, description,
        trans_uom_desc, quantity_scaled4, unit_price_ex_vat_micros,
        line_discount_agorot, line_total_ex_vat_agorot,
        unit_price_fx_micros, line_discount_fx_minor, line_total_fx_minor,
        vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot,
        gl_account_override_id, gl_account_override_token_id,
        import_case_id, warehouse_id, to_warehouse_id, lot_id,
        is_financial_credit_only, original_unit_cost_micros
      )
      VALUES (
        c.tenant_id, v_doc_id, v_line_no,
        COALESCE(NULLIF(v_line ->> 'transaction_type', ''), '2')::char(1),
        v_item_id,
        v_item_fam_code,
        v_line ->> 'description',
        COALESCE(v_uom_in, 'יחידה'),
        v_qty, v_unit_micros, v_disc, v_line_net,
        v_unit_fx_micros, v_disc_fx_minor, v_line_fx_net,
        v_vat_rule_id, v_bps, v_line_vat,
        v_gl_override_id,
        NULLIF(v_line ->> 'gl_account_override_token_id', '')::uuid,
        NULLIF(v_line ->> 'import_case_id', '')::uuid,
        NULLIF(v_line ->> 'warehouse_id', '')::uuid,
        NULLIF(v_line ->> 'to_warehouse_id', '')::uuid,
        NULLIF(v_line ->> 'lot_id', '')::uuid,
        v_fin_credit_only,
        v_orig_cost
      )
      RETURNING id INTO v_line_id;

      v_src_line_id := COALESCE(
        NULLIF(v_line ->> 'source_document_line_id', '')::uuid,
        NULLIF(v_line ->> 'source_line_id', '')::uuid
      );
      IF v_src_line_id IS NOT NULL THEN
        SELECT dl.document_id INTO v_src_doc_id
          FROM ledger.document_lines dl
         WHERE dl.tenant_id = c.tenant_id AND dl.id = v_src_line_id;
        IF v_src_doc_id IS NULL THEN
          RAISE EXCEPTION 'NOT_FOUND: source_document_line %', v_src_line_id USING ERRCODE = 'P0002';
        END IF;
        v_link_kind := COALESCE(
          NULLIF(v_line ->> 'link_kind', ''),
          CASE
            WHEN btrim(v_doc_type) IN ('330', '331', '710') THEN 'CREDIT_AGAINST'
            WHEN btrim(v_doc_type) IN ('210', '610') THEN 'RETURN_AGAINST'
            ELSE 'FULFILLMENT'
          END
        );
        v_linked_qty := NULLIF(v_line ->> 'linked_qty_scaled4', '')::bigint;
        v_linked_amt := NULLIF(v_line ->> 'linked_amount_agorot', '')::bigint;
        IF v_linked_qty IS NULL AND v_linked_amt IS NULL THEN
          v_linked_qty := abs(v_qty);
        END IF;
        INSERT INTO ledger.document_line_links (
          tenant_id, source_doc_id, source_line_id, target_doc_id, target_line_id,
          link_kind, is_primary_base_doc, linked_qty_scaled4, linked_amount_agorot
        )
        VALUES (
          c.tenant_id, v_src_doc_id, v_src_line_id, v_doc_id, v_line_id,
          v_link_kind, COALESCE((v_line ->> 'is_primary_base_doc')::boolean, false),
          v_linked_qty, v_linked_amt
        );
      END IF;
    END LOOP;
    PERFORM ledger._gw_recalc_draft_doc(c.tenant_id, v_doc_id);
  END IF;

  SELECT * INTO v_doc_row FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = v_doc_id;
  RETURN jsonb_build_object(
    'document_id', v_doc_row.id::text,
    'doc_type', btrim(v_doc_row.doc_type),
    'status', v_doc_row.status,
    'doc_date', v_doc_row.doc_date,
    'posting_date', v_doc_row.posting_date,
    'due_date', v_doc_row.due_date,
    'tax_point_date', v_doc_row.tax_point_date,
    'original_document_id', v_doc_row.original_document_id::text,
    'credit_reason', v_doc_row.credit_reason,
    'customs_declaration_no', v_doc_row.customs_declaration_no,
    'supplier_allocation_number_full', v_doc_row.supplier_allocation_number_full,
    'shipping_address_id', v_doc_row.shipping_address_id::text,
    'payment_term_id', v_doc_row.payment_term_id::text,
    'dispatch_timestamp', v_doc_row.dispatch_timestamp,
    'currency_code', btrim(v_doc_row.currency_code),
    'fx_rate_micros', v_doc_row.fx_rate_micros,
    'fx_rate_unit', v_doc_row.fx_rate_unit,
    'fx_total_minor', v_doc_row.fx_total_minor,
    'amount_before_discount_agorot', v_doc_row.amount_before_discount_agorot,
    'doc_discount_agorot', v_doc_row.doc_discount_agorot,
    'amount_after_discount_agorot', v_doc_row.amount_after_discount_agorot,
    'vat_amount_agorot', v_doc_row.vat_amount_agorot,
    'total_inc_vat_agorot', v_doc_row.total_inc_vat_agorot,
    'line_count', v_line_no
  );
END;
$function$;

ALTER FUNCTION ledger.gw_doc_create_draft(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_doc_create_draft(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_doc_create_draft(jsonb) TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 4. Extended ledger.gw_doc_upsert_line(uuid, jsonb) — WP-05 + WP-11 + WP-14 FX
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_doc_upsert_line(p_document_id uuid, p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                 ledger.request_context;
  v_doc             ledger.documents%ROWTYPE;
  v_is_stock_doc    boolean;
  v_is_fx           boolean;
  v_fx_minor_units  smallint := 2;
  v_line_id         uuid;
  v_line_no         integer;
  v_existing_item   uuid;
  v_item_id         uuid;
  v_item_fam_code   text;
  v_uom_in          text;
  v_qty             bigint;
  v_unit_micros     bigint;
  v_unit_fx_micros  bigint;
  v_disc_fx_minor   bigint;
  v_line_fx_gross   bigint;
  v_line_fx_net     bigint;
  v_disc_in         bigint;
  v_disc            bigint;
  v_gross_agorot    bigint;
  v_resolved        RECORD;
  v_line_net        bigint;
  v_vat_rule_id     uuid;
  v_bps             integer;
  v_line_vat        bigint;
  v_gl_override_id  uuid;
  v_fin_credit_only boolean;
  v_orig_cost       bigint;
  v_src_line_id     uuid;
  v_src_doc_id      uuid;
  v_link_kind       text;
  v_linked_qty      bigint;
  v_linked_amt      bigint;
BEGIN
  PERFORM ledger.l6_guard('docs.draft_invoice',
    (SELECT l6g_d.branch_id FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id),
    NULL,
    (SELECT l6g_d.doc_type::text FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id),
    NULL,
    (SELECT COALESCE(l6g_d.customer_id, l6g_d.supplier_id) FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id));
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');

  SELECT * INTO v_doc FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = p_document_id FOR UPDATE;
  IF v_doc.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: document %', p_document_id USING ERRCODE = 'P0002';
  END IF;
  IF v_doc.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'DOCUMENT_NOT_DRAFT: document % is %', p_document_id, v_doc.status USING ERRCODE = 'L5409';
  END IF;

  v_is_fx := (btrim(v_doc.currency_code) <> 'ILS');
  IF v_is_fx THEN
    IF v_doc.fx_rate_micros IS NULL OR v_doc.fx_rate_micros <= 0 THEN
      RAISE EXCEPTION 'FX_RATE_REQUIRED: document % is % but has no valid fx_rate_micros', p_document_id, btrim(v_doc.currency_code)
        USING ERRCODE = 'L5400';
    END IF;
    SELECT COALESCE(cu.minor_units, 2) INTO v_fx_minor_units
      FROM ledger.currencies cu
     WHERE cu.code = v_doc.currency_code;
  END IF;

  v_line_id := NULLIF(p_payload ->> 'line_id', '')::uuid;
  IF v_line_id IS NOT NULL THEN
    SELECT dl.item_id INTO v_existing_item
      FROM ledger.document_lines dl
     WHERE dl.tenant_id = c.tenant_id AND dl.document_id = p_document_id AND dl.id = v_line_id;
  END IF;

  v_is_stock_doc := (btrim(v_doc.doc_type) >= '800');
  v_item_id      := COALESCE(NULLIF(p_payload ->> 'item_id', '')::uuid, v_existing_item);
  v_uom_in       := NULLIF(btrim(p_payload ->> 'trans_uom_desc'), '');
  v_qty          := (p_payload ->> 'quantity_scaled4')::bigint;
  v_unit_micros  := NULLIF(p_payload ->> 'unit_price_ex_vat_micros', '')::bigint;
  v_unit_fx_micros := COALESCE(
    NULLIF(p_payload ->> 'fx_unit_price_micros', '')::bigint,
    NULLIF(p_payload ->> 'unit_price_fx_micros', '')::bigint
  );
  v_disc_fx_minor := COALESCE(NULLIF(p_payload ->> 'line_discount_fx_minor', '')::bigint, 0);
  v_disc_in      := NULLIF(p_payload ->> 'line_discount_agorot', '')::bigint;
  v_disc         := COALESCE(v_disc_in, 0);
  v_vat_rule_id  := NULLIF(p_payload ->> 'vat_rule_id', '')::uuid;
  v_line_fx_net  := NULL;

  IF v_is_fx AND v_unit_fx_micros IS NOT NULL THEN
    v_line_fx_gross := ledger.round_half_up_div(
      v_qty::numeric * v_unit_fx_micros::numeric,
      (10::numeric ^ (10 - v_fx_minor_units))
    );
    v_line_fx_net := v_line_fx_gross - v_disc_fx_minor;
    v_unit_micros := ledger.round_half_up_div(
      v_unit_fx_micros::numeric * v_doc.fx_rate_micros::numeric,
      1000000::numeric * v_doc.fx_rate_unit::numeric
    );
    IF v_disc_in IS NULL THEN
      v_disc := ledger.convert_fx_to_base(
        v_disc_fx_minor, v_doc.fx_rate_micros, v_doc.fx_rate_unit, v_fx_minor_units, 2::smallint
      );
    END IF;
    v_line_net := ledger.convert_fx_to_base(
      v_line_fx_net, v_doc.fx_rate_micros, v_doc.fx_rate_unit, v_fx_minor_units, 2::smallint
    );
  ELSE
    -- WP-11: Auto-resolve price from price list + family/customer discount when unit_price_ex_vat_micros is omitted
    IF v_unit_micros IS NULL THEN
      IF v_is_stock_doc OR v_item_id IS NULL THEN
        RAISE EXCEPTION 'UNIT_PRICE_REQUIRED: unit_price_ex_vat_micros is required when item_id is omitted or on stock documents'
          USING ERRCODE = 'L5400';
      END IF;
      SELECT * INTO v_resolved
        FROM ledger.resolve_item_price(c.tenant_id, v_doc.customer_id, v_item_id, v_doc.doc_date, abs(v_qty), v_uom_in);
      IF v_resolved.price_source = 'NONE' OR v_resolved.unit_price_micros IS NULL THEN
        RAISE EXCEPTION 'PRICE_NOT_RESOLVED: no active price found for item % on %', v_item_id, v_doc.doc_date
          USING ERRCODE = 'L5422';
      END IF;
      IF v_qty > 0 AND v_resolved.list_price_micros IS NOT NULL AND COALESCE(v_resolved.discount_bps, 0) > 0 THEN
        v_unit_micros := v_resolved.list_price_micros;
        IF v_disc_in IS NULL THEN
          v_gross_agorot := ledger.round_half_up_div((v_qty::numeric * v_unit_micros::numeric), 100000000::numeric);
          v_disc := ledger.round_half_up_div((v_gross_agorot::numeric * v_resolved.discount_bps::numeric), 10000::numeric);
        END IF;
      ELSE
        v_unit_micros := v_resolved.unit_price_micros;
      END IF;
    END IF;

    v_line_net := ledger.round_half_up_div((v_qty::numeric * v_unit_micros::numeric), 100000000::numeric) - v_disc;

    IF v_is_fx THEN
      v_unit_fx_micros := ledger.round_half_up_div(
        v_unit_micros::numeric * 1000000::numeric * v_doc.fx_rate_unit::numeric,
        v_doc.fx_rate_micros::numeric
      );
      v_disc_fx_minor := ledger.round_half_up_div(
        v_disc::numeric * 1000000::numeric * v_doc.fx_rate_unit::numeric * (10::numeric ^ GREATEST(v_fx_minor_units - 2, 0)),
        v_doc.fx_rate_micros::numeric * (10::numeric ^ GREATEST(2 - v_fx_minor_units, 0))
      );
      v_line_fx_net := ledger.round_half_up_div(
        v_line_net::numeric * 1000000::numeric * v_doc.fx_rate_unit::numeric * (10::numeric ^ GREATEST(v_fx_minor_units - 2, 0)),
        v_doc.fx_rate_micros::numeric * (10::numeric ^ GREATEST(2 - v_fx_minor_units, 0))
      );
    ELSE
      v_unit_fx_micros := NULL;
      v_disc_fx_minor := 0;
      v_line_fx_net := NULL;
    END IF;
  END IF;

  v_item_fam_code := NULLIF(p_payload ->> 'item_family_code', '');
  IF v_item_fam_code IS NULL AND v_item_id IS NOT NULL THEN
    SELECT f.family_code INTO v_item_fam_code
      FROM ledger.items i
      JOIN ledger.item_families f ON f.tenant_id = i.tenant_id AND f.id = i.family_id
     WHERE i.tenant_id = c.tenant_id AND i.id = v_item_id;
  END IF;

  IF v_is_stock_doc THEN
    IF v_vat_rule_id IS NOT NULL THEN
      RAISE EXCEPTION 'STOCK_DOCUMENT_LINE_HAS_VAT: doc_type % lines carry no VAT rule and no VAT', btrim(v_doc.doc_type)
        USING ERRCODE = '23514';
    END IF;
    v_bps := 0;
    v_line_vat := 0;
  ELSE
    IF v_vat_rule_id IS NULL THEN
      RAISE EXCEPTION 'DOCUMENT_LINE_VAT_RULE_REQUIRED: doc_type % line needs vat_rule_id', btrim(v_doc.doc_type)
        USING ERRCODE = '23502';
    END IF;
    SELECT vr.statutory_rate_bps INTO v_bps
      FROM ledger.vat_rules vr WHERE vr.tenant_id = c.tenant_id AND vr.id = v_vat_rule_id;
    IF v_bps IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: vat_rule %', v_vat_rule_id USING ERRCODE = 'P0002';
    END IF;
    v_line_vat := ledger.round_half_up_div((v_line_net::numeric * v_bps::numeric), 10000::numeric);
  END IF;

  v_gl_override_id := COALESCE(
    NULLIF(p_payload ->> 'gl_account_override_id', '')::uuid,
    NULLIF(p_payload ->> 'line_account_id', '')::uuid
  );
  v_fin_credit_only := COALESCE(
    (p_payload ->> 'is_financial_credit_only')::boolean,
    (p_payload ->> 'is_financial_credit')::boolean
  );
  v_orig_cost := NULLIF(p_payload ->> 'original_unit_cost_micros', '')::bigint;

  IF v_line_id IS NOT NULL THEN
    UPDATE ledger.document_lines
       SET transaction_type = COALESCE(NULLIF(p_payload ->> 'transaction_type', '')::char(1), transaction_type),
           item_id = COALESCE(NULLIF(p_payload ->> 'item_id', '')::uuid, item_id),
           item_family_code = COALESCE(v_item_fam_code, item_family_code),
           description = p_payload ->> 'description',
           trans_uom_desc = COALESCE(v_uom_in, trans_uom_desc),
           quantity_scaled4 = v_qty,
           unit_price_ex_vat_micros = v_unit_micros,
           line_discount_agorot = v_disc,
           line_total_ex_vat_agorot = v_line_net,
           unit_price_fx_micros = v_unit_fx_micros,
           line_discount_fx_minor = v_disc_fx_minor,
           line_total_fx_minor = v_line_fx_net,
           vat_rule_id = v_vat_rule_id,
           vat_rate_bps_snapshot = v_bps,
           line_vat_agorot = v_line_vat,
           gl_account_override_id = COALESCE(v_gl_override_id, gl_account_override_id),
           gl_account_override_token_id = COALESCE(NULLIF(p_payload ->> 'gl_account_override_token_id', '')::uuid, gl_account_override_token_id),
           import_case_id = COALESCE(NULLIF(p_payload ->> 'import_case_id', '')::uuid, import_case_id),
           warehouse_id = COALESCE(NULLIF(p_payload ->> 'warehouse_id', '')::uuid, warehouse_id),
           to_warehouse_id = COALESCE(NULLIF(p_payload ->> 'to_warehouse_id', '')::uuid, to_warehouse_id),
           lot_id = COALESCE(NULLIF(p_payload ->> 'lot_id', '')::uuid, lot_id),
           is_financial_credit_only = COALESCE(v_fin_credit_only, is_financial_credit_only),
           original_unit_cost_micros = COALESCE(v_orig_cost, original_unit_cost_micros)
     WHERE tenant_id = c.tenant_id AND document_id = p_document_id AND id = v_line_id
    RETURNING line_no INTO v_line_no;
    IF v_line_no IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: document_line %', v_line_id USING ERRCODE = 'P0002';
    END IF;
  ELSE
    SELECT COALESCE(NULLIF(p_payload ->> 'line_no', '')::integer,
                    (SELECT COALESCE(max(line_no), 0) + 1 FROM ledger.document_lines
                      WHERE tenant_id = c.tenant_id AND document_id = p_document_id))
      INTO v_line_no;
    INSERT INTO ledger.document_lines (
      tenant_id, document_id, line_no, transaction_type, item_id, item_family_code, description,
      trans_uom_desc, quantity_scaled4, unit_price_ex_vat_micros,
      line_discount_agorot, line_total_ex_vat_agorot,
      unit_price_fx_micros, line_discount_fx_minor, line_total_fx_minor,
      vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot,
      gl_account_override_id, gl_account_override_token_id,
      import_case_id, warehouse_id, to_warehouse_id, lot_id,
      is_financial_credit_only, original_unit_cost_micros
    )
    VALUES (
      c.tenant_id, p_document_id, v_line_no,
      COALESCE(NULLIF(p_payload ->> 'transaction_type', ''), '2')::char(1),
      v_item_id,
      v_item_fam_code,
      p_payload ->> 'description',
      COALESCE(v_uom_in, 'יחידה'),
      v_qty, v_unit_micros, v_disc, v_line_net,
      v_unit_fx_micros, v_disc_fx_minor, v_line_fx_net,
      v_vat_rule_id, v_bps, v_line_vat,
      v_gl_override_id,
      NULLIF(p_payload ->> 'gl_account_override_token_id', '')::uuid,
      NULLIF(p_payload ->> 'import_case_id', '')::uuid,
      NULLIF(p_payload ->> 'warehouse_id', '')::uuid,
      NULLIF(p_payload ->> 'to_warehouse_id', '')::uuid,
      NULLIF(p_payload ->> 'lot_id', '')::uuid,
      COALESCE(v_fin_credit_only, false),
      v_orig_cost
    )
    RETURNING id INTO v_line_id;
  END IF;

  v_src_line_id := COALESCE(
    NULLIF(p_payload ->> 'source_document_line_id', '')::uuid,
    NULLIF(p_payload ->> 'source_line_id', '')::uuid
  );
  IF v_src_line_id IS NOT NULL THEN
    SELECT dl.document_id INTO v_src_doc_id
      FROM ledger.document_lines dl
     WHERE dl.tenant_id = c.tenant_id AND dl.id = v_src_line_id;
    IF v_src_doc_id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: source_document_line %', v_src_line_id USING ERRCODE = 'P0002';
    END IF;
    v_link_kind := COALESCE(
      NULLIF(p_payload ->> 'link_kind', ''),
      CASE
        WHEN btrim(v_doc.doc_type) IN ('330', '331', '710') THEN 'CREDIT_AGAINST'
        WHEN btrim(v_doc.doc_type) IN ('210', '610') THEN 'RETURN_AGAINST'
        ELSE 'FULFILLMENT'
      END
    );
    v_linked_qty := NULLIF(p_payload ->> 'linked_qty_scaled4', '')::bigint;
    v_linked_amt := NULLIF(p_payload ->> 'linked_amount_agorot', '')::bigint;
    IF v_linked_qty IS NULL AND v_linked_amt IS NULL THEN
      v_linked_qty := abs(v_qty);
    END IF;
    INSERT INTO ledger.document_line_links (
      tenant_id, source_doc_id, source_line_id, target_doc_id, target_line_id,
      link_kind, is_primary_base_doc, linked_qty_scaled4, linked_amount_agorot
    )
    VALUES (
      c.tenant_id, v_src_doc_id, v_src_line_id, p_document_id, v_line_id,
      v_link_kind, COALESCE((p_payload ->> 'is_primary_base_doc')::boolean, false),
      v_linked_qty, v_linked_amt
    );
  END IF;

  PERFORM ledger._gw_recalc_draft_doc(c.tenant_id, p_document_id);
  SELECT * INTO v_doc FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = p_document_id;
  RETURN jsonb_build_object(
    'document_id', p_document_id::text,
    'line_id', v_line_id::text,
    'line_no', v_line_no,
    'unit_price_ex_vat_micros', v_unit_micros,
    'line_discount_agorot', v_disc,
    'line_total_ex_vat_agorot', v_line_net,
    'unit_price_fx_micros', v_unit_fx_micros,
    'line_discount_fx_minor', v_disc_fx_minor,
    'line_total_fx_minor', v_line_fx_net,
    'line_vat_agorot', v_line_vat,
    'document_vat_amount_agorot', v_doc.vat_amount_agorot,
    'document_total_inc_vat_agorot', v_doc.total_inc_vat_agorot,
    'document_fx_total_minor', v_doc.fx_total_minor
  );
END;
$function$;

ALTER FUNCTION ledger.gw_doc_upsert_line(uuid, jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_doc_upsert_line(uuid, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_doc_upsert_line(uuid, jsonb) TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 5. Extended ledger.gw_doc_get(uuid) — exposes FX header & line fields
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_doc_get(p_document_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c       ledger.request_context;
  v_doc   ledger.documents%ROWTYPE;
  v_lines jsonb;
BEGIN
  PERFORM ledger.l6_guard('docs.read',
    (SELECT l6g_d.branch_id FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id),
    NULL,
    (SELECT l6g_d.doc_type::text FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id),
    NULL,
    (SELECT COALESCE(l6g_d.customer_id, l6g_d.supplier_id) FROM ledger.documents l6g_d WHERE l6g_d.tenant_id = ledger.current_tenant_id() AND l6g_d.id = p_document_id));
  c := ledger.l5_ctx();

  SELECT * INTO v_doc FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = p_document_id;
  IF v_doc.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: document %', p_document_id USING ERRCODE = 'P0002';
  END IF;

  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'id', l.id::text,
           'line_no', l.line_no,
           'item_id', l.item_id::text,
           'item_family_code', l.item_family_code,
           'description', l.description,
           'quantity_scaled4', l.quantity_scaled4,
           'unit_price_ex_vat_micros', l.unit_price_ex_vat_micros,
           'line_discount_agorot', l.line_discount_agorot,
           'line_total_ex_vat_agorot', l.line_total_ex_vat_agorot,
           'unit_price_fx_micros', l.unit_price_fx_micros,
           'line_discount_fx_minor', l.line_discount_fx_minor,
           'line_total_fx_minor', l.line_total_fx_minor,
           'vat_rule_id', l.vat_rule_id::text,
           'vat_rate_bps_snapshot', l.vat_rate_bps_snapshot,
           'line_vat_agorot', l.line_vat_agorot,
           'gl_account_override_id', l.gl_account_override_id::text,
           'import_case_id', l.import_case_id::text,
           'warehouse_id', l.warehouse_id::text,
           'to_warehouse_id', l.to_warehouse_id::text,
           'lot_id', l.lot_id::text,
           'is_financial_credit_only', l.is_financial_credit_only,
           'original_unit_cost_micros', l.original_unit_cost_micros
         ) ORDER BY l.line_no), '[]'::jsonb)
    INTO v_lines
    FROM ledger.document_lines l
   WHERE l.tenant_id = c.tenant_id AND l.document_id = v_doc.id;

  RETURN jsonb_build_object(
    'id', v_doc.id::text,
    'doc_type', btrim(v_doc.doc_type),
    'status', v_doc.status,
    'doc_no', v_doc.doc_no,
    'supplier_doc_no', v_doc.supplier_doc_no,
    'customer_id', v_doc.customer_id::text,
    'supplier_id', v_doc.supplier_id::text,
    'shipping_address_id', v_doc.shipping_address_id::text,
    'payment_term_id', v_doc.payment_term_id::text,
    'incoterms', v_doc.incoterms,
    'original_document_id', v_doc.original_document_id::text,
    'credit_reason', v_doc.credit_reason,
    'credit_return_evidence_ref', v_doc.credit_return_evidence_ref,
    'tax_point_date', v_doc.tax_point_date,
    'tax_point_override_reason', v_doc.tax_point_override_reason,
    'customs_declaration_no', v_doc.customs_declaration_no,
    'supplier_allocation_number_full', v_doc.supplier_allocation_number_full,
    'doc_date', v_doc.doc_date,
    'posting_date', v_doc.posting_date,
    'value_date', v_doc.value_date,
    'due_date', v_doc.due_date,
    'dispatch_timestamp', v_doc.dispatch_timestamp,
    'currency_code', btrim(v_doc.currency_code),
    'fx_rate_micros', v_doc.fx_rate_micros,
    'fx_rate_unit', v_doc.fx_rate_unit,
    'fx_total_minor', v_doc.fx_total_minor,
    'amount_before_discount_agorot', v_doc.amount_before_discount_agorot,
    'doc_discount_agorot', v_doc.doc_discount_agorot,
    'amount_after_discount_agorot', v_doc.amount_after_discount_agorot,
    'vat_amount_agorot', v_doc.vat_amount_agorot,
    'total_inc_vat_agorot', v_doc.total_inc_vat_agorot,
    'lines', v_lines
  );
END;
$function$;

ALTER FUNCTION ledger.gw_doc_get(uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_doc_get(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_doc_get(uuid) TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- 6. ledger.gw_fx_rate_upsert(jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_fx_rate_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c             ledger.request_context;
  v_from_ccy    char(3);
  v_to_ccy      char(3);
  v_rate_date   date;
  v_rate_micros bigint;
  v_rate_unit   integer;
  v_source      text;
  v_row         ledger.fx_rates%ROWTYPE;
BEGIN
  PERFORM ledger.l6_guard('ledger.post_je');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

  v_from_ccy := UPPER(COALESCE(
    NULLIF(btrim(p_payload ->> 'currency_code'), ''),
    NULLIF(btrim(p_payload ->> 'from_currency'), '')
  ))::char(3);
  v_to_ccy := UPPER(COALESCE(NULLIF(btrim(p_payload ->> 'to_currency'), ''), 'ILS'))::char(3);
  v_rate_date := NULLIF(p_payload ->> 'rate_date', '')::date;
  v_rate_micros := NULLIF(p_payload ->> 'rate_micros', '')::bigint;
  v_rate_unit := COALESCE(NULLIF(p_payload ->> 'rate_unit', '')::integer, 1);
  v_source := COALESCE(NULLIF(btrim(p_payload ->> 'source'), ''), 'BOI_OFFICIAL');

  IF v_from_ccy IS NULL OR v_rate_date IS NULL OR v_rate_micros IS NULL THEN
    RAISE EXCEPTION 'FX_RATE_FIELDS_REQUIRED: currency_code, rate_date, and rate_micros are required'
      USING ERRCODE = 'L5400';
  END IF;
  IF btrim(v_from_ccy) = btrim(v_to_ccy) THEN
    RAISE EXCEPTION 'INVALID_FX_CURRENCY: from_currency and to_currency must differ'
      USING ERRCODE = 'L5400';
  END IF;
  IF v_rate_micros <= 0 THEN
    RAISE EXCEPTION 'INVALID_FX_RATE: rate_micros must be > 0'
      USING ERRCODE = 'L5400';
  END IF;
  IF v_rate_unit NOT IN (1, 100, 1000) THEN
    RAISE EXCEPTION 'INVALID_FX_RATE_UNIT: rate_unit must be 1, 100, or 1000'
      USING ERRCODE = 'L5400';
  END IF;
  IF v_source NOT IN ('BOI_OFFICIAL', 'MANUAL_OVERRIDE') THEN
    RAISE EXCEPTION 'INVALID_FX_SOURCE: source must be BOI_OFFICIAL or MANUAL_OVERRIDE'
      USING ERRCODE = 'L5400';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM ledger.currencies cu WHERE cu.code = v_from_ccy) THEN
    RAISE EXCEPTION 'UNKNOWN_CURRENCY: currency_code % is not supported', btrim(v_from_ccy)
      USING ERRCODE = 'L5400';
  END IF;

  INSERT INTO ledger.fx_rates (
    tenant_id, from_currency, to_currency, rate_date, rate_unit, rate_micros, source
  )
  VALUES (
    c.tenant_id, v_from_ccy, v_to_ccy, v_rate_date, v_rate_unit, v_rate_micros, v_source
  )
  ON CONFLICT (tenant_id, from_currency, to_currency, rate_date, source) DO UPDATE
     SET rate_unit = EXCLUDED.rate_unit,
         rate_micros = EXCLUDED.rate_micros
  RETURNING * INTO v_row;

  RETURN jsonb_build_object(
    'id', v_row.id::text,
    'currency_code', btrim(v_row.from_currency),
    'from_currency', btrim(v_row.from_currency),
    'to_currency', btrim(v_row.to_currency),
    'rate_date', v_row.rate_date,
    'rate_unit', v_row.rate_unit,
    'rate_micros', v_row.rate_micros,
    'source', v_row.source
  );
END;
$function$;

ALTER FUNCTION ledger.gw_fx_rate_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_fx_rate_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_fx_rate_upsert(jsonb) TO il_erp_tier3_post;

-- ----------------------------------------------------------------------------
-- 7. ledger.gw_fx_rate_list(jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_fx_rate_list(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c           ledger.request_context;
  v_ccy       char(3);
  v_from_date date;
  v_to_date   date;
  v_source    text;
  v_limit     integer;
  v_rates     jsonb;
BEGIN
  PERFORM ledger.l6_guard('ledger.read');
  c := ledger.l5_ctx();

  v_ccy := NULLIF(UPPER(COALESCE(
    NULLIF(btrim(p_payload ->> 'currency_code'), ''),
    NULLIF(btrim(p_payload ->> 'from_currency'), '')
  )), '')::char(3);
  v_from_date := NULLIF(p_payload ->> 'from_date', '')::date;
  v_to_date := NULLIF(p_payload ->> 'to_date', '')::date;
  v_source := NULLIF(btrim(p_payload ->> 'source'), '');
  v_limit := LEAST(GREATEST(COALESCE(NULLIF(p_payload ->> 'limit', '')::integer, 100), 1), 500);

  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'id', x.id::text,
           'currency_code', btrim(x.from_currency),
           'from_currency', btrim(x.from_currency),
           'to_currency', btrim(x.to_currency),
           'rate_date', x.rate_date,
           'rate_unit', x.rate_unit,
           'rate_micros', x.rate_micros,
           'source', x.source
         )), '[]'::jsonb)
    INTO v_rates
    FROM (
      SELECT r.*
        FROM ledger.fx_rates r
       WHERE r.tenant_id = c.tenant_id
         AND (v_ccy IS NULL OR r.from_currency = v_ccy)
         AND (v_from_date IS NULL OR r.rate_date >= v_from_date)
         AND (v_to_date IS NULL OR r.rate_date <= v_to_date)
         AND (v_source IS NULL OR r.source = v_source)
       ORDER BY r.rate_date DESC, r.from_currency ASC, r.source ASC
       LIMIT v_limit
    ) x;

  RETURN jsonb_build_object(
    'rates', v_rates,
    'count', jsonb_array_length(v_rates)
  );
END;
$function$;

ALTER FUNCTION ledger.gw_fx_rate_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_fx_rate_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_fx_rate_list(jsonb) TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- 8. ledger.gw_fx_open_balances(jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_fx_open_balances(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c            ledger.request_context;
  v_as_of      date;
  v_ccy        char(3);
  v_account_id uuid;
  v_party_kind text;
  v_rows       jsonb;
BEGIN
  PERFORM ledger.l6_guard('ledger.read');
  c := ledger.l5_ctx();

  v_as_of := COALESCE(NULLIF(p_payload ->> 'as_of_date', '')::date, CURRENT_DATE);
  v_ccy := NULLIF(UPPER(btrim(p_payload ->> 'currency_code')), '')::char(3);
  v_account_id := NULLIF(p_payload ->> 'account_id', '')::uuid;
  v_party_kind := NULLIF(UPPER(btrim(p_payload ->> 'party_kind')), '');

  WITH gl AS (
    SELECT jl.account_id, jl.fx_currency_code AS ccy,
           CASE jl.side WHEN 'DEBIT' THEN COALESCE(jl.fx_amount_minor, 0) ELSE -COALESCE(jl.fx_amount_minor, 0) END AS fx_amt,
           CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END AS base_amt
      FROM ledger.journal_lines jl
      JOIN ledger.journal_entries je
        ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id AND je.status = 'POSTED'
      JOIN ledger.gl_accounts ga
        ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
       AND ga.account_class IN ('ASSET', 'LIABILITY')
       AND ga.subledger_kind NOT IN ('CUSTOMER', 'SUPPLIER')
     WHERE jl.tenant_id = c.tenant_id
       AND jl.fx_currency_code IS NOT NULL
       AND btrim(jl.fx_currency_code) <> 'ILS'
       AND je.posting_date <= v_as_of
  ), ap_docs AS (
    SELECT s.gl_account_id AS account_id, d.currency_code AS ccy, d.fx_total_minor, d.total_inc_vat_agorot,
           (SELECT COALESCE(sum(jl.base_amount_agorot + COALESCE((
                     SELECT sum(rl.allocated_signed_agorot)
                       FROM ledger.reconciliation_lines rl
                       JOIN ledger.reconciliations r
                         ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
                      WHERE rl.tenant_id = jl.tenant_id
                        AND rl.journal_line_id = jl.id
                        AND r.status = 'ACTIVE'
                        AND r.recon_layer = 'INTERNAL'
                        AND r.recon_date <= v_as_of), 0)), 0)
              FROM ledger.journal_entries je
              JOIN ledger.journal_lines jl
                ON jl.tenant_id = je.tenant_id AND jl.journal_entry_id = je.id
               AND jl.account_id = s.gl_account_id AND jl.side = 'CREDIT'
             WHERE je.tenant_id = d.tenant_id
               AND je.source_doc_id = d.id
               AND je.status = 'POSTED'
               AND je.entry_mode = 'SUPPLIER_INVOICE'
               AND je.posting_date <= v_as_of) AS open_base
      FROM ledger.documents d
      JOIN ledger.suppliers s ON s.tenant_id = d.tenant_id AND s.id = d.supplier_id
     WHERE d.tenant_id = c.tenant_id
       AND d.doc_type = '700'
       AND d.status = 'FINALIZED'
       AND btrim(d.currency_code) <> 'ILS'
       AND d.fx_total_minor IS NOT NULL
       AND d.doc_date <= v_as_of
  ), open_docs AS (
    SELECT x.account_id, x.ccy, x.fx_total_minor, x.line_signed,
           x.line_signed + COALESCE((
             SELECT sum(rl.allocated_signed_agorot)
               FROM ledger.reconciliation_lines rl
               JOIN ledger.reconciliations r
                 ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
              WHERE rl.tenant_id = c.tenant_id
                AND rl.journal_line_id = ANY (x.line_ids)
                AND r.status = 'ACTIVE'
                AND r.recon_layer = 'INTERNAL'
                AND r.recon_date <= v_as_of), 0) AS open_signed
      FROM (
        SELECT cp.gl_account_id AS account_id,
               d.currency_code AS ccy,
               abs(d.fx_total_minor) AS fx_total_minor,
               sum(CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END) AS line_signed,
               array_agg(jl.id) AS line_ids
          FROM ledger.documents d
          JOIN LATERAL (
            SELECT cu.gl_account_id FROM ledger.customers cu
             WHERE cu.tenant_id = d.tenant_id AND cu.id = d.customer_id AND d.doc_type <> '710'
            UNION ALL
            SELECT su.gl_account_id FROM ledger.suppliers su
             WHERE su.tenant_id = d.tenant_id AND su.id = d.supplier_id AND d.doc_type = '710'
          ) cp ON true
          JOIN ledger.journal_entries je
            ON je.tenant_id = d.tenant_id AND je.source_doc_id = d.id
           AND je.status = 'POSTED'
           AND je.entry_mode IN ('SALES_INVOICE', 'SALES_CREDIT', 'SUPPLIER_CREDIT')
           AND je.posting_date <= v_as_of
          JOIN ledger.journal_lines jl
            ON jl.tenant_id = je.tenant_id AND jl.journal_entry_id = je.id
           AND jl.account_id = cp.gl_account_id
         WHERE d.tenant_id = c.tenant_id
           AND d.status = 'FINALIZED'
           AND d.doc_type IN ('305', '310', '330', '331', '340', '345', '710')
           AND btrim(d.currency_code) <> 'ILS'
           AND d.fx_total_minor IS NOT NULL
           AND d.doc_date <= v_as_of
         GROUP BY cp.gl_account_id, d.id, d.currency_code, d.fx_total_minor
      ) x
  ), bal AS (
    SELECT account_id, ccy,
           sum(fx_amt)::bigint AS open_fx_minor,
           sum(base_amt)::bigint AS open_base_agorot
      FROM (
        SELECT account_id, ccy, fx_amt, base_amt FROM gl
        UNION ALL
        SELECT account_id, ccy,
               -ledger.round_half_up_div(fx_total_minor::numeric * open_base::numeric, total_inc_vat_agorot::numeric),
               -open_base
          FROM ap_docs
         WHERE open_base <> 0 AND total_inc_vat_agorot > 0
        UNION ALL
        SELECT account_id, ccy,
               ledger.round_half_up_div(fx_total_minor::numeric * open_signed::numeric, abs(line_signed)::numeric),
               open_signed
          FROM open_docs
         WHERE open_signed <> 0 AND line_signed <> 0
      ) u
     GROUP BY account_id, ccy
  ), enriched AS (
    SELECT b.account_id,
           ga.account_no,
           ga.account_name,
           CASE
             WHEN cust.id IS NOT NULL THEN 'CUSTOMER'
             WHEN supp.id IS NOT NULL THEN 'SUPPLIER'
             ELSE 'ACCOUNT'
           END AS party_kind,
           COALESCE(cust.id, supp.id) AS party_id,
           COALESCE(cust.legal_name, supp.legal_name, ga.account_name) AS party_name,
           b.ccy,
           b.open_fx_minor,
           b.open_base_agorot,
           lr.rate_micros AS latest_rate_micros,
           lr.rate_unit AS latest_rate_unit,
           lr.rate_date AS latest_rate_date
      FROM bal b
      JOIN ledger.gl_accounts ga
        ON ga.tenant_id = c.tenant_id AND ga.id = b.account_id
      LEFT JOIN ledger.customers cust
        ON cust.tenant_id = c.tenant_id AND cust.gl_account_id = b.account_id
      LEFT JOIN ledger.suppliers supp
        ON supp.tenant_id = c.tenant_id AND supp.gl_account_id = b.account_id
      LEFT JOIN LATERAL (
        SELECT r.rate_micros, r.rate_unit, r.rate_date
          FROM ledger.fx_rates r
         WHERE r.tenant_id = c.tenant_id
           AND r.from_currency = b.ccy
           AND r.to_currency = 'ILS'
           AND r.rate_date <= v_as_of
         ORDER BY r.rate_date DESC, CASE r.source WHEN 'BOI_OFFICIAL' THEN 0 ELSE 1 END ASC
         LIMIT 1
      ) lr ON true
     WHERE (b.open_fx_minor <> 0 OR b.open_base_agorot <> 0)
       AND (v_ccy IS NULL OR b.ccy = v_ccy)
       AND (v_account_id IS NULL OR b.account_id = v_account_id)
  )
  SELECT COALESCE(jsonb_agg(jsonb_build_object(
           'account_id', e.account_id::text,
           'account_no', e.account_no,
           'account_name', e.account_name,
           'party_kind', e.party_kind,
           'party_id', e.party_id::text,
           'party_name', e.party_name,
           'currency_code', btrim(e.ccy),
           'open_fx_minor', e.open_fx_minor,
           'open_base_agorot', e.open_base_agorot,
           'latest_rate_micros', e.latest_rate_micros,
           'latest_rate_unit', e.latest_rate_unit,
           'latest_rate_date', e.latest_rate_date
         ) ORDER BY e.account_no, e.ccy), '[]'::jsonb)
    INTO v_rows
    FROM enriched e
   WHERE v_party_kind IS NULL OR e.party_kind = v_party_kind;

  RETURN jsonb_build_object(
    'as_of_date', v_as_of,
    'balances', v_rows,
    'count', jsonb_array_length(v_rows)
  );
END;
$function$;

ALTER FUNCTION ledger.gw_fx_open_balances(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_fx_open_balances(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_fx_open_balances(jsonb) TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- 9. ledger.gw_fx_realized_diff_post(jsonb)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.gw_fx_realized_diff_post(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c                   ledger.request_context;
  v_post_date         date;
  v_doc_date          date;
  v_val_date          date;
  v_direction         text;
  v_doc_id            uuid;
  v_doc               ledger.documents%ROWTYPE;
  v_cp_acct_id        uuid;
  v_fx_diff_acct_id   uuid;
  v_ccy               char(3);
  v_minor_units       smallint;
  v_fx_amount_minor   bigint;
  v_orig_rate         bigint;
  v_settle_rate       bigint;
  v_rate_unit         integer;
  v_fx_lookup         RECORD;
  v_orig_base         bigint;
  v_settle_base       bigint;
  v_diff              bigint;
  v_abs_diff          bigint;
  v_gain_or_loss      text;
  v_cp_side           text;
  v_fxd_side          text;
  v_fp                ledger.fiscal_periods%ROWTYPE;
  v_je_id             uuid;
  v_entry_no          bigint;
  v_desc              text;
BEGIN
  PERFORM ledger.l6_guard('ledger.post_je');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER3_POST');

  v_post_date := NULLIF(p_payload ->> 'posting_date', '')::date;
  IF v_post_date IS NULL THEN
    RAISE EXCEPTION 'POSTING_DATE_REQUIRED: posting_date is required' USING ERRCODE = 'L5400';
  END IF;
  v_doc_date := COALESCE(NULLIF(p_payload ->> 'doc_date', '')::date, v_post_date);
  v_val_date := COALESCE(NULLIF(p_payload ->> 'value_date', '')::date, v_post_date);
  v_direction := UPPER(COALESCE(NULLIF(btrim(p_payload ->> 'direction'), ''), 'AR_RECEIPT'));
  IF v_direction NOT IN ('AR_RECEIPT', 'AP_PAYMENT') THEN
    RAISE EXCEPTION 'INVALID_FX_DIRECTION: direction must be AR_RECEIPT or AP_PAYMENT' USING ERRCODE = 'L5400';
  END IF;

  v_doc_id := NULLIF(p_payload ->> 'document_id', '')::uuid;
  IF v_doc_id IS NOT NULL THEN
    SELECT * INTO v_doc FROM ledger.documents d
     WHERE d.tenant_id = c.tenant_id AND d.id = v_doc_id;
    IF v_doc.id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: document %', v_doc_id USING ERRCODE = 'P0002';
    END IF;
  END IF;

  v_cp_acct_id := NULLIF(p_payload ->> 'counterparty_account_id', '')::uuid;
  IF v_cp_acct_id IS NULL AND v_doc.id IS NOT NULL THEN
    IF v_doc.customer_id IS NOT NULL THEN
      SELECT cu.gl_account_id INTO v_cp_acct_id
        FROM ledger.customers cu
       WHERE cu.tenant_id = c.tenant_id AND cu.id = v_doc.customer_id;
    ELSIF v_doc.supplier_id IS NOT NULL THEN
      SELECT su.gl_account_id INTO v_cp_acct_id
        FROM ledger.suppliers su
       WHERE su.tenant_id = c.tenant_id AND su.id = v_doc.supplier_id;
    END IF;
  END IF;
  IF v_cp_acct_id IS NULL THEN
    RAISE EXCEPTION 'COUNTERPARTY_ACCOUNT_REQUIRED: counterparty_account_id (or document_id) is required'
      USING ERRCODE = 'L5400';
  END IF;

  v_fx_diff_acct_id := NULLIF(p_payload ->> 'fx_diff_account_id', '')::uuid;
  IF v_fx_diff_acct_id IS NULL THEN
    SELECT ga.id INTO v_fx_diff_acct_id
      FROM ledger.gl_accounts ga
     WHERE ga.tenant_id = c.tenant_id AND ga.system_role = 'FX_DIFF' AND ga.is_active = true
     ORDER BY ga.id
     LIMIT 1;
  END IF;
  IF v_fx_diff_acct_id IS NULL THEN
    RAISE EXCEPTION 'FX_DIFF_ACCOUNT_MISSING: no active GL account carries system_role FX_DIFF'
      USING ERRCODE = 'P0002';
  END IF;

  v_ccy := UPPER(COALESCE(
    NULLIF(btrim(p_payload ->> 'currency_code'), ''),
    CASE WHEN v_doc.id IS NOT NULL THEN btrim(v_doc.currency_code) ELSE NULL END
  ))::char(3);
  IF v_ccy IS NULL OR btrim(v_ccy) = 'ILS' THEN
    RAISE EXCEPTION 'INVALID_FX_CURRENCY: non-ILS currency_code is required' USING ERRCODE = 'L5400';
  END IF;

  SELECT cu.minor_units INTO v_minor_units FROM ledger.currencies cu WHERE cu.code = v_ccy;
  IF v_minor_units IS NULL THEN
    RAISE EXCEPTION 'UNKNOWN_CURRENCY: currency_code % is not supported', btrim(v_ccy) USING ERRCODE = 'L5400';
  END IF;

  v_fx_amount_minor := COALESCE(
    NULLIF(p_payload ->> 'fx_amount_minor', '')::bigint,
    CASE WHEN v_doc.id IS NOT NULL THEN abs(v_doc.fx_total_minor) ELSE NULL END
  );
  IF v_fx_amount_minor IS NULL OR v_fx_amount_minor <= 0 THEN
    RAISE EXCEPTION 'INVALID_FX_AMOUNT: fx_amount_minor must be > 0' USING ERRCODE = 'L5400';
  END IF;

  v_orig_rate := COALESCE(
    NULLIF(p_payload ->> 'original_rate_micros', '')::bigint,
    v_doc.fx_rate_micros
  );
  v_rate_unit := COALESCE(
    NULLIF(p_payload ->> 'rate_unit', '')::integer,
    v_doc.fx_rate_unit,
    1
  );
  v_settle_rate := NULLIF(p_payload ->> 'settlement_rate_micros', '')::bigint;

  IF v_settle_rate IS NULL THEN
    SELECT r.rate_micros, r.rate_unit INTO v_fx_lookup
      FROM ledger.fx_rates r
     WHERE r.tenant_id = c.tenant_id
       AND r.from_currency = v_ccy
       AND r.to_currency = 'ILS'
       AND r.rate_date <= v_post_date
     ORDER BY r.rate_date DESC, CASE r.source WHEN 'BOI_OFFICIAL' THEN 0 ELSE 1 END ASC
     LIMIT 1;
    IF v_fx_lookup.rate_micros IS NULL THEN
      RAISE EXCEPTION 'FX_RATE_REQUIRED: settlement_rate_micros or an active fx_rates entry on or before % is required', v_post_date
        USING ERRCODE = 'L5400';
    END IF;
    v_settle_rate := v_fx_lookup.rate_micros;
    IF p_payload ->> 'rate_unit' IS NULL AND v_doc.id IS NULL THEN
      v_rate_unit := v_fx_lookup.rate_unit;
    END IF;
  END IF;

  IF v_orig_rate IS NULL OR v_orig_rate <= 0 OR v_settle_rate <= 0 THEN
    RAISE EXCEPTION 'INVALID_FX_RATE: original_rate_micros and settlement_rate_micros must be > 0'
      USING ERRCODE = 'L5400';
  END IF;
  IF v_rate_unit NOT IN (1, 100, 1000) THEN
    RAISE EXCEPTION 'INVALID_FX_RATE_UNIT: rate_unit must be 1, 100, or 1000'
      USING ERRCODE = 'L5400';
  END IF;

  v_orig_base := ledger.convert_fx_to_base(v_fx_amount_minor, v_orig_rate, v_rate_unit, v_minor_units, 2::smallint);
  v_settle_base := ledger.convert_fx_to_base(v_fx_amount_minor, v_settle_rate, v_rate_unit, v_minor_units, 2::smallint);

  IF v_direction = 'AR_RECEIPT' THEN
    -- Asset settled: higher ILS received than booked => GAIN (DR AR, CR FX_DIFF)
    v_diff := v_settle_base - v_orig_base;
  ELSE
    -- Liability settled: lower ILS paid than booked => GAIN (DR AP, CR FX_DIFF)
    v_diff := v_orig_base - v_settle_base;
  END IF;

  IF v_diff = 0 THEN
    RAISE EXCEPTION 'FX_DIFF_ZERO: no realized FX difference between original and settlement rates'
      USING ERRCODE = 'L5422';
  END IF;

  v_abs_diff := abs(v_diff);
  IF v_diff > 0 THEN
    v_gain_or_loss := 'GAIN';
    v_cp_side := 'DEBIT';
    v_fxd_side := 'CREDIT';
  ELSE
    v_gain_or_loss := 'LOSS';
    v_cp_side := 'CREDIT';
    v_fxd_side := 'DEBIT';
  END IF;

  SELECT * INTO v_fp
    FROM ledger.fiscal_periods fp
   WHERE fp.tenant_id = c.tenant_id
     AND fp.period_kind = 'REGULAR'
     AND v_post_date BETWEEN fp.start_date AND fp.end_date
   LIMIT 1;
  IF v_fp.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: no fiscal period for posting_date %', v_post_date USING ERRCODE = 'P0002';
  END IF;

  v_desc := left(COALESCE(
    NULLIF(p_payload ->> 'description', ''),
    'Realized FX ' || v_gain_or_loss || ' (' || btrim(v_ccy) || ')'
  ), 50);

  INSERT INTO ledger.journal_entries (
    tenant_id, fiscal_year_id, fiscal_period_id, branch_id,
    status, sign_mode, entry_mode, entry_type_label,
    posting_date, doc_date, value_date,
    ref_1, ref_2, description, source_system, external_ref,
    created_by, created_via_api_key_id
  )
  VALUES (
    c.tenant_id, v_fp.fiscal_year_id, v_fp.id, NULLIF(p_payload ->> 'branch_id', '')::uuid,
    'DRAFT', 'POSITIVE', 'FX_DIFF', 'הפרשי שער',
    v_post_date, v_doc_date, v_val_date,
    NULLIF(p_payload ->> 'ref_1', ''),
    COALESCE(NULLIF(p_payload ->> 'ref_2', ''), v_doc.doc_no),
    v_desc, 'GATEWAY', NULLIF(p_payload ->> 'external_ref', ''),
    c.actor_user_id,
    CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END
  )
  RETURNING id INTO v_je_id;

  -- Line 1: Counterparty account (base adjustment only; fx_amount_minor = 0 preserves FX balance)
  INSERT INTO ledger.journal_lines (
    tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot,
    fx_currency_code, fx_amount_minor, line_value_date, line_ref_1, line_ref_2, line_memo
  )
  VALUES (
    c.tenant_id, v_je_id, 1, v_cp_acct_id, v_cp_side, v_abs_diff,
    v_ccy, 0, v_val_date,
    NULLIF(p_payload ->> 'ref_1', ''),
    NULLIF(p_payload ->> 'ref_2', ''),
    v_desc
  );

  -- Line 2: Realized FX gain/loss account (FX_DIFF)
  INSERT INTO ledger.journal_lines (
    tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot,
    line_value_date, line_ref_1, line_ref_2, line_memo
  )
  VALUES (
    c.tenant_id, v_je_id, 2, v_fx_diff_acct_id, v_fxd_side, v_abs_diff,
    v_val_date,
    NULLIF(p_payload ->> 'ref_1', ''),
    NULLIF(p_payload ->> 'ref_2', ''),
    v_desc
  );

  v_entry_no := ledger.post_entry(
    c.tenant_id,
    v_je_id,
    c.actor_user_id,
    CASE WHEN c.credential_kind = 'API_KEY' THEN c.credential_id ELSE NULL END,
    NULLIF(p_payload ->> 'approval_token_id', '')::uuid
  );

  RETURN jsonb_build_object(
    'journal_entry_id', v_je_id::text,
    'entry_no', v_entry_no,
    'status', 'POSTED',
    'entry_mode', 'FX_DIFF',
    'posting_date', v_post_date,
    'direction', v_direction,
    'currency_code', btrim(v_ccy),
    'fx_amount_minor', v_fx_amount_minor,
    'original_rate_micros', v_orig_rate,
    'settlement_rate_micros', v_settle_rate,
    'rate_unit', v_rate_unit,
    'original_base_agorot', v_orig_base,
    'settlement_base_agorot', v_settle_base,
    'realized_diff_agorot', v_diff,
    'gain_or_loss', v_gain_or_loss,
    'counterparty_account_id', v_cp_acct_id::text,
    'fx_diff_account_id', v_fx_diff_acct_id::text
  );
END;
$function$;

ALTER FUNCTION ledger.gw_fx_realized_diff_post(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.gw_fx_realized_diff_post(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.gw_fx_realized_diff_post(jsonb) TO il_erp_tier3_post;
