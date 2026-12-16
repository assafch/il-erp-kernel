-- ============================================================================
-- 0470 — Cut-over 3: a supplier with no Israeli VAT id, held as UNREGISTERED.
--
-- A legacy system can hold a supplier with no VAT number and no country: an Israeli supplier that is not a registered
-- dealer, or a foreign supplier with no country. suppliers_check needs vat_id for a LOCAL supplier, so the importer
-- skipped such a supplier and its account and open items stayed out of AP and aging.
--
-- 1. suppliers.vat_registration_status: REGISTERED (default; the row follows supplier_kind as before) or UNREGISTERED
--    (LOCAL, vat_id and vat_union_id NULL). suppliers_check accepts a LOCAL supplier without vat_id only when UNREGISTERED.
--    Foreign suppliers stay supplier_kind = FOREIGN with status REGISTERED.
-- 2. gl_accounts.counterparty_unregistered: the SUPPLIER account of an UNREGISTERED supplier (no counterparty_vat_id,
--    not foreign). gl_accounts_check1 accepts it. The account is a normal AP account: open items, aging, payments.
-- 3. Never used for SHAAM allocation or input VAT: tg_cut3_documents_unregistered_supplier refuses a supplier document
--    past DRAFT with a VAT amount, an allocation number or a forced SHAAM request for an UNREGISTERED supplier.
-- 4. Never used for Form 856: v_form_856_detail and v_form_856_monthly refuse the tax year (fail closed) while an
--    UNREGISTERED supplier has a withholding row in it. The owner classifies the supplier first; the rows then report
--    with the classified id.
-- 5. ledger.set_supplier_vat_registration(tenant, supplier, target, vat_id, country, latin_name, reason): the reversible
--    classification. Targets: REGISTERED (a valid Israeli vat_id), FOREIGN (country <> IL + Latin name), UNREGISTERED
--    (back; refused once the supplier has a non-draft VAT document or a withholding row). Guard ledger.withholding_tax.
--    It updates the supplier and its account together and writes the audit event SUPPLIER_VAT_REGISTRATION_SET.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- 1. supplier status ------------------------------------------------------------------------------------------------
ALTER TABLE ledger.suppliers ADD COLUMN vat_registration_status text NOT NULL DEFAULT 'REGISTERED';
ALTER TABLE ledger.suppliers ADD CONSTRAINT suppliers_vat_registration_status_check CHECK (
  vat_registration_status IN ('REGISTERED', 'UNREGISTERED')
  AND (vat_registration_status = 'REGISTERED'
       OR (supplier_kind = 'LOCAL' AND vat_id IS NULL AND vat_union_id IS NULL))
);
ALTER TABLE ledger.suppliers DROP CONSTRAINT suppliers_check;
ALTER TABLE ledger.suppliers ADD CONSTRAINT suppliers_check CHECK (
  supplier_kind NOT IN ('LOCAL', 'CUSTOMS_BROKER') OR vat_id IS NOT NULL OR vat_registration_status = 'UNREGISTERED'
);
COMMENT ON COLUMN ledger.suppliers.vat_registration_status IS
  'REGISTERED: normal (by supplier_kind). UNREGISTERED: LOCAL supplier with no VAT id; never used for SHAAM, input VAT or Form 856. Change with set_supplier_vat_registration.';
-- the importer creates suppliers with the status; a change goes through set_supplier_vat_registration only
GRANT INSERT (vat_registration_status) ON ledger.suppliers TO il_erp_tier3_post;
GRANT SELECT (vat_registration_status) ON ledger.suppliers TO il_erp_tier3_post, il_erp_tier2_draft, il_erp_tier1_ro;

-- 2. account flag ---------------------------------------------------------------------------------------------------
ALTER TABLE ledger.gl_accounts ADD COLUMN counterparty_unregistered boolean NOT NULL DEFAULT false;
ALTER TABLE ledger.gl_accounts ADD CONSTRAINT gl_accounts_counterparty_unregistered_check CHECK (
  NOT counterparty_unregistered OR (subledger_kind = 'SUPPLIER' AND counterparty_vat_id IS NULL AND NOT is_foreign)
);
ALTER TABLE ledger.gl_accounts DROP CONSTRAINT gl_accounts_check1;
ALTER TABLE ledger.gl_accounts ADD CONSTRAINT gl_accounts_check1 CHECK (
  subledger_kind <> 'SUPPLIER' OR is_foreign OR counterparty_vat_id IS NOT NULL OR counterparty_unregistered
);
COMMENT ON COLUMN ledger.gl_accounts.counterparty_unregistered IS
  'SUPPLIER account of an UNREGISTERED supplier (no counterparty_vat_id, not foreign). Set by the importer or set_supplier_vat_registration.';
GRANT INSERT (counterparty_unregistered), UPDATE (counterparty_unregistered) ON ledger.gl_accounts TO il_erp_tier3_post;
GRANT SELECT (counterparty_unregistered) ON ledger.gl_accounts TO il_erp_tier3_post, il_erp_tier2_draft, il_erp_tier1_ro;

-- 3. no input VAT / SHAAM allocation for an UNREGISTERED supplier ----------------------------------------------------
CREATE FUNCTION ledger.tg_cut3_documents_unregistered_supplier()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
BEGIN
  IF NEW.supplier_id IS NOT NULL AND NEW.status <> 'DRAFT'
     AND (COALESCE(NEW.vat_amount_agorot, 0) <> 0 OR NEW.supplier_allocation_number_full IS NOT NULL OR NEW.force_shaam_allocation)
     AND EXISTS (SELECT 1 FROM ledger.suppliers s
                  WHERE s.tenant_id = NEW.tenant_id AND s.id = NEW.supplier_id AND s.vat_registration_status = 'UNREGISTERED') THEN
    RAISE EXCEPTION 'UNREGISTERED_SUPPLIER_NO_INPUT_VAT: supplier % has no VAT registration; a document past DRAFT cannot carry VAT, an allocation number or a SHAAM request (classify the supplier first)', NEW.supplier_id
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$function$;
ALTER FUNCTION ledger.tg_cut3_documents_unregistered_supplier() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.tg_cut3_documents_unregistered_supplier() FROM PUBLIC;
CREATE TRIGGER trg_cut3_documents_unregistered_supplier
  BEFORE INSERT OR UPDATE OF status, supplier_id, vat_amount_agorot, supplier_allocation_number_full, force_shaam_allocation
  ON ledger.documents FOR EACH ROW EXECUTE FUNCTION ledger.tg_cut3_documents_unregistered_supplier();

-- 4. Form 856 refuses a year with an UNREGISTERED supplier ------------------------------------------------------------
CREATE FUNCTION ledger.assert_no_unregistered_856(p_tax_year smallint)
 RETURNS void
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_n integer;
BEGIN
  SELECT count(DISTINCT w.supplier_id) INTO v_n
    FROM ledger.withholding_tax_ledger w
    JOIN ledger.suppliers s ON s.tenant_id = w.tenant_id AND s.id = w.supplier_id
   WHERE w.tenant_id = ledger.current_tenant_id() AND w.tax_year = p_tax_year AND s.vat_registration_status = 'UNREGISTERED';
  IF v_n > 0 THEN
    RAISE EXCEPTION 'FORM856_UNREGISTERED_SUPPLIERS: % suppliers with withholding rows in % have no VAT registration; classify them (set_supplier_vat_registration) before Form 856', v_n, p_tax_year
      USING ERRCODE = '22023';
  END IF;
END;
$function$;
ALTER FUNCTION ledger.assert_no_unregistered_856(smallint) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.assert_no_unregistered_856(smallint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.assert_no_unregistered_856(smallint) TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue,
  il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker, il_erp_backup_verifier, il_erp_vendor_admin, il_erp_sig_verifier,
  il_erp_security_officer, il_erp_owner;

-- v_form_856_detail / v_form_856_monthly: the bodies of the freshly migrated DB (pg_get_functiondef), plus one line
CREATE OR REPLACE FUNCTION ledger.v_form_856_detail(p_tax_year smallint)
 RETURNS TABLE(supplier_id uuid, residency_code_856 character, entity_type_856 character, recipient_tax_id character, form856_supplier_num character varying, recipient_name character varying, latin_name_856 character varying, street_and_house text, city character varying, deduction_type_code character, withholding_rate_pct_applied smallint, assessing_office_name_code character varying, occupation_856 character varying, gross_payment_agorot bigint, tax_withheld_agorot bigint, bank_withheld_tax_agorot bigint, vat_reg6a_agorot bigint, surtax_all_sources_agorot bigint, surtax_capital_agorot bigint, year_end_credit_bal_agorot bigint)
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
  SELECT ledger.l6_guard('reports.form_856');   -- L6 phase 2 (S1): READ
  SELECT ledger.assert_no_unregistered_856(p_tax_year);   -- 0470: no UNREGISTERED supplier in 856
  WITH year_end_tb AS (
    SELECT account_id, closing_balance_agorot
      FROM ledger.v_trial_balance(
        make_date(p_tax_year::int, 1, 1),
        make_date(p_tax_year::int, 12, 31),
        false
      )
  ),
  grouped AS (
    SELECT
      w.tenant_id,
      w.supplier_id,
      w.deduction_type_code,
      w.withholding_rate_pct_applied,
      SUM(w.gross_payment_inc_vat_agorot)::BIGINT AS gross_ag,
      SUM(w.tax_withheld_agorot)::BIGINT          AS tax_ag,
      SUM(w.bank_withheld_tax_agorot)::BIGINT     AS bank_tax_ag,
      SUM(w.vat_reg6a_agorot)::BIGINT             AS v6a_ag,
      SUM(w.surtax_all_sources_agorot)::BIGINT    AS sur_all_ag,
      SUM(w.surtax_capital_agorot)::BIGINT        AS sur_cap_ag,
      ROW_NUMBER() OVER (PARTITION BY w.supplier_id ORDER BY w.deduction_type_code, w.withholding_rate_pct_applied) AS sup_rn
    FROM ledger.withholding_tax_ledger w
    WHERE w.tax_year = p_tax_year
    GROUP BY w.tenant_id, w.supplier_id, w.deduction_type_code, w.withholding_rate_pct_applied
    HAVING SUM(w.gross_payment_inc_vat_agorot) <> 0 OR SUM(w.tax_withheld_agorot) <> 0
  )
  SELECT
    g.supplier_id,
    s.residency_code_856,
    s.entity_type_856,
    CASE WHEN g.deduction_type_code IN ('07','08') THEN '999999999'::char(9)
         ELSE COALESCE(s.income_tax_file_no, s.vat_id, '000000000'::char(9))
    END AS recipient_tax_id,
    s.form856_supplier_num,
    s.legal_name AS recipient_name,
    s.latin_name_856,
    TRIM(COALESCE(s.street, '') || ' ' || COALESCE(s.house_no, '')) AS street_and_house,
    s.city,
    g.deduction_type_code,
    g.withholding_rate_pct_applied,
    s.assessing_office_name_code,
    s.occupation_856,
    g.gross_ag AS gross_payment_agorot,
    g.tax_ag AS tax_withheld_agorot,
    g.bank_tax_ag AS bank_withheld_tax_agorot,
    g.v6a_ag AS vat_reg6a_agorot,
    g.sur_all_ag AS surtax_all_sources_agorot,
    g.sur_cap_ag AS surtax_capital_agorot,
    -- Put year-end supplier credit balance (credit = negative closing_balance_agorot -> positive credit balance!) once per supplier
    CASE WHEN g.sup_rn = 1 THEN GREATEST(0, -COALESCE(tb.closing_balance_agorot, 0)) ELSE 0 END::BIGINT AS year_end_credit_bal_agorot
  FROM grouped g
  JOIN ledger.suppliers s ON s.tenant_id = g.tenant_id AND s.id = g.supplier_id
  LEFT JOIN year_end_tb tb ON tb.account_id = s.gl_account_id
  ORDER BY s.form856_supplier_num, g.deduction_type_code, g.withholding_rate_pct_applied;
$function$;

CREATE OR REPLACE FUNCTION ledger.v_form_856_monthly(p_tax_year smallint)
 RETURNS TABLE(tax_month smallint, recipients_count bigint, gross_non_div_agorot bigint, tax_non_div_agorot bigint, vat_reg6a_agorot bigint, gross_div_agorot bigint, tax_div_agorot bigint)
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
  SELECT ledger.l6_guard('reports.form_856');   -- L6 phase 2 (S1): READ
  SELECT ledger.assert_no_unregistered_856(p_tax_year);   -- 0470: no UNREGISTERED supplier in 856
  SELECT
    m.mon::SMALLINT AS tax_month,
    COUNT(DISTINCT w.supplier_id)::BIGINT AS recipients_count,
    COALESCE(SUM(w.gross_payment_inc_vat_agorot) FILTER (WHERE NOT w.is_dividend), 0)::BIGINT AS gross_non_div_agorot,
    COALESCE(SUM(w.tax_withheld_agorot)          FILTER (WHERE NOT w.is_dividend), 0)::BIGINT AS tax_non_div_agorot,
    COALESCE(SUM(w.vat_reg6a_agorot), 0)::BIGINT AS vat_reg6a_agorot,
    COALESCE(SUM(w.gross_payment_inc_vat_agorot) FILTER (WHERE w.is_dividend),     0)::BIGINT AS gross_div_agorot,
    COALESCE(SUM(w.tax_withheld_agorot)          FILTER (WHERE w.is_dividend),     0)::BIGINT AS tax_div_agorot
  FROM generate_series(1, 12) AS m(mon)
  LEFT JOIN ledger.withholding_tax_ledger w
    ON w.tax_year = p_tax_year
   AND w.tax_month = m.mon
   AND NOT (w.deduction_type_code = '08' AND COALESCE(w.bank_withheld_tax_agorot, 0) <> 0)
  GROUP BY m.mon
  ORDER BY m.mon;
$function$;

-- 5. the reversible classification ------------------------------------------------------------------------------------
CREATE FUNCTION ledger.set_supplier_vat_registration(p_tenant_id uuid, p_supplier_id uuid, p_target text,
  p_vat_id text DEFAULT NULL, p_country_code text DEFAULT NULL, p_latin_name text DEFAULT NULL, p_reason text DEFAULT NULL)
 RETURNS text
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant uuid := ledger.current_tenant_id();
  v_actor      uuid;
  s            ledger.suppliers;
  v_from       text;
BEGIN
  PERFORM ledger.l6_guard('ledger.withholding_tax');
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  v_actor := ledger._r3_actor(p_tenant_id);
  IF p_reason IS NULL OR btrim(p_reason) = '' THEN
    RAISE EXCEPTION 'REASON_REQUIRED: a classification needs a reason (the evidence the owner checked)' USING ERRCODE = '22023';
  END IF;
  SELECT * INTO s FROM ledger.suppliers x WHERE x.tenant_id = p_tenant_id AND x.id = p_supplier_id FOR UPDATE;
  IF s.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: supplier %', p_supplier_id USING ERRCODE = 'P0002';
  END IF;
  IF s.supplier_kind NOT IN ('LOCAL', 'FOREIGN') THEN
    RAISE EXCEPTION 'SUPPLIER_KIND_NOT_CLASSIFIABLE: supplier % is %', s.supplier_no, s.supplier_kind USING ERRCODE = '22023';
  END IF;
  v_from := CASE WHEN s.vat_registration_status = 'UNREGISTERED' THEN 'UNREGISTERED'
                 WHEN s.supplier_kind = 'FOREIGN' THEN 'FOREIGN' ELSE 'REGISTERED' END;

  IF p_target = 'REGISTERED' THEN
    IF p_vat_id IS NULL OR p_vat_id !~ '^[0-9]{9}$' OR NOT ledger.is_valid_il_id(p_vat_id) THEN
      RAISE EXCEPTION 'VAT_ID_INVALID: REGISTERED needs a 9-digit Israeli id that passes the check digit' USING ERRCODE = '22023';
    END IF;
    -- UNREGISTERED -> REGISTERED is the owner's classification (its withholding rows then report under the id).
    -- A FOREIGN supplier, or a REGISTERED one with another id, keeps its id once it has VAT history.
    IF v_from = 'FOREIGN' OR (v_from = 'REGISTERED' AND s.vat_id IS DISTINCT FROM p_vat_id) THEN
      PERFORM ledger._cut3_assert_no_vat_history(p_tenant_id, p_supplier_id);
    END IF;
    UPDATE ledger.suppliers SET vat_registration_status = 'REGISTERED', vat_id = p_vat_id, supplier_kind = 'LOCAL',
           tax_classification = 'IL_STANDARD', residency_code_856 = '0', country_code = 'IL', foreign_tax_id = NULL
     WHERE tenant_id = p_tenant_id AND id = p_supplier_id;
    UPDATE ledger.gl_accounts SET counterparty_vat_id = p_vat_id, counterparty_unregistered = false, is_foreign = false
     WHERE tenant_id = p_tenant_id AND id = s.gl_account_id;
  ELSIF p_target = 'FOREIGN' THEN
    IF p_country_code IS NULL OR p_country_code !~ '^[A-Z]{2}$' OR p_country_code = 'IL' THEN
      RAISE EXCEPTION 'COUNTRY_INVALID: FOREIGN needs an ISO country code other than IL' USING ERRCODE = '22023';
    END IF;
    IF p_latin_name IS NULL OR p_latin_name !~ '^[A-Z ]{1,22}$' THEN
      RAISE EXCEPTION 'LATIN_NAME_INVALID: FOREIGN needs a Form 856 Latin name (A-Z and space, up to 22)' USING ERRCODE = '22023';
    END IF;
    IF v_from = 'REGISTERED' AND s.vat_id IS NOT NULL THEN
      PERFORM ledger._cut3_assert_no_vat_history(p_tenant_id, p_supplier_id);
    END IF;
    UPDATE ledger.suppliers SET vat_registration_status = 'REGISTERED', vat_id = NULL, vat_union_id = NULL, supplier_kind = 'FOREIGN',
           tax_classification = 'FOREIGN_IMPORT', residency_code_856 = '3', country_code = p_country_code, latin_name_856 = p_latin_name
     WHERE tenant_id = p_tenant_id AND id = p_supplier_id;
    UPDATE ledger.gl_accounts SET counterparty_vat_id = NULL, counterparty_unregistered = false, is_foreign = true
     WHERE tenant_id = p_tenant_id AND id = s.gl_account_id;
  ELSIF p_target = 'UNREGISTERED' THEN
    PERFORM ledger._cut3_assert_no_vat_history(p_tenant_id, p_supplier_id);
    UPDATE ledger.suppliers SET vat_registration_status = 'UNREGISTERED', vat_id = NULL, vat_union_id = NULL, supplier_kind = 'LOCAL',
           tax_classification = 'IL_STANDARD', residency_code_856 = '0', country_code = 'IL'
     WHERE tenant_id = p_tenant_id AND id = p_supplier_id;
    UPDATE ledger.gl_accounts SET counterparty_vat_id = NULL, is_foreign = false, counterparty_unregistered = true
     WHERE tenant_id = p_tenant_id AND id = s.gl_account_id;
  ELSE
    RAISE EXCEPTION 'TARGET_INVALID: % (REGISTERED, FOREIGN or UNREGISTERED)', p_target USING ERRCODE = '22023';
  END IF;

  PERFORM ledger.append_audit_event(p_tenant_id, 'SUPPLIER_VAT_REGISTRATION_SET', 'suppliers', p_supplier_id, v_actor, NULL, NULL,
    jsonb_build_object('supplier_no', s.supplier_no, 'from', v_from, 'to', p_target, 'reason', p_reason));
  RETURN p_target;
END;
$function$;
ALTER FUNCTION ledger.set_supplier_vat_registration(uuid, uuid, text, text, text, text, text) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.set_supplier_vat_registration(uuid, uuid, text, text, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.set_supplier_vat_registration(uuid, uuid, text, text, text, text, text) TO il_erp_tier3_post;

-- a supplier that already carries VAT history (a non-draft VAT / allocated document or a withholding row) keeps its id
CREATE FUNCTION ledger._cut3_assert_no_vat_history(p_tenant_id uuid, p_supplier_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
BEGIN
  IF p_tenant_id IS DISTINCT FROM ledger.current_tenant_id() THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.documents d
              WHERE d.tenant_id = ledger.current_tenant_id() AND d.supplier_id = p_supplier_id AND d.status <> 'DRAFT'
                AND (COALESCE(d.vat_amount_agorot, 0) <> 0 OR d.supplier_allocation_number_full IS NOT NULL))
     OR EXISTS (SELECT 1 FROM ledger.withholding_tax_ledger w
                 WHERE w.tenant_id = ledger.current_tenant_id() AND w.supplier_id = p_supplier_id) THEN
    RAISE EXCEPTION 'SUPPLIER_HAS_VAT_HISTORY: supplier % has VAT documents or withholding rows under its id; it keeps the id', p_supplier_id
      USING ERRCODE = '22023';
  END IF;
END;
$function$;
ALTER FUNCTION ledger._cut3_assert_no_vat_history(uuid, uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._cut3_assert_no_vat_history(uuid, uuid) FROM PUBLIC;
