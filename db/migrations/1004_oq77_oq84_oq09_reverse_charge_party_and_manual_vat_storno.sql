-- ============================================================================
-- 1004 — OQ-77, OQ-84 & OQ-09:
--   1. OQ-77 & OQ-84: Reverse-charge 700 supplier counterparty ID resolution
--      for M/C PCN874 facts:
--      - Local non-VAT-registered casual supplier: 9-digit Israeli national_id
--        (or income_tax_file_no) validated with is_valid_il_id.
--      - Foreign supplier: tenant-configured reverse_charge_foreign_supplier_id_mode
--        ('BLOCK' default, 'OWN_VAT_ID', or 'SENTINEL_999999999').
--   2. OQ-09: Allow storno of manual VAT journal entries (source_doc_id IS NULL)
--      by automatically writing negated reversing journal_vat_facts in the open
--      target VAT period (storno_reason = 'CORRECTION'). Document entries remain
--      strictly forbidden (DOCUMENT_ENTRY_STORNO_FORBIDDEN), and hand-built
--      stornos without reversing VAT facts remain forbidden (VAT_ENTRY_STORNO_FORBIDDEN).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- 1. OQ-77 / OQ-84 schema additions
ALTER TABLE ledger.tenants
  ADD COLUMN IF NOT EXISTS reverse_charge_foreign_supplier_id_mode TEXT NOT NULL DEFAULT 'BLOCK'
  CHECK (reverse_charge_foreign_supplier_id_mode IN ('BLOCK', 'OWN_VAT_ID', 'SENTINEL_999999999'));

ALTER TABLE ledger.suppliers
  ADD COLUMN IF NOT EXISTS national_id CHAR(9)
  CHECK (national_id IS NULL OR ledger.is_valid_il_id(national_id));

-- 2. Updated _post_document_to_gl (OQ-77 / OQ-84)
CREATE OR REPLACE FUNCTION ledger._post_document_to_gl(p_tenant_id uuid, p_doc_id uuid, p_actor_user_id uuid, p_api_key_id uuid, p_alloc_no character varying, p_force_zero_deductible boolean DEFAULT false, p_wht_override_token_id uuid DEFAULT NULL::uuid)
 RETURNS bigint
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_doc              ledger.documents%ROWTYPE;
  v_fp               RECORD;
  v_cust             ledger.customers%ROWTYPE;
  v_sup              ledger.suppliers%ROWTYPE;
  v_tax_class        TEXT := 'INTERNAL';
  v_je_id            UUID := ledger.gen_uuid_v7();
  v_entry_mode       TEXT;
  v_label            VARCHAR(15);
  v_line_no          INT := 0;
  v_dl               RECORD;
  v_dp               RECORD;
  v_target_acct      UUID;
  v_vat_out_acct     UUID;
  v_vat_in_oth       UUID;
  v_vat_in_eqp       UUID;
  v_vat_in_imp       UUID;
  v_vat_in_imp_eqp   UUID;
  v_disc_acct        UUID;
  v_round_acct       UUID;
  v_wht_rec_acct     UUID;
  v_jl_id            UUID;
  v_vat_jl_id        UUID;
  v_vat_acct_id      UUID;
  v_eff_net          BIGINT;
  v_ded_num          SMALLINT;
  v_ded_den          SMALLINT;
  v_ded_vat          BIGINT;
  v_nonded_vat       BIGINT;
  v_in_cat           TEXT;
  v_m_fact_id        UUID;
  v_entry_no         BIGINT;
  v_is_credit        BOOLEAN;
  v_wht_req          RECORD;
  v_wht_tok          RECORD;
  v_gross_410        BIGINT;
  v_net_410          BIGINT;
  v_required_wht     BIGINT;
  v_applied_wht_rate SMALLINT;
  v_first_dp_id      UUID := NULL;
  v_first_chk_id     UUID := NULL;
  v_use_wht_tok_id   UUID := NULL;
  v_cp_id            TEXT;   -- BH-30: counterparty VAT id of the fact
  v_rc_cp_id         TEXT;   -- OQ-77/OQ-84 (1004): resolved counterparty id for reverse-charge 700 M/C facts
  v_rc_foreign_mode  TEXT;
  v_tenant_vat_id    TEXT;
  v_amt              BIGINT; -- 0852 (BH-121): the signed amount of a supplier-branch journal line
BEGIN
  SELECT * INTO v_doc FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id;

  IF v_doc.doc_type IN ('100','200','205','210','300','332','500','600','610','800','810','820','830','840','900','910') THEN
    RETURN NULL;
  END IF;

  SELECT id, fiscal_year_id INTO v_fp
    FROM ledger.fiscal_periods
   WHERE tenant_id = p_tenant_id
     AND period_kind = 'REGULAR'
     AND v_doc.posting_date BETWEEN start_date AND end_date
   LIMIT 1;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'No REGULAR fiscal_period covers posting_date %', v_doc.posting_date USING ERRCODE = 'P0002';
  END IF;

  -- 0921 (BH-134): a document that writes VAT facts or moves a VAT account never posts without a VAT period (the facts
  -- were skipped and the VAT account moved alone: PCN874_GL_MISMATCH for good). Finalize sets the period (0920).
  IF v_doc.vat_period_id IS NULL AND ledger._kernel_document_writes_vat_facts(p_tenant_id, p_doc_id) THEN
    RAISE EXCEPTION 'VAT_PERIOD_REQUIRED: document % % (status %) writes PCN874 VAT facts or moves a VAT account but has no VAT period',
      v_doc.doc_type, COALESCE(v_doc.doc_no, '-'), v_doc.status
      USING ERRCODE = '23514';
  END IF;

  IF v_doc.customer_id IS NOT NULL THEN
    SELECT * INTO v_cust FROM ledger.customers WHERE tenant_id = p_tenant_id AND id = v_doc.customer_id;
    v_tax_class := v_cust.tax_classification;
  ELSIF v_doc.supplier_id IS NOT NULL THEN
    SELECT * INTO v_sup FROM ledger.suppliers WHERE tenant_id = p_tenant_id AND id = v_doc.supplier_id;
    v_tax_class := v_sup.tax_classification;
  END IF;

  SELECT id INTO v_vat_out_acct   FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND system_role = 'VAT_OUTPUT' LIMIT 1;
  SELECT id INTO v_vat_in_oth     FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND system_role = 'VAT_INPUT_OTHER' LIMIT 1;
  SELECT id INTO v_vat_in_eqp     FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND system_role = 'VAT_INPUT_EQUIPMENT' LIMIT 1;
  SELECT id INTO v_vat_in_imp     FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND system_role = 'VAT_INPUT_IMPORT_OTHER' LIMIT 1;
  SELECT id INTO v_vat_in_imp_eqp FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND system_role = 'VAT_INPUT_IMPORT_EQUIPMENT' LIMIT 1;

  v_is_credit := v_doc.doc_type IN ('330', '331');

  v_entry_mode := CASE v_doc.doc_type
    WHEN '305' THEN 'SALES_INVOICE'
    WHEN '310' THEN 'SALES_INVOICE'
    WHEN '320' THEN 'SALES_INVOICE'
    WHEN '340' THEN 'SALES_INVOICE'
    WHEN '345' THEN 'SALES_INVOICE'
    WHEN '330' THEN 'SALES_CREDIT'
    WHEN '331' THEN 'SALES_CREDIT'
    WHEN '400' THEN 'RECEIPT'
    WHEN '405' THEN 'RECEIPT'
    WHEN '410' THEN 'CASH_DISBURSEMENT'
    WHEN '420' THEN 'BANK_DEPOSIT'
    WHEN '700' THEN 'SUPPLIER_INVOICE'
    WHEN '710' THEN 'SUPPLIER_CREDIT'
    ELSE 'GENERAL'
  END;

  v_label := CASE v_doc.doc_type
    WHEN '305' THEN 'חשבונית מס'
    WHEN '310' THEN 'חשבונית ריכוז'
    WHEN '320' THEN 'חשבונית קבלה'
    WHEN '330' THEN 'חשבונית זיכוי'
    WHEN '331' THEN 'הודעת זיכוי'
    WHEN '400' THEN 'קבלה'
    WHEN '410' THEN 'יציאה מקופה'
    WHEN '420' THEN 'הפקדת בנק'
    WHEN '700' THEN 'חשבונית ספק'
    WHEN '710' THEN 'זיכוי ספק'
    ELSE v_doc.doc_type
  END;

  INSERT INTO ledger.journal_entries (
    id, tenant_id, fiscal_year_id, fiscal_period_id, branch_id,
    status, sign_mode, entry_mode, entry_type_label,
    posting_date, doc_date, value_date,
    ref_1, ref_1_doc_type, ref_2, description,
    source_doc_id, created_by, created_via_api_key_id
  ) VALUES (
    v_je_id, p_tenant_id, v_fp.fiscal_year_id, v_fp.id, v_doc.branch_id,
    'DRAFT', 'POSITIVE', v_entry_mode, v_label,
    v_doc.posting_date, v_doc.doc_date, v_doc.value_date,
    v_doc.doc_no, v_doc.doc_type, v_doc.supplier_doc_no,
    left(COALESCE(v_doc.notes, v_label || ' ' || v_doc.doc_no), 50),
    v_doc.id, p_actor_user_id, p_api_key_id
  );

  IF v_doc.doc_type IN ('305','310','320','330','331','340','345') THEN
    IF v_doc.doc_type = '320' THEN
      FOR v_dp IN
        SELECT * FROM ledger.document_payments
         WHERE tenant_id = p_tenant_id AND document_id = v_doc.id
         ORDER BY payment_line_no
      LOOP
        v_target_acct := ledger._resolve_gl_rule(
          p_tenant_id, '320', v_tax_class, NULL,
          CASE v_dp.payment_method
            WHEN '1' THEN 'CASH'
            WHEN '2' THEN 'CHECK_BOX'
            WHEN '3' THEN 'CARD_CLEARING'
            ELSE 'BANK'
          END,
          v_doc.posting_date
        );
        v_line_no := v_line_no + 1;
        INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
        VALUES (p_tenant_id, v_je_id, v_line_no, v_target_acct,
                CASE WHEN v_dp.amount_agorot > 0 THEN 'DEBIT' ELSE 'CREDIT' END,
                ABS(v_dp.amount_agorot));
      END LOOP;
    ELSE
      IF v_doc.total_inc_vat_agorot <> 0 THEN
        v_line_no := v_line_no + 1;
        INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
        VALUES (
          p_tenant_id, v_je_id, v_line_no, v_cust.gl_account_id,
          CASE WHEN v_is_credit <> (v_doc.total_inc_vat_agorot < 0) THEN 'CREDIT' ELSE 'DEBIT' END,
          ABS(v_doc.total_inc_vat_agorot)
        );
      END IF;
    END IF;

    IF v_doc.doc_discount_agorot > 0 THEN
      v_disc_acct := ledger._resolve_gl_rule(p_tenant_id, v_doc.doc_type, v_tax_class, NULL, 'SALES_DISCOUNT', v_doc.posting_date);
      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
      VALUES (p_tenant_id, v_je_id, v_line_no, v_disc_acct,
              CASE WHEN v_is_credit THEN 'CREDIT' ELSE 'DEBIT' END,
              v_doc.doc_discount_agorot);
    END IF;

    IF v_doc.rounding_adjustment_agorot <> 0 THEN
      v_round_acct := ledger._resolve_gl_rule(p_tenant_id, v_doc.doc_type, v_tax_class, NULL, 'ROUNDING', v_doc.posting_date);
      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
      VALUES (
        p_tenant_id, v_je_id, v_line_no, v_round_acct,
        CASE WHEN v_is_credit <> (v_doc.rounding_adjustment_agorot < 0) THEN 'DEBIT' ELSE 'CREDIT' END,
        ABS(v_doc.rounding_adjustment_agorot)
      );
    END IF;

    FOR v_dl IN
      SELECT dl.*, vr.report_in_pcn874, vr.pcn874_tx_type, vr.statutory_rate_bps,
             vr.deductible_num, vr.deductible_den
        FROM ledger.document_lines dl
        JOIN ledger.vat_rules vr ON vr.tenant_id = dl.tenant_id AND vr.id = dl.vat_rule_id
       WHERE dl.tenant_id = p_tenant_id AND dl.document_id = v_doc.id
       ORDER BY dl.line_no
    LOOP
      v_target_acct := COALESCE(
        v_dl.gl_account_override_id,
        ledger._resolve_gl_rule(p_tenant_id, v_doc.doc_type, v_tax_class, v_dl.item_family_code, 'REVENUE', v_doc.posting_date)
      );

      IF v_dl.line_total_ex_vat_agorot <> 0 THEN
        v_line_no := v_line_no + 1;
        INSERT INTO ledger.journal_lines (
          tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, source_doc_line_id
        ) VALUES (
          p_tenant_id, v_je_id, v_line_no, v_target_acct,
          CASE WHEN v_is_credit <> (v_dl.line_total_ex_vat_agorot < 0) THEN 'DEBIT' ELSE 'CREDIT' END,
          ABS(v_dl.line_total_ex_vat_agorot), v_dl.id
        ) RETURNING id INTO v_jl_id;

        INSERT INTO ledger.journal_line_dimensions (tenant_id, journal_line_id, dimension_id, dimension_value_id)
        SELECT p_tenant_id, v_jl_id, dld.dimension_id, dld.dimension_value_id
          FROM ledger.document_line_dimensions dld
         WHERE dld.tenant_id = p_tenant_id AND dld.document_line_id = v_dl.id;
      END IF;

      v_vat_jl_id := NULL;
      IF v_dl.line_vat_agorot <> 0 THEN
        v_line_no := v_line_no + 1;
        INSERT INTO ledger.journal_lines (
          tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, source_doc_line_id
        ) VALUES (
          p_tenant_id, v_je_id, v_line_no, v_vat_out_acct,
          CASE WHEN v_is_credit <> (v_dl.line_vat_agorot < 0) THEN 'DEBIT' ELSE 'CREDIT' END,
          ABS(v_dl.line_vat_agorot), v_dl.id
        ) RETURNING id INTO v_vat_jl_id;
      END IF;

      IF v_dl.report_in_pcn874 AND v_doc.vat_period_id IS NOT NULL THEN
        -- BH-30 (spec 02 §3.2 field 2, §4.1): L and K carry 000000000; S and I carry the customer's VAT id. A customer
        -- with no valid id (a private or unidentified customer) is reported as L, never as S with a zero id.
        IF v_dl.pcn874_tx_type IN ('L', 'K') THEN
          v_cp_id := '000000000';
        ELSE
          v_cp_id := COALESCE(v_cust.vat_id, '000000000');
          IF v_dl.pcn874_tx_type IN ('S', 'I', 'T', 'P')
             AND NOT ledger._vat_fact_party_id_ok(COALESCE(v_cust.vat_union_id, v_cust.vat_id)) THEN
            RAISE EXCEPTION 'VAT_FACT_COUNTERPARTY_ID_REQUIRED: PCN874 type % needs the VAT id of the customer (spec 02 §3.2 field 2); customer % of document % % has no valid VAT id. Report a private or unidentified customer as L: use the rule IL_STATUTORY_OUT_L',
              v_dl.pcn874_tx_type, v_cust.customer_no, v_doc.doc_type, v_doc.doc_no
              USING ERRCODE = '23514';
          END IF;
        END IF;
        v_eff_net := v_dl.line_total_ex_vat_agorot - v_dl.line_doc_discount_alloc_agorot;
        IF v_is_credit THEN v_eff_net := -v_eff_net; END IF;
        INSERT INTO ledger.journal_vat_facts (
          tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
          pcn874_tx_type, counterparty_vat_id, doc_date, tax_point_date,
          doc_ref, base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
          rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot, allocation_number
        ) VALUES (
          p_tenant_id, v_je_id, v_vat_jl_id, v_doc.vat_period_id, v_dl.vat_rule_id,
          v_dl.pcn874_tx_type,
          v_cp_id,
          v_doc.doc_date, COALESCE(v_doc.tax_point_date, v_doc.doc_date),
          v_doc.doc_no,
          v_eff_net,
          CASE WHEN v_is_credit THEN -v_dl.line_vat_agorot ELSE v_dl.line_vat_agorot END,
          CASE WHEN v_is_credit THEN -v_dl.line_vat_agorot ELSE v_dl.line_vat_agorot END,
          0,
          v_dl.vat_rate_bps_snapshot, 1, 1,
          p_alloc_no
        );
      END IF;
    END LOOP;

  ELSIF v_doc.doc_type IN ('400','405') THEN
    FOR v_dp IN
      SELECT * FROM ledger.document_payments
       WHERE tenant_id = p_tenant_id AND document_id = v_doc.id
       ORDER BY payment_line_no
    LOOP
      v_target_acct := ledger._resolve_gl_rule(
        p_tenant_id, v_doc.doc_type, v_tax_class, NULL,
        CASE v_dp.payment_method
          WHEN '1' THEN 'CASH'
          WHEN '2' THEN 'CHECK_BOX'
          WHEN '3' THEN 'CARD_CLEARING'
          ELSE 'BANK'
        END,
        v_doc.posting_date
      );
      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, line_value_date)
      VALUES (p_tenant_id, v_je_id, v_line_no, v_target_acct,
              CASE WHEN v_dp.amount_agorot > 0 THEN 'DEBIT' ELSE 'CREDIT' END,
              ABS(v_dp.amount_agorot), v_dp.due_date);
    END LOOP;

    IF v_doc.withholding_tax_agorot > 0 THEN
      v_wht_rec_acct := ledger._resolve_gl_rule(p_tenant_id, v_doc.doc_type, v_tax_class, NULL, 'WITHHOLDING_RECEIVABLE', v_doc.posting_date);
      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
      VALUES (p_tenant_id, v_je_id, v_line_no, v_wht_rec_acct, 'DEBIT', v_doc.withholding_tax_agorot);
    END IF;

    v_line_no := v_line_no + 1;
    INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
    VALUES (p_tenant_id, v_je_id, v_line_no, v_cust.gl_account_id, 'CREDIT',
            v_doc.total_inc_vat_agorot + v_doc.withholding_tax_agorot);

  ELSIF v_doc.doc_type = '410' THEN
    -- REG-14 Outgoing Supplier Cash / Check / Bank Disbursement (DR Supplier AP / CR CASH|CHECK_BOX|BANK)
    IF v_sup.id IS NULL THEN
      RAISE EXCEPTION 'SUPPLIER_REQUIRED_FOR_410: Outgoing disbursement 410 requires supplier_id' USING ERRCODE = '23514';
    END IF;
    v_line_no := v_line_no + 1;
    INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
    VALUES (p_tenant_id, v_je_id, v_line_no, v_sup.gl_account_id, 'DEBIT',
            v_doc.total_inc_vat_agorot + v_doc.withholding_tax_agorot);

    FOR v_dp IN
      SELECT * FROM ledger.document_payments
       WHERE tenant_id = p_tenant_id AND document_id = v_doc.id
       ORDER BY payment_line_no
    LOOP
      IF v_first_dp_id IS NULL THEN
        v_first_dp_id := v_dp.id;
        v_first_chk_id := v_dp.check_id;
      END IF;
      BEGIN
        v_target_acct := ledger._resolve_gl_rule(
          p_tenant_id, '410', v_tax_class, NULL,
          CASE v_dp.payment_method
            WHEN '1' THEN 'CASH'
            WHEN '2' THEN 'CHECK_BOX'
            WHEN '3' THEN 'CARD_CLEARING'
            ELSE 'BANK'
          END,
          v_doc.posting_date
        );
      EXCEPTION WHEN no_data_found THEN
        v_target_acct := ledger._resolve_gl_rule(
          p_tenant_id, '400', 'IL_STANDARD', NULL,
          CASE v_dp.payment_method
            WHEN '1' THEN 'CASH'
            WHEN '2' THEN 'CHECK_BOX'
            WHEN '3' THEN 'CARD_CLEARING'
            ELSE 'BANK'
          END,
          v_doc.posting_date
        );
      END;
      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, line_value_date)
      VALUES (p_tenant_id, v_je_id, v_line_no, v_target_acct,
              CASE WHEN v_dp.amount_agorot > 0 THEN 'CREDIT' ELSE 'DEBIT' END,
              ABS(v_dp.amount_agorot), v_dp.due_date);
    END LOOP;

    -- REG-12: Fail closed if active WHT_PAYABLE GL account is missing (NEVER fall back to WITHHOLDING_RECEIVABLE!)
    IF v_doc.withholding_tax_agorot > 0 THEN
      SELECT id INTO v_target_acct FROM ledger.gl_accounts
       WHERE tenant_id = p_tenant_id AND system_role = 'WHT_PAYABLE' AND is_active = true LIMIT 1;
      IF v_target_acct IS NULL THEN
        RAISE EXCEPTION 'WHT_PAYABLE_ACCOUNT_MISSING: Active GL account with system_role = WHT_PAYABLE is required for 410 withholding tax posting'
          USING ERRCODE = '23514';
      END IF;
      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
      VALUES (p_tenant_id, v_je_id, v_line_no, v_target_acct, 'CREDIT', v_doc.withholding_tax_agorot);
    END IF;

  ELSIF v_doc.doc_type = '420' THEN
    FOR v_dp IN
      SELECT * FROM ledger.document_payments
       WHERE tenant_id = p_tenant_id AND document_id = v_doc.id
       ORDER BY payment_line_no
    LOOP
      v_target_acct := ledger._resolve_gl_rule(
        p_tenant_id, '420', 'INTERNAL', NULL,
        CASE WHEN v_dp.payment_method = '2' THEN 'BANK_CUSTODY' ELSE 'BANK' END,
        v_doc.posting_date
      );
      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, line_value_date)
      VALUES (p_tenant_id, v_je_id, v_line_no, v_target_acct, 'DEBIT', ABS(v_dp.amount_agorot), v_dp.due_date);

      v_target_acct := ledger._resolve_gl_rule(
        p_tenant_id, '420', 'INTERNAL', NULL,
        CASE WHEN v_dp.payment_method = '2' THEN 'CHECK_BOX' ELSE 'CASH' END,
        v_doc.posting_date
      );
      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, line_value_date)
      VALUES (p_tenant_id, v_je_id, v_line_no, v_target_acct, 'CREDIT', ABS(v_dp.amount_agorot), v_dp.due_date);
    END LOOP;

  ELSIF v_doc.doc_type IN ('700','710') THEN
    -- 0852 (BH-121): a reverse-charge 710 with VAT has no posting path (the reverse-charge branch below is 700 only):
    -- the entry missed the output VAT side and failed as an unbalanced entry. Refuse it by name.
    IF v_doc.doc_type = '710' AND v_doc.is_reverse_charge AND EXISTS (
         SELECT 1 FROM ledger.document_lines dl
          WHERE dl.tenant_id = p_tenant_id AND dl.document_id = p_doc_id AND dl.line_vat_agorot <> 0) THEN
      RAISE EXCEPTION 'REVERSE_CHARGE_CREDIT_UNSUPPORTED: a reverse-charge supplier credit (710) with line VAT has no posting path; record the correction as a reverse-charge 700 with negative lines'
        USING ERRCODE = '23514';
    END IF;
    -- 0852 (BH-121): the supplier line is signed (a negative amount on the other side) and not written when 0
    v_amt := CASE WHEN v_doc.is_reverse_charge THEN v_doc.amount_after_discount_agorot ELSE v_doc.total_inc_vat_agorot END;
    IF v_amt <> 0 THEN
      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
      VALUES (
        p_tenant_id, v_je_id, v_line_no, v_sup.gl_account_id,
        CASE WHEN (v_doc.doc_type = '710') <> (v_amt < 0) THEN 'DEBIT' ELSE 'CREDIT' END,
        ABS(v_amt)
      );
    END IF;

    IF v_doc.doc_discount_agorot > 0 THEN
      v_disc_acct := ledger._resolve_gl_rule(p_tenant_id, v_doc.doc_type, v_tax_class, NULL, 'PURCHASE_DISCOUNT', v_doc.posting_date);
      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
      VALUES (p_tenant_id, v_je_id, v_line_no, v_disc_acct,
              CASE WHEN v_doc.doc_type = '710' THEN 'DEBIT' ELSE 'CREDIT' END,
              v_doc.doc_discount_agorot);
    END IF;

    IF v_doc.rounding_adjustment_agorot <> 0 THEN
      v_round_acct := ledger._resolve_gl_rule(p_tenant_id, v_doc.doc_type, v_tax_class, NULL, 'ROUNDING', v_doc.posting_date);
      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
      VALUES (p_tenant_id, v_je_id, v_line_no, v_round_acct,
              CASE WHEN (v_doc.doc_type = '710') <> (v_doc.rounding_adjustment_agorot < 0) THEN 'CREDIT' ELSE 'DEBIT' END,
              ABS(v_doc.rounding_adjustment_agorot));
    END IF;

    FOR v_dl IN
      SELECT dl.*, vr.report_in_pcn874, vr.pcn874_tx_type, vr.statutory_rate_bps,
             vr.deductible_num, vr.deductible_den, vr.default_input_category
        FROM ledger.document_lines dl
        JOIN ledger.vat_rules vr ON vr.tenant_id = dl.tenant_id AND vr.id = dl.vat_rule_id
       WHERE dl.tenant_id = p_tenant_id AND dl.document_id = v_doc.id
       ORDER BY dl.line_no
    LOOP
      v_target_acct := COALESCE(
        v_dl.gl_account_override_id,
        ledger._resolve_gl_rule(p_tenant_id, v_doc.doc_type, v_tax_class, v_dl.item_family_code, 'EXPENSE', v_doc.posting_date)
      );

      v_ded_num := CASE WHEN p_force_zero_deductible AND COALESCE(v_dl.pcn874_tx_type, '') <> 'R' THEN 0 ELSE v_dl.deductible_num END;
      v_ded_den := v_dl.deductible_den;
      v_ded_vat := ledger.calc_reg18_deductible_vat(v_dl.line_vat_agorot, v_ded_num, v_ded_den);
      v_nonded_vat := v_dl.line_vat_agorot - v_ded_vat;
      v_in_cat := COALESCE(v_dl.input_category_override, v_dl.default_input_category, 'OTHER');

      -- 0852 (BH-121): the expense line is signed and not written when 0; its dimensions go with it
      v_amt := v_dl.line_total_ex_vat_agorot + v_nonded_vat;
      IF v_amt <> 0 THEN
        v_line_no := v_line_no + 1;
        INSERT INTO ledger.journal_lines (
          tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, source_doc_line_id
        ) VALUES (
          p_tenant_id, v_je_id, v_line_no, v_target_acct,
          CASE WHEN (v_doc.doc_type = '710') <> (v_amt < 0) THEN 'CREDIT' ELSE 'DEBIT' END,
          ABS(v_amt), v_dl.id
        ) RETURNING id INTO v_jl_id;

        INSERT INTO ledger.journal_line_dimensions (tenant_id, journal_line_id, dimension_id, dimension_value_id)
        SELECT p_tenant_id, v_jl_id, dld.dimension_id, dld.dimension_value_id
          FROM ledger.document_line_dimensions dld
         WHERE dld.tenant_id = p_tenant_id AND dld.document_line_id = v_dl.id;
      END IF;

      -- 0852 (BH-121): a reverse-charge line with VAT of either sign (a discount line carries negative VAT)
      IF v_doc.is_reverse_charge AND v_doc.doc_type = '700' AND v_dl.line_vat_agorot <> 0 THEN
        -- 0971 (BH-143, spec 02 section 3.2 field 2, section 4 rows M and C, section 6.2 errors 201 / 202 / 204): M and C
        -- carry the VAT id of the supplier; only L and K carry 000000000. As BH-30 does for T: fail closed, before the
        -- first M / C fact. The refusal runs in the transaction of finalize, so the series number is given back.
        -- 1004 (OQ-77 & OQ-84): resolve supplier counterparty id for reverse-charge 700 M/C facts:
        --   1. Standard VAT-registered supplier: vat_union_id / vat_id
        --   2. Local non-VAT-registered casual supplier (OQ-84): 9-digit Israeli national_id (or income_tax_file_no)
        --   3. Foreign supplier (OQ-77): tenant setting reverse_charge_foreign_supplier_id_mode
        --      ('OWN_VAT_ID' -> tenant vat_id, 'SENTINEL_999999999' -> '999999999', 'BLOCK' -> refuse)
        v_rc_cp_id := NULL;
        IF ledger._vat_fact_party_id_ok(COALESCE(v_sup.vat_union_id, v_sup.vat_id)) THEN
          v_rc_cp_id := COALESCE(v_sup.vat_union_id, v_sup.vat_id);
        ELSIF v_sup.supplier_kind = 'LOCAL' AND ledger._vat_fact_party_id_ok(COALESCE(v_sup.national_id, v_sup.income_tax_file_no)) THEN
          v_rc_cp_id := COALESCE(v_sup.national_id, v_sup.income_tax_file_no);
        ELSIF v_sup.supplier_kind = 'FOREIGN' THEN
          SELECT t.reverse_charge_foreign_supplier_id_mode, t.vat_id
            INTO v_rc_foreign_mode, v_tenant_vat_id
            FROM ledger.tenants t WHERE t.id = p_tenant_id;
          IF v_rc_foreign_mode = 'OWN_VAT_ID' AND ledger._vat_fact_party_id_ok(v_tenant_vat_id) THEN
            v_rc_cp_id := v_tenant_vat_id;
          ELSIF v_rc_foreign_mode = 'SENTINEL_999999999' THEN
            v_rc_cp_id := '999999999';
          END IF;
        END IF;
        IF v_rc_cp_id IS NULL THEN
          RAISE EXCEPTION 'VAT_FACT_COUNTERPARTY_ID_REQUIRED: PCN874 type M and C need the VAT id of the supplier (spec 02 §3.2 field 2, §4 rows M and C); supplier % of reverse-charge document % % has no valid Israeli VAT id',
            v_sup.supplier_no, v_doc.doc_type, v_doc.doc_no
            USING ERRCODE = '23514';
        END IF;
        v_line_no := v_line_no + 1;
        INSERT INTO ledger.journal_lines (
          tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, source_doc_line_id
        ) VALUES (p_tenant_id, v_je_id, v_line_no, v_vat_out_acct,
                  CASE WHEN v_dl.line_vat_agorot < 0 THEN 'DEBIT' ELSE 'CREDIT' END,
                  ABS(v_dl.line_vat_agorot), v_dl.id)
        RETURNING id INTO v_vat_jl_id;

        INSERT INTO ledger.journal_vat_facts (
          tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
          pcn874_tx_type, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
          base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
          rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot, allocation_number
        )
        SELECT p_tenant_id, v_je_id, v_vat_jl_id, v_doc.vat_period_id, vr_m.id,
               'M', v_rc_cp_id, v_doc.doc_date, COALESCE(v_doc.tax_point_date, v_doc.doc_date),
               v_doc.supplier_doc_no,
               v_dl.line_total_ex_vat_agorot - v_dl.line_doc_discount_alloc_agorot,
               v_dl.line_vat_agorot, v_dl.line_vat_agorot, 0,
               v_dl.vat_rate_bps_snapshot, 1, 1, v_doc.supplier_allocation_number_full
          FROM ledger.vat_rules vr_m
         WHERE vr_m.tenant_id = p_tenant_id
           AND vr_m.pcn874_tx_type = 'M'
           AND v_doc.doc_date >= vr_m.effective_from
           AND (vr_m.effective_to IS NULL OR v_doc.doc_date <= vr_m.effective_to)
         ORDER BY vr_m.effective_from DESC
         LIMIT 1
        RETURNING id INTO v_m_fact_id;

        IF v_m_fact_id IS NULL THEN
          RAISE EXCEPTION 'Missing effective vat_rule with pcn874_tx_type = M for reverse-charge 700 on %', v_doc.doc_date USING ERRCODE = 'P0002';
        END IF;

        IF v_ded_vat <> 0 THEN   -- 0852 (BH-121): signed
          v_line_no := v_line_no + 1;
          INSERT INTO ledger.journal_lines (
            tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, source_doc_line_id
          ) VALUES (
            p_tenant_id, v_je_id, v_line_no,
            CASE WHEN v_in_cat = 'EQUIPMENT' THEN v_vat_in_eqp ELSE v_vat_in_oth END,
            CASE WHEN v_ded_vat < 0 THEN 'CREDIT' ELSE 'DEBIT' END, ABS(v_ded_vat), v_dl.id
          ) RETURNING id INTO v_vat_jl_id;

          INSERT INTO ledger.journal_vat_facts (
            tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
            pcn874_tx_type, input_category, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
            base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
            rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot,
            allocation_number, pair_fact_id
          )
          SELECT p_tenant_id, v_je_id, v_vat_jl_id, v_doc.vat_period_id, vr_c.id,
                 'C', v_in_cat, v_rc_cp_id, v_doc.doc_date, COALESCE(v_doc.tax_point_date, v_doc.doc_date),
                 v_doc.supplier_doc_no,
                 v_dl.line_total_ex_vat_agorot - v_dl.line_doc_discount_alloc_agorot,
                 v_dl.line_vat_agorot, v_ded_vat, v_nonded_vat,
                 v_dl.vat_rate_bps_snapshot, v_ded_num, v_ded_den,
                 v_doc.supplier_allocation_number_full, v_m_fact_id
            FROM ledger.vat_rules vr_c
           WHERE vr_c.tenant_id = p_tenant_id
             AND vr_c.pcn874_tx_type = 'C'
             AND v_doc.doc_date >= vr_c.effective_from
             AND (vr_c.effective_to IS NULL OR v_doc.doc_date <= vr_c.effective_to)
           ORDER BY vr_c.effective_from DESC
           LIMIT 1;

          IF NOT FOUND THEN
            RAISE EXCEPTION 'Missing effective vat_rule with pcn874_tx_type = C for reverse-charge 700 on %', v_doc.doc_date USING ERRCODE = 'P0002';
          END IF;
        END IF;
      ELSE
        v_vat_jl_id := NULL;
        IF v_ded_vat <> 0 THEN
          -- REG-15 Fail-Closed Import VAT GL Routing: PCN874 'R' lines MUST route to dedicated import VAT GL accounts (NEVER fall back to local VAT)!
          IF v_dl.pcn874_tx_type = 'R' THEN
            IF v_in_cat = 'EQUIPMENT' THEN
              IF v_vat_in_imp_eqp IS NULL THEN
                RAISE EXCEPTION 'IMPORT_VAT_GL_ACCOUNT_MISSING: PCN874 R EQUIPMENT line requires dedicated VAT_INPUT_IMPORT_EQUIPMENT GL account'
                  USING ERRCODE = '23514';
              END IF;
              v_vat_acct_id := v_vat_in_imp_eqp;
            ELSE
              IF v_vat_in_imp IS NULL THEN
                RAISE EXCEPTION 'IMPORT_VAT_GL_ACCOUNT_MISSING: PCN874 R OTHER line requires dedicated VAT_INPUT_IMPORT_OTHER GL account'
                  USING ERRCODE = '23514';
              END IF;
              v_vat_acct_id := v_vat_in_imp;
            END IF;
          ELSIF v_in_cat = 'EQUIPMENT' THEN
            v_vat_acct_id := v_vat_in_eqp;
          ELSE
            v_vat_acct_id := v_vat_in_oth;
          END IF;

          v_line_no := v_line_no + 1;
          INSERT INTO ledger.journal_lines (
            tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, source_doc_line_id
          ) VALUES (
            p_tenant_id, v_je_id, v_line_no,
            v_vat_acct_id,
            CASE WHEN (v_doc.doc_type = '710') <> (v_ded_vat < 0) THEN 'CREDIT' ELSE 'DEBIT' END,   -- 0852 (BH-121): signed
            ABS(v_ded_vat), v_dl.id
          ) RETURNING id INTO v_vat_jl_id;
        END IF;

        -- BH-30 (0470 comment 3): an UNREGISTERED supplier never claims input VAT, so its zero-VAT line has no fact.
        IF v_dl.report_in_pcn874 AND v_doc.vat_period_id IS NOT NULL
           AND NOT (v_sup.vat_registration_status = 'UNREGISTERED' AND v_dl.line_vat_agorot = 0) THEN
          -- BH-30 (spec 02 §3.2 field 2, §4.2): K carries 000000000; T and P carry the supplier's VAT id.
          IF v_dl.pcn874_tx_type IN ('L', 'K') THEN
            v_cp_id := '000000000';
          ELSE
            v_cp_id := COALESCE(v_sup.vat_id, '000000000');
            IF v_dl.pcn874_tx_type IN ('S', 'I', 'T', 'P')
               AND NOT ledger._vat_fact_party_id_ok(COALESCE(v_sup.vat_union_id, v_sup.vat_id)) THEN
              RAISE EXCEPTION 'VAT_FACT_COUNTERPARTY_ID_REQUIRED: PCN874 type % needs the VAT id of the supplier (spec 02 §3.2 field 2, §4.2); supplier % of document % % has no valid Israeli VAT id',
                v_dl.pcn874_tx_type, v_sup.supplier_no, v_doc.doc_type, v_doc.doc_no
                USING ERRCODE = '23514';
            END IF;
          END IF;
          v_eff_net := v_dl.line_total_ex_vat_agorot - v_dl.line_doc_discount_alloc_agorot;
          IF v_doc.doc_type = '710' THEN v_eff_net := -v_eff_net; END IF;
          INSERT INTO ledger.journal_vat_facts (
            tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
            pcn874_tx_type, input_category, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
            base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
            rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot,
            allocation_number, customs_declaration_no
          ) VALUES (
            p_tenant_id, v_je_id, v_vat_jl_id, v_doc.vat_period_id, v_dl.vat_rule_id,
            v_dl.pcn874_tx_type, v_in_cat, v_cp_id,
            v_doc.doc_date, COALESCE(v_doc.tax_point_date, v_doc.doc_date),
            v_doc.supplier_doc_no,
            v_eff_net,
            CASE WHEN v_doc.doc_type = '710' THEN -v_dl.line_vat_agorot ELSE v_dl.line_vat_agorot END,
            CASE WHEN v_doc.doc_type = '710' THEN -v_ded_vat ELSE v_ded_vat END,
            CASE WHEN v_doc.doc_type = '710' THEN -v_nonded_vat ELSE v_nonded_vat END,
            v_dl.vat_rate_bps_snapshot, v_ded_num, v_ded_den,
            v_doc.supplier_allocation_number_full, v_doc.customs_declaration_no
          );
        END IF;
      END IF;
    END LOOP;
  END IF;

  v_entry_no := ledger._post_entry_internal(
    p_tenant_id, v_je_id, p_actor_user_id, p_api_key_id, NULL, true, NULL
  );

  -- REG-12: Enforce statutory effective_wht_rate & atomically write withholding_tax_ledger row for EVERY 410 supplier payment!
  -- Guarantees GL withholding, Form 102, Form 856, and Form 857 NEVER diverge and under-withholding cannot bypass!
  IF v_doc.doc_type = '410' THEN
    SELECT * INTO v_wht_req
      FROM ledger.effective_wht_rate(
        p_tenant_id, v_doc.supplier_id, v_doc.wht_section_no, v_doc.wht_deduction_code, v_doc.value_date
      );

    v_gross_410    := v_doc.total_inc_vat_agorot + v_doc.withholding_tax_agorot;
    IF COALESCE(v_doc.vat_amount_agorot, 0) >= v_gross_410 AND v_gross_410 > 0 THEN
      RAISE EXCEPTION 'WHT_410_INVALID_VAT_EXCEEDS_GROSS: 410 vat_amount_agorot (%) cannot be >= gross payment (%)',
        COALESCE(v_doc.vat_amount_agorot, 0), v_gross_410
        USING ERRCODE = '23514';
    END IF;
    v_net_410      := v_gross_410 - COALESCE(v_doc.vat_amount_agorot, 0);
    -- Israeli Income Tax Withholding Regs: WHT is calculated on GROSS payment INCLUDING VAT (v_gross_410)!
    v_required_wht := ROUND((v_gross_410::numeric * v_wht_req.required_rate_pct::numeric) / 100.0)::bigint;

    IF v_doc.withholding_tax_agorot < v_required_wht THEN
      IF p_wht_override_token_id IS NULL THEN
        RAISE EXCEPTION 'WHT_RATE_BELOW_REQUIRED: Supplier 410 withholding % agorot is below required % agorot (% pct of gross %, %) without OVERRIDE_WHT_RATE token',
          v_doc.withholding_tax_agorot, v_required_wht, v_wht_req.required_rate_pct, v_gross_410, v_wht_req.rate_reason
          USING ERRCODE = '23514';
      END IF;

      SELECT action_type, target_id, consumed_at, expires_at INTO v_wht_tok
        FROM ledger.approval_tokens
       WHERE tenant_id = p_tenant_id AND id = p_wht_override_token_id
       FOR UPDATE;

      IF NOT FOUND
         OR v_wht_tok.action_type <> 'OVERRIDE_WHT_RATE'
         OR v_wht_tok.target_id IS NULL
         OR v_wht_tok.target_id <> p_doc_id
         OR v_wht_tok.consumed_at IS NOT NULL
         OR v_wht_tok.expires_at <= now() THEN
        RAISE EXCEPTION 'INVALID_OVERRIDE_WHT_RATE_TOKEN: Approval token % is invalid, not bound to document %, expired, or consumed',
          p_wht_override_token_id, p_doc_id
          USING ERRCODE = '42501';
      END IF;

      v_use_wht_tok_id := p_wht_override_token_id;
      v_applied_wht_rate := LEAST(
        GREATEST(v_wht_req.required_rate_pct - 1, 0),
        CASE WHEN v_gross_410 > 0 THEN FLOOR((v_doc.withholding_tax_agorot::numeric * 100.0) / v_gross_410::numeric)::smallint ELSE 0::smallint END
      )::smallint;
    ELSE
      v_use_wht_tok_id := NULL;
      v_applied_wht_rate := GREATEST(
        v_wht_req.required_rate_pct,
        CASE WHEN v_gross_410 > 0 THEN LEAST(100, ROUND((v_doc.withholding_tax_agorot::numeric * 100.0) / v_gross_410::numeric)::smallint) ELSE 0::smallint END
      )::smallint;
    END IF;

    INSERT INTO ledger.withholding_tax_ledger (
      tenant_id, supplier_id, payment_date, deduction_type_code, system1000_section_no,
      net_payment_ex_vat_agorot, vat_paid_to_supplier_agorot, gross_payment_inc_vat_agorot,
      tax_withheld_agorot, withholding_rate_pct_applied, cert_id_snapshot,
      override_approval_token_id, journal_entry_id, source_payment_line_id, check_id, created_by
    ) VALUES (
      p_tenant_id, v_doc.supplier_id, v_doc.value_date, v_doc.wht_deduction_code, v_doc.wht_section_no,
      v_net_410, COALESCE(v_doc.vat_amount_agorot, 0), v_gross_410,
      v_doc.withholding_tax_agorot, v_applied_wht_rate, v_wht_req.cert_id,
      v_use_wht_tok_id, v_je_id, v_first_dp_id, v_first_chk_id, p_actor_user_id
    );
  END IF;

  RETURN v_entry_no;
END;
$function$;

-- 3. Updated _kernel_check_entry_vat_invariants (OQ-09)
CREATE OR REPLACE FUNCTION ledger._kernel_check_entry_vat_invariants(p_tenant_id uuid, p_je_id uuid, p_guard_internal boolean)
 RETURNS void
 LANGUAGE plpgsql
 STABLE
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_je   RECORD;
  v_fp   RECORD;
  v_rev  RECORD;
  v_doc  RECORD;
  v_f    RECORD;
BEGIN
  SELECT je.id, je.entry_mode, je.fiscal_period_id, je.reverses_entry_id
    INTO v_je
    FROM ledger.journal_entries je
   WHERE je.tenant_id = p_tenant_id AND je.id = p_je_id;
  IF NOT FOUND THEN
    RETURN;  -- the caller reports a missing entry
  END IF;

  SELECT fp.id, fp.period_code, fp.vat_report_period, fp.vat_status
    INTO v_fp
    FROM ledger.fiscal_periods fp
   WHERE fp.tenant_id = p_tenant_id AND fp.id = v_je.fiscal_period_id;

  -- BH-06: a storno never reverses a document's entry or an entry with VAT facts
  IF v_je.entry_mode = 'STORNO' AND v_je.reverses_entry_id IS NOT NULL THEN
    SELECT r.id, r.entry_no, r.entry_mode, r.source_doc_id, r.ref_1, r.ref_1_doc_type
      INTO v_rev
      FROM ledger.journal_entries r
     WHERE r.tenant_id = p_tenant_id AND r.id = v_je.reverses_entry_id;
    -- not found: the STORNO branch of the caller reports a missing or unposted target; the month checks below still run
    IF FOUND AND v_rev.source_doc_id IS NOT NULL THEN
      SELECT d.doc_type, d.doc_no, d.status INTO v_doc
        FROM ledger.documents d
       WHERE d.tenant_id = p_tenant_id AND d.id = v_rev.source_doc_id;
      -- the document's own posting entry (ledger._post_document_to_gl): a document entry mode, or any mode (GENERAL for
      -- the types without one) carrying the document's own reference ref_1 / ref_1_doc_type
      IF FOUND AND v_doc.status = 'FINALIZED'
         AND (v_rev.entry_mode IN ('SALES_INVOICE','SALES_CREDIT','RECEIPT','CASH_DISBURSEMENT','BANK_DEPOSIT',
                                   'SUPPLIER_INVOICE','SUPPLIER_CREDIT')
              OR (v_rev.ref_1_doc_type::text = v_doc.doc_type::text AND v_rev.ref_1 = v_doc.doc_no)) THEN
        RAISE EXCEPTION 'DOCUMENT_ENTRY_STORNO_FORBIDDEN: entry % posts FINALIZED document % %; correct the document with a credit document',
          v_rev.entry_no, v_doc.doc_type, v_doc.doc_no
          USING ERRCODE = '23514';
      END IF;
    END IF;
    -- OQ-09 (1004): allow storno of a manual entry with VAT facts when the storno carries reversing VAT facts
    IF EXISTS (SELECT 1 FROM ledger.journal_vat_facts f
                          WHERE f.tenant_id = p_tenant_id AND f.journal_entry_id = v_je.reverses_entry_id)
       AND NOT EXISTS (SELECT 1 FROM ledger.journal_vat_facts f2
                                WHERE f2.tenant_id = p_tenant_id AND f2.journal_entry_id = p_je_id) THEN
      RAISE EXCEPTION 'VAT_ENTRY_STORNO_FORBIDDEN: entry % carries VAT facts; a storno would move the VAT ledger without them',
        v_rev.entry_no
        USING ERRCODE = '23514';
    END IF;
  END IF;

  -- BH-05: no posting moves a VAT-role account inside the ledger period of a locked VAT month
  IF v_fp.vat_status = 'LOCKED'
     AND NOT (p_guard_internal AND v_je.entry_mode = 'VAT_SETTLEMENT')
     AND EXISTS (SELECT 1
                   FROM ledger.journal_lines jl
                   JOIN ledger.gl_accounts ga ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
                  WHERE jl.tenant_id = p_tenant_id AND jl.journal_entry_id = p_je_id
                    AND (ga.system_role = 'VAT_OUTPUT' OR ga.system_role LIKE 'VAT\_INPUT\_%')) THEN
    RAISE EXCEPTION 'VAT_PERIOD_LOCKED: ledger period % (VAT report %) is VAT-locked; the entry moves a VAT account in it',
      v_fp.period_code, v_fp.vat_report_period
      USING ERRCODE = '42501';
  END IF;

  -- BH-05: VAT facts and the VAT ledger of the entry belong to the same VAT month
  SELECT fpf.period_code, fpf.vat_report_period
    INTO v_f
    FROM ledger.journal_vat_facts f
    JOIN ledger.fiscal_periods fpf ON fpf.tenant_id = f.tenant_id AND fpf.id = f.vat_period_id
   WHERE f.tenant_id = p_tenant_id AND f.journal_entry_id = p_je_id
     AND (f.vat_total_agorot <> 0 OR f.vat_deductible_agorot <> 0)
     AND fpf.vat_report_period IS DISTINCT FROM v_fp.vat_report_period
   LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'VAT_PERIOD_LEDGER_MISMATCH: VAT fact in VAT report % but the entry posts in ledger period % (VAT report %); the VAT period and the posting date must be in the same VAT month',
      v_f.vat_report_period, v_fp.period_code, COALESCE(v_fp.vat_report_period::text, 'none')
      USING ERRCODE = '23514';
  END IF;
END;
$function$;

-- 4. Updated _reverse_journal_entry_internal (OQ-09: write reversing VAT facts for manual entries)
CREATE OR REPLACE FUNCTION ledger._reverse_journal_entry_internal(
  p_tenant_id        UUID,
  p_orig_je_id       UUID,
  p_fiscal_period_id UUID,
  p_posting_date     DATE,
  p_actor_user_id    UUID,
  p_api_key_id       UUID,
  p_guard_internal   BOOLEAN,
  p_cancelling_recon UUID
)
RETURNS TABLE (storno_je_id UUID, storno_entry_no BIGINT)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_orig       RECORD;
  v_fp         RECORD;
  v_storno_id  UUID := ledger.gen_uuid_v7();
  v_entry_no   BIGINT;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT * INTO v_orig
    FROM ledger.journal_entries
   WHERE tenant_id = p_tenant_id AND id = p_orig_je_id;

  IF NOT FOUND OR v_orig.status <> 'POSTED' THEN
    RAISE EXCEPTION 'Original journal_entry % not found or not POSTED', p_orig_je_id
      USING ERRCODE = '23514';
  END IF;

  SELECT fiscal_year_id INTO v_fp
    FROM ledger.fiscal_periods
   WHERE tenant_id = p_tenant_id AND id = p_fiscal_period_id;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Target fiscal_period % not found', p_fiscal_period_id
      USING ERRCODE = 'P0002';
  END IF;

  INSERT INTO ledger.journal_entries (
    id, tenant_id, fiscal_year_id, fiscal_period_id, branch_id,
    status, sign_mode, entry_mode, entry_type_label,
    posting_date, doc_date, value_date,
    ref_1, ref_1_doc_type, ref_2, ref_2_doc_type,
    description, reverses_entry_id,
    created_by, created_via_api_key_id
  ) VALUES (
    v_storno_id, p_tenant_id, v_fp.fiscal_year_id, p_fiscal_period_id, v_orig.branch_id,
    'DRAFT', 'NEGATIVE', 'STORNO', left('סטורנו ' || v_orig.entry_type_label, 15),
    p_posting_date, p_posting_date, p_posting_date,
    v_orig.ref_1, v_orig.ref_1_doc_type, v_orig.ref_2, v_orig.ref_2_doc_type,
    left('סטורנו פקודה ' || v_orig.entry_no::text, 50), p_orig_je_id,
    p_actor_user_id, p_api_key_id
  );

  INSERT INTO ledger.journal_lines (
    tenant_id, journal_entry_id, line_no, account_id, counter_account_id,
    side, base_amount_agorot, fx_currency_code, fx_amount_minor, fx_rate_micros,
    quantity_scaled, line_value_date, line_ref_1, line_ref_2, line_memo
  )
  SELECT
    p_tenant_id, v_storno_id, jl.line_no, jl.account_id, jl.counter_account_id,
    jl.side, -jl.base_amount_agorot, jl.fx_currency_code,
    CASE WHEN jl.fx_amount_minor IS NULL THEN NULL ELSE -jl.fx_amount_minor END,
    jl.fx_rate_micros, -jl.quantity_scaled,
    jl.line_value_date, jl.line_ref_1, jl.line_ref_2, jl.line_memo
    FROM ledger.journal_lines jl
   WHERE jl.tenant_id = p_tenant_id AND jl.journal_entry_id = p_orig_je_id
   ORDER BY jl.line_no;

  -- OQ-09 (1004): for manual entries (source_doc_id IS NULL), write negated reversing VAT facts
  -- in the storno's target VAT period so GL and PCN874 remain in exact balance.
  IF v_orig.source_doc_id IS NULL THEN
    INSERT INTO ledger.journal_vat_facts (
      tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
      pcn874_tx_type, input_category, counterparty_vat_id, doc_date, tax_point_date,
      ref_group, doc_ref, doc_count,
      base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
      rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot,
      allocation_number, customs_declaration_no, storno_reason
    )
    SELECT
      p_tenant_id, v_storno_id, st_jl.id, p_fiscal_period_id, f.vat_rule_id,
      f.pcn874_tx_type, f.input_category, f.counterparty_vat_id, p_posting_date, p_posting_date,
      f.ref_group, f.doc_ref, f.doc_count,
      -f.base_agorot, -f.vat_total_agorot, -f.vat_deductible_agorot, -f.vat_non_deductible_agorot,
      f.rate_bps_snapshot, f.deductible_num_snapshot, f.deductible_den_snapshot,
      f.allocation_number, f.customs_declaration_no, 'CORRECTION'
      FROM ledger.journal_vat_facts f
      LEFT JOIN ledger.journal_lines orig_jl
             ON orig_jl.tenant_id = f.tenant_id AND orig_jl.id = f.vat_line_id
      LEFT JOIN ledger.journal_lines st_jl
             ON st_jl.tenant_id = p_tenant_id AND st_jl.journal_entry_id = v_storno_id AND st_jl.line_no = orig_jl.line_no
     WHERE f.tenant_id = p_tenant_id AND f.journal_entry_id = p_orig_je_id;
  END IF;

  v_entry_no := ledger._post_entry_internal(
    p_tenant_id, v_storno_id, p_actor_user_id, p_api_key_id, NULL,
    p_guard_internal, p_cancelling_recon
  );

  RETURN QUERY SELECT v_storno_id, v_entry_no;
END;
$$;
