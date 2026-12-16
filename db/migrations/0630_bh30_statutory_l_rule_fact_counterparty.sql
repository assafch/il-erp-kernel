-- ============================================================================
-- 0630 — BH-30: no PCN874 S/I/T/P fact with a zero counterparty id; a statutory L rule for new documents.
--
-- Defect (round 2, FORWARD finding 2):
--   1. A 320 to a customer with no VAT id under IL_STATUTORY_OUT_STD was finalized; its VAT fact was type S with
--      counterparty 000000000, and PCN874 wrote an S record with a zero id.
--   2. A 700 of an UNREGISTERED supplier (0470; rate snapshot 0, VAT 0) got a T fact with a zero id, and PCN874 wrote a
--      T record for it.
--   3. A tenant had only S and T statutory rules for new documents: no L rule, so a sale to a private customer had no
--      correct rule.
-- Rule: research/03-gov-specs/02-pcn874-vat-spec.md §3.2 field 2 (S and I carry the customer's VAT id, T and P the
-- supplier's; 000000000 only in L and K), §4.1 (a private or unidentified customer is reported as L), §4.2 (T is an
-- invoice of an Israeli registered dealer), §6.2 errors 201/202/204; 0470 comment 3 (an UNREGISTERED supplier never
-- claims input VAT).
--
-- Fix:
--   (1) A statutory L rule IL_STATUTORY_OUT_L (OUTPUT, PCN874 type L) with the effective dates and rates of
--       IL_STATUTORY_OUT_STD: 17% 2015-10-01..2024-12-31 and 18% from 2025-01-01. New tenants get it from the seed
--       trigger (ledger.tg_tenants_seed_statutory_vat_rules, now 6 rows); every existing tenant gets a copy of its own
--       IL_STATUTORY_OUT_STD rows (same dates and rates), unless it already has the code.
--   (2) ledger._post_document_to_gl (the writer of VAT facts for live documents) refuses, with
--       VAT_FACT_COUNTERPARTY_ID_REQUIRED (23514), a fact of type S, I, T or P when the party has no valid 9-digit VAT id
--       (vat_union_id, else vat_id; not 000000000; check digit). The client uses the L rule for such a customer.
--       L and K facts carry 000000000 (before: the customer's or supplier's id when it had one).
--   (3) ledger._post_document_to_gl writes no input VAT fact for a zero-VAT line of an UNREGISTERED supplier. (The
--       PCN874 generator leaves out such a fact written before this migration: src/ring1/pcn874.ts.)
-- Unchanged: the history import path (ledger.import_journal_entry, ledger.import_document) and its facts; history T
-- facts with a zero id stay (owner question OQ-04). M, C, Y, R and H facts, the GL lines, the reverse-charge branch and
-- every other branch of the function are unchanged.
--
-- ledger._post_document_to_gl and ledger.tg_tenants_seed_statutory_vat_rules are replaced from pg_get_functiondef on a
-- DB migrated to 0613; only the lines above change. Owner il_erp_guard, ACL, SECURITY DEFINER and search_path stay.
-- New: ledger._vat_fact_party_id_ok(text) (owner il_erp_guard, no grant: called by the guard-owned writer only).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- (2) helper ------------------------------------------------------------------------------------------------------
CREATE FUNCTION ledger._vat_fact_party_id_ok(p_id text)
 RETURNS boolean
 LANGUAGE sql
 IMMUTABLE
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
  SELECT p_id IS NOT NULL AND p_id ~ '^[0-9]{9}$' AND p_id <> '000000000' AND ledger.is_valid_il_id(p_id)
$function$;
ALTER FUNCTION ledger._vat_fact_party_id_ok(text) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._vat_fact_party_id_ok(text) FROM PUBLIC;
COMMENT ON FUNCTION ledger._vat_fact_party_id_ok(text) IS
  'BH-30: true when the id is a valid 9-digit Israeli VAT id (not 000000000, check digit). A PCN874 S, I, T or P fact needs it.';

-- (1) statutory L rule: seed trigger for new tenants --------------------------------------------------------------
CREATE OR REPLACE FUNCTION ledger.tg_tenants_seed_statutory_vat_rules()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
BEGIN
  INSERT INTO ledger.vat_rules (
    tenant_id, rule_code, description, direction, effective_from, effective_to,
    statutory_rate_bps, deductible_num, deductible_den, report_in_pcn874, pcn874_tx_type, default_input_category
  ) VALUES
    (NEW.id, 'IL_STATUTORY_OUT_STD', 'מע"מ עסקאות סטטוטורי היסטורי 17% (2015-2024)', 'OUTPUT', '2015-10-01', '2024-12-31', 1700, 1, 1, true, 'S', NULL),
    (NEW.id, 'IL_STATUTORY_OUT_STD', 'מע"מ עסקאות סטטוטורי 18% (2025+)',              'OUTPUT', '2025-01-01', NULL,         1800, 1, 1, true, 'S', NULL),
    (NEW.id, 'IL_STATUTORY_OUT_L',   'מע"מ עסקאות ללקוח ללא מספר עוסק (L) היסטורי 17% (2015-2024)', 'OUTPUT', '2015-10-01', '2024-12-31', 1700, 1, 1, true, 'L', NULL),
    (NEW.id, 'IL_STATUTORY_OUT_L',   'מע"מ עסקאות ללקוח ללא מספר עוסק (L) 18% (2025+)',              'OUTPUT', '2025-01-01', NULL,         1800, 1, 1, true, 'L', NULL),
    (NEW.id, 'IL_STATUTORY_IN_STD',  'מע"מ תשומות סטטוטורי היסטורי 17% (2015-2024)', 'INPUT',  '2015-10-01', '2024-12-31', 1700, 1, 1, true, 'T', 'OTHER'),
    (NEW.id, 'IL_STATUTORY_IN_STD',  'מע"מ תשומות סטטוטורי 18% (2025+)',              'INPUT',  '2025-01-01', NULL,         1800, 1, 1, true, 'T', 'OTHER');
  RETURN NEW;
END;
$function$;
ALTER FUNCTION ledger.tg_tenants_seed_statutory_vat_rules() OWNER TO il_erp_guard;

-- (1) statutory L rule: existing tenants (a copy of the tenant's own S rule rows; idempotent) ------------------------
INSERT INTO ledger.vat_rules (
  tenant_id, rule_code, description, direction, effective_from, effective_to,
  statutory_rate_bps, deductible_num, deductible_den, report_in_pcn874, pcn874_tx_type, default_input_category
)
SELECT s.tenant_id, 'IL_STATUTORY_OUT_L',
       CASE WHEN s.effective_to IS NULL
            THEN 'מע"מ עסקאות ללקוח ללא מספר עוסק (L) ' || (s.statutory_rate_bps / 100)::text || '% (' || extract(year FROM s.effective_from)::text || '+)'
            ELSE 'מע"מ עסקאות ללקוח ללא מספר עוסק (L) היסטורי ' || (s.statutory_rate_bps / 100)::text || '% ('
                 || extract(year FROM s.effective_from)::text || '-' || extract(year FROM s.effective_to)::text || ')' END,
       'OUTPUT', s.effective_from, s.effective_to, s.statutory_rate_bps, 1, 1, true, 'L', NULL
  FROM ledger.vat_rules s
 WHERE s.rule_code = 'IL_STATUTORY_OUT_STD'
   AND NOT EXISTS (SELECT 1 FROM ledger.vat_rules x WHERE x.tenant_id = s.tenant_id AND x.rule_code = 'IL_STATUTORY_OUT_L')
 ORDER BY s.tenant_id, s.effective_from;

-- (2) + (3) the writer of VAT facts for live documents -------------------------------------------------------------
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
    v_line_no := v_line_no + 1;
    INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
    VALUES (
      p_tenant_id, v_je_id, v_line_no, v_sup.gl_account_id,
      CASE WHEN v_doc.doc_type = '710' THEN 'DEBIT' ELSE 'CREDIT' END,
      CASE WHEN v_doc.is_reverse_charge THEN ABS(v_doc.amount_after_discount_agorot) ELSE ABS(v_doc.total_inc_vat_agorot) END
    );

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

      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (
        tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, source_doc_line_id
      ) VALUES (
        p_tenant_id, v_je_id, v_line_no, v_target_acct,
        CASE WHEN v_doc.doc_type = '710' THEN 'CREDIT' ELSE 'DEBIT' END,
        ABS(v_dl.line_total_ex_vat_agorot + v_nonded_vat), v_dl.id
      ) RETURNING id INTO v_jl_id;

      INSERT INTO ledger.journal_line_dimensions (tenant_id, journal_line_id, dimension_id, dimension_value_id)
      SELECT p_tenant_id, v_jl_id, dld.dimension_id, dld.dimension_value_id
        FROM ledger.document_line_dimensions dld
       WHERE dld.tenant_id = p_tenant_id AND dld.document_line_id = v_dl.id;

      IF v_doc.is_reverse_charge AND v_doc.doc_type = '700' AND v_dl.line_vat_agorot > 0 THEN
        v_line_no := v_line_no + 1;
        INSERT INTO ledger.journal_lines (
          tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, source_doc_line_id
        ) VALUES (p_tenant_id, v_je_id, v_line_no, v_vat_out_acct, 'CREDIT', v_dl.line_vat_agorot, v_dl.id)
        RETURNING id INTO v_vat_jl_id;

        INSERT INTO ledger.journal_vat_facts (
          tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
          pcn874_tx_type, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
          base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
          rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot, allocation_number
        )
        SELECT p_tenant_id, v_je_id, v_vat_jl_id, v_doc.vat_period_id, vr_m.id,
               'M', COALESCE(v_sup.vat_id, '000000000'), v_doc.doc_date, COALESCE(v_doc.tax_point_date, v_doc.doc_date),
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

        IF v_ded_vat > 0 THEN
          v_line_no := v_line_no + 1;
          INSERT INTO ledger.journal_lines (
            tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, source_doc_line_id
          ) VALUES (
            p_tenant_id, v_je_id, v_line_no,
            CASE WHEN v_in_cat = 'EQUIPMENT' THEN v_vat_in_eqp ELSE v_vat_in_oth END,
            'DEBIT', v_ded_vat, v_dl.id
          ) RETURNING id INTO v_vat_jl_id;

          INSERT INTO ledger.journal_vat_facts (
            tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
            pcn874_tx_type, input_category, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
            base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
            rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot,
            allocation_number, pair_fact_id
          )
          SELECT p_tenant_id, v_je_id, v_vat_jl_id, v_doc.vat_period_id, vr_c.id,
                 'C', v_in_cat, COALESCE(v_sup.vat_id, '000000000'), v_doc.doc_date, COALESCE(v_doc.tax_point_date, v_doc.doc_date),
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
            CASE WHEN v_doc.doc_type = '710' THEN 'CREDIT' ELSE 'DEBIT' END,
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
ALTER FUNCTION ledger._post_document_to_gl(uuid, uuid, uuid, uuid, character varying, boolean, uuid) OWNER TO il_erp_guard;
