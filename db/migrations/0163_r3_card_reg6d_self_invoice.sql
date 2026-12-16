-- ============================================================================
-- 0163  Ring 3 — reg. 6d self invoice for foreign digital services paid by card (torture #14)
-- ----------------------------------------------------------------------------
-- A card line flagged needs_reg6d_self_invoice (foreign SaaS / advertising,
-- 0 input VAT on the card) must be covered by a SELF_INVOICE: an output M fact
-- and an input C fact on one POSTED journal entry (the Ring 1/2 self-invoice
-- recipe: a reverse-charge 700, or an entry with M + C facts).
--
--   card_reg6d_self_invoices      one row per card line <-> self-invoice entry
--                                 (written only by the function below)
--   link_card_reg6d_self_invoice  checks the card line (corporate card, BOOKED,
--                                 OUTFLOW, flagged) and the entry (POSTED, M and C
--                                 facts, each base = the card line's base, C
--                                 deductible <= M VAT, facts in the card line's
--                                 VAT period); one link per line and per entry
--   close_vat_period_with_settlement (0023, replaced): refuses the VAT
--                                 settlement while a flagged card line dated in
--                                 the report period has no link. Body copied from
--                                 pg_get_functiondef on a DB migrated 0001-0114;
--                                 only the R3_REG6D_SELF_INVOICE_MISSING block is new.
-- The card cycle close (close_card_cycle) is unchanged: the self invoice is a
-- VAT document, the cycle close is a cash event.
-- ============================================================================

SET LOCAL ROLE il_erp_owner;

CREATE TABLE ledger.card_reg6d_self_invoices (
  id                UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id         UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  bank_feed_tx_id   UUID         NOT NULL,
  journal_entry_id  UUID         NOT NULL,
  linked_by         UUID         NOT NULL,
  linked_at         TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, bank_feed_tx_id),
  UNIQUE (tenant_id, journal_entry_id),
  FOREIGN KEY (tenant_id, bank_feed_tx_id)  REFERENCES ledger.bank_feed_transactions(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, journal_entry_id) REFERENCES ledger.journal_entries(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, linked_by)        REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);

ALTER TABLE ledger.card_reg6d_self_invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.card_reg6d_self_invoices FORCE ROW LEVEL SECURITY;
CREATE POLICY p_tenant_iso ON ledger.card_reg6d_self_invoices FOR ALL
  USING      (tenant_id = ledger.current_tenant_id())
  WITH CHECK (tenant_id = ledger.current_tenant_id());
CREATE TRIGGER trg_card_reg6d_self_invoices_no_TRUNCATE BEFORE TRUNCATE ON ledger.card_reg6d_self_invoices
  FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate();
ALTER TABLE ledger.card_reg6d_self_invoices ENABLE ALWAYS TRIGGER trg_card_reg6d_self_invoices_no_truncate;
REVOKE ALL ON ledger.card_reg6d_self_invoices FROM PUBLIC;
GRANT SELECT, INSERT ON ledger.card_reg6d_self_invoices TO il_erp_guard;
GRANT SELECT ON ledger.card_reg6d_self_invoices TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue,
  il_erp_tier3_post, il_erp_cpa_auditor, il_erp_treasury_worker;

RESET ROLE;

CREATE FUNCTION ledger.link_card_reg6d_self_invoice(p_tenant_id UUID, p_bank_feed_tx_id UUID, p_journal_entry_id UUID)
RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_actor UUID;
  v_tx    ledger.bank_feed_transactions%ROWTYPE;
  v_je    ledger.journal_entries%ROWTYPE;
  v_fp    UUID;
  v_m     RECORD;
  v_c     RECORD;
  v_id    UUID;
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_tx FROM ledger.bank_feed_transactions WHERE tenant_id = p_tenant_id AND id = p_bank_feed_tx_id FOR SHARE;   -- 35
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R3_REG6D_LINE_NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;
  IF v_tx.corporate_card_id IS NULL OR NOT v_tx.needs_reg6d_self_invoice OR v_tx.tx_status <> 'BOOKED' OR v_tx.quarantined
     OR v_tx.direction <> 'OUTFLOW' THEN
    RAISE EXCEPTION 'R3_REG6D_NOT_APPLICABLE: only a BOOKED, unquarantined corporate-card purchase flagged needs_reg6d_self_invoice takes a reg. 6d self invoice'
      USING ERRCODE = '22023';
  END IF;
  SELECT * INTO v_je FROM ledger.journal_entries WHERE tenant_id = p_tenant_id AND id = p_journal_entry_id FOR SHARE;          -- 51
  IF NOT FOUND OR v_je.status <> 'POSTED' THEN
    RAISE EXCEPTION 'R3_REG6D_ENTRY_NOT_POSTED: the self invoice entry must be POSTED' USING ERRCODE = '55000';
  END IF;
  SELECT fp.id INTO v_fp FROM ledger.fiscal_periods fp
   WHERE fp.tenant_id = p_tenant_id AND v_tx.tx_date BETWEEN fp.start_date AND fp.end_date
   ORDER BY fp.period_seq LIMIT 1;
  SELECT count(*) AS n, COALESCE(sum(base_agorot), 0) AS base, COALESCE(sum(vat_total_agorot), 0) AS vat,
         count(*) FILTER (WHERE vat_period_id IS DISTINCT FROM v_fp) AS off_period
    INTO v_m FROM ledger.journal_vat_facts
   WHERE tenant_id = p_tenant_id AND journal_entry_id = p_journal_entry_id AND pcn874_tx_type = 'M' AND storno_reason IS NULL;
  SELECT count(*) AS n, COALESCE(sum(base_agorot), 0) AS base, COALESCE(sum(vat_deductible_agorot), 0) AS vat,
         count(*) FILTER (WHERE vat_period_id IS DISTINCT FROM v_fp) AS off_period
    INTO v_c FROM ledger.journal_vat_facts
   WHERE tenant_id = p_tenant_id AND journal_entry_id = p_journal_entry_id AND pcn874_tx_type = 'C' AND storno_reason IS NULL;
  IF v_m.n = 0 OR v_c.n = 0 OR v_m.vat <= 0 THEN
    RAISE EXCEPTION 'R3_REG6D_SELF_INVOICE_MISMATCH: the entry carries % M and % C fact(s); a self invoice needs both with VAT', v_m.n, v_c.n
      USING ERRCODE = '23514';
  END IF;
  IF v_m.base <> v_tx.base_agorot OR v_c.base <> v_tx.base_agorot OR v_c.vat > v_m.vat THEN
    RAISE EXCEPTION 'R3_REG6D_SELF_INVOICE_MISMATCH: card line base %, M base % VAT %, C base % deductible %',
      v_tx.base_agorot, v_m.base, v_m.vat, v_c.base, v_c.vat USING ERRCODE = '23514';
  END IF;
  IF v_fp IS NULL OR v_m.off_period > 0 OR v_c.off_period > 0 THEN
    RAISE EXCEPTION 'R3_REG6D_PERIOD_MISMATCH: the M and C facts must sit in the VAT period of the card line (%)', v_tx.tx_date
      USING ERRCODE = '23514';
  END IF;
  INSERT INTO ledger.card_reg6d_self_invoices (tenant_id, bank_feed_tx_id, journal_entry_id, linked_by)
  VALUES (p_tenant_id, p_bank_feed_tx_id, p_journal_entry_id, v_actor)
  RETURNING id INTO v_id;
  RETURN v_id;
END;
$$;

ALTER FUNCTION ledger.link_card_reg6d_self_invoice(UUID, UUID, UUID) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.link_card_reg6d_self_invoice(UUID, UUID, UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.link_card_reg6d_self_invoice(UUID, UUID, UUID) TO il_erp_tier3_post, il_erp_guard;

-- 0023's settlement, replaced (signature, owner and grants unchanged)
CREATE OR REPLACE FUNCTION ledger.close_vat_period_with_settlement(p_tenant_id uuid, p_report_code character)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $fn$
DECLARE
  v_actor   UUID;
  v_fps     UUID[];
  v_last    ledger.fiscal_periods%ROWTYPE;
  v_clear   UUID;
  v_round   UUID;
  v_net     BIGINT;
  v_due     BIGINT;
  v_count   INTEGER;
  v_stray   INTEGER;
  v_lines   JSONB;
  v_accts   UUID[];
  v_je      UUID;
  v_id      UUID := ledger.gen_uuid_v7();
BEGIN
  PERFORM ledger.r3_require_tenant(p_tenant_id);
  v_actor := ledger._r3_actor(p_tenant_id);
  v_fps := ledger._r3_report_periods(p_tenant_id, p_report_code);
  SELECT * INTO v_last FROM ledger.fiscal_periods WHERE tenant_id = p_tenant_id AND id = v_fps[array_length(v_fps, 1)];
  v_clear := ledger._r3_role_account(p_tenant_id, 'VAT_CLEARING');
  v_round := ledger._r3_role_account(p_tenant_id, 'VAT_ROUNDING');

  -- 0163 (#14): a foreign digital service paid by corporate card (needs_reg6d_self_invoice) is settled only after
  -- its reg. 6d SELF_INVOICE (M output + C input facts) is linked through link_card_reg6d_self_invoice()
  SELECT count(*) INTO v_stray
    FROM ledger.bank_feed_transactions t
   WHERE t.tenant_id = p_tenant_id AND t.needs_reg6d_self_invoice AND t.tx_status = 'BOOKED' AND NOT t.quarantined
     AND t.overlap_status IN ('UNIQUE_OK','CONFIRMED_DISTINCT')
     AND t.tx_date BETWEEN (SELECT min(fp.start_date) FROM ledger.fiscal_periods fp WHERE fp.tenant_id = p_tenant_id AND fp.id = ANY (v_fps))
                       AND v_last.end_date
     AND NOT EXISTS (SELECT 1 FROM ledger.card_reg6d_self_invoices s WHERE s.tenant_id = t.tenant_id AND s.bank_feed_tx_id = t.id);
  IF v_stray > 0 THEN
    RAISE EXCEPTION 'R3_REG6D_SELF_INVOICE_MISSING: % card line(s) in report % need a reg. 6d self invoice (M + C) before VAT is settled',
      v_stray, p_report_code USING ERRCODE = '23514';
  END IF;

  -- signed payable per fact: OUTPUT facts owe their VAT, INPUT facts recover their deductible part.
  -- PCN874 carries whole shekels per record, so each fact is rounded on its own (half up, sign kept)
  -- and the sum of those differences goes to VAT_ROUNDING (bounded by 50 agorot x fact count).
  SELECT count(*)::int,
         COALESCE(sum(CASE WHEN jvf.pcn874_tx_type IN ('S','L','M','Y','I') THEN jvf.vat_total_agorot ELSE -jvf.vat_deductible_agorot END), 0),
         COALESCE(sum(CASE WHEN jvf.pcn874_tx_type IN ('S','L','M','Y','I') THEN ledger.round_half_up_div(jvf.vat_total_agorot, 100)
                           ELSE -ledger.round_half_up_div(jvf.vat_deductible_agorot, 100) END), 0) * 100
    INTO v_count, v_net, v_due
    FROM ledger.journal_vat_facts jvf
    JOIN ledger.journal_entries je ON je.tenant_id = jvf.tenant_id AND je.id = jvf.journal_entry_id AND je.status = 'POSTED'
   WHERE jvf.tenant_id = p_tenant_id AND jvf.vat_period_id = ANY (v_fps);
  IF EXISTS (SELECT 1 FROM ledger.journal_vat_facts jvf
               JOIN ledger.journal_entries je ON je.tenant_id = jvf.tenant_id AND je.id = jvf.journal_entry_id AND je.status = 'POSTED'
              WHERE jvf.tenant_id = p_tenant_id AND jvf.vat_period_id = ANY (v_fps)
                AND jvf.vat_line_id IS NULL AND (jvf.vat_total_agorot <> 0)) THEN
    RAISE EXCEPTION 'R3_VAT_FACT_NO_LINE: a VAT fact with tax has no GL line' USING ERRCODE = '23514';
  END IF;
  -- each VAT line equals the facts written on it (a hand-made or edited fact cannot move the payable) ...
  SELECT count(*) INTO v_stray
    FROM (SELECT jl.id,
                 max(CASE jl.side WHEN 'DEBIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END) AS line_dr,
                 sum(CASE WHEN jvf.pcn874_tx_type IN ('S','L','M','Y','I') THEN -jvf.vat_total_agorot ELSE jvf.vat_deductible_agorot END) AS fact_dr
            FROM ledger.journal_vat_facts jvf
            JOIN ledger.journal_entries je ON je.tenant_id = jvf.tenant_id AND je.id = jvf.journal_entry_id AND je.status = 'POSTED'
            JOIN ledger.journal_lines jl ON jl.tenant_id = jvf.tenant_id AND jl.id = jvf.vat_line_id
           WHERE jvf.tenant_id = p_tenant_id AND jvf.vat_period_id = ANY (v_fps)
           GROUP BY jl.id) x
   WHERE x.line_dr <> x.fact_dr;
  IF v_stray > 0 THEN
    RAISE EXCEPTION 'R3_VAT_GL_FACTS_MISMATCH: % VAT line(s) in report % differ from their journal_vat_facts', v_stray, p_report_code
      USING ERRCODE = '23514';
  END IF;
  -- ... and no VAT-account line in these periods lacks facts (manual VAT postings); only this kernel's own
  -- earlier settlements (the JE a statutory_tax_payments row records) are exempt
  SELECT count(*) INTO v_stray
    FROM ledger.journal_lines jl
    JOIN ledger.journal_entries je ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id AND je.status = 'POSTED'
    JOIN ledger.gl_accounts ga ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
   WHERE jl.tenant_id = p_tenant_id AND je.fiscal_period_id = ANY (v_fps)
     AND ga.system_role IN ('VAT_OUTPUT','VAT_INPUT_OTHER','VAT_INPUT_EQUIPMENT','VAT_INPUT_IMPORT_OTHER','VAT_INPUT_IMPORT_EQUIPMENT')
     AND NOT EXISTS (SELECT 1 FROM ledger.journal_vat_facts jvf WHERE jvf.tenant_id = jl.tenant_id AND jvf.vat_line_id = jl.id)
     AND NOT EXISTS (SELECT 1 FROM ledger.statutory_tax_payments sp
                      WHERE sp.tenant_id = je.tenant_id AND sp.tax_kind = 'VAT_PERIODIC' AND sp.accrual_je_id = je.id);
  IF v_stray > 0 THEN
    RAISE EXCEPTION 'R3_VAT_GL_FACTS_MISMATCH: % VAT-account line(s) in report % carry no journal_vat_facts', v_stray, p_report_code
      USING ERRCODE = '23514';
  END IF;

  -- closing lines: each VAT account back to zero, payable (or refund) to VAT_CLEARING, rounding to VAT_ROUNDING
  SELECT COALESCE(jsonb_agg(jsonb_build_object('account_id', a.account_id, 'side', 'CREDIT', 'amount', a.dr) ORDER BY a.account_id), '[]'::jsonb),
         COALESCE(array_agg(a.account_id), '{}')
    INTO v_lines, v_accts
    FROM (SELECT jl.account_id,
                 sum(CASE WHEN jvf.pcn874_tx_type IN ('S','L','M','Y','I') THEN -jvf.vat_total_agorot ELSE jvf.vat_deductible_agorot END) AS dr
            FROM ledger.journal_vat_facts jvf
            JOIN ledger.journal_entries je ON je.tenant_id = jvf.tenant_id AND je.id = jvf.journal_entry_id AND je.status = 'POSTED'
            JOIN ledger.journal_lines jl ON jl.tenant_id = jvf.tenant_id AND jl.id = jvf.vat_line_id
           WHERE jvf.tenant_id = p_tenant_id AND jvf.vat_period_id = ANY (v_fps)
           GROUP BY jl.account_id) a;
  v_lines := v_lines
    || jsonb_build_array(jsonb_build_object('account_id', v_clear, 'side', 'CREDIT', 'amount', v_due, 'memo', 'VAT ' || p_report_code))
    || jsonb_build_array(jsonb_build_object('account_id', v_round, 'side', 'DEBIT', 'amount', v_due - v_net, 'memo', 'VAT rounding'));

  PERFORM ledger._r3_prelock(p_tenant_id, v_actor, ARRAY[v_last.end_date], v_accts || v_clear || v_round);
  PERFORM 1 FROM ledger.statutory_tax_payments                                                      -- 36
   WHERE tenant_id = p_tenant_id AND tax_kind = 'VAT_PERIODIC' AND report_period_code = p_report_code FOR UPDATE;
  IF FOUND THEN
    RAISE EXCEPTION 'R3_STATUTORY_EXISTS: VAT for % is already settled', p_report_code USING ERRCODE = '23505';
  END IF;
  IF EXISTS (SELECT 1 FROM jsonb_array_elements(v_lines) e WHERE (e->>'amount')::bigint <> 0) THEN
    v_je := ledger._r3_post_je(p_tenant_id, v_actor, 'VAT_SETTLEMENT', v_last.end_date, 'VAT settlement ' || p_report_code,
      'TREASURY:VAT', 'VAT:' || p_report_code, v_lines, NULL);
  END IF;
  INSERT INTO ledger.statutory_tax_payments (id, tenant_id, tax_kind, report_period_code, fiscal_period_id, due_day_rule, due_date,
    vat_fact_count, vat_rounding_diff_agorot, amount_due_agorot, accrual_je_id, status, created_by)
  VALUES (v_id, p_tenant_id, 'VAT_PERIODIC', p_report_code, v_last.id, 23, ledger._r3_tax_due_date(p_tenant_id, p_report_code, 23::smallint),
    v_count, v_due - v_net, v_due, v_je, 'ACCRUED', v_actor);
  RETURN v_id;
END;
$fn$;
