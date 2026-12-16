-- 0332  Layer 6 phase 2, lane S4: permission guards on Ring 4 pack C (fixed assets, depreciation, Form 1342).
--
-- Each body below is pg_get_functiondef() from a fresh full migrate of main (through 0299), with ONE change: the
-- first statement is ledger.l6_guard(...) (READ / WRITE) or ledger.l6_guard_irreversible(...) (posting, approval,
-- payment, reconciliation, reversal, statutory filing). CREATE OR REPLACE keeps owner, ACL, SECURITY DEFINER,
-- volatility and search_path. Codes: 0330. Classification table: tests/layer6-s4/SWEEP.md.
--
--   read_form_1342_fixed_assets          READ         assets.read
--   preview_depreciation_run             WRITE        assets.manage
--   activate_fixed_asset                 IRREVERSIBLE assets.post / ACTIVATE_FIXED_ASSET
--   dispose_fixed_asset                  IRREVERSIBLE assets.post / DISPOSE_FIXED_ASSET
--   post_depreciation_run                IRREVERSIBLE assets.post / POST_DEPRECIATION_RUN
--   reverse_depreciation_run             IRREVERSIBLE assets.post / REVERSE_DEPRECIATION_RUN

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE OR REPLACE FUNCTION ledger.read_form_1342_fixed_assets(p_tenant_id uuid, p_tax_year integer)
 RETURNS TABLE(category_he text, statutory_rate_code text, asset_no text, asset_name text, acquisition_date date, original_cost_agorot bigint, additions_in_year_agorot bigint, disposals_original_cost_agorot bigint, annual_rate_bps integer, opening_accum_depr_agorot bigint, current_year_depr_agorot bigint, disposal_accum_depr_removed_agorot bigint, closing_accum_depr_agorot bigint, closing_nbv_agorot bigint, disposal_proceeds_agorot bigint, capital_gain_loss_agorot bigint)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_jan1 DATE := make_date(p_tax_year, 1, 1);
  v_dec31 DATE := make_date(p_tax_year, 12, 31);
BEGIN
  PERFORM ledger.l6_guard('assets.read');  -- L6 phase 2 (S4)
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FIXED_ASSETS');
  RETURN QUERY
  WITH booked AS (   -- only POSTED, non-reversed periodic lines + non-reversed disposal partials
    SELECT l.fixed_asset_id, l.period_to, l.depreciation_agorot
      FROM ledger.depreciation_lines l
      LEFT JOIN ledger.depreciation_runs r ON r.tenant_id = l.tenant_id AND r.id = l.depreciation_run_id
     WHERE l.tenant_id = p_tenant_id AND l.reversed_at IS NULL AND (l.line_kind = 'DISPOSAL_PARTIAL' OR r.status = 'POSTED')),
  a AS (
    SELECT fa.*, rt.category_he::text AS cat_he, c.statutory_rate_code::text AS rcode,
           fa.opening_accumulated_depreciation_agorot
             + COALESCE((SELECT sum(b.depreciation_agorot) FROM booked b WHERE b.fixed_asset_id = fa.id AND b.period_to < v_jan1), 0) AS op_acc,
           COALESCE((SELECT sum(b.depreciation_agorot) FROM booked b WHERE b.fixed_asset_id = fa.id
                       AND b.period_to BETWEEN v_jan1 AND v_dec31), 0) AS cur,
           (fa.disposal_date BETWEEN v_jan1 AND v_dec31) AS disp_in_y
      FROM ledger.fixed_assets fa
      JOIN ledger.asset_categories c ON c.tenant_id = fa.tenant_id AND c.id = fa.category_id
      JOIN ledger.il_statutory_depreciation_rates rt ON rt.rate_code = c.statutory_rate_code
     WHERE fa.tenant_id = p_tenant_id AND fa.status <> 'DRAFT' AND fa.in_service_date <= v_dec31
       AND (fa.disposal_date IS NULL OR fa.disposal_date >= v_jan1))
  SELECT a.cat_he, a.rcode, a.asset_no::text, a.asset_name::text, a.acquisition_date,
         a.total_depreciable_cost_agorot,
         CASE WHEN NOT a.is_opening_cutover AND a.acquisition_date BETWEEN v_jan1 AND v_dec31 THEN a.total_depreciable_cost_agorot ELSE 0 END::bigint,
         CASE WHEN a.disp_in_y THEN a.total_depreciable_cost_agorot ELSE 0 END::bigint,
         a.annual_rate_bps,
         a.op_acc::bigint, a.cur::bigint,
         CASE WHEN a.disp_in_y THEN a.op_acc + a.cur ELSE 0 END::bigint,
         CASE WHEN a.disp_in_y THEN 0 ELSE a.op_acc + a.cur END::bigint,
         CASE WHEN a.disp_in_y THEN 0 ELSE a.total_depreciable_cost_agorot - a.op_acc - a.cur END::bigint,
         CASE WHEN a.disp_in_y THEN a.disposal_proceeds_ex_vat_agorot ELSE NULL END::bigint,
         CASE WHEN a.disp_in_y THEN a.disposal_proceeds_ex_vat_agorot - (a.total_depreciable_cost_agorot - a.op_acc - a.cur) ELSE NULL END::bigint
    FROM a
   ORDER BY a.rcode, a.asset_no;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.preview_depreciation_run(p_tenant_id uuid, p_fiscal_period_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_fp    ledger.fiscal_periods%ROWTYPE;
  v_run   UUID := ledger.gen_uuid_v7();
  v_total BIGINT;
BEGIN
  PERFORM ledger.l6_guard('assets.manage');  -- L6 phase 2 (S4)
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FIXED_ASSETS');
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_fp FROM ledger.fiscal_periods WHERE tenant_id = p_tenant_id AND id = p_fiscal_period_id;
  IF NOT FOUND OR v_fp.period_kind <> 'REGULAR' THEN
    RAISE EXCEPTION 'R4C_RUN_PERIOD_NOT_REGULAR: depreciation runs over a REGULAR month' USING ERRCODE = '22023';
  END IF;
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_FIXED_ASSETS', ARRAY[v_fp.end_date], ARRAY[]::uuid[]);
  PERFORM 1 FROM ledger.fixed_assets WHERE tenant_id = p_tenant_id AND status = 'ACTIVE' ORDER BY id FOR SHARE;   -- 33
  PERFORM ledger._r4c_assert_run_chronology(p_tenant_id, p_fiscal_period_id);
  PERFORM 1 FROM ledger.depreciation_runs WHERE tenant_id = p_tenant_id AND fiscal_period_id = p_fiscal_period_id
     AND status = 'PREVIEW' ORDER BY id FOR UPDATE;
  DELETE FROM ledger.depreciation_lines l USING ledger.depreciation_runs r
   WHERE l.tenant_id = p_tenant_id AND r.tenant_id = l.tenant_id AND r.id = l.depreciation_run_id
     AND r.fiscal_period_id = p_fiscal_period_id AND r.status = 'PREVIEW';
  DELETE FROM ledger.depreciation_runs WHERE tenant_id = p_tenant_id AND fiscal_period_id = p_fiscal_period_id AND status = 'PREVIEW';
  INSERT INTO ledger.depreciation_runs (id, tenant_id, fiscal_year_id, fiscal_period_id, period_from, period_to, status)
  VALUES (v_run, p_tenant_id, v_fp.fiscal_year_id, v_fp.id, v_fp.start_date, v_fp.end_date, 'PREVIEW');
  INSERT INTO ledger.depreciation_lines (tenant_id, depreciation_run_id, fixed_asset_id, line_kind, period_from, period_to,
    days_in_period, days_in_year, depreciation_agorot, accum_after_agorot, nbv_after_agorot)
  SELECT p_tenant_id, v_run, c.fixed_asset_id, 'PERIODIC_RUN', c.period_from, c.period_to, c.days_in_period, c.days_in_year,
         c.depreciation_agorot, c.accum_after_agorot, c.nbv_after_agorot
    FROM ledger._r4c_compute_run_lines(p_tenant_id, v_fp.start_date, v_fp.end_date) c;
  SELECT COALESCE(sum(depreciation_agorot), 0) INTO v_total FROM ledger.depreciation_lines WHERE tenant_id = p_tenant_id AND depreciation_run_id = v_run;
  UPDATE ledger.depreciation_runs SET total_depreciation_agorot = v_total WHERE tenant_id = p_tenant_id AND id = v_run;
  RETURN v_run;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.activate_fixed_asset(p_tenant_id uuid, p_asset_id uuid, p_token_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor UUID;
  v_a     ledger.fixed_assets%ROWTYPE;
  v_net   BIGINT;
  v_nd    BIGINT;
  v_n     INTEGER;
  v_last  INTEGER;
BEGIN
  PERFORM ledger.l6_guard_irreversible('ACTIVATE_FIXED_ASSET', 'assets.post');  -- L6 phase 2 (S4)
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FIXED_ASSETS');
  v_actor := ledger._r3_actor(p_tenant_id);
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_FIXED_ASSETS', ARRAY[]::date[], ARRAY[]::uuid[]);
  SELECT * INTO v_a FROM ledger.fixed_assets WHERE tenant_id = p_tenant_id AND id = p_asset_id FOR UPDATE;          -- 33
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R4C_ASSET_NOT_FOUND: %', p_asset_id USING ERRCODE = 'P0002';
  END IF;
  -- the token is judged first (replay / action / target / self-approval / payload), against the locked row
  PERFORM ledger._r4cd_consume_token(p_tenant_id, p_token_id, 'ACTIVATE_FIXED_ASSET', p_asset_id, v_actor);
  IF v_a.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'R4C_ASSET_NOT_DRAFT: % is %', v_a.asset_no, v_a.status USING ERRCODE = '55000';
  END IF;
  SELECT count(*), COALESCE(sum(capitalized_net_agorot), 0), COALESCE(sum(capitalized_non_deductible_vat_agorot), 0)
    INTO v_n, v_net, v_nd
    FROM (SELECT * FROM ledger.fixed_asset_sources WHERE tenant_id = p_tenant_id AND fixed_asset_id = p_asset_id ORDER BY id FOR SHARE) s;
  IF v_n = 0 OR v_net <> v_a.cost_ex_vat_agorot OR v_nd <> v_a.non_deductible_vat_capitalized_agorot THEN
    RAISE EXCEPTION 'R4C_SOURCES_DO_NOT_MATCH_COST: % sources give net % / blocked VAT %, asset says % / %',
      v_n, v_net, v_nd, v_a.cost_ex_vat_agorot, v_a.non_deductible_vat_capitalized_agorot USING ERRCODE = '23514';
  END IF;
  -- YTD catch-up never reaches back into a year whose runs are already posted
  SELECT max(extract(year FROM r.period_to))::int INTO v_last FROM ledger.depreciation_runs r
   WHERE r.tenant_id = p_tenant_id AND r.status = 'POSTED';
  IF v_last IS NOT NULL AND extract(year FROM v_a.in_service_date)::int < v_last THEN
    RAISE EXCEPTION 'R4C_ACTIVATION_PRIOR_YEAR: in-service % is before depreciation year %; load it as a cutover asset or correct the date',
      v_a.in_service_date, v_last USING ERRCODE = '55000';
  END IF;
  UPDATE ledger.fixed_assets SET status = 'ACTIVE', activation_approval_token_id = p_token_id, revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_asset_id;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.dispose_fixed_asset(p_tenant_id uuid, p_asset_id uuid, p_disposal_date date, p_proceeds_ex_vat_agorot bigint, p_document_id uuid, p_document_line_id uuid, p_token_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor    UUID;
  v_a        ledger.fixed_assets%ROWTYPE;
  v_cat      ledger.asset_categories%ROWTYPE;
  v_clear    UUID;
  v_policy   TEXT;
  v_doc      ledger.documents%ROWTYPE;
  v_dl       ledger.document_lines%ROWTYPE;
  v_doc_je   UUID;
  v_acct     UUID;
  v_partial  BIGINT := 0;
  v_from     DATE;
  v_accum    BIGINT;
  v_gain     BIGINT;
  v_lines    JSONB := '[]'::jsonb;
  v_je       UUID;
  v_params   JSONB;
BEGIN
  PERFORM ledger.l6_guard_irreversible('DISPOSE_FIXED_ASSET', 'assets.post', p_amount_agorot => p_proceeds_ex_vat_agorot);  -- L6 phase 2 (S4)
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FIXED_ASSETS');
  v_actor := ledger._r3_actor(p_tenant_id);
  IF p_disposal_date IS NULL OR p_proceeds_ex_vat_agorot IS NULL OR p_proceeds_ex_vat_agorot < 0
     OR (p_document_id IS NULL) <> (p_document_line_id IS NULL) THEN
    RAISE EXCEPTION 'R4C_DISPOSAL_ARGS: disposal date, proceeds >= 0 and (document, line) together are required' USING ERRCODE = '22023';
  END IF;
  SELECT * INTO v_a FROM ledger.fixed_assets WHERE tenant_id = p_tenant_id AND id = p_asset_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R4C_ASSET_NOT_FOUND: %', p_asset_id USING ERRCODE = 'P0002';
  END IF;
  SELECT * INTO v_cat FROM ledger.asset_categories WHERE tenant_id = p_tenant_id AND id = v_a.category_id;
  v_clear := ledger._r3_role_account(p_tenant_id, 'ASSET_DISPOSAL_CLEARING');
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_FIXED_ASSETS', ARRAY[p_disposal_date],
    ARRAY[v_cat.asset_cost_gl_account_id, v_cat.accum_depr_gl_account_id, v_cat.depr_expense_gl_account_id,
          v_cat.capital_gain_loss_gl_account_id, v_clear]);
  SELECT * INTO v_a FROM ledger.fixed_assets WHERE tenant_id = p_tenant_id AND id = p_asset_id FOR UPDATE;          -- 33
  IF v_a.status NOT IN ('ACTIVE','FULLY_DEPRECIATED') THEN
    RAISE EXCEPTION 'R4C_ASSET_NOT_ACTIVE: % is %', v_a.asset_no, v_a.status USING ERRCODE = '55000';
  END IF;
  IF p_disposal_date < v_a.in_service_date
     OR (v_a.depreciated_through IS NOT NULL AND p_disposal_date < v_a.depreciated_through) THEN
    RAISE EXCEPTION 'R4C_DISPOSAL_BEFORE_DEPRECIATED_THROUGH: % is depreciated through %; reverse runs (LIFO) before disposing on %',
      v_a.asset_no, v_a.depreciated_through, p_disposal_date USING ERRCODE = '55000';
  END IF;
  SELECT disposal_vat_policy INTO v_policy FROM ledger.tenant_enabled_packs
   WHERE tenant_id = p_tenant_id AND pack_code = 'PACK_FIXED_ASSETS' AND disabled_at IS NULL;
  IF p_document_line_id IS NOT NULL THEN
    SELECT * INTO v_doc FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_document_id;
    SELECT * INTO v_dl FROM ledger.document_lines WHERE tenant_id = p_tenant_id AND id = p_document_line_id AND document_id = p_document_id;
    IF v_dl.id IS NULL OR v_doc.status <> 'FINALIZED' OR v_doc.doc_type NOT IN ('305','320') THEN
      RAISE EXCEPTION 'R4C_DISPOSAL_DOC_INVALID: the sale is a line of a FINALIZED 305/320 tax invoice' USING ERRCODE = '23514';
    END IF;
    IF v_dl.line_total_ex_vat_agorot - v_dl.line_doc_discount_alloc_agorot <> p_proceeds_ex_vat_agorot THEN
      RAISE EXCEPTION 'R4C_DISPOSAL_PROCEEDS_MISMATCH: proceeds % differ from the invoice line net %',
        p_proceeds_ex_vat_agorot, v_dl.line_total_ex_vat_agorot - v_dl.line_doc_discount_alloc_agorot USING ERRCODE = '23514';
    END IF;
    IF EXISTS (SELECT 1 FROM ledger.fixed_assets WHERE tenant_id = p_tenant_id AND disposal_document_line_id = p_document_line_id) THEN
      RAISE EXCEPTION 'R4C_DISPOSAL_DOC_LINE_USED: invoice line % already disposes another asset', p_document_line_id USING ERRCODE = '23505';
    END IF;
    SELECT jl.journal_entry_id, jl.account_id INTO v_doc_je, v_acct
      FROM ledger.journal_lines jl JOIN ledger.journal_entries je ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
     WHERE jl.tenant_id = p_tenant_id AND jl.source_doc_line_id = p_document_line_id AND je.status = 'POSTED'
       AND je.entry_mode <> 'STORNO' AND jl.side = 'CREDIT'
     ORDER BY jl.line_no LIMIT 1;
    IF v_acct IS DISTINCT FROM v_clear THEN
      RAISE EXCEPTION 'R4C_DISPOSAL_NOT_VIA_CLEARING: the invoice line must credit ASSET_DISPOSAL_CLEARING (it is excluded from advance turnover)'
        USING ERRCODE = '23514';
    END IF;
    IF EXISTS (SELECT 1 FROM ledger.journal_lines jl JOIN ledger.gl_accounts a ON a.tenant_id = jl.tenant_id AND a.id = jl.account_id
                WHERE jl.tenant_id = p_tenant_id AND jl.journal_entry_id = v_doc_je AND jl.side = 'CREDIT'
                  AND jl.source_doc_line_id IS NOT NULL AND jl.account_id <> v_clear
                  AND COALESCE(a.system_role, '') NOT LIKE 'VAT\_%') THEN
      RAISE EXCEPTION 'R4C_DISPOSAL_DOC_MIXED: an asset-sale invoice carries asset lines only' USING ERRCODE = '23514';
    END IF;
    -- disposal VAT must follow the acquisition regime (R4-ADJ-10 (4))
    IF v_a.acq_input_vat_regime = 'BLOCKED_REG14' AND v_dl.vat_rate_bps_snapshot <> 0 THEN
      RAISE EXCEPTION 'R4C_DISPOSAL_VAT_REGIME: input VAT on % was blocked (reg. 14); its sale is VAT-exempt, not % bps',
        v_a.asset_no, v_dl.vat_rate_bps_snapshot USING ERRCODE = '23514';
    ELSIF v_a.acq_input_vat_regime = 'FULL_DEDUCTIBLE' AND v_dl.vat_rate_bps_snapshot = 0 THEN
      RAISE EXCEPTION 'R4C_DISPOSAL_VAT_REGIME: input VAT on % was fully deducted; its sale carries full VAT', v_a.asset_no USING ERRCODE = '23514';
    ELSIF v_a.acq_input_vat_regime = 'PARTIAL_REG18' AND v_policy = 'PRO_RATA_PARTIAL'
          AND v_dl.line_vat_agorot <> ledger.round_half_up_div(
                (v_dl.line_total_ex_vat_agorot - v_dl.line_doc_discount_alloc_agorot)::numeric * v_dl.vat_rate_bps_snapshot * v_a.acq_vat_deductible_num,
                10000::numeric * v_a.acq_vat_deductible_den) THEN
      RAISE EXCEPTION 'R4C_DISPOSAL_VAT_REGIME: partial (reg. 18) asset: sale VAT must be % / % of full VAT',
        v_a.acq_vat_deductible_num, v_a.acq_vat_deductible_den USING ERRCODE = '23514';
    END IF;
  ELSIF p_proceeds_ex_vat_agorot <> 0 THEN
    RAISE EXCEPTION 'R4C_DISPOSAL_PROCEEDS_WITHOUT_DOC: proceeds need their 305/320 invoice line' USING ERRCODE = '23514';
  END IF;
  v_params := jsonb_build_object('disposal_date', p_disposal_date, 'proceeds_ex_vat_agorot', p_proceeds_ex_vat_agorot,
                                 'document_line_id', p_document_line_id);
  PERFORM ledger._r4cd_consume_token(p_tenant_id, p_token_id, 'DISPOSE_FIXED_ASSET', p_asset_id, v_actor, v_params);
  -- partial-year depreciation up to the disposal day
  IF v_a.status = 'ACTIVE' AND v_a.annual_rate_bps > 0 THEN
    v_partial := LEAST(v_a.total_depreciable_cost_agorot - v_a.accumulated_depreciation_agorot,
                       GREATEST(0, ledger._r4c_ytd_target(v_a.total_depreciable_cost_agorot, v_a.annual_rate_bps, v_a.in_service_date,
                                                          p_disposal_date, ledger._r4c_proration_mode(p_tenant_id))
                                   - ledger._r4c_ytd_posted(p_tenant_id, p_asset_id, p_disposal_date)));
  END IF;
  v_from := GREATEST(make_date(extract(year FROM p_disposal_date)::int, 1, 1), v_a.in_service_date,
                     COALESCE(v_a.depreciated_through + 1, v_a.in_service_date));
  v_accum := v_a.accumulated_depreciation_agorot + v_partial;
  IF v_from <= p_disposal_date THEN
    INSERT INTO ledger.depreciation_lines (tenant_id, depreciation_run_id, fixed_asset_id, line_kind, period_from, period_to,
      days_in_period, days_in_year, depreciation_agorot, accum_after_agorot, nbv_after_agorot)
    VALUES (p_tenant_id, NULL, p_asset_id, 'DISPOSAL_PARTIAL', v_from, p_disposal_date, (p_disposal_date - v_from + 1)::smallint,
            (make_date(extract(year FROM p_disposal_date)::int + 1, 1, 1) - make_date(extract(year FROM p_disposal_date)::int, 1, 1))::smallint,
            v_partial, v_accum, v_a.total_depreciable_cost_agorot - v_accum);
  END IF;
  v_gain := p_proceeds_ex_vat_agorot + v_accum - v_a.total_depreciable_cost_agorot;
  IF v_partial > 0 THEN
    v_lines := v_lines || jsonb_build_object('account_id', v_cat.depr_expense_gl_account_id, 'side', 'DEBIT', 'amount', v_partial, 'memo', 'פחת עד מימוש');
  END IF;
  -- the partial year's DR expense / CR accum nets against closing the contra account, so only the
  -- accumulation booked before today is debited here: DR exp partial + DR accum before + DR clearing (+ loss) = CR cost (+ gain)
  IF v_a.accumulated_depreciation_agorot > 0 THEN
    v_lines := v_lines || jsonb_build_object('account_id', v_cat.accum_depr_gl_account_id, 'side', 'DEBIT',
                                             'amount', v_a.accumulated_depreciation_agorot, 'memo', 'סגירת פחת נצבר');
  END IF;
  IF p_proceeds_ex_vat_agorot > 0 THEN
    v_lines := v_lines || jsonb_build_object('account_id', v_clear, 'side', 'DEBIT', 'amount', p_proceeds_ex_vat_agorot, 'memo', 'תמורת מימוש');
  END IF;
  IF v_gain < 0 THEN
    v_lines := v_lines || jsonb_build_object('account_id', v_cat.capital_gain_loss_gl_account_id, 'side', 'DEBIT', 'amount', -v_gain, 'memo', 'הפסד הון');
  END IF;
  v_lines := v_lines || jsonb_build_object('account_id', v_cat.asset_cost_gl_account_id, 'side', 'CREDIT',
                                           'amount', v_a.total_depreciable_cost_agorot, 'memo', 'גריעת עלות');
  IF v_gain > 0 THEN
    v_lines := v_lines || jsonb_build_object('account_id', v_cat.capital_gain_loss_gl_account_id, 'side', 'CREDIT', 'amount', v_gain, 'memo', 'רווח הון');
  END IF;
  v_je := ledger.post_entry_from_pack(p_tenant_id,
    jsonb_build_object('entry_mode', 'ASSET_DISPOSAL', 'posting_date', p_disposal_date, 'actor_user_id', v_actor,
                       'description', 'מימוש ' || v_a.asset_no, 'lines', v_lines),
    'PACK_FIXED_ASSETS', 'fixed_assets', 'DISP:' || p_asset_id::text);
  UPDATE ledger.fixed_assets
     SET status = CASE WHEN p_document_line_id IS NULL AND p_proceeds_ex_vat_agorot = 0 THEN 'WRITTEN_OFF' ELSE 'DISPOSED' END,
         disposal_date = p_disposal_date, disposal_proceeds_ex_vat_agorot = p_proceeds_ex_vat_agorot,
         disposal_document_id = p_document_id, disposal_document_line_id = p_document_line_id, disposal_je_id = v_je,
         disposal_approval_token_id = p_token_id, accumulated_depreciation_agorot = v_accum,
         depreciated_through = GREATEST(COALESCE(depreciated_through, p_disposal_date), p_disposal_date), revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_asset_id;
  RETURN v_je;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.post_depreciation_run(p_tenant_id uuid, p_run_id uuid, p_token_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor  UUID;
  v_run    ledger.depreciation_runs%ROWTYPE;
  v_fp     ledger.fiscal_periods%ROWTYPE;
  v_accts  UUID[];
  v_lines  JSONB;
  v_je     UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible('POST_DEPRECIATION_RUN', 'assets.post');  -- L6 phase 2 (S4)
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FIXED_ASSETS');
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_run FROM ledger.depreciation_runs WHERE tenant_id = p_tenant_id AND id = p_run_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R4C_RUN_NOT_FOUND: %', p_run_id USING ERRCODE = 'P0002';
  END IF;
  SELECT * INTO v_fp FROM ledger.fiscal_periods WHERE tenant_id = p_tenant_id AND id = v_run.fiscal_period_id;
  SELECT array_agg(DISTINCT x) INTO v_accts FROM (
    SELECT c.depr_expense_gl_account_id x FROM ledger.asset_categories c WHERE c.tenant_id = p_tenant_id
    UNION SELECT c.accum_depr_gl_account_id FROM ledger.asset_categories c WHERE c.tenant_id = p_tenant_id) s;
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_FIXED_ASSETS', ARRAY[v_fp.end_date], v_accts);
  PERFORM 1 FROM ledger.fixed_assets WHERE tenant_id = p_tenant_id AND status = 'ACTIVE' ORDER BY id FOR UPDATE;  -- 33
  SELECT * INTO v_run FROM ledger.depreciation_runs WHERE tenant_id = p_tenant_id AND id = p_run_id FOR UPDATE;
  IF v_run.status <> 'PREVIEW' THEN
    RAISE EXCEPTION 'R4C_RUN_NOT_PREVIEW: run % is %', p_run_id, v_run.status USING ERRCODE = '55000';
  END IF;
  PERFORM ledger._r4c_assert_run_chronology(p_tenant_id, v_run.fiscal_period_id);
  -- the preview must still be what the server computes now
  IF EXISTS (
       (SELECT c.fixed_asset_id, c.depreciation_agorot FROM ledger._r4c_compute_run_lines(p_tenant_id, v_run.period_from, v_run.period_to) c
        EXCEPT SELECT l.fixed_asset_id, l.depreciation_agorot FROM ledger.depreciation_lines l
                WHERE l.tenant_id = p_tenant_id AND l.depreciation_run_id = p_run_id)
       UNION ALL
       (SELECT l.fixed_asset_id, l.depreciation_agorot FROM ledger.depreciation_lines l
         WHERE l.tenant_id = p_tenant_id AND l.depreciation_run_id = p_run_id
        EXCEPT SELECT c.fixed_asset_id, c.depreciation_agorot FROM ledger._r4c_compute_run_lines(p_tenant_id, v_run.period_from, v_run.period_to) c)) THEN
    RAISE EXCEPTION 'R4C_RUN_PREVIEW_STALE: assets changed since the preview; preview again' USING ERRCODE = '55000';
  END IF;
  IF v_run.total_depreciation_agorot = 0 THEN
    RAISE EXCEPTION 'R4C_RUN_EMPTY: nothing to depreciate in %', v_fp.period_code USING ERRCODE = '22023';
  END IF;
  PERFORM ledger._r4cd_consume_token(p_tenant_id, p_token_id, 'POST_DEPRECIATION_RUN', p_run_id, v_actor);
  SELECT jsonb_agg(x ORDER BY x->>'side' DESC, x->>'account_id') INTO v_lines FROM (
    SELECT jsonb_build_object('account_id', c.depr_expense_gl_account_id, 'side', 'DEBIT', 'amount', sum(l.depreciation_agorot),
                              'memo', 'פחת ' || v_fp.period_code) x
      FROM ledger.depreciation_lines l
      JOIN ledger.fixed_assets a ON a.tenant_id = l.tenant_id AND a.id = l.fixed_asset_id
      JOIN ledger.asset_categories c ON c.tenant_id = a.tenant_id AND c.id = a.category_id
     WHERE l.tenant_id = p_tenant_id AND l.depreciation_run_id = p_run_id GROUP BY c.depr_expense_gl_account_id
    UNION ALL
    SELECT jsonb_build_object('account_id', c.accum_depr_gl_account_id, 'side', 'CREDIT', 'amount', sum(l.depreciation_agorot),
                              'memo', 'פחת נצבר ' || v_fp.period_code)
      FROM ledger.depreciation_lines l
      JOIN ledger.fixed_assets a ON a.tenant_id = l.tenant_id AND a.id = l.fixed_asset_id
      JOIN ledger.asset_categories c ON c.tenant_id = a.tenant_id AND c.id = a.category_id
     WHERE l.tenant_id = p_tenant_id AND l.depreciation_run_id = p_run_id GROUP BY c.accum_depr_gl_account_id) s;
  v_je := ledger.post_entry_from_pack(p_tenant_id,
    jsonb_build_object('entry_mode', 'DEPRECIATION', 'posting_date', v_fp.end_date, 'actor_user_id', v_actor,
                       'description', 'פחת ' || v_fp.period_code, 'lines', v_lines),
    'PACK_FIXED_ASSETS', 'depreciation_runs', 'DEPR:' || p_run_id::text);
  UPDATE ledger.fixed_assets a
     SET accumulated_depreciation_agorot = a.accumulated_depreciation_agorot + l.depreciation_agorot,
         depreciated_through = l.period_to,
         status = CASE WHEN a.accumulated_depreciation_agorot + l.depreciation_agorot = a.total_depreciable_cost_agorot
                       THEN 'FULLY_DEPRECIATED' ELSE a.status END,
         revision = a.revision + 1
    FROM ledger.depreciation_lines l
   WHERE l.tenant_id = p_tenant_id AND l.depreciation_run_id = p_run_id AND a.tenant_id = l.tenant_id AND a.id = l.fixed_asset_id;
  UPDATE ledger.depreciation_runs
     SET status = 'POSTED', depreciation_je_id = v_je, approval_token_id = p_token_id, posted_by = v_actor, posted_at = now(),
         revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_run_id;
  RETURN v_je;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.reverse_depreciation_run(p_tenant_id uuid, p_run_id uuid, p_token_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_actor  UUID;
  v_run    ledger.depreciation_runs%ROWTYPE;
  v_fp     ledger.fiscal_periods%ROWTYPE;
  v_accts  UUID[];
  v_storno UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible('REVERSE_DEPRECIATION_RUN', 'assets.post');  -- L6 phase 2 (S4)
  PERFORM ledger.require_pack(p_tenant_id, 'PACK_FIXED_ASSETS');
  v_actor := ledger._r3_actor(p_tenant_id);
  SELECT * INTO v_run FROM ledger.depreciation_runs WHERE tenant_id = p_tenant_id AND id = p_run_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'R4C_RUN_NOT_FOUND: %', p_run_id USING ERRCODE = 'P0002';
  END IF;
  SELECT * INTO v_fp FROM ledger.fiscal_periods WHERE tenant_id = p_tenant_id AND id = v_run.fiscal_period_id;
  SELECT array_agg(DISTINCT account_id) INTO v_accts FROM ledger.journal_lines
   WHERE tenant_id = p_tenant_id AND journal_entry_id = v_run.depreciation_je_id;
  PERFORM ledger.r4_prelock(p_tenant_id, v_actor, 'PACK_FIXED_ASSETS', ARRAY[v_fp.end_date], v_accts);
  PERFORM 1 FROM ledger.fixed_assets a WHERE a.tenant_id = p_tenant_id
     AND a.id IN (SELECT fixed_asset_id FROM ledger.depreciation_lines WHERE tenant_id = p_tenant_id AND depreciation_run_id = p_run_id)
   ORDER BY a.id FOR UPDATE;                                                                                        -- 33
  SELECT * INTO v_run FROM ledger.depreciation_runs WHERE tenant_id = p_tenant_id AND id = p_run_id FOR UPDATE;
  IF v_run.status <> 'POSTED' THEN
    RAISE EXCEPTION 'R4C_RUN_NOT_POSTED: run % is %', p_run_id, v_run.status USING ERRCODE = '55000';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.depreciation_runs r JOIN ledger.fiscal_periods fp ON fp.tenant_id = r.tenant_id AND fp.id = r.fiscal_period_id
              WHERE r.tenant_id = p_tenant_id AND r.status = 'POSTED' AND fp.start_date > v_fp.start_date) THEN
    RAISE EXCEPTION 'R4C_REVERSE_NOT_LIFO: a later run is posted; reverse runs last-in-first-out' USING ERRCODE = '55000';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.depreciation_lines l JOIN ledger.fixed_assets a ON a.tenant_id = l.tenant_id AND a.id = l.fixed_asset_id
              WHERE l.tenant_id = p_tenant_id AND l.depreciation_run_id = p_run_id AND a.status IN ('DISPOSED','WRITTEN_OFF')) THEN
    RAISE EXCEPTION 'R4C_REVERSE_BLOCKED_BY_DISPOSAL: an asset of this run was disposed after it' USING ERRCODE = '55000';
  END IF;
  PERFORM ledger._r4cd_consume_token(p_tenant_id, p_token_id, 'REVERSE_DEPRECIATION_RUN', p_run_id, v_actor);
  SELECT storno_je_id INTO v_storno
    FROM ledger._reverse_journal_entry_internal(p_tenant_id, v_run.depreciation_je_id, v_fp.id, v_fp.end_date, v_actor, NULL, true, NULL);
  UPDATE ledger.depreciation_lines SET reversed_at = now()
   WHERE tenant_id = p_tenant_id AND depreciation_run_id = p_run_id AND reversed_at IS NULL;
  UPDATE ledger.fixed_assets a
     SET accumulated_depreciation_agorot = a.accumulated_depreciation_agorot - l.depreciation_agorot,
         depreciated_through = (SELECT max(l2.period_to) FROM ledger.depreciation_lines l2
                                  JOIN ledger.depreciation_runs r2 ON r2.tenant_id = l2.tenant_id AND r2.id = l2.depreciation_run_id
                                 WHERE l2.tenant_id = p_tenant_id AND l2.fixed_asset_id = a.id AND l2.reversed_at IS NULL AND r2.status = 'POSTED'),
         status = CASE WHEN a.status = 'FULLY_DEPRECIATED' THEN 'ACTIVE' ELSE a.status END,
         revision = a.revision + 1
    FROM ledger.depreciation_lines l
   WHERE l.tenant_id = p_tenant_id AND l.depreciation_run_id = p_run_id AND a.tenant_id = l.tenant_id AND a.id = l.fixed_asset_id;
  UPDATE ledger.depreciation_runs
     SET status = 'REVERSED', reversal_je_id = v_storno, reversal_approval_token_id = p_token_id, reversed_by = v_actor,
         reversed_at = now(), revision = revision + 1
   WHERE tenant_id = p_tenant_id AND id = p_run_id;
  RETURN v_storno;
END;
$function$;
