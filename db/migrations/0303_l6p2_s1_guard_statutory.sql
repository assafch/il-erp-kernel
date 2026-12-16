-- 0303  Layer 6 phase 2, lane S1: permission guards on Rings 1-2 statutory: VAT, SHAAM, statutory reports and exports, tenant settings.
--
-- Each body is pg_get_functiondef() of a fresh full migrate of main (0001-0299) with ONE added line, the first statement:
--   READ / WRITE:   PERFORM ledger.l6_guard(code, scope...)
--   IRREVERSIBLE:   PERFORM ledger.l6_guard_irreversible(action, code, scope...)   (also refused in a break-glass session)
-- (LANGUAGE sql bodies get the same call as a leading SELECT.) CREATE OR REPLACE keeps the owner, the grants, SECURITY
-- DEFINER / INVOKER, the volatility and the search_path. Classification: tests/layer6-s1/SWEEP.md.

CREATE OR REPLACE FUNCTION ledger.attach_late_allocation(p_tenant_id uuid, p_je_id uuid, p_alloc_no character varying, p_actor_user_id uuid)
 RETURNS integer
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_locked_cnt INT;
  v_upd_cnt    INT;
BEGIN
  PERFORM ledger.l6_guard('vat.allocation_numbers');   -- L6 phase 2 (S1): WRITE
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  IF p_alloc_no IS NULL OR length(trim(p_alloc_no)) < 9 THEN
    RAISE EXCEPTION 'Invalid allocation number' USING ERRCODE = '22023';
  END IF;

  -- Check all affected VAT periods are still OPEN
  SELECT COUNT(*) INTO v_locked_cnt
    FROM ledger.journal_vat_facts jvf
    JOIN ledger.fiscal_periods fp
      ON fp.tenant_id = jvf.tenant_id AND fp.id = jvf.vat_period_id
   WHERE jvf.tenant_id = p_tenant_id
     AND jvf.journal_entry_id = p_je_id
     AND fp.vat_status <> 'OPEN';

  IF v_locked_cnt > 0 THEN
    RAISE EXCEPTION 'VAT_PERIOD_LOCKED: Cannot attach late allocation after VAT period is locked; issue credit+reinvoice'
      USING ERRCODE = '42501';
  END IF;

  -- Check write-once invariant (NULL -> value ONLY)
  PERFORM 1
    FROM ledger.journal_vat_facts
   WHERE tenant_id = p_tenant_id
     AND journal_entry_id = p_je_id
     AND allocation_number IS NOT NULL
     AND allocation_number <> p_alloc_no;

  IF FOUND THEN
    RAISE EXCEPTION 'ALLOCATION_ALREADY_SET: journal_vat_facts.allocation_number is write-once'
      USING ERRCODE = '42501';
  END IF;

  UPDATE ledger.journal_vat_facts
     SET allocation_number = p_alloc_no
   WHERE tenant_id = p_tenant_id
     AND journal_entry_id = p_je_id
     AND allocation_number IS NULL;

  GET DIAGNOSTICS v_upd_cnt = ROW_COUNT;

  IF v_upd_cnt > 0 THEN
    PERFORM ledger.append_audit_event(
      p_tenant_id,
      'LATE_ALLOCATION_ATTACHED',
      'journal_entries',
      p_je_id,
      p_actor_user_id,
      NULL,
      NULL,
      jsonb_build_object('allocation_number', p_alloc_no, 'facts_updated', v_upd_cnt)
    );
  END IF;

  RETURN v_upd_cnt;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.check_bank_accounts_completeness(p_tenant_id uuid)
 RETURNS TABLE(total_active_bank_accounts integer, unlinked_or_inactive_gl integer, unregistered_bank_gl_count integer, status text)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant    UUID := ledger.current_tenant_id();
  v_total         INTEGER;
  v_bad           INTEGER;
  v_unreg_gl      INTEGER;
BEGIN
  PERFORM ledger.l6_guard('reports.integrity_checks');   -- L6 phase 2 (S1): READ
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  -- Forward check: registered bank accounts point to active ASSET GL accounts
  SELECT COUNT(*)::int,
         COUNT(*) FILTER (WHERE ga.id IS NULL OR NOT ga.is_active OR ga.account_class <> 'ASSET')::int
    INTO v_total, v_bad
    FROM ledger.business_bank_accounts bba
    LEFT JOIN ledger.gl_accounts ga
      ON ga.tenant_id = bba.tenant_id AND ga.id = bba.gl_account_id
   WHERE bba.tenant_id = p_tenant_id
     AND bba.is_active = true;

  -- Reverse check: every active BANK GL account in Chart of Accounts (by subledger_kind OR system_role) must be registered!
  SELECT COUNT(*)::int
    INTO v_unreg_gl
    FROM ledger.gl_accounts ga
   WHERE ga.tenant_id = p_tenant_id
     AND ga.is_active = true
     AND (ga.subledger_kind = 'BANK' OR ga.system_role IN ('BANK_MAIN', 'BANK_FOREIGN', 'BANK_USD', 'BANK_EUR'))
     AND NOT EXISTS (
       SELECT 1 FROM ledger.business_bank_accounts bba
        WHERE bba.tenant_id = ga.tenant_id
          AND bba.gl_account_id = ga.id
          AND bba.is_active = true
     );

  RETURN QUERY SELECT v_total, v_bad, v_unreg_gl,
    CASE WHEN v_total > 0 AND v_bad = 0 AND v_unreg_gl = 0 THEN 'OK'
         WHEN v_total = 0 THEN 'NO_BANK_ACCOUNTS_REGISTERED'
         WHEN v_unreg_gl > 0 THEN 'INCOMPLETE_UNREGISTERED_BANK_GL'
         ELSE 'INCOMPLETE_GL_LINKAGE' END;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.check_sequence_integrity(p_tenant_id uuid)
 RETURNS TABLE(sequence_kind text, series_label text, expected_count bigint, actual_count bigint, gap_count bigint, duplicate_count bigint, min_number bigint, max_number bigint, status text, sample_anomalies bigint[])
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
BEGIN
  PERFORM ledger.l6_guard('reports.integrity_checks');   -- L6 phase 2 (S1): READ
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  -- (a) Every document_series: expected range = 1 .. GREATEST(MAX(issued), ds.last_number)
  RETURN QUERY
  WITH series_nums AS (
    SELECT
      ds.id AS series_id,
      ds.doc_type || ':' || ds.series_code AS label,
      ds.last_number::BIGINT AS counter_last,
      d.doc_no_numeric AS num
    FROM ledger.document_series ds
    LEFT JOIN ledger.documents d
      ON d.tenant_id = ds.tenant_id
     AND d.series_id = ds.id
     AND d.status <> 'DRAFT'
     AND d.doc_no_numeric IS NOT NULL
     AND d.import_batch_id IS NULL
    WHERE ds.tenant_id = p_tenant_id
  ),
  series_stats AS (
    SELECT
      series_id,
      label,
      MAX(counter_last)::BIGINT AS counter_last,
      COUNT(num)::BIGINT AS actual_cnt,
      COUNT(DISTINCT num)::BIGINT AS distinct_cnt,
      MIN(num)::BIGINT AS min_n,
      MAX(num)::BIGINT AS max_n,
      GREATEST(COALESCE(MAX(num), 0), MAX(counter_last))::BIGINT AS expected_max
    FROM series_nums
    GROUP BY series_id, label
  ),
  series_gaps AS (
    SELECT
      ss.series_id,
      CASE
        WHEN ss.expected_max = 0 THEN ARRAY[]::BIGINT[]
        ELSE COALESCE((
          SELECT array_agg(m.g ORDER BY m.g)
            FROM (
              SELECT g
                FROM generate_series(1::BIGINT, ss.expected_max) AS g
               WHERE NOT EXISTS (
                 SELECT 1 FROM series_nums sn WHERE sn.series_id = ss.series_id AND sn.num = g
               )
               ORDER BY g
               LIMIT 20
            ) m
        ), ARRAY[]::BIGINT[])
      END AS missing_arr
    FROM series_stats ss
  )
  SELECT
    'DOCUMENT_SERIES'::TEXT,
    ss.label,
    ss.expected_max,
    ss.actual_cnt,
    GREATEST(ss.expected_max - ss.distinct_cnt, 0)::BIGINT,
    (ss.actual_cnt - ss.distinct_cnt)::BIGINT,
    ss.min_n,
    ss.expected_max,
    CASE
      WHEN ss.expected_max = 0 THEN 'EMPTY_OK'
      WHEN ss.expected_max = ss.distinct_cnt AND ss.actual_cnt = ss.distinct_cnt THEN 'OK'
      ELSE 'ANOMALY_DETECTED'
    END,
    sg.missing_arr
  FROM series_stats ss
  JOIN series_gaps sg ON sg.series_id = ss.series_id

  UNION ALL

  -- (b) Tenant-wide Permanent Record Sequence (documents.permanent_record_seq: 1..GREATEST(MAX, counter))
  SELECT
    'PERMANENT_RECORD_SEQ'::TEXT,
    'TENANT_PERMANENT_FILE'::TEXT,
    ps.expected_max,
    ps.actual_cnt,
    GREATEST(ps.expected_max - ps.distinct_cnt, 0)::BIGINT,
    (ps.actual_cnt - ps.distinct_cnt)::BIGINT,
    ps.min_n,
    ps.expected_max,
    CASE
      WHEN ps.expected_max = 0 THEN 'EMPTY_OK'
      WHEN ps.expected_max = ps.distinct_cnt AND ps.actual_cnt = ps.distinct_cnt THEN 'OK'
      ELSE 'ANOMALY_DETECTED'
    END,
    CASE
      WHEN ps.expected_max = 0 THEN ARRAY[]::BIGINT[]
      ELSE COALESCE((
        SELECT array_agg(m.g ORDER BY m.g)
          FROM (
            SELECT g
              FROM generate_series(1::BIGINT, ps.expected_max) AS g
             WHERE NOT EXISTS (
               SELECT 1 FROM ledger.documents d2
                WHERE d2.tenant_id = p_tenant_id
                  AND d2.status <> 'DRAFT'
                  AND d2.permanent_record_seq = g
             )
             ORDER BY g
             LIMIT 20
          ) m
      ), ARRAY[]::BIGINT[])
    END
  FROM (
    SELECT
      COUNT(d.permanent_record_seq)::BIGINT AS actual_cnt,
      COUNT(DISTINCT d.permanent_record_seq)::BIGINT AS distinct_cnt,
      MIN(d.permanent_record_seq)::BIGINT AS min_n,
      GREATEST(
        COALESCE(MAX(d.permanent_record_seq), 0),
        COALESCE((SELECT c.last_seq FROM ledger.tenant_permanent_record_counters c WHERE c.tenant_id = p_tenant_id), 0)
      )::BIGINT AS expected_max
    FROM ledger.documents d
    WHERE d.tenant_id = p_tenant_id
      AND d.status <> 'DRAFT'
      AND d.permanent_record_seq IS NOT NULL
      AND d.import_batch_id IS NULL
  ) ps

  UNION ALL

  -- (c) Journal entries tenant-wide monotonic entry_no integrity (1..GREATEST(MAX(entry_no), sequence_counters['JE']))
  SELECT
    'JOURNAL_ENTRIES'::TEXT,
    'ALL'::TEXT,
    je_s.expected_max,
    je_s.actual_cnt,
    GREATEST(je_s.expected_max - je_s.distinct_cnt, 0)::BIGINT,
    (je_s.actual_cnt - je_s.distinct_cnt)::BIGINT,
    je_s.min_n,
    je_s.expected_max,
    CASE
      WHEN je_s.expected_max = 0 THEN 'EMPTY_OK'
      WHEN je_s.expected_max = je_s.distinct_cnt AND je_s.actual_cnt = je_s.distinct_cnt THEN 'OK'
      ELSE 'ANOMALY_DETECTED'
    END,
    CASE
      WHEN je_s.expected_max = 0 THEN ARRAY[]::BIGINT[]
      ELSE COALESCE((
        SELECT array_agg(m.g ORDER BY m.g)
          FROM (
            SELECT g
              FROM generate_series(1::BIGINT, je_s.expected_max) AS g
             WHERE NOT EXISTS (
               SELECT 1 FROM ledger.journal_entries je2
                WHERE je2.tenant_id = p_tenant_id
                  AND je2.status = 'POSTED'
                  AND je2.import_batch_id IS NULL
                  AND je2.entry_no = g
             )
             ORDER BY g
             LIMIT 20
          ) m
      ), ARRAY[]::BIGINT[])
    END
  FROM (
    SELECT
      COUNT(je.entry_no)::BIGINT AS actual_cnt,
      COUNT(DISTINCT je.entry_no)::BIGINT AS distinct_cnt,
      MIN(je.entry_no)::BIGINT AS min_n,
      GREATEST(
        COALESCE(MAX(je.entry_no), 0),
        COALESCE((SELECT sc.last_value FROM ledger.sequence_counters sc WHERE sc.tenant_id = p_tenant_id AND sc.scope_key = 'JE'), 0)
      )::BIGINT AS expected_max
    FROM ledger.journal_entries je
    WHERE je.tenant_id = p_tenant_id
      AND je.status = 'POSTED'
      AND je.entry_no IS NOT NULL
      AND je.import_batch_id IS NULL
  ) je_s;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.check_shaam_oauth_expiry_alerts(p_tenant_id uuid, p_as_of timestamp with time zone DEFAULT now())
 RETURNS TABLE(token_id uuid, shaam_env text, days_remaining integer, alert_tier text, new_status text)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_rec        RECORD;
  v_days       INTEGER;
  v_tier       TEXT;
  v_status     TEXT;
BEGIN
  PERFORM ledger.l6_guard('shaam.monitor');   -- L6 phase 2 (S1): WRITE
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  FOR v_rec IN
    SELECT * FROM ledger.shaam_oauth_tokens
     WHERE tenant_id = p_tenant_id AND status IN ('ACTIVE', 'EXPIRING')
     FOR UPDATE
  LOOP
    v_days := CEIL(EXTRACT(EPOCH FROM (v_rec.refresh_token_expires_at - p_as_of)) / 86400.0)::INTEGER;
    v_tier := NULL;
    v_status := CASE
      WHEN v_days <= 0  THEN 'NEEDS_REAUTH'
      WHEN v_days <= 14 THEN 'EXPIRING'
      ELSE v_rec.status
    END;

    IF v_days <= 0 THEN
      v_tier := 'EXPIRED_NEEDS_REAUTH';
      UPDATE ledger.shaam_oauth_tokens
         SET status = 'NEEDS_REAUTH', alert_day88_sent_at = COALESCE(alert_day88_sent_at, p_as_of)
       WHERE id = v_rec.id;
    ELSIF v_days <= 2 AND v_rec.alert_day88_sent_at IS NULL THEN
      v_tier := 'DAY_88_2D_URGENT';
      UPDATE ledger.shaam_oauth_tokens
         SET status = 'EXPIRING', alert_day88_sent_at = p_as_of
       WHERE id = v_rec.id;
    ELSIF v_days <= 7 AND v_rec.alert_day83_sent_at IS NULL THEN
      v_tier := 'DAY_83_7D_WARNING';
      UPDATE ledger.shaam_oauth_tokens
         SET status = 'EXPIRING', alert_day83_sent_at = p_as_of
       WHERE id = v_rec.id;
    ELSIF v_days <= 14 AND v_rec.alert_day76_sent_at IS NULL THEN
      v_tier := 'DAY_76_14D_NOTICE';
      UPDATE ledger.shaam_oauth_tokens
         SET status = 'EXPIRING', alert_day76_sent_at = p_as_of
       WHERE id = v_rec.id;
    ELSIF v_status <> v_rec.status THEN
      UPDATE ledger.shaam_oauth_tokens SET status = v_status WHERE id = v_rec.id;
    END IF;

    IF v_tier IS NOT NULL THEN
      RETURN QUERY SELECT v_rec.id, v_rec.shaam_env, v_days, v_tier, v_status;
    END IF;
  END LOOP;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.check_software_cert_expiry_alerts(p_as_of date DEFAULT CURRENT_DATE)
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

CREATE OR REPLACE FUNCTION ledger.create_open_format_transmission(p_tenant_id uuid, p_statutory_export_id uuid, p_environment text, p_case_number bigint, p_start_period date, p_end_period date, p_representor_company_id bigint, p_unique_id text, p_approval_token_id uuid, p_actor_id uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_tok        RECORD;
  v_exp        ledger.statutory_exports%ROWTYPE;
  v_tenant_vat CHAR(9);
  v_id         UUID := ledger.gen_uuid_v7();
BEGIN
  PERFORM ledger.l6_guard_irreversible('CREATE_OPEN_FORMAT_TRANSMISSION', 'shaam.transmit');   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  -- REG-08: Approval token is MANDATORY and bound to p_statutory_export_id!
  IF p_approval_token_id IS NULL THEN
    RAISE EXCEPTION 'REG08_APPROVAL_TOKEN_REQUIRED: Open Format 1.31 transmission requires a valid export-bound TRANSMIT_OPEN_FORMAT approval token'
      USING ERRCODE = '42501';
  END IF;

  SELECT action_type, target_id, consumed_at, expires_at INTO v_tok
    FROM ledger.approval_tokens
   WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
   FOR UPDATE;
  IF NOT FOUND OR v_tok.action_type <> 'TRANSMIT_OPEN_FORMAT'
     OR v_tok.target_id IS NULL OR v_tok.target_id <> p_statutory_export_id
     OR v_tok.consumed_at IS NOT NULL OR v_tok.expires_at <= now() THEN
    RAISE EXCEPTION 'INVALID_TRANSMIT_OPEN_FORMAT_TOKEN: Approval token % is invalid, wrong/missing target_id, expired, or consumed', p_approval_token_id
      USING ERRCODE = '42501';
  END IF;
  UPDATE ledger.approval_tokens SET consumed_at = now()
   WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;

  -- REG-08: Bind period and case_number strictly to the statutory_exports row and tenant VAT ID!
  SELECT * INTO v_exp
    FROM ledger.statutory_exports
   WHERE tenant_id = p_tenant_id AND id = p_statutory_export_id;
  IF NOT FOUND OR v_exp.export_type <> 'OPEN_FORMAT_131' THEN
    RAISE EXCEPTION 'REG08_INVALID_EXPORT_TYPE: statutory_export_id % must exist with export_type = OPEN_FORMAT_131', p_statutory_export_id
      USING ERRCODE = '23514';
  END IF;
  IF p_start_period IS DISTINCT FROM v_exp.period_from OR p_end_period IS DISTINCT FROM v_exp.period_to THEN
    RAISE EXCEPTION 'REG08_PERIOD_MISMATCH: Transmission period (%..%) must match statutory_exports period (%..%)',
      p_start_period, p_end_period, v_exp.period_from, v_exp.period_to
      USING ERRCODE = '23514';
  END IF;
  SELECT vat_id INTO v_tenant_vat FROM ledger.tenants WHERE id = p_tenant_id;
  IF p_case_number IS DISTINCT FROM v_tenant_vat::bigint THEN
    RAISE EXCEPTION 'REG08_CASE_NUMBER_MISMATCH: Transmission case_number (%) must match tenant VAT ID (%)',
      p_case_number, v_tenant_vat
      USING ERRCODE = '23514';
  END IF;

  INSERT INTO ledger.open_format_transmissions (
    id, tenant_id, statutory_export_id, environment, unique_id,
    case_number, start_period, end_period, representor_company_id,
    approval_token_id, overall_status, initiated_by
  ) VALUES (
    v_id, p_tenant_id, p_statutory_export_id, p_environment, p_unique_id,
    v_tenant_vat::bigint, v_exp.period_from, v_exp.period_to, p_representor_company_id,
    p_approval_token_id, 'LINKS_ISSUED', p_actor_id
  );

  RETURN v_id;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.lock_form102_filing(p_tenant_id uuid, p_filing_kind text, p_tax_year smallint, p_tax_month smallint, p_actor_user_id uuid, p_approval_token_id uuid DEFAULT NULL::uuid, p_shaam_receipt_id text DEFAULT NULL::text)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_filing_id  UUID;
  v_agg        RECORD;
  v_tok        RECORD;
BEGIN
  PERFORM ledger.l6_guard_irreversible('LOCK_FORM102_FILING', 'reports.file_form102');   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  IF p_approval_token_id IS NOT NULL THEN
    SELECT action_type, consumed_at, expires_at INTO v_tok
      FROM ledger.approval_tokens
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
     FOR UPDATE;
    IF NOT FOUND
       OR v_tok.action_type NOT IN ('LOCK_FORM102', 'CLOSE_PERIOD')
       OR v_tok.consumed_at IS NOT NULL
       OR v_tok.expires_at <= now() THEN
      RAISE EXCEPTION 'INVALID_FORM102_LOCK_TOKEN: Approval token % is invalid, wrong action_type, expired, or already consumed', p_approval_token_id
        USING ERRCODE = '42501';
    END IF;
    UPDATE ledger.approval_tokens SET consumed_at = now()
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;
  END IF;

  INSERT INTO ledger.form102_filings (tenant_id, filing_kind, tax_year, tax_month, status)
  VALUES (p_tenant_id, p_filing_kind, p_tax_year, p_tax_month, 'OPEN')
  ON CONFLICT (tenant_id, filing_kind, tax_year, tax_month) DO NOTHING;

  SELECT id INTO v_filing_id
    FROM ledger.form102_filings
   WHERE tenant_id = p_tenant_id AND filing_kind = p_filing_kind AND tax_year = p_tax_year AND tax_month = p_tax_month
   FOR UPDATE;

  IF p_filing_kind = 'SUPPLIER_WHT' THEN
    SELECT
      ledger.round_half_up_div(COALESCE(SUM(gross_payment_inc_vat_agorot) FILTER (WHERE NOT is_dividend), 0)::numeric, 100) AS g_non,
      ledger.round_half_up_div(COALESCE(SUM(tax_withheld_agorot)          FILTER (WHERE NOT is_dividend), 0)::numeric, 100) AS t_non,
      ledger.round_half_up_div(COALESCE(SUM(gross_payment_inc_vat_agorot) FILTER (WHERE is_dividend),     0)::numeric, 100) AS g_div,
      ledger.round_half_up_div(COALESCE(SUM(tax_withheld_agorot)          FILTER (WHERE is_dividend),     0)::numeric, 100) AS t_div,
      ledger.round_half_up_div(COALESCE(SUM(vat_reg6a_agorot), 0)::numeric, 100) AS v6a
      INTO v_agg
      FROM ledger.withholding_tax_ledger
     WHERE tenant_id = p_tenant_id
       AND tax_year = p_tax_year
       AND tax_month = p_tax_month
       AND NOT (deduction_type_code = '08' AND COALESCE(bank_withheld_tax_agorot, 0) <> 0);

    UPDATE ledger.form102_filings
       SET status                  = 'LOCKED',
           filed_gross_non_div_nis = v_agg.g_non,
           filed_tax_non_div_nis   = v_agg.t_non,
           filed_gross_div_nis     = v_agg.g_div,
           filed_tax_div_nis       = v_agg.t_div,
           filed_vat_reg6a_nis     = v_agg.v6a,
           shaam_receipt_id        = p_shaam_receipt_id,
           lock_approval_token_id  = p_approval_token_id,
           locked_by               = p_actor_user_id,
           locked_at               = now(),
           revision                = revision + 1
     WHERE tenant_id = p_tenant_id AND id = v_filing_id;
  ELSE
    UPDATE ledger.form102_filings
       SET status = 'LOCKED', shaam_receipt_id = p_shaam_receipt_id,
           lock_approval_token_id = p_approval_token_id, locked_by = p_actor_user_id,
           locked_at = now(), revision = revision + 1
     WHERE tenant_id = p_tenant_id AND id = v_filing_id;
  END IF;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'FORM102_LOCKED', 'form102_filings', v_filing_id, p_actor_user_id, NULL, NULL,
    jsonb_build_object('filing_kind', p_filing_kind, 'tax_year', p_tax_year, 'tax_month', p_tax_month)
  );

  RETURN v_filing_id;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.lock_vat_period(p_tenant_id uuid, p_vat_report_period character, p_actor_user_id uuid, p_allow_stale_6m boolean DEFAULT false, p_api_key_id uuid DEFAULT NULL::uuid)
 RETURNS integer
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant    UUID := ledger.current_tenant_id();
  v_period_ids    UUID[];
  v_max_end       DATE;
  v_pending_cnt   INT;
  v_bad_mc        RECORD;
  v_stale_cnt     INT;
  v_locked_cnt    INT;
  v_override_tok  UUID;
BEGIN
  PERFORM ledger.l6_guard_irreversible('LOCK_VAT_PERIOD', 'vat.lock_period');   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  PERFORM 1 FROM ledger.users
   WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR KEY SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Actor user % missing or inactive', p_actor_user_id USING ERRCODE = '42501';
  END IF;

  SELECT array_agg(id ORDER BY id), MAX(end_date)
    INTO v_period_ids, v_max_end
    FROM (
      SELECT id, end_date
        FROM ledger.fiscal_periods
       WHERE tenant_id = p_tenant_id
         AND vat_report_period = p_vat_report_period
       ORDER BY id
       FOR UPDATE
    ) locked_fp;

  IF v_period_ids IS NULL OR cardinality(v_period_ids) = 0 THEN
    RAISE EXCEPTION 'No fiscal_periods found for vat_report_period %', p_vat_report_period USING ERRCODE = 'P0002';
  END IF;

  SELECT COUNT(*) INTO v_pending_cnt
    FROM ledger.documents
   WHERE tenant_id = p_tenant_id
     AND vat_period_id = ANY(v_period_ids)
     AND status = 'PENDING_SHAAM';

  IF v_pending_cnt > 0 THEN
    RAISE EXCEPTION 'PENDING_SHAAM_BLOCKS_VAT_LOCK: % PENDING_SHAAM document(s) exist in VAT period %',
      v_pending_cnt, p_vat_report_period
      USING ERRCODE = '23514';
  END IF;

  FOR v_bad_mc IN
    WITH posted_facts AS (
      SELECT jvf.*
        FROM ledger.journal_vat_facts jvf
        JOIN ledger.journal_entries je
          ON je.tenant_id = jvf.tenant_id AND je.id = jvf.journal_entry_id
       WHERE jvf.tenant_id = p_tenant_id
         AND jvf.vat_period_id = ANY(v_period_ids)
         AND je.status = 'POSTED'
         AND jvf.pcn874_tx_type IN ('M', 'C')
         AND COALESCE(jvf.storno_reason, '') <> 'ALLOCATION_REJECTED'
    )
    SELECT
      counterparty_vat_id,
      doc_ref,
      COALESCE(SUM(vat_deductible_agorot) FILTER (WHERE pcn874_tx_type = 'M'), 0) AS m_vat,
      COALESCE(SUM(vat_deductible_agorot) FILTER (WHERE pcn874_tx_type = 'C'), 0) AS c_vat
      FROM posted_facts
     GROUP BY counterparty_vat_id, doc_ref
    HAVING COALESCE(SUM(vat_deductible_agorot) FILTER (WHERE pcn874_tx_type = 'C'), 0)
         > COALESCE(SUM(vat_deductible_agorot) FILTER (WHERE pcn874_tx_type = 'M'), 0)
  LOOP
    RAISE EXCEPTION 'PCN874_215_MC_MISMATCH: Self-invoice C vat (%) exceeds M vat (%) for supplier % ref %',
      v_bad_mc.c_vat, v_bad_mc.m_vat, v_bad_mc.counterparty_vat_id, v_bad_mc.doc_ref
      USING ERRCODE = '23514';
  END LOOP;

  SELECT COUNT(*) INTO v_stale_cnt
    FROM ledger.journal_vat_facts jvf
    JOIN ledger.journal_entries je
      ON je.tenant_id = jvf.tenant_id AND je.id = jvf.journal_entry_id
   WHERE jvf.tenant_id = p_tenant_id
     AND jvf.vat_period_id = ANY(v_period_ids)
     AND je.status = 'POSTED'
     AND jvf.pcn874_tx_type IN ('T', 'K', 'R', 'P', 'H', 'C')
     AND jvf.doc_date < (v_max_end - INTERVAL '6 months')::date;

  IF v_stale_cnt > 0 THEN
    IF NOT p_allow_stale_6m THEN
      RAISE EXCEPTION 'PCN874_208_STALE_INPUT: % input VAT fact(s) older than 6 months before %', v_stale_cnt, v_max_end
        USING ERRCODE = '23514';
    END IF;

    -- REG-11 Governance: overriding 6-month stale inputs REQUIRES a valid unconsumed OVERRIDE_STALE_INPUT_6M token!
    SELECT id INTO v_override_tok
      FROM ledger.approval_tokens
     WHERE tenant_id = p_tenant_id
       AND action_type = 'OVERRIDE_STALE_INPUT_6M'
       AND target_id = v_period_ids[1]
       AND consumed_at IS NULL
       AND expires_at > now()
     ORDER BY created_at DESC
     LIMIT 1
     FOR UPDATE;

    IF v_override_tok IS NULL THEN
      RAISE EXCEPTION 'PCN874_208_OVERRIDE_TOKEN_REQUIRED: Overriding % stale (>6m) input VAT facts requires an active OVERRIDE_STALE_INPUT_6M approval_token',
        v_stale_cnt
        USING ERRCODE = '42501';
    END IF;

    UPDATE ledger.approval_tokens SET consumed_at = now()
     WHERE tenant_id = p_tenant_id AND id = v_override_tok;

    PERFORM ledger.append_audit_event(
      p_tenant_id, 'VAT_STALE_6M_OVERRIDE', 'fiscal_periods', v_period_ids[1],
      p_actor_user_id, NULL, p_api_key_id,
      jsonb_build_object('vat_report_period', p_vat_report_period, 'stale_count', v_stale_cnt, 'approval_token_id', v_override_tok)
    );
  END IF;

  UPDATE ledger.fiscal_periods
     SET vat_status    = 'LOCKED',
         vat_locked_at = COALESCE(vat_locked_at, now()),
         vat_locked_by = COALESCE(vat_locked_by, p_actor_user_id)
   WHERE tenant_id = p_tenant_id
     AND id = ANY(v_period_ids)
     AND vat_status = 'OPEN';

  GET DIAGNOSTICS v_locked_cnt = ROW_COUNT;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'VAT_PERIOD_LOCKED', 'fiscal_periods', v_period_ids[1],
    p_actor_user_id, NULL, p_api_key_id,
    jsonb_build_object('vat_report_period', p_vat_report_period, 'periods_locked', v_locked_cnt)
  );

  RETURN v_locked_cnt;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.mark_sec40b_outage_log_transmitted(p_tenant_id uuid, p_log_id uuid, p_new_status text, p_shaam_ack_ref text, p_actor_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_row        ledger.shaam_outage_invoice_log%ROWTYPE;
  v_ack_digits TEXT;
BEGIN
  PERFORM ledger.l6_guard_irreversible('MARK_SEC40B_OUTAGE_LOG_TRANSMITTED', 'shaam.transmit');   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT * INTO v_row
    FROM ledger.shaam_outage_invoice_log
   WHERE tenant_id = p_tenant_id AND id = p_log_id
   FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'shaam_outage_invoice_log % not found', p_log_id USING ERRCODE = 'P0002';
  END IF;

  -- Enforce strict state transitions: only QUEUED_FOR_RECOVERY | FAILED_RETRY | TRANSMITTED may transition (ACKNOWLEDGED is terminal!)
  IF v_row.transmission_status NOT IN ('QUEUED_FOR_RECOVERY', 'FAILED_RETRY', 'TRANSMITTED')
     OR p_new_status NOT IN ('TRANSMITTED', 'ACKNOWLEDGED', 'FAILED_RETRY', 'REFUSED_NEEDS_DECISION') THEN
    RAISE EXCEPTION 'SEC40B_INVALID_STATE_TRANSITION: Cannot transition Sec 40b outage log % -> %',
      v_row.transmission_status, COALESCE(p_new_status, 'NULL')
      USING ERRCODE = '23514';
  END IF;

  IF p_new_status = 'ACKNOWLEDGED' THEN
    v_ack_digits := regexp_replace(COALESCE(p_shaam_ack_ref, ''), '\D', '', 'g');
    IF length(v_ack_digits) < 9 OR v_ack_digits ~ '^0+$' THEN
      RAISE EXCEPTION 'SEC40B_ACK_REF_REQUIRED: ACKNOWLEDGED status requires a >=9-digit non-zero SHAAM confirmation number (got %)',
        COALESCE(p_shaam_ack_ref, 'NULL')
        USING ERRCODE = '23514';
    END IF;
  END IF;

  UPDATE ledger.shaam_outage_invoice_log
     SET transmission_status = p_new_status,
         transmitted_at      = now(),
         shaam_ack_ref       = CASE WHEN p_new_status = 'ACKNOWLEDGED' THEN p_shaam_ack_ref ELSE shaam_ack_ref END,
         retry_count         = CASE WHEN p_new_status = 'FAILED_RETRY' THEN retry_count + 1 ELSE retry_count END,
         last_error_msg      = CASE WHEN p_new_status IN ('FAILED_RETRY', 'REFUSED_NEEDS_DECISION') THEN p_shaam_ack_ref ELSE NULL END
   WHERE tenant_id = p_tenant_id AND id = p_log_id;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'SEC40B_OUTAGE_LOG_FLUSHED', 'shaam_outage_invoice_log', p_log_id,
    p_actor_id, NULL, NULL,
    jsonb_build_object('prev_status', v_row.transmission_status, 'status', p_new_status, 'ack_ref', p_shaam_ack_ref)
  );
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.read_security_audit_log(p_tenant_id uuid, p_limit integer DEFAULT 100, p_offset integer DEFAULT 0)
 RETURNS TABLE(id uuid, chain_seq bigint, actor_id uuid, actor_label character varying, occurred_at timestamp with time zone, resource_component character varying, access_kind text, row_count integer, record_ids text[], outcome text, dlp_anomaly_flag boolean, retain_until date)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant    UUID := ledger.current_tenant_id();
  v_session_actor UUID;
  v_read_ids      TEXT[];
  v_lim           INTEGER := LEAST(GREATEST(COALESCE(p_limit, 100), 1), 500);
  v_off           INTEGER := GREATEST(COALESCE(p_offset, 0), 0);
BEGIN
  PERFORM ledger.l6_guard('reports.security_audit_log');   -- L6 phase 2 (S1): READ
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  -- Fail closed (Reg. 10): audited security log reader MUST have a guard-bound session actor in ledger._session_auth_contexts!
  SELECT actor_user_id INTO v_session_actor
    FROM ledger._session_auth_contexts
   WHERE backend_pid = pg_backend_pid()
     AND tx_id = pg_current_xact_id()
     AND tenant_id = p_tenant_id;

  IF v_session_actor IS NULL THEN
    RAISE EXCEPTION 'SECURITY_ACTOR_CONTEXT_MISSING: Transaction must call bind_authenticated_session(tenant_id, api_key) before reading security_audit_log'
      USING ERRCODE = '42501';
  END IF;

  SELECT COALESCE(array_agg(sub.id::text ORDER BY sub.chain_seq DESC), '{}'::text[])
    INTO v_read_ids
    FROM (
      SELECT s.id, s.chain_seq
        FROM ledger.security_audit_log s
       WHERE s.tenant_id = p_tenant_id
       ORDER BY s.chain_seq DESC
       LIMIT v_lim OFFSET v_off
    ) sub;

  PERFORM ledger.log_security_access(
    p_tenant_id, v_session_actor, NULL, 'SECURITY_AUDIT_LOG_READ', 'READ',
    cardinality(v_read_ids), v_read_ids, 'ALLOW', NULL, NULL
  );

  RETURN QUERY
  SELECT s.id, s.chain_seq, s.actor_id, s.actor_label, s.occurred_at,
         s.resource_component, s.access_kind, s.row_count, s.record_ids,
         s.outcome, s.dlp_anomaly_flag, s.retain_until
    FROM ledger.security_audit_log s
   WHERE s.tenant_id = p_tenant_id
   ORDER BY s.chain_seq DESC
   LIMIT v_lim OFFSET v_off;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.record_annual_return_s131(p_tenant_id uuid, p_tax_year smallint, p_form_type text, p_submission_receipt_ref character varying, p_actor_id uuid, p_submission_proof_sha256 bytea DEFAULT NULL::bytea, p_approval_token_id uuid DEFAULT NULL::uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant    UUID := ledger.current_tenant_id();
  v_tenant_env    TEXT;
  v_session_actor UUID;
  v_tok           RECORD;
  v_id            UUID := ledger.gen_uuid_v7();
BEGIN
  PERFORM ledger.l6_guard_irreversible('RECORD_ANNUAL_RETURN_S131', 'reports.file_annual_return');   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  SELECT environment INTO v_tenant_env FROM ledger.tenants WHERE id = p_tenant_id;
  IF length(btrim(COALESCE(p_submission_receipt_ref, ''))) < 6 THEN
    RAISE EXCEPTION 'S131_RECEIPT_REF_INVALID: Section 131 filing requires a valid ITA submission_receipt_ref (>=6 chars)'
      USING ERRCODE = '23514';
  END IF;
  IF p_submission_proof_sha256 IS NOT NULL AND octet_length(p_submission_proof_sha256) <> 32 THEN
    RAISE EXCEPTION 'S131_PROOF_HASH_INVALID: submission_proof_sha256 must be 32 bytes'
      USING ERRCODE = '23514';
  END IF;
  -- REG-04 Annex F: In LIVE, Section 131 filing requires a guard-verified session actor + BOTH a 32-byte ITA receipt artifact hash
  -- AND a validated, unconsumed, second-person FILE_ANNUAL_RETURN_S131 approval token bound to tenant & proof hash!
  IF v_tenant_env = 'LIVE' THEN
    v_session_actor := ledger.current_verified_session_actor(p_tenant_id);
    IF v_session_actor IS NULL THEN
      RAISE EXCEPTION 'SECURITY_ACTOR_CONTEXT_MISSING: LIVE Section 131 filing requires ledger.bind_authenticated_session()'
        USING ERRCODE = '42501';
    END IF;
    IF p_actor_id IS NULL OR p_actor_id <> v_session_actor THEN
      RAISE EXCEPTION 'SECURITY_ACTOR_SPOOFING_REJECTED: Caller actor_id does not match guard-verified session actor'
        USING ERRCODE = '42501';
    END IF;
    IF p_submission_proof_sha256 IS NULL OR p_approval_token_id IS NULL THEN
      RAISE EXCEPTION 'S131_EVIDENCE_AND_APPROVAL_REQUIRED: LIVE Section 131 filing requires BOTH a 32-byte ITA submission_proof_sha256 artifact hash AND a second-person FILE_ANNUAL_RETURN_S131 approval_token_id'
        USING ERRCODE = '23514';
    END IF;
  END IF;
  IF p_approval_token_id IS NOT NULL THEN
    SELECT action_type, target_id, payload_sha256, approved_by, consumed_at, expires_at
      INTO v_tok
      FROM ledger.approval_tokens
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
     FOR UPDATE;
    IF NOT FOUND
       OR v_tok.action_type <> 'FILE_ANNUAL_RETURN_S131'
       OR v_tok.target_id <> p_tenant_id
       OR v_tok.consumed_at IS NOT NULL
       OR v_tok.expires_at <= now()
       OR v_tok.approved_by = COALESCE(v_session_actor, p_actor_id) THEN
      RAISE EXCEPTION 'S131_APPROVAL_TOKEN_INVALID: Section 131 approval token must be an active, unconsumed, second-person FILE_ANNUAL_RETURN_S131 token for this tenant'
        USING ERRCODE = '42501';
    END IF;
    IF p_submission_proof_sha256 IS NOT NULL
       AND v_tok.payload_sha256 <> digest(
         convert_to(p_tenant_id::text || '|' || p_tax_year::text || '|' || p_form_type || '|' || encode(p_submission_proof_sha256, 'hex'), 'UTF8'),
         'sha256'
       ) THEN
      RAISE EXCEPTION 'S131_APPROVAL_TOKEN_PAYLOAD_MISMATCH: Section 131 approval token payload_sha256 does not bind to (tenant, tax_year, form_type, submission_proof_sha256)'
        USING ERRCODE = '42501';
    END IF;
    UPDATE ledger.approval_tokens SET consumed_at = now()
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;
  END IF;
  INSERT INTO ledger.annual_tax_return_filings (
    id, tenant_id, tax_year, form_type, filing_status, submission_receipt_ref,
    submission_proof_sha256, approval_token_id, filed_at, filed_by
  ) VALUES (
    v_id, p_tenant_id, p_tax_year, p_form_type, 'FILED', btrim(p_submission_receipt_ref),
    p_submission_proof_sha256, p_approval_token_id, now(), p_actor_id
  );
  PERFORM ledger.append_audit_event(
    p_tenant_id, 'ANNUAL_RETURN_S131_FILED', 'annual_tax_return_filings', v_id,
    p_actor_id, NULL, NULL, jsonb_build_object(
      'tax_year', p_tax_year, 'form_type', p_form_type, 'receipt', btrim(p_submission_receipt_ref),
      'proof_sha256', CASE WHEN p_submission_proof_sha256 IS NOT NULL THEN encode(p_submission_proof_sha256, 'hex') ELSE NULL END,
      'approval_token_id', p_approval_token_id
    )
  );
  RETURN v_id;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.record_on_demand_backup_verification(p_tenant_id uuid, p_actor_id uuid, p_primary_region text, p_offsite_region text, p_archive_sha256 character, p_restore_passed boolean, p_restored_table_count integer, p_restored_row_count bigint, p_audit_chain_verified boolean, p_report_pdf_sha256 character DEFAULT NULL::bpchar)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_ref_id     UUID := ledger.gen_uuid_v7();
BEGIN
  PERFORM ledger.l6_guard('ledger.backup_verification');   -- L6 phase 2 (S1): WRITE
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  IF p_primary_region IS NULL OR p_offsite_region IS NULL OR p_primary_region = p_offsite_region THEN
    RAISE EXCEPTION 'REG05_INVALID_BACKUP_REGIONS: Primary and offsite regions must be distinct non-empty regions'
      USING ERRCODE = '23514';
  END IF;

  PERFORM ledger.append_audit_event(
    p_tenant_id,
    'ON_DEMAND_BACKUP_VERIFIED',
    'quarterly_backup_verifications',
    v_ref_id,
    p_actor_id,
    NULL,
    NULL,
    jsonb_build_object(
      'backup_kind', 'ON_DEMAND',
      'primary_region', p_primary_region,
      'offsite_region', p_offsite_region,
      'archive_sha256', p_archive_sha256,
      'restore_passed', p_restore_passed,
      'restored_table_count', p_restored_table_count,
      'restored_row_count', p_restored_row_count,
      'audit_chain_verified', p_audit_chain_verified,
      'report_pdf_sha256', p_report_pdf_sha256
    )
  );
  RETURN v_ref_id;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.record_security_audit_head_anchor(p_tenant_id uuid, p_external_worm_ref text, p_expected_total_rows bigint DEFAULT NULL::bigint, p_expected_head_hash bytea DEFAULT NULL::bytea)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_cur_cnt    BIGINT;
  v_cur_head   BYTEA;
  v_next_aseq  BIGINT;
  v_hmac_key   BYTEA;
  v_anchor_mac BYTEA;
  v_id         UUID := ledger.gen_uuid_v7();
BEGIN
  PERFORM ledger.l6_guard('ledger.audit_anchor');   -- L6 phase 2 (S1): WRITE
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('sec_audit:' || p_tenant_id::text));

  SELECT COUNT(*)::bigint, COALESCE((
    SELECT row_hash FROM ledger.security_audit_log
     WHERE tenant_id = p_tenant_id
     ORDER BY chain_seq DESC LIMIT 1
  ), decode(repeat('00', 32), 'hex'))
    INTO v_cur_cnt, v_cur_head
    FROM ledger.security_audit_log
   WHERE tenant_id = p_tenant_id;

  IF p_expected_total_rows IS NOT NULL AND p_expected_total_rows <> v_cur_cnt THEN
    RAISE EXCEPTION 'REG21_HEAD_ANCHOR_COUNT_MISMATCH: expected %, actual %', p_expected_total_rows, v_cur_cnt USING ERRCODE = '23514';
  END IF;
  IF p_expected_head_hash IS NOT NULL AND p_expected_head_hash <> v_cur_head THEN
    RAISE EXCEPTION 'REG21_HEAD_ANCHOR_HASH_MISMATCH' USING ERRCODE = '23514';
  END IF;

  SELECT COALESCE(MAX(anchor_seq), 0) + 1 INTO v_next_aseq
    FROM ledger.security_audit_head_anchors WHERE tenant_id = p_tenant_id;

  v_hmac_key := ledger._security_audit_hmac_key(p_tenant_id);
  v_anchor_mac := hmac(
    v_cur_head || convert_to(p_tenant_id::text || '|' || v_next_aseq::text || '|' || v_cur_cnt::text || '|' || p_external_worm_ref, 'UTF8'),
    v_hmac_key,
    'sha256'
  );

  INSERT INTO ledger.security_audit_head_anchors (
    id, tenant_id, anchor_seq, expected_total_rows, expected_head_hash, anchor_hmac, external_worm_ref
  ) VALUES (
    v_id, p_tenant_id, v_next_aseq, v_cur_cnt, v_cur_head, v_anchor_mac, p_external_worm_ref
  );

  RETURN v_id;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.record_statutory_export(p_tenant_id uuid, p_export_type text, p_primary_id_15 character, p_export_dir_ts character, p_export_path character varying, p_period_from date, p_period_to date, p_record_counts jsonb, p_summary_totals jsonb, p_file_sha256_map jsonb, p_actor_user_id uuid, p_api_key_id uuid DEFAULT NULL::uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_export_id  UUID := ledger.gen_uuid_v7();
  v_tenant_env TEXT;
  v_meta       RECORD;
  v_head_hash  BYTEA;
  v_ini_hex    TEXT;
  v_bkmv_hex   TEXT;
  v_pkg_hex    TEXT;
  v_calc_pkg   TEXT;
BEGIN
  PERFORM ledger.l6_guard_irreversible('RECORD_STATUTORY_EXPORT', 'reports.statutory_export');   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT environment INTO v_tenant_env FROM ledger.tenants WHERE id = p_tenant_id;
  IF v_tenant_env IS DISTINCT FROM 'LIVE' THEN
    RAISE EXCEPTION 'STATUTORY_EXPORT_FORBIDDEN_IN_SANDBOX: Cannot record statutory_exports on non-LIVE tenant'
      USING ERRCODE = '23514';
  END IF;

  IF p_export_type = 'OPEN_FORMAT_131' THEN
    IF p_primary_id_15 IS NULL OR btrim(p_primary_id_15) !~ '^[0-9]{15}$' THEN
      RAISE EXCEPTION 'REG07_PRIMARY_ID_15_REQUIRED: OPEN_FORMAT_131 export requires a valid 15-digit primary_id_15'
        USING ERRCODE = '23514';
    END IF;
    v_ini_hex  := lower(btrim(COALESCE(p_file_sha256_map->>'INI.TXT', '')));
    v_bkmv_hex := lower(btrim(COALESCE(p_file_sha256_map->>'BKMVDATA.TXT', '')));
    v_pkg_hex  := lower(btrim(COALESCE(p_file_sha256_map->>'PACKAGE', '')));
    IF v_ini_hex !~ '^[0-9a-f]{64}$'
       OR v_bkmv_hex !~ '^[0-9a-f]{64}$'
       OR lower(btrim(COALESCE(p_file_sha256_map->>'BKMVDATA.ZIP', ''))) !~ '^[0-9a-f]{64}$'
       OR v_pkg_hex !~ '^[0-9a-f]{64}$' THEN
      RAISE EXCEPTION 'REG07_EXPORT_HASH_MAP_INCOMPLETE: OPEN_FORMAT_131 file_sha256_map requires 64-hex INI.TXT, BKMVDATA.TXT, BKMVDATA.ZIP, and PACKAGE hashes'
        USING ERRCODE = '23514';
    END IF;
    v_calc_pkg := encode(digest(convert_to('INI.TXT:' || v_ini_hex || E'\nBKMVDATA.TXT:' || v_bkmv_hex, 'UTF8'), 'sha256'), 'hex');
    IF v_pkg_hex <> v_calc_pkg THEN
      RAISE EXCEPTION 'REG07_PACKAGE_HASH_MISMATCH: file_sha256_map.PACKAGE (%) does not match canonical package hash (%)', v_pkg_hex, v_calc_pkg
        USING ERRCODE = '23514';
    END IF;
  END IF;

  SELECT registered_edition, build_id INTO v_meta
    FROM ledger.software_release_metadata
   WHERE id = true;

  SELECT last_hash INTO v_head_hash
    FROM ledger.audit_chain_heads
   WHERE tenant_id = p_tenant_id
   FOR SHARE;

  INSERT INTO ledger.statutory_exports (
    id, tenant_id, export_type, primary_id_15, export_dir_timestamp, export_path,
    period_from, period_to, registered_edition, build_id,
    record_counts, summary_totals, file_sha256_map, audit_chain_head_hash,
    exported_by
  ) VALUES (
    v_export_id, p_tenant_id, p_export_type, p_primary_id_15, p_export_dir_ts, p_export_path,
    p_period_from, p_period_to, v_meta.registered_edition, v_meta.build_id,
    p_record_counts, p_summary_totals, p_file_sha256_map, v_head_hash,
    p_actor_user_id
  );

  PERFORM ledger.append_audit_event(
    p_tenant_id,
    'STATUTORY_EXPORT_RECORDED',
    'statutory_exports',
    v_export_id,
    p_actor_user_id,
    NULL,
    p_api_key_id,
    jsonb_build_object('export_type', p_export_type, 'primary_id_15', p_primary_id_15)
  );

  RETURN v_export_id;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.record_statutory_transmission(p_tenant_id uuid, p_export_id uuid, p_transmission_status text, p_submission_receipt_ref character varying, p_submission_proof_sha256 bytea, p_actor_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_cur        ledger.statutory_exports%ROWTYPE;
BEGIN
  PERFORM ledger.l6_guard_irreversible('RECORD_STATUTORY_TRANSMISSION', 'shaam.transmit');   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT * INTO v_cur
    FROM ledger.statutory_exports
   WHERE tenant_id = p_tenant_id AND id = p_export_id
   FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'statutory_exports % not found', p_export_id USING ERRCODE = 'P0002';
  END IF;

  -- Enforce strict forward-only state machine: GENERATED -> TRANSMITTED -> ACCEPTED|REJECTED!
  IF NOT (
    (v_cur.transmission_status = 'GENERATED'   AND p_transmission_status = 'TRANSMITTED')
    OR (v_cur.transmission_status = 'TRANSMITTED' AND p_transmission_status IN ('ACCEPTED', 'REJECTED'))
  ) THEN
    RAISE EXCEPTION 'STATUTORY_TRANSMISSION_INVALID_TRANSITION: Cannot transition % -> % (allowed: GENERATED->TRANSMITTED->ACCEPTED|REJECTED)',
      v_cur.transmission_status, p_transmission_status
      USING ERRCODE = '23514';
  END IF;

  -- REG-04/12: TRANSMITTED requires a real submission_receipt_ref (>=6 chars) AND 32-byte submission_proof_sha256!
  IF p_transmission_status = 'TRANSMITTED' THEN
    IF length(btrim(COALESCE(p_submission_receipt_ref, v_cur.submission_receipt_ref, ''))) < 6 THEN
      RAISE EXCEPTION 'chk_statutory_exports_transmission_proof: TRANSMITTED requires non-empty submission_receipt_ref (>=6 chars)'
        USING ERRCODE = '23514';
    END IF;
    IF COALESCE(p_submission_proof_sha256, v_cur.submission_proof_sha256) IS NULL
       OR octet_length(COALESCE(p_submission_proof_sha256, v_cur.submission_proof_sha256)) <> 32 THEN
      RAISE EXCEPTION 'STATUTORY_TRANSMISSION_PROOF_HASH_REQUIRED: TRANSMITTED requires 32-byte submission_proof_sha256'
        USING ERRCODE = '23514';
    END IF;
  END IF;

  UPDATE ledger.statutory_exports
     SET transmission_status     = p_transmission_status,
         submission_receipt_ref  = COALESCE(p_submission_receipt_ref, submission_receipt_ref),
         submitted_at            = CASE WHEN p_transmission_status IN ('TRANSMITTED','ACCEPTED') THEN COALESCE(submitted_at, now()) ELSE submitted_at END,
         submission_proof_sha256 = COALESCE(p_submission_proof_sha256, submission_proof_sha256)
   WHERE tenant_id = p_tenant_id AND id = p_export_id;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'STATUTORY_EXPORT_TRANSMITTED', 'statutory_exports', p_export_id,
    p_actor_id, NULL, NULL,
    jsonb_build_object('prev_status', v_cur.transmission_status, 'status', p_transmission_status, 'receipt_ref', COALESCE(p_submission_receipt_ref, v_cur.submission_receipt_ref))
  );
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.reissue_reverse_charge_action3(p_tenant_id uuid, p_pending_doc_id uuid, p_consent_ref text, p_zero_vat_rule_id uuid, p_actor_user_id uuid, p_special_alloc_no character varying DEFAULT NULL::character varying, p_approval_token_id uuid DEFAULT NULL::uuid)
 RETURNS TABLE(new_doc_id uuid, new_doc_no character varying, new_je_no bigint)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant    UUID := ledger.current_tenant_id();
  v_orig          RECORD;
  v_orig_alloc    ledger.shaam_allocations%ROWTYPE;
  v_tok           RECORD;
  v_zero_rule     RECORD;
  v_series_305_id UUID;
  v_new_id        UUID := ledger.gen_uuid_v7();
  v_fin           RECORD;
  v_a3_payload    JSONB;
  v_next_att      INT;
BEGIN
  PERFORM ledger.l6_guard_irreversible('REISSUE_REVERSE_CHARGE_ACTION3', 'vat.reverse_charge');   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  IF p_consent_ref IS NULL OR trim(p_consent_ref) = '' THEN
    RAISE EXCEPTION 'REVERSE_CHARGE_CONSENT_REQUIRED' USING ERRCODE = '23514';
  END IF;

  -- (2) Require document-bound, single-use SHAAM_DECISION approval token!
  IF p_approval_token_id IS NULL THEN
    RAISE EXCEPTION 'SHAAM_DECISION_TOKEN_REQUIRED: Reverse-charge action=3 requires a valid document-bound SHAAM_DECISION approval token'
      USING ERRCODE = '42501';
  END IF;

  SELECT action_type, target_id, consumed_at, expires_at INTO v_tok
    FROM ledger.approval_tokens
   WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
   FOR UPDATE;

  IF NOT FOUND
     OR v_tok.action_type <> 'SHAAM_DECISION'
     OR v_tok.target_id IS NULL
     OR v_tok.target_id <> p_pending_doc_id
     OR v_tok.consumed_at IS NOT NULL
     OR v_tok.expires_at <= now() THEN
    RAISE EXCEPTION 'INVALID_SHAAM_DECISION_TOKEN: Approval token % is invalid, wrong/missing target_id, expired, or already consumed', p_approval_token_id
      USING ERRCODE = '42501';
  END IF;

  -- (3) Require p_zero_vat_rule_id to be an OUTPUT VAT rule with statutory_rate_bps = 0!
  SELECT id, direction, statutory_rate_bps INTO v_zero_rule
    FROM ledger.vat_rules
   WHERE tenant_id = p_tenant_id AND id = p_zero_vat_rule_id;

  IF NOT FOUND OR v_zero_rule.direction <> 'OUTPUT' OR v_zero_rule.statutory_rate_bps <> 0 THEN
    RAISE EXCEPTION 'SHAAM_ACTION3_REQUIRES_ZERO_OUTPUT_VAT_RULE: p_zero_vat_rule_id % must be an OUTPUT vat_rule with statutory_rate_bps = 0', p_zero_vat_rule_id
      USING ERRCODE = '23514';
  END IF;

  SELECT * INTO v_orig FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_pending_doc_id FOR UPDATE;
  IF NOT FOUND
     OR v_orig.doc_type NOT IN ('305','310')
     OR NOT (v_orig.status = 'PENDING_SHAAM' OR (v_orig.status = 'FINALIZED' AND v_orig.mandatory_print_legend_code = 'OUTAGE_40B')) THEN
    RAISE EXCEPTION 'action=3 Reverse Charge requires a PENDING_SHAAM or OUTAGE_40B FINALIZED 305/310 document (got % / %)',
      COALESCE(v_orig.doc_type, 'NULL'), COALESCE(v_orig.status, 'NULL')
      USING ERRCODE = '23514';
  END IF;

  SELECT * INTO v_orig_alloc
    FROM ledger.shaam_allocations
   WHERE tenant_id = p_tenant_id AND document_id = p_pending_doc_id
   ORDER BY attempt_no DESC
   LIMIT 1;

  -- (1) Sec 47(a2) option 3 is strictly a response to an actual SHAAM refusal (REFUSED_460 / REFUSED_461)!
  IF v_orig_alloc.id IS NULL OR v_orig_alloc.status NOT IN ('REFUSED_460', 'REFUSED_461') THEN
    RAISE EXCEPTION 'SHAAM_ACTION3_REQUIRES_REFUSAL: Reverse-charge action=3 requires prior REFUSED_460 or REFUSED_461 SHAAM refusal (latest status=%)',
      COALESCE(v_orig_alloc.status, 'NONE')
      USING ERRCODE = '23514';
  END IF;

  -- (4) Resolve active default series for doc_type '305' (fixes refused 310 consolidated invoice FK mismatch!)
  SELECT id INTO v_series_305_id
    FROM ledger.document_series
   WHERE tenant_id = p_tenant_id
     AND doc_type = '305'
     AND is_active = true
   ORDER BY is_default DESC, id ASC
   LIMIT 1;

  IF v_series_305_id IS NULL THEN
    RAISE EXCEPTION 'No active document_series found for doc_type 305' USING ERRCODE = 'P0002';
  END IF;

  -- Consume SHAAM_DECISION token
  UPDATE ledger.approval_tokens SET consumed_at = now()
   WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;

  -- Step 1: Cancel original PENDING_SHAAM document (1228=1, 0 GL), OR for FINALIZED OUTAGE_40B issue an offsetting 330 credit note!
  IF v_orig.status = 'PENDING_SHAAM' THEN
    UPDATE ledger.documents
       SET status = 'CANCELLED_BEFORE_ISSUE', is_cancelled_1228 = true
     WHERE tenant_id = p_tenant_id AND id = p_pending_doc_id;
  ELSE
    DECLARE
      v_cn_id UUID := ledger.gen_uuid_v7();
      v_s330  UUID;
    BEGIN
      SELECT id INTO v_s330
        FROM ledger.document_series
       WHERE tenant_id = p_tenant_id AND doc_type = '330' AND is_active = true
       ORDER BY is_default DESC, id ASC LIMIT 1;
      INSERT INTO ledger.documents (
        id, tenant_id, doc_type, series_id, branch_id, status,
        customer_id, shipping_address_id, payment_term_id, original_document_id, credit_reason,
        doc_date, posting_date, value_date, vat_period_id, tax_point_date,
        currency_code, fx_rate_micros, fx_rate_unit, fx_total_minor,
        amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
        amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot,
        notes, created_by
      ) VALUES (
        v_cn_id, p_tenant_id, '330', v_s330, v_orig.branch_id, 'DRAFT',
        v_orig.customer_id, v_orig.shipping_address_id, v_orig.payment_term_id, v_orig.id, 'SHAAM_OUTAGE_40B_REFUSAL_REISSUE',
        v_orig.doc_date, v_orig.posting_date, v_orig.value_date, v_orig.vat_period_id, v_orig.tax_point_date,
        v_orig.currency_code, v_orig.fx_rate_micros, v_orig.fx_rate_unit, v_orig.fx_total_minor,
        v_orig.amount_before_discount_agorot, v_orig.doc_discount_agorot, v_orig.rounding_adjustment_agorot,
        v_orig.amount_after_discount_agorot, v_orig.vat_amount_agorot, v_orig.total_inc_vat_agorot,
        left('זיכוי ביטול 40ב ' || COALESCE(v_orig.doc_no, ''), 100), p_actor_user_id
      );
      INSERT INTO ledger.document_lines (
        tenant_id, document_id, line_no, transaction_type, item_id, sku_snapshot, item_family_code,
        description, extended_description, trans_uom_desc, uom_factor_micros,
        quantity_scaled4, unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
        vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
      )
      SELECT
        p_tenant_id, v_cn_id, line_no, transaction_type, item_id, sku_snapshot, item_family_code,
        description, extended_description, trans_uom_desc, uom_factor_micros,
        quantity_scaled4, unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
        vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
        FROM ledger.document_lines
       WHERE tenant_id = p_tenant_id AND document_id = p_pending_doc_id
       ORDER BY line_no;
      PERFORM ledger.finalize_document(p_tenant_id, v_cn_id, p_actor_user_id);
    END;
  END IF;

  -- Step 2: Create NEW 305 at 0% VAT with is_reverse_charge=true & reverse_charge_consent_ref
  INSERT INTO ledger.documents (
    id, tenant_id, doc_type, series_id, branch_id, status,
    customer_id, shipping_address_id, payment_term_id,
    doc_date, posting_date, value_date, vat_period_id, tax_point_date,
    currency_code, fx_rate_micros, fx_rate_unit, fx_total_minor,
    amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
    amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot,
    is_reverse_charge, reverse_charge_consent_ref,
    mandatory_print_legend_code, supplier_allocation_number_full,
    notes, created_by
  ) VALUES (
    v_new_id, p_tenant_id, '305', v_series_305_id, v_orig.branch_id, 'DRAFT',
    v_orig.customer_id, v_orig.shipping_address_id, v_orig.payment_term_id,
    v_orig.doc_date, v_orig.posting_date, v_orig.value_date, v_orig.vat_period_id, v_orig.tax_point_date,
    v_orig.currency_code, v_orig.fx_rate_micros, v_orig.fx_rate_unit, v_orig.fx_total_minor,
    v_orig.amount_before_discount_agorot, v_orig.doc_discount_agorot, v_orig.rounding_adjustment_agorot,
    v_orig.amount_after_discount_agorot, 0, v_orig.amount_after_discount_agorot,
    true, p_consent_ref, 'REVERSE_CHARGE', p_special_alloc_no,
    left('היפוך חיוב ' || COALESCE(v_orig.doc_no, ''), 100), p_actor_user_id
  );

  INSERT INTO ledger.document_lines (
    tenant_id, document_id, line_no, transaction_type, item_id, sku_snapshot, item_family_code,
    description, extended_description, trans_uom_desc, uom_factor_micros,
    quantity_scaled4, unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
    vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
  )
  SELECT
    p_tenant_id, v_new_id, line_no, transaction_type, item_id, sku_snapshot, item_family_code,
    description, extended_description, trans_uom_desc, uom_factor_micros,
    quantity_scaled4, unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
    p_zero_vat_rule_id, 0, 0
    FROM ledger.document_lines
   WHERE tenant_id = p_tenant_id AND document_id = p_pending_doc_id
   ORDER BY line_no;

  INSERT INTO ledger.document_line_links (
    tenant_id, source_doc_id, target_doc_id, link_kind, linked_amount_agorot
  ) VALUES (
    p_tenant_id, p_pending_doc_id, v_new_id, 'REVERSE_CHARGE_REISSUE', v_orig.amount_after_discount_agorot
  );

  -- Finalize new 0% reverse-charge 305 (seller PCN874 emits S with vat=0 — NEVER M!)
  SELECT * INTO v_fin FROM ledger.finalize_document(p_tenant_id, v_new_id, p_actor_user_id);

  -- Step 3: Insert REVERSE_CHARGE_A3 outbox entry into shaam_allocations referencing original shaam_invoice_id!
  v_next_att := v_orig_alloc.attempt_no + 1;
  v_a3_payload := jsonb_build_object(
    'action', 3,
    'original_shaam_invoice_id', v_orig_alloc.shaam_invoice_id,
    'replacement_doc_id', v_new_id,
    'replacement_doc_no', v_fin.doc_no,
    'reverse_charge_consent_ref', p_consent_ref,
    'special_allocation_number', p_special_alloc_no
  );
  INSERT INTO ledger.shaam_allocations (
    tenant_id, shaam_invoice_id, attempt_no, document_id,
    request_kind, transport_outcome, status, payload_sha256,
    allocation_number_full, actor_user_id, decision_taken_by, decision_approval_token_id,
    decision_taken_at, request_payload
  ) VALUES (
    p_tenant_id, v_orig_alloc.shaam_invoice_id, v_next_att, v_new_id,
    'REVERSE_CHARGE_A3', 'NOT_SENT', 'QUEUED',
    digest(convert_to(v_a3_payload::text, 'UTF8'), 'sha256'),
    p_special_alloc_no, p_actor_user_id, p_actor_user_id, p_approval_token_id,
    now(), v_a3_payload
  );

  RETURN QUERY SELECT v_new_id, v_fin.doc_no, v_fin.journal_entry_no;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.set_tenant_feature_flag(p_tenant_id uuid, p_flag_key character varying, p_is_enabled boolean, p_actor_user_id uuid, p_approval_token_id uuid DEFAULT NULL::uuid)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_role       TEXT;
  v_tok        RECORD;
  v_flag_id    UUID;
BEGIN
  PERFORM ledger.l6_guard('ledger.tenant_settings');   -- L6 phase 2 (S1): WRITE
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT role INTO v_role FROM ledger.users
   WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR SHARE;
  IF NOT FOUND OR v_role NOT IN ('OWNER', 'BOOKKEEPER') THEN
    RAISE EXCEPTION 'Only active OWNER/BOOKKEEPER may change tenant feature flags' USING ERRCODE = '42501';
  END IF;

  IF p_approval_token_id IS NOT NULL THEN
    SELECT action_type, consumed_at, expires_at INTO v_tok
      FROM ledger.approval_tokens
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
     FOR UPDATE;
    IF NOT FOUND OR v_tok.action_type <> 'MANAGE_FEATURE_FLAGS' OR v_tok.consumed_at IS NOT NULL OR v_tok.expires_at <= now() THEN
      RAISE EXCEPTION 'Invalid MANAGE_FEATURE_FLAGS approval token' USING ERRCODE = '42501';
    END IF;
    UPDATE ledger.approval_tokens SET consumed_at = now()
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;
  END IF;

  INSERT INTO ledger.tenant_feature_flags (
    tenant_id, flag_key, is_enabled, opt_in_by, opt_in_at, approval_token_id, updated_at
  ) VALUES (
    p_tenant_id, p_flag_key, p_is_enabled, p_actor_user_id, now(), p_approval_token_id, now()
  )
  ON CONFLICT (tenant_id, flag_key) DO UPDATE
    SET is_enabled        = EXCLUDED.is_enabled,
        opt_in_by         = EXCLUDED.opt_in_by,
        opt_in_at         = EXCLUDED.opt_in_at,
        approval_token_id = COALESCE(EXCLUDED.approval_token_id, ledger.tenant_feature_flags.approval_token_id),
        updated_at        = now()
  RETURNING id INTO v_flag_id;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'FEATURE_FLAG_UPDATED', 'tenant_feature_flags', v_flag_id, p_actor_user_id, NULL, NULL,
    jsonb_build_object('flag_key', p_flag_key, 'is_enabled', p_is_enabled)
  );

  RETURN v_flag_id;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.set_tenant_lifecycle_status(p_tenant_id uuid, p_new_status text, p_actor_user_id uuid, p_approval_token_id uuid DEFAULT NULL::uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_role       TEXT;
  v_old_status TEXT;
  v_tok        RECORD;
BEGIN
  PERFORM ledger.l6_guard_irreversible('SET_TENANT_LIFECYCLE_STATUS', 'ledger.tenant_lifecycle');   -- L6 phase 2 (S1): IRR
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT lifecycle_status INTO v_old_status FROM ledger.tenants WHERE id = p_tenant_id FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'Tenant % not found', p_tenant_id USING ERRCODE = 'P0002'; END IF;

  SELECT role INTO v_role FROM ledger.users
   WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR SHARE;
  IF NOT FOUND OR v_role <> 'OWNER' THEN
    RAISE EXCEPTION 'Only active OWNER may change tenant lifecycle_status' USING ERRCODE = '42501';
  END IF;

  IF p_approval_token_id IS NOT NULL THEN
    SELECT action_type, consumed_at, expires_at INTO v_tok
      FROM ledger.approval_tokens
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
     FOR UPDATE;
    IF NOT FOUND OR v_tok.action_type <> 'MANAGE_TENANT_LIFECYCLE' OR v_tok.consumed_at IS NOT NULL OR v_tok.expires_at <= now() THEN
      RAISE EXCEPTION 'Invalid MANAGE_TENANT_LIFECYCLE approval token' USING ERRCODE = '42501';
    END IF;
    UPDATE ledger.approval_tokens SET consumed_at = now()
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;
  END IF;

  UPDATE ledger.tenants SET lifecycle_status = p_new_status WHERE id = p_tenant_id;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'TENANT_LIFECYCLE_CHANGED', 'tenants', p_tenant_id, p_actor_user_id, NULL, NULL,
    jsonb_build_object('from_status', v_old_status, 'to_status', p_new_status)
  );
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.upsert_open_format_transmission_file(p_tenant_id uuid, p_transmission_id uuid, p_file_kind text, p_file_name text, p_file_unique_id text, p_max_allowed_bytes bigint, p_actual_bytes bigint, p_file_sha256 bytea, p_resumable_upload_uri_enc bytea, p_chunk_size_bytes bigint, p_total_chunks integer, p_chunks_uploaded integer, p_file_status text, p_ita_description text DEFAULT NULL::text, p_ita_error_code text DEFAULT NULL::text)
 RETURNS uuid
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant    UUID := ledger.current_tenant_id();
  v_existing      ledger.open_format_transmission_files%ROWTYPE;
  v_export_id     UUID;
  v_export_map    JSONB;
  v_expected_key  TEXT;
  v_expected_hex  TEXT;
  v_actual_hex    TEXT := lower(encode(p_file_sha256, 'hex'));
  v_id            UUID;
BEGIN
  PERFORM ledger.l6_guard('shaam.transmit');   -- L6 phase 2 (S1): WRITE
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  -- REG-07/08 Package Integrity Binding: Transmitted file SHA-256 MUST match the sealed statutory_exports.file_sha256_map!
  SELECT t.statutory_export_id, e.file_sha256_map
    INTO v_export_id, v_export_map
    FROM ledger.open_format_transmissions t
    JOIN ledger.statutory_exports e
      ON e.tenant_id = t.tenant_id AND e.id = t.statutory_export_id
   WHERE t.tenant_id = p_tenant_id AND t.id = p_transmission_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'REG07_TRANSMISSION_NOT_FOUND: Transmission % not found for tenant', p_transmission_id
      USING ERRCODE = 'P0002';
  END IF;
  -- REG-07/08 Strict File-Kind & Filename Binding: Derive allowed key strictly from p_file_kind (NEVER allow BKM named 'INI.TXT' or 'PACKAGE'!)
  IF p_file_kind = 'INI' THEN
    IF upper(btrim(p_file_name)) <> 'INI.TXT' THEN
      RAISE EXCEPTION 'REG07_TRANSMISSION_FILENAME_MISMATCH: file_kind INI requires file_name INI.TXT (got %)', p_file_name
        USING ERRCODE = '23514';
    END IF;
    v_expected_key := 'INI.TXT';
  ELSIF p_file_kind = 'BKM' THEN
    IF upper(btrim(p_file_name)) NOT IN ('BKMVDATA.ZIP', 'BKMVDATA.TXT') THEN
      RAISE EXCEPTION 'REG07_TRANSMISSION_FILENAME_MISMATCH: file_kind BKM requires file_name BKMVDATA.ZIP or BKMVDATA.TXT (got %)', p_file_name
        USING ERRCODE = '23514';
    END IF;
    v_expected_key := upper(btrim(p_file_name));
  ELSE
    RAISE EXCEPTION 'REG07_TRANSMISSION_FILE_KIND_INVALID: Unsupported file_kind (%)', p_file_kind
      USING ERRCODE = '23514';
  END IF;
  v_expected_hex := lower(btrim(COALESCE(v_export_map->>v_expected_key, '')));
  IF v_expected_hex !~ '^[0-9a-f]{64}$' OR v_expected_hex <> v_actual_hex THEN
    RAISE EXCEPTION 'REG07_TRANSMISSION_FILE_HASH_MISMATCH: Transmitted % hash (%) does not match sealed statutory_exports.file_sha256_map[%] (%)',
      p_file_name, v_actual_hex, v_expected_key, COALESCE(NULLIF(v_expected_hex, ''), 'MISSING')
      USING ERRCODE = '23514';
  END IF;

  SELECT * INTO v_existing
    FROM ledger.open_format_transmission_files
   WHERE tenant_id = p_tenant_id
     AND transmission_id = p_transmission_id
     AND file_kind = p_file_kind
   FOR UPDATE;

  -- REG-08: Initial INSERT must start in PENDING_LINK or LINK_ISSUED (cannot forge direct APPROVED on insert!)
  IF NOT FOUND THEN
    IF length(btrim(COALESCE(p_file_unique_id, ''))) = 0 THEN
      RAISE EXCEPTION 'REG07_TRANSMISSION_FILE_UNIQUE_ID_REQUIRED: Non-empty file_unique_id is required'
        USING ERRCODE = '23514';
    END IF;
    IF p_file_status NOT IN ('PENDING_LINK','LINK_ISSUED') THEN
      RAISE EXCEPTION 'REG08_FILE_INITIAL_STATUS_INVALID: New transmission file row must start in PENDING_LINK or LINK_ISSUED (got %)', p_file_status
        USING ERRCODE = '23514';
    END IF;
    INSERT INTO ledger.open_format_transmission_files (
      tenant_id, transmission_id, file_kind, file_name, file_unique_id,
      max_allowed_bytes, actual_bytes, file_sha256, resumable_upload_uri_enc,
      chunk_size_bytes, total_chunks, chunks_uploaded, file_status,
      ita_description, ita_error_code, last_polled_at, status_history
    ) VALUES (
      p_tenant_id, p_transmission_id, p_file_kind, upper(btrim(p_file_name)), btrim(p_file_unique_id),
      p_max_allowed_bytes, p_actual_bytes, p_file_sha256, p_resumable_upload_uri_enc,
      p_chunk_size_bytes, p_total_chunks, p_chunks_uploaded, p_file_status,
      p_ita_description, p_ita_error_code, now(),
      jsonb_build_array(jsonb_build_object('at', now(), 'status', p_file_status, 'chunks', p_chunks_uploaded, 'description', p_ita_description))
    )
    RETURNING id INTO v_id;
    RETURN v_id;
  END IF;

  -- REG-07: Every status update MUST match the stored file identity (file_name, file_unique_id, file_sha256, actual_bytes, total_chunks)!
  IF upper(btrim(p_file_name)) <> upper(btrim(v_existing.file_name))
     OR btrim(COALESCE(p_file_unique_id, '')) <> btrim(v_existing.file_unique_id)
     OR p_file_sha256 <> v_existing.file_sha256
     OR p_actual_bytes <> v_existing.actual_bytes
     OR p_total_chunks <> v_existing.total_chunks THEN
    RAISE EXCEPTION 'REG07_TRANSMISSION_FILE_IDENTITY_MISMATCH: Update for file_kind % must match stored file_name (%), file_unique_id (%), file_sha256, actual_bytes (%), and total_chunks (%)',
      p_file_kind, v_existing.file_name, v_existing.file_unique_id, v_existing.actual_bytes, v_existing.total_chunks
      USING ERRCODE = '23514';
  END IF;

  -- REG-08: UPLOADED/PROCESSING/APPROVED require all chunks uploaded (chunks_uploaded = total_chunks)!
  IF p_file_status IN ('UPLOADED','PROCESSING','APPROVED')
     AND GREATEST(v_existing.chunks_uploaded, p_chunks_uploaded) < v_existing.total_chunks THEN
    RAISE EXCEPTION 'REG08_INCOMPLETE_CHUNKS: Cannot advance file_status to % before all % chunks are uploaded (got %)',
      p_file_status, v_existing.total_chunks, GREATEST(v_existing.chunks_uploaded, p_chunks_uploaded)
      USING ERRCODE = '23514';
  END IF;

  UPDATE ledger.open_format_transmission_files
     SET resumable_upload_uri_enc = COALESCE(p_resumable_upload_uri_enc, resumable_upload_uri_enc),
         chunks_uploaded          = GREATEST(chunks_uploaded, p_chunks_uploaded),
         file_status              = p_file_status,
         ita_description          = COALESCE(p_ita_description, ita_description),
         ita_error_code           = COALESCE(p_ita_error_code, ita_error_code),
         last_polled_at           = now(),
         status_history           = status_history ||
           jsonb_build_array(jsonb_build_object('at', now(), 'status', p_file_status, 'chunks', p_chunks_uploaded, 'description', p_ita_description))
   WHERE id = v_existing.id
   RETURNING id INTO v_id;

  RETURN v_id;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.upsert_shaam_minimum_amount(p_tenant_id uuid, p_shaam_env text, p_effective_from date, p_effective_to date, p_min_net_agorot bigint, p_vat_rate_bps integer, p_actor_user_id uuid)
 RETURNS TABLE(action_taken text, prev_min_net bigint, new_min_net bigint)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_existing   RECORD;
  v_action     TEXT;
  v_row_id     UUID;
  v_min_vat    BIGINT := ROUND((p_min_net_agorot::numeric * COALESCE(p_vat_rate_bps, 1800)::numeric) / 10000.0)::bigint;
BEGIN
  PERFORM ledger.l6_guard('shaam.configure');   -- L6 phase 2 (S1): WRITE
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  IF p_actor_user_id IS NULL THEN
    RAISE EXCEPTION 'SHAAM_MIN_AMOUNT_AUDIT_ACTOR_REQUIRED: actorUserId is required for MinimumAmount sync audit'
      USING ERRCODE = '23514';
  END IF;

  SELECT id, min_net_reference_agorot, effective_to, min_vat_amount_agorot
    INTO v_existing
    FROM ledger.shaam_minimum_amounts
   WHERE shaam_env = p_shaam_env AND effective_from = p_effective_from
   FOR UPDATE;

  IF NOT FOUND THEN
    -- Close any prior overlapping open-ended threshold window cleanly before inserting the new effective window!
    UPDATE ledger.shaam_minimum_amounts
       SET effective_to = (p_effective_from - 1),
           synced_at    = now()
     WHERE shaam_env = p_shaam_env
       AND effective_from < p_effective_from
       AND (effective_to IS NULL OR effective_to >= p_effective_from);

    INSERT INTO ledger.shaam_minimum_amounts (
      shaam_env, effective_from, effective_to, min_vat_amount_agorot, min_net_reference_agorot, synced_at
    ) VALUES (
      p_shaam_env, p_effective_from, p_effective_to, v_min_vat, p_min_net_agorot, now()
    ) RETURNING id INTO v_row_id;
    v_action := 'INSERT';
    PERFORM ledger.append_audit_event(
      p_tenant_id, 'SHAAM_MINIMUM_AMOUNT_INSERTED', 'shaam_minimum_amounts', v_row_id, p_actor_user_id, NULL, NULL,
      jsonb_build_object('shaam_env', p_shaam_env, 'effective_from', p_effective_from, 'min_net_agorot', p_min_net_agorot, 'min_vat_agorot', v_min_vat)
    );
    RETURN QUERY SELECT v_action, NULL::bigint, p_min_net_agorot;
    RETURN;
  END IF;

  IF v_existing.min_net_reference_agorot IS DISTINCT FROM p_min_net_agorot
     OR v_existing.effective_to IS DISTINCT FROM p_effective_to
     OR v_existing.min_vat_amount_agorot IS DISTINCT FROM v_min_vat THEN
    UPDATE ledger.shaam_minimum_amounts
       SET min_net_reference_agorot = p_min_net_agorot,
           effective_to             = p_effective_to,
           min_vat_amount_agorot    = v_min_vat,
           synced_at                = now()
     WHERE id = v_existing.id;
    v_action := 'UPDATE';
    PERFORM ledger.append_audit_event(
      p_tenant_id, 'SHAAM_MINIMUM_AMOUNT_UPDATED', 'shaam_minimum_amounts', v_existing.id, p_actor_user_id, NULL, NULL,
      jsonb_build_object(
        'shaam_env', p_shaam_env, 'effective_from', p_effective_from,
        'prev_min_net_agorot', v_existing.min_net_reference_agorot,
        'new_min_net_agorot', p_min_net_agorot
      )
    );
    RETURN QUERY SELECT v_action, v_existing.min_net_reference_agorot, p_min_net_agorot;
    RETURN;
  END IF;

  RETURN QUERY SELECT 'UNCHANGED'::text, v_existing.min_net_reference_agorot, p_min_net_agorot;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.upsert_tenant_residency_and_retention(p_tenant_id uuid, p_db_region text, p_object_storage_region text, p_offsite_backup_region text, p_primary_language character DEFAULT 'he'::bpchar, p_accounting_retention_years smallint DEFAULT 10, p_statistical_retention_years smallint DEFAULT 3, p_ita_130a2_residency_ref text DEFAULT NULL::text, p_ita_130a2_language_ref text DEFAULT NULL::text, p_ita_130a2_evidence_sha256 text DEFAULT NULL::text, p_residency_approval_token_id uuid DEFAULT NULL::uuid, p_actor_id uuid DEFAULT NULL::uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant       UUID := ledger.current_tenant_id();
  v_needs_exception  BOOLEAN;
  v_session_actor    UUID;
  v_expected_payload BYTEA;
  v_tok              RECORD;
BEGIN
  PERFORM ledger.l6_guard('ledger.tenant_settings');   -- L6 phase 2 (S1): WRITE
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  v_needs_exception := (
    p_db_region NOT IN ('il-central-1','me-west1','israelcentral','IL_ONPREM')
    OR p_object_storage_region NOT IN ('il-central-1','me-west1','israelcentral','IL_ONPREM')
    OR p_offsite_backup_region NOT IN ('il-central-1','me-west1','israelcentral','IL_ONPREM')
    OR p_primary_language NOT IN ('he','ar')
  );

  IF v_needs_exception THEN
    v_session_actor := ledger.current_verified_session_actor(p_tenant_id);
    IF v_session_actor IS NULL THEN
      RAISE EXCEPTION 'SECURITY_ACTOR_CONTEXT_MISSING: Residency/language exception requires ledger.bind_authenticated_session()'
        USING ERRCODE = '42501';
    END IF;
    IF p_actor_id IS NULL OR p_actor_id <> v_session_actor THEN
      RAISE EXCEPTION 'SECURITY_ACTOR_SPOOFING_REJECTED: Caller actor_id does not match guard-verified session actor'
        USING ERRCODE = '42501';
    END IF;
    IF p_residency_approval_token_id IS NULL
       OR COALESCE(p_ita_130a2_evidence_sha256, '') !~ '^[0-9a-fA-F]{64}$' THEN
      RAISE EXCEPTION 'REG05_RESIDENCY_EXCEPTION_PROOF_REQUIRED: Non-Israeli residency or non-HE/AR language requires a validated RESIDENCY_EXCEPTION_130A2 approval token and 64-hex evidence hash'
        USING ERRCODE = '23514';
    END IF;
    v_expected_payload := digest(
      convert_to(
        p_tenant_id::text || '|' || p_db_region || '|' || p_object_storage_region || '|' ||
        p_offsite_backup_region || '|' || p_primary_language || '|' || lower(btrim(p_ita_130a2_evidence_sha256)),
        'UTF8'
      ),
      'sha256'
    );
    SELECT action_type, target_id, payload_sha256, approved_by, consumed_at, expires_at
      INTO v_tok
      FROM ledger.approval_tokens
     WHERE tenant_id = p_tenant_id AND id = p_residency_approval_token_id
     FOR UPDATE;
    IF NOT FOUND
       OR v_tok.action_type <> 'RESIDENCY_EXCEPTION_130A2'
       OR v_tok.target_id <> p_tenant_id
       OR v_tok.consumed_at IS NOT NULL
       OR v_tok.expires_at <= now()
       OR v_tok.approved_by = v_session_actor
       OR v_tok.payload_sha256 <> v_expected_payload THEN
      RAISE EXCEPTION 'REG05_RESIDENCY_TOKEN_INVALID: Residency exception approval token is invalid, expired, already consumed, self-approved, or not bound to (tenant, regions, language, evidence_sha256)'
        USING ERRCODE = '42501';
    END IF;
    UPDATE ledger.approval_tokens SET consumed_at = now()
     WHERE tenant_id = p_tenant_id AND id = p_residency_approval_token_id;
  END IF;

  INSERT INTO ledger.tenant_residency_and_retention (
    tenant_id, db_region, object_storage_region, offsite_backup_region,
    ita_130a2_residency_ref, ita_130a2_evidence_sha256, residency_approval_token_id,
    primary_language, ita_130a2_language_ref,
    accounting_retention_years, statistical_retention_years, updated_at
  ) VALUES (
    p_tenant_id, p_db_region, p_object_storage_region, p_offsite_backup_region,
    p_ita_130a2_residency_ref, p_ita_130a2_evidence_sha256, p_residency_approval_token_id,
    p_primary_language, p_ita_130a2_language_ref,
    p_accounting_retention_years, p_statistical_retention_years, now()
  )
  ON CONFLICT (tenant_id) DO UPDATE
    SET db_region                   = EXCLUDED.db_region,
        object_storage_region       = EXCLUDED.object_storage_region,
        offsite_backup_region       = EXCLUDED.offsite_backup_region,
        ita_130a2_residency_ref     = EXCLUDED.ita_130a2_residency_ref,
        ita_130a2_evidence_sha256   = EXCLUDED.ita_130a2_evidence_sha256,
        residency_approval_token_id = EXCLUDED.residency_approval_token_id,
        primary_language            = EXCLUDED.primary_language,
        ita_130a2_language_ref      = EXCLUDED.ita_130a2_language_ref,
        accounting_retention_years  = EXCLUDED.accounting_retention_years,
        statistical_retention_years = EXCLUDED.statistical_retention_years,
        updated_at                  = now();

  IF p_actor_id IS NOT NULL THEN
    PERFORM ledger.append_audit_event(
      p_tenant_id, 'TENANT_RESIDENCY_UPDATED', 'tenant_residency_and_retention', p_tenant_id,
      p_actor_id, NULL, NULL,
      jsonb_build_object(
        'db_region', p_db_region,
        'object_storage_region', p_object_storage_region,
        'offsite_backup_region', p_offsite_backup_region,
        'primary_language', p_primary_language
      )
    );
  END IF;
END;
$function$;

CREATE OR REPLACE FUNCTION ledger.v_form_6111_report(p_from date, p_to date)
 RETURNS TABLE(form_6111_code character, statement_section text, description_he text, amount_agorot bigint, amount_nis bigint)
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
  SELECT ledger.l6_guard('reports.form_6111');   -- L6 phase 2 (S1): READ
  WITH tb AS (
    SELECT * FROM ledger.v_trial_balance(p_from, p_to, false)
  ),
  mapped AS (
    SELECT
      CASE
        WHEN tb.account_class IN ('ASSET','LIABILITY','EQUITY') THEN
          CASE
            WHEN tb.closing_balance_agorot < 0 AND tb.form_6111_code_credit IS NOT NULL THEN tb.form_6111_code_credit
            WHEN tb.closing_balance_agorot > 0 AND tb.form_6111_code_debit  IS NOT NULL THEN tb.form_6111_code_debit
            ELSE tb.form_6111_code
          END
        ELSE tb.form_6111_code
      END AS effective_code,
      CASE
        WHEN tb.account_class IN ('ASSET','LIABILITY','EQUITY') THEN tb.closing_balance_agorot
        ELSE (tb.period_debit_agorot - tb.period_credit_agorot)
      END AS signed_agorot
    FROM tb
    WHERE tb.form_6111_code IS NOT NULL
       OR tb.form_6111_code_credit IS NOT NULL
       OR tb.form_6111_code_debit IS NOT NULL
  )
  SELECT
    f.code AS form_6111_code,
    f.statement_section,
    f.description_he,
    -- Report signed amount according to section natural presentation:
    -- Assets & COGS & Expenses: positive for debit (+signed_agorot)
    -- Liabilities/Equity & Revenue: positive for credit (-signed_agorot)
    SUM(
      CASE
        WHEN f.statement_section IN ('BALANCE_SHEET_LIAB_EQUITY', 'PNL_REVENUE') THEN -m.signed_agorot
        ELSE m.signed_agorot
      END
    )::BIGINT AS amount_agorot,
    ledger.round_half_up_div(
      SUM(
        CASE
          WHEN f.statement_section IN ('BALANCE_SHEET_LIAB_EQUITY', 'PNL_REVENUE') THEN -m.signed_agorot
          ELSE m.signed_agorot
        END
      )::NUMERIC,
      100::NUMERIC
    ) AS amount_nis
  FROM mapped m
  JOIN ledger.form_6111_codes f ON f.code = m.effective_code
  GROUP BY f.code, f.statement_section, f.description_he
  HAVING SUM(m.signed_agorot) <> 0
  ORDER BY f.code;
$function$;

CREATE OR REPLACE FUNCTION ledger.v_form_856_detail(p_tax_year smallint)
 RETURNS TABLE(supplier_id uuid, residency_code_856 character, entity_type_856 character, recipient_tax_id character, form856_supplier_num character varying, recipient_name character varying, latin_name_856 character varying, street_and_house text, city character varying, deduction_type_code character, withholding_rate_pct_applied smallint, assessing_office_name_code character varying, occupation_856 character varying, gross_payment_agorot bigint, tax_withheld_agorot bigint, bank_withheld_tax_agorot bigint, vat_reg6a_agorot bigint, surtax_all_sources_agorot bigint, surtax_capital_agorot bigint, year_end_credit_bal_agorot bigint)
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
  SELECT ledger.l6_guard('reports.form_856');   -- L6 phase 2 (S1): READ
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

CREATE OR REPLACE FUNCTION ledger.verify_security_audit_chain(p_tenant_id uuid, p_expected_head_hash bytea DEFAULT NULL::bytea, p_expected_total_rows bigint DEFAULT NULL::bigint)
 RETURNS TABLE(total_rows bigint, broken_seq bigint, is_intact boolean, head_hash_hex text)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant  UUID := ledger.current_tenant_id();
  v_rec         RECORD;
  v_anchor      RECORD;
  v_hmac_key    BYTEA;
  v_exp_prev    BYTEA := decode(repeat('00', 32), 'hex');
  v_exp_hash    BYTEA;
  v_exp_amac    BYTEA;
  v_canon_recs  TEXT;
  v_cnt         BIGINT := 0;
  v_head        BYTEA := decode(repeat('00', 32), 'hex');
  v_at_anchor   BYTEA := NULL;
BEGIN
  PERFORM ledger.l6_guard('reports.integrity_checks');   -- L6 phase 2 (S1): READ
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  -- Read guard-only HMAC key without mutating DB if log is empty
  SELECT key_bytes INTO v_hmac_key
    FROM ledger._guard_internal_keys
   WHERE tenant_id = p_tenant_id AND key_purpose = 'SECURITY_AUDIT_HMAC';

  -- Load latest external WORM head anchor if present
  SELECT * INTO v_anchor
    FROM ledger.security_audit_head_anchors
   WHERE tenant_id = p_tenant_id
   ORDER BY anchor_seq DESC
   LIMIT 1;

  IF v_hmac_key IS NULL THEN
    SELECT COUNT(*)::bigint INTO v_cnt FROM ledger.security_audit_log WHERE tenant_id = p_tenant_id;
    IF v_cnt = 0 AND v_anchor.id IS NULL THEN
      IF (p_expected_total_rows IS NOT NULL AND p_expected_total_rows <> 0)
         OR (p_expected_head_hash IS NOT NULL AND p_expected_head_hash <> v_head) THEN
        RETURN QUERY SELECT 0::BIGINT, COALESCE(p_expected_total_rows, 0::BIGINT), false, encode(v_head, 'hex');
      ELSE
        RETURN QUERY SELECT 0::BIGINT, NULL::BIGINT, true, encode(v_head, 'hex');
      END IF;
      RETURN;
    END IF;
    RETURN QUERY SELECT v_cnt, 0::BIGINT, false, encode(v_head, 'hex');
    RETURN;
  END IF;

  IF v_anchor.id IS NOT NULL THEN
    v_exp_amac := hmac(
      v_anchor.expected_head_hash || convert_to(
        v_anchor.tenant_id::text || '|' || v_anchor.anchor_seq::text || '|' ||
        v_anchor.expected_total_rows::text || '|' || v_anchor.external_worm_ref,
        'UTF8'
      ),
      v_hmac_key,
      'sha256'
    );
    IF v_anchor.anchor_hmac <> v_exp_amac THEN
      RETURN QUERY SELECT 0::BIGINT, 0::BIGINT, false, encode(v_head, 'hex');
      RETURN;
    END IF;
  END IF;

  FOR v_rec IN
    SELECT * FROM ledger.security_audit_log
     WHERE tenant_id = p_tenant_id
     ORDER BY chain_seq ASC
  LOOP
    v_cnt := v_cnt + 1;
    IF v_rec.chain_seq <> v_cnt OR v_rec.prev_hash <> v_exp_prev THEN
      RETURN QUERY SELECT v_cnt, v_rec.chain_seq, false, encode(v_head, 'hex');
      RETURN;
    END IF;
    v_canon_recs := array_to_json(v_rec.record_ids)::text;
    v_exp_hash := hmac(
      v_rec.prev_hash || convert_to(
        v_rec.id::text || '|' || v_rec.tenant_id::text || '|' || v_rec.chain_seq::text || '|' || v_rec.actor_id::text || '|' ||
        v_rec.actor_label || '|' ||
        to_char(v_rec.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') || '|' ||
        v_rec.resource_component || '|' || v_rec.access_kind || '|' ||
        v_rec.row_count::text || '|' || cardinality(v_rec.record_ids)::text || '|' || v_canon_recs || '|' ||
        v_rec.outcome || '|' || COALESCE(v_rec.client_ip::text, '') || '|' ||
        v_rec.dlp_anomaly_flag::text || '|' || v_rec.retain_until::text,
        'UTF8'
      ),
      v_hmac_key,
      'sha256'
    );
    IF v_rec.row_hash <> v_exp_hash THEN
      RETURN QUERY SELECT v_cnt, v_rec.chain_seq, false, encode(v_head, 'hex');
      RETURN;
    END IF;
    v_exp_prev := v_rec.row_hash;
    v_head := v_rec.row_hash;
    IF v_anchor.id IS NOT NULL AND v_cnt = v_anchor.expected_total_rows THEN
      v_at_anchor := v_rec.row_hash;
    END IF;
  END LOOP;

  -- Verify against latest external WORM head anchor (catches tail truncation & rewrite!)
  IF v_anchor.id IS NOT NULL THEN
    IF v_cnt < v_anchor.expected_total_rows THEN
      RETURN QUERY SELECT v_cnt, v_anchor.expected_total_rows, false, encode(v_head, 'hex');
      RETURN;
    END IF;
    IF v_anchor.expected_total_rows > 0 AND v_at_anchor IS DISTINCT FROM v_anchor.expected_head_hash THEN
      RETURN QUERY SELECT v_cnt, v_anchor.expected_total_rows, false, encode(v_head, 'hex');
      RETURN;
    END IF;
  END IF;

  -- Verify against caller-supplied external WORM anchor expectations when provided!
  IF p_expected_total_rows IS NOT NULL AND v_cnt <> p_expected_total_rows THEN
    RETURN QUERY SELECT v_cnt, p_expected_total_rows, false, encode(v_head, 'hex');
    RETURN;
  END IF;
  IF p_expected_head_hash IS NOT NULL AND v_head <> p_expected_head_hash THEN
    RETURN QUERY SELECT v_cnt, v_cnt, false, encode(v_head, 'hex');
    RETURN;
  END IF;

  RETURN QUERY SELECT v_cnt, NULL::BIGINT, true, encode(v_head, 'hex');
END;
$function$;
