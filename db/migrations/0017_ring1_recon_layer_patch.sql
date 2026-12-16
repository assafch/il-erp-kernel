-- ============================================================================
-- 0017 — Ring 1 reconciliation-layer patch (R3-ADJ-05, binding verdict)
-- ============================================================================
-- DEVIATION from "Ring 1/2 changes only as additive ALTERs": the verdict
-- R3-ADJ-05 requires INTERNAL and EXTERNAL reconciliation capacity to be
-- counted separately, and B100 field 1371 = INTERNAL / 1372 = EXTERNAL.
-- Three Ring 1 objects are re-created with CREATE OR REPLACE (same signature,
-- owner and ACL are kept). Each body was generated with pg_get_functiondef /
-- pg_get_viewdef from a database migrated through 0016, and exactly one
-- predicate/expression was changed in each (marked "R3-ADJ-05"):
--   1. ledger.create_reconciliation  — OVER_ALLOCATION sums INTERNAL recons only
--   2. ledger.v_open_items           — open amount nets INTERNAL recons only
--   3. ledger.v_gl_export_b100       — reconciliation_2 (1372) = EXTERNAL recon_no
-- Readers that stay any-layer on purpose: the STORNO / cancel "line still
-- reconciled" checks (0003, 0011) — an externally matched line must not be
-- reversed silently either.
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger.create_reconciliation(p_tenant_id uuid, p_account_id uuid, p_recon_date date, p_lines jsonb, p_actor_user_id uuid, p_contra_entry_id uuid DEFAULT NULL::uuid, p_api_key_id uuid DEFAULT NULL::uuid)
 RETURNS TABLE(reconciliation_id uuid, recon_no bigint)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant  UUID := ledger.current_tenant_id();
  v_recon_id    UUID := ledger.gen_uuid_v7();
  v_recon_no    BIGINT;
  v_item        RECORD;
  v_jl          RECORD;
  v_line_signed BIGINT;
  v_existing    BIGINT;
  v_total_sum   BIGINT := 0;
  v_cnt         INT := 0;
  v_line_ids    UUID[];
  v_je_ids      UUID[];
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  IF p_lines IS NULL OR jsonb_typeof(p_lines) <> 'array' OR jsonb_array_length(p_lines) < 2 THEN
    RAISE EXCEPTION 'create_reconciliation requires at least 2 allocation lines'
      USING ERRCODE = '23514';
  END IF;

  SELECT array_agg(DISTINCT (elem->>'journal_line_id')::uuid ORDER BY (elem->>'journal_line_id')::uuid)
    INTO v_line_ids
    FROM jsonb_array_elements(p_lines) AS elem;

  IF array_length(v_line_ids, 1) <> jsonb_array_length(p_lines) THEN
    RAISE EXCEPTION 'Duplicate journal_line_id in reconciliation payload'
      USING ERRCODE = '23505';
  END IF;

  -- Rank 1 -> 2 -> 5 -> 51 -> 52 -> 53 -> 54
  PERFORM 1 FROM ledger.tenants WHERE id = p_tenant_id FOR SHARE;
  PERFORM 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Actor user % missing or inactive', p_actor_user_id USING ERRCODE = '42501';
  END IF;
  PERFORM 1 FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND id = p_account_id FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'GL account % not found', p_account_id USING ERRCODE = 'P0002';
  END IF;

  SELECT array_agg(DISTINCT x.je_id ORDER BY x.je_id)
    INTO v_je_ids
    FROM (
      SELECT jl.journal_entry_id AS je_id
        FROM ledger.journal_lines jl
       WHERE jl.tenant_id = p_tenant_id AND jl.id = ANY(v_line_ids)
      UNION
      SELECT p_contra_entry_id WHERE p_contra_entry_id IS NOT NULL
    ) x;

  PERFORM 1
    FROM ledger.journal_entries
   WHERE tenant_id = p_tenant_id AND id = ANY(v_je_ids)
   ORDER BY id
   FOR SHARE;

  IF p_contra_entry_id IS NOT NULL THEN
    PERFORM 1 FROM ledger.journal_entries
     WHERE tenant_id = p_tenant_id AND id = p_contra_entry_id AND status = 'POSTED';
    IF NOT FOUND THEN
      RAISE EXCEPTION 'contra_entry_id % must be a POSTED journal_entry', p_contra_entry_id
        USING ERRCODE = '23514';
    END IF;
  END IF;

  -- Rank 52: Lock ALL target journal_lines FOR UPDATE in sorted UUID order (Test #14 race guard!)
  PERFORM 1
    FROM ledger.journal_lines
   WHERE tenant_id = p_tenant_id AND id = ANY(v_line_ids)
   ORDER BY id
   FOR UPDATE;

  FOR v_item IN
    SELECT
      (elem->>'journal_line_id')::uuid                       AS journal_line_id,
      (elem->>'allocated_signed_agorot')::bigint             AS alloc_agorot,
      NULLIF(elem->>'allocated_fx_signed_minor', '')::bigint AS alloc_fx
    FROM jsonb_array_elements(p_lines) AS elem
    ORDER BY (elem->>'journal_line_id')::uuid
  LOOP
    SELECT jl.id, jl.account_id, jl.side, jl.base_amount_agorot,
           jl.fx_currency_code, jl.fx_amount_minor, je.status AS je_status
      INTO v_jl
      FROM ledger.journal_lines jl
      JOIN ledger.journal_entries je
        ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
     WHERE jl.tenant_id = p_tenant_id AND jl.id = v_item.journal_line_id;

    IF NOT FOUND THEN
      RAISE EXCEPTION 'journal_line % not found in tenant', v_item.journal_line_id
        USING ERRCODE = 'P0002';
    END IF;

    IF v_jl.je_status <> 'POSTED' THEN
      RAISE EXCEPTION 'Cannot reconcile DRAFT journal_line %', v_item.journal_line_id
        USING ERRCODE = '23514';
    END IF;

    IF v_jl.account_id <> p_account_id THEN
      RAISE EXCEPTION 'journal_line % belongs to account %, expected %',
        v_item.journal_line_id, v_jl.account_id, p_account_id
        USING ERRCODE = '23514';
    END IF;

    IF v_item.alloc_agorot IS NULL OR v_item.alloc_agorot = 0 THEN
      RAISE EXCEPTION 'allocated_signed_agorot must be non-zero'
        USING ERRCODE = '23514';
    END IF;

    v_line_signed := CASE v_jl.side WHEN 'DEBIT' THEN v_jl.base_amount_agorot ELSE -v_jl.base_amount_agorot END;

    IF SIGN(v_item.alloc_agorot) <> SIGN(v_line_signed) THEN
      RAISE EXCEPTION 'Allocation sign (%) does not match journal_line signed amount (%) on line %',
        v_item.alloc_agorot, v_line_signed, v_item.journal_line_id
        USING ERRCODE = '23514';
    END IF;

    SELECT COALESCE(SUM(rl.allocated_signed_agorot), 0)
      INTO v_existing
      FROM ledger.reconciliation_lines rl
      JOIN ledger.reconciliations r
        ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
     WHERE rl.tenant_id = p_tenant_id
       AND rl.journal_line_id = v_item.journal_line_id
       AND r.status = 'ACTIVE'
       AND r.recon_layer = 'INTERNAL';  -- R3-ADJ-05: INTERNAL capacity only

    IF ABS(v_existing + v_item.alloc_agorot) > ABS(v_line_signed) THEN
      RAISE EXCEPTION 'OVER_ALLOCATION: line % has signed %, existing active alloc %, requested %',
        v_item.journal_line_id, v_line_signed, v_existing, v_item.alloc_agorot
        USING ERRCODE = '23514';
    END IF;

    IF v_jl.fx_currency_code IS NULL AND v_item.alloc_fx IS NOT NULL THEN
      RAISE EXCEPTION 'allocated_fx_signed_minor must be NULL for non-FX line %', v_item.journal_line_id
        USING ERRCODE = '23514';
    END IF;

    v_total_sum := v_total_sum + v_item.alloc_agorot;
    v_cnt := v_cnt + 1;
  END LOOP;

  IF v_cnt < 2 OR v_total_sum <> 0 THEN
    RAISE EXCEPTION 'RECON_UNBALANCED: total allocated_signed_agorot must equal 0 (got %)', v_total_sum
      USING ERRCODE = '23514';
  END IF;

  -- Rank 53: Allocate gap-free recon_no
  UPDATE ledger.sequence_counters
     SET last_value = last_value + 1
   WHERE tenant_id = p_tenant_id AND scope_key = 'RECON_INTERNAL'
   RETURNING last_value INTO v_recon_no;

  INSERT INTO ledger.reconciliations (
    id, tenant_id, recon_scope, recon_no, account_id, recon_date,
    contra_entry_id, status, created_by
  ) VALUES (
    v_recon_id, p_tenant_id, 'INTERNAL', v_recon_no, p_account_id, p_recon_date,
    p_contra_entry_id, 'ACTIVE', p_actor_user_id
  );

  INSERT INTO ledger.reconciliation_lines (
    tenant_id, reconciliation_id, journal_line_id,
    allocated_signed_agorot, allocated_fx_signed_minor
  )
  SELECT
    p_tenant_id,
    v_recon_id,
    (elem->>'journal_line_id')::uuid,
    (elem->>'allocated_signed_agorot')::bigint,
    NULLIF(elem->>'allocated_fx_signed_minor', '')::bigint
  FROM jsonb_array_elements(p_lines) AS elem;

  -- Rank 54: Audit log
  PERFORM ledger.append_audit_event(
    p_tenant_id,
    'RECON_CREATED',
    'reconciliations',
    v_recon_id,
    p_actor_user_id,
    NULL,
    p_api_key_id,
    jsonb_build_object('recon_no', v_recon_no, 'account_id', p_account_id, 'line_count', v_cnt)
  );

  RETURN QUERY SELECT v_recon_id, v_recon_no;
END;
$function$;

CREATE OR REPLACE VIEW ledger.v_open_items
WITH (security_invoker = true)
AS
 WITH active_allocs AS (
         SELECT rl.tenant_id,
            rl.journal_line_id,
            sum(rl.allocated_signed_agorot)::bigint AS allocated_signed_agorot,
            sum(rl.allocated_fx_signed_minor)::bigint AS allocated_fx_signed_minor
           FROM ledger.reconciliation_lines rl
             JOIN ledger.reconciliations r ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
          WHERE r.status = 'ACTIVE'::text AND r.recon_layer = 'INTERNAL'::text
          GROUP BY rl.tenant_id, rl.journal_line_id
        )
 SELECT jl.tenant_id,
    jl.id AS journal_line_id,
    jl.journal_entry_id,
    je.entry_no,
    jl.line_no,
    jl.account_id,
    ga.account_no,
    ga.account_name,
    je.posting_date,
    COALESCE(jl.line_value_date, je.value_date) AS value_date,
    COALESCE(NULLIF(jl.line_ref_1::text, ''::text), je.ref_1::text) AS ref_1,
    COALESCE(NULLIF(jl.line_memo::text, ''::text), je.description::text) AS memo,
    jl.side,
        CASE jl.side
            WHEN 'DEBIT'::text THEN jl.base_amount_agorot
            ELSE - jl.base_amount_agorot
        END AS line_signed_agorot,
    COALESCE(aa.allocated_signed_agorot, 0::bigint) AS allocated_signed_agorot,
        CASE jl.side
            WHEN 'DEBIT'::text THEN jl.base_amount_agorot
            ELSE - jl.base_amount_agorot
        END - COALESCE(aa.allocated_signed_agorot, 0::bigint) AS open_signed_agorot,
    jl.fx_currency_code,
        CASE
            WHEN jl.fx_amount_minor IS NULL THEN NULL::bigint
            WHEN jl.side = 'DEBIT'::text THEN jl.fx_amount_minor
            ELSE - jl.fx_amount_minor
        END AS line_fx_signed_minor,
        CASE
            WHEN jl.fx_amount_minor IS NULL THEN NULL::bigint
            ELSE
            CASE jl.side
                WHEN 'DEBIT'::text THEN jl.fx_amount_minor
                ELSE - jl.fx_amount_minor
            END - COALESCE(aa.allocated_fx_signed_minor, 0::bigint)
        END AS open_fx_signed_minor
   FROM ledger.journal_lines jl
     JOIN ledger.journal_entries je ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
     JOIN ledger.gl_accounts ga ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
     LEFT JOIN active_allocs aa ON aa.tenant_id = jl.tenant_id AND aa.journal_line_id = jl.id
  WHERE je.status = 'POSTED'::text AND (
        CASE jl.side
            WHEN 'DEBIT'::text THEN jl.base_amount_agorot
            ELSE - jl.base_amount_agorot
        END - COALESCE(aa.allocated_signed_agorot, 0::bigint)) <> 0;

CREATE OR REPLACE FUNCTION ledger.v_gl_export_b100(p_from date, p_to date)
 RETURNS TABLE(tenant_id uuid, entry_no bigint, line_no integer, batch_no integer, entry_type_label character varying, ref_1 character varying, ref_1_doc_type character, ref_2 character varying, ref_2_doc_type character, description character varying, posting_date date, value_date date, account_no character varying, counter_account_no character varying, dc_indicator character, fx_currency_code character, fx_minor_units smallint, base_amount_agorot bigint, fx_amount_minor bigint, quantity_scaled bigint, reconciliation_1 character varying, reconciliation_2 character varying, branch_code character varying, entry_creation_date date, operator_username character varying)
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
  SELECT
    je.tenant_id,
    je.entry_no,
    jl.line_no,
    COALESCE(je.batch_no, 0)::INTEGER AS batch_no,
    je.entry_type_label,
    COALESCE(NULLIF(jl.line_ref_1, ''), je.ref_1) AS ref_1,
    je.ref_1_doc_type,
    COALESCE(NULLIF(jl.line_ref_2, ''), je.ref_2) AS ref_2,
    je.ref_2_doc_type,
    COALESCE(NULLIF(jl.line_memo, ''), je.description) AS description,
    je.posting_date,
    COALESCE(jl.line_value_date, je.value_date) AS value_date,
    ga.account_no,
    ca.account_no AS counter_account_no,
    (CASE jl.side WHEN 'DEBIT' THEN '1' ELSE '2' END)::CHAR(1) AS dc_indicator,
    jl.fx_currency_code,
    cur.minor_units AS fx_minor_units,
    jl.base_amount_agorot,
    jl.fx_amount_minor,
    jl.quantity_scaled,
    COALESCE(
      (
        SELECT MAX(r.recon_no)::text
          FROM ledger.reconciliation_lines rl
          JOIN ledger.reconciliations r
            ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
         WHERE rl.tenant_id = jl.tenant_id
           AND rl.journal_line_id = jl.id
           AND r.recon_scope = 'INTERNAL'
           AND r.status = 'ACTIVE'
           AND r.recon_date <= p_to
      ),
      jl.legacy_recon1
    )::VARCHAR(10) AS reconciliation_1,
    COALESCE(
      (
        SELECT MAX(r.recon_no)::text
          FROM ledger.reconciliation_lines rl
          JOIN ledger.reconciliations r
            ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
         WHERE rl.tenant_id = jl.tenant_id
           AND rl.journal_line_id = jl.id
           AND r.recon_layer = 'EXTERNAL'
           AND r.status = 'ACTIVE'
           AND r.recon_date <= p_to
      ),
      jl.legacy_recon2
    )::VARCHAR(10) AS reconciliation_2,  -- R3-ADJ-05: B100 field 1372 = EXTERNAL layer
    b.branch_code,
    COALESCE(je.legacy_created_on, (je.system_created_at AT TIME ZONE 'Asia/Jerusalem')::date) AS entry_creation_date,
    u.username AS operator_username
  FROM ledger.journal_lines jl
  JOIN ledger.journal_entries je
    ON je.tenant_id = jl.tenant_id AND je.id = jl.journal_entry_id
  JOIN ledger.fiscal_periods fp
    ON fp.tenant_id = je.tenant_id AND fp.id = je.fiscal_period_id
  JOIN ledger.gl_accounts ga
    ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
  LEFT JOIN ledger.gl_accounts ca
    ON ca.tenant_id = jl.tenant_id AND ca.id = jl.counter_account_id
  LEFT JOIN ledger.currencies cur
    ON cur.code = jl.fx_currency_code
  LEFT JOIN ledger.branches b
    ON b.tenant_id = je.tenant_id AND b.id = je.branch_id
  JOIN ledger.users u
    ON u.tenant_id = je.tenant_id AND u.id = je.posted_by
  WHERE je.status = 'POSTED'
    AND je.posting_date BETWEEN p_from AND p_to
    AND NOT (je.posting_date = p_from AND fp.period_kind = 'OPENING')
    AND fp.period_kind <> 'CLOSING'
  ORDER BY je.entry_no, jl.line_no;
$function$;
