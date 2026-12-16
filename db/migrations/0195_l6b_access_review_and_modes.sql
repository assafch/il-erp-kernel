-- ============================================================================
-- 0195 — Layer 6 lane B: periodic access review (06-iam #27, L6-ADJ-16, torture #41) and tenant-mode history (#26).
--
--   iam_access_review_due (new)        active users whose last_access_review_at is NULL or older than N days (default 180)
--   iam_preview_access_review (new)    requester needs iam.access_review; the MANAGE_IAM target is an ACCESS_REVIEW
--                                      change request; the payload carries the snapshot of every reviewed user
--   iam_commit_access_review (new)     require_human_approval (OWNER, console) BEFORE any change; writes the attestation
--                                      and users.last_access_review_at for every reviewed user; a revoked user must
--                                      already be inactive (deactivation is lane A offboarding / Ring 3 user admin)
--   iam_list_access_reviews / iam_mode_history (new)  console reads (iam.read)
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE FUNCTION ledger.iam_access_review_due(p_days integer DEFAULT 180)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context;
  v_days integer := LEAST(GREATEST(COALESCE(p_days, 180), 1), 3650);
BEGIN
  c := ledger._iam_require_read();
  RETURN jsonb_build_object('days', v_days, 'users', COALESCE((
    SELECT jsonb_agg(jsonb_build_object('user_id', u.id, 'username', u.username, 'role', u.role, 'role_code', r.role_code,
                                        'last_access_review_at', u.last_access_review_at) ORDER BY u.username)
      FROM ledger.users u LEFT JOIN ledger.tenant_roles r ON r.tenant_id = u.tenant_id AND r.id = u.tenant_role_id
     WHERE u.tenant_id = c.tenant_id AND u.is_active AND NOT u.is_system
       AND (u.last_access_review_at IS NULL OR u.last_access_review_at < now() - make_interval(days => v_days))), '[]'::jsonb));
END;
$$;

-- the reviewed users' access at review time (sorted by id; the hash is what the attestation signs)
CREATE FUNCTION ledger._iam_review_snapshot(p_tenant_id uuid, p_user_ids uuid[])
RETURNS jsonb
LANGUAGE sql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
  SELECT COALESCE(jsonb_agg(ledger._iam_user_json(p_tenant_id, x.id)
                            || jsonb_build_object('permissions', COALESCE(ledger._iam_role_json(p_tenant_id, x.tenant_role_id) -> 'permissions', '[]'::jsonb))
                            ORDER BY x.id), '[]'::jsonb)
    FROM ledger.users x WHERE x.tenant_id = p_tenant_id AND x.id = ANY (p_user_ids)
$$;

CREATE FUNCTION ledger._iam_review_payload(p_tenant_id uuid, p_request_id uuid)
RETURNS jsonb
LANGUAGE sql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
  SELECT jsonb_build_object('kind', 'MANAGE_IAM', 'request_kind', 'ACCESS_REVIEW', 'request_id', q.id, 'spec', q.spec,
           'iam_revision', t.iam_revision, 'snapshot', s.snap, 'snapshot_sha256', encode(ledger.jcs_sha256(s.snap), 'hex'))
    FROM ledger.iam_change_requests q JOIN ledger.tenants t ON t.id = q.tenant_id
    CROSS JOIN LATERAL (SELECT ledger._iam_review_snapshot(q.tenant_id,
                          ARRAY(SELECT jsonb_array_elements_text(q.spec -> 'reviewed_user_ids')::uuid)) AS snap) s
   WHERE q.tenant_id = p_tenant_id AND q.id = p_request_id AND q.request_kind = 'ACCESS_REVIEW'
$$;

CREATE FUNCTION ledger.iam_preview_access_review(p_review_period_label text, p_reviewed_user_ids uuid[],
                                                 p_revoked_user_ids uuid[] DEFAULT '{}')
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c      ledger.request_context;
  d      jsonb;
  v_rev  uuid[];
  v_rvk  uuid[];
  v_n    integer;
  v_id   uuid;
BEGIN
  c := ledger.l5_ctx();
  d := ledger.iam_evaluate_access(c.tenant_id, c.actor_user_id, 'iam.access_review');
  IF NOT COALESCE((d ->> 'allowed')::boolean, false) THEN
    RAISE EXCEPTION 'PERMISSION_DENIED: iam.access_review — %', d ->> 'detail' USING ERRCODE = 'L5403';
  END IF;
  IF p_review_period_label IS NULL OR p_review_period_label !~ '^[0-9A-Za-z][0-9A-Za-z_.-]{0,19}$' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: review_period_label is 1-20 characters [0-9A-Za-z_.-]' USING ERRCODE = 'L5422';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.access_review_attestations a
              WHERE a.tenant_id = c.tenant_id AND a.review_period_label = p_review_period_label) THEN
    RAISE EXCEPTION 'IAM_REVIEW_PERIOD_CLOSED: period % already has an attestation', p_review_period_label USING ERRCODE = 'L5409';
  END IF;
  SELECT array_agg(DISTINCT x ORDER BY x) INTO v_rev FROM unnest(p_reviewed_user_ids) x WHERE x IS NOT NULL;
  SELECT array_agg(DISTINCT x ORDER BY x) INTO v_rvk FROM unnest(COALESCE(p_revoked_user_ids, '{}')) x WHERE x IS NOT NULL;
  v_rvk := COALESCE(v_rvk, '{}');
  IF v_rev IS NULL THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: reviewed_user_ids is empty' USING ERRCODE = 'L5422';
  END IF;
  SELECT count(*) INTO v_n FROM ledger.users u WHERE u.tenant_id = c.tenant_id AND u.id = ANY (v_rev);
  IF v_n <> cardinality(v_rev) THEN
    RAISE EXCEPTION 'NOT_FOUND: a reviewed user is not in this tenant' USING ERRCODE = 'P0002';
  END IF;
  IF NOT (v_rvk <@ v_rev) THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: every revoked user must also be a reviewed user' USING ERRCODE = 'L5422';
  END IF;
  IF EXISTS (SELECT 1 FROM ledger.users u WHERE u.tenant_id = c.tenant_id AND u.id = ANY (v_rvk) AND u.is_active) THEN
    RAISE EXCEPTION 'IAM_REVIEW_REVOKED_USER_ACTIVE: deactivate (offboard) a revoked user before the review is attested'
      USING ERRCODE = 'L5409';
  END IF;
  INSERT INTO ledger.iam_change_requests (tenant_id, request_kind, spec, base_iam_revision, created_by)
  SELECT c.tenant_id, 'ACCESS_REVIEW',
         jsonb_build_object('review_period_label', p_review_period_label, 'reviewed_user_ids', to_jsonb(v_rev),
                            'revoked_user_ids', to_jsonb(v_rvk)),
         t.iam_revision, c.actor_user_id
    FROM ledger.tenants t WHERE t.id = c.tenant_id
  RETURNING id INTO v_id;
  RETURN jsonb_build_object('change_request_id', v_id::text)
      || ledger.approval_preview_open('MANAGE_IAM', v_id, ledger._iam_review_payload(c.tenant_id, v_id));
END;
$$;

CREATE FUNCTION ledger.iam_commit_access_review(p_change_request_id uuid, p_approval_token_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c       ledger.request_context;
  d       jsonb;
  q       ledger.iam_change_requests;
  tk      ledger.approval_tokens;
  v_users uuid[];
  v_rvk   uuid[];
  v_pl    jsonb;
  v_id    uuid;
BEGIN
  c := ledger.l5_ctx();
  d := ledger.iam_evaluate_access(c.tenant_id, c.actor_user_id, 'iam.access_review');
  IF NOT COALESCE((d ->> 'allowed')::boolean, false) THEN
    RAISE EXCEPTION 'PERMISSION_DENIED: iam.access_review — %', d ->> 'detail' USING ERRCODE = 'L5403';
  END IF;
  PERFORM 1 FROM ledger.tenants t WHERE t.id = c.tenant_id FOR UPDATE;                          -- rank 1
  SELECT * INTO q FROM ledger.iam_change_requests x WHERE x.tenant_id = c.tenant_id AND x.id = p_change_request_id;
  IF q.id IS NULL OR q.request_kind <> 'ACCESS_REVIEW' THEN
    RAISE EXCEPTION 'NOT_FOUND: access review request %', p_change_request_id USING ERRCODE = 'P0002';
  END IF;
  v_users := ARRAY(SELECT jsonb_array_elements_text(q.spec -> 'reviewed_user_ids')::uuid);
  v_rvk := ARRAY(SELECT jsonb_array_elements_text(q.spec -> 'revoked_user_ids')::uuid);
  PERFORM 1 FROM ledger.users u WHERE u.tenant_id = c.tenant_id AND u.id = ANY (v_users) ORDER BY u.id FOR UPDATE;   -- rank 2
  SELECT * INTO q FROM ledger.iam_change_requests x WHERE x.tenant_id = c.tenant_id AND x.id = p_change_request_id FOR UPDATE;
  IF q.status <> 'PENDING' THEN
    RAISE EXCEPTION 'IAM_REQUEST_CLOSED: access review % is %', q.id, q.status USING ERRCODE = 'L5409';
  END IF;
  v_pl := ledger._iam_review_payload(c.tenant_id, q.id);
  PERFORM ledger.require_human_approval('MANAGE_IAM', q.id, p_approval_token_id, ledger.jcs_sha256(v_pl));
  SELECT * INTO tk FROM ledger.approval_tokens x WHERE x.tenant_id = c.tenant_id AND x.id = p_approval_token_id;
  IF EXISTS (SELECT 1 FROM ledger.users u WHERE u.tenant_id = c.tenant_id AND u.id = ANY (v_rvk) AND u.is_active) THEN
    RAISE EXCEPTION 'IAM_REVIEW_REVOKED_USER_ACTIVE: a revoked user is active again' USING ERRCODE = 'L5409';
  END IF;
  INSERT INTO ledger.access_review_attestations (tenant_id, review_period_label, reviewed_user_count, revoked_user_count,
                                                 snapshot_sha256, attested_by, approval_token_id)
  VALUES (c.tenant_id, q.spec ->> 'review_period_label', cardinality(v_users), cardinality(v_rvk),
          ledger.jcs_sha256(v_pl -> 'snapshot'), tk.approved_by, p_approval_token_id)
  RETURNING id INTO v_id;
  UPDATE ledger.users u SET last_access_review_at = now() WHERE u.tenant_id = c.tenant_id AND u.id = ANY (v_users);
  UPDATE ledger.iam_change_requests x SET status = 'COMMITTED', committed_at = now() WHERE x.tenant_id = c.tenant_id AND x.id = q.id;
  RETURN jsonb_build_object('attestation_id', v_id::text, 'change_request_id', q.id::text,
                            'review_period_label', q.spec ->> 'review_period_label', 'reviewed_user_count', cardinality(v_users),
                            'revoked_user_count', cardinality(v_rvk), 'snapshot_sha256', v_pl ->> 'snapshot_sha256',
                            'attested_by', tk.approved_by::text, 'approval_token_id', p_approval_token_id::text, 'committed', true);
END;
$$;

CREATE FUNCTION ledger.iam_list_access_reviews()
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context;
BEGIN
  c := ledger._iam_require_read();
  RETURN COALESCE((SELECT jsonb_agg((to_jsonb(a) - 'tenant_id' - 'snapshot_sha256')
                                    || jsonb_build_object('snapshot_sha256', encode(a.snapshot_sha256, 'hex'))
                                    ORDER BY a.attested_at DESC)
                     FROM ledger.access_review_attestations a WHERE a.tenant_id = c.tenant_id), '[]'::jsonb);
END;
$$;

CREATE FUNCTION ledger.iam_mode_history()
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  c ledger.request_context;
BEGIN
  c := ledger._iam_require_read();
  RETURN jsonb_build_object(
    'current_mode', (SELECT CASE WHEN t.solo_owner_mode THEN 'SOLO_OWNER' ELSE 'DUAL' END FROM ledger.tenants t WHERE t.id = c.tenant_id),
    'transitions', COALESCE((SELECT jsonb_agg(to_jsonb(m) - 'tenant_id' - 'expected_action_type_gen' ORDER BY m.created_at, m.id)
                               FROM ledger.tenant_mode_transitions m WHERE m.tenant_id = c.tenant_id), '[]'::jsonb));
END;
$$;

DO $$
DECLARE
  f regprocedure;
BEGIN
  FOREACH f IN ARRAY ARRAY[
      'ledger.iam_access_review_due(integer)'::regprocedure,
      'ledger._iam_review_snapshot(uuid,uuid[])'::regprocedure,
      'ledger._iam_review_payload(uuid,uuid)'::regprocedure,
      'ledger.iam_preview_access_review(text,uuid[],uuid[])'::regprocedure,
      'ledger.iam_commit_access_review(uuid,uuid)'::regprocedure,
      'ledger.iam_list_access_reviews()'::regprocedure,
      'ledger.iam_mode_history()'::regprocedure] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
END $$;
GRANT EXECUTE ON FUNCTION ledger.iam_preview_access_review(text,uuid[],uuid[]) TO il_erp_preview;
GRANT EXECUTE ON FUNCTION ledger.iam_commit_access_review(uuid,uuid) TO il_erp_tier3_post;
GRANT EXECUTE ON FUNCTION ledger.iam_access_review_due(integer) TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;
GRANT EXECUTE ON FUNCTION ledger.iam_list_access_reviews() TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;
GRANT EXECUTE ON FUNCTION ledger.iam_mode_history() TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;
