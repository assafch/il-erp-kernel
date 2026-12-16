-- ============================================================================
-- 0720 — BH-56: the IAM preview refuses a scope limit that overlaps a stored limit of the same user and kind.
--
-- Defect: a console user asked for a second MAX_* scope limit for a user who already had an open limit of the same kind.
-- POST /v1/previews/iam-change-set (USER_SCOPE_CHANGE) answered 201, the owner minted the approval, and the commit hit the
-- exclusion constraint ex_user_scope_limits_no_overlap (0190, SQLSTATE 23P01), which the gateway answered with HTTP 500.
-- Rules: the gateway error contract (src/layer5/errors.ts, spec 05 section 2): a predictable client conflict is a 4xx,
-- never a 500.
--
-- Fix (two parts):
--   1. src/layer5/errors.ts maps SQLSTATE 23P01 to 409 CONFLICT (the commit stays the final word).
--   2. This migration: ledger.iam_preview_change_set refuses, with L5422 IAM_SCOPE_LIMIT_OVERLAP, an add[] item of a
--      USER_SCOPE_CHANGE whose kind is under the constraint (MAX_* or ALLOWED_DOC_TYPES) and whose date range overlaps a
--      stored limit of the same tenant, user and kind. A stored limit named in end[] of the same spec counts with its new
--      end date (COALESCE(end.effective_to, CURRENT_DATE - 1)), as the commit ends rows before it inserts.
--      The check is plain date comparison (inclusive ends, NULL end = open), the same predicate as the constraint.
--      It is skipped when a date or the end[] id does not parse, or when an item's end is before its start: the commit
--      refuses those (as before), and the preview adds no new error.
--      Not checked here: two add[] items of one spec against each other (the commit refuses them with 23P01 -> 409;
--      tests/layer6-b/rbac.test.ts #22 needs that preview to pass).
--
-- ledger.iam_preview_change_set keeps its signature, owner il_erp_guard, grants (il_erp_preview only, no PUBLIC),
-- SECURITY DEFINER, VOLATILE and search_path. Started from pg_get_functiondef on a DB migrated through 0660.
-- It reads only (no new lock); the preview and the token are not written when the check refuses.
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger.iam_preview_change_set(p_request_kind text, p_target_role_id uuid, p_beneficiary_user_id uuid, p_spec jsonb)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c    ledger.request_context;
  d    jsonb;
  v_id uuid;
  e    jsonb;
  v_hit uuid;
BEGIN
  c := ledger.l5_ctx();
  IF p_request_kind = 'ACCESS_REVIEW' THEN
    RAISE EXCEPTION 'VALIDATION_FAILED: an access review uses iam_preview_access_review' USING ERRCODE = 'L5422';
  END IF;
  d := ledger.iam_evaluate_access(c.tenant_id, c.actor_user_id, 'iam.request_change');
  IF NOT COALESCE((d ->> 'allowed')::boolean, false) THEN
    RAISE EXCEPTION 'PERMISSION_DENIED: iam.request_change — %', d ->> 'detail' USING ERRCODE = 'L5403';
  END IF;
  PERFORM ledger._iam_validate_spec(c.tenant_id, p_request_kind, p_target_role_id, p_beneficiary_user_id, p_spec);
  -- BH-56: an add[] item that overlaps a stored limit of the same user and kind (after this spec's end[] items)
  IF p_request_kind = 'USER_SCOPE_CHANGE'
     AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(COALESCE(p_spec -> 'end', '[]')) x
                      WHERE NOT pg_input_is_valid(x ->> 'id', 'uuid')
                         OR (x ->> 'effective_to' IS NOT NULL AND NOT pg_input_is_valid(x ->> 'effective_to', 'date'))) THEN
    FOR e IN SELECT x FROM jsonb_array_elements(COALESCE(p_spec -> 'add', '[]')) x LOOP
      CONTINUE WHEN e ->> 'scope_kind' IS NULL OR NOT (e ->> 'scope_kind' LIKE 'MAX_%' OR e ->> 'scope_kind' = 'ALLOWED_DOC_TYPES');
      CONTINUE WHEN (e ->> 'effective_from' IS NOT NULL AND NOT pg_input_is_valid(e ->> 'effective_from', 'date'))
                 OR (e ->> 'effective_to' IS NOT NULL AND NOT pg_input_is_valid(e ->> 'effective_to', 'date'));
      CONTINUE WHEN (e ->> 'effective_to')::date < COALESCE((e ->> 'effective_from')::date, CURRENT_DATE);
      SELECT s.id INTO v_hit
        FROM (SELECT x.id, x.effective_from,
                     CASE WHEN en.item IS NULL THEN x.effective_to
                          ELSE COALESCE((en.item ->> 'effective_to')::date, CURRENT_DATE - 1) END AS effective_to
                FROM ledger.user_scope_limits x
                LEFT JOIN LATERAL (SELECT y AS item FROM jsonb_array_elements(COALESCE(p_spec -> 'end', '[]')) y
                                    WHERE (y ->> 'id')::uuid = x.id LIMIT 1) en ON true
               WHERE x.tenant_id = c.tenant_id AND x.user_id = p_beneficiary_user_id AND x.scope_kind = e ->> 'scope_kind') s
       WHERE s.effective_from <= COALESCE((e ->> 'effective_to')::date, 'infinity'::date)
         AND COALESCE((e ->> 'effective_from')::date, CURRENT_DATE) <= COALESCE(s.effective_to, 'infinity'::date)
       ORDER BY s.id
       LIMIT 1;
      IF v_hit IS NOT NULL THEN
        RAISE EXCEPTION 'IAM_SCOPE_LIMIT_OVERLAP: the new % limit overlaps scope limit % of this user; end it in end[] first',
          e ->> 'scope_kind', v_hit USING ERRCODE = 'L5422';
      END IF;
    END LOOP;
  END IF;
  INSERT INTO ledger.iam_change_requests (tenant_id, request_kind, target_role_id, beneficiary_user_id, spec, base_iam_revision,
                                          created_by)
  SELECT c.tenant_id, p_request_kind, p_target_role_id, p_beneficiary_user_id, p_spec, t.iam_revision, c.actor_user_id
    FROM ledger.tenants t WHERE t.id = c.tenant_id
  RETURNING id INTO v_id;
  RETURN jsonb_build_object('change_request_id', v_id::text)
      || ledger.approval_preview_open('MANAGE_IAM', v_id, ledger._iam_request_payload(c.tenant_id, v_id));
END;
$function$;

-- CREATE OR REPLACE keeps the owner and the ACL; restate them so a rebuilt DB matches 0194.
ALTER FUNCTION ledger.iam_preview_change_set(text,uuid,uuid,jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.iam_preview_change_set(text,uuid,uuid,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.iam_preview_change_set(text,uuid,uuid,jsonb) TO il_erp_preview;
