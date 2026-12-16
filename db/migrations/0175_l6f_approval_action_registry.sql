-- ============================================================================
-- 0175 — Layer 6 foundation (part 1 of 2): the approval action registry and the 6 Layer 6 action types.
--
--   _approval_legacy_action_types (new)  IMMUTABLE constant: the approval_tokens action types that were live BEFORE this
--                                        migration (read from the live CHECK at migration time). These keep the exact
--                                        pre-0175 behaviour everywhere. Every other action type is "registry-governed".
--   approval_tokens_action_type_check    superset rebuild from the live constraint (pattern of 0120 / 0170) +
--                                        MANAGE_IAM, OFFBOARD_USER, ENROLL_MFA_RECOVERY, ROTATE_KMS_KEY,
--                                        MANAGE_IP_ALLOWLIST, DECLARE_SECURITY_INCIDENT (06-iam spec §1.4, Ring 1)
--   approval_action_registry (new)       global (no tenant rows), guard-read, append-only (no DELETE / TRUNCATE).
--                                        One row per registry-governed action type: its resolver, console_only flag,
--                                        optional approver-role restriction and the migration that registered it.
--                                        NO rows are inserted here: each Layer 6 lane registers its own type.
--   tg_approval_action_registry_validate every INSERT / UPDATE is validated (resolver shape, owner, SECURITY DEFINER,
--                                        pinned search_path, action type allowed by approval_tokens).
--   _approval_action_governed (new)      true when the type has a registry row OR is not a legacy type.
--   _approval_action_registered (new)    true when the type has a registry row (used by the approval_tokens trigger).
--   _approval_registry_resolve (new)     guard-only: looks up the registry row and calls its resolver.
--
-- Part 2 (0176) replaces mint_approval_token / tg_r3_token_mint_by_approver / require_human_approval(text,uuid) and adds
-- the generic preview, preview gate and consume functions.
--
-- ----------------------------------------------------------------------------
-- HOW A LANE REGISTERS AN APPROVAL ACTION  (copy this; one migration per lane)
-- ----------------------------------------------------------------------------
--  1. The action type must already be allowed by approval_tokens_action_type_check. The six Layer 6 types are added
--     here. A NEW type needs its own superset rebuild of that CHECK (copy the DO block below; never drop values).
--  2. Write the resolver, exactly this shape (the registry trigger refuses anything else):
--
--       CREATE FUNCTION ledger.<lane>_resolve_<thing>(p_tenant_id uuid, p_target_id uuid,
--                                                    OUT target_revision bigint, OUT created_by uuid)
--       LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, ledger AS $$
--       BEGIN
--         SELECT x.revision, x.created_by INTO target_revision, created_by
--           FROM ledger.<table> x WHERE x.tenant_id = p_tenant_id AND x.id = p_target_id;
--         IF NOT FOUND THEN   -- missing OR another tenant's row: the same answer (404 at the gateway)
--           RAISE EXCEPTION 'NOT_FOUND: <thing> %', p_target_id USING ERRCODE = 'P0002';
--         END IF;
--       END $$;
--       ALTER FUNCTION ledger.<lane>_resolve_<thing>(uuid,uuid) OWNER TO il_erp_guard;
--       REVOKE ALL ON FUNCTION ledger.<lane>_resolve_<thing>(uuid,uuid) FROM PUBLIC;
--       GRANT EXECUTE ON FUNCTION ledger.<lane>_resolve_<thing>(uuid,uuid) TO il_erp_guard;
--
--     <table>.revision must change on every UPDATE of anything the human approves (a BEFORE UPDATE trigger
--     NEW.revision := OLD.revision + 1), so an A -> B -> A edit is still a new revision.
--  3. Register it (a plain INSERT, nothing else is replaced):
--
--       INSERT INTO ledger.approval_action_registry (action_type, resolver, console_only, allowed_approver_roles,
--                                                   registered_in_migration)
--       VALUES ('MANAGE_IAM', 'ledger.<lane>_resolve_<thing>(uuid,uuid)', true, NULL, '01xx_<lane>.sql');
--
--     console_only = true: AGENT keys and channel MCP can never preview or commit it (DB-enforced).
--     allowed_approver_roles: NULL = OWNER or BOOKKEEPER (the mint's rule); '{OWNER}' narrows it.
--
--  4. Preview: a guard-owned SECURITY DEFINER function (EXECUTE to il_erp_preview) that builds the canonical payload and
--     returns   ledger.approval_preview_open('<TYPE>', p_target_id, v_payload)   (0176).
--  5. Commit: a guard-owned SECURITY DEFINER function (EXECUTE to the tier role) that locks the target, rebuilds the
--     same payload and calls  ledger.require_human_approval('<TYPE>', p_target_id, p_approval_token_id,
--     ledger.jcs_sha256(v_payload))  (0176) BEFORE it changes anything. In the TS manifest a console-only commit is
--     `write: false` (the single-use token is the replay guard, like approval_mint): console sessions have no
--     Idempotency-Key support, so `write: true` would refuse the console caller.
--  6. Do NOT name ledger functions l5_* / preview_* / commit_* / mint_*: tests/layer5/contract.test.ts pins that
--     name space to the Layer 5 manifest. Use a lane prefix (e.g. ledger.iam_preview_change_set).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- legacy action types (frozen BEFORE the superset add)
DO $$
DECLARE
  v_def  text;
  v_vals text[];
BEGIN
  SELECT pg_get_constraintdef(oid) INTO v_def FROM pg_constraint
   WHERE conrelid = 'ledger.approval_tokens'::regclass AND conname = 'approval_tokens_action_type_check';
  IF v_def ~ '''\{[A-Z0-9_,]+\}''' THEN
    v_vals := string_to_array((regexp_match(v_def, '''\{([A-Z0-9_,]+)\}'''))[1], ',');
  ELSE
    SELECT array_agg(m[1] ORDER BY ord) INTO v_vals
      FROM regexp_matches(v_def, '''([A-Z0-9_]+)''', 'g') WITH ORDINALITY AS x(m, ord);
  END IF;
  IF v_vals IS NULL OR cardinality(v_vals) < 80 OR NOT ('POST_LOAN_DRAWDOWN' = ANY (v_vals)) THEN
    RAISE EXCEPTION '0175: could not read approval_tokens_action_type_check (%).', v_def;
  END IF;
  IF v_vals && ARRAY['MANAGE_IAM','OFFBOARD_USER','ENROLL_MFA_RECOVERY','ROTATE_KMS_KEY','MANAGE_IP_ALLOWLIST',
                     'DECLARE_SECURITY_INCIDENT'] THEN
    RAISE EXCEPTION '0175: a Layer 6 action type is already live; the legacy list would include it';
  END IF;
  EXECUTE format($f$
    CREATE FUNCTION ledger._approval_legacy_action_types()
    RETURNS text[]
    LANGUAGE sql
    IMMUTABLE PARALLEL SAFE
    SET search_path = pg_catalog
    AS $b$ SELECT %L::text[] $b$ $f$, v_vals);
END
$$;
COMMENT ON FUNCTION ledger._approval_legacy_action_types() IS
  '0175: approval_tokens action types live before Layer 6. These keep their pre-0175 mint / trigger / gate behaviour; '
  'every other type is registry-governed (ledger.approval_action_registry).';

-- ---------------------------------------------------------------- approval_tokens.action_type: superset re-add
DO $$
DECLARE
  v_def  text;
  v_vals text[];
  v_old  text[];
  v_new  text;
BEGIN
  SELECT pg_get_constraintdef(oid) INTO v_def FROM pg_constraint
   WHERE conrelid = 'ledger.approval_tokens'::regclass AND conname = 'approval_tokens_action_type_check';
  IF v_def ~ '''\{[A-Z0-9_,]+\}''' THEN
    v_vals := string_to_array((regexp_match(v_def, '''\{([A-Z0-9_,]+)\}'''))[1], ',');
  ELSE
    SELECT array_agg(m[1] ORDER BY ord) INTO v_vals
      FROM regexp_matches(v_def, '''([A-Z0-9_]+)''', 'g') WITH ORDINALITY AS x(m, ord);
  END IF;
  IF v_vals IS NULL OR cardinality(v_vals) < 80 THEN
    RAISE EXCEPTION '0175: could not read approval_tokens_action_type_check (%).', v_def;
  END IF;
  v_old := v_vals;
  FOREACH v_new IN ARRAY ARRAY['MANAGE_IAM','OFFBOARD_USER','ENROLL_MFA_RECOVERY','ROTATE_KMS_KEY','MANAGE_IP_ALLOWLIST',
                               'DECLARE_SECURITY_INCIDENT'] LOOP
    IF NOT v_new = ANY (v_vals) THEN
      v_vals := v_vals || v_new;
    END IF;
  END LOOP;
  IF NOT (v_old <@ v_vals) THEN
    RAISE EXCEPTION '0175: the rebuilt action list would drop values';
  END IF;
  ALTER TABLE ledger.approval_tokens DROP CONSTRAINT approval_tokens_action_type_check;
  EXECUTE format('ALTER TABLE ledger.approval_tokens ADD CONSTRAINT approval_tokens_action_type_check CHECK (action_type = ANY (%L::text[]))',
                 v_vals);
END
$$;

-- ---------------------------------------------------------------- the registry (global, guard-read, append-only)
CREATE TABLE ledger.approval_action_registry (
  action_type             text        PRIMARY KEY CHECK (action_type ~ '^[A-Z][A-Z0-9_]{2,63}$'),
  -- text, not regprocedure: a reg* OID column in a user table blocks pg_upgrade. The trigger resolves it with
  -- to_regprocedure() and stores the canonical 'ledger.<fn>(uuid, uuid)' form.
  resolver                text        NOT NULL,
  console_only            boolean     NOT NULL DEFAULT true,
  allowed_approver_roles  text[]      CHECK (allowed_approver_roles IS NULL
                                             OR (cardinality(allowed_approver_roles) > 0
                                                 AND allowed_approver_roles <@ ARRAY['OWNER','BOOKKEEPER']::text[])),
  registered_in_migration text        NOT NULL CHECK (registered_in_migration ~ '^[0-9]{4}_[a-z0-9_]+\.sql$'),
  created_at              timestamptz NOT NULL DEFAULT now()
);
COMMENT ON TABLE ledger.approval_action_registry IS
  '0175: registry-governed approval action types (Layer 6 and later). mint_approval_token, tg_r3_token_mint_by_approver, '
  'require_human_approval and approval_preview_open handle every type with a row here generically. No tenant rows.';
ALTER TABLE ledger.approval_action_registry OWNER TO il_erp_owner;
REVOKE ALL ON ledger.approval_action_registry FROM PUBLIC;
GRANT SELECT ON ledger.approval_action_registry TO il_erp_guard;

CREATE TRIGGER trg_approval_action_registry_no_truncate BEFORE TRUNCATE ON ledger.approval_action_registry
  FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate();
ALTER TABLE ledger.approval_action_registry ENABLE ALWAYS TRIGGER trg_approval_action_registry_no_truncate;

CREATE FUNCTION ledger.tg_approval_action_registry_validate()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  p     pg_proc;
  v_ck  text;
  v_oid oid;
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'APPROVAL_REGISTRY_APPEND_ONLY: registry rows are never deleted (% stays registered)', OLD.action_type
      USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'UPDATE' AND NEW.action_type <> OLD.action_type THEN
    RAISE EXCEPTION 'APPROVAL_REGISTRY_APPEND_ONLY: action_type is immutable' USING ERRCODE = '42501';
  END IF;
  SELECT pg_get_constraintdef(oid) INTO v_ck FROM pg_constraint
   WHERE conrelid = 'ledger.approval_tokens'::regclass AND conname = 'approval_tokens_action_type_check';
  IF v_ck IS NULL OR v_ck !~ ('[{,'']' || NEW.action_type || '[},'']') THEN
    RAISE EXCEPTION 'APPROVAL_REGISTRY_INVALID: % is not allowed by approval_tokens_action_type_check (add it there first)',
      NEW.action_type USING ERRCODE = '23514';
  END IF;
  v_oid := to_regprocedure(NEW.resolver);
  IF v_oid IS NULL THEN
    RAISE EXCEPTION 'APPROVAL_REGISTRY_INVALID: resolver % does not name an existing function (write ledger.<fn>(uuid,uuid))',
      NEW.resolver USING ERRCODE = '23514';
  END IF;
  SELECT * INTO p FROM pg_proc x WHERE x.oid = v_oid;
  IF p.pronamespace <> 'ledger'::regnamespace
     OR p.pronargs <> 2 OR p.proargtypes[0] <> 'uuid'::regtype OR p.proargtypes[1] <> 'uuid'::regtype
     OR p.proretset
     OR p.proallargtypes IS DISTINCT FROM ARRAY['uuid'::regtype, 'uuid'::regtype, 'bigint'::regtype, 'uuid'::regtype]::oid[]
     OR p.proargmodes IS DISTINCT FROM ARRAY['i','i','o','o']::"char"[]
     OR p.proargnames[3:4] IS DISTINCT FROM ARRAY['target_revision','created_by']::text[] THEN
    RAISE EXCEPTION 'APPROVAL_REGISTRY_INVALID: resolver % must be ledger.<fn>(p_tenant_id uuid, p_target_id uuid, OUT target_revision bigint, OUT created_by uuid)',
      NEW.resolver USING ERRCODE = '23514';
  END IF;
  IF NOT p.prosecdef OR pg_get_userbyid(p.proowner) <> 'il_erp_guard'
     OR NOT EXISTS (SELECT 1 FROM unnest(COALESCE(p.proconfig, '{}'::text[])) cfg WHERE cfg LIKE 'search_path=%')
     OR NOT has_function_privilege('il_erp_guard', p.oid, 'EXECUTE')
     OR p.proacl IS NULL OR EXISTS (SELECT 1 FROM aclexplode(p.proacl) a WHERE a.grantee = 0) THEN
    RAISE EXCEPTION 'APPROVAL_REGISTRY_INVALID: resolver % must be SECURITY DEFINER, owned by il_erp_guard, with a pinned search_path, EXECUTE to il_erp_guard and none to PUBLIC',
      NEW.resolver USING ERRCODE = '23514';
  END IF;
  NEW.resolver := format('ledger.%I(%s)', p.proname, oidvectortypes(p.proargtypes));
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_approval_action_registry_validate
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.approval_action_registry
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_approval_action_registry_validate();
ALTER TABLE ledger.approval_action_registry ENABLE ALWAYS TRIGGER trg_approval_action_registry_validate;

-- ---------------------------------------------------------------- lookups
-- Called from SECURITY INVOKER triggers on approval_tokens / approval_previews under every role that may insert there,
-- so it is a guard-owned SECURITY DEFINER with the same EXECUTE list as require_human_approval (never PUBLIC).
CREATE FUNCTION ledger._approval_action_governed(p_action_type text)
RETURNS boolean
LANGUAGE sql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
  SELECT EXISTS (SELECT 1 FROM ledger.approval_action_registry r WHERE r.action_type = p_action_type)
      OR NOT (p_action_type = ANY (ledger._approval_legacy_action_types()))
$$;

CREATE FUNCTION ledger._approval_action_registered(p_action_type text)
RETURNS boolean
LANGUAGE sql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
  SELECT EXISTS (SELECT 1 FROM ledger.approval_action_registry r WHERE r.action_type = p_action_type)
$$;

-- guard-only: registry row + resolver call. Raises when the type is not registered or the resolver refuses.
CREATE FUNCTION ledger._approval_registry_resolve(p_action_type text, p_tenant_id uuid, p_target_id uuid,
                                                  OUT target_revision bigint, OUT created_by uuid)
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_fn text;
BEGIN
  SELECT format('%I.%I', n.nspname, p.proname) INTO v_fn
    FROM ledger.approval_action_registry r
    JOIN pg_proc p ON p.oid = to_regprocedure(r.resolver)
    JOIN pg_namespace n ON n.oid = p.pronamespace
   WHERE r.action_type = p_action_type;
  IF v_fn IS NULL THEN
    RAISE EXCEPTION 'APPROVAL_ACTION_NOT_REGISTERED: % has no row in ledger.approval_action_registry', p_action_type
      USING ERRCODE = 'L5422';
  END IF;
  EXECUTE format('SELECT x.target_revision, x.created_by FROM %s($1::uuid, $2::uuid) x', v_fn)
     INTO target_revision, created_by USING p_tenant_id, p_target_id;
  IF target_revision IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: % target %', p_action_type, p_target_id USING ERRCODE = 'P0002';
  END IF;
END;
$$;

DO $$
DECLARE
  f REGPROCEDURE;
  r text;
BEGIN
  FOREACH f IN ARRAY ARRAY[
      'ledger._approval_legacy_action_types()'::regprocedure,
      'ledger.tg_approval_action_registry_validate()'::regprocedure,
      'ledger._approval_action_governed(text)'::regprocedure,
      'ledger._approval_action_registered(text)'::regprocedure,
      'ledger._approval_registry_resolve(text,uuid,uuid)'::regprocedure] LOOP
    EXECUTE format('ALTER FUNCTION %s OWNER TO il_erp_guard', f);
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f);
    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO il_erp_guard', f);
  END LOOP;
  -- the same role list require_human_approval(text,uuid) carries: every role whose statements can reach the
  -- approval_tokens / approval_previews triggers
  FOREACH r IN ARRAY ARRAY['il_erp_owner','il_erp_tier1_ro','il_erp_tier2_draft','il_erp_tier3_post','il_erp_cpa_auditor',
      'il_erp_tier2_issue','il_erp_shaam_worker','il_erp_sig_verifier','il_erp_security_officer','il_erp_treasury_worker',
      'il_erp_webhook_worker','il_erp_backup_verifier','il_erp_vendor_admin','il_erp_gateway','il_erp_preview'] LOOP
    EXECUTE format('GRANT EXECUTE ON FUNCTION ledger._approval_legacy_action_types() TO %I', r);
    EXECUTE format('GRANT EXECUTE ON FUNCTION ledger._approval_action_governed(text) TO %I', r);
    EXECUTE format('GRANT EXECUTE ON FUNCTION ledger._approval_action_registered(text) TO %I', r);
  END LOOP;
END $$;
