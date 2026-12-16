-- ============================================================================
-- 0170 — fix3 shared approval pieces: POST_LOAN_DRAWDOWN action type, mint checks for the two bundle-style
--        Layer 5 actions, and a transaction-scoped bundle grant for the 0096 document / journal gates.
--
--   approval_tokens_action_type_check   superset rebuild from the live constraint (+ POST_LOAN_DRAWDOWN)
--   tg_r3_token_mint_by_approver        rebuilt from pg_get_functiondef: POST_LOAN_DRAWDOWN joins the Layer 5 branch
--                                       (console mint by the session's own user, otherwise the Ring 3 bound-actor rule)
--   mint_approval_token                 rebuilt from pg_get_functiondef: MATCH_AR_PAYMENT and POST_LOAN_DRAWDOWN get the
--                                       same mint-time revision check and creator (DUAL control) rule FINALIZE_DOCUMENT has
--   approval_bundle_grants (new)        guard-only, append-only. A commit that consumed ONE bundle token (MATCH_AR_PAYMENT)
--                                       writes one row per object it finalizes, keyed by pg_current_xact_id()
--   require_human_approval              rebuilt from pg_get_functiondef: a grant row of THIS transaction for exactly
--                                       (gated action, target) counts like a consumed token. Nothing else changes.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- approval_tokens.action_type: superset re-add
-- Built from the live constraint so values other migrations added are kept. PostgreSQL prints the constraint either as
-- ARRAY['A'::text, ...] or as '{A,B,...}'::text[]; both forms are read, and the old set must survive in the new one.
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
    RAISE EXCEPTION '0170: could not read approval_tokens_action_type_check (%).', v_def;
  END IF;
  v_old := v_vals;
  FOREACH v_new IN ARRAY ARRAY['POST_LOAN_DRAWDOWN'] LOOP
    IF NOT v_new = ANY (v_vals) THEN
      v_vals := v_vals || v_new;
    END IF;
  END LOOP;
  IF NOT (v_old <@ v_vals) THEN
    RAISE EXCEPTION '0170: the rebuilt action list would drop values';
  END IF;
  ALTER TABLE ledger.approval_tokens DROP CONSTRAINT approval_tokens_action_type_check;
  EXECUTE format('ALTER TABLE ledger.approval_tokens ADD CONSTRAINT approval_tokens_action_type_check CHECK (action_type = ANY (%L::text[]))',
                 v_vals);
END
$$;

-- ---------------------------------------------------------------- mint-by-approver trigger (from pg_get_functiondef, 0120 body)
-- One change: POST_LOAN_DRAWDOWN is added to the Layer 5 list.
CREATE OR REPLACE FUNCTION ledger.tg_r3_token_mint_by_approver()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c ledger.request_context;
BEGIN
  IF NEW.action_type IN ('APPROVE_SUPPLIER_BANK_CHANGE','REVERIFY_SUPPLIER_BANK_CHANGE','APPROVE_PAYMENT_RUN',
       'DISPATCH_PAYMENT_RUN','APPROVE_AND_DISPATCH_PAYMENT_RUN','SETTLE_PAYMENT_RUN','APPROVE_FX_REVAL',
       'VOID_FX_REVAL','OVERRIDE_RESTRICTED_ACCOUNT','MANUAL_BANK_MATCH_OVERRIDE',
       'LINK_NON_BUSINESS_BANK_ACCOUNT','DECIDE_FEED_OVERLAP','APPROVE_RECON_RULE','VOID_MASAV_BATCH',
       'REVERSE_WHT_CROSS_YEAR','CREATE_RECON','CREATE_EXTERNAL_RECON','CANCEL_EXTERNAL_RECON',
       'POST_TAX_ADVANCE_ACCRUAL','APPROVE_DUPLICATE_SUPPLIER_VAT','SOLO_OWNER_STEPUP','APPROVE_MASAV_DEBIT_RUN')
     AND NEW.approved_by IS DISTINCT FROM ledger._r3_actor(NEW.tenant_id) THEN
    RAISE EXCEPTION 'R3_TOKEN_MINT_NOT_APPROVER: a Ring 3 approval token can only be minted by its approver''s own verified session'
      USING ERRCODE = '42501';
  END IF;
  -- Layer 5 types: a console session (0097 mint_approval_token) is the approver's own verified session; anywhere
  -- else the Ring 3 bound-actor rule applies unchanged.
  IF NEW.action_type IN ('MANAGE_WEBHOOK','MATCH_AR_PAYMENT','POST_LOAN_DRAWDOWN') THEN
    c := ledger.l5_current_context();
    IF c.xid IS NOT NULL AND c.credential_kind = 'CONSOLE_SESSION' THEN
      IF NEW.approved_by IS DISTINCT FROM c.actor_user_id THEN
        RAISE EXCEPTION 'R3_TOKEN_MINT_NOT_APPROVER: a Layer 5 approval token can only be minted by its approver''s own console session'
          USING ERRCODE = '42501';
      END IF;
    ELSIF NEW.approved_by IS DISTINCT FROM ledger._r3_actor(NEW.tenant_id) THEN
      RAISE EXCEPTION 'R3_TOKEN_MINT_NOT_APPROVER: a Ring 3 approval token can only be minted by its approver''s own verified session'
        USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN NEW;  -- field immutability after INSERT is Ring 1 tg_approval_tokens_guard
END;
$function$;

-- ---------------------------------------------------------------- mint (from pg_get_functiondef, 0097 body)
-- One change: the FINALIZE_DOCUMENT revision / creator block gains MATCH_AR_PAYMENT (the match's draft receipt revision,
-- the draft receipt's author) and POST_LOAN_DRAWDOWN (the loan revision, the loan card's author).
CREATE OR REPLACE FUNCTION ledger.mint_approval_token(p_preview_id uuid, p_ttl_seconds integer DEFAULT 600)
 RETURNS jsonb
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  c        ledger.request_context;
  s        ledger.console_sessions;
  u        ledger.users;
  p        ledger.approval_previews;
  v_rev    bigint;
  v_creat  uuid;
  v_solo   boolean;
  v_mode   text;
  v_fresh  boolean;
  v_ttl    integer := LEAST(GREATEST(COALESCE(p_ttl_seconds, 600), 60), 900);
  v_tok    uuid;
  v_exp    timestamptz;
BEGIN
  c := ledger.l5_ctx();
  IF c.credential_kind <> 'CONSOLE_SESSION' THEN
    RAISE EXCEPTION 'APPROVAL_MINT_CONSOLE_ONLY: approval tokens are minted only from a human console session (got %)',
      c.credential_kind USING ERRCODE = 'L5403';
  END IF;
  SELECT * INTO s FROM ledger.console_sessions x WHERE x.tenant_id = c.tenant_id AND x.id = c.credential_id FOR SHARE;
  v_fresh := (s.stepup_method = 'WEBAUTHN' AND s.stepup_verified_at > now() - INTERVAL '15 minutes')
          OR (s.mfa_method = 'WEBAUTHN' AND s.mfa_verified_at > now() - INTERVAL '15 minutes');
  IF NOT COALESCE(v_fresh, false) THEN
    RAISE EXCEPTION 'APPROVAL_MFA_INSUFFICIENT: minting needs a WebAuthn assertion from the last 15 minutes (TOTP is not enough)'
      USING ERRCODE = 'L5403';
  END IF;
  SELECT * INTO u FROM ledger.users x WHERE x.tenant_id = c.tenant_id AND x.id = c.actor_user_id;
  IF u.id IS NULL OR NOT u.is_active OR u.role NOT IN ('OWNER','BOOKKEEPER') THEN
    RAISE EXCEPTION 'APPROVAL_APPROVER_INVALID: only an active OWNER or BOOKKEEPER may approve' USING ERRCODE = 'L5403';
  END IF;

  SELECT * INTO p FROM ledger.approval_previews x WHERE x.tenant_id = c.tenant_id AND x.id = p_preview_id FOR UPDATE;
  IF p.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: approval preview %', p_preview_id USING ERRCODE = 'P0002';
  END IF;
  IF p.status <> 'PENDING' OR p.expires_at <= now() THEN
    RAISE EXCEPTION 'APPROVAL_PREVIEW_NOT_PENDING: preview is % (expires %)', p.status, p.expires_at USING ERRCODE = 'L5409';
  END IF;
  IF p.action_type = 'FINALIZE_DOCUMENT' THEN
    SELECT d.revision, d.created_by INTO v_rev, v_creat FROM ledger.documents d WHERE d.tenant_id = c.tenant_id AND d.id = p.target_id;
    IF v_rev IS DISTINCT FROM p.target_revision THEN
      RAISE EXCEPTION 'REVISION_CONFLICT: document changed after the preview (preview rev %, now %)', p.target_revision, v_rev
        USING ERRCODE = 'L5409';
    END IF;
  ELSIF p.action_type = 'MATCH_AR_PAYMENT' THEN
    SELECT d.revision, d.created_by INTO v_rev, v_creat
      FROM ledger.ar_payment_matches m
      JOIN ledger.documents d ON d.tenant_id = m.tenant_id AND d.id = m.proposed_document_id
     WHERE m.tenant_id = c.tenant_id AND m.id = p.target_id;
    IF v_rev IS DISTINCT FROM p.target_revision THEN
      RAISE EXCEPTION 'REVISION_CONFLICT: the draft receipt changed after the preview (preview rev %, now %)', p.target_revision, v_rev
        USING ERRCODE = 'L5409';
    END IF;
  ELSIF p.action_type = 'POST_LOAN_DRAWDOWN' THEN
    SELECT l.revision, l.created_by INTO v_rev, v_creat FROM ledger.loans l WHERE l.tenant_id = c.tenant_id AND l.id = p.target_id;
    IF v_rev IS DISTINCT FROM p.target_revision THEN
      RAISE EXCEPTION 'REVISION_CONFLICT: the loan changed after the preview (preview rev %, now %)', p.target_revision, v_rev
        USING ERRCODE = 'L5409';
    END IF;
  END IF;

  SELECT t.solo_owner_mode INTO v_solo FROM ledger.tenants t WHERE t.id = c.tenant_id;
  IF u.id <> p.requested_by AND u.id IS DISTINCT FROM v_creat THEN
    v_mode := 'DUAL';
  ELSIF v_solo AND u.role = 'OWNER' AND s.stepup_method = 'WEBAUTHN' AND s.stepup_verified_at > now() - INTERVAL '15 minutes' THEN
    v_mode := 'SOLO_OWNER_STEPUP';
  ELSE
    RAISE EXCEPTION 'APPROVAL_DUAL_CONTROL_VIOLATION: the approver requested or created this change' USING ERRCODE = 'L5403';
  END IF;

  v_exp := now() + make_interval(secs => v_ttl);
  INSERT INTO ledger.approval_tokens (tenant_id, action_type, target_id, payload_sha256, approved_by, expires_at, preview_id,
         target_revision, requested_by, approved_via_console_session_id, approval_mode, mfa_challenge_sha256)
  VALUES (c.tenant_id, p.action_type, p.target_id, p.payload_sha256, u.id, v_exp, p.id, p.target_revision, p.requested_by,
          s.id, v_mode,
          public.digest(convert_to(c.tenant_id::text || p.id::text, 'UTF8') || p.payload_sha256 || public.gen_random_bytes(32), 'sha256'))
  RETURNING id INTO v_tok;
  UPDATE ledger.approval_previews x SET status = 'APPROVED' WHERE x.tenant_id = c.tenant_id AND x.id = p.id;

  RETURN jsonb_build_object('approval_token_id', v_tok::text, 'preview_id', p.id::text, 'action_type', p.action_type,
                            'target_id', p.target_id::text, 'approval_mode', v_mode, 'expires_at', v_exp);
END;
$function$;

-- ---------------------------------------------------------------- bundle grants (guard-only, append-only)
-- One row = "in transaction <xid>, the console-approved bundle token <approval_token_id> covers <gated_action_type> on
-- <target_id>". Only il_erp_guard may insert (the commit function, SECURITY DEFINER); the insert trigger re-checks that
-- the token is a MATCH_AR_PAYMENT token consumed in this very transaction and that the target is that match's own draft
-- receipt (FINALIZE_DOCUMENT) or fee entry (POST_ENTRY). Rows are never updated or deleted; a later transaction has a
-- different xid, so a row never opens a gate twice.
CREATE TABLE ledger.approval_bundle_grants (
  xid                 xid8        NOT NULL,
  tenant_id           UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  approval_token_id   UUID        NOT NULL,
  bundle_action_type  TEXT        NOT NULL CHECK (bundle_action_type IN ('MATCH_AR_PAYMENT')),
  gated_action_type   TEXT        NOT NULL CHECK (gated_action_type IN ('FINALIZE_DOCUMENT','POST_ENTRY')),
  target_id           UUID        NOT NULL,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (xid, tenant_id, gated_action_type, target_id),
  FOREIGN KEY (tenant_id, approval_token_id) REFERENCES ledger.approval_tokens(tenant_id, id) ON DELETE RESTRICT
);
CREATE INDEX idx_approval_bundle_grants_token ON ledger.approval_bundle_grants (tenant_id, approval_token_id);

ALTER TABLE ledger.approval_bundle_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.approval_bundle_grants FORCE ROW LEVEL SECURITY;
CREATE POLICY p_tenant_iso ON ledger.approval_bundle_grants FOR ALL
  USING (tenant_id = ledger.current_tenant_id())
  WITH CHECK (tenant_id = ledger.current_tenant_id());
CREATE TRIGGER trg_approval_bundle_grants_no_truncate BEFORE TRUNCATE ON ledger.approval_bundle_grants
  FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate();
ALTER TABLE ledger.approval_bundle_grants ENABLE ALWAYS TRIGGER trg_approval_bundle_grants_no_truncate;
ALTER TABLE ledger.approval_bundle_grants OWNER TO il_erp_owner;
REVOKE ALL ON ledger.approval_bundle_grants FROM PUBLIC;
GRANT SELECT, INSERT ON ledger.approval_bundle_grants TO il_erp_guard;

CREATE FUNCTION ledger.tg_l5_bundle_grant_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  t  ledger.approval_tokens;
  ok boolean;
BEGIN
  IF TG_OP <> 'INSERT' THEN
    RAISE EXCEPTION 'APPROVAL_BUNDLE_GRANT_IMMUTABLE: bundle grants are append-only' USING ERRCODE = '42501';
  END IF;
  IF current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'APPROVAL_BUNDLE_GRANT_FORBIDDEN: only the guard commit functions record bundle grants' USING ERRCODE = '42501';
  END IF;
  IF NEW.xid IS DISTINCT FROM pg_current_xact_id() THEN
    RAISE EXCEPTION 'APPROVAL_BUNDLE_GRANT_FORBIDDEN: a bundle grant is recorded only for the current transaction' USING ERRCODE = '42501';
  END IF;
  SELECT * INTO t FROM ledger.approval_tokens x WHERE x.tenant_id = NEW.tenant_id AND x.id = NEW.approval_token_id;
  IF t.id IS NULL OR t.action_type <> NEW.bundle_action_type OR t.preview_id IS NULL OR t.approved_via_console_session_id IS NULL
     OR t.consumed_in_xid IS DISTINCT FROM pg_current_xact_id() THEN
    RAISE EXCEPTION 'APPROVAL_BUNDLE_GRANT_FORBIDDEN: the bundle token must be console-minted and consumed in this transaction'
      USING ERRCODE = '42501';
  END IF;
  IF NEW.bundle_action_type = 'MATCH_AR_PAYMENT' THEN
    SELECT CASE NEW.gated_action_type
             WHEN 'FINALIZE_DOCUMENT' THEN m.proposed_document_id = NEW.target_id
             WHEN 'POST_ENTRY'        THEN m.fee_journal_entry_id = NEW.target_id
           END INTO ok
      FROM ledger.ar_payment_matches m WHERE m.tenant_id = t.tenant_id AND m.id = t.target_id;
  END IF;
  IF NOT COALESCE(ok, false) THEN
    RAISE EXCEPTION 'APPROVAL_BUNDLE_GRANT_FORBIDDEN: % on % is not part of the approved bundle', NEW.gated_action_type, NEW.target_id
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_l5_bundle_grant_guard
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.approval_bundle_grants
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_l5_bundle_grant_guard();
ALTER TABLE ledger.approval_bundle_grants ENABLE ALWAYS TRIGGER trg_l5_bundle_grant_guard;

-- ---------------------------------------------------------------- require_human_approval (from pg_get_functiondef, 0096 body)
-- One change: after the "token consumed in this xact" test, a bundle grant of this xact for exactly (action, target),
-- whose token is console-minted and consumed in this xact, passes too.
CREATE OR REPLACE FUNCTION ledger.require_human_approval(p_action_type text, p_target_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  c        ledger.request_context;
  v_pol    text;
  v_tok    boolean;
  v_role   text;
  v_solo   boolean;
BEGIN
  c := ledger.l5_current_context();
  IF c.xid IS NULL THEN
    RETURN;
  END IF;
  SELECT EXISTS (
    SELECT 1 FROM ledger.approval_tokens t
     WHERE t.tenant_id = c.tenant_id AND t.action_type = p_action_type AND t.target_id = p_target_id
       AND t.preview_id IS NOT NULL AND t.approved_via_console_session_id IS NOT NULL
       AND t.consumed_in_xid = pg_current_xact_id()) INTO v_tok;
  IF v_tok THEN
    RETURN;
  END IF;
  -- 0170: one console-approved bundle token (e.g. MATCH_AR_PAYMENT) consumed in THIS xact, recorded for exactly this target
  SELECT EXISTS (
    SELECT 1 FROM ledger.approval_bundle_grants b
      JOIN ledger.approval_tokens t ON t.tenant_id = b.tenant_id AND t.id = b.approval_token_id
     WHERE b.xid = pg_current_xact_id() AND b.tenant_id = c.tenant_id
       AND b.gated_action_type = p_action_type AND b.target_id = p_target_id
       AND t.action_type = b.bundle_action_type
       AND t.preview_id IS NOT NULL AND t.approved_via_console_session_id IS NOT NULL
       AND t.consumed_in_xid = pg_current_xact_id()) INTO v_tok;
  IF v_tok THEN
    RETURN;
  END IF;
  IF c.key_class = 'AGENT' THEN
    RAISE EXCEPTION 'APPROVAL_TOKEN_REQUIRED: AGENT credentials need a human-approved % token for %', p_action_type, p_target_id
      USING ERRCODE = 'L5403';
  END IF;
  SELECT p.human_ui_policy INTO v_pol FROM ledger.tenant_approval_policies p
   WHERE p.tenant_id = c.tenant_id AND p.action_type = p_action_type;
  IF v_pol IS NULL THEN
    RETURN;
  END IF;
  IF v_pol IN ('SESSION_ONLY_SOLO_OWNER','SESSION_ONLY_OWNER') AND c.credential_kind = 'CONSOLE_SESSION' THEN
    SELECT u.role INTO v_role FROM ledger.users u WHERE u.tenant_id = c.tenant_id AND u.id = c.actor_user_id;
    SELECT tn.solo_owner_mode INTO v_solo FROM ledger.tenants tn WHERE tn.id = c.tenant_id;
    IF v_role = 'OWNER' AND (v_pol = 'SESSION_ONLY_OWNER' OR v_solo) THEN
      RETURN;
    END IF;
  END IF;
  RAISE EXCEPTION 'APPROVAL_TOKEN_REQUIRED: tenant policy % requires a human-approved % token for %', v_pol, p_action_type, p_target_id
    USING ERRCODE = 'L5403';
END;
$function$;

-- ---------------------------------------------------------------- ownership + ACLs (CREATE OR REPLACE kept the old ones)
ALTER FUNCTION ledger.tg_l5_bundle_grant_guard() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.tg_l5_bundle_grant_guard() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.tg_l5_bundle_grant_guard() TO il_erp_guard;
