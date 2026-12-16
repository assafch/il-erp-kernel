-- ============================================================================
-- 0520 — Posting rules: one guarded writer for ledger.gl_posting_rules.
--
-- A tenant built from a history load has no posting rules. Then every live document stops with
-- GL_POSTING_RULE_MISSING (ledger._resolve_gl_rule). Until now only the test harnesses wrote rules, with a raw INSERT.
--
-- ledger.set_gl_posting_rule(tenant, doc_type, tax_class, item_family, line_role, account, effective_from)
--   guard: ledger.l6_guard('ledger.tenant_settings'). The actor is the bound TIER3_POST user (ledger._r3_actor).
--   It is NOT bound to the migration window: the owner changes rules also after the seal.
--   It refuses when:
--     - the request tenant is not p_tenant_id;
--     - doc_type is not 3 digits, or effective_from is NULL;
--     - the account is missing or inactive;
--     - the account is a party account (CUSTOMER / SUPPLIER / EMPLOYEE / FIXED_ASSET / CREDIT_CARD subledger);
--     - the account holds a VAT or AR / AP control system role (the engine routes those by role, never by rule);
--     - the account class does not fit the line role:
--         REVENUE                                   -> REVENUE
--         CASH, CHECK_BOX, CARD_CLEARING, BANK,
--         BANK_CUSTODY                              -> ASSET
--         EXPENSE                                   -> EXPENSE, COGS or ASSET
--     - an active rule with the same (doc_type, tax_class, item_family, line_role) overlaps [effective_from, open end)
--       and is not this same rule (GL_POSTING_RULE_CONFLICT). The resolver reads one row per key (LIMIT 1, no order),
--       so two overlapping rows would make the account random. Treasury key columns (bank_account_id, cashbox_id,
--       card_acquirer_id) are not read by the resolver; a rule that has them still blocks the key.
--   The same rule again (same key, same account, same effective_from, open end) answers UNCHANGED and writes nothing.
--   A new rule writes the audit event GL_POSTING_RULE_SET.
-- It never updates or deletes a rule.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE FUNCTION ledger.set_gl_posting_rule(p_tenant_id uuid, p_doc_type text, p_tax_class text, p_item_family_code text,
                                           p_line_role text, p_account_id uuid, p_effective_from date)
 RETURNS TABLE (rule_id uuid, outcome text)
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v_ctx_tenant uuid := ledger.current_tenant_id();
  v_actor      uuid;
  v_family     text := NULLIF(btrim(COALESCE(p_item_family_code, '')), '');
  a            ledger.gl_accounts;
  r            ledger.gl_posting_rules;
  v_id         uuid;
BEGIN
  PERFORM ledger.l6_guard('ledger.tenant_settings');   -- 0520: WRITE (posting rules are tenant settings)
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  v_actor := ledger._r3_actor(p_tenant_id);
  IF p_doc_type IS NULL OR p_doc_type !~ '^[0-9]{3}$' THEN
    RAISE EXCEPTION 'GL_POSTING_RULE_BAD_DOC_TYPE: %', p_doc_type USING ERRCODE = '22023';
  END IF;
  IF p_effective_from IS NULL THEN
    RAISE EXCEPTION 'GL_POSTING_RULE_BAD_DATE: effective_from is required' USING ERRCODE = '22023';
  END IF;

  SELECT * INTO a FROM ledger.gl_accounts x WHERE x.tenant_id = p_tenant_id AND x.id = p_account_id FOR SHARE;
  IF a.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: gl account %', p_account_id USING ERRCODE = 'P0002';
  END IF;
  IF NOT a.is_active THEN
    RAISE EXCEPTION 'ACCOUNT_INACTIVE: account % is inactive', a.account_no USING ERRCODE = '22023';
  END IF;
  IF a.subledger_kind NOT IN ('GENERAL', 'BANK', 'CASH_BOX') THEN
    RAISE EXCEPTION 'GL_POSTING_RULE_PARTY_ACCOUNT: account % is a % subledger account', a.account_no, a.subledger_kind
      USING ERRCODE = '22023';
  END IF;
  IF a.system_role LIKE 'VAT\_%' OR a.system_role IN ('AR_CONTROL', 'AP_CONTROL') THEN
    RAISE EXCEPTION 'GL_POSTING_RULE_SYSTEM_ACCOUNT: account % holds system role % (routed by role, not by rule)',
      a.account_no, a.system_role USING ERRCODE = '22023';
  END IF;
  IF (p_line_role = 'REVENUE' AND a.account_class <> 'REVENUE')
     OR (p_line_role IN ('CASH', 'CHECK_BOX', 'CARD_CLEARING', 'BANK', 'BANK_CUSTODY') AND a.account_class <> 'ASSET')
     OR (p_line_role = 'EXPENSE' AND a.account_class NOT IN ('EXPENSE', 'COGS', 'ASSET')) THEN
    RAISE EXCEPTION 'GL_POSTING_RULE_CLASS_MISMATCH: role % cannot target % account %', p_line_role, a.account_class, a.account_no
      USING ERRCODE = '22023';
  END IF;

  -- one active row per key on any day: same rule again = UNCHANGED, anything else that overlaps = conflict
  FOR r IN SELECT * FROM ledger.gl_posting_rules g
            WHERE g.tenant_id = p_tenant_id AND g.is_active
              AND g.doc_type = p_doc_type AND g.counterparty_tax_class = p_tax_class
              AND g.item_family_code IS NOT DISTINCT FROM v_family AND g.line_role = p_line_role
              AND (g.effective_to IS NULL OR g.effective_to >= p_effective_from)
            ORDER BY g.effective_from, g.id
            FOR UPDATE LOOP
    IF r.target_gl_account_id = p_account_id AND r.effective_from = p_effective_from AND r.effective_to IS NULL
       AND r.bank_account_id IS NULL AND r.cashbox_id IS NULL AND r.card_acquirer_id IS NULL THEN
      rule_id := r.id;
      outcome := 'UNCHANGED';
      RETURN NEXT;
      RETURN;
    END IF;
    RAISE EXCEPTION 'GL_POSTING_RULE_CONFLICT: (doc_type=%, tax_class=%, family=%, role=%) already has an active rule to account % from % to %',
      p_doc_type, p_tax_class, COALESCE(v_family, 'DEFAULT'), p_line_role,
      (SELECT x.account_no FROM ledger.gl_accounts x WHERE x.tenant_id = p_tenant_id AND x.id = r.target_gl_account_id),
      r.effective_from, COALESCE(r.effective_to::text, 'open end')
      USING ERRCODE = '23505';
  END LOOP;

  INSERT INTO ledger.gl_posting_rules (tenant_id, doc_type, counterparty_tax_class, item_family_code, line_role,
                                       target_gl_account_id, effective_from)
  VALUES (p_tenant_id, p_doc_type, p_tax_class, v_family, p_line_role, p_account_id, p_effective_from)
  RETURNING id INTO v_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'GL_POSTING_RULE_SET', 'gl_posting_rules', v_id, v_actor, NULL, NULL,
    jsonb_build_object('doc_type', p_doc_type, 'tax_class', p_tax_class, 'item_family_code', v_family,
                       'line_role', p_line_role, 'account_no', a.account_no, 'effective_from', p_effective_from));
  rule_id := v_id;
  outcome := 'INSERTED';
  RETURN NEXT;
END;
$function$;
ALTER FUNCTION ledger.set_gl_posting_rule(uuid, text, text, text, text, uuid, date) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.set_gl_posting_rule(uuid, text, text, text, text, uuid, date) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.set_gl_posting_rule(uuid, text, text, text, text, uuid, date) TO il_erp_tier3_post;
