-- ============================================================================
-- 0831 — BH-75 / BH-76: no blank or filler-only text in the mandatory 1.31 text fields the kernel writes from its own
-- rows: C100[1207] (document counterparty name) and B110[1404] / [1405] / [1406] (account name, trial-balance code and
-- description).
--
-- BH-75. Defect: ledger.finalize_document issued a document of type 100-710 whose counterparty name
--   (documents.snapshot_name, from the customer or supplier legal_name when empty) was empty, only spaces or only the
--   legacy filler '!'. The 1.31 exporter writes it in C100[1207] and the kernel's own validateOpenFormat131 then reports
--   'counterparty name is blank'. Neither customers.legal_name, suppliers.legal_name nor the finalize core applied the
--   validator's blank test.
-- BH-76. Defect: gl_accounts.account_name, trial_balance_code and trial_balance_desc (NOT NULL) took '', spaces or '!!!'.
--   The exporter writes them in B110[1404] / [1405] / [1406], which are mandatory (spec 1.31 §4.8).
-- Rule: research/03-gov-specs/01-open-format-1.31-spec.md §4.4 (1207 mandatory for types 100-710), §4.8 (1403-1406
--   mandatory), §2.3 (a field of n spaces or n '!' is an empty field).
--
-- 1. ONE blank test, ledger.of131_text_is_blank(text, width): true when the bytes the exporter writes for the value in an
--    X(width) field are blank for the validator. It models src/ring1/encoding.ts (sanitizeIso88598 + fmtAlpha: the
--    typographic quotes and dashes, CR / LF / TAB and the shekel sign are mapped, every other character outside
--    U+0020-U+007E and the Hebrew letters U+05D0-U+05EA is dropped, the text is cut to the field width) and then
--    applies stripLegacyFiller() + trim of validateOpenFormat131 (src/ring1/open-format-131.ts, isBlank131Field): only
--    spaces, or only '!' between spaces. So '', '   ', '!!!', ' ! ', a tab, a no-break space, a name of characters the
--    file cannot hold, and a name whose first 50 characters are spaces are blank; '! !', '-', '.' are not.
--    A pure calculation like ledger.form_6111_effective_code (0770): owner il_erp_owner, IMMUTABLE, SECURITY INVOKER,
--    pinned search path, no PUBLIC execute, EXECUTE for the roles that write documents, parties and accounts.
-- 2. Finalize (BH-75): trigger trg_documents_counterparty_name_issue, BEFORE UPDATE OF status, snapshot_name ON
--    ledger.documents, WHEN a document of type 100-710 leaves DRAFT (FINALIZED or PENDING_SHAAM from the finalize core,
--    any other issued status too). The finalize core sets status and snapshot_name in the same UPDATE, so NEW holds
--    the name the document is issued with (client-supplied, or COALESCEd from the party legal_name). Blank by (1) ->
--    COUNTERPARTY_NAME_BLANK (P0001: Layer 5 maps it to a 422 with that code). ledger.finalize_document is not replaced.
--    Documents of other types keep their spec (1207 is not mandatory there). The history import (import_document)
--    inserts its documents already issued (no DRAFT -> issued UPDATE) and writes the placeholder name for a blank source
--    name (BH-39), so it is not touched.
-- 3. Parties (BH-75): trigger trg_customers_legal_name_not_blank / trg_suppliers_legal_name_not_blank, BEFORE INSERT OR
--    UPDATE OF legal_name: a client role (any role but il_erp_guard, il_erp_owner and a superuser) may not write a
--    legal_name that is blank by (1) for X(50). An UPDATE that leaves legal_name unchanged is not checked (an older row
--    is not blocked). Kernel functions (SECURITY DEFINER, owner il_erp_guard) and the admin login are not checked here:
--    the finalize rule (2) still refuses a document issued with such a name. The history loader writes parties on the
--    gateway login as il_erp_tier3_post, so the rule applies to it: its names are the B110[1404] account name, else the
--    first non-blank C100[1207] of the account, else the account number (plan.ts), never blank.
-- 4. Accounts (BH-76): trigger trg_gl_accounts_text_not_blank, BEFORE INSERT OR UPDATE OF account_name,
--    trial_balance_code, trial_balance_desc ON ledger.gl_accounts, same client-role test as (3): a value blank by (1) for
--    its field (1404 X(50), 1405 X(15), 1406 X(30)) is refused with GL_ACCOUNT_TEXT_BLANK when it is inserted or
--    changed. B110[1403] (account_no) is already held by gl_accounts_account_no_check (no space, no '!'). The guard
--    trigger trg_gl_accounts_guard and the column grants of gl_accounts are not changed (another task owns them).
-- The party and account trigger functions read current_user, so they are SECURITY INVOKER (as
-- ledger.tg_documents_legacy_fields_import_only, 0650); owner il_erp_guard, pinned search path, no PUBLIC execute.
-- The finalize trigger function is SECURITY DEFINER, owner il_erp_guard. No new lock: each trigger reads only its NEW
-- row. Triggers are ENABLE ALWAYS, as the other ledger guards.
-- ============================================================================

RESET ROLE;
SET LOCAL search_path = pg_catalog;

DO $$
BEGIN
  IF to_regprocedure('ledger.of131_text_is_blank(text, integer)') IS NOT NULL THEN
    RAISE EXCEPTION '0831: ledger.of131_text_is_blank already exists';
  END IF;
END
$$;

-- ---------------------------------------------------------------- 1. the blank test
CREATE FUNCTION ledger.of131_text_is_blank(p_text text, p_width integer)
 RETURNS boolean
 LANGUAGE sql
 IMMUTABLE PARALLEL SAFE
 SET search_path TO 'pg_catalog'
AS $function$
  SELECT p_text IS NULL
      OR left(
           regexp_replace(
             translate(replace(p_text, U&'\20AA', 'NIS'),
                       U&'\201C\201D\05F4\2018\2019\05F3\2013\2014' || E'\r\n\t',
                       '"""''''''--   '),
             '[^ -~א-ת]', '', 'g'),
           p_width) ~ '^ *!* *$'
$function$;

COMMENT ON FUNCTION ledger.of131_text_is_blank(text, integer) IS
  'BH-75/76 (0831): true when the X(width) bytes the 1.31 exporter writes for the text are blank for validateOpenFormat131 (spaces, or only the legacy filler !).';

ALTER FUNCTION ledger.of131_text_is_blank(text, integer) OWNER TO il_erp_owner;
REVOKE ALL ON FUNCTION ledger.of131_text_is_blank(text, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.of131_text_is_blank(text, integer)
  TO il_erp_guard, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker;

-- ---------------------------------------------------------------- 2. finalize: the counterparty name of an issued document
CREATE FUNCTION ledger.tg_documents_counterparty_name_issue()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
BEGIN
  IF ledger.of131_text_is_blank(NEW.snapshot_name, 50) THEN
    RAISE EXCEPTION 'COUNTERPARTY_NAME_BLANK: document % (type %) would be issued with a blank counterparty name (empty, spaces or only the filler "!"); C100[1207] is mandatory for types 100-710 (spec 1.31 §4.4, §2.3). Set the customer or supplier legal name, or the document name',
      NEW.id, NEW.doc_type
      USING ERRCODE = 'P0001';
  END IF;
  RETURN NEW;
END;
$function$;

ALTER FUNCTION ledger.tg_documents_counterparty_name_issue() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.tg_documents_counterparty_name_issue() FROM PUBLIC;

CREATE TRIGGER trg_documents_counterparty_name_issue
  BEFORE UPDATE OF status, snapshot_name ON ledger.documents
  FOR EACH ROW
  WHEN (OLD.status = 'DRAFT' AND NEW.status <> 'DRAFT' AND NEW.doc_type BETWEEN '100' AND '710')
  EXECUTE FUNCTION ledger.tg_documents_counterparty_name_issue();
ALTER TABLE ledger.documents ENABLE ALWAYS TRIGGER trg_documents_counterparty_name_issue;

-- ---------------------------------------------------------------- 3. parties: legal_name of customers and suppliers
CREATE FUNCTION ledger.tg_party_legal_name_not_blank()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
BEGIN
  IF current_user NOT IN ('il_erp_guard', 'il_erp_owner')
     AND NOT COALESCE((SELECT r.rolsuper FROM pg_catalog.pg_roles r WHERE r.rolname = current_user), false)
     AND (TG_OP = 'INSERT' OR NEW.legal_name IS DISTINCT FROM OLD.legal_name)
     AND ledger.of131_text_is_blank(NEW.legal_name, 50) THEN
    RAISE EXCEPTION 'PARTY_NAME_BLANK: % legal_name is blank (empty, spaces or only the filler "!"); it is the counterparty name C100[1207] of the documents of the party (spec 1.31 §4.4, §2.3)',
      TG_TABLE_NAME
      USING ERRCODE = 'P0001';
  END IF;
  RETURN NEW;
END;
$function$;

ALTER FUNCTION ledger.tg_party_legal_name_not_blank() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.tg_party_legal_name_not_blank() FROM PUBLIC;

CREATE TRIGGER trg_customers_legal_name_not_blank
  BEFORE INSERT OR UPDATE OF legal_name ON ledger.customers
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_party_legal_name_not_blank();
ALTER TABLE ledger.customers ENABLE ALWAYS TRIGGER trg_customers_legal_name_not_blank;

CREATE TRIGGER trg_suppliers_legal_name_not_blank
  BEFORE INSERT OR UPDATE OF legal_name ON ledger.suppliers
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_party_legal_name_not_blank();
ALTER TABLE ledger.suppliers ENABLE ALWAYS TRIGGER trg_suppliers_legal_name_not_blank;

-- ---------------------------------------------------------------- 4. accounts: B110[1404] / [1405] / [1406]
CREATE FUNCTION ledger.tg_gl_accounts_text_not_blank()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
BEGIN
  IF current_user IN ('il_erp_guard', 'il_erp_owner')
     OR COALESCE((SELECT r.rolsuper FROM pg_catalog.pg_roles r WHERE r.rolname = current_user), false) THEN
    RETURN NEW;
  END IF;
  IF (TG_OP = 'INSERT' OR NEW.account_name IS DISTINCT FROM OLD.account_name)
     AND ledger.of131_text_is_blank(NEW.account_name, 50) THEN
    RAISE EXCEPTION 'GL_ACCOUNT_TEXT_BLANK: account_name is blank (empty, spaces or only the filler "!"); it is the mandatory B110[1404] (spec 1.31 §4.8, §2.3)'
      USING ERRCODE = 'P0001';
  END IF;
  IF (TG_OP = 'INSERT' OR NEW.trial_balance_code IS DISTINCT FROM OLD.trial_balance_code)
     AND ledger.of131_text_is_blank(NEW.trial_balance_code, 15) THEN
    RAISE EXCEPTION 'GL_ACCOUNT_TEXT_BLANK: trial_balance_code is blank (empty, spaces or only the filler "!"); it is the mandatory B110[1405] (spec 1.31 §4.8, §2.3)'
      USING ERRCODE = 'P0001';
  END IF;
  IF (TG_OP = 'INSERT' OR NEW.trial_balance_desc IS DISTINCT FROM OLD.trial_balance_desc)
     AND ledger.of131_text_is_blank(NEW.trial_balance_desc, 30) THEN
    RAISE EXCEPTION 'GL_ACCOUNT_TEXT_BLANK: trial_balance_desc is blank (empty, spaces or only the filler "!"); it is the mandatory B110[1406] (spec 1.31 §4.8, §2.3)'
      USING ERRCODE = 'P0001';
  END IF;
  RETURN NEW;
END;
$function$;

ALTER FUNCTION ledger.tg_gl_accounts_text_not_blank() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.tg_gl_accounts_text_not_blank() FROM PUBLIC;

CREATE TRIGGER trg_gl_accounts_text_not_blank
  BEFORE INSERT OR UPDATE OF account_name, trial_balance_code, trial_balance_desc ON ledger.gl_accounts
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_gl_accounts_text_not_blank();
ALTER TABLE ledger.gl_accounts ENABLE ALWAYS TRIGGER trg_gl_accounts_text_not_blank;

-- ---------------------------------------------------------------- checks
DO $$
DECLARE
  h oid := 'ledger.of131_text_is_blank(text, integer)'::regprocedure;
  v_missing text;
BEGIN
  IF (SELECT pg_get_userbyid(proowner) <> 'il_erp_owner' OR prosecdef OR provolatile <> 'i'
             OR proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog'] FROM pg_proc WHERE oid = h)
     OR has_function_privilege('public', h, 'EXECUTE') THEN
    RAISE EXCEPTION '0831: ledger.of131_text_is_blank has the wrong owner, security, volatility, search path or PUBLIC execute';
  END IF;
  -- every role that may write a party or an account (and is checked by the triggers) can run the test
  SELECT string_agg(DISTINCT rolname::text, ', ') INTO v_missing
    FROM pg_roles r
   CROSS JOIN (VALUES ('ledger.customers', 'legal_name'), ('ledger.suppliers', 'legal_name'),
                      ('ledger.gl_accounts', 'account_name'), ('ledger.gl_accounts', 'trial_balance_code'),
                      ('ledger.gl_accounts', 'trial_balance_desc')) AS c(tbl, col)
   WHERE NOT r.rolsuper AND r.rolname !~ '^pg_' AND r.rolname NOT IN ('il_erp_guard', 'il_erp_owner')
     AND (has_column_privilege(r.oid, c.tbl, c.col, 'INSERT') OR has_column_privilege(r.oid, c.tbl, c.col, 'UPDATE'))
     AND NOT has_function_privilege(r.oid, h, 'EXECUTE');
  IF v_missing IS NOT NULL THEN
    RAISE EXCEPTION '0831: roles that write parties or accounts cannot run ledger.of131_text_is_blank: %', v_missing;
  END IF;
  -- the test itself
  IF NOT (ledger.of131_text_is_blank(NULL, 50) AND ledger.of131_text_is_blank('', 50) AND ledger.of131_text_is_blank('   ', 50)
          AND ledger.of131_text_is_blank('!!!', 50) AND ledger.of131_text_is_blank(' ! ', 50)
          AND ledger.of131_text_is_blank(E'\t', 50) AND ledger.of131_text_is_blank(U&'\00A0', 50)
          AND ledger.of131_text_is_blank(repeat(' ', 50) || 'A', 50)
          AND NOT ledger.of131_text_is_blank('! !', 50) AND NOT ledger.of131_text_is_blank('-', 50)
          AND NOT ledger.of131_text_is_blank(U&'\05D0', 50) AND NOT ledger.of131_text_is_blank(U&'\20AA', 50)) THEN
    RAISE EXCEPTION '0831: ledger.of131_text_is_blank gives a wrong verdict';
  END IF;
END
$$;
