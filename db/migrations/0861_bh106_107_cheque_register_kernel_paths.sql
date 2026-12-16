-- ============================================================================
-- 0861 — BH-106 and BH-107: the cheque register (ledger.checks) changes only through its kernel paths, and a payment
-- line names only a register cheque that fits the document.
--
-- BH-106 (defect). 0800 froze the fields that a cheque payment line and its register row share (CHEQUE_REGISTER_FROZEN).
--   The other fields of a register cheque that backs a payment line of an issued document (PENDING_SHAAM / FINALIZED)
--   stayed writable by a direct UPDATE from a client role (tier 2 draft, tier 2 issue, tier 3 post): status, direction,
--   customer_id, supplier_id, issuer_name, is_foreign and the endorsement fields. A client put the status of a deposited
--   cheque back to IN_DRAWER and a second deposit 420 of the same cheque FINALIZED (two debits of the bank account for one
--   cheque); a client endorsed a non-negotiable cheque, moved a received cheque to another customer or to a supplier, and
--   set BOUNCED / CLEARED with no bounce entry.
-- BH-107 (defect). A customer receipt (400, 320) FINALIZED with a register cheque that was OUTGOING (a supplier cheque),
--   of another customer, or not in the drawer (BOUNCED, CANCELLED, CLEARED, REPLACED, DEPOSITED_CUSTODY, ISSUED); a cash
--   (1), card (3) or transfer (4) payment line named a register cheque.
-- Rule. Compliance matrix C-04 / C-05 (one source of truth for the money of a document; corrections only by the kernel),
--   the 0760 / 0800 headers ("the two records of one cheque must agree"; "status, endorsement, deposit and bounce stay
--   writable through their paths"), Cash Law s.2 / 0000 endorsement rules (an endorsement needs a negotiable cheque).
--
-- Kernel paths that write ledger.checks (all SECURITY DEFINER under il_erp_guard):
--   status  IN_DRAWER / BOUNCED -> DEPOSITED_CUSTODY   finalize of a 420 (ledger._r2_finalize_document_core)
--           DEPOSITED_CUSTODY -> BOUNCED                ledger.bounce_check
--           CLEARED -> BOUNCED                          ledger.bounce_cleared_check
--           DEPOSITED_CUSTODY -> CLEARED (+ cleared_at) ledger.clear_deposited_checks
--           CLEARED -> DEPOSITED_CUSTODY (cleared_at)   ledger.reverse_check_maturity
--           OUTGOING IN_DRAWER -> ISSUED                ledger.dispatch_payment_run
--           -> CLEARED (+ cleared_at)                   ledger.settle_payment_run_item
--   endorsement_count, endorser_*, endorsee_*           ledger.endorse_check (new here, see below)
--   no kernel path: REPLACED / replaced_by_check_id, direction, customer_id, supplier_id, issuer_name, is_foreign,
--   drawer_is_counterparty (they are written when the cheque is registered, by its INSERT).
--
-- Fix.
--   BH-106. New trigger trg_checks_kernel_paths (BEFORE INSERT OR UPDATE ON ledger.checks, SECURITY INVOKER: it reads
--   current_user, as tg_r4a_movement_before_insert does). A client role (any role but il_erp_guard, il_erp_owner and a
--   superuser) may:
--     - register a cheque (INSERT) with status IN_DRAWER only, and without cleared_at or replaced_by_check_id;
--     - change the status of a cheque only between IN_DRAWER and CANCELLED, and only while no issued document holds it;
--       every other status comes from a kernel path (CHEQUE_REGISTER_KERNEL_PATH, 42501);
--     - never write cleared_at or replaced_by_check_id (CHEQUE_REGISTER_KERNEL_PATH);
--     - not change status, direction, customer_id, supplier_id, issuer_name, is_foreign, drawer_is_counterparty or an
--       endorsement field of a cheque that backs a payment line of a PENDING_SHAAM or FINALIZED document
--       (CHEQUE_REGISTER_FROZEN, 23514, the same code as 0800, with the field name).
--   For every role: a non-negotiable cheque carries no endorsement (CHEQUE_NON_NEGOTIABLE_ENDORSEMENT, 23514), checked
--   when the row is inserted or when its endorsement fields or its negotiability change.
--   New kernel path ledger.endorse_check: endorses (once) an INCOMING, negotiable cheque in the drawer, for the tenant of
--   the request (ledger.require_tenant), with an audit event CHECK_ENDORSED. EXECUTE to il_erp_tier3_post, as
--   ledger.bounce_check. It keeps the OQ-37 flow (a 410 pays a supplier with an endorsed customer cheque) after the
--   receipt is issued.
--   BH-107. ledger._kernel_cheque_register_state checks one payment line against its register cheque and its document:
--     - every document: only a cheque line (payment_method '2') names a register cheque (CHEQUE_REGISTER_METHOD);
--     - customer receipt 400 / 405 / 320: the cheque is INCOMING (CHEQUE_REGISTER_DIRECTION), of the document customer
--       (CHEQUE_REGISTER_PARTY) and IN_DRAWER (CHEQUE_REGISTER_STATE);
--     - supplier payment 410: an OUTGOING cheque of the document supplier, IN_DRAWER or ISSUED; or (OQ-37) an INCOMING
--       cheque that is endorsed once (ledger.endorse_check), negotiable and IN_DRAWER (CHEQUE_REGISTER_NOT_ENDORSED,
--       CHEQUE_REGISTER_PARTY, CHEQUE_REGISTER_STATE);
--     - deposit 420: the cheque is INCOMING (CHEQUE_REGISTER_DIRECTION) and no issued 410 paid it out
--       (CHEQUE_REGISTER_DOUBLE_USE); its status stays the check of the finalize core (CHECK_ALREADY_DEPOSITED).
--   The party is compared when the document names one (a receipt with no customer, e.g. an occasional payer, keeps
--   working; 0861 does not add a party requirement to such a document). 405 (a donation receipt) follows the 400 rule.
--   It runs at the line write (ledger.tg_dp_cheque_register_pairs, replaced) and when the document is issued (new trigger trg_documents_cheque_register_state, BEFORE
--   UPDATE OF status ON ledger.documents, DRAFT -> PENDING_SHAAM / FINALIZED), so a register row that changed after the
--   line was written is caught. A draft does not hold a cheque; a cancelled document releases it (0800, unchanged).
-- Kept: every 0760 / 0800 rule and code (CHEQUE_REGISTER_MISMATCH, CHEQUE_REGISTER_DOUBLE_USE, CHEQUE_REGISTER_FROZEN);
--   the history loader path (its cheque lines carry no check_id and its documents are not issued through DRAFT).
-- Replaced: ledger.tg_dp_cheque_register_pairs, from pg_get_functiondef on a DB migrated through 0831. Owner
--   il_erp_guard, SECURITY DEFINER, VOLATILE, search_path and ACL kept; one PERFORM added after the pair check.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------------------- BH-107: one line against its cheque
CREATE FUNCTION ledger._kernel_cheque_register_state(p_line ledger.document_payments, p_doc_type text,
                                                     p_customer_id uuid, p_supplier_id uuid, p_at_issue boolean)
 RETURNS void
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  r       ledger.checks%ROWTYPE;
  v_other RECORD;
BEGIN
  IF p_line.check_id IS NULL THEN
    RETURN;
  END IF;
  IF p_line.payment_method IS DISTINCT FROM '2' THEN
    RAISE EXCEPTION 'CHEQUE_REGISTER_METHOD: payment line % has payment method %; only a cheque line (method 2) may name register cheque %',
      p_line.payment_line_no, p_line.payment_method, p_line.check_id
      USING ERRCODE = '23514';
  END IF;
  SELECT c.* INTO r FROM ledger.checks c WHERE c.tenant_id = p_line.tenant_id AND c.id = p_line.check_id;
  IF NOT FOUND THEN
    RETURN;   -- the (tenant_id, check_id) foreign key refuses an unknown register row
  END IF;

  IF p_doc_type IN ('400', '405', '320') THEN
    IF r.direction <> 'INCOMING' THEN
      RAISE EXCEPTION 'CHEQUE_REGISTER_DIRECTION: payment line % of a % document names register cheque %, which is %; a customer receipt takes an INCOMING cheque',
        p_line.payment_line_no, p_doc_type, r.id, r.direction USING ERRCODE = '23514';
    END IF;
    IF p_customer_id IS NOT NULL AND r.customer_id IS DISTINCT FROM p_customer_id THEN
      RAISE EXCEPTION 'CHEQUE_REGISTER_PARTY: payment line % names register cheque % of customer %; the document customer is %',
        p_line.payment_line_no, r.id, r.customer_id, p_customer_id USING ERRCODE = '23514';
    END IF;
    IF r.status <> 'IN_DRAWER' THEN
      RAISE EXCEPTION 'CHEQUE_REGISTER_STATE: payment line % names register cheque % with status %; a receipt takes a cheque that is IN_DRAWER',
        p_line.payment_line_no, r.id, r.status USING ERRCODE = '23514';
    END IF;
  ELSIF p_doc_type = '410' THEN
    IF r.direction = 'OUTGOING' THEN
      IF p_supplier_id IS NOT NULL AND r.supplier_id IS DISTINCT FROM p_supplier_id THEN
        RAISE EXCEPTION 'CHEQUE_REGISTER_PARTY: payment line % names register cheque % of supplier %; the document supplier is %',
          p_line.payment_line_no, r.id, r.supplier_id, p_supplier_id USING ERRCODE = '23514';
      END IF;
      IF r.status NOT IN ('IN_DRAWER', 'ISSUED') THEN
        RAISE EXCEPTION 'CHEQUE_REGISTER_STATE: payment line % names register cheque % with status %; a supplier payment takes an OUTGOING cheque that is IN_DRAWER or ISSUED',
          p_line.payment_line_no, r.id, r.status USING ERRCODE = '23514';
      END IF;
    ELSE
      -- OQ-37: a customer cheque passed on to the supplier by endorsement
      IF r.endorsement_count <> 1 OR r.is_non_negotiable THEN
        RAISE EXCEPTION 'CHEQUE_REGISTER_NOT_ENDORSED: payment line % names INCOMING register cheque %, which is not endorsed (endorsement count %, non-negotiable %); a supplier payment takes a customer cheque only after ledger.endorse_check',
          p_line.payment_line_no, r.id, r.endorsement_count, r.is_non_negotiable USING ERRCODE = '23514';
      END IF;
      IF r.status <> 'IN_DRAWER' THEN
        RAISE EXCEPTION 'CHEQUE_REGISTER_STATE: payment line % names register cheque % with status %; an endorsed customer cheque is paid out from the drawer (IN_DRAWER)',
          p_line.payment_line_no, r.id, r.status USING ERRCODE = '23514';
      END IF;
    END IF;
  ELSIF p_doc_type = '420' THEN
    IF r.direction <> 'INCOMING' THEN
      RAISE EXCEPTION 'CHEQUE_REGISTER_DIRECTION: payment line % of a 420 deposit names register cheque %, which is %; a deposit takes an INCOMING cheque',
        p_line.payment_line_no, r.id, r.direction USING ERRCODE = '23514';
    END IF;
    SELECT op.payment_line_no, o.id, o.status INTO v_other
      FROM ledger.document_payments op
      JOIN ledger.documents o ON o.tenant_id = op.tenant_id AND o.id = op.document_id
     WHERE op.tenant_id = p_line.tenant_id AND op.check_id = r.id AND op.document_id <> p_line.document_id
       AND o.doc_type = '410' AND o.status IN ('PENDING_SHAAM', 'FINALIZED')
     ORDER BY o.id, op.payment_line_no
     LIMIT 1;
    IF FOUND THEN
      RAISE EXCEPTION 'CHEQUE_REGISTER_DOUBLE_USE: payment line % names register cheque %, which payment line % of % supplier payment 410 % paid out; it cannot be deposited',
        p_line.payment_line_no, r.id, v_other.payment_line_no, v_other.status, v_other.id USING ERRCODE = '23514';
    END IF;
  END IF;
END;
$function$;
ALTER FUNCTION ledger._kernel_cheque_register_state(ledger.document_payments, text, uuid, uuid, boolean) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger._kernel_cheque_register_state(ledger.document_payments, text, uuid, uuid, boolean) FROM PUBLIC;

-- ---------------------------------------------------------------------------- BH-107: the line-write arm (0800, replaced)
CREATE OR REPLACE FUNCTION ledger.tg_dp_cheque_register_pairs()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v_reg      ledger.checks%ROWTYPE;
  v_diff     RECORD;
  v_doc_type TEXT;
  v_other    RECORD;
  v_doc      RECORD;   -- 0861
BEGIN
  IF NEW.check_id IS NULL THEN
    RETURN NEW;   -- cash, transfer, card, and the history cheque line with no register row (0650)
  END IF;

  IF NEW.payment_method = '2' THEN
    SELECT c.* INTO v_reg FROM ledger.checks c WHERE c.tenant_id = NEW.tenant_id AND c.id = NEW.check_id;
    IF FOUND THEN   -- else the (tenant_id, check_id) foreign key refuses the unknown register row
      SELECT d.* INTO v_diff FROM ledger._kernel_cheque_register_diff(NEW, v_reg) d ORDER BY d.ord LIMIT 1;
      IF FOUND THEN
        RAISE EXCEPTION 'CHEQUE_REGISTER_MISMATCH: payment line % field % is %, its cheque register row % has %',
          NEW.payment_line_no, v_diff.field, v_diff.line_value, NEW.check_id, v_diff.register_value
          USING ERRCODE = '23514';
      END IF;
    END IF;
  END IF;

  -- 0861 (BH-107): the payment method, and the direction, party and status of the cheque for this document type
  SELECT d.doc_type::text AS doc_type, d.customer_id, d.supplier_id INTO v_doc
    FROM ledger.documents d
   WHERE d.tenant_id = NEW.tenant_id AND d.id = NEW.document_id;
  PERFORM ledger._kernel_cheque_register_state(NEW, v_doc.doc_type, v_doc.customer_id, v_doc.supplier_id, false);

  SELECT dp.payment_line_no INTO v_other
    FROM ledger.document_payments dp
   WHERE dp.tenant_id = NEW.tenant_id AND dp.document_id = NEW.document_id AND dp.check_id = NEW.check_id
     AND dp.id <> NEW.id
   ORDER BY dp.payment_line_no
   LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'CHEQUE_REGISTER_DOUBLE_USE: payment line % names register cheque %, which payment line % of this document already names',
      NEW.payment_line_no, NEW.check_id, v_other.payment_line_no
      USING ERRCODE = '23514';
  END IF;

  SELECT d.doc_type::text INTO v_doc_type
    FROM ledger.documents d
   WHERE d.tenant_id = NEW.tenant_id AND d.id = NEW.document_id;
  IF v_doc_type IS DISTINCT FROM '420' THEN
    SELECT op.payment_line_no, o.id, o.status INTO v_other
      FROM ledger.document_payments op
      JOIN ledger.documents o ON o.tenant_id = op.tenant_id AND o.id = op.document_id
     WHERE op.tenant_id = NEW.tenant_id AND op.check_id = NEW.check_id AND op.document_id <> NEW.document_id
       AND o.doc_type <> '420' AND (o.doc_type = '410') = (v_doc_type = '410')
       AND o.status IN ('PENDING_SHAAM', 'FINALIZED')
     ORDER BY o.id, op.payment_line_no
     LIMIT 1;
    IF FOUND THEN
      RAISE EXCEPTION 'CHEQUE_REGISTER_DOUBLE_USE: payment line % names register cheque %, which already backs payment line % of % document %',
        NEW.payment_line_no, NEW.check_id, v_other.payment_line_no, v_other.status, v_other.id
        USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEW;
END;
$function$;

-- ---------------------------------------------------------------------------- BH-107: the issue arm
CREATE FUNCTION ledger.tg_documents_cheque_register_state()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  l ledger.document_payments%ROWTYPE;
BEGIN
  FOR l IN SELECT dp.* FROM ledger.document_payments dp
            WHERE dp.tenant_id = NEW.tenant_id AND dp.document_id = NEW.id AND dp.check_id IS NOT NULL
            ORDER BY dp.payment_line_no, dp.id LOOP
    PERFORM ledger._kernel_cheque_register_state(l, NEW.doc_type::text, NEW.customer_id, NEW.supplier_id, true);
  END LOOP;
  RETURN NEW;
END;
$function$;
ALTER FUNCTION ledger.tg_documents_cheque_register_state() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.tg_documents_cheque_register_state() FROM PUBLIC;

CREATE TRIGGER trg_documents_cheque_register_state
  BEFORE UPDATE OF status ON ledger.documents
  FOR EACH ROW WHEN (OLD.status = 'DRAFT' AND NEW.status IN ('PENDING_SHAAM', 'FINALIZED'))
  EXECUTE FUNCTION ledger.tg_documents_cheque_register_state();
ALTER TABLE ledger.documents ENABLE ALWAYS TRIGGER trg_documents_cheque_register_state;

-- ---------------------------------------------------------------------------- BH-106: writes by a client role
CREATE FUNCTION ledger.tg_checks_kernel_paths()
 RETURNS trigger
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v_client BOOLEAN;
  v_field  TEXT;
  v_ln     RECORD;
BEGIN
  -- every role: an endorsement needs a negotiable cheque
  IF NEW.endorsement_count > 0 AND NEW.is_non_negotiable
     AND (TG_OP = 'INSERT' OR NEW.endorsement_count IS DISTINCT FROM OLD.endorsement_count
          OR NEW.is_non_negotiable IS DISTINCT FROM OLD.is_non_negotiable) THEN
    RAISE EXCEPTION 'CHEQUE_NON_NEGOTIABLE_ENDORSEMENT: register cheque % is non-negotiable and cannot be endorsed', NEW.id
      USING ERRCODE = '23514';
  END IF;

  -- the kernel (SECURITY DEFINER functions run as il_erp_guard), the schema owner and a superuser write every field
  v_client := current_user NOT IN ('il_erp_guard', 'il_erp_owner')
              AND NOT COALESCE((SELECT r.rolsuper FROM pg_catalog.pg_roles r WHERE r.rolname = current_user), false);
  IF NOT v_client THEN
    RETURN NEW;
  END IF;

  IF TG_OP = 'INSERT' THEN
    IF NEW.status <> 'IN_DRAWER' OR NEW.cleared_at IS NOT NULL OR NEW.replaced_by_check_id IS NOT NULL THEN
      RAISE EXCEPTION 'CHEQUE_REGISTER_KERNEL_PATH: a cheque is registered IN_DRAWER (got status %, cleared_at %, replaced_by_check_id %); later states come from the kernel paths (deposit 420, ledger.bounce_check, ledger.clear_deposited_checks, ledger.dispatch_payment_run)',
        NEW.status, NEW.cleared_at, NEW.replaced_by_check_id USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;

  IF NEW.cleared_at IS DISTINCT FROM OLD.cleared_at OR NEW.replaced_by_check_id IS DISTINCT FROM OLD.replaced_by_check_id THEN
    RAISE EXCEPTION 'CHEQUE_REGISTER_KERNEL_PATH: register cheque % field % changes only through a kernel path',
      OLD.id, CASE WHEN NEW.cleared_at IS DISTINCT FROM OLD.cleared_at THEN 'cleared_at' ELSE 'replaced_by_check_id' END
      USING ERRCODE = '42501';
  END IF;

  v_field := CASE
    WHEN NEW.status                 IS DISTINCT FROM OLD.status                 THEN 'status'
    WHEN NEW.direction              IS DISTINCT FROM OLD.direction              THEN 'direction'
    WHEN NEW.customer_id            IS DISTINCT FROM OLD.customer_id            THEN 'customer_id'
    WHEN NEW.supplier_id            IS DISTINCT FROM OLD.supplier_id            THEN 'supplier_id'
    WHEN NEW.issuer_name            IS DISTINCT FROM OLD.issuer_name            THEN 'issuer_name'
    WHEN NEW.is_foreign             IS DISTINCT FROM OLD.is_foreign             THEN 'is_foreign'
    WHEN NEW.drawer_is_counterparty IS DISTINCT FROM OLD.drawer_is_counterparty THEN 'drawer_is_counterparty'
    WHEN NEW.endorsement_count      IS DISTINCT FROM OLD.endorsement_count      THEN 'endorsement_count'
    WHEN NEW.endorser_name          IS DISTINCT FROM OLD.endorser_name          THEN 'endorser_name'
    WHEN NEW.endorser_id            IS DISTINCT FROM OLD.endorser_id            THEN 'endorser_id'
    WHEN NEW.endorsee_name          IS DISTINCT FROM OLD.endorsee_name          THEN 'endorsee_name'
    WHEN NEW.endorsee_id            IS DISTINCT FROM OLD.endorsee_id            THEN 'endorsee_id'
  END;
  IF v_field IS NULL THEN
    RETURN NEW;
  END IF;

  SELECT dp.payment_line_no, o.id, o.status INTO v_ln
    FROM ledger.document_payments dp
    JOIN ledger.documents o ON o.tenant_id = dp.tenant_id AND o.id = dp.document_id
   WHERE dp.tenant_id = OLD.tenant_id AND dp.check_id = OLD.id AND o.status IN ('PENDING_SHAAM', 'FINALIZED')
   ORDER BY o.id, dp.payment_line_no
   LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'CHEQUE_REGISTER_FROZEN: register cheque % backs payment line % of % document %; field % changes only through a kernel path',
      OLD.id, v_ln.payment_line_no, v_ln.status, v_ln.id, v_field
      USING ERRCODE = '23514';
  END IF;

  IF NEW.status IS DISTINCT FROM OLD.status
     AND NOT (OLD.status IN ('IN_DRAWER', 'CANCELLED') AND NEW.status IN ('IN_DRAWER', 'CANCELLED')) THEN
    RAISE EXCEPTION 'CHEQUE_REGISTER_KERNEL_PATH: register cheque % status % -> % comes from a kernel path; a client sets IN_DRAWER or CANCELLED only',
      OLD.id, OLD.status, NEW.status USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$function$;
ALTER FUNCTION ledger.tg_checks_kernel_paths() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.tg_checks_kernel_paths() FROM PUBLIC;

CREATE TRIGGER trg_checks_kernel_paths
  BEFORE INSERT OR UPDATE ON ledger.checks
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_checks_kernel_paths();
ALTER TABLE ledger.checks ENABLE ALWAYS TRIGGER trg_checks_kernel_paths;

-- ---------------------------------------------------------------------------- BH-106: the endorsement path
CREATE FUNCTION ledger.endorse_check(p_tenant_id uuid, p_check_id uuid, p_endorser_name text, p_endorser_id text,
                                     p_endorsee_name text, p_endorsee_id text, p_actor_user_id uuid)
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'public', 'ledger'
AS $function$
DECLARE
  v ledger.checks%ROWTYPE;
BEGIN
  PERFORM ledger.require_tenant(p_tenant_id);
  -- Canonical lock order: rank 1 (tenants FOR KEY SHARE) -> rank 28 (checks)
  PERFORM 1 FROM ledger.tenants WHERE id = p_tenant_id FOR KEY SHARE;
  SELECT * INTO v FROM ledger.checks WHERE tenant_id = p_tenant_id AND id = p_check_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Check % not found', p_check_id USING ERRCODE = 'P0002';
  END IF;
  IF v.direction <> 'INCOMING' OR v.is_non_negotiable OR v.status <> 'IN_DRAWER' OR v.endorsement_count <> 0 THEN
    RAISE EXCEPTION 'CHEQUE_ENDORSE_REFUSED: register cheque % is % / non-negotiable % / % / endorsed % times; only an INCOMING, negotiable cheque in the drawer is endorsed, once',
      p_check_id, v.direction, v.is_non_negotiable, v.status, v.endorsement_count USING ERRCODE = '23514';
  END IF;
  UPDATE ledger.checks
     SET endorsement_count = 1, endorser_name = p_endorser_name, endorser_id = p_endorser_id,
         endorsee_name = p_endorsee_name, endorsee_id = p_endorsee_id
   WHERE tenant_id = p_tenant_id AND id = p_check_id;
  PERFORM ledger.append_audit_event(p_tenant_id, 'CHECK_ENDORSED', 'checks', p_check_id, p_actor_user_id, NULL, NULL,
    jsonb_build_object('endorser_id', p_endorser_id, 'endorsee_id', p_endorsee_id));
END;
$function$;
ALTER FUNCTION ledger.endorse_check(uuid, uuid, text, text, text, text, uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.endorse_check(uuid, uuid, text, text, text, text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.endorse_check(uuid, uuid, text, text, text, text, uuid) TO il_erp_tier3_post;

-- ---------------------------------------------------------------------------- self-check
DO $$
DECLARE
  v_bad TEXT;
BEGIN
  IF (SELECT pg_get_userbyid(proowner) <> 'il_erp_guard' OR NOT prosecdef OR provolatile <> 'v'
             OR proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, ledger']
             OR proacl::text IS DISTINCT FROM '{il_erp_guard=X/il_erp_guard}'
        FROM pg_proc WHERE oid = 'ledger.tg_dp_cheque_register_pairs()'::regprocedure) THEN
    RAISE EXCEPTION '0861: ledger.tg_dp_cheque_register_pairs lost its owner, security, volatility, search path or ACL';
  END IF;
  IF (SELECT pg_get_userbyid(proowner) <> 'il_erp_guard' OR prosecdef OR proconfig IS NULL
             OR has_function_privilege('public', oid, 'EXECUTE')
        FROM pg_proc WHERE oid = 'ledger.tg_checks_kernel_paths()'::regprocedure) THEN
    RAISE EXCEPTION '0861: ledger.tg_checks_kernel_paths must be an invoker function of il_erp_guard with a pinned search path';
  END IF;
  SELECT string_agg(p.oid::regprocedure::text, ', ') INTO v_bad
    FROM pg_proc p
   WHERE p.oid IN ('ledger._kernel_cheque_register_state(ledger.document_payments,text,uuid,uuid,boolean)'::regprocedure,
                   'ledger.tg_documents_cheque_register_state()'::regprocedure,
                   'ledger.endorse_check(uuid,uuid,text,text,text,text,uuid)'::regprocedure)
     AND (pg_get_userbyid(p.proowner) <> 'il_erp_guard' OR NOT p.prosecdef OR p.proconfig IS NULL
          OR has_function_privilege('public', p.oid, 'EXECUTE'));
  IF v_bad IS NOT NULL THEN
    RAISE EXCEPTION '0861: wrong owner, security, search path or PUBLIC execute on %', v_bad;
  END IF;
END
$$;
