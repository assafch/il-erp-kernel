-- ============================================================================
-- 0980 — BH-144: the approver of an allocation decision, a stock count posting and a periodic close posting must hold the
-- permission that approves the action.                                                       C-17, dual control (DECISIONS.md)
--
-- Defect. ledger._approval_approver_permitted (0240) returns true when no permission_catalog row lists the action type in
-- approves_action_types. No row listed SHAAM_DECISION, POST_STOCK_COUNT or POST_PERIODIC_CLOSE, three of the four action
-- types of ledger._posting_approval_preview_open (0880). So on a tenant that is not in solo owner mode, an active
-- OWNER / BOOKKEEPER-class console user whose role held no grant could mint the token of these actions, and a token stayed
-- usable after a grant of its approver was removed outside a change set (an IAM change set already revokes the open tokens
-- of the users it changes: APPROVAL_TOKEN_REVOKED). APPROVAL_PERMISSION_DENIED (L5403) could never fire for them. The fourth type,
-- POST_IMPORT_VAT, sits on customs.post_declaration (0330) and is checked.
--
-- Fix (data only). Each action type goes on the catalog row of the permission that its preview function guards with
-- (ledger.l6_guard in 0880), the way POST_IMPORT_VAT sits on customs.post_declaration:
--   SHAAM_DECISION       docs.finalize_invoice      ledger.shaam_decision_approval_preview (the permission of record_shaam_outcome)
--   POST_STOCK_COUNT     inventory.post_stock       ledger.stock_count_approval_preview
--   POST_PERIODIC_CLOSE  inventory.post_valuation   ledger.periodic_close_approval_preview
-- Effect: tg_i2_approval_tokens_approver_permission (mint, every insert path) and the consume step of
-- ledger._r3_consume_token (stock count, periodic close, and the decision through _shaam_decision_consume_token, 0940) now
-- refuse an approver without the permission: APPROVAL_PERMISSION_DENIED (L5403). The consume check runs before the use
-- of the token, so a token that a change set revoked and whose approver lost the permission now answers
-- APPROVAL_PERMISSION_DENIED instead of APPROVAL_TOKEN_REVOKED (both L5403).
-- The OWNER system role holds the three permissions and cannot lose them (system roles are immutable; a custom role is never
-- OWNER class), so a solo OWNER still approves and runs all three. The BOOKKEEPER system role holds them too.
-- Side effect, by design: ledger._approvals_mark_legacy_preview_owner (0342, called by _posting_approval_preview_open) now
-- finds a permission for these types, so a requester whose own amount cap is below the preview amount gets
-- required_approver_role = 'OWNER' (06-iam §1.1 item 24), as for POST_IMPORT_VAT.
-- Not changed: ledger._approval_approver_permitted and its fall-through for other unlisted types, every function, trigger,
-- grant and role. One action type stays on one catalog row (0390); the check at the end enforces it.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

UPDATE ledger.permission_catalog
   SET approves_action_types = array_append(approves_action_types, 'SHAAM_DECISION')
 WHERE permission_code = 'docs.finalize_invoice'
   AND NOT ('SHAAM_DECISION' = ANY (approves_action_types));

UPDATE ledger.permission_catalog
   SET approves_action_types = array_append(approves_action_types, 'POST_STOCK_COUNT')
 WHERE permission_code = 'inventory.post_stock'
   AND NOT ('POST_STOCK_COUNT' = ANY (approves_action_types));

UPDATE ledger.permission_catalog
   SET approves_action_types = array_append(approves_action_types, 'POST_PERIODIC_CLOSE')
 WHERE permission_code = 'inventory.post_valuation'
   AND NOT ('POST_PERIODIC_CLOSE' = ANY (approves_action_types));

DO $$
DECLARE
  m record;
  v text;
BEGIN
  FOR m IN SELECT * FROM (VALUES ('SHAAM_DECISION', 'docs.finalize_invoice'),
                                 ('POST_STOCK_COUNT', 'inventory.post_stock'),
                                 ('POST_PERIODIC_CLOSE', 'inventory.post_valuation'),
                                 ('POST_IMPORT_VAT', 'customs.post_declaration')) x(action_type, permission_code) LOOP
    SELECT string_agg(c.permission_code, ',' ORDER BY c.permission_code) INTO v
      FROM ledger.permission_catalog c WHERE m.action_type = ANY (c.approves_action_types);
    IF v IS DISTINCT FROM m.permission_code THEN
      RAISE EXCEPTION '0980: % is approved by %, expected %', m.action_type, COALESCE(v, 'no permission'), m.permission_code;
    END IF;
  END LOOP;
  IF EXISTS (SELECT t FROM ledger.permission_catalog, unnest(approves_action_types) t GROUP BY t HAVING count(*) > 1) THEN
    RAISE EXCEPTION '0980: an action type has more than one approver code';
  END IF;
END $$;
