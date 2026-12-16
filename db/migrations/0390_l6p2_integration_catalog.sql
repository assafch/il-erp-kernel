-- ============================================================================
-- 0390 — Layer 6 phase 2 integration: permission catalog fixes found when the lanes were merged.
--
-- 1. POST_TAX_ADVANCE_ACCRUAL had two approver codes: treasury.statutory (lane S2, 0310) and finance.tax_advance_post
--    (lane S4, 0330). The consuming function is post_tax_advance_accrual (lane S4), guarded by finance.tax_advance_post.
--    One action type has one approver code, so treasury.statutory stops approving it.
-- 2. docs.draft_invoice (lane B, 0190) allowed TIER2_DRAFT and TIER3_POST but not TIER2_ISSUE. A role that may issue
--    documents must also draft them, so TIER2_ISSUE is added (widening only; the catalog guard allows it).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

UPDATE ledger.permission_catalog
   SET approves_action_types = array_remove(approves_action_types, 'POST_TAX_ADVANCE_ACCRUAL')
 WHERE permission_code = 'treasury.statutory'
   AND 'POST_TAX_ADVANCE_ACCRUAL' = ANY (approves_action_types);

UPDATE ledger.permission_catalog
   SET allowed_pg_tiers = array_append(allowed_pg_tiers, 'TIER2_ISSUE')
 WHERE permission_code = 'docs.draft_invoice'
   AND NOT ('TIER2_ISSUE' = ANY (allowed_pg_tiers));

DO $$
BEGIN
  IF EXISTS (SELECT t FROM ledger.permission_catalog, unnest(approves_action_types) t GROUP BY t HAVING count(*) > 1) THEN
    RAISE EXCEPTION '0390: an action type still has more than one approver code';
  END IF;
END $$;
