-- ============================================================================
-- 1002 — OQ-85 (R8-RES-2): Map all 39 remaining approval action types in
--        ledger.permission_catalog.approves_action_types.
--
-- Owner decision (2026-12-12, Option A):
--   Every approval action type in approval_tokens_action_type_check must map to
--   an explicit approving permission in ledger.permission_catalog (same principle
--   as BH-144 / 0980), with high-sensitivity actions (period reopen, year close,
--   pack lifecycle, tenant lifecycle, overrides) mapped to their OWNER-level
--   catalog permissions.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

DO $$
DECLARE
  r RECORD;
  v_unmapped text[];
  v_dups     text[];
BEGIN
  FOR r IN
    SELECT * FROM (VALUES
      ('AUTHORIZE_PAPER_DESTRUCTION', 'docs.paper_destruction'),
      ('BOUNCE_CHECK',                'ledger.bounce_check'),
      ('BULK_SMALL_BALANCE_WRITEOFF', 'ledger.writeoff'),
      ('CANCEL_RECON',                'ledger.reconcile'),
      ('CHANGE_INVENTORY_GL_MODE',    'inventory.manage_settings'),
      ('CLAIM_DOCUMENT_ORIGINAL',     'docs.issue_original'),
      ('CLOSE_ORDER_BALANCE',         'docs.close_order_balance'),
      ('CLOSE_YEAR',                  'ledger.close_fiscal_year'),
      ('COMPLETE_ASSEMBLY',           'inventory.post_stock'),
      ('DISABLE_PACK',                'ledger.tenant_settings'),
      ('EDITION_CHANGE',              'ledger.tenant_settings'),
      ('ENABLE_PACK',                 'ledger.tenant_settings'),
      ('EXPORT_TENANT_EXIT_BUNDLE',   'ledger.tenant_lifecycle'),
      ('FILE_ANNUAL_RETURN_S131',     'reports.file_annual_return'),
      ('LIFT_LEGAL_HOLD',             'docs.legal_hold'),
      ('LOCK_FORM102',                'reports.file_form102'),
      ('MANAGE_FEATURE_FLAGS',        'ledger.tenant_settings'),
      ('MANAGE_TENANT_LIFECYCLE',     'ledger.tenant_lifecycle'),
      ('NET_CUSTOMER_SUPPLIER',       'ledger.net_balances'),
      ('OVERRIDE_AP_UNVERIFIED',      'docs.finalize_invoice'),
      ('OVERRIDE_BELOW_COST',         'inventory.manage_settings'),
      ('OVERRIDE_CASH_DEAL_KIND',     'docs.finalize_invoice'),
      ('OVERRIDE_CASH_UNLINKED',      'docs.finalize_invoice'),
      ('OVERRIDE_CREDIT_HOLD',        'docs.finalize_invoice'),
      ('OVERRIDE_GL_ACCOUNT',         'ledger.post_je'),
      ('OVERRIDE_INV_TIMING_14D',     'docs.finalize_invoice'),
      ('OVERRIDE_NEGATIVE_STOCK',     'inventory.manage_settings'),
      ('OVERRIDE_OVER_FULFILL',       'docs.finalize_invoice'),
      ('OVERRIDE_STALE_INPUT_6M',     'vat.lock_period'),
      ('OVERRIDE_WHT_RATE',           'ledger.withholding_tax'),
      ('POST_ENTRY',                  'ledger.post_je'),
      ('POST_INVENTORY_DISPOSAL',     'inventory.post_stock'),
      ('POST_INVENTORY_NRV',          'inventory.post_valuation'),
      ('REOPEN_PERIOD',               'ledger.reopen_period'),
      ('RESIDENCY_EXCEPTION_130A2',   'ledger.tenant_lifecycle'),
      ('SOLO_OWNER_STEPUP',           'iam.owner_stepup_self_approval'),
      ('TRANSMIT_OPEN_FORMAT',        'exports.open_format_131'),
      ('UPDATE_PACK_SETTINGS',        'ledger.tenant_settings'),
      ('VOID_ORDER',                  'docs.void_order')
    ) AS m(action_type, permission_code)
  LOOP
    UPDATE ledger.permission_catalog
       SET approves_action_types = array_append(approves_action_types, r.action_type)
     WHERE permission_code = r.permission_code
       AND NOT (r.action_type = ANY (approves_action_types));
    IF NOT FOUND AND NOT EXISTS (
      SELECT 1 FROM ledger.permission_catalog
       WHERE permission_code = r.permission_code
         AND r.action_type = ANY (approves_action_types)
    ) THEN
      RAISE EXCEPTION '1002: permission_code % not found for %', r.permission_code, r.action_type;
    END IF;
  END LOOP;

  -- Self-check 1: zero unmapped action types remain
  WITH chk AS (
    SELECT unnest(string_to_array((regexp_match(pg_get_constraintdef(oid), '''\{([A-Z0-9_,]+)\}'''))[1], ',')) AS action_type
      FROM pg_constraint
     WHERE conrelid = 'ledger.approval_tokens'::regclass AND conname = 'approval_tokens_action_type_check'
  ), mapped AS (
    SELECT unnest(approves_action_types) AS action_type FROM ledger.permission_catalog
  )
  SELECT array_agg(c.action_type ORDER BY c.action_type) INTO v_unmapped
    FROM chk c LEFT JOIN mapped m ON m.action_type = c.action_type
   WHERE m.action_type IS NULL;
  IF v_unmapped IS NOT NULL THEN
    RAISE EXCEPTION '1002: unmapped approval action types remain: %', v_unmapped;
  END IF;

  -- Self-check 2: zero duplicate mappings across permission_catalog
  SELECT array_agg(t ORDER BY t) INTO v_dups
    FROM (SELECT t FROM ledger.permission_catalog, unnest(approves_action_types) t GROUP BY t HAVING count(*) > 1) s;
  IF v_dups IS NOT NULL THEN
    RAISE EXCEPTION '1002: duplicate approval action mappings: %', v_dups;
  END IF;
END
$$;
