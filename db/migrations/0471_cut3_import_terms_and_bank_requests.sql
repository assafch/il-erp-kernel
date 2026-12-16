-- ============================================================================
-- 0471 — Cut-over 3: the Priority importer stages payment terms and supplier bank lines, and maps what it filed.
--
-- 1. mig_staged_rows.entity takes PAYMENT_TERMS and SUPPLIER_BANKS (two optional export files). The importer stages a
--    SUPPLIER_BANKS row with its account number and IBAN masked: the staged payload never holds them.
-- 2. mig_key_map.entity takes PAYMENT_TERM (a payment_terms row the importer created or adopted) and
--    SUPPLIER_BANK_REQUEST (the one request_supplier_bank_change it filed for a supplier). The key map makes a re-run
--    idempotent: no second term and no second request.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

ALTER TABLE ledger.mig_staged_rows DROP CONSTRAINT mig_staged_rows_entity_check;
ALTER TABLE ledger.mig_staged_rows ADD CONSTRAINT mig_staged_rows_entity_check CHECK (entity = ANY (ARRAY[
  'ACCOUNTS'::text, 'TRIAL_BALANCE'::text, 'OPEN_ITEMS'::text, 'CUSTOMERS'::text, 'SUPPLIERS'::text, 'WAREHOUSES'::text,
  'ITEMS'::text, 'ITEM_BALANCES'::text, 'PAYMENT_TERMS'::text, 'SUPPLIER_BANKS'::text]));

ALTER TABLE ledger.mig_key_map DROP CONSTRAINT mig_key_map_entity_check;
ALTER TABLE ledger.mig_key_map ADD CONSTRAINT mig_key_map_entity_check CHECK (entity = ANY (ARRAY[
  'GL_ACCOUNT'::text, 'CUSTOMER'::text, 'SUPPLIER'::text, 'WAREHOUSE'::text, 'ITEM'::text, 'IMPORT_BATCH'::text,
  'OPENING_JE'::text, 'OPENING_STOCK_DOC'::text, 'PAYMENT_TERM'::text, 'SUPPLIER_BANK_REQUEST'::text]));
