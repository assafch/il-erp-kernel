-- ============================================================================
-- 0029  Zero-PAN guard: skip by column TYPE, not by column NAME (torture #45)
-- ----------------------------------------------------------------------------
-- 0011's tg_zero_pan_guard skipped every key named '%_id' / '%_at' / '%_sha256'.
-- documents.manual_book_id is VARCHAR(20): a Luhn-valid PAN could be stored
-- there unchecked. This version scans every text / varchar / char / json /
-- jsonb column of the row whatever its name; uuid, timestamp, bytea, numeric
-- and boolean columns cannot hold a PAN and are not read.
-- Still skipped by name (fixed-format statutory numbers, 9-30 digits, where a
-- scan would refuse roughly one real number in ten as "Luhn-valid"):
--   supplier_allocation_number_full, shaam_allocation_number_full,
--   allocation_number_full, customs_declaration_no, imported_source_hash.
-- Residual (reported): a pure-digit PAN typed into one of those five columns.
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger.tg_zero_pan_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_row JSONB := to_jsonb(NEW);
  v_col RECORD;
  v_val TEXT;
BEGIN
  FOR v_col IN
    SELECT a.attname
      FROM pg_catalog.pg_attribute a
     WHERE a.attrelid = TG_RELID AND a.attnum > 0 AND NOT a.attisdropped
       AND a.atttypid IN ('text'::regtype, 'varchar'::regtype, 'bpchar'::regtype, 'json'::regtype, 'jsonb'::regtype)
       AND a.attname NOT IN ('supplier_allocation_number_full','shaam_allocation_number_full','allocation_number_full',
                             'customs_declaration_no','imported_source_hash')
     ORDER BY a.attnum
  LOOP
    v_val := v_row ->> v_col.attname;
    IF v_val IS NOT NULL AND length(v_val) >= 13 AND ledger.contains_card_pan(v_val) THEN
      RAISE EXCEPTION 'PCI_ZERO_PAN_VIOLATION: Raw credit card PAN detected in %.% (SAQ-A strictly forbids PAN storage)',
        TG_TABLE_NAME, v_col.attname
        USING ERRCODE = '23514';
    END IF;
  END LOOP;
  RETURN NEW;
END;
$$;
