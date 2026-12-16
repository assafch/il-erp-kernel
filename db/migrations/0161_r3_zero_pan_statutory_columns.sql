-- ============================================================================
-- 0161  Zero-PAN guard: whole-value check on the 5 statutory columns (torture #45)
-- ----------------------------------------------------------------------------
-- 0029 skips five fixed-format statutory number columns by name, because a
-- window scan refuses roughly one real 9-30 digit number in ten as "a PAN
-- inside it". Residual reported there: a pure-digit PAN typed into one of them.
--
-- This version, for those five columns only:
--   * a value made of digits (plus spaces / hyphens) gets a WHOLE-VALUE check:
--     it is refused when it is ITSELF a card number (13-19 digits, a
--     card-network IIN that fits that length, Luhn-valid). A number that only
--     CONTAINS a PAN-shaped window (an 18-digit allocation number, a 9-digit
--     customs number) passes, so no real 9-12 or 20+ digit number is refused;
--   * any other value (letters, dots, slashes...) is not a bare statutory
--     number and gets the full 0029 window scan, like every other column.
--
-- Every other column is scanned exactly as in 0029 (body copied from
-- pg_get_functiondef on a DB migrated 0001-0114; only the five-column branch
-- is new). Signature, owner (il_erp_guard) and grants are unchanged.
-- ============================================================================

CREATE FUNCTION ledger.is_card_pan_exact(p_text TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql
IMMUTABLE
SET search_path = pg_catalog
AS $$
DECLARE
  v   TEXT;
  n   INTEGER;
  p2  INTEGER;
  p3  INTEGER;
  p4  INTEGER;
  s   INTEGER := 0;
  d   INTEGER;
  dbl BOOLEAN := false;
  i   INTEGER;
BEGIN
  IF p_text IS NULL THEN
    RETURN false;
  END IF;
  v := regexp_replace(p_text, E'[ \\-\\u00A0\\u2010-\\u2015]', '', 'g');
  IF v !~ '^[0-9]{13,19}$' THEN
    RETURN false;
  END IF;
  n  := length(v);
  p2 := substr(v, 1, 2)::int;
  p3 := substr(v, 1, 3)::int;
  p4 := substr(v, 1, 4)::int;
  -- the same IIN + length rules as ledger.contains_card_pan (0011)
  IF NOT (
       (left(v, 1) = '4' AND n IN (13, 16, 19))
    OR (((p2 BETWEEN 51 AND 55) OR (p4 BETWEEN 2221 AND 2720)) AND n = 16)
    OR (p2 IN (34, 37) AND n = 15)
    OR (((p3 BETWEEN 300 AND 305) OR p2 IN (36, 38, 39)) AND n IN (14, 16))
    OR ((p4 = 6011 OR p2 = 65 OR (p3 BETWEEN 644 AND 649)) AND n IN (16, 19))
    OR ((p4 BETWEEN 3528 AND 3589) AND n IN (16, 19))
    OR (p2 = 62 AND n BETWEEN 16 AND 19)
  ) THEN
    RETURN false;
  END IF;
  FOR i IN REVERSE n..1 LOOP
    d := substr(v, i, 1)::int;
    IF dbl THEN
      d := d * 2;
      IF d > 9 THEN d := d - 9; END IF;
    END IF;
    s := s + d;
    dbl := NOT dbl;
  END LOOP;
  RETURN s % 10 = 0;
END;
$$;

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
    SELECT a.attname,
           a.attname IN ('supplier_allocation_number_full','shaam_allocation_number_full','allocation_number_full',
                         'customs_declaration_no','imported_source_hash') AS statutory
      FROM pg_catalog.pg_attribute a
     WHERE a.attrelid = TG_RELID AND a.attnum > 0 AND NOT a.attisdropped
       AND a.atttypid IN ('text'::regtype, 'varchar'::regtype, 'bpchar'::regtype, 'json'::regtype, 'jsonb'::regtype)
     ORDER BY a.attnum
  LOOP
    v_val := v_row ->> v_col.attname;
    IF v_val IS NULL OR length(v_val) < 13 THEN
      CONTINUE;
    END IF;
    IF v_col.statutory THEN
      -- fixed-format statutory number (digits, spaces, hyphens only): refuse it when the WHOLE value is a card number;
      -- any other value in these columns (letters, dots, slashes...) gets the full window scan like every other column
      IF (regexp_replace(v_val, E'[ \\-\\u00A0\\u2010-\\u2015]', '', 'g') ~ '^[0-9]+$' AND ledger.is_card_pan_exact(v_val))
         OR (regexp_replace(v_val, E'[ \\-\\u00A0\\u2010-\\u2015]', '', 'g') !~ '^[0-9]+$' AND ledger.contains_card_pan(v_val)) THEN
        RAISE EXCEPTION 'PCI_ZERO_PAN_VIOLATION: Raw credit card PAN detected in %.% (SAQ-A strictly forbids PAN storage)',
          TG_TABLE_NAME, v_col.attname
          USING ERRCODE = '23514';
      END IF;
    ELSIF ledger.contains_card_pan(v_val) THEN
      RAISE EXCEPTION 'PCI_ZERO_PAN_VIOLATION: Raw credit card PAN detected in %.% (SAQ-A strictly forbids PAN storage)',
        TG_TABLE_NAME, v_col.attname
        USING ERRCODE = '23514';
    END IF;
  END LOOP;
  RETURN NEW;
END;
$$;

DO $$
BEGIN
  EXECUTE 'ALTER FUNCTION ledger.is_card_pan_exact(TEXT) OWNER TO il_erp_guard';
  EXECUTE 'REVOKE ALL ON FUNCTION ledger.is_card_pan_exact(TEXT) FROM PUBLIC';
  EXECUTE 'GRANT EXECUTE ON FUNCTION ledger.is_card_pan_exact(TEXT) TO il_erp_guard';
END;
$$;
