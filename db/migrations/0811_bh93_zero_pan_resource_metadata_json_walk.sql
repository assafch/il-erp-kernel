-- ============================================================================
-- 0811 — BH-93: resource metadata (PUT /v1/metadata/{type}/{id}) is guarded by the zero-PAN trigger; the trigger reads
--        every key and every value of a JSON column, nested too, and text arrays.
--
-- Defect. ledger.l5_put_resource_metadata (body of 0341) stores a client JSON object in
-- ledger.resource_metadata.metadata_jsonb after a type, size and existence check only. The table (0095) has no zero-PAN
-- trigger (only trg_resource_metadata_no_truncate). The tester (round 5, ADVERSARIAL finding 6) sent
-- PUT /v1/metadata/document/<finalized document> {"memo": "card 4111 1111 1111 1111 exp 12/29"} with a TIER2_DRAFT
-- REST key: HTTP 200, and the card number was stored in clear text. The same text in documents.notes is refused
-- (23514 PCI_ZERO_PAN_VIOLATION).
-- Second gap (found while fixing): ledger.tg_zero_pan_guard scans a json / jsonb column as its JSON text. In that text a
-- tab, a newline or a quote inside a string is written as \t, \n, \" (two characters), so "4111\n1111\n1111\n1111" in a
-- string value is not one digit run; and text[] / varchar[] columns are not scanned at all.
-- Rule: research/05-schema/02-ring2-documents-shaam-spec.md item 6 (REG-17 / REG-23, zero PAN; SAQ-A): the kernel never
-- stores a raw card number.
--
-- Fix.
--   ledger.jsonb_contains_card_pan(jsonb) (new): true when any object key or any string / number value, at any depth,
--     read as plain text (JSON escapes resolved), holds a card number by ledger.contains_card_pan. IMMUTABLE, SECURITY
--     INVOKER, owner il_erp_owner (as contains_card_pan), pinned search_path, no PUBLIC; EXECUTE for il_erp_guard (the
--     owner of the trigger function).
--   ledger.tg_zero_pan_guard: a json / jsonb column is refused when its JSON text OR any key or value of it holds a card
--     number; a text[] / varchar[] column is scanned the same way (its elements, and its JSON text). Every other branch
--     is the same (the statutory columns keep the whole-value rule). Kept: owner il_erp_guard, SECURITY DEFINER,
--     VOLATILE, search_path, grants (CREATE OR REPLACE; started from pg_get_functiondef() on a DB with all migrations
--     through 0770). The four existing triggers on documents, document_payments, ap_inbox_invoices and psp_card_tokens
--     keep firing it, with the deeper JSON read.
--   trg_00_resource_metadata_zero_pan (new): BEFORE INSERT OR UPDATE ON ledger.resource_metadata FOR EACH ROW, the same
--     function, the same name pattern as the four existing triggers. The PUT route maps 23514 to HTTP 422
--     VALIDATION_FAILED (src/layer5/errors.ts); the stored metadata is not changed. ledger.l5_put_resource_metadata is not
--     changed: the trigger covers every writer of the table.
-- Not changed here (catalog of the class, owner question): the other columns where a request role can write free text
-- or JSON are classed by tests/bughunt/bh-93-zero-pan-class.ts as GUARDED, CANNOT (shorter than 13 characters, or
-- generated) or OPEN; the 826 OPEN columns (205 tables, at this migration) are pinned in
-- tests/bughunt/bh-93-zero-pan-open-columns.json. OPEN columns are not guarded in this round; extending the guard to them
-- is an owner decision: identifier values match the card rule by chance (measured, 0750 and 0810 alike, 20000 generated
-- values each: EAN-13 codes that start with 4 ~10 %, spaced IL IBANs ~28 %, flat JSON arrays of amounts ~31 %).
-- tests/bughunt/bh-93-94-zero-pan-forms-and-metadata.test.ts
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE FUNCTION ledger.jsonb_contains_card_pan(p_json jsonb)
 RETURNS boolean
 LANGUAGE sql
 IMMUTABLE
 SET search_path TO 'pg_catalog'
AS $function$
  -- every key and every string / number value at any depth, JSON escapes resolved (#>> '{}' gives the plain text)
  SELECT EXISTS (
    WITH RECURSIVE w(v) AS (
      SELECT p_json
      UNION ALL
      SELECT e.v
        FROM w,
             LATERAL (SELECT o.value FROM jsonb_each(CASE WHEN jsonb_typeof(w.v) = 'object' THEN w.v END) o
                      UNION ALL
                      SELECT a.value FROM jsonb_array_elements(CASE WHEN jsonb_typeof(w.v) = 'array' THEN w.v END) a) e(v)
    )
    SELECT 1
      FROM w,
           LATERAL (SELECT k FROM jsonb_object_keys(CASE WHEN jsonb_typeof(w.v) = 'object' THEN w.v END) k
                    UNION ALL
                    SELECT w.v #>> '{}' WHERE jsonb_typeof(w.v) IN ('string', 'number')) s(t)
     WHERE ledger.contains_card_pan(s.t)
  );
$function$;
ALTER FUNCTION ledger.jsonb_contains_card_pan(jsonb) OWNER TO il_erp_owner;
REVOKE ALL ON FUNCTION ledger.jsonb_contains_card_pan(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ledger.jsonb_contains_card_pan(jsonb) TO il_erp_guard;

CREATE OR REPLACE FUNCTION ledger.tg_zero_pan_guard()
 RETURNS trigger
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'ledger'
AS $function$
DECLARE
  v_row JSONB := to_jsonb(NEW);
  v_col RECORD;
  v_val TEXT;
BEGIN
  FOR v_col IN
    SELECT a.attname,
           a.attname IN ('supplier_allocation_number_full','shaam_allocation_number_full','allocation_number_full',
                         'customs_declaration_no','imported_source_hash') AS statutory,
           -- 0811 (BH-93): JSON and text arrays are also read key by key and value by value
           a.atttypid IN ('json'::regtype, 'jsonb'::regtype, 'text[]'::regtype, 'varchar[]'::regtype) AS structured
      FROM pg_catalog.pg_attribute a
     WHERE a.attrelid = TG_RELID AND a.attnum > 0 AND NOT a.attisdropped
       AND a.atttypid IN ('text'::regtype, 'varchar'::regtype, 'bpchar'::regtype, 'json'::regtype, 'jsonb'::regtype,
                          'text[]'::regtype, 'varchar[]'::regtype)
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
    ELSIF ledger.contains_card_pan(v_val)
          OR (v_col.structured AND ledger.jsonb_contains_card_pan(v_row -> v_col.attname)) THEN
      RAISE EXCEPTION 'PCI_ZERO_PAN_VIOLATION: Raw credit card PAN detected in %.% (SAQ-A strictly forbids PAN storage)',
        TG_TABLE_NAME, v_col.attname
        USING ERRCODE = '23514';
    END IF;
  END LOOP;
  RETURN NEW;
END;
$function$;

CREATE TRIGGER trg_00_resource_metadata_zero_pan
  BEFORE INSERT OR UPDATE ON ledger.resource_metadata
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_zero_pan_guard();
