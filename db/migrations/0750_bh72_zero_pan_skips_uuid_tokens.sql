-- ============================================================================
-- 0750 — BH-72: the zero-PAN check does not read a UUID as a card number.
--
-- Defect: ledger.contains_card_pan(text) joins digit groups across '-' and other separators and slides a 13..19 digit
-- window over each run. The digit groups of a canonical UUID text (8-4-4-4-12 hex) therefore join into one run. A kernel
-- UUIDv7 (ledger.gen_uuid_v7) with enough digits in its hex groups gives a window that passes the IIN and Luhn checks.
-- ap_inbox_match writes document_id and grn_document_id into ap_inbox_invoices.match_result_jsonb, so a valid AP match
-- failed at random with 422 'Raw credit card PAN detected in ap_inbox_invoices.match_result_jsonb' (rate about 0.03-0.5 %
-- per id, moving with the clock prefix of the id).
-- Repro: SELECT ledger.contains_card_pan('{"document_id": "abcdef41-1111-1111-1111-11abcdefabcd"}') returned true.
-- Rule: research/05-schema/02-ring2-documents-shaam-spec.md item 6 (REG-17 / REG-23, zero PAN): the guard refuses raw
-- card numbers. A UUID is an identifier, not a card number.
--
-- Fix: before the digit runs are built, every canonical UUID token is replaced by the letter 'U'.
--   - Token: 8-4-4-4-12 hex digits (either case), with a word boundary at each end (\m ... \M: the character before and
--     after is not a letter, digit or underscore). Any UUID version and variant: the kernel stores ids of several
--     generators (gen_uuid_v7, gen_random_uuid), and partners send their own (PSP tokens, bank-feed references).
--   - 'U' is not a separator in the run pattern, so a token never joins the digits before it to the digits after it.
--     Digits next to a token keep their own run and are scanned as before: a card number before or after a UUID, in the
--     same text or the same JSON, is still found.
--   - A token without the boundary (for example glued to digits or letters, or after '_') is NOT removed and is scanned
--     as before.
-- Nothing else changes: the separator class, the 13..19 window, the IIN table and the Luhn check are as in 0011.
--
-- Columns that reach the check (audit for this change; a uuid-typed column is never scanned):
--   tg_zero_pan_guard on ledger.documents, ledger.document_payments, ledger.ap_inbox_invoices, ledger.psp_card_tokens
--     (every text / varchar / bpchar / json / jsonb column), and ledger.tg_r3_feed_tx_validate on
--     ledger.bank_feed_transactions (description_raw, description_norm, counterparty_raw, entry_reference, bank_op_code,
--     raw_payload::text). No column of these needs a UUID-shaped text to be scanned as a card number: a card number has
--     13..19 digits; the only text a removed token can hide is a 32-hex-digit 8-4-4-4-12 group itself.
--   The statutory columns of tg_zero_pan_guard (allocation numbers, customs declaration, imported_source_hash) that hold
--   digits, spaces and hyphens only use ledger.is_card_pan_exact (unchanged); a UUID-shaped value there is 32 digits
--   and was never a card number for that check.
--
-- ledger.contains_card_pan(text) keeps its signature, owner il_erp_owner, grants (no PUBLIC), SECURITY INVOKER,
-- IMMUTABLE and search_path pg_catalog. Started from pg_get_functiondef on a DB migrated through 0720.
-- ledger.tg_zero_pan_guard, its triggers and ledger.l5_ap_inbox_match are not changed.
-- ============================================================================

CREATE OR REPLACE FUNCTION ledger.contains_card_pan(p_text text)
 RETURNS boolean
 LANGUAGE plpgsql
 IMMUTABLE
 SET search_path TO 'pg_catalog'
AS $function$
DECLARE
  v_text    TEXT;
  v_m       TEXT[];
  v_run     TEXT;
  v_run_len INTEGER;
  v_start   INTEGER;
  v_wlen    INTEGER;
  v_cand    TEXT;
  v_p2      INTEGER;
  v_p3      INTEGER;
  v_p4      INTEGER;
  v_iin_ok  BOOLEAN;
  v_sum     INTEGER;
  v_d       INTEGER;
  v_i       INTEGER;
  v_dbl     BOOLEAN;
BEGIN
  IF p_text IS NULL OR length(p_text) < 13 THEN
    RETURN false;
  END IF;

  -- BH-72: a canonical UUID token (8-4-4-4-12 hex, word boundary at each end) is an identifier, not a card number.
  -- Replace it with 'U' (not a separator), so it neither forms a run nor joins the digits on its two sides.
  v_text := regexp_replace(
    p_text,
    E'\\m[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\\M',
    'U',
    'g'
  );

  -- Extract every contiguous run of digits separated by spaces, hyphens, dots, tabs, newlines, underscores, commas, colons, slashes, NBSP, or Unicode dashes
  FOR v_m IN
    SELECT regexp_matches(v_text, E'([0-9][0-9 \\-\\.\\t\\r\\n_,:/\\u00A0\\u2010-\\u2015]*[0-9])', 'g')
  LOOP
    v_run := regexp_replace(v_m[1], '[^0-9]', '', 'g');
    v_run_len := length(v_run);
    IF v_run_len < 13 THEN
      CONTINUE;
    END IF;

    -- Slide over every 13..19 digit window within the digit run
    FOR v_start IN 1..(v_run_len - 12) LOOP
      FOR v_wlen IN 13..LEAST(19, v_run_len - v_start + 1) LOOP
        v_cand := substr(v_run, v_start, v_wlen);
        v_p2 := substr(v_cand, 1, 2)::int;
        v_p3 := substr(v_cand, 1, 3)::int;
        v_p4 := substr(v_cand, 1, 4)::int;

        -- Strict card-network IIN + length rules (Visa, Mastercard, Amex, Diners, Discover, JCB, UnionPay)
        v_iin_ok := (
          (left(v_cand, 1) = '4' AND v_wlen IN (13, 16, 19))
          OR (((v_p2 BETWEEN 51 AND 55) OR (v_p4 BETWEEN 2221 AND 2720)) AND v_wlen = 16)
          OR (v_p2 IN (34, 37) AND v_wlen = 15)
          OR (((v_p3 BETWEEN 300 AND 305) OR v_p2 IN (36, 38, 39)) AND v_wlen IN (14, 16))
          OR ((v_p4 = 6011 OR v_p2 = 65 OR (v_p3 BETWEEN 644 AND 649)) AND v_wlen IN (16, 19))
          OR ((v_p4 BETWEEN 3528 AND 3589) AND v_wlen IN (16, 19))
          OR (v_p2 = 62 AND v_wlen BETWEEN 16 AND 19)
        );

        IF v_iin_ok THEN
          v_sum := 0;
          v_dbl := false;
          FOR v_i IN REVERSE v_wlen..1 LOOP
            v_d := substr(v_cand, v_i, 1)::int;
            IF v_dbl THEN
              v_d := v_d * 2;
              IF v_d > 9 THEN v_d := v_d - 9; END IF;
            END IF;
            v_sum := v_sum + v_d;
            v_dbl := NOT v_dbl;
          END LOOP;
          IF (v_sum % 10) = 0 THEN
            RETURN true;
          END IF;
        END IF;
      END LOOP;
    END LOOP;
  END LOOP;

  RETURN false;
END;
$function$;
