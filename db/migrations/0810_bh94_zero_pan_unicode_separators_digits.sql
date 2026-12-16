-- ============================================================================
-- 0810 — BH-94: the zero-PAN check finds a card number grouped with any Unicode space, any dash or minus form, or the
--        ASCII punctuation * | + ; ( ) [ ] { }, and a card number written in non-ASCII decimal digits.
--
-- Defect. ledger.contains_card_pan(text) (body of 0750) joins digit groups only across ASCII space, '-', '.', tab, CR, LF,
-- '_', ',', ':', '/', NBSP and U+2010..U+2015, and reads only the ASCII digits 0-9. The tester (round 5, ADVERSARIAL
-- finding 7) stored the public test card 4111 1111 1111 1111 in ledger.documents.notes (a draft, as il_erp_tier2_draft)
-- grouped with U+2007 figure space, U+2009 thin space, U+202F narrow no-break space, U+2212 minus sign and '*';
-- contains_card_pan was also false for '|', '+', '(' and ')', and for the same number in full-width (U+FF10..U+FF19) or
-- Arabic-Indic (U+0660..U+0669) digits.
-- Rule: research/05-schema/02-ring2-documents-shaam-spec.md item 6 (REG-17 / REG-23, zero PAN): the kernel never stores
-- a raw card number, in any written form.
--
-- Fix. The BH-72 UUID step of 0750 runs first, on the raw input, exactly as before (OQ-28: not widened, not narrowed).
--   1. Digits. When the text holds a non-ASCII decimal digit, every Unicode decimal digit (general category Nd: 760 code
--      points in blocks of ten, Unicode 17) is mapped to its ASCII digit with translate(). The lists are explicit, so the
--      answer does not depend on the database locale and the function stays IMMUTABLE.
--   2. Window scan (pass A, the 0750 rule with the separator class widened to the characters that mean the same as the
--      old ones). Digits joined by any run of these characters form one run; every 13..19 digit window of a run is tested:
--        ASCII (as in 0750, plus VT and FF): space, tab, LF, VT, FF, CR and - . _ , : /
--        every Unicode space separator (Zs): U+00A0, U+1680, U+2000..U+200A, U+202F, U+205F, U+3000; U+2028, U+2029,
--        NEL U+0085; the invisible U+200B..U+200D, U+2060, U+FEFF and the soft hyphen U+00AD;
--        every dash (Pd): U+058A, U+05BE (Hebrew maqaf), U+1400, U+1806, U+2010..U+2015, U+2E17, U+2E1A, U+2E3A,
--        U+2E3B, U+2E40, U+2E5D, U+301C, U+3030, U+30A0, U+FE31, U+FE32, U+FE58, U+FE63, U+FF0D, U+10D6E, U+10EAD;
--        the minus forms U+2212, U+207B, U+208B, U+2796;
--        the full-width comma, full stop, slash, colon and low line (U+FF0C, U+FF0E, U+FF0F, U+FF1A, U+FF3F) and the
--        ideographic comma and full stop (U+3001, U+3002).
--   3. Group scan (pass B, new). The ASCII punctuation * | + ; ( ) [ ] { } and its full-width forms (U+FF08 U+FF09 U+FF0A
--      U+FF0B U+FF1B U+FF3B U+FF3D U+FF5B U+FF5C U+FF5D) also join digit groups, but only in the written layouts of a
--      card number: a group of 4 digits, then groups of 4, then an optional last group of 1..4 (13..19 digits in all), or
--      4-6-4 / 4-6-5 (Diners, Amex). Each such group sequence is tested whole (IIN + length + Luhn), not by a sliding
--      window. Reason: as plain window separators these characters join text that 0750 kept apart, and the joined runs
--      pass IIN + Luhn often. Measured on 20000 generated values per shape (old -> as plain separators):
--        two phone numbers "+972-5x-xxxxxxx +972-x-xxxxxxx" 0 -> 6257; "(0x) xxx-xxxx (05x) xxx-xxxx" 0 -> 3043;
--        "05x-xxxxxxx | 0x-xxxxxxx" 0 -> 3189; two bank accounts "xx-xxx-xxxxxx + xx-xxx-xxxxxx" 0 -> 6424;
--        amounts "xxxx.xx;xxxx.xx;xxx.xx" 0 -> 2336; a nested JSON array of amounts [[n6,n5],[n6,n5]] 0 -> 6141.
--      With the layout rule each of these shapes gives the same count as 0750, except the nested JSON array of amounts:
--      0 -> 3 of 20000 (amounts that lose leading zeros can fall into a card layout). tests/bughunt/bh-93-94-... pins
--      the counts on deterministic values (equal, nested JSON at most +10 of 20000).
--      Quotes and the apostrophe are not separators: a JSON array of numeric strings ("1234","5678") stays apart.
-- Kept exactly: the BH-72 UUID step, the 13 character minimum, the 13..19 window of pass A, the IIN table and the Luhn
-- check. On text that holds no character added here the answer is the 0750 answer.
-- Kept: signature, owner il_erp_owner, grants (no PUBLIC), SECURITY INVOKER, IMMUTABLE, search_path pg_catalog
-- (CREATE OR REPLACE; started from pg_get_functiondef() on a DB with all migrations through 0770).
-- Callers (not changed here): ledger.tg_zero_pan_guard (documents, document_payments, ap_inbox_invoices, psp_card_tokens;
-- resource_metadata from 0811) and ledger.tg_r3_feed_tx_validate (bank_feed_transactions).
-- tests/bughunt/bh-93-94-zero-pan-forms-and-metadata.test.ts; tests/bughunt/bh-72-zero-pan-uuid-tokens.test.ts unchanged.
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

CREATE OR REPLACE FUNCTION ledger.contains_card_pan(p_text text)
 RETURNS boolean
 LANGUAGE plpgsql
 IMMUTABLE
 SET search_path TO 'pg_catalog'
AS $function$
DECLARE
  -- 0810 (BH-94): every Unicode decimal digit (Nd) outside ASCII, its ASCII digit (same position), and a class of them
  c_nd_src  CONSTANT TEXT := E'\u0660\u0661\u0662\u0663\u0664\u0665\u0666\u0667\u0668\u0669\u06F0\u06F1\u06F2\u06F3\u06F4\u06F5\u06F6\u06F7\u06F8\u06F9\u07C0\u07C1\u07C2\u07C3\u07C4\u07C5\u07C6\u07C7\u07C8\u07C9\u0966\u0967\u0968\u0969\u096A\u096B\u096C\u096D\u096E\u096F\u09E6\u09E7\u09E8\u09E9\u09EA\u09EB\u09EC\u09ED\u09EE\u09EF\u0A66\u0A67\u0A68\u0A69\u0A6A\u0A6B\u0A6C\u0A6D\u0A6E\u0A6F\u0AE6\u0AE7\u0AE8\u0AE9\u0AEA\u0AEB\u0AEC\u0AED\u0AEE\u0AEF\u0B66\u0B67\u0B68\u0B69\u0B6A\u0B6B\u0B6C\u0B6D\u0B6E\u0B6F\u0BE6\u0BE7\u0BE8\u0BE9\u0BEA\u0BEB\u0BEC\u0BED\u0BEE\u0BEF\u0C66\u0C67\u0C68\u0C69\u0C6A\u0C6B\u0C6C\u0C6D\u0C6E\u0C6F\u0CE6\u0CE7\u0CE8\u0CE9\u0CEA\u0CEB\u0CEC\u0CED\u0CEE\u0CEF\u0D66\u0D67\u0D68\u0D69\u0D6A\u0D6B\u0D6C\u0D6D\u0D6E\u0D6F\u0DE6\u0DE7\u0DE8\u0DE9\u0DEA\u0DEB\u0DEC\u0DED\u0DEE\u0DEF\u0E50\u0E51\u0E52\u0E53\u0E54\u0E55\u0E56\u0E57\u0E58\u0E59\u0ED0\u0ED1\u0ED2\u0ED3\u0ED4\u0ED5\u0ED6\u0ED7\u0ED8\u0ED9\u0F20\u0F21\u0F22\u0F23\u0F24\u0F25\u0F26\u0F27\u0F28\u0F29\u1040\u1041\u1042\u1043\u1044\u1045\u1046\u1047\u1048\u1049\u1090\u1091\u1092\u1093\u1094\u1095\u1096\u1097\u1098\u1099\u17E0\u17E1\u17E2\u17E3\u17E4\u17E5\u17E6\u17E7\u17E8\u17E9\u1810\u1811\u1812\u1813\u1814\u1815\u1816\u1817\u1818\u1819\u1946\u1947\u1948\u1949\u194A\u194B\u194C\u194D\u194E\u194F\u19D0\u19D1\u19D2\u19D3\u19D4\u19D5\u19D6\u19D7\u19D8\u19D9\u1A80\u1A81\u1A82\u1A83\u1A84\u1A85\u1A86\u1A87\u1A88\u1A89\u1A90\u1A91\u1A92\u1A93\u1A94\u1A95\u1A96\u1A97\u1A98\u1A99\u1B50\u1B51\u1B52\u1B53\u1B54\u1B55\u1B56\u1B57\u1B58\u1B59\u1BB0\u1BB1\u1BB2\u1BB3\u1BB4\u1BB5\u1BB6\u1BB7\u1BB8\u1BB9\u1C40\u1C41\u1C42\u1C43\u1C44\u1C45\u1C46\u1C47\u1C48\u1C49\u1C50\u1C51\u1C52\u1C53\u1C54\u1C55\u1C56\u1C57\u1C58\u1C59\uA620\uA621\uA622\uA623\uA624\uA625\uA626\uA627\uA628\uA629\uA8D0\uA8D1\uA8D2\uA8D3\uA8D4\uA8D5\uA8D6\uA8D7\uA8D8\uA8D9\uA900\uA901\uA902\uA903\uA904\uA905\uA906\uA907\uA908\uA909\uA9D0\uA9D1\uA9D2\uA9D3\uA9D4\uA9D5\uA9D6\uA9D7\uA9D8\uA9D9\uA9F0\uA9F1\uA9F2\uA9F3\uA9F4\uA9F5\uA9F6\uA9F7\uA9F8\uA9F9\uAA50\uAA51\uAA52\uAA53\uAA54\uAA55\uAA56\uAA57\uAA58\uAA59\uABF0\uABF1\uABF2\uABF3\uABF4\uABF5\uABF6\uABF7\uABF8\uABF9\uFF10\uFF11\uFF12\uFF13\uFF14\uFF15\uFF16\uFF17\uFF18\uFF19\U000104A0\U000104A1\U000104A2\U000104A3\U000104A4\U000104A5\U000104A6\U000104A7\U000104A8\U000104A9\U00010D30\U00010D31\U00010D32\U00010D33\U00010D34\U00010D35\U00010D36\U00010D37\U00010D38\U00010D39\U00010D40\U00010D41\U00010D42\U00010D43\U00010D44\U00010D45\U00010D46\U00010D47\U00010D48\U00010D49\U00011066\U00011067\U00011068\U00011069\U0001106A\U0001106B\U0001106C\U0001106D\U0001106E\U0001106F\U000110F0\U000110F1\U000110F2\U000110F3\U000110F4\U000110F5\U000110F6\U000110F7\U000110F8\U000110F9\U00011136\U00011137\U00011138\U00011139\U0001113A\U0001113B\U0001113C\U0001113D\U0001113E\U0001113F\U000111D0\U000111D1\U000111D2\U000111D3\U000111D4\U000111D5\U000111D6\U000111D7\U000111D8\U000111D9\U000112F0\U000112F1\U000112F2\U000112F3\U000112F4\U000112F5\U000112F6\U000112F7\U000112F8\U000112F9\U00011450\U00011451\U00011452\U00011453\U00011454\U00011455\U00011456\U00011457\U00011458\U00011459\U000114D0\U000114D1\U000114D2\U000114D3\U000114D4\U000114D5\U000114D6\U000114D7\U000114D8\U000114D9\U00011650\U00011651\U00011652\U00011653\U00011654\U00011655\U00011656\U00011657\U00011658\U00011659\U000116C0\U000116C1\U000116C2\U000116C3\U000116C4\U000116C5\U000116C6\U000116C7\U000116C8\U000116C9\U000116D0\U000116D1\U000116D2\U000116D3\U000116D4\U000116D5\U000116D6\U000116D7\U000116D8\U000116D9\U000116DA\U000116DB\U000116DC\U000116DD\U000116DE\U000116DF\U000116E0\U000116E1\U000116E2\U000116E3\U00011730\U00011731\U00011732\U00011733\U00011734\U00011735\U00011736\U00011737\U00011738\U00011739\U000118E0\U000118E1\U000118E2\U000118E3\U000118E4\U000118E5\U000118E6\U000118E7\U000118E8\U000118E9\U00011950\U00011951\U00011952\U00011953\U00011954\U00011955\U00011956\U00011957\U00011958\U00011959\U00011BF0\U00011BF1\U00011BF2\U00011BF3\U00011BF4\U00011BF5\U00011BF6\U00011BF7\U00011BF8\U00011BF9\U00011C50\U00011C51\U00011C52\U00011C53\U00011C54\U00011C55\U00011C56\U00011C57\U00011C58\U00011C59\U00011D50\U00011D51\U00011D52\U00011D53\U00011D54\U00011D55\U00011D56\U00011D57\U00011D58\U00011D59\U00011DA0\U00011DA1\U00011DA2\U00011DA3\U00011DA4\U00011DA5\U00011DA6\U00011DA7\U00011DA8\U00011DA9\U00011DE0\U00011DE1\U00011DE2\U00011DE3\U00011DE4\U00011DE5\U00011DE6\U00011DE7\U00011DE8\U00011DE9\U00011F50\U00011F51\U00011F52\U00011F53\U00011F54\U00011F55\U00011F56\U00011F57\U00011F58\U00011F59\U00016130\U00016131\U00016132\U00016133\U00016134\U00016135\U00016136\U00016137\U00016138\U00016139\U00016A60\U00016A61\U00016A62\U00016A63\U00016A64\U00016A65\U00016A66\U00016A67\U00016A68\U00016A69\U00016AC0\U00016AC1\U00016AC2\U00016AC3\U00016AC4\U00016AC5\U00016AC6\U00016AC7\U00016AC8\U00016AC9\U00016B50\U00016B51\U00016B52\U00016B53\U00016B54\U00016B55\U00016B56\U00016B57\U00016B58\U00016B59\U00016D70\U00016D71\U00016D72\U00016D73\U00016D74\U00016D75\U00016D76\U00016D77\U00016D78\U00016D79\U0001CCF0\U0001CCF1\U0001CCF2\U0001CCF3\U0001CCF4\U0001CCF5\U0001CCF6\U0001CCF7\U0001CCF8\U0001CCF9\U0001D7CE\U0001D7CF\U0001D7D0\U0001D7D1\U0001D7D2\U0001D7D3\U0001D7D4\U0001D7D5\U0001D7D6\U0001D7D7\U0001D7D8\U0001D7D9\U0001D7DA\U0001D7DB\U0001D7DC\U0001D7DD\U0001D7DE\U0001D7DF\U0001D7E0\U0001D7E1\U0001D7E2\U0001D7E3\U0001D7E4\U0001D7E5\U0001D7E6\U0001D7E7\U0001D7E8\U0001D7E9\U0001D7EA\U0001D7EB\U0001D7EC\U0001D7ED\U0001D7EE\U0001D7EF\U0001D7F0\U0001D7F1\U0001D7F2\U0001D7F3\U0001D7F4\U0001D7F5\U0001D7F6\U0001D7F7\U0001D7F8\U0001D7F9\U0001D7FA\U0001D7FB\U0001D7FC\U0001D7FD\U0001D7FE\U0001D7FF\U0001E140\U0001E141\U0001E142\U0001E143\U0001E144\U0001E145\U0001E146\U0001E147\U0001E148\U0001E149\U0001E2F0\U0001E2F1\U0001E2F2\U0001E2F3\U0001E2F4\U0001E2F5\U0001E2F6\U0001E2F7\U0001E2F8\U0001E2F9\U0001E4F0\U0001E4F1\U0001E4F2\U0001E4F3\U0001E4F4\U0001E4F5\U0001E4F6\U0001E4F7\U0001E4F8\U0001E4F9\U0001E5F1\U0001E5F2\U0001E5F3\U0001E5F4\U0001E5F5\U0001E5F6\U0001E5F7\U0001E5F8\U0001E5F9\U0001E5FA\U0001E950\U0001E951\U0001E952\U0001E953\U0001E954\U0001E955\U0001E956\U0001E957\U0001E958\U0001E959\U0001FBF0\U0001FBF1\U0001FBF2\U0001FBF3\U0001FBF4\U0001FBF5\U0001FBF6\U0001FBF7\U0001FBF8\U0001FBF9';
  c_nd_dst  CONSTANT TEXT := '0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789';
  c_nd_any  CONSTANT TEXT := E'[\\u0660-\\u0669\\u06F0-\\u06F9\\u07C0-\\u07C9\\u0966-\\u096F\\u09E6-\\u09EF\\u0A66-\\u0A6F\\u0AE6-\\u0AEF\\u0B66-\\u0B6F\\u0BE6-\\u0BEF\\u0C66-\\u0C6F\\u0CE6-\\u0CEF\\u0D66-\\u0D6F\\u0DE6-\\u0DEF\\u0E50-\\u0E59\\u0ED0-\\u0ED9\\u0F20-\\u0F29\\u1040-\\u1049\\u1090-\\u1099\\u17E0-\\u17E9\\u1810-\\u1819\\u1946-\\u194F\\u19D0-\\u19D9\\u1A80-\\u1A89\\u1A90-\\u1A99\\u1B50-\\u1B59\\u1BB0-\\u1BB9\\u1C40-\\u1C49\\u1C50-\\u1C59\\uA620-\\uA629\\uA8D0-\\uA8D9\\uA900-\\uA909\\uA9D0-\\uA9D9\\uA9F0-\\uA9F9\\uAA50-\\uAA59\\uABF0-\\uABF9\\uFF10-\\uFF19\\U000104A0-\\U000104A9\\U00010D30-\\U00010D39\\U00010D40-\\U00010D49\\U00011066-\\U0001106F\\U000110F0-\\U000110F9\\U00011136-\\U0001113F\\U000111D0-\\U000111D9\\U000112F0-\\U000112F9\\U00011450-\\U00011459\\U000114D0-\\U000114D9\\U00011650-\\U00011659\\U000116C0-\\U000116C9\\U000116D0-\\U000116E3\\U00011730-\\U00011739\\U000118E0-\\U000118E9\\U00011950-\\U00011959\\U00011BF0-\\U00011BF9\\U00011C50-\\U00011C59\\U00011D50-\\U00011D59\\U00011DA0-\\U00011DA9\\U00011DE0-\\U00011DE9\\U00011F50-\\U00011F59\\U00016130-\\U00016139\\U00016A60-\\U00016A69\\U00016AC0-\\U00016AC9\\U00016B50-\\U00016B59\\U00016D70-\\U00016D79\\U0001CCF0-\\U0001CCF9\\U0001D7CE-\\U0001D7FF\\U0001E140-\\U0001E149\\U0001E2F0-\\U0001E2F9\\U0001E4F0-\\U0001E4F9\\U0001E5F1-\\U0001E5FA\\U0001E950-\\U0001E959\\U0001FBF0-\\U0001FBF9]';
  -- 0810 (BH-94): pass A separators (the 0750 class and the characters that mean the same)
  c_sep_a   CONSTANT TEXT := E' \\t\\n\\v\\f\\r\\-._,:/'
                             || E'\\u0085\\u00A0\\u00AD\\u1680\\u2000-\\u200D\\u2028\\u2029\\u202F\\u205F\\u2060\\u3000\\uFEFF'
                             || E'\\u058A\\u05BE\\u1400\\u1806\\u2010-\\u2015\\u2E17\\u2E1A\\u2E3A\\u2E3B\\u2E40\\u2E5D\\u301C\\u3030\\u30A0'
                             || E'\\uFE31\\uFE32\\uFE58\\uFE63\\uFF0D\\U00010D6E\\U00010EAD'
                             || E'\\u2212\\u207B\\u208B\\u2796'
                             || E'\\uFF0C\\uFF0E\\uFF0F\\uFF1A\\uFF3F\\u3001\\u3002';
  -- 0810 (BH-94): pass B separators (card layouts only)
  c_sep_b   CONSTANT TEXT := E'*|+;()\\[\\]{}\\uFF08\\uFF09\\uFF0A\\uFF0B\\uFF1B\\uFF3B\\uFF3D\\uFF5B\\uFF5C\\uFF5D';
  v_text    TEXT;
  v_m       TEXT[];
  v_run     TEXT;
  v_run_len INTEGER;
  v_start   INTEGER;
  v_wlen    INTEGER;
  v_cand    TEXT;
  v_cands   TEXT[] := '{}';
  v_g       TEXT[];
  v_n       INTEGER;
  v_j       INTEGER;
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

  -- 0810 (BH-94) step 1: non-ASCII decimal digits read as their ASCII digit (after the UUID step: the skip is not widened)
  IF v_text ~ c_nd_any THEN
    v_text := translate(v_text, c_nd_src, c_nd_dst);
  END IF;

  -- 0810 (BH-94) step 3, pass B: digit groups joined by any separator, taken in a card layout only (header). The
  -- candidates are tested below together with the windows of pass A.
  IF v_text ~ ('[' || c_sep_b || ']') THEN
    FOR v_m IN
      SELECT regexp_matches(v_text, '([0-9][0-9' || c_sep_a || c_sep_b || ']*[0-9])', 'g')
    LOOP
      IF v_m[1] !~ ('[' || c_sep_b || ']') THEN
        CONTINUE;   -- no pass B separator in this run: pass A sees the same run
      END IF;
      v_g := regexp_split_to_array(v_m[1], '[^0-9]+');
      v_n := cardinality(v_g);
      FOR v_i IN 1..v_n LOOP
        CONTINUE WHEN length(v_g[v_i]) <> 4;
        -- 4-6-4 and 4-6-5
        IF v_i + 2 <= v_n AND length(v_g[v_i + 1]) = 6 AND length(v_g[v_i + 2]) IN (4, 5) THEN
          v_cands := v_cands || (v_g[v_i] || v_g[v_i + 1] || v_g[v_i + 2]);
        END IF;
        -- 4-4-4[-4][-1..4], 13..19 digits
        v_cand := v_g[v_i];
        v_j := v_i + 1;
        WHILE v_j <= v_n AND length(v_cand) < 19 LOOP
          EXIT WHEN length(v_g[v_j]) > 4 OR (length(v_g[v_j]) < 4 AND length(v_cand) < 12);
          v_cand := v_cand || v_g[v_j];
          IF length(v_cand) BETWEEN 13 AND 19 THEN
            v_cands := v_cands || v_cand;
          END IF;
          EXIT WHEN length(v_g[v_j]) < 4;   -- a short group ends the layout
          v_j := v_j + 1;
        END LOOP;
      END LOOP;
    END LOOP;
  END IF;

  -- Pass A: every contiguous run of digits joined by the pass A separators (the 0750 rule, 0810 class)
  FOR v_m IN
    SELECT regexp_matches(v_text, '([0-9][0-9' || c_sep_a || ']*[0-9])', 'g')
  LOOP
    v_run := regexp_replace(v_m[1], '[^0-9]', '', 'g');
    v_run_len := length(v_run);
    IF v_run_len < 13 THEN
      CONTINUE;
    END IF;

    -- Slide over every 13..19 digit window within the digit run
    FOR v_start IN 1..(v_run_len - 12) LOOP
      FOR v_wlen IN 13..LEAST(19, v_run_len - v_start + 1) LOOP
        v_cands := v_cands || substr(v_run, v_start, v_wlen);
      END LOOP;
    END LOOP;
  END LOOP;

  FOREACH v_cand IN ARRAY v_cands LOOP
    v_wlen := length(v_cand);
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

  RETURN false;
END;
$function$;
