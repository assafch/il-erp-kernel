-- ============================================================================
-- il-erp-kernel | v1.4 Israel Regulatory Compliance (2026-2027) Additive Patch
-- Migration 0011:
--   Closes EVERY SQL-layer finding from Round 1 Blind Cross-Provider Audit
--   (REG-01..REG-23 across OpenAI, Anthropic & Google blind examiners):
--     - REG-01: documents.original_issue_count (<=1), original_issued_at,
--               ledger.check_sequence_integrity(), ledger.v_receipts
--     - REG-02: doc_type '331', recipient signer/credit evidence, 14-day timing,
--               ledger.business_bank_accounts + check_bank_accounts_completeness()
--     - REG-03: documents.serves_as_delivery_note 18b(a)(2),(4) hard block,
--               consent_ip + retention_until, ap_inbox_files signature verification
--     - REG-04: ledger.scanned_document_archives (dual distinct qualified signers)
--               & ledger.paper_destruction_authorizations (Annex F/G preconditions)
--     - REG-05: ledger.tenant_residency_and_retention (Israel region lock + 130(a)(2)),
--               calculate_statutory_retain_until(7y/6y/3y), quarterly_backup_verifications
--     - REG-06: software_release_metadata registration_mode/temp_no/cert_valid_until
--               + 120/60/30d alerts + ledger.vendor_customers_ledger (Annex E(h))
--     - REG-08: ledger.open_format_transmissions & open_format_transmission_files
--     - REG-09: STRICT '>' SHAAM threshold + vat_amount > 0 fix, intra-VAT-union
--               1.7.2026 & 1.7.2027 cutover rules, Sec 40b active outage enforcement
--               + shaam_outage_invoice_log, typed shekel-decimal SHAAM payload
--     - REG-10: alert_day76_sent_at (exact 14/7/2 days before 90d expiry) + check fn
--     - REG-11: ledger.vat_statutory_thresholds (122,833/21,718/362/29,112/98%),
--               6-month stale override governance (OVERRIDE_STALE_INPUT_6M token+audit)
--     - REG-12: statutory_exports submission_receipt_ref / submitted_at proof
--     - REG-14: Multi-day unlinked cash cap + OVERRIDE_CASH_UNLINKED enforcement,
--               endorsed check >10,000 ILS + count<=1 + endorser/endorsee ID,
--               PRIVATE_PERSON/PRIVATE_VEHICLE_SALE/SALARY_LOAN_DONATION limits,
--               TOURIST passport + ledger.cash_law_tourist_evidences
--     - REG-17: customers & suppliers poison_permit_number / valid_until
--     - REG-21: Gate-1 ledger.security_audit_log (Reg 10 & 17 hash-chained 6-field
--               24-month immutable log + log_security_access() + DLP flag)
--     - REG-23: ledger.is_valid_il_bank_account() BOI check-digit validator,
--               ledger.contains_card_pan() Zero-PAN Luhn trigger, ledger.psp_card_tokens
-- Target: PostgreSQL 16+ (Strictly additive, 0 regressions on 0001..0010, Gate B/B2)
-- ============================================================================

-- Create dedicated least-privilege roles for backup verification (REG-05), vendor control-plane (REG-06) & trusted signature verifier (REG-03/04)
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'il_erp_backup_verifier') THEN
    CREATE ROLE il_erp_backup_verifier NOLOGIN NOINHERIT;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'il_erp_vendor_admin') THEN
    CREATE ROLE il_erp_vendor_admin NOLOGIN NOINHERIT;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'il_erp_sig_verifier') THEN
    CREATE ROLE il_erp_sig_verifier NOLOGIN NOINHERIT;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'il_erp_security_officer') THEN
    CREATE ROLE il_erp_security_officer NOLOGIN NOINHERIT;
  END IF;
END
$$;

GRANT il_erp_backup_verifier, il_erp_vendor_admin, il_erp_sig_verifier, il_erp_security_officer TO il_erp_gateway;
GRANT USAGE ON SCHEMA ledger TO il_erp_backup_verifier, il_erp_vendor_admin, il_erp_sig_verifier, il_erp_security_officer;

SET LOCAL ROLE il_erp_owner;

-- ============================================================================
-- PART 1: GLOBAL STATUTORY REFERENCE TABLES & PURE COMPLIANCE FUNCTIONS
-- ============================================================================

-- 1.1 Date-versioned VAT & PCN874 statutory thresholds (REG-11)
CREATE TABLE ledger.vat_statutory_thresholds (
  id                               UUID    PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  effective_from                   DATE    NOT NULL,
  effective_to                     DATE,
  standard_vat_rate_bps            INTEGER NOT NULL CHECK (standard_vat_rate_bps BETWEEN 0 AND 10000),
  exempt_dealer_cap_agorot         BIGINT  NOT NULL CHECK (exempt_dealer_cap_agorot > 0),
  refund_detailed_threshold_agorot BIGINT  NOT NULL CHECK (refund_detailed_threshold_agorot > 0),
  tax_invoice_mandatory_agorot     BIGINT  NOT NULL CHECK (tax_invoice_mandatory_agorot > 0),
  vat_law_cash_cap_agorot          BIGINT  NOT NULL CHECK (vat_law_cash_cap_agorot > 0),
  min_valid_coverage_bps           INTEGER NOT NULL DEFAULT 9800 CHECK (min_valid_coverage_bps BETWEEN 9000 AND 10000),
  CHECK (effective_to IS NULL OR effective_to >= effective_from),
  EXCLUDE USING gist (daterange(effective_from, effective_to, '[]') WITH &&)
);

INSERT INTO ledger.vat_statutory_thresholds (
  effective_from, effective_to, standard_vat_rate_bps,
  exempt_dealer_cap_agorot, refund_detailed_threshold_agorot,
  tax_invoice_mandatory_agorot, vat_law_cash_cap_agorot, min_valid_coverage_bps
) VALUES
  ('2015-10-01', '2024-12-31', 1700, 12000000, 2000000, 35300, 2835000, 9800),
  ('2025-01-01', '2025-12-31', 1800, 12000000, 2115000, 35300, 2835000, 9800),
  ('2026-01-01', NULL,         1800, 12283300, 2171800, 36200, 2911200, 9800);

-- 1.2 Extend cash_law_thresholds with PRIVATE_PERSON (15K), PRIVATE_VEHICLE_SALE (50K), SALARY_LOAN_DONATION (6K) (REG-14)
ALTER TABLE ledger.cash_law_thresholds
  DROP CONSTRAINT IF EXISTS cash_law_thresholds_deal_party_kind_check;
ALTER TABLE ledger.cash_law_thresholds
  ADD CONSTRAINT cash_law_thresholds_deal_party_kind_check CHECK (deal_party_kind IN (
    'DEALER_ANY','TOURIST','PRIVATE_PERSON','PRIVATE_VEHICLE_SALE','SALARY_LOAN_DONATION'
  ));
ALTER TABLE ledger.cash_law_thresholds
  DROP CONSTRAINT IF EXISTS cash_law_thresholds_pct_cap_bps_check;
ALTER TABLE ledger.cash_law_thresholds
  ADD CONSTRAINT cash_law_thresholds_pct_cap_bps_check CHECK (pct_cap_bps >= 0 AND pct_cap_bps <= 10000);

INSERT INTO ledger.cash_law_thresholds (
  deal_party_kind, effective_from, effective_to, max_cash_agorot, pct_cap_bps, endorsement_limit_agorot
) VALUES
  ('PRIVATE_PERSON',       '2022-08-01', NULL, 1500000, 1000, 1000000), -- 15,000 ILS or 10%
  ('PRIVATE_VEHICLE_SALE', '2022-08-01', NULL, 5000000, 1000, 1000000), -- 50,000 ILS private car sale
  ('SALARY_LOAN_DONATION', '2022-08-01', NULL,  600000,    0, 1000000); -- 6,000 ILS salary/loan/donation (0% cash above 6K — Sec 2(d)-(f)!)

-- 1.2b Seed 2025-2026 Form 856 Deduction Codes 23-28 Default Statutory Rates (REG-12)
INSERT INTO ledger.wht_statutory_defaults (
  system1000_section_no, form856_deduction_code, effective_from, effective_to,
  rate_no_cert_pct, rate_bookkeeping_only_pct, description_he
) VALUES
  (5, '23', '2025-01-01', NULL, 30, 30, 'דיבידנד מבעל מניות מהותי — 2025+ (קוד 23)'),
  (5, '24', '2025-01-01', NULL, 25, 25, 'דיבידנד מחברה מועדפת/מוטבת — 2025+ (קוד 24)'),
  (5, '25', '2025-01-01', NULL, 30, 30, 'דיבידנד מרווחים צבורים סעיף 62א — 2025+ (קוד 25)'),
  (5, '26', '2025-01-01', NULL, 25, 25, 'חלוקת רווחים כלואים — מדרגה רגילה (קוד 26)'),
  (5, '27', '2025-01-01', NULL, 35, 35, 'דיבידנד בין-חברתי / רווחים כלואים — 35% (קוד 27)'),
  (5, '28', '2025-01-01', NULL, 30, 30, 'דיבידנד / משיכת בעלים סעיף 3(ט1) — 2025+ (קוד 28)')
ON CONFLICT (system1000_section_no, form856_deduction_code, effective_from) DO NOTHING;

-- 1.3 Statutory Retention Calculator (REG-05: Instruction 25(g)-(d))
--     ACCOUNTING -> GREATEST(FY_end + MAX(7, min_accounting_years), annual_filing + 6 years)
--     STATISTICAL -> COALESCE(annual_filing, FY_end) + 3 years
CREATE OR REPLACE FUNCTION ledger.calculate_statutory_retain_until(
  p_record_class         TEXT,
  p_fy_end_date          DATE,
  p_annual_filing_date   DATE DEFAULT NULL,
  p_min_accounting_years SMALLINT DEFAULT 7
)
RETURNS DATE
LANGUAGE plpgsql
IMMUTABLE
SET search_path = pg_catalog
AS $$
DECLARE
  v_years INT := GREATEST(7, COALESCE(p_min_accounting_years, 7));
BEGIN
  IF p_record_class = 'ACCOUNTING' THEN
    IF p_annual_filing_date IS NULL THEN
      RETURN (p_fy_end_date + make_interval(years => v_years))::date;
    END IF;
    RETURN GREATEST(
      (p_fy_end_date + make_interval(years => v_years))::date,
      (p_annual_filing_date + INTERVAL '6 years')::date
    );
  ELSIF p_record_class = 'STATISTICAL' THEN
    RETURN (COALESCE(p_annual_filing_date, p_fy_end_date) + INTERVAL '3 years')::date;
  ELSE
    RAISE EXCEPTION 'Invalid statutory record_class: % (expected ACCOUNTING or STATISTICAL)', p_record_class
      USING ERRCODE = '22023';
  END IF;
END;
$$;

-- 1.4 Israeli Bank/Branch/Account Check-Digit Validator (REG-23: ALL 18 official BOI banks — FAIL CLOSED!)
CREATE OR REPLACE FUNCTION ledger.is_valid_il_bank_account(
  p_bank_code  SMALLINT,
  p_branch_no  SMALLINT,
  p_account_no TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
IMMUTABLE
SET search_path = pg_catalog
AS $$
DECLARE
  v_acct  TEXT;
  v_br    TEXT;
  v_s     INTEGER := 0;
  v_i     INTEGER;
  v_rem   INTEGER;
  v_chk   INTEGER;
  v_s2    TEXT;
  v_w22   CONSTANT INTEGER[] := ARRAY[3, 2, 7, 6, 5, 4, 3, 2];
BEGIN
  IF p_bank_code IS NULL OR p_branch_no IS NULL OR p_account_no IS NULL THEN
    RETURN false;
  END IF;
  IF p_bank_code <= 0 OR p_bank_code > 99 OR p_branch_no <= 0 OR p_branch_no > 999 THEN
    RETURN false;
  END IF;
  -- Strict character-set check (1:1 parity with TS validator: reject letters/junk instead of silently stripping!)
  IF btrim(p_account_no) !~ '^[0-9\s-]+$' THEN
    RETURN false;
  END IF;
  v_acct := regexp_replace(btrim(p_account_no), '[^0-9]', '', 'g');
  IF length(v_acct) < 1 OR length(v_acct) > 9 THEN
    RETURN false;
  END IF;
  IF v_acct::bigint = 0 THEN
    RETURN false;
  END IF;
  v_acct := lpad(v_acct, 9, '0');
  v_br   := lpad(p_branch_no::text, 3, '0');

  -- Strict BOI account-length bounds (no non-zero digits outside significant width!)
  IF p_bank_code IN (4, 12, 14, 20) AND left(v_acct, 3) <> '000' THEN
    RETURN false;
  END IF;
  IF p_bank_code IN (10, 13, 34) AND left(v_acct, 1) <> '0' THEN
    RETURN false;
  END IF;

  -- Bank Hapoalim (12): weights 9,8,7 on 3 branch digits + 6..1 on last 6 acct digits; mod 11 in (0,2,4,6)
  IF p_bank_code = 12 THEN
    v_s := substr(v_br,1,1)::int*9 + substr(v_br,2,1)::int*8 + substr(v_br,3,1)::int*7;
    FOR v_i IN 1..6 LOOP
      v_s := v_s + substr(v_acct, 3 + v_i, 1)::int * (7 - v_i);
    END LOOP;
    RETURN (v_s % 11) IN (0, 2, 4, 6);

  -- Bank Leumi (10), Union/Igud (13), Arab-Israel (34):
  -- Branch(3)*[10,9,8] + first 6 of 8-digit acct*[7..2] + last 2 digits numeric; mod 100 in (90,72,70,60,20)
  ELSIF p_bank_code IN (10, 13, 34) THEN
    v_s2 := substr(v_acct, 2, 8);
    v_s := substr(v_br,1,1)::int*10 + substr(v_br,2,1)::int*9 + substr(v_br,3,1)::int*8
         + substr(v_s2,1,1)::int*7  + substr(v_s2,2,1)::int*6 + substr(v_s2,3,1)::int*5
         + substr(v_s2,4,1)::int*4  + substr(v_s2,5,1)::int*3 + substr(v_s2,6,1)::int*2
         + substr(v_s2,7,2)::int;
    RETURN (v_s % 100) IN (90, 72, 70, 60, 20);

  -- Bank Discount (11), Mercantile Discount (17): weights 9..1 on 9-digit account; mod 11 in (0,2,4)
  ELSIF p_bank_code IN (11, 17) THEN
    FOR v_i IN 1..9 LOOP
      v_s := v_s + substr(v_acct, v_i, 1)::int * (10 - v_i);
    END LOOP;
    RETURN (v_s % 11) IN (0, 2, 4);

  -- Bank Mizrahi-Tefahot (20): branch (normalized -400 if >400) weights 9,8,7 + last 6 acct weights 6..1; mod 11 in (0,2,4)
  ELSIF p_bank_code = 20 THEN
    IF p_branch_no > 400 THEN
      v_br := lpad((p_branch_no - 400)::text, 3, '0');
    END IF;
    v_s := substr(v_br,1,1)::int*9 + substr(v_br,2,1)::int*8 + substr(v_br,3,1)::int*7;
    FOR v_i IN 1..6 LOOP
      v_s := v_s + substr(v_acct, 3 + v_i, 1)::int * (7 - v_i);
    END LOOP;
    RETURN (v_s % 11) IN (0, 2, 4);

  -- First International (31), Poalei Agudat Israel (52): weights 9..1 on 9-digit acct mod 11 in (0,6) OR last 6 mod 11 in (0,6)
  ELSIF p_bank_code IN (31, 52) THEN
    FOR v_i IN 1..9 LOOP
      v_s := v_s + substr(v_acct, v_i, 1)::int * (10 - v_i);
    END LOOP;
    IF (v_s % 11) IN (0, 6) THEN RETURN true; END IF;
    v_s := 0;
    FOR v_i IN 1..6 LOOP
      v_s := v_s + substr(v_acct, 3 + v_i, 1)::int * (7 - v_i);
    END LOOP;
    RETURN (v_s % 11) IN (0, 6);

  -- Otsar HaHayal (14): branch-specific BOI mod 11 rule
  ELSIF p_bank_code = 14 THEN
    v_s := substr(v_br,1,1)::int*9 + substr(v_br,2,1)::int*8 + substr(v_br,3,1)::int*7;
    FOR v_i IN 1..6 LOOP
      v_s := v_s + substr(v_acct, 3 + v_i, 1)::int * (7 - v_i);
    END LOOP;
    v_rem := v_s % 11;
    IF v_rem = 0 THEN RETURN true; END IF;
    IF v_rem = 2 AND p_branch_no IN (385, 384, 365, 347, 363, 362, 361) THEN RETURN true; END IF;
    IF v_rem = 4 AND p_branch_no IN (363, 362, 361) THEN RETURN true; END IF;
    RETURN false;

  -- Postal Bank / Doar (09): weights 9..1 on 9-digit account mod 10 = 0
  ELSIF p_bank_code = 9 THEN
    FOR v_i IN 1..9 LOOP
      v_s := v_s + substr(v_acct, v_i, 1)::int * (10 - v_i);
    END LOOP;
    RETURN (v_s % 10) = 0;

  -- Bank Yahav (04): branch weights 9,8,7 + last 6 acct weights 6..1; mod 11 in (0,2)
  ELSIF p_bank_code = 4 THEN
    v_s := substr(v_br,1,1)::int*9 + substr(v_br,2,1)::int*8 + substr(v_br,3,1)::int*7;
    FOR v_i IN 1..6 LOOP
      v_s := v_s + substr(v_acct, 3 + v_i, 1)::int * (7 - v_i);
    END LOOP;
    RETURN (v_s % 11) IN (0, 2);

  -- Bank Massad (46), Bank of Jerusalem (54): branch+6 OR 9-digit mod 11 in (0,2)
  ELSIF p_bank_code IN (46, 54) THEN
    v_s := substr(v_br,1,1)::int*9 + substr(v_br,2,1)::int*8 + substr(v_br,3,1)::int*7;
    FOR v_i IN 1..6 LOOP
      v_s := v_s + substr(v_acct, 3 + v_i, 1)::int * (7 - v_i);
    END LOOP;
    IF (v_s % 11) IN (0, 2) THEN RETURN true; END IF;
    v_s := 0;
    FOR v_i IN 1..9 LOOP
      v_s := v_s + substr(v_acct, v_i, 1)::int * (10 - v_i);
    END LOOP;
    RETURN (v_s % 11) IN (0, 2);

  -- Citibank (22): first 8 digits weighted [3,2,7,6,5,4,3,2] mod 11 -> check digit at pos 9
  ELSIF p_bank_code = 22 THEN
    FOR v_i IN 1..8 LOOP
      v_s := v_s + substr(v_acct, v_i, 1)::int * v_w22[v_i];
    END LOOP;
    v_rem := v_s % 11;
    v_chk := CASE WHEN v_rem <= 1 THEN 0 ELSE 11 - v_rem END;
    RETURN substr(v_acct, 9, 1)::int = v_chk;

  -- OneZero (18), UBank (26), Bank of Israel (99): 9-digit weights 9..1 mod 11 in (0,2)
  ELSIF p_bank_code IN (18, 26, 99) THEN
    FOR v_i IN 1..9 LOOP
      v_s := v_s + substr(v_acct, v_i, 1)::int * (10 - v_i);
    END LOOP;
    RETURN (v_s % 11) IN (0, 2);

  -- FAIL CLOSED for any unsupported/unknown bank code!
  ELSE
    RETURN false;
  END IF;
END;
$$;

-- 1.5 PCI-DSS SAQ-A Zero-PAN Luhn Detector (REG-23): sliding-window scan across EVERY digit run!
--     Catches PAN + CVV ('4111111111111111 123'), PAN + expiry ('4111 1111 1111 1111 12 25'),
--     prefixed refs ('Ref 12 4111111111111111'), and Amex 15-digit PANs ('378282246310005')!
CREATE OR REPLACE FUNCTION ledger.contains_card_pan(p_text TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql
IMMUTABLE
SET search_path = pg_catalog
AS $$
DECLARE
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

  -- Extract every contiguous run of digits separated by spaces, hyphens, dots, tabs, newlines, underscores, commas, colons, slashes, NBSP, or Unicode dashes
  FOR v_m IN
    SELECT regexp_matches(p_text, E'([0-9][0-9 \\-\\.\\t\\r\\n_,:/\\u00A0\\u2010-\\u2015]*[0-9])', 'g')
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
$$;


-- ============================================================================
-- PART 2: ADDITIVE EXTENSIONS TO EXISTING RING 1 & RING 2 TABLES
-- ============================================================================

-- 2.1 approval_tokens: add v1.4 regulatory action types
ALTER TABLE ledger.approval_tokens
  DROP CONSTRAINT IF EXISTS approval_tokens_action_type_check;
ALTER TABLE ledger.approval_tokens
  ADD CONSTRAINT approval_tokens_action_type_check CHECK (action_type IN (
    'POST_ENTRY','REOPEN_PERIOD','CLOSE_YEAR','CANCEL_RECON',
    'FINALIZE_DOCUMENT','SHAAM_DECISION','OVERRIDE_CREDIT_HOLD',
    'OVERRIDE_AP_UNVERIFIED','OVERRIDE_OVER_FULFILL','OVERRIDE_WHT_RATE',
    'OVERRIDE_CASH_UNLINKED','OVERRIDE_GL_ACCOUNT','LOCK_FORM102',
    'BOUNCE_CHECK','CLAIM_DOCUMENT_ORIGINAL','VOID_ORDER',
    'EXPORT_TENANT_EXIT_BUNDLE','BULK_SMALL_BALANCE_WRITEOFF',
    'NET_CUSTOMER_SUPPLIER','OVERRIDE_BELOW_COST','CLOSE_ORDER_BALANCE',
    'APPROVE_MASAV_DEBIT_RUN','POST_INVENTORY_DISPOSAL','MANAGE_FEATURE_FLAGS',
    'MANAGE_TENANT_LIFECYCLE',
    -- v1.4 regulatory compliance action types
    'OVERRIDE_STALE_INPUT_6M','AUTHORIZE_PAPER_DESTRUCTION',
    'EDITION_CHANGE','OVERRIDE_INV_TIMING_14D',
    'TRANSMIT_OPEN_FORMAT','LIFT_LEGAL_HOLD',
    'OVERRIDE_CASH_DEAL_KIND',
    'FILE_ANNUAL_RETURN_S131','RESIDENCY_EXCEPTION_130A2'
  ));

-- 2.1b users.national_id (REG-04 natural-person signer binding) & journal_entries(tenant_id, id, entry_mode) unique key (REG-15 Pack B composite FK)
ALTER TABLE ledger.users
  ADD COLUMN IF NOT EXISTS national_id VARCHAR(20)
    CHECK (national_id IS NULL OR length(btrim(national_id)) >= 5);

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'ledger.journal_entries'::regclass
       AND conname  = 'uq_je_tenant_id_entry_mode'
  ) THEN
    ALTER TABLE ledger.journal_entries
      ADD CONSTRAINT uq_je_tenant_id_entry_mode UNIQUE (tenant_id, id, entry_mode);
  END IF;
END
$$;

-- 2.2 software_release_metadata: REG-06 registration_mode, developer_vat_id, temp_no, cert validity & 120/60/30d alerts
ALTER TABLE ledger.software_release_metadata
  ADD COLUMN IF NOT EXISTS registration_mode        TEXT NOT NULL DEFAULT 'SELF_USE_EXEMPT'
    CHECK (registration_mode IN ('SELF_USE_EXEMPT','TEMP_REG_SANDBOX','REGISTERED_PRODUCTION')),
  ADD COLUMN IF NOT EXISTS developer_vat_id         CHAR(9)
    CHECK (developer_vat_id IS NULL OR ledger.is_valid_il_id(developer_vat_id::text)),
  ADD COLUMN IF NOT EXISTS temp_registration_no     CHAR(8)
    CHECK (temp_registration_no IS NULL OR (temp_registration_no ~ '^[0-9]{8}$' AND temp_registration_no <> '00000000')),
  ADD COLUMN IF NOT EXISTS cert_issued_at           DATE,
  ADD COLUMN IF NOT EXISTS cert_valid_until         DATE,
  ADD COLUMN IF NOT EXISTS alert_120d_sent_at       TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS alert_60d_sent_at        TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS alert_30d_sent_at        TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS approved_marketing_text_he TEXT NOT NULL DEFAULT 'רשומה במרשם התוכנות של רשות המסים';

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'ledger.software_release_metadata'::regclass
       AND conname  = 'chk_sw_meta_reg_mode'
  ) THEN
    ALTER TABLE ledger.software_release_metadata
      ADD CONSTRAINT chk_sw_meta_reg_mode CHECK (
        (registration_mode = 'SELF_USE_EXEMPT')
        OR (registration_mode = 'TEMP_REG_SANDBOX' AND temp_registration_no IS NOT NULL)
        OR (registration_mode = 'REGISTERED_PRODUCTION' AND registration_cert_no <> '00000000' AND cert_valid_until IS NOT NULL)
      );
  END IF;

  -- REG-06 Marketing wording guard: forbid ALL Hebrew & English ITA approval claims!
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'ledger.software_release_metadata'::regclass
       AND conname  = 'chk_sw_meta_marketing_wording'
  ) THEN
    ALTER TABLE ledger.software_release_metadata
      ADD CONSTRAINT chk_sw_meta_marketing_wording CHECK (
        approved_marketing_text_he !~* '(מאושרת?|אושרה?|באישור|מוסמכת|הוסמכה)\s*(ע["״]?י|על\s+ידי)?\s*רשות\s+המס'
        AND approved_marketing_text_he !~* '(approved|certified|endorsed)\s+by\s+(the\s+)?(israel\s+)?tax\s+authority'
      );
  END IF;
END
$$;

-- 2.2b tenants: REG-11 dealer_vat_status (AUTHORIZED vs EXEMPT), vat_basis (ACCRUAL|CASH) + REG-02 receipt 400 signer policy
ALTER TABLE ledger.tenants
  DROP CONSTRAINT IF EXISTS tenants_vat_basis_check;
ALTER TABLE ledger.tenants
  ADD CONSTRAINT tenants_vat_basis_check CHECK (vat_basis IN ('ACCRUAL', 'CASH'));

ALTER TABLE ledger.tenants
  ADD COLUMN IF NOT EXISTS dealer_vat_status        TEXT    NOT NULL DEFAULT 'AUTHORIZED'
    CHECK (dealer_vat_status IN ('AUTHORIZED','EXEMPT')),
  ADD COLUMN IF NOT EXISTS require_receipt_400_signer BOOLEAN NOT NULL DEFAULT true;

-- 2.2c gl_accounts: REG-02 / REG-14 bank & WHT payable system roles for completeness check & 410 posting
ALTER TABLE ledger.gl_accounts
  DROP CONSTRAINT IF EXISTS gl_accounts_system_role_check;
ALTER TABLE ledger.gl_accounts
  ADD CONSTRAINT gl_accounts_system_role_check CHECK (
    system_role IS NULL OR system_role IN (
      'RETAINED_EARNINGS',
      'VAT_OUTPUT',
      'VAT_INPUT_OTHER',
      'VAT_INPUT_EQUIPMENT',
      'VAT_INPUT_IMPORT_OTHER',
      'VAT_INPUT_IMPORT_EQUIPMENT',
      'VAT_CLEARING',
      'FX_DIFF',
      'RECON_ADJ',
      'AR_CONTROL',
      'AP_CONTROL',
      'CUSTOMER_DISCOUNT_EXPENSE',
      'SUPPLIER_DISCOUNT_INCOME',
      'PURCHASE_TAX_PAYABLE',
      'CUSTOMER_INTEREST_INCOME',
      'BANK_MAIN',
      'BANK_FOREIGN',
      'BANK_USD',
      'BANK_EUR',
      'WHT_PAYABLE'
    )
  );

-- 2.3 documents: REG-01 (original_issue_count <= 1, permanent_record_seq), REG-02 ('331', original_document_id, signer/credit evidence, 14d timing),
--                REG-03 (serves_as_delivery_note), REG-09 (intra_union_itemized_appendix_jsonb), REG-11 (s47a), REG-14 (cash_deal_kind, tourist_entry_evidence_ref)
ALTER TABLE ledger.documents
  DROP CONSTRAINT IF EXISTS documents_doc_type_check;
ALTER TABLE ledger.documents
  ADD CONSTRAINT documents_doc_type_check CHECK (doc_type IN (
    '100','200','205','210','300','305','310','320','330','331','332','340','345',
    '400','405','410','420','500','600','610','700','710','800','810','820','830','840','900','910'
  ));

ALTER TABLE ledger.documents
  ADD COLUMN IF NOT EXISTS permanent_record_seq               BIGINT,
  ADD COLUMN IF NOT EXISTS original_document_id               UUID,
  ADD COLUMN IF NOT EXISTS original_issue_count               SMALLINT NOT NULL DEFAULT 0 CHECK (original_issue_count IN (0, 1)),
  ADD COLUMN IF NOT EXISTS original_issued_at                 TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS serves_as_delivery_note            BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS paper_delivery_companion_ref       VARCHAR(60),
  ADD COLUMN IF NOT EXISTS recipient_signer_name              VARCHAR(80),
  ADD COLUMN IF NOT EXISTS recipient_signed_at                TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS recipient_ack_ref                  VARCHAR(120),
  ADD COLUMN IF NOT EXISTS receipt_signer_exemption_kind      TEXT
    CHECK (receipt_signer_exemption_kind IS NULL OR receipt_signer_exemption_kind IN (
      'ELECTRONIC_AUTO_ACK','BANK_STANDING_ORDER','REMOTE_CARD_CLEARING'
    )),
  ADD COLUMN IF NOT EXISTS credit_reason                      VARCHAR(120),
  ADD COLUMN IF NOT EXISTS credit_return_evidence_ref         VARCHAR(120),
  ADD COLUMN IF NOT EXISTS tax_point_override_reason          VARCHAR(120),
  ADD COLUMN IF NOT EXISTS intra_union_itemized_appendix_jsonb JSONB,
  ADD COLUMN IF NOT EXISTS s47a_tax_invoice_requested         BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS cash_deal_kind                     TEXT NOT NULL DEFAULT 'DEALER_ANY'
    CHECK (cash_deal_kind IN ('DEALER_ANY','TOURIST','PRIVATE_PERSON','PRIVATE_VEHICLE_SALE','SALARY_LOAN_DONATION')),
  ADD COLUMN IF NOT EXISTS cash_deal_evidence_ref             VARCHAR(120),
  ADD COLUMN IF NOT EXISTS tourist_entry_evidence_ref         VARCHAR(120),
  ADD COLUMN IF NOT EXISTS wht_section_no                     SMALLINT NOT NULL DEFAULT 1
    CHECK (wht_section_no BETWEEN 1 AND 6),
  ADD COLUMN IF NOT EXISTS wht_deduction_code                 CHAR(2) NOT NULL DEFAULT '06'
    CHECK (wht_deduction_code IN (
      '01','02','03','05','06','07','08','11','12','13','14','15','16',
      '18','19','20','21','22','23','24','25','26','27','28','30','31','32'
    ));

-- REG-01: Partial unique index strictly on non-DRAFT rows so DRAFT spoofing can NEVER cause tenant-wide 23505 DoS!
CREATE UNIQUE INDEX IF NOT EXISTS uq_documents_permanent_record_seq
  ON ledger.documents (tenant_id, permanent_record_seq)
  WHERE permanent_record_seq IS NOT NULL AND status <> 'DRAFT';

-- REG-09: Allow post-OUTAGE_40B Sec 47(a2) recovery (DECISION_CONTINUE after OUTAGE_40B + REFUSED_460/461) without 23505 on uq_shaam_fallback!
DROP INDEX IF EXISTS ledger.uq_shaam_fallback;
CREATE UNIQUE INDEX IF NOT EXISTS uq_shaam_fallback
  ON ledger.shaam_allocations (tenant_id, document_id, status)
  WHERE status IN ('DECISION_CONTINUE','EMERGENCY_USED','OUTAGE_40B');

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'ledger.documents'::regclass
       AND conname  = 'fk_documents_original_document'
  ) THEN
    ALTER TABLE ledger.documents
      ADD CONSTRAINT fk_documents_original_document
      FOREIGN KEY (tenant_id, original_document_id) REFERENCES ledger.documents(tenant_id, id) ON DELETE RESTRICT;
  END IF;

  -- REG-15 Unified Customs Declaration Normalizer & Validator (shared 1:1 with Ring 4 Pack B & pcn874.ts!)
  -- Rejects <9 or >14 digits, all-zero numbers, AND trailing-9-zero numbers like '10000000000000' (PCN874 error 218)!
END
$$;

CREATE OR REPLACE FUNCTION ledger.normalize_customs_decl(p TEXT)
RETURNS TEXT
LANGUAGE sql
IMMUTABLE PARALLEL SAFE
AS $$
  SELECT NULLIF(regexp_replace(COALESCE(p, ''), '\D', '', 'g'), '');
$$;

CREATE OR REPLACE FUNCTION ledger.il_customs_decl_ok(p TEXT)
RETURNS BOOLEAN
LANGUAGE sql
IMMUTABLE PARALLEL SAFE
AS $$
  SELECT p IS NOT NULL
     AND p ~ '^[0-9]{9,14}$'
     AND p !~ '^0+$'
     AND RIGHT(p, 9) !~ '^0+$';
$$;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'ledger.documents'::regclass
       AND conname  = 'chk_documents_customs_decl_format'
  ) THEN
    ALTER TABLE ledger.documents
      ADD CONSTRAINT chk_documents_customs_decl_format CHECK (
        customs_declaration_no IS NULL
        OR ledger.il_customs_decl_ok(customs_declaration_no)
      );
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'ledger.journal_vat_facts'::regclass
       AND conname  = 'chk_jvf_customs_decl_format'
  ) THEN
    ALTER TABLE ledger.journal_vat_facts
      ADD CONSTRAINT chk_jvf_customs_decl_format CHECK (
        customs_declaration_no IS NULL
        OR ledger.il_customs_decl_ok(customs_declaration_no)
      );
  END IF;
END
$$;

-- 2.4 customers & suppliers: REG-17 poison_permit_number / valid_until WITH paired non-blank CHECK!
ALTER TABLE ledger.customers
  ADD COLUMN IF NOT EXISTS poison_permit_number      VARCHAR(30),
  ADD COLUMN IF NOT EXISTS poison_permit_valid_until DATE;

ALTER TABLE ledger.suppliers
  ADD COLUMN IF NOT EXISTS poison_permit_number      VARCHAR(30),
  ADD COLUMN IF NOT EXISTS poison_permit_valid_until DATE;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'ledger.customers'::regclass AND conname = 'chk_customers_poison_permit_pair') THEN
    ALTER TABLE ledger.customers
      ADD CONSTRAINT chk_customers_poison_permit_pair CHECK (
        (poison_permit_number IS NULL AND poison_permit_valid_until IS NULL)
        OR (poison_permit_number IS NOT NULL AND poison_permit_number ~ '^[0-9A-Za-z/-]{2,30}$' AND poison_permit_valid_until IS NOT NULL)
      );
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'ledger.suppliers'::regclass AND conname = 'chk_suppliers_poison_permit_pair') THEN
    ALTER TABLE ledger.suppliers
      ADD CONSTRAINT chk_suppliers_poison_permit_pair CHECK (
        (poison_permit_number IS NULL AND poison_permit_valid_until IS NULL)
        OR (poison_permit_number IS NOT NULL AND poison_permit_number ~ '^[0-9A-Za-z/-]{2,30}$' AND poison_permit_valid_until IS NOT NULL)
      );
  END IF;
END
$$;

-- 2.5 customer_esign_consents: REG-03 explicit consent_ip + 8y retention + proof sha256
ALTER TABLE ledger.customer_esign_consents
  ADD COLUMN IF NOT EXISTS consent_ip           INET,
  ADD COLUMN IF NOT EXISTS retention_until      DATE NOT NULL DEFAULT ((CURRENT_DATE + INTERVAL '8 years')::date),
  ADD COLUMN IF NOT EXISTS consent_proof_sha256 BYTEA CHECK (consent_proof_sha256 IS NULL OR octet_length(consent_proof_sha256) = 32);

-- 2.6 ap_inbox_files: REG-03 (25(g2) supplier PDF signature verification) & REG-05 mandatory NOT NULL retention lock!
ALTER TABLE ledger.ap_inbox_files
  ADD COLUMN IF NOT EXISTS supplier_sig_verify_status TEXT NOT NULL DEFAULT 'NOT_CHECKED'
    CHECK (supplier_sig_verify_status IN (
      'NOT_CHECKED','VALID_QUALIFIED','VALID_SECURE','INVALID_SIGNATURE',
      'EXPIRED_CERT','REVOKED_CERT','TAMPERED_HASH','UNSIGNED'
    )),
  ADD COLUMN IF NOT EXISTS supplier_sig_verified_at   TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS supplier_sig_cert_subject  TEXT,
  ADD COLUMN IF NOT EXISTS supplier_sig_cert_issuer   TEXT,
  ADD COLUMN IF NOT EXISTS supplier_sig_verify_details JSONB NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS retain_until               DATE NOT NULL DEFAULT ((make_date(EXTRACT(YEAR FROM CURRENT_DATE)::int, 12, 31) + INTERVAL '10 years')::date),
  ADD COLUMN IF NOT EXISTS legal_hold                 BOOLEAN NOT NULL DEFAULT false;

-- 2.7 shaam_oauth_tokens: REG-10 exact 14-day pre-expiry alert (day 76 of 90!)
ALTER TABLE ledger.shaam_oauth_tokens
  ADD COLUMN IF NOT EXISTS alert_day76_sent_at TIMESTAMPTZ;

-- 2.8 shaam_outage_declarations: REG-09 Sec 40b strict statutory window, actual outage span & authoritative evidence!
ALTER TABLE ledger.shaam_outage_declarations
  ADD COLUMN IF NOT EXISTS outage_window_kind TEXT NOT NULL DEFAULT 'GT_5H_0800_2400'
    CHECK (outage_window_kind IN ('GT_5H_0800_2400','WINDOW_1300_1600','OFFICIAL_ITA_DECLARATION')),
  ADD COLUMN IF NOT EXISTS started_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  ADD COLUMN IF NOT EXISTS duration_minutes   INTEGER,
  ADD COLUMN IF NOT EXISTS verified_outage_evidence_ref TEXT NOT NULL DEFAULT '';

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'ledger.shaam_outage_declarations'::regclass AND conname = 'chk_shaam_outage_sec40b_window') THEN
    ALTER TABLE ledger.shaam_outage_declarations
      ADD CONSTRAINT chk_shaam_outage_sec40b_window CHECK (
        (resolved_at IS NULL OR resolved_at > started_at)
        AND duration_minutes IS NOT NULL
        AND (
          (outage_window_kind = 'OFFICIAL_ITA_DECLARATION'
            AND length(btrim(ita_announcement_ref)) >= 3
            AND duration_minutes >= 180)
          OR (outage_window_kind = 'GT_5H_0800_2400'
            AND duration_minutes > 300
            AND EXTRACT(HOUR FROM started_at AT TIME ZONE 'Asia/Jerusalem') >= 8)
          OR (outage_window_kind = 'WINDOW_1300_1600'
            AND duration_minutes >= 180
            AND (started_at AT TIME ZONE 'Asia/Jerusalem')::time <= TIME '13:00:00'
            AND COALESCE(resolved_at, declared_at) >= ((date_trunc('day', started_at AT TIME ZONE 'Asia/Jerusalem') + INTERVAL '16 hours') AT TIME ZONE 'Asia/Jerusalem'))
        )
      );
  END IF;
END
$$;

-- 2.9 statutory_exports: REG-05 mandatory NOT NULL retention lock + REG-12 ShIshurHagasha submission receipt proof CHECK!
ALTER TABLE ledger.statutory_exports
  ADD COLUMN IF NOT EXISTS submission_receipt_ref  VARCHAR(80),
  ADD COLUMN IF NOT EXISTS submitted_at            TIMESTAMPTZ,
  ADD COLUMN IF NOT EXISTS submission_proof_sha256 BYTEA CHECK (submission_proof_sha256 IS NULL OR octet_length(submission_proof_sha256) = 32),
  ADD COLUMN IF NOT EXISTS retain_until            DATE NOT NULL DEFAULT ((make_date(EXTRACT(YEAR FROM CURRENT_DATE)::int, 12, 31) + INTERVAL '10 years')::date),
  ADD COLUMN IF NOT EXISTS legal_hold              BOOLEAN NOT NULL DEFAULT false;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'ledger.statutory_exports'::regclass AND conname = 'chk_statutory_exports_transmission_proof') THEN
    ALTER TABLE ledger.statutory_exports
      ADD CONSTRAINT chk_statutory_exports_transmission_proof CHECK (
        transmission_status NOT IN ('TRANSMITTED','ACCEPTED')
        OR export_type NOT IN ('FORM_856','PCN874')
        OR (submission_receipt_ref IS NOT NULL AND length(btrim(submission_receipt_ref)) >= 2 AND submitted_at IS NOT NULL)
      );
  END IF;
END
$$;

-- 2.10 checks & document_payments: REG-14 mandatory payee_name (no open checks!) + endorsement_count <= 1 + endorsee identity
ALTER TABLE ledger.checks
  ALTER COLUMN payee_name_specified DROP DEFAULT,
  ADD COLUMN IF NOT EXISTS payee_name    VARCHAR(100),
  ADD COLUMN IF NOT EXISTS endorsee_name VARCHAR(50),
  ADD COLUMN IF NOT EXISTS endorsee_id   CHAR(9);

UPDATE ledger.checks SET payee_name = issuer_name WHERE payee_name IS NULL;

ALTER TABLE ledger.checks
  ALTER COLUMN payee_name SET NOT NULL;

ALTER TABLE ledger.document_payments
  ADD COLUMN IF NOT EXISTS payee_name VARCHAR(100);

ALTER TABLE ledger.checks
  DROP CONSTRAINT IF EXISTS checks_endorsement_count_check;
ALTER TABLE ledger.checks
  ADD CONSTRAINT checks_endorsement_count_check CHECK (endorsement_count BETWEEN 0 AND 1);

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'ledger.checks'::regclass
       AND conname  = 'chk_checks_payee_name_nonempty'
  ) THEN
    ALTER TABLE ledger.checks
      ADD CONSTRAINT chk_checks_payee_name_nonempty CHECK (length(btrim(payee_name)) >= 2);
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'ledger.document_payments'::regclass
       AND conname  = 'chk_doc_payments_payee_name_nonblank'
  ) THEN
    ALTER TABLE ledger.document_payments
      ADD CONSTRAINT chk_doc_payments_payee_name_nonblank CHECK (
        payee_name IS NULL OR length(btrim(payee_name)) >= 2
      );
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'ledger.document_payments'::regclass
       AND conname  = 'chk_doc_payments_live_check_payee'
  ) THEN
    ALTER TABLE ledger.document_payments
      ADD CONSTRAINT chk_doc_payments_live_check_payee CHECK (
        payment_method <> '2'
        OR check_id IS NULL
        OR (payee_name IS NOT NULL AND length(btrim(payee_name)) >= 2)
      );
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'ledger.checks'::regclass
       AND conname  = 'chk_checks_endorsement_identity'
  ) THEN
    ALTER TABLE ledger.checks
      ADD CONSTRAINT chk_checks_endorsement_identity CHECK (
        endorsement_count = 0
        OR (
          endorser_name IS NOT NULL AND length(btrim(endorser_name)) >= 2
          AND endorser_id IS NOT NULL AND ledger.is_valid_il_id(endorser_id::text)
          AND endorsee_name IS NOT NULL AND length(btrim(endorsee_name)) >= 2
          AND endorsee_id IS NOT NULL AND ledger.is_valid_il_id(endorsee_id::text)
        )
      );
  END IF;
END
$$;

-- 2.11 cash_law_deal_ledger: extend deal_party_kind to all 5 kinds
ALTER TABLE ledger.cash_law_deal_ledger
  DROP CONSTRAINT IF EXISTS cash_law_deal_ledger_deal_party_kind_check;
ALTER TABLE ledger.cash_law_deal_ledger
  ADD CONSTRAINT cash_law_deal_ledger_deal_party_kind_check CHECK (deal_party_kind IN (
    'DEALER_ANY','TOURIST','PRIVATE_PERSON','PRIVATE_VEHICLE_SALE','SALARY_LOAN_DONATION'
  ));


-- ============================================================================
-- PART 3: NEW GLOBAL & MULTI-TENANT COMPLIANCE TABLES (FORCE RLS + NO TRUNCATE)
-- ============================================================================

-- 3.1 vendor_customers_seq_counter & vendor_customers_ledger (Vendor Control-Plane ONLY Annex E(h) — REG-06)
CREATE TABLE ledger.vendor_customers_seq_counter (
  id       BOOLEAN PRIMARY KEY DEFAULT true CHECK (id),
  last_seq BIGINT  NOT NULL DEFAULT 0 CHECK (last_seq >= 0)
);
INSERT INTO ledger.vendor_customers_seq_counter (id, last_seq) VALUES (true, 0) ON CONFLICT (id) DO NOTHING;

CREATE TABLE ledger.vendor_customers_ledger (
  id                      UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  customer_seq            BIGINT       NOT NULL UNIQUE CHECK (customer_seq > 0),
  supersedes_customer_seq BIGINT       REFERENCES ledger.vendor_customers_ledger(customer_seq) ON DELETE RESTRICT,
  customer_legal_name     VARCHAR(120) NOT NULL CHECK (length(btrim(customer_legal_name)) >= 2),
  business_address        VARCHAR(200) NOT NULL CHECK (length(btrim(business_address)) >= 5),
  vat_id                  CHAR(9)      NOT NULL CHECK (ledger.is_valid_il_id(vat_id::text)),
  phone                   VARCHAR(30)  NOT NULL CHECK (length(btrim(phone)) >= 7),
  software_edition        VARCHAR(20)  NOT NULL,
  licensed_at             TIMESTAMPTZ  NOT NULL DEFAULT now(),
  status                  TEXT         NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','SUSPENDED','TERMINATED')),
  notes                   TEXT
);

-- 3.1b tenant_permanent_record_counters (Tenant — REG-01 gap-free permanent_record_seq counter!)
CREATE TABLE ledger.tenant_permanent_record_counters (
  tenant_id UUID   PRIMARY KEY REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  last_seq  BIGINT NOT NULL DEFAULT 0 CHECK (last_seq >= 0)
);

-- 3.2 business_bank_accounts (Tenant — REG-02 Instruction 19(c) & REG-23 BOI check-digit)
CREATE TABLE ledger.business_bank_accounts (
  id                  UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id           UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  bank_code           SMALLINT    NOT NULL CHECK (bank_code BETWEEN 1 AND 99),
  branch_no           SMALLINT    NOT NULL CHECK (branch_no BETWEEN 1 AND 999),
  account_no          VARCHAR(15) NOT NULL CHECK (account_no ~ '^[0-9]{1,15}$'),
  iban                VARCHAR(34),
  currency_code       CHAR(3)     NOT NULL DEFAULT 'ILS' REFERENCES ledger.currencies(code) ON DELETE RESTRICT,
  gl_account_id       UUID        NOT NULL,
  is_foreign          BOOLEAN     NOT NULL DEFAULT false,
  is_active           BOOLEAN     NOT NULL DEFAULT true,
  opened_on           DATE        NOT NULL DEFAULT CURRENT_DATE,
  closed_on           DATE,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (is_foreign OR ledger.is_valid_il_bank_account(bank_code, branch_no, account_no)),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, bank_code, branch_no, account_no, currency_code),
  FOREIGN KEY (tenant_id, gl_account_id) REFERENCES ledger.gl_accounts(tenant_id, id) ON DELETE RESTRICT
);

-- 3.2b annual_tax_return_filings (Tenant — REG-04 REAL Section 131 Annual Tax Return Filing Record!)
CREATE TABLE ledger.annual_tax_return_filings (
  id                      UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id               UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  tax_year                SMALLINT    NOT NULL CHECK (tax_year BETWEEN 2000 AND 2100),
  form_type               TEXT        NOT NULL CHECK (form_type IN ('1301','1214')),
  filing_status           TEXT        NOT NULL DEFAULT 'FILED' CHECK (filing_status IN ('DRAFT','FILED')),
  submission_receipt_ref  VARCHAR(80) NOT NULL CHECK (length(btrim(submission_receipt_ref)) >= 3),
  submission_proof_sha256 BYTEA       CHECK (submission_proof_sha256 IS NULL OR octet_length(submission_proof_sha256) = 32),
  approval_token_id       UUID,
  filed_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
  filed_by                UUID        NOT NULL,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, tax_year, form_type),
  FOREIGN KEY (tenant_id, filed_by)          REFERENCES ledger.users(tenant_id, id)           ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approval_token_id) REFERENCES ledger.approval_tokens(tenant_id, id) ON DELETE RESTRICT
);

-- 3.2c worm_verifier_hmac_keys (Guard-only secret for REG-04 LIVE WORM readback HMAC verification!)
CREATE TABLE ledger.worm_verifier_hmac_keys (
  id          SMALLINT    PRIMARY KEY CHECK (id = 1),
  hmac_secret BYTEA       NOT NULL CHECK (octet_length(hmac_secret) = 32),
  rotated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
REVOKE ALL ON ledger.worm_verifier_hmac_keys FROM PUBLIC;

-- 3.3 scanned_document_archives (Tenant — REG-04 Annex F & G Dual Qualified Signature + Posted Doc Link!)
CREATE TABLE ledger.scanned_document_archives (
  id                              UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                       UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  ap_inbox_file_id                UUID        NOT NULL,
  linked_document_id              UUID        NOT NULL,
  tax_year                        SMALLINT    NOT NULL CHECK (tax_year BETWEEN 2000 AND 2100),
  raw_scan_sha256                 BYTEA       NOT NULL CHECK (octet_length(raw_scan_sha256) = 32),
  watermark_text_he               TEXT        NOT NULL DEFAULT 'מסמך סרוק' CHECK (watermark_text_he LIKE '%מסמך סרוק%'),
  watermarked_storage_uri         TEXT        NOT NULL,
  watermarked_sha256              BYTEA       NOT NULL CHECK (octet_length(watermarked_sha256) = 32),
  scanner_user_id                 UUID        NOT NULL,
  scanner_cert_subject_id         VARCHAR(64) NOT NULL CHECK (length(btrim(scanner_cert_subject_id)) >= 1),
  scanner_qualified_sig_ref       TEXT        NOT NULL,
  scanner_sig_evidence_jsonb      JSONB       NOT NULL DEFAULT '{}'::jsonb,
  scanner_signed_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
  reviewer_user_id                UUID,
  reviewer_cert_subject_id        VARCHAR(64) CHECK (reviewer_cert_subject_id IS NULL OR length(btrim(reviewer_cert_subject_id)) >= 1),
  reviewer_qualified_sig_ref      TEXT,
  reviewer_sig_evidence_jsonb     JSONB,
  reviewer_signed_at              TIMESTAMPTZ,
  dual_signed_sha256              BYTEA       CHECK (dual_signed_sha256 IS NULL OR octet_length(dual_signed_sha256) = 32),
  worm_storage_uri                TEXT,
  worm_retain_until               DATE,
  worm_lock_confirmation_jsonb    JSONB,
  tech_migration_hash_verified_at TIMESTAMPTZ,
  status                          TEXT        NOT NULL DEFAULT 'PENDING_SECOND_REVIEW'
    CHECK (status IN ('PENDING_SECOND_REVIEW','VERIFIED_DUAL_SIGNED','REJECTED')),
  CHECK (reviewer_user_id IS NULL OR reviewer_user_id <> scanner_user_id),
  CHECK (reviewer_cert_subject_id IS NULL OR lower(btrim(reviewer_cert_subject_id)) <> lower(btrim(scanner_cert_subject_id))),
  CHECK (status <> 'VERIFIED_DUAL_SIGNED' OR (reviewer_user_id IS NOT NULL AND reviewer_cert_subject_id IS NOT NULL AND reviewer_qualified_sig_ref IS NOT NULL AND reviewer_sig_evidence_jsonb IS NOT NULL AND reviewer_signed_at IS NOT NULL AND worm_storage_uri IS NOT NULL AND worm_retain_until IS NOT NULL AND worm_lock_confirmation_jsonb IS NOT NULL)),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, ap_inbox_file_id),
  FOREIGN KEY (tenant_id, ap_inbox_file_id)   REFERENCES ledger.ap_inbox_files(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, linked_document_id) REFERENCES ledger.documents(tenant_id, id)      ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, scanner_user_id)    REFERENCES ledger.users(tenant_id, id)          ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, reviewer_user_id)   REFERENCES ledger.users(tenant_id, id)          ON DELETE RESTRICT
);

-- 3.4 paper_destruction_authorizations (Tenant — REG-04 Annex F Preconditions: REAL s.131 Annual Return + Same-Year 856!)
CREATE TABLE ledger.paper_destruction_authorizations (
  id                                   UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                            UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  scanned_archive_id                   UUID        NOT NULL,
  tax_year                             SMALLINT    NOT NULL CHECK (tax_year BETWEEN 2000 AND 2100),
  annual_return_filing_id              UUID        NOT NULL,
  form_856_export_id                   UUID        NOT NULL,
  no_tax_offense_4y_attested           BOOLEAN     NOT NULL CHECK (no_tax_offense_4y_attested = true),
  no_pending_books_disqual_attested    BOOLEAN     NOT NULL CHECK (no_pending_books_disqual_attested = true),
  approval_token_id                    UUID        NOT NULL,
  approved_by                          UUID        NOT NULL,
  authorized_at                        TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, scanned_archive_id),
  FOREIGN KEY (tenant_id, scanned_archive_id)      REFERENCES ledger.scanned_document_archives(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, annual_return_filing_id) REFERENCES ledger.annual_tax_return_filings(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, form_856_export_id)      REFERENCES ledger.statutory_exports(tenant_id, id)         ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approval_token_id)       REFERENCES ledger.approval_tokens(tenant_id, id)           ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approved_by)             REFERENCES ledger.users(tenant_id, id)                     ON DELETE RESTRICT
);

-- 3.4b scanned_archive_fidelity_checks (Tenant — REG-04 Annex G Append-Only Technology-Migration Hash Re-Verification Log!)
CREATE TABLE ledger.scanned_archive_fidelity_checks (
  id                       UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  scanned_archive_id       UUID         NOT NULL,
  provider                 TEXT         NOT NULL CHECK (provider IN ('AWS_S3_IL_CENTRAL_1','GCP_GCS_ME_WEST1','AZURE_IMMUTABLE_ISRAELCENTRAL')),
  provider_region_il       TEXT         NOT NULL CHECK (
    (provider = 'AWS_S3_IL_CENTRAL_1' AND provider_region_il = 'il-central-1')
    OR (provider = 'GCP_GCS_ME_WEST1' AND provider_region_il = 'me-west1')
    OR (provider = 'AZURE_IMMUTABLE_ISRAELCENTRAL' AND provider_region_il = 'israelcentral')
  ),
  migrated_worm_uri        TEXT         NOT NULL CHECK (migrated_worm_uri ~* '^(s3|gs|https)://\S+$'),
  migrated_version_id      TEXT         NOT NULL CHECK (length(btrim(migrated_version_id)) >= 4),
  recomputed_sha256        BYTEA        NOT NULL CHECK (octet_length(recomputed_sha256) = 32),
  migration_reason         VARCHAR(120) NOT NULL CHECK (length(btrim(migration_reason)) >= 3),
  verification_proof_jsonb JSONB        NOT NULL DEFAULT '{}'::jsonb,
  verified_by              UUID         NOT NULL,
  verified_at              TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, scanned_archive_id) REFERENCES ledger.scanned_document_archives(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, verified_by)        REFERENCES ledger.users(tenant_id, id)                     ON DELETE RESTRICT
);

-- 3.5 tenant_residency_and_retention (Tenant — REG-05 Israel Data Residency & Language; hosting_statement_he auto-derived!)
CREATE TABLE ledger.tenant_residency_and_retention (
  tenant_id                   UUID        PRIMARY KEY REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  db_region                   TEXT        NOT NULL DEFAULT 'il-central-1',
  object_storage_region       TEXT        NOT NULL DEFAULT 'il-central-1',
  offsite_backup_region       TEXT        NOT NULL DEFAULT 'me-west1',
  ita_130a2_residency_ref     TEXT,
  ita_130a2_evidence_sha256   TEXT        CHECK (ita_130a2_evidence_sha256 IS NULL OR ita_130a2_evidence_sha256 ~ '^[0-9a-fA-F]{64}$'),
  residency_approval_token_id UUID,
  primary_language            CHAR(2)     NOT NULL DEFAULT 'he' CHECK (primary_language IN ('he','ar','en')),
  ita_130a2_language_ref      TEXT,
  accounting_retention_years  SMALLINT    NOT NULL DEFAULT 10 CHECK (accounting_retention_years >= 7),
  statistical_retention_years SMALLINT    NOT NULL DEFAULT 3  CHECK (statistical_retention_years >= 3),
  hosting_statement_he        TEXT        NOT NULL DEFAULT '',
  updated_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (
    (db_region IN ('il-central-1','me-west1','israelcentral','IL_ONPREM')
     AND object_storage_region IN ('il-central-1','me-west1','israelcentral','IL_ONPREM')
     AND offsite_backup_region IN ('il-central-1','me-west1','israelcentral','IL_ONPREM'))
    OR (ita_130a2_residency_ref IS NOT NULL AND ita_130a2_evidence_sha256 IS NOT NULL AND residency_approval_token_id IS NOT NULL)
  ),
  CHECK (offsite_backup_region <> db_region),
  CHECK (primary_language IN ('he','ar') OR (ita_130a2_language_ref IS NOT NULL AND ita_130a2_evidence_sha256 IS NOT NULL)),
  FOREIGN KEY (tenant_id, residency_approval_token_id) REFERENCES ledger.approval_tokens(tenant_id, id) ON DELETE RESTRICT
);

-- 3.6 quarterly_backup_verifications (Tenant — REG-05 Instruction 25(v)(2); il_erp_backup_verifier ONLY!)
CREATE TABLE ledger.quarterly_backup_verifications (
  id                        UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                 UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  tax_year                  SMALLINT    NOT NULL CHECK (tax_year BETWEEN 2020 AND 2100),
  quarter                   SMALLINT    NOT NULL CHECK (quarter BETWEEN 1 AND 4),
  backup_date               DATE        NOT NULL,
  primary_region_il         TEXT        NOT NULL CHECK (primary_region_il IN ('il-central-1','me-west1','israelcentral','IL_ONPREM')),
  offsite_region_il         TEXT        NOT NULL CHECK (offsite_region_il IN ('il-central-1','me-west1','israelcentral','IL_ONPREM')),
  snapshot_uri              TEXT        NOT NULL,
  snapshot_sha256           BYTEA       NOT NULL CHECK (octet_length(snapshot_sha256) = 32),
  restore_verified_at       TIMESTAMPTZ,
  restored_report_verified  BOOLEAN     NOT NULL DEFAULT false,
  restored_report_sha256    BYTEA       CHECK (restored_report_sha256 IS NULL OR octet_length(restored_report_sha256) = 32),
  restored_row_counts_jsonb JSONB       NOT NULL DEFAULT '{}'::jsonb,
  audit_chain_head_hash     TEXT,
  worm_immutability_level   TEXT        NOT NULL DEFAULT 'CLOUD_OBJECT_LOCK_COMPLIANCE'
    CHECK (worm_immutability_level IN ('CLOUD_OBJECT_LOCK_COMPLIANCE','OS_IMMUTABLE_FS','FS_READONLY_MODE_ONLY')),
  worm_object_version_id    TEXT,
  status                    TEXT        NOT NULL DEFAULT 'CREATED' CHECK (status IN ('CREATED','RESTORE_VERIFIED','FAILED')),
  recorded_by               UUID        NOT NULL,
  created_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (EXTRACT(DAY FROM backup_date)::int BETWEEN 1 AND 7),
  CHECK (EXTRACT(MONTH FROM backup_date)::int = (quarter - 1) * 3 + 1 AND EXTRACT(YEAR FROM backup_date)::int = tax_year),
  CHECK (offsite_region_il <> primary_region_il),
  CHECK (status <> 'RESTORE_VERIFIED' OR (restore_verified_at IS NOT NULL AND restored_report_verified = true AND restored_report_sha256 IS NOT NULL AND audit_chain_head_hash IS NOT NULL)),
  CHECK (status <> 'RESTORE_VERIFIED' OR worm_immutability_level <> 'CLOUD_OBJECT_LOCK_COMPLIANCE' OR length(btrim(COALESCE(worm_object_version_id, ''))) >= 1),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, tax_year, quarter),
  FOREIGN KEY (tenant_id, recorded_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);

-- 3.7 open_format_transmissions & files (Tenant — REG-08 Aligned 100% with Spec #13/#14!)
CREATE TABLE ledger.open_format_transmissions (
  id                     UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id              UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  statutory_export_id    UUID        NOT NULL,
  environment            TEXT        NOT NULL CHECK (environment IN ('SANDBOX','PRODUCTION')),
  unique_id              TEXT        NOT NULL,
  case_number            BIGINT      NOT NULL CHECK (case_number > 0),
  start_period           DATE        NOT NULL,
  end_period             DATE        NOT NULL CHECK (end_period >= start_period),
  representor_company_id BIGINT,
  approval_token_id      UUID,
  overall_status         TEXT        NOT NULL DEFAULT 'INITIATED'
    CHECK (overall_status IN (
      'INITIATED','LINKS_ISSUED','UPLOADING','UPLOADED','PROCESSING',
      'APPROVED','PARTIAL_REJECTED','REJECTED','NOT_FOUND','NO_DEMAND','FAILED'
    )),
  ita_response_jsonb     JSONB       NOT NULL DEFAULT '{}'::jsonb,
  initiated_by           UUID        NOT NULL,
  initiated_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
  completed_at           TIMESTAMPTZ,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, unique_id),
  FOREIGN KEY (tenant_id, statutory_export_id) REFERENCES ledger.statutory_exports(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approval_token_id)   REFERENCES ledger.approval_tokens(tenant_id, id)   ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, initiated_by)        REFERENCES ledger.users(tenant_id, id)             ON DELETE RESTRICT
);

-- At most ONE active in-flight transmission per (tenant, env, case, period)!
CREATE UNIQUE INDEX uq_open_format_active_tx
  ON ledger.open_format_transmissions (tenant_id, environment, case_number, start_period, end_period)
  WHERE overall_status IN ('INITIATED','LINKS_ISSUED','UPLOADING','UPLOADED','PROCESSING');

CREATE TABLE ledger.open_format_transmission_files (
  id                       UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  transmission_id          UUID        NOT NULL,
  file_kind                TEXT        NOT NULL CHECK (file_kind IN ('INI','BKM')),
  file_name                TEXT        NOT NULL,
  file_unique_id           TEXT        NOT NULL,
  max_allowed_bytes        BIGINT      NOT NULL CHECK (max_allowed_bytes > 0),
  actual_bytes             BIGINT      NOT NULL CHECK (actual_bytes > 0 AND actual_bytes <= max_allowed_bytes),
  file_sha256              BYTEA       NOT NULL CHECK (octet_length(file_sha256) = 32),
  resumable_upload_uri_enc BYTEA,
  chunk_size_bytes         BIGINT      NOT NULL DEFAULT 33554432
    CHECK (chunk_size_bytes > 0 AND chunk_size_bytes <= 134217728 AND (chunk_size_bytes % 262144 = 0 OR chunk_size_bytes = actual_bytes)),
  chunks_uploaded          INTEGER     NOT NULL DEFAULT 0 CHECK (chunks_uploaded >= 0),
  total_chunks             INTEGER     NOT NULL DEFAULT 1 CHECK (total_chunks >= 1),
  file_status              TEXT        NOT NULL DEFAULT 'PENDING_LINK'
    CHECK (file_status IN (
      'PENDING_LINK','LINK_ISSUED','UPLOADING','UPLOADED','PROCESSING',
      'APPROVED','REJECTED','NOT_FOUND','FAILED'
    )),
  ita_description          TEXT,
  ita_error_code           TEXT,
  last_polled_at           TIMESTAMPTZ,
  status_history           JSONB       NOT NULL DEFAULT '[]'::jsonb,
  CHECK (chunks_uploaded <= total_chunks),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, transmission_id, file_kind),
  FOREIGN KEY (tenant_id, transmission_id) REFERENCES ledger.open_format_transmissions(tenant_id, id) ON DELETE RESTRICT
);

-- 3.8 shaam_outage_invoice_log (Tenant — REG-09 Sec 40b post-recovery transmission queue)
CREATE TABLE ledger.shaam_outage_invoice_log (
  id                      UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id               UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  outage_declaration_id   UUID        NOT NULL,
  document_id             UUID        NOT NULL,
  doc_no                  VARCHAR(20) NOT NULL,
  issued_during_outage_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  payload_snapshot        JSONB       NOT NULL,
  transmission_status     TEXT        NOT NULL DEFAULT 'QUEUED_FOR_RECOVERY'
    CHECK (transmission_status IN ('QUEUED_FOR_RECOVERY','TRANSMITTED','ACKNOWLEDGED','FAILED_RETRY','REFUSED_NEEDS_DECISION')),
  retry_count             INTEGER     NOT NULL DEFAULT 0 CHECK (retry_count >= 0),
  last_error_msg          TEXT,
  transmitted_at          TIMESTAMPTZ,
  shaam_ack_ref           TEXT,
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, document_id),
  FOREIGN KEY (tenant_id, outage_declaration_id) REFERENCES ledger.shaam_outage_declarations(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, document_id)           REFERENCES ledger.documents(tenant_id, id) ON DELETE RESTRICT
);

-- 3.9 cash_law_tourist_evidences (Tenant — REG-14 Tourist exception audit proof)
CREATE TABLE ledger.cash_law_tourist_evidences (
  id                   UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id            UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  document_id          UUID         NOT NULL,
  customer_id          UUID         NOT NULL,
  passport_no_snapshot VARCHAR(30)  NOT NULL CHECK (length(btrim(passport_no_snapshot)) >= 4),
  entry_evidence_ref   VARCHAR(120) NOT NULL,
  cash_amount_agorot   BIGINT       NOT NULL CHECK (cash_amount_agorot > 0),
  recorded_at          TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, document_id),
  FOREIGN KEY (tenant_id, document_id) REFERENCES ledger.documents(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, customer_id) REFERENCES ledger.customers(tenant_id, id) ON DELETE RESTRICT
);

-- 3.9b dlp_alert_policies (Tenant — REG-21 Policy-Controlled Per-Query, Rolling-24h, % Table & Auto-Block DLP — Aligned 1:1 with Spec #37!)
CREATE TABLE ledger.dlp_alert_policies (
  id                   UUID          PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id            UUID          NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  resource_component   VARCHAR(120)  NOT NULL,
  dataset_kind         VARCHAR(40)   NOT NULL DEFAULT 'PII_GENERAL'
    CHECK (dataset_kind IN ('CUSTOMERS','SUPPLIERS','PAYROLL','EMPLOYEES','BANK_FEEDS','DOCUMENTS','CHECKS','CONTACTS','AUDIT_LOG','PII_GENERAL','OTHER')),
  max_rows_per_query   INTEGER       NOT NULL DEFAULT 500   CHECK (max_rows_per_query > 0),
  max_rows_rolling_24h INTEGER       NOT NULL DEFAULT 2000  CHECK (max_rows_rolling_24h >= max_rows_per_query),
  max_pct_of_table_24h NUMERIC(5,2)  NOT NULL DEFAULT 20.00 CHECK (max_pct_of_table_24h > 0 AND max_pct_of_table_24h <= 100.00),
  auto_block_on_breach BOOLEAN       NOT NULL DEFAULT false,
  alert_channel        VARCHAR(30)   NOT NULL DEFAULT 'SECURITY_EVENTS'
    CHECK (alert_channel IN ('SECURITY_EVENTS','SECURITY_OFFICER_EMAIL','EMAIL_DPO','SIEM_WEBHOOK','WEBHOOK','SIEM','ALL')),
  is_active            BOOLEAN       NOT NULL DEFAULT true,
  updated_at           TIMESTAMPTZ   NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, resource_component)
);

-- 3.9c _guard_internal_keys (Tenant — REG-01 & REG-21 Guard-Only Per-Tenant KMS/Random HMAC Keys; ZERO runtime role access!)
CREATE TABLE ledger._guard_internal_keys (
  tenant_id   UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  key_purpose TEXT        NOT NULL CHECK (key_purpose IN ('SECURITY_AUDIT_HMAC','ORIGINAL_CLAIM_CAPABILITY')),
  key_bytes   BYTEA       NOT NULL CHECK (octet_length(key_bytes) = 32),
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, key_purpose)
);

-- 3.10 security_audit_log (Tenant — REG-21 Gate 1 Reg 10 & 17 24-Month HMAC Tamper-Evident 6-Field Access Log!)
CREATE TABLE ledger.security_audit_log (
  id                 UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id          UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  chain_seq          BIGINT      NOT NULL CHECK (chain_seq > 0),
  -- All 6 Regulation 10 mandatory fields (authoritative non-null actor_id + DB-derived actor_label!):
  actor_id           UUID        NOT NULL,
  actor_label        VARCHAR(80) NOT NULL,
  occurred_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  resource_component VARCHAR(120) NOT NULL,
  access_kind        TEXT        NOT NULL CHECK (access_kind IN ('READ','EXPORT','CREATE','UPDATE','DELETE','LOGIN')),
  row_count          INTEGER     NOT NULL DEFAULT 0 CHECK (row_count >= 0),
  record_ids         TEXT[]      NOT NULL DEFAULT '{}'::text[],
  outcome            TEXT        NOT NULL CHECK (outcome IN ('ALLOW','DENY')),
  -- Tamper-evidence (HMAC-SHA256), exact 24 calendar-month retention & policy-controlled DLP flag:
  client_ip          INET,
  dlp_anomaly_flag   BOOLEAN     NOT NULL DEFAULT false,
  retain_until       DATE        NOT NULL DEFAULT (((now() AT TIME ZONE 'UTC')::date + INTERVAL '24 months')::date),
  prev_hash          BYTEA       NOT NULL CHECK (octet_length(prev_hash) = 32),
  row_hash           BYTEA       NOT NULL CHECK (octet_length(row_hash) = 32),
  CHECK (row_count >= cardinality(record_ids)),
  CHECK (retain_until >= ((occurred_at AT TIME ZONE 'UTC')::date + INTERVAL '24 months')::date),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, chain_seq),
  FOREIGN KEY (tenant_id, actor_id) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);

CREATE INDEX idx_sec_audit_tenant_time ON ledger.security_audit_log (tenant_id, occurred_at DESC);
CREATE INDEX idx_sec_audit_dlp         ON ledger.security_audit_log (tenant_id, occurred_at DESC) WHERE dlp_anomaly_flag = true;

-- 3.10b security_audit_head_anchors (Tenant — REG-21 External WORM Signed Head Anchor detecting tail truncation & rewrite!)
CREATE TABLE ledger.security_audit_head_anchors (
  id                  UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id           UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  anchor_seq          BIGINT      NOT NULL CHECK (anchor_seq > 0),
  expected_total_rows BIGINT      NOT NULL CHECK (expected_total_rows >= 0),
  expected_head_hash  BYTEA       NOT NULL CHECK (octet_length(expected_head_hash) = 32),
  anchor_hmac         BYTEA       NOT NULL CHECK (octet_length(anchor_hmac) = 32),
  external_worm_ref   TEXT        NOT NULL CHECK (length(btrim(external_worm_ref)) >= 3),
  anchored_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, anchor_seq)
);

-- 3.11 psp_card_tokens (Tenant — REG-23 PCI-DSS SAQ-A Zero-PAN Token Vault — Aligned with Ring 3 Spec!)
CREATE TABLE ledger.psp_card_tokens (
  id                UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id         UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  customer_id       UUID        NOT NULL,
  psp_provider_code TEXT        NOT NULL CHECK (psp_provider_code IN ('TRANZILA','PELECARD','MESHULAM','PAYME','HYP_CREDITGUARD','STRIPE')),
  psp_card_token    TEXT        NOT NULL CHECK (NOT ledger.contains_card_pan(psp_card_token)),
  card_last4        CHAR(4)     NOT NULL CHECK (card_last4 ~ '^[0-9]{4}$'),
  card_brand        VARCHAR(20) NOT NULL CHECK (card_brand IN ('VISA','MASTERCARD','AMEX','DINERS','ISRACARD','DISCOVER','JCB','UNIONPAY')),
  expiry_month      SMALLINT    NOT NULL CHECK (expiry_month BETWEEN 1 AND 12),
  expiry_year       SMALLINT    NOT NULL CHECK (expiry_year BETWEEN 2024 AND 2099),
  is_active         BOOLEAN     NOT NULL DEFAULT true,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, psp_provider_code, psp_card_token),
  FOREIGN KEY (tenant_id, customer_id) REFERENCES ledger.customers(tenant_id, id) ON DELETE RESTRICT
);

-- 3.12 qualified_ca_spki_pins (Global Guard-Owned Registry — REG-03/04 Israeli MoJ Registered Qualified CA SPKI SHA-256 Pins)
CREATE TABLE ledger.qualified_ca_spki_pins (
  spki_sha256_hex      CHAR(64)    PRIMARY KEY CHECK (spki_sha256_hex ~ '^[0-9a-f]{64}$'),
  ca_authority_name    TEXT        NOT NULL CHECK (length(btrim(ca_authority_name)) >= 3),
  qualified_policy_oid TEXT        NOT NULL CHECK (qualified_policy_oid ~ '^[0-9]+(\.[0-9]+)+$'),
  environment_scope    TEXT        NOT NULL DEFAULT 'PRODUCTION' CHECK (environment_scope IN ('PRODUCTION','TEST_ONLY')),
  is_active            BOOLEAN     NOT NULL DEFAULT true,
  registered_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 3.13 _session_auth_contexts (Tenant — REG-21 Guard-Only Verified Session Actor Binding; ZERO runtime role access!)
CREATE TABLE ledger._session_auth_contexts (
  backend_pid   INTEGER     NOT NULL,
  tx_id         XID8        NOT NULL,
  tenant_id     UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  actor_user_id UUID        NOT NULL,
  api_key_id    UUID        NOT NULL,
  bound_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (backend_pid, tx_id),
  FOREIGN KEY (tenant_id, actor_user_id) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, api_key_id)    REFERENCES ledger.api_keys(tenant_id, id) ON DELETE RESTRICT
);

-- 3.14 dlp_alert_outbox (Tenant — REG-21 Atomic DLP Alert Outbox using dlp_alert_policies.alert_channel)
CREATE TABLE ledger.dlp_alert_outbox (
  id                 UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id          UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  audit_log_id       UUID         NOT NULL,
  actor_id           UUID         NOT NULL,
  resource_component VARCHAR(120) NOT NULL,
  alert_channel      VARCHAR(30)  NOT NULL
    CHECK (alert_channel IN ('SECURITY_EVENTS','SECURITY_OFFICER_EMAIL','EMAIL_DPO','SIEM_WEBHOOK','WEBHOOK','SIEM','ALL')),
  row_count          INTEGER      NOT NULL CHECK (row_count >= 0),
  payload_jsonb      JSONB        NOT NULL DEFAULT '{}'::jsonb,
  delivery_status    TEXT         NOT NULL DEFAULT 'PENDING' CHECK (delivery_status IN ('PENDING','DISPATCHED','FAILED')),
  created_at         TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, audit_log_id) REFERENCES ledger.security_audit_log(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, actor_id)     REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);

-- 3.15 security_incidents (Tenant — REG-21 Automatic Security Incident Creation on DLP Breach, aligned with Spec #36)
CREATE TABLE ledger.security_incidents (
  id                 UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id          UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  incident_kind      TEXT         NOT NULL CHECK (incident_kind IN ('DLP_ANOMALY_BREACH','UNAUTHORIZED_ACCESS','DATA_EXFILTRATION','CREDENTIAL_ABUSE')),
  severity           TEXT         NOT NULL DEFAULT 'HIGH' CHECK (severity IN ('LOW','MEDIUM','HIGH','CRITICAL')),
  status             TEXT         NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN','INVESTIGATING','CONTAINED','RESOLVED')),
  audit_log_id       UUID,
  actor_id           UUID,
  resource_component VARCHAR(120),
  summary            TEXT         NOT NULL CHECK (length(btrim(summary)) >= 5),
  opened_at          TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, audit_log_id) REFERENCES ledger.security_audit_log(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, actor_id)     REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);

-- Enable + FORCE RLS & BEFORE TRUNCATE on ALL new multi-tenant tables
DO $$
DECLARE
  v_tbl TEXT;
BEGIN
  FOREACH v_tbl IN ARRAY ARRAY[
    'tenant_permanent_record_counters','business_bank_accounts',
    'annual_tax_return_filings','scanned_document_archives','paper_destruction_authorizations','scanned_archive_fidelity_checks',
    'tenant_residency_and_retention','quarterly_backup_verifications',
    'open_format_transmissions','open_format_transmission_files',
    'shaam_outage_invoice_log','cash_law_tourist_evidences',
    'dlp_alert_policies','_guard_internal_keys','_session_auth_contexts',
    'security_audit_log','security_audit_head_anchors','dlp_alert_outbox','security_incidents','psp_card_tokens'
  ] LOOP
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ROW LEVEL SECURITY;', v_tbl);
    EXECUTE format('ALTER TABLE ledger.%I FORCE  ROW LEVEL SECURITY;', v_tbl);
    EXECUTE format(
      'CREATE POLICY p_tenant_iso ON ledger.%I FOR ALL
         USING      (tenant_id = ledger.current_tenant_id())
         WITH CHECK (tenant_id = ledger.current_tenant_id());',
      v_tbl
    );
    EXECUTE format(
      'CREATE TRIGGER trg_%I_no_truncate BEFORE TRUNCATE ON ledger.%I
         FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate();',
      v_tbl, v_tbl
    );
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ALWAYS TRIGGER trg_%I_no_truncate;', v_tbl, v_tbl);
  END LOOP;
END
$$;

-- Global append-only table truncate protection
CREATE TRIGGER trg_vendor_customers_ledger_no_truncate
  BEFORE TRUNCATE ON ledger.vendor_customers_ledger
  FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate();
ALTER TABLE ledger.vendor_customers_ledger ENABLE ALWAYS TRIGGER trg_vendor_customers_ledger_no_truncate;

CREATE TRIGGER trg_vendor_customers_seq_no_truncate
  BEFORE TRUNCATE ON ledger.vendor_customers_seq_counter
  FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_block_truncate();
ALTER TABLE ledger.vendor_customers_seq_counter ENABLE ALWAYS TRIGGER trg_vendor_customers_seq_no_truncate;

RESET ROLE;

-- Transfer guard-only tables ownership exclusively to il_erp_guard & revoke ALL access from EVERY other role!
ALTER TABLE ledger._guard_internal_keys OWNER TO il_erp_guard;
REVOKE ALL ON ledger._guard_internal_keys
  FROM PUBLIC, il_erp_owner, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue,
       il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker,
       il_erp_backup_verifier, il_erp_vendor_admin, il_erp_sig_verifier, il_erp_security_officer;
GRANT SELECT, INSERT ON ledger._guard_internal_keys TO il_erp_guard;

ALTER TABLE ledger._session_auth_contexts OWNER TO il_erp_guard;
REVOKE ALL ON ledger._session_auth_contexts
  FROM PUBLIC, il_erp_owner, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue,
       il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker,
       il_erp_backup_verifier, il_erp_vendor_admin, il_erp_sig_verifier, il_erp_security_officer;
GRANT SELECT, INSERT, UPDATE, DELETE ON ledger._session_auth_contexts TO il_erp_guard;

ALTER TABLE ledger.qualified_ca_spki_pins OWNER TO il_erp_guard;
REVOKE ALL ON ledger.qualified_ca_spki_pins
  FROM PUBLIC, il_erp_owner, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue,
       il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker,
       il_erp_backup_verifier, il_erp_vendor_admin, il_erp_sig_verifier, il_erp_security_officer;
GRANT SELECT ON ledger.qualified_ca_spki_pins
  TO il_erp_tier1_ro, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_sig_verifier, il_erp_vendor_admin, il_erp_security_officer, il_erp_guard;
GRANT INSERT, UPDATE ON ledger.qualified_ca_spki_pins TO il_erp_guard;


-- ============================================================================
-- PART 4: HARDENED TRIGGERS & GUARD FUNCTIONS (il_erp_guard SECURITY DEFINER)
-- ============================================================================

-- 4.1 PCI-DSS SAQ-A Zero-PAN Guard Trigger (REG-23): generically scans EVERY text/varchar field via to_jsonb(NEW)!
CREATE OR REPLACE FUNCTION ledger.tg_zero_pan_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_kv RECORD;
BEGIN
  FOR v_kv IN
    SELECT key, value
      FROM jsonb_each_text(to_jsonb(NEW))
     WHERE value IS NOT NULL
       AND length(value) >= 13
  LOOP
    -- Skip structural UUID/timestamp/statutory-reference columns that cannot carry card PANs
    IF v_kv.key IN (
      'id','tenant_id','created_by','finalized_by','updated_at','created_at',
      'issue_timestamp','dispatch_timestamp','original_issued_at','recipient_signed_at',
      'pending_deadline_at','supplier_allocation_number_full','shaam_allocation_number_full',
      'allocation_number_full','customs_declaration_no','imported_source_hash'
    ) OR v_kv.key LIKE '%_id' OR v_kv.key LIKE '%_at' OR v_kv.key LIKE '%_sha256' THEN
      CONTINUE;
    END IF;

    IF ledger.contains_card_pan(v_kv.value) THEN
      RAISE EXCEPTION 'PCI_ZERO_PAN_VIOLATION: Raw credit card PAN detected in %.% (SAQ-A strictly forbids PAN storage)',
        TG_TABLE_NAME, v_kv.key
        USING ERRCODE = '23514';
    END IF;
  END LOOP;
  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_zero_pan_guard() OWNER TO il_erp_guard;

-- 4.2 Endorsed Check >10,000 ILS Guard (REG-14)
CREATE OR REPLACE FUNCTION ledger.tg_checks_endorsement_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_limit BIGINT;
BEGIN
  IF NEW.endorsement_count > 1 THEN
    RAISE EXCEPTION 'CASH_LAW_ENDORSEMENT_COUNT: Check cannot be endorsed more than once (got %)', NEW.endorsement_count
      USING ERRCODE = '23514';
  END IF;

  IF NEW.endorsement_count = 1 THEN
    SELECT COALESCE(MAX(endorsement_limit_agorot), 1000000) INTO v_limit
      FROM ledger.cash_law_thresholds
     WHERE deal_party_kind = 'DEALER_ANY'
       AND CURRENT_DATE >= effective_from
       AND (effective_to IS NULL OR CURRENT_DATE <= effective_to);

    IF NEW.base_agorot > v_limit THEN
      IF NEW.endorser_name IS NULL OR NEW.endorser_id IS NULL
         OR NEW.endorsee_name IS NULL OR NEW.endorsee_id IS NULL THEN
        RAISE EXCEPTION 'CASH_LAW_ENDORSEMENT_OVER_10K: Check above % agorot requires endorser & endorsee full name and valid ID',
          v_limit
          USING ERRCODE = '23514';
      END IF;
    END IF;
  END IF;

  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_checks_endorsement_guard() OWNER TO il_erp_guard;

-- 4.3 Append-Only Guards for security_audit_log, vendor_customers_ledger, paper_destruction_authorizations
CREATE OR REPLACE FUNCTION ledger.tg_security_audit_log_immutable()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF current_user <> 'il_erp_guard' THEN
      RAISE EXCEPTION 'security_audit_log may only be appended via ledger.log_security_access()'
        USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'REG21_AUDIT_LOG_IMMUTABLE: security_audit_log is strictly append-only (24-month Reg 10/17 protection)'
    USING ERRCODE = '42501';
END;
$$;
ALTER FUNCTION ledger.tg_security_audit_log_immutable() OWNER TO il_erp_guard;

CREATE OR REPLACE FUNCTION ledger.tg_vendor_customers_append_only()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'REG06_VENDOR_LEDGER_IMMUTABLE: vendor_customers_ledger entries cannot be deleted (Annex E(h))'
      USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'UPDATE' THEN
    RAISE EXCEPTION 'REG06_VENDOR_LEDGER_IMMUTABLE: vendor_customers_ledger is strictly append-only; insert a superseding row via record_vendor_customer_entry()'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_vendor_customers_append_only() OWNER TO il_erp_guard;

CREATE OR REPLACE FUNCTION ledger.tg_paper_destruction_append_only()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'TRUNCATE' THEN
    RAISE EXCEPTION 'REG04_PAPER_DESTRUCTION_IMMUTABLE: paper_destruction_authorizations cannot be truncated'
      USING ERRCODE = '42501';
  END IF;
  RAISE EXCEPTION 'REG04_PAPER_DESTRUCTION_IMMUTABLE: paper_destruction_authorizations is strictly append-only (Annex F destruction proof cannot be updated or deleted)'
    USING ERRCODE = '42501';
END;
$$;
ALTER FUNCTION ledger.tg_paper_destruction_append_only() OWNER TO il_erp_guard;

CREATE OR REPLACE FUNCTION ledger.tg_security_audit_head_anchors_immutable()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF current_user <> 'il_erp_guard' THEN
      RAISE EXCEPTION 'REG21_HEAD_ANCHOR_GUARDED: security_audit_head_anchors may only be appended via ledger.record_security_audit_head_anchor()'
        USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'REG21_HEAD_ANCHOR_IMMUTABLE: security_audit_head_anchors is strictly append-only WORM'
    USING ERRCODE = '42501';
END;
$$;
ALTER FUNCTION ledger.tg_security_audit_head_anchors_immutable() OWNER TO il_erp_guard;

-- Helper (SECURITY DEFINER): RLS-safe deployment distinct VAT count for REG-06 (returns ONLY INTEGER, zero row leakage!)
CREATE OR REPLACE FUNCTION ledger.get_distinct_deployment_vat_count()
RETURNS INTEGER
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
  SELECT COUNT(DISTINCT vat_id)::integer FROM ledger.tenants;
$$;
ALTER FUNCTION ledger.get_distinct_deployment_vat_count() OWNER TO il_erp_guard;

-- Helper (SECURITY DEFINER): REG-06 verified self-use eligibility (requires developer_vat_id = sole tenant's vat_id!)
CREATE OR REPLACE FUNCTION ledger.is_deployment_strict_self_use()
RETURNS BOOLEAN
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_mode           TEXT;
  v_dev_vat        CHAR(9);
  v_total_tenants  INTEGER;
  v_distinct_vats  INTEGER;
  v_non_dev_count  INTEGER;
BEGIN
  SELECT registration_mode, developer_vat_id
    INTO v_mode, v_dev_vat
    FROM ledger.software_release_metadata
   WHERE id = true;

  IF v_mode IS DISTINCT FROM 'SELF_USE_EXEMPT' OR v_dev_vat IS NULL THEN
    RETURN false;
  END IF;

  SELECT COUNT(*)::int,
         COUNT(DISTINCT vat_id)::int,
         COUNT(*) FILTER (WHERE vat_id IS DISTINCT FROM v_dev_vat)::int
    INTO v_total_tenants, v_distinct_vats, v_non_dev_count
    FROM ledger.tenants;

  RETURN (v_total_tenants >= 1 AND v_distinct_vats = 1 AND v_non_dev_count = 0);
END;
$$;
ALTER FUNCTION ledger.is_deployment_strict_self_use() OWNER TO il_erp_guard;

-- Helper (SECURITY DEFINER): REG-06 count tenants whose vat_id <> developer_vat_id (zero row leakage!)
CREATE OR REPLACE FUNCTION ledger._count_non_developer_tenants(p_developer_vat_id CHAR(9))
RETURNS INTEGER
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
  SELECT COUNT(*)::integer FROM ledger.tenants WHERE vat_id IS DISTINCT FROM p_developer_vat_id;
$$;
ALTER FUNCTION ledger._count_non_developer_tenants(CHAR(9)) OWNER TO il_erp_guard;

-- Helper (SECURITY DEFINER): read tenant accounting retention years for SECURITY INVOKER retention trigger
CREATE OR REPLACE FUNCTION ledger._get_tenant_retention_years(p_tenant_id UUID)
RETURNS SMALLINT
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
  SELECT GREATEST(7, COALESCE((
    SELECT accounting_retention_years
      FROM ledger.tenant_residency_and_retention
     WHERE tenant_id = p_tenant_id
  ), 10))::smallint;
$$;
ALTER FUNCTION ledger._get_tenant_retention_years(UUID) OWNER TO il_erp_guard;

-- Helper (SECURITY DEFINER): read statutory_exports.export_type for SECURITY INVOKER open-format tx guard
CREATE OR REPLACE FUNCTION ledger._get_statutory_export_type(p_tenant_id UUID, p_export_id UUID)
RETURNS TEXT
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
  SELECT export_type
    FROM ledger.statutory_exports
   WHERE tenant_id = p_tenant_id AND id = p_export_id;
$$;
ALTER FUNCTION ledger._get_statutory_export_type(UUID, UUID) OWNER TO il_erp_guard;

-- Guard-only immutable trigger for _guard_internal_keys (once minted, keys cannot be overwritten or deleted!)
CREATE OR REPLACE FUNCTION ledger.tg_guard_internal_keys_immutable()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF current_user <> 'il_erp_guard' THEN
      RAISE EXCEPTION 'GUARD_INTERNAL_KEYS_FORBIDDEN: _guard_internal_keys may only be provisioned by il_erp_guard'
        USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'GUARD_INTERNAL_KEYS_IMMUTABLE: Guard internal cryptographic keys cannot be updated or deleted (% forbidden)', TG_OP
    USING ERRCODE = '42501';
END;
$$;
ALTER FUNCTION ledger.tg_guard_internal_keys_immutable() OWNER TO il_erp_guard;

-- Helper (SECURITY DEFINER, il_erp_guard ONLY): lazily mint & return CSPRNG 32-byte per-tenant key from _guard_internal_keys
-- NEVER reads any caller-writable session GUC and NEVER uses a static SQL string fallback!
CREATE OR REPLACE FUNCTION ledger._get_or_create_guard_key(
  p_tenant_id UUID,
  p_purpose   TEXT
)
RETURNS BYTEA
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_key BYTEA;
BEGIN
  SELECT key_bytes INTO v_key
    FROM ledger._guard_internal_keys
   WHERE tenant_id = p_tenant_id AND key_purpose = p_purpose;

  IF FOUND THEN
    RETURN v_key;
  END IF;

  INSERT INTO ledger._guard_internal_keys (tenant_id, key_purpose, key_bytes)
  VALUES (p_tenant_id, p_purpose, gen_random_bytes(32))
  ON CONFLICT (tenant_id, key_purpose) DO NOTHING;

  SELECT key_bytes INTO v_key
    FROM ledger._guard_internal_keys
   WHERE tenant_id = p_tenant_id AND key_purpose = p_purpose;

  RETURN v_key;
END;
$$;
ALTER FUNCTION ledger._get_or_create_guard_key(UUID, TEXT) OWNER TO il_erp_guard;

-- Helper (SECURITY DEFINER, il_erp_guard ONLY): resolve guard-isolated HMAC key for REG-21 security_audit_log
CREATE OR REPLACE FUNCTION ledger._security_audit_hmac_key(p_tenant_id UUID)
RETURNS BYTEA
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  RETURN ledger._get_or_create_guard_key(p_tenant_id, 'SECURITY_AUDIT_HMAC');
END;
$$;
ALTER FUNCTION ledger._security_audit_hmac_key(UUID) OWNER TO il_erp_guard;

-- REG-11 Auto-Seed Effective-Dated Historical 17% (2015-2024) & 18% (2025+) Statutory VAT Rules on Every Tenant!
CREATE OR REPLACE FUNCTION ledger.tg_tenants_seed_statutory_vat_rules()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  INSERT INTO ledger.vat_rules (
    tenant_id, rule_code, description, direction, effective_from, effective_to,
    statutory_rate_bps, deductible_num, deductible_den, report_in_pcn874, pcn874_tx_type, default_input_category
  ) VALUES
    (NEW.id, 'IL_STATUTORY_OUT_STD', 'מע"מ עסקאות סטטוטורי היסטורי 17% (2015-2024)', 'OUTPUT', '2015-10-01', '2024-12-31', 1700, 1, 1, true, 'S', NULL),
    (NEW.id, 'IL_STATUTORY_OUT_STD', 'מע"מ עסקאות סטטוטורי 18% (2025+)',              'OUTPUT', '2025-01-01', NULL,         1800, 1, 1, true, 'S', NULL),
    (NEW.id, 'IL_STATUTORY_IN_STD',  'מע"מ תשומות סטטוטורי היסטורי 17% (2015-2024)', 'INPUT',  '2015-10-01', '2024-12-31', 1700, 1, 1, true, 'T', 'OTHER'),
    (NEW.id, 'IL_STATUTORY_IN_STD',  'מע"מ תשומות סטטוטורי 18% (2025+)',              'INPUT',  '2025-01-01', NULL,         1800, 1, 1, true, 'T', 'OTHER');
  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_tenants_seed_statutory_vat_rules() OWNER TO il_erp_guard;

-- REG-09 Sec 40b Trigger: derive duration_minutes from actual outage timestamps (resolved_at - started_at) & enforce statutory span!
CREATE OR REPLACE FUNCTION ledger.tg_shaam_outage_sec40b_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_end_ts       TIMESTAMPTZ;
  v_derived_mins INTEGER;
BEGIN
  IF NEW.started_at IS NULL THEN
    NEW.started_at := NEW.declared_at;
  END IF;
  v_end_ts := COALESCE(NEW.resolved_at, NEW.declared_at);
  IF v_end_ts < NEW.started_at THEN
    RAISE EXCEPTION 'SHAAM_OUTAGE_INVALID_SPAN: Outage end/declared_at (%) cannot precede started_at (%)',
      v_end_ts, NEW.started_at
      USING ERRCODE = '23514';
  END IF;

  -- Authoritatively derive duration_minutes from actual elapsed outage timestamps whenever resolved_at or elapsed span is present!
  v_derived_mins := FLOOR(EXTRACT(EPOCH FROM (v_end_ts - NEW.started_at)) / 60.0)::integer;
  IF NEW.resolved_at IS NOT NULL THEN
    NEW.duration_minutes := v_derived_mins;
  ELSIF NEW.outage_window_kind IN ('GT_5H_0800_2400','WINDOW_1300_1600') THEN
    -- For unresolved non-ITA outage declarations, elapsed time (declared_at - started_at) must ALREADY satisfy the window!
    NEW.duration_minutes := v_derived_mins;
  ELSIF NEW.duration_minutes IS NULL THEN
    NEW.duration_minutes := v_derived_mins;
  END IF;

  IF NEW.outage_window_kind = 'OFFICIAL_ITA_DECLARATION' AND length(btrim(COALESCE(NEW.ita_announcement_ref, ''))) < 3 THEN
    RAISE EXCEPTION 'SHAAM_OUTAGE_ITA_REF_REQUIRED: OFFICIAL_ITA_DECLARATION requires authoritative ita_announcement_ref'
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_shaam_outage_sec40b_guard() OWNER TO il_erp_guard;

-- REG-03/REG-05 Retention & Legal Hold Guard (SECURITY INVOKER so current_user accurately identifies caller!)
CREATE OR REPLACE FUNCTION ledger.tg_retention_delete_block()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_years   SMALLINT := 10;
  v_fy_end  DATE;
  v_floor   DATE;
BEGIN
  IF TG_OP = 'INSERT' THEN
    v_years := ledger._get_tenant_retention_years(NEW.tenant_id);
    v_fy_end := make_date(
      EXTRACT(YEAR FROM COALESCE(
        (to_jsonb(NEW)->>'created_at')::timestamptz,
        (to_jsonb(NEW)->>'exported_at')::timestamptz,
        now()
      ))::int,
      12, 31
    );
    v_floor := ledger.calculate_statutory_retain_until('ACCOUNTING', v_fy_end, NULL, v_years);
    IF NEW.retain_until IS NULL OR NEW.retain_until < v_floor THEN
      NEW.retain_until := v_floor;
    END IF;
    RETURN NEW;
  END IF;

  IF TG_OP = 'UPDATE' THEN
    IF NEW.retain_until IS NULL OR NEW.retain_until < OLD.retain_until THEN
      RAISE EXCEPTION 'RETENTION_LOCK_IMMUTABLE: retain_until cannot be lowered or cleared (old=%, new=%)',
        OLD.retain_until, NEW.retain_until
        USING ERRCODE = '42501';
    END IF;
    IF OLD.legal_hold = true AND NEW.legal_hold = false AND current_user <> 'il_erp_guard' THEN
      RAISE EXCEPTION 'RETENTION_LEGAL_HOLD_IMMUTABLE: legal_hold can only be lifted via ledger.set_record_legal_hold() with LIFT_LEGAL_HOLD token (caller=%)', current_user
        USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;

  IF OLD.legal_hold = true THEN
    RAISE EXCEPTION 'RETENTION_LEGAL_HOLD_ACTIVE: Record cannot be deleted while legal_hold is true'
      USING ERRCODE = '42501';
  END IF;
  IF OLD.retain_until IS NULL OR CURRENT_DATE < OLD.retain_until THEN
    RAISE EXCEPTION 'RETENTION_LOCK_ACTIVE: Record protected under Instruction 25 until %', COALESCE(OLD.retain_until::text, 'PERMANENT')
      USING ERRCODE = '42501';
  END IF;
  RETURN OLD;
END;
$$;
ALTER FUNCTION ledger.tg_retention_delete_block() OWNER TO il_erp_guard;

-- 4.3b REG-01 Gap-Free document_series.last_number guard (INSERT must start at 0, UPDATE +1 il_erp_guard only, DELETE blocked if used!)
CREATE OR REPLACE FUNCTION ledger.tg_document_series_seq_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.last_number <> 0 AND current_user <> 'il_erp_guard' THEN
      RAISE EXCEPTION 'DOC_SERIES_SEQ_INIT_FORBIDDEN: New document_series must start at last_number = 0 (got %, caller=%)',
        NEW.last_number, current_user
        USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  IF TG_OP = 'DELETE' THEN
    IF OLD.last_number > 0 THEN
      RAISE EXCEPTION 'DOC_SERIES_DELETE_FORBIDDEN: Cannot delete document_series with issued documents (last_number=%)',
        OLD.last_number
        USING ERRCODE = '42501';
    END IF;
    RETURN OLD;
  END IF;
  IF NEW.last_number IS DISTINCT FROM OLD.last_number THEN
    IF current_user <> 'il_erp_guard' THEN
      RAISE EXCEPTION 'DOC_SERIES_SEQ_FORBIDDEN: document_series.last_number may only be incremented by finalize_document() (caller=%)', current_user
        USING ERRCODE = '42501';
    END IF;
    IF NEW.last_number <> OLD.last_number + 1 THEN
      RAISE EXCEPTION 'DOC_SERIES_SEQ_MONOTONIC: document_series.last_number must increment strictly by +1 (old=%, new=%)',
        OLD.last_number, NEW.last_number
        USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_document_series_seq_guard() OWNER TO il_erp_guard;

-- 4.3c REG-06 Multi-tenant & Developer-Identity SELF_USE_EXEMPT guard (SECURITY INVOKER so current_user is real!)
CREATE OR REPLACE FUNCTION ledger.tg_software_meta_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_distinct_vats INT;
  v_non_dev_cnt   INT;
BEGIN
  IF current_user <> 'il_erp_guard' AND current_user <> 'il_erp_owner' THEN
    RAISE EXCEPTION 'REG06_EDITION_PINNED: software_release_metadata may only be updated via ledger.update_software_release_edition() with an EDITION_CHANGE token (caller=%)', current_user
      USING ERRCODE = '42501';
  END IF;
  IF NEW.registration_mode = 'SELF_USE_EXEMPT' THEN
    v_distinct_vats := ledger.get_distinct_deployment_vat_count();
    IF v_distinct_vats > 1 THEN
      RAISE EXCEPTION 'REG06_MULTI_TENANT_REGISTRATION_REQUIRED: SELF_USE_EXEMPT is forbidden when >1 distinct legal entity uses this deployment (distinct_vats=%)', v_distinct_vats
        USING ERRCODE = '23514';
    END IF;
    IF NEW.developer_vat_id IS NULL THEN
      RAISE EXCEPTION 'REG06_SELF_USE_DEVELOPER_VAT_REQUIRED: SELF_USE_EXEMPT requires verified developer_vat_id matching the operating entity'
        USING ERRCODE = '23514';
    END IF;
    v_non_dev_cnt := ledger._count_non_developer_tenants(NEW.developer_vat_id);
    IF v_non_dev_cnt > 0 THEN
      RAISE EXCEPTION 'REG06_SELF_USE_ENTITY_MISMATCH: SELF_USE_EXEMPT is forbidden when a tenant VAT ID differs from developer_vat_id (%)', NEW.developer_vat_id
        USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_software_meta_guard() OWNER TO il_erp_guard;

-- 4.3c2 REG-09 Guard shaam_outage_invoice_log mutations to il_erp_guard ONLY (allows worker SELECT ... FOR UPDATE SKIP LOCKED safely!)
CREATE OR REPLACE FUNCTION ledger.tg_shaam_outage_invoice_log_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'SEC40B_OUTAGE_LOG_GUARDED: shaam_outage_invoice_log may only be modified via ledger.mark_sec40b_outage_log_transmitted() (caller=%)', current_user
      USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'SEC40B_OUTAGE_LOG_IMMUTABLE: shaam_outage_invoice_log rows cannot be deleted'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_shaam_outage_invoice_log_guard() OWNER TO il_erp_guard;

-- 4.3c3 REG-14 Upgrade tg_doc_child_draft_only() to require non-empty payee_name on EVERY live check payment (payment_method='2')!
CREATE OR REPLACE FUNCTION ledger.tg_doc_child_draft_only()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_tid      UUID;
  v_doc_id   UUID;
  v_status   TEXT;
  v_currency CHAR(3);
BEGIN
  v_tid := CASE WHEN TG_OP = 'DELETE' THEN OLD.tenant_id ELSE NEW.tenant_id END;
  IF TG_TABLE_NAME = 'document_line_links' THEN
    v_doc_id := CASE WHEN TG_OP = 'DELETE' THEN OLD.target_doc_id ELSE NEW.target_doc_id END;
  ELSIF TG_TABLE_NAME = 'document_line_dimensions' THEN
    SELECT dl.document_id INTO v_doc_id
      FROM ledger.document_lines dl
     WHERE dl.tenant_id = v_tid
       AND dl.id = (CASE WHEN TG_OP = 'DELETE' THEN OLD.document_line_id ELSE NEW.document_line_id END);
  ELSE
    v_doc_id := CASE WHEN TG_OP = 'DELETE' THEN OLD.document_id ELSE NEW.document_id END;
  END IF;

  SELECT status, currency_code INTO v_status, v_currency
    FROM ledger.documents
   WHERE tenant_id = v_tid AND id = v_doc_id
   FOR SHARE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Parent document % not found', v_doc_id USING ERRCODE = '23503';
  END IF;

  IF v_status <> 'DRAFT' AND NOT (current_user = 'il_erp_guard' AND TG_OP IN ('INSERT', 'UPDATE')) THEN
    RAISE EXCEPTION '% cannot be % on % document %', TG_TABLE_NAME, TG_OP, v_status, v_doc_id
      USING ERRCODE = '42501';
  END IF;

  -- Enforce non-ILS document_lines carry line_total_fx_minor (v1.2)
  IF TG_TABLE_NAME = 'document_lines' AND TG_OP IN ('INSERT', 'UPDATE') AND v_currency <> 'ILS' AND current_user <> 'il_erp_guard' THEN
    IF NEW.line_total_fx_minor IS NULL THEN
      RAISE EXCEPTION 'Foreign currency document (%) requires document_lines.line_total_fx_minor NOT NULL', v_currency
        USING ERRCODE = '23514';
    END IF;
  END IF;

  -- Enforce live document_payments check requirements (REG-14: mandatory non-empty payee_name + payee_name_specified=true!)
  IF TG_TABLE_NAME = 'document_payments' AND TG_OP IN ('INSERT', 'UPDATE') AND current_user <> 'il_erp_guard' THEN
    IF NEW.payment_method = '2' THEN
      IF NEW.check_id IS NULL OR NEW.bank_code IS NULL OR NEW.bank_branch IS NULL
         OR NEW.bank_account_norm IS NULL OR NEW.check_no_norm IS NULL
         OR NEW.due_date IS NULL OR NEW.is_non_negotiable_check IS NULL
         OR COALESCE(NEW.payee_name_specified, false) = false
         OR NEW.payee_name IS NULL OR length(btrim(NEW.payee_name)) < 2 THEN
        RAISE EXCEPTION 'CASH_LAW_OPEN_CHECK_FORBIDDEN: Check payment requires check_id, bank details, due_date, non-negotiable flag, payee_name_specified=true, and non-empty payee_name (>=2 chars)'
          USING ERRCODE = '23514';
      END IF;
    END IF;
  END IF;

  RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
END;
$$;
ALTER FUNCTION ledger.tg_doc_child_draft_only() OWNER TO il_erp_owner;

-- 4.3d REG-05 Auto-derived hosting_statement_he on tenant_residency_and_retention
CREATE OR REPLACE FUNCTION ledger.tg_residency_hosting_statement()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  NEW.hosting_statement_he := format(
    'מערכת החשבונות מאוחסנת באזור %s (אחסון קבצים: %s) עם גיבוי רבעוני נפרד באזור %s%s.',
    NEW.db_region,
    NEW.object_storage_region,
    NEW.offsite_backup_region,
    CASE WHEN NEW.ita_130a2_residency_ref IS NOT NULL
         THEN ' (באישור פקיד שומה סעיף 130(א)(2) מס'' ' || NEW.ita_130a2_residency_ref || ')'
         ELSE ' (בישראל)' END
  );
  NEW.updated_at := now();
  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_residency_hosting_statement() OWNER TO il_erp_guard;

-- 4.3e REG-05 Quarterly backup immutability, LIVE COMPLIANCE & role gate (il_erp_guard ONLY!)
CREATE OR REPLACE FUNCTION ledger.tg_quarterly_backup_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_tenant_env TEXT;
BEGIN
  IF current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'REG05_BACKUP_VERIFIER_ONLY: quarterly_backup_verifications may only be written via ledger.record_quarterly_backup_verification()'
      USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'REG05_BACKUP_RECORD_IMMUTABLE: quarterly_backup_verifications cannot be deleted'
      USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'UPDATE' AND OLD.status IN ('RESTORE_VERIFIED', 'FAILED') THEN
    RAISE EXCEPTION 'REG05_BACKUP_RECORD_LOCKED: terminal backup verification status (%) is immutable', OLD.status
      USING ERRCODE = '42501';
  END IF;
  IF NEW.status = 'RESTORE_VERIFIED' THEN
    SELECT environment INTO v_tenant_env FROM ledger.tenants WHERE id = NEW.tenant_id;
    IF v_tenant_env = 'LIVE' THEN
      IF NEW.worm_immutability_level <> 'CLOUD_OBJECT_LOCK_COMPLIANCE' THEN
        RAISE EXCEPTION 'REG05_LIVE_CLOUD_OBJECT_LOCK_REQUIRED: LIVE tenant requires worm_immutability_level = CLOUD_OBJECT_LOCK_COMPLIANCE'
          USING ERRCODE = '23514';
      END IF;
      IF length(btrim(COALESCE(NEW.worm_object_version_id, ''))) < 1 THEN
        RAISE EXCEPTION 'REG05_CLOUD_WORM_VERSION_ID_REQUIRED: LIVE CLOUD_OBJECT_LOCK_COMPLIANCE requires non-empty worm_object_version_id'
          USING ERRCODE = '23514';
      END IF;
    END IF;
    IF NEW.restored_row_counts_jsonb IS NULL
       OR jsonb_typeof(NEW.restored_row_counts_jsonb) <> 'object'
       OR NOT (NEW.restored_row_counts_jsonb ? 'documents')
       OR NOT (NEW.restored_row_counts_jsonb ? 'journal_entries') THEN
      RAISE EXCEPTION 'REG05_RESTORE_EVIDENCE_INCOMPLETE: RESTORE_VERIFIED requires documents and journal_entries counts'
        USING ERRCODE = '23514';
    END IF;
    IF COALESCE(NEW.audit_chain_head_hash, '') !~ '^[0-9a-fA-F]{64}$' THEN
      RAISE EXCEPTION 'REG05_RESTORE_AUDIT_HEAD_INVALID: RESTORE_VERIFIED requires 64-hex audit_chain_head_hash'
        USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_quarterly_backup_guard() OWNER TO il_erp_guard;

-- 4.3e2 REG-04 Trusted User National-ID Guard & Guard-Verified Session Helper
CREATE OR REPLACE FUNCTION ledger.current_verified_session_actor(p_tenant_id UUID)
RETURNS UUID
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
  SELECT sac.actor_user_id
    FROM ledger._session_auth_contexts sac
   WHERE sac.backend_pid = pg_backend_pid()
     AND sac.tx_id = pg_current_xact_id()
     AND sac.tenant_id = p_tenant_id
   LIMIT 1;
$$;
ALTER FUNCTION ledger.current_verified_session_actor(UUID) OWNER TO il_erp_guard;

CREATE OR REPLACE FUNCTION ledger.tg_users_national_id_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.national_id IS NOT NULL AND current_user <> 'il_erp_guard' THEN
      RAISE EXCEPTION 'USERS_NATIONAL_ID_GUARD_ONLY: users.national_id may only be set via ledger.set_user_verified_national_id()'
        USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;
  IF NEW.national_id IS DISTINCT FROM OLD.national_id AND current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'USERS_NATIONAL_ID_GUARD_ONLY: users.national_id may only be updated via ledger.set_user_verified_national_id()'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_users_national_id_guard() OWNER TO il_erp_guard;

CREATE OR REPLACE FUNCTION ledger.set_user_verified_national_id(
  p_tenant_id   UUID,
  p_user_id     UUID,
  p_national_id VARCHAR(20),
  p_actor_id    UUID
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  IF length(btrim(COALESCE(p_national_id, ''))) < 5 THEN
    RAISE EXCEPTION 'USER_NATIONAL_ID_INVALID: national_id must be at least 5 characters'
      USING ERRCODE = '23514';
  END IF;
  UPDATE ledger.users
     SET national_id = btrim(p_national_id)
   WHERE tenant_id = p_tenant_id AND id = p_user_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'USER_NOT_FOUND' USING ERRCODE = 'P0002';
  END IF;
  PERFORM ledger.append_audit_event(
    p_tenant_id, 'USER_NATIONAL_ID_VERIFIED', 'users', p_user_id,
    p_actor_id, NULL, NULL, jsonb_build_object('user_id', p_user_id)
  );
END;
$$;
ALTER FUNCTION ledger.set_user_verified_national_id(UUID, UUID, VARCHAR(20), UUID) OWNER TO il_erp_guard;

-- Upgrade 0003 tg_approval_tokens_guard so REG-04/REG-05 dual-control tokens MUST bind approved_by to the guard-verified session actor!
CREATE OR REPLACE FUNCTION ledger.tg_approval_tokens_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_role          TEXT;
  v_active        BOOLEAN;
  v_session_actor UUID;
BEGIN
  IF TG_OP = 'INSERT' THEN
    SELECT role, is_active INTO v_role, v_active
      FROM ledger.users
     WHERE tenant_id = NEW.tenant_id AND id = NEW.approved_by;

    IF NOT FOUND OR NOT v_active OR v_role NOT IN ('OWNER', 'BOOKKEEPER') THEN
      RAISE EXCEPTION 'approval_tokens.approved_by must be an active OWNER or BOOKKEEPER'
        USING ERRCODE = '42501';
    END IF;
    IF NEW.consumed_at IS NOT NULL THEN
      RAISE EXCEPTION 'approval_tokens must be created unconsumed'
        USING ERRCODE = '23514';
    END IF;
    IF NEW.action_type IN ('FILE_ANNUAL_RETURN_S131', 'RESIDENCY_EXCEPTION_130A2', 'AUTHORIZE_PAPER_DESTRUCTION') THEN
      v_session_actor := ledger.current_verified_session_actor(NEW.tenant_id);
      IF v_session_actor IS NULL OR v_session_actor <> NEW.approved_by THEN
        RAISE EXCEPTION 'APPROVAL_TOKEN_SESSION_ACTOR_MISMATCH: Minting % requires guard-verified session actor matching approved_by (%)',
          NEW.action_type, NEW.approved_by
          USING ERRCODE = '42501';
      END IF;
    END IF;
    RETURN NEW;
  END IF;

  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'approval_tokens cannot be deleted'
      USING ERRCODE = '42501';
  END IF;

  IF OLD.consumed_at IS NOT NULL THEN
    RAISE EXCEPTION 'approval_token already consumed and is immutable'
      USING ERRCODE = '42501';
  END IF;

  IF NEW.action_type <> OLD.action_type
     OR NEW.target_id <> OLD.target_id
     OR NEW.payload_sha256 <> OLD.payload_sha256
     OR NEW.approved_by <> OLD.approved_by
     OR NEW.expires_at <> OLD.expires_at THEN
    RAISE EXCEPTION 'approval_tokens fields are immutable'
      USING ERRCODE = '42501';
  END IF;

  IF NEW.consumed_at IS NOT NULL AND current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'approval_tokens may only be consumed by il_erp_guard (caller=%)', current_user
      USING ERRCODE = '42501';
  END IF;

  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_approval_tokens_guard() OWNER TO il_erp_owner;

-- 4.3f REG-04 Scanned archive & annual return immutability
CREATE OR REPLACE FUNCTION ledger.tg_scanned_archive_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'REG04_SCANNED_ARCHIVE_GUARDED: scanned_document_archives must be mutated via guarded compliance functions'
      USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'REG04_SCANNED_ARCHIVE_IMMUTABLE: scanned_document_archives cannot be deleted'
      USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'UPDATE' AND OLD.status IN ('VERIFIED_DUAL_SIGNED', 'REJECTED') THEN
    -- REG-04 Annex G: allow ONLY il_erp_guard inside record_scanned_archive_migration_check() to advance tech_migration_hash_verified_at monotonically while EVERY other column remains strictly immutable!
    IF OLD.status = 'VERIFIED_DUAL_SIGNED'
       AND current_user = 'il_erp_guard'
       AND NEW.tech_migration_hash_verified_at IS NOT NULL
       AND (OLD.tech_migration_hash_verified_at IS NULL OR NEW.tech_migration_hash_verified_at >= OLD.tech_migration_hash_verified_at)
       AND (to_jsonb(NEW) - 'tech_migration_hash_verified_at') = (to_jsonb(OLD) - 'tech_migration_hash_verified_at') THEN
      RETURN NEW;
    END IF;
    RAISE EXCEPTION 'REG04_SCANNED_ARCHIVE_LOCKED: terminal scanned archive status (%) is immutable', OLD.status
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_scanned_archive_guard() OWNER TO il_erp_guard;

CREATE OR REPLACE FUNCTION ledger.tg_scanned_archive_fidelity_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP IN ('UPDATE', 'DELETE', 'TRUNCATE') THEN
    RAISE EXCEPTION 'ANNEX_G_MIGRATION_FIDELITY_APPEND_ONLY: scanned_archive_fidelity_checks is strictly append-only (op=%)', TG_OP
      USING ERRCODE = '42501';
  END IF;
  IF current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'ANNEX_G_MIGRATION_FIDELITY_GUARD_ONLY: scanned_archive_fidelity_checks may only be written via ledger.record_scanned_archive_migration_check()'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_scanned_archive_fidelity_guard() OWNER TO il_erp_guard;

CREATE OR REPLACE FUNCTION ledger.tg_annual_return_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'REG04_ANNUAL_RETURN_GUARD_ONLY: annual_tax_return_filings may only be written via ledger.record_annual_return_s131()'
      USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'REG04_ANNUAL_RETURN_IMMUTABLE: annual_tax_return_filings cannot be deleted'
      USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'UPDATE' AND OLD.filing_status = 'FILED' THEN
    RAISE EXCEPTION 'REG04_ANNUAL_RETURN_LOCKED: FILED annual return cannot be modified'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_annual_return_guard() OWNER TO il_erp_guard;

-- 4.3g REG-08 Open Format 1.31 Transmission Monotonic Forward-Only State Machine + Export Type Guard (SECURITY INVOKER!)
CREATE OR REPLACE FUNCTION ledger.tg_open_format_tx_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_exp_type TEXT;
  v_old_rank INT;
  v_new_rank INT;
BEGIN
  IF current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'REG08_TX_GUARDED: open_format_transmissions must be written via guarded RPCs (caller=%)', current_user
      USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'REG08_TX_IMMUTABLE: open_format_transmissions cannot be deleted'
      USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'INSERT' THEN
    v_exp_type := ledger._get_statutory_export_type(NEW.tenant_id, NEW.statutory_export_id);
    IF v_exp_type IS NULL OR v_exp_type <> 'OPEN_FORMAT_131' THEN
      RAISE EXCEPTION 'REG08_INVALID_EXPORT_TYPE: statutory_export_id must have export_type = OPEN_FORMAT_131 (got %)', COALESCE(v_exp_type, 'NOT_FOUND')
        USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
  END IF;

  v_old_rank := CASE OLD.overall_status
    WHEN 'INITIATED'    THEN 1
    WHEN 'LINKS_ISSUED' THEN 2
    WHEN 'UPLOADING'    THEN 3
    WHEN 'UPLOADED'     THEN 4
    WHEN 'PROCESSING'   THEN 5
    ELSE 6
  END;
  v_new_rank := CASE NEW.overall_status
    WHEN 'INITIATED'    THEN 1
    WHEN 'LINKS_ISSUED' THEN 2
    WHEN 'UPLOADING'    THEN 3
    WHEN 'UPLOADED'     THEN 4
    WHEN 'PROCESSING'   THEN 5
    ELSE 6
  END;

  IF v_old_rank = 6 THEN
    RAISE EXCEPTION 'REG08_TX_TERMINAL: Cannot transition open_format_transmissions out of terminal status % to %',
      OLD.overall_status, NEW.overall_status
      USING ERRCODE = '42501';
  END IF;
  IF v_new_rank < v_old_rank THEN
    RAISE EXCEPTION 'REG08_TX_BACKWARD_TRANSITION: Cannot transition open_format_transmissions backwards from % to %',
      OLD.overall_status, NEW.overall_status
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_open_format_tx_guard() OWNER TO il_erp_guard;

CREATE OR REPLACE FUNCTION ledger.tg_open_format_file_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_old_rank INT;
  v_new_rank INT;
BEGIN
  IF current_user <> 'il_erp_guard' THEN
    RAISE EXCEPTION 'REG08_TX_FILE_GUARDED: open_format_transmission_files must be written via guarded RPCs (caller=%)', current_user
      USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'REG08_TX_FILE_IMMUTABLE: open_format_transmission_files cannot be deleted'
      USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'UPDATE' THEN
    v_old_rank := CASE OLD.file_status
      WHEN 'PENDING_LINK' THEN 1
      WHEN 'LINK_ISSUED'  THEN 2
      WHEN 'UPLOADING'    THEN 3
      WHEN 'UPLOADED'     THEN 4
      WHEN 'PROCESSING'   THEN 5
      ELSE 6
    END;
    v_new_rank := CASE NEW.file_status
      WHEN 'PENDING_LINK' THEN 1
      WHEN 'LINK_ISSUED'  THEN 2
      WHEN 'UPLOADING'    THEN 3
      WHEN 'UPLOADED'     THEN 4
      WHEN 'PROCESSING'   THEN 5
      ELSE 6
    END;
    IF v_old_rank = 6 THEN
      RAISE EXCEPTION 'REG08_TX_FILE_TERMINAL: Cannot transition file out of terminal status % to %',
        OLD.file_status, NEW.file_status
        USING ERRCODE = '42501';
    END IF;
    IF v_new_rank < v_old_rank THEN
      RAISE EXCEPTION 'REG08_TX_FILE_BACKWARD_TRANSITION: Cannot transition file backwards from % to %',
        OLD.file_status, NEW.file_status
        USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_open_format_file_guard() OWNER TO il_erp_guard;

-- 4.4 Upgrade tg_document_signatures_guard(): add s.18b(a)(2),(4) serves_as_delivery_note block + original_issue_count sync!
CREATE OR REPLACE FUNCTION ledger.tg_document_signatures_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_doc         ledger.documents%ROWTYPE;
  v_tenant      ledger.tenants%ROWTYPE;
  v_prof        ledger.tenant_signing_profiles%ROWTYPE;
  v_latest_cons ledger.customer_esign_consents%ROWTYPE;
  v_bad_pay_cnt INT;
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'document_signatures cannot be deleted' USING ERRCODE = '42501';
  END IF;

  IF TG_OP = 'UPDATE' THEN
    IF OLD.signing_status IN ('SIGNED', 'PAPER_ISSUED') THEN
      RAISE EXCEPTION 'ORIGINAL_ALREADY_ISSUED: document_signatures row is terminal and immutable'
        USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;

  SELECT * INTO v_doc FROM ledger.documents WHERE tenant_id = NEW.tenant_id AND id = NEW.document_id;
  IF NOT FOUND OR v_doc.status <> 'FINALIZED' THEN
    RAISE EXCEPTION 'ESIGN_REQUIRES_FINALIZED: Cannot sign or issue original for non-FINALIZED document (status=%)',
      COALESCE(v_doc.status, 'NOT_FOUND')
      USING ERRCODE = '23514';
  END IF;

  SELECT * INTO v_tenant FROM ledger.tenants WHERE id = NEW.tenant_id;

  IF NEW.delivery_mode IN ('DIGITAL_CERTIFIED', 'DIGITAL_SECURE') THEN
    IF v_tenant.esign_ita_notice_sent_at IS NULL THEN
      RAISE EXCEPTION 'ESIGN_18B_B_MISSING_NOTICE: Tenant must file s.18b(b) ITA notice before digital document dispatch'
        USING ERRCODE = '42501';
    END IF;

    IF v_tenant.esign_mode = 'PRINT_ONLY' THEN
      RAISE EXCEPTION 'ESIGN_MODE_PRINT_ONLY: Digital signature forbidden while tenants.esign_mode = PRINT_ONLY'
        USING ERRCODE = '42501';
    END IF;
    IF v_tenant.esign_mode = 'SECURE_ONLY' AND NEW.delivery_mode = 'DIGITAL_CERTIFIED' THEN
      RAISE EXCEPTION 'ESIGN_MODE_MISMATCH: DIGITAL_CERTIFIED requires tenants.esign_mode = CERTIFIED'
        USING ERRCODE = '42501';
    END IF;

    -- REG-03 s.18b(a)(2),(4): Invoice serving as delivery note CANNOT be dispatched as digital-only without paper companion!
    IF v_doc.serves_as_delivery_note = true AND COALESCE(btrim(v_doc.paper_delivery_companion_ref), '') = '' THEN
      IF v_tenant.delivery_note_exemption_ref IS NULL
         OR v_tenant.delivery_note_exemption_valid_until IS NULL
         OR v_tenant.delivery_note_exemption_valid_until < v_doc.doc_date THEN
        RAISE EXCEPTION 'ESIGN_18B_A2_DELIVERY_INVOICE_FORBIDDEN: Invoice marked serves_as_delivery_note cannot be sent as digital-only without paper_delivery_companion_ref or active s.3(b)(1) exemption'
          USING ERRCODE = '42501';
      END IF;
    END IF;

    IF v_doc.doc_type IN ('200', '205') THEN
      IF v_tenant.delivery_note_exemption_ref IS NULL
         OR v_tenant.delivery_note_exemption_valid_until IS NULL
         OR v_tenant.delivery_note_exemption_valid_until < v_doc.doc_date THEN
        RAISE EXCEPTION 'DELIVERY_NOTE_DIGITAL_FORBIDDEN: 200/205 digital delivery requires active s.3(b)(1) ITA exemption'
          USING ERRCODE = '42501';
      END IF;
    END IF;

    SELECT * INTO v_prof
      FROM ledger.tenant_signing_profiles
     WHERE tenant_id = NEW.tenant_id AND id = NEW.signing_profile_id;

    IF NOT FOUND OR NOT v_prof.is_active OR now() < v_prof.valid_from OR now() > v_prof.valid_to THEN
      RAISE EXCEPTION 'SIGNING_CERT_EXPIRED_OR_INACTIVE: Signing profile % is inactive or expired', NEW.signing_profile_id
        USING ERRCODE = '42501';
    END IF;

    IF v_doc.doc_type BETWEEN '200' AND '405' AND v_doc.customer_id IS NOT NULL THEN
      IF NEW.customer_consent_id IS NULL THEN
        RAISE EXCEPTION 'ESIGN_18B_C_CONSENT_REQUIRED: customer_consent_id required for digital dispatch'
          USING ERRCODE = '23514';
      END IF;

      SELECT * INTO v_latest_cons
        FROM ledger.customer_esign_consents
       WHERE tenant_id = NEW.tenant_id AND customer_id = v_doc.customer_id
       ORDER BY effective_at DESC, id DESC
       LIMIT 1;

      IF NOT FOUND OR v_latest_cons.event_kind <> 'GRANTED' THEN
        RAISE EXCEPTION 'ESIGN_18B_C_CONSENT_REVOKED: Customer latest e-sign consent is not GRANTED'
          USING ERRCODE = '42501';
      END IF;
    END IF;

    IF NEW.delivery_mode = 'DIGITAL_SECURE' THEN
      SELECT COUNT(*) INTO v_bad_pay_cnt
        FROM ledger.document_payments dp
       WHERE dp.tenant_id = NEW.tenant_id
         AND dp.document_id = NEW.document_id
         AND NOT (
           dp.payment_method IN ('3', '4', '8') OR
           (dp.payment_method = '2' AND COALESCE(dp.is_non_negotiable_check, false) = true)
         );

      IF v_bad_pay_cnt > 0 THEN
        RAISE EXCEPTION 'ESIGN_18B_D_ALLOWLIST_VIOLATION: DIGITAL_SECURE forbidden for cash, negotiable checks, promissory notes (7), or vouchers; require DIGITAL_CERTIFIED or PAPER_ORIGINAL_ONLY'
          USING ERRCODE = '42501';
      END IF;
    END IF;
  END IF;

  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_document_signatures_guard() OWNER TO il_erp_guard;

-- 4.4b AFTER INSERT trigger syncing documents.original_issue_count = 1 (runs AFTER Composite FKs!)
CREATE OR REPLACE FUNCTION ledger.tg_document_signatures_sync_orig()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  UPDATE ledger.documents
     SET original_issue_count = 1,
         original_issued_at   = COALESCE(original_issued_at, now())
   WHERE tenant_id = NEW.tenant_id AND id = NEW.document_id AND original_issue_count = 0;
  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_document_signatures_sync_orig() OWNER TO il_erp_guard;

-- 4.4c Upgrade tg_documents_guard() to allow Write-Once original_issue_count 0 -> 1 by il_erp_guard
CREATE OR REPLACE FUNCTION ledger.tg_documents_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.status <> 'DRAFT' AND current_user <> 'il_erp_guard' THEN
      RAISE EXCEPTION 'Direct INSERT of non-DRAFT document is forbidden (caller=%); create DRAFT and call finalize_document()', current_user
        USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;

  IF TG_OP = 'DELETE' THEN
    IF OLD.status <> 'DRAFT' THEN
      RAISE EXCEPTION 'DELETE of non-DRAFT document (status=%, doc_no=%) is permanently forbidden', OLD.status, OLD.doc_no
        USING ERRCODE = '42501';
    END IF;
    RETURN OLD;
  END IF;

  IF OLD.status <> 'DRAFT' THEN
    IF current_user <> 'il_erp_guard' THEN
      RAISE EXCEPTION 'UPDATE of % document (doc_no=%) is permanently forbidden (caller=%)', OLD.status, OLD.doc_no, current_user
        USING ERRCODE = '42501';
    END IF;

    IF OLD.status IN ('CANCELLED_BEFORE_ISSUE', 'VOIDED_ORDER') THEN
      RAISE EXCEPTION 'Terminal document status % is permanently immutable', OLD.status
        USING ERRCODE = '42501';
    END IF;

    IF OLD.status = 'FINALIZED' THEN
      IF NEW.status = 'VOIDED_ORDER' AND OLD.doc_type IN ('100', '500') THEN
        RETURN NEW;
      END IF;
      IF NEW.status = 'FINALIZED'
         AND OLD.delivery_paper_printed_at IS NULL
         AND NEW.delivery_paper_printed_at IS NOT NULL
         AND NEW.total_inc_vat_agorot = OLD.total_inc_vat_agorot
         AND NEW.doc_no = OLD.doc_no THEN
        RETURN NEW;
      END IF;
      -- REG-01 Write-Once Original counter (0 -> 1 ONLY!)
      IF NEW.status = 'FINALIZED'
         AND OLD.original_issue_count = 0
         AND NEW.original_issue_count = 1
         AND NEW.total_inc_vat_agorot = OLD.total_inc_vat_agorot
         AND NEW.doc_no = OLD.doc_no
         AND NEW.permanent_record_seq IS NOT DISTINCT FROM OLD.permanent_record_seq THEN
        RETURN NEW;
      END IF;
      -- REG-02 Write-Once Recipient/Courier Delivery Signature capture on FINALIZED 200/205/400!
      IF NEW.status = 'FINALIZED'
         AND OLD.doc_type IN ('200','205','400','405')
         AND OLD.recipient_signed_at IS NULL
         AND NEW.recipient_signed_at IS NOT NULL
         AND NEW.total_inc_vat_agorot = OLD.total_inc_vat_agorot
         AND NEW.doc_no = OLD.doc_no
         AND NEW.permanent_record_seq IS NOT DISTINCT FROM OLD.permanent_record_seq THEN
        RETURN NEW;
      END IF;
      RAISE EXCEPTION 'FINALIZED document % is permanently immutable', OLD.doc_no
        USING ERRCODE = '42501';
    END IF;

    IF OLD.status = 'PENDING_SHAAM' AND NEW.status NOT IN ('FINALIZED', 'CANCELLED_BEFORE_ISSUE') THEN
      RAISE EXCEPTION 'Invalid transition from PENDING_SHAAM to %', NEW.status
        USING ERRCODE = '42501';
    END IF;
  ELSE
    IF NEW.status <> 'DRAFT' AND current_user <> 'il_erp_guard' THEN
      RAISE EXCEPTION 'Direct DRAFT -> % transition is forbidden (caller=%); call finalize_document()', NEW.status, current_user
        USING ERRCODE = '42501';
    END IF;
  END IF;

  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.tg_documents_guard() OWNER TO il_erp_guard;

-- Attach new triggers
SET LOCAL ROLE il_erp_owner;

CREATE TRIGGER trg_document_series_seq_guard
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.document_series
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_document_series_seq_guard();
ALTER TABLE ledger.document_series ENABLE ALWAYS TRIGGER trg_document_series_seq_guard;

CREATE TRIGGER trg_tenants_seed_statutory_vat_rules
  AFTER INSERT ON ledger.tenants
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_tenants_seed_statutory_vat_rules();
ALTER TABLE ledger.tenants ENABLE ALWAYS TRIGGER trg_tenants_seed_statutory_vat_rules;

CREATE TRIGGER trg_shaam_outage_sec40b_guard
  BEFORE INSERT OR UPDATE ON ledger.shaam_outage_declarations
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_shaam_outage_sec40b_guard();
ALTER TABLE ledger.shaam_outage_declarations ENABLE ALWAYS TRIGGER trg_shaam_outage_sec40b_guard;

CREATE TRIGGER trg_software_meta_guard
  BEFORE UPDATE ON ledger.software_release_metadata
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_software_meta_guard();
ALTER TABLE ledger.software_release_metadata ENABLE ALWAYS TRIGGER trg_software_meta_guard;

CREATE TRIGGER trg_residency_hosting_statement
  BEFORE INSERT OR UPDATE ON ledger.tenant_residency_and_retention
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_residency_hosting_statement();
ALTER TABLE ledger.tenant_residency_and_retention ENABLE ALWAYS TRIGGER trg_residency_hosting_statement;

CREATE TRIGGER trg_quarterly_backup_guard
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.quarterly_backup_verifications
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_quarterly_backup_guard();
ALTER TABLE ledger.quarterly_backup_verifications ENABLE ALWAYS TRIGGER trg_quarterly_backup_guard;

CREATE TRIGGER trg_scanned_archive_guard
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.scanned_document_archives
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_scanned_archive_guard();
ALTER TABLE ledger.scanned_document_archives ENABLE ALWAYS TRIGGER trg_scanned_archive_guard;

CREATE TRIGGER trg_annual_return_guard
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.annual_tax_return_filings
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_annual_return_guard();
ALTER TABLE ledger.annual_tax_return_filings ENABLE ALWAYS TRIGGER trg_annual_return_guard;

CREATE TRIGGER trg_paper_destruction_append_only
  BEFORE UPDATE OR DELETE ON ledger.paper_destruction_authorizations
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_paper_destruction_append_only();
ALTER TABLE ledger.paper_destruction_authorizations ENABLE ALWAYS TRIGGER trg_paper_destruction_append_only;

CREATE TRIGGER trg_paper_destruction_no_truncate
  BEFORE TRUNCATE ON ledger.paper_destruction_authorizations
  FOR EACH STATEMENT EXECUTE FUNCTION ledger.tg_paper_destruction_append_only();
ALTER TABLE ledger.paper_destruction_authorizations ENABLE ALWAYS TRIGGER trg_paper_destruction_no_truncate;

CREATE TRIGGER trg_scanned_archive_fidelity_guard
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.scanned_archive_fidelity_checks
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_scanned_archive_fidelity_guard();
ALTER TABLE ledger.scanned_archive_fidelity_checks ENABLE ALWAYS TRIGGER trg_scanned_archive_fidelity_guard;

CREATE TRIGGER trg_users_national_id_guard
  BEFORE INSERT OR UPDATE ON ledger.users
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_users_national_id_guard();
ALTER TABLE ledger.users ENABLE ALWAYS TRIGGER trg_users_national_id_guard;

CREATE TRIGGER trg_open_format_tx_guard
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.open_format_transmissions
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_open_format_tx_guard();
ALTER TABLE ledger.open_format_transmissions ENABLE ALWAYS TRIGGER trg_open_format_tx_guard;

CREATE TRIGGER trg_open_format_file_guard
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.open_format_transmission_files
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_open_format_file_guard();
ALTER TABLE ledger.open_format_transmission_files ENABLE ALWAYS TRIGGER trg_open_format_file_guard;

CREATE TRIGGER trg_document_signatures_sync_orig
  AFTER INSERT ON ledger.document_signatures
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_document_signatures_sync_orig();
ALTER TABLE ledger.document_signatures ENABLE ALWAYS TRIGGER trg_document_signatures_sync_orig;

CREATE TRIGGER trg_00_document_payments_zero_pan
  BEFORE INSERT OR UPDATE ON ledger.document_payments
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_zero_pan_guard();
ALTER TABLE ledger.document_payments ENABLE ALWAYS TRIGGER trg_00_document_payments_zero_pan;

CREATE TRIGGER trg_00_documents_zero_pan
  BEFORE INSERT OR UPDATE ON ledger.documents
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_zero_pan_guard();
ALTER TABLE ledger.documents ENABLE ALWAYS TRIGGER trg_00_documents_zero_pan;

CREATE TRIGGER trg_00_ap_inbox_zero_pan
  BEFORE INSERT OR UPDATE ON ledger.ap_inbox_invoices
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_zero_pan_guard();
ALTER TABLE ledger.ap_inbox_invoices ENABLE ALWAYS TRIGGER trg_00_ap_inbox_zero_pan;

CREATE TRIGGER trg_00_psp_card_tokens_zero_pan
  BEFORE INSERT OR UPDATE ON ledger.psp_card_tokens
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_zero_pan_guard();
ALTER TABLE ledger.psp_card_tokens ENABLE ALWAYS TRIGGER trg_00_psp_card_tokens_zero_pan;

CREATE TRIGGER trg_00_checks_endorsement
  BEFORE INSERT OR UPDATE ON ledger.checks
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_checks_endorsement_guard();
ALTER TABLE ledger.checks ENABLE ALWAYS TRIGGER trg_00_checks_endorsement;

CREATE TRIGGER trg_security_audit_log_immutable
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.security_audit_log
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_security_audit_log_immutable();
ALTER TABLE ledger.security_audit_log ENABLE ALWAYS TRIGGER trg_security_audit_log_immutable;

CREATE TRIGGER trg_security_audit_head_anchors_immutable
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.security_audit_head_anchors
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_security_audit_head_anchors_immutable();
ALTER TABLE ledger.security_audit_head_anchors ENABLE ALWAYS TRIGGER trg_security_audit_head_anchors_immutable;

CREATE TRIGGER trg_vendor_customers_append_only
  BEFORE UPDATE OR DELETE ON ledger.vendor_customers_ledger
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_vendor_customers_append_only();
ALTER TABLE ledger.vendor_customers_ledger ENABLE ALWAYS TRIGGER trg_vendor_customers_append_only;

CREATE TRIGGER trg_statutory_exports_retention
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.statutory_exports
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_retention_delete_block();
ALTER TABLE ledger.statutory_exports ENABLE ALWAYS TRIGGER trg_statutory_exports_retention;

CREATE TRIGGER trg_ap_inbox_files_retention
  BEFORE INSERT OR UPDATE OR DELETE ON ledger.ap_inbox_files
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_retention_delete_block();
ALTER TABLE ledger.ap_inbox_files ENABLE ALWAYS TRIGGER trg_ap_inbox_files_retention;

CREATE TRIGGER trg_shaam_outage_invoice_log_guard
  BEFORE UPDATE OR DELETE ON ledger.shaam_outage_invoice_log
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_shaam_outage_invoice_log_guard();
ALTER TABLE ledger.shaam_outage_invoice_log ENABLE ALWAYS TRIGGER trg_shaam_outage_invoice_log_guard;

-- REG-01 Draft Reserved Fields Guard: DRAFT documents may NEVER carry doc_no, doc_no_numeric, permanent_record_seq, or original_issue_count/at!
CREATE OR REPLACE FUNCTION ledger.tg_documents_draft_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF current_user <> 'il_erp_guard' AND NEW.status = 'DRAFT' AND NEW.import_batch_id IS NULL THEN
    IF NEW.doc_no IS NOT NULL
       OR NEW.doc_no_numeric IS NOT NULL
       OR NEW.permanent_record_seq IS NOT NULL
       OR COALESCE(NEW.original_issue_count, 0) <> 0
       OR NEW.original_issued_at IS NOT NULL THEN
      RAISE EXCEPTION 'DOC_DRAFT_RESERVED_FIELDS_FORBIDDEN: DRAFT documents cannot set doc_no, doc_no_numeric, permanent_record_seq, original_issue_count, or original_issued_at'
        USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_documents_draft_guard
  BEFORE INSERT OR UPDATE ON ledger.documents
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_documents_draft_guard();
ALTER TABLE ledger.documents ENABLE ALWAYS TRIGGER trg_documents_draft_guard;

RESET ROLE;

ALTER FUNCTION ledger.tg_documents_draft_guard() OWNER TO il_erp_guard;

-- Attach immutability trigger on il_erp_guard-owned _guard_internal_keys
CREATE TRIGGER trg_guard_internal_keys_immutable
  BEFORE INSERT OR UPDATE OR DELETE ON ledger._guard_internal_keys
  FOR EACH ROW EXECUTE FUNCTION ledger.tg_guard_internal_keys_immutable();
ALTER TABLE ledger._guard_internal_keys ENABLE ALWAYS TRIGGER trg_guard_internal_keys_immutable;


-- ============================================================================
-- PART 5: GUARDED COMPLIANCE FUNCTIONS & UPGRADED RING 2 GUARDS
-- ============================================================================

-- 5.0 REG-01 Authoritative Server-Side One-Time Original Claim with Guard-Signed HMAC Capability (guarantees ONLY first DB claim returns 'מקור'!)
CREATE OR REPLACE FUNCTION ledger.claim_or_read_document_original(
  p_tenant_id           UUID,
  p_document_id         UUID,
  p_actor_id            UUID,
  p_delivery_mode       TEXT    DEFAULT 'PAPER_ORIGINAL_ONLY',
  p_signing_profile_id  UUID    DEFAULT NULL,
  p_customer_consent_id UUID    DEFAULT NULL,
  p_pdf_sha256          BYTEA   DEFAULT NULL,
  p_pdf_storage_uri     TEXT    DEFAULT NULL
)
RETURNS TABLE (
  claimed_original   BOOLEAN,
  signature_id       UUID,
  original_issued_at TIMESTAMPTZ,
  label_he           TEXT,
  claim_mac_hex      TEXT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_doc        ledger.documents%ROWTYPE;
  v_existing   ledger.document_signatures%ROWTYPE;
  v_sig_id     UUID := ledger.gen_uuid_v7();
  v_now        TIMESTAMPTZ := now();
  v_sig_level  TEXT;
  v_claim_key  BYTEA;
  v_claim_mac  TEXT;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT * INTO v_doc
    FROM ledger.documents
   WHERE tenant_id = p_tenant_id AND id = p_document_id
   FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Document % not found', p_document_id USING ERRCODE = 'P0002';
  END IF;
  IF v_doc.status <> 'FINALIZED' THEN
    RAISE EXCEPTION 'CLAIM_ORIGINAL_REQUIRES_FINALIZED: Document % has status %', p_document_id, v_doc.status
      USING ERRCODE = '23514';
  END IF;

  SELECT * INTO v_existing
    FROM ledger.document_signatures
   WHERE tenant_id = p_tenant_id AND document_id = p_document_id;

  IF FOUND THEN
    RETURN QUERY SELECT false, v_existing.id, v_existing.original_issued_at, 'העתק'::text, NULL::text;
    RETURN;
  END IF;

  IF p_delivery_mode IN ('DIGITAL_CERTIFIED','DIGITAL_SECURE') THEN
    IF p_pdf_sha256 IS NULL OR octet_length(p_pdf_sha256) <> 32 OR length(btrim(COALESCE(p_pdf_storage_uri, ''))) < 5 THEN
      RAISE EXCEPTION 'ESIGN_DIGITAL_ARTIFACT_REQUIRED: Digital delivery mode % requires 32-byte p_pdf_sha256 and non-empty p_pdf_storage_uri',
        p_delivery_mode
        USING ERRCODE = '23514';
    END IF;
  END IF;

  v_sig_level := CASE
    WHEN p_delivery_mode = 'DIGITAL_CERTIFIED' THEN 'CERTIFIED_PADES'
    WHEN p_delivery_mode = 'DIGITAL_SECURE'    THEN 'SECURE_PADES'
    ELSE NULL
  END;

  INSERT INTO ledger.document_signatures (
    id, tenant_id, document_id, customer_id, signing_status,
    signing_profile_id, signature_level_snapshot, delivery_mode,
    pdf_original_sha256, pdf_storage_uri, customer_consent_id,
    original_issued_at, original_issued_by
  ) VALUES (
    v_sig_id, p_tenant_id, p_document_id, v_doc.customer_id,
    CASE WHEN p_delivery_mode = 'PAPER_ORIGINAL_ONLY' THEN 'PAPER_ISSUED' ELSE 'SIGNED' END,
    p_signing_profile_id, v_sig_level, p_delivery_mode,
    p_pdf_sha256, p_pdf_storage_uri, p_customer_consent_id,
    v_now, p_actor_id
  );

  v_claim_key := ledger._get_or_create_guard_key(p_tenant_id, 'ORIGINAL_CLAIM_CAPABILITY');
  v_claim_mac := encode(
    hmac(
      convert_to(
        p_tenant_id::text || '|' || p_document_id::text || '|' || v_sig_id::text || '|' ||
        to_char(v_now AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') || '|מקור',
        'UTF8'
      ),
      v_claim_key,
      'sha256'
    ),
    'hex'
  );

  RETURN QUERY SELECT true, v_sig_id, v_now, 'מקור'::text, v_claim_mac;
END;
$$;
ALTER FUNCTION ledger.claim_or_read_document_original(UUID, UUID, UUID, TEXT, UUID, UUID, BYTEA, TEXT) OWNER TO il_erp_guard;

-- 5.0b REG-01 Server-Side Verifier for Original Claim HMAC Capability
CREATE OR REPLACE FUNCTION ledger.verify_original_claim_mac(
  p_tenant_id          UUID,
  p_document_id        UUID,
  p_signature_id       UUID,
  p_original_issued_at TIMESTAMPTZ,
  p_claim_mac_hex      TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_claim_key  BYTEA;
  v_exp_mac    TEXT;
  v_sig_exists BOOLEAN;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  IF p_claim_mac_hex IS NULL OR p_claim_mac_hex !~ '^[0-9a-fA-F]{64}$' THEN
    RETURN false;
  END IF;

  SELECT EXISTS (
    SELECT 1 FROM ledger.document_signatures ds
     WHERE ds.tenant_id = p_tenant_id
       AND ds.id = p_signature_id
       AND ds.document_id = p_document_id
       AND ds.original_issued_at = p_original_issued_at
  ) INTO v_sig_exists;
  IF NOT v_sig_exists THEN
    RETURN false;
  END IF;

  SELECT key_bytes INTO v_claim_key
    FROM ledger._guard_internal_keys
   WHERE tenant_id = p_tenant_id AND key_purpose = 'ORIGINAL_CLAIM_CAPABILITY';
  IF NOT FOUND THEN
    RETURN false;
  END IF;

  v_exp_mac := encode(
    hmac(
      convert_to(
        p_tenant_id::text || '|' || p_document_id::text || '|' || p_signature_id::text || '|' ||
        to_char(p_original_issued_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') || '|מקור',
        'UTF8'
      ),
      v_claim_key,
      'sha256'
    ),
    'hex'
  );
  RETURN lower(p_claim_mac_hex) = v_exp_mac;
END;
$$;
ALTER FUNCTION ledger.verify_original_claim_mac(UUID, UUID, UUID, TIMESTAMPTZ, TEXT) OWNER TO il_erp_guard;

-- 5.1 REG-01 Annex E(a)(5): Sequence Integrity Auditor across ALL document series, permanent_record_seq & journal entry sequences!
--     Checks 1..GREATEST(MAX(num), last_number) to detect leading, mid, AND trailing gaps + fixed LIMIT 20 sub-select!
CREATE OR REPLACE FUNCTION ledger.check_sequence_integrity(p_tenant_id UUID)
RETURNS TABLE (
  sequence_kind    TEXT,
  series_label     TEXT,
  expected_count   BIGINT,
  actual_count     BIGINT,
  gap_count        BIGINT,
  duplicate_count  BIGINT,
  min_number       BIGINT,
  max_number       BIGINT,
  status           TEXT,
  sample_anomalies BIGINT[]
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  -- (a) Every document_series: expected range = 1 .. GREATEST(MAX(issued), ds.last_number)
  RETURN QUERY
  WITH series_nums AS (
    SELECT
      ds.id AS series_id,
      ds.doc_type || ':' || ds.series_code AS label,
      ds.last_number::BIGINT AS counter_last,
      d.doc_no_numeric AS num
    FROM ledger.document_series ds
    LEFT JOIN ledger.documents d
      ON d.tenant_id = ds.tenant_id
     AND d.series_id = ds.id
     AND d.status <> 'DRAFT'
     AND d.doc_no_numeric IS NOT NULL
     AND d.import_batch_id IS NULL
    WHERE ds.tenant_id = p_tenant_id
  ),
  series_stats AS (
    SELECT
      series_id,
      label,
      MAX(counter_last)::BIGINT AS counter_last,
      COUNT(num)::BIGINT AS actual_cnt,
      COUNT(DISTINCT num)::BIGINT AS distinct_cnt,
      MIN(num)::BIGINT AS min_n,
      MAX(num)::BIGINT AS max_n,
      GREATEST(COALESCE(MAX(num), 0), MAX(counter_last))::BIGINT AS expected_max
    FROM series_nums
    GROUP BY series_id, label
  ),
  series_gaps AS (
    SELECT
      ss.series_id,
      CASE
        WHEN ss.expected_max = 0 THEN ARRAY[]::BIGINT[]
        ELSE COALESCE((
          SELECT array_agg(m.g ORDER BY m.g)
            FROM (
              SELECT g
                FROM generate_series(1::BIGINT, ss.expected_max) AS g
               WHERE NOT EXISTS (
                 SELECT 1 FROM series_nums sn WHERE sn.series_id = ss.series_id AND sn.num = g
               )
               ORDER BY g
               LIMIT 20
            ) m
        ), ARRAY[]::BIGINT[])
      END AS missing_arr
    FROM series_stats ss
  )
  SELECT
    'DOCUMENT_SERIES'::TEXT,
    ss.label,
    ss.expected_max,
    ss.actual_cnt,
    GREATEST(ss.expected_max - ss.distinct_cnt, 0)::BIGINT,
    (ss.actual_cnt - ss.distinct_cnt)::BIGINT,
    ss.min_n,
    ss.expected_max,
    CASE
      WHEN ss.expected_max = 0 THEN 'EMPTY_OK'
      WHEN ss.expected_max = ss.distinct_cnt AND ss.actual_cnt = ss.distinct_cnt THEN 'OK'
      ELSE 'ANOMALY_DETECTED'
    END,
    sg.missing_arr
  FROM series_stats ss
  JOIN series_gaps sg ON sg.series_id = ss.series_id

  UNION ALL

  -- (b) Tenant-wide Permanent Record Sequence (documents.permanent_record_seq: 1..GREATEST(MAX, counter))
  SELECT
    'PERMANENT_RECORD_SEQ'::TEXT,
    'TENANT_PERMANENT_FILE'::TEXT,
    ps.expected_max,
    ps.actual_cnt,
    GREATEST(ps.expected_max - ps.distinct_cnt, 0)::BIGINT,
    (ps.actual_cnt - ps.distinct_cnt)::BIGINT,
    ps.min_n,
    ps.expected_max,
    CASE
      WHEN ps.expected_max = 0 THEN 'EMPTY_OK'
      WHEN ps.expected_max = ps.distinct_cnt AND ps.actual_cnt = ps.distinct_cnt THEN 'OK'
      ELSE 'ANOMALY_DETECTED'
    END,
    CASE
      WHEN ps.expected_max = 0 THEN ARRAY[]::BIGINT[]
      ELSE COALESCE((
        SELECT array_agg(m.g ORDER BY m.g)
          FROM (
            SELECT g
              FROM generate_series(1::BIGINT, ps.expected_max) AS g
             WHERE NOT EXISTS (
               SELECT 1 FROM ledger.documents d2
                WHERE d2.tenant_id = p_tenant_id
                  AND d2.status <> 'DRAFT'
                  AND d2.permanent_record_seq = g
             )
             ORDER BY g
             LIMIT 20
          ) m
      ), ARRAY[]::BIGINT[])
    END
  FROM (
    SELECT
      COUNT(d.permanent_record_seq)::BIGINT AS actual_cnt,
      COUNT(DISTINCT d.permanent_record_seq)::BIGINT AS distinct_cnt,
      MIN(d.permanent_record_seq)::BIGINT AS min_n,
      GREATEST(
        COALESCE(MAX(d.permanent_record_seq), 0),
        COALESCE((SELECT c.last_seq FROM ledger.tenant_permanent_record_counters c WHERE c.tenant_id = p_tenant_id), 0)
      )::BIGINT AS expected_max
    FROM ledger.documents d
    WHERE d.tenant_id = p_tenant_id
      AND d.status <> 'DRAFT'
      AND d.permanent_record_seq IS NOT NULL
      AND d.import_batch_id IS NULL
  ) ps

  UNION ALL

  -- (c) Journal entries tenant-wide monotonic entry_no integrity (1..GREATEST(MAX(entry_no), sequence_counters['JE']))
  SELECT
    'JOURNAL_ENTRIES'::TEXT,
    'ALL'::TEXT,
    je_s.expected_max,
    je_s.actual_cnt,
    GREATEST(je_s.expected_max - je_s.distinct_cnt, 0)::BIGINT,
    (je_s.actual_cnt - je_s.distinct_cnt)::BIGINT,
    je_s.min_n,
    je_s.expected_max,
    CASE
      WHEN je_s.expected_max = 0 THEN 'EMPTY_OK'
      WHEN je_s.expected_max = je_s.distinct_cnt AND je_s.actual_cnt = je_s.distinct_cnt THEN 'OK'
      ELSE 'ANOMALY_DETECTED'
    END,
    CASE
      WHEN je_s.expected_max = 0 THEN ARRAY[]::BIGINT[]
      ELSE COALESCE((
        SELECT array_agg(m.g ORDER BY m.g)
          FROM (
            SELECT g
              FROM generate_series(1::BIGINT, je_s.expected_max) AS g
             WHERE NOT EXISTS (
               SELECT 1 FROM ledger.journal_entries je2
                WHERE je2.tenant_id = p_tenant_id
                  AND je2.status = 'POSTED'
                  AND je2.import_batch_id IS NULL
                  AND je2.entry_no = g
             )
             ORDER BY g
             LIMIT 20
          ) m
      ), ARRAY[]::BIGINT[])
    END
  FROM (
    SELECT
      COUNT(je.entry_no)::BIGINT AS actual_cnt,
      COUNT(DISTINCT je.entry_no)::BIGINT AS distinct_cnt,
      MIN(je.entry_no)::BIGINT AS min_n,
      GREATEST(
        COALESCE(MAX(je.entry_no), 0),
        COALESCE((SELECT sc.last_value FROM ledger.sequence_counters sc WHERE sc.tenant_id = p_tenant_id AND sc.scope_key = 'JE'), 0)
      )::BIGINT AS expected_max
    FROM ledger.journal_entries je
    WHERE je.tenant_id = p_tenant_id
      AND je.status = 'POSTED'
      AND je.entry_no IS NOT NULL
      AND je.import_batch_id IS NULL
  ) je_s;
END;
$$;
ALTER FUNCTION ledger.check_sequence_integrity(UUID) OWNER TO il_erp_guard;

-- 5.1b REG-02 Write-Once Recipient/Courier Signature Capture on FINALIZED 200/205/400/405
CREATE OR REPLACE FUNCTION ledger.confirm_document_delivery_signature(
  p_tenant_id   UUID,
  p_doc_id      UUID,
  p_signer_name VARCHAR(80),
  p_ack_ref     VARCHAR(120),
  p_actor_id    UUID
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_doc        ledger.documents%ROWTYPE;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  IF COALESCE(btrim(p_signer_name), '') = '' AND COALESCE(btrim(p_ack_ref), '') = '' THEN
    RAISE EXCEPTION 'RECIPIENT_SIGNER_REQUIRED: Must provide recipient_signer_name or electronic ack ref'
      USING ERRCODE = '23514';
  END IF;

  SELECT * INTO v_doc FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id FOR UPDATE;
  IF NOT FOUND OR v_doc.status <> 'FINALIZED' OR v_doc.doc_type NOT IN ('200','205','400','405') THEN
    RAISE EXCEPTION 'DELIVERY_SIGN_INVALID_DOC: Expected FINALIZED 200/205/400/405 (got % / %)',
      COALESCE(v_doc.doc_type, 'NULL'), COALESCE(v_doc.status, 'NULL')
      USING ERRCODE = '23514';
  END IF;
  IF v_doc.recipient_signed_at IS NOT NULL THEN
    RAISE EXCEPTION 'DELIVERY_SIGNATURE_ALREADY_CAPTURED: Recipient signature is write-once'
      USING ERRCODE = '42501';
  END IF;

  UPDATE ledger.documents
     SET recipient_signer_name = COALESCE(NULLIF(btrim(p_signer_name), ''), recipient_signer_name),
         recipient_ack_ref     = COALESCE(NULLIF(btrim(p_ack_ref), ''), recipient_ack_ref),
         recipient_signed_at   = now()
   WHERE tenant_id = p_tenant_id AND id = p_doc_id;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'DOC_RECIPIENT_SIGNED', 'documents', p_doc_id, p_actor_id, NULL, NULL,
    jsonb_build_object('signer_name', p_signer_name, 'ack_ref', p_ack_ref)
  );
END;
$$;
ALTER FUNCTION ledger.confirm_document_delivery_signature(UUID, UUID, VARCHAR(80), VARCHAR(120), UUID) OWNER TO il_erp_guard;

-- 5.2 REG-02 Instruction 19(c): Business Bank Account Completeness Validator (Forward AND Reverse Check!)
CREATE OR REPLACE FUNCTION ledger.check_bank_accounts_completeness(p_tenant_id UUID)
RETURNS TABLE (
  total_active_bank_accounts INTEGER,
  unlinked_or_inactive_gl    INTEGER,
  unregistered_bank_gl_count INTEGER,
  status                     TEXT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant    UUID := ledger.current_tenant_id();
  v_total         INTEGER;
  v_bad           INTEGER;
  v_unreg_gl      INTEGER;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  -- Forward check: registered bank accounts point to active ASSET GL accounts
  SELECT COUNT(*)::int,
         COUNT(*) FILTER (WHERE ga.id IS NULL OR NOT ga.is_active OR ga.account_class <> 'ASSET')::int
    INTO v_total, v_bad
    FROM ledger.business_bank_accounts bba
    LEFT JOIN ledger.gl_accounts ga
      ON ga.tenant_id = bba.tenant_id AND ga.id = bba.gl_account_id
   WHERE bba.tenant_id = p_tenant_id
     AND bba.is_active = true;

  -- Reverse check: every active BANK GL account in Chart of Accounts (by subledger_kind OR system_role) must be registered!
  SELECT COUNT(*)::int
    INTO v_unreg_gl
    FROM ledger.gl_accounts ga
   WHERE ga.tenant_id = p_tenant_id
     AND ga.is_active = true
     AND (ga.subledger_kind = 'BANK' OR ga.system_role IN ('BANK_MAIN', 'BANK_FOREIGN', 'BANK_USD', 'BANK_EUR'))
     AND NOT EXISTS (
       SELECT 1 FROM ledger.business_bank_accounts bba
        WHERE bba.tenant_id = ga.tenant_id
          AND bba.gl_account_id = ga.id
          AND bba.is_active = true
     );

  RETURN QUERY SELECT v_total, v_bad, v_unreg_gl,
    CASE WHEN v_total > 0 AND v_bad = 0 AND v_unreg_gl = 0 THEN 'OK'
         WHEN v_total = 0 THEN 'NO_BANK_ACCOUNTS_REGISTERED'
         WHEN v_unreg_gl > 0 THEN 'INCOMPLETE_UNREGISTERED_BANK_GL'
         ELSE 'INCOMPLETE_GL_LINKAGE' END;
END;
$$;
ALTER FUNCTION ledger.check_bank_accounts_completeness(UUID) OWNER TO il_erp_guard;

-- 5.2b REG-03 s.25(g2): Authoritative Guarded AP Inbox Signature Verification Recorder (il_erp_sig_verifier ONLY!)
CREATE OR REPLACE FUNCTION ledger.record_ap_inbox_signature_verification(
  p_tenant_id        UUID,
  p_ap_inbox_file_id UUID,
  p_evidence_jsonb   JSONB,
  p_actor_id         UUID
)
RETURNS TEXT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant     UUID := ledger.current_tenant_id();
  v_file           ledger.ap_inbox_files%ROWTYPE;
  v_status         TEXT;
  v_subject        TEXT;
  v_issuer         TEXT;
  v_file_hash_hex  TEXT;
  v_ev_hash_hex    TEXT;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  IF p_evidence_jsonb IS NULL OR jsonb_typeof(p_evidence_jsonb) <> 'object' THEN
    RAISE EXCEPTION 'AP_SIG_EVIDENCE_REQUIRED: Must supply cryptographic verification evidence JSON'
      USING ERRCODE = '23514';
  END IF;

  SELECT * INTO v_file
    FROM ledger.ap_inbox_files
   WHERE tenant_id = p_tenant_id AND id = p_ap_inbox_file_id
   FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'ap_inbox_files % not found', p_ap_inbox_file_id USING ERRCODE = 'P0002';
  END IF;

  -- Cryptographically bind verifiedFileSha256Hex to stored ap_inbox_files.file_sha256!
  v_file_hash_hex := lower(encode(v_file.file_sha256, 'hex'));
  v_ev_hash_hex   := lower(btrim(COALESCE(p_evidence_jsonb->>'verifiedFileSha256Hex', '')));
  IF v_ev_hash_hex !~ '^[0-9a-f]{64}$' OR v_ev_hash_hex <> v_file_hash_hex THEN
    RAISE EXCEPTION 'AP_SIG_FILE_HASH_MISMATCH: verifiedFileSha256Hex (%) does not match stored ap_inbox_files.file_sha256 (%)',
      COALESCE(NULLIF(v_ev_hash_hex, ''), 'MISSING'), v_file_hash_hex
      USING ERRCODE = '23514';
  END IF;

  -- Compute authoritative status strictly from verifier evidence fields (never blind status trust!)
  v_subject := p_evidence_jsonb->>'certSubject';
  v_issuer  := p_evidence_jsonb->>'certIssuer';

  IF COALESCE((p_evidence_jsonb->>'hasSignature')::boolean, false) = false THEN
    v_status := 'UNSIGNED';
  ELSIF COALESCE((p_evidence_jsonb->>'byteRangeHashValid')::boolean, false) = false THEN
    v_status := 'TAMPERED_HASH';
  ELSIF COALESCE((p_evidence_jsonb->>'revoked')::boolean, false) = true THEN
    v_status := 'REVOKED_CERT';
  ELSIF COALESCE((p_evidence_jsonb->>'tsaTimeWithinCertValidity')::boolean, false) = false THEN
    v_status := 'EXPIRED_CERT';
  ELSIF COALESCE((p_evidence_jsonb->>'caChainValid')::boolean, false) = false
     OR COALESCE((p_evidence_jsonb->>'tsaSignatureValid')::boolean, false) = false THEN
    v_status := 'INVALID_SIGNATURE';
  ELSIF COALESCE((p_evidence_jsonb->>'isQualifiedQcStatement')::boolean, false) = true THEN
    v_status := 'VALID_QUALIFIED';
  ELSE
    v_status := 'VALID_SECURE';
  END IF;

  -- Require full cryptographic proof attributes for any VALID_* outcome!
  IF v_status IN ('VALID_QUALIFIED', 'VALID_SECURE') THEN
    IF COALESCE(p_evidence_jsonb->>'caPinSha256', '') !~ '^[0-9a-fA-F]{64}$'
       OR COALESCE(p_evidence_jsonb->>'cmsDigestHex', '') !~ '^[0-9a-fA-F]{64}$'
       OR length(btrim(COALESCE(p_evidence_jsonb->>'tsaTimeIso', ''))) < 10
       OR length(btrim(COALESCE(v_subject, ''))) < 2
       OR length(btrim(COALESCE(v_issuer, ''))) < 2 THEN
      RAISE EXCEPTION 'AP_SIG_CRYPTO_EVIDENCE_INCOMPLETE: Valid signature verdict requires caPinSha256 (64-hex), cmsDigestHex (64-hex), tsaTimeIso, certSubject, and certIssuer'
        USING ERRCODE = '23514';
    END IF;
    -- REG-03 Fail-Closed LIVE CA Pinning: LIVE tenant MUST match an active PRODUCTION SPKI pin (never skip when registry is empty!)
    IF (SELECT environment FROM ledger.tenants WHERE id = p_tenant_id) = 'LIVE'
       AND NOT EXISTS (
         SELECT 1 FROM ledger.qualified_ca_spki_pins
          WHERE spki_sha256_hex = lower(btrim(p_evidence_jsonb->>'caPinSha256'))
            AND environment_scope = 'PRODUCTION'
            AND is_active = true
       ) THEN
      RAISE EXCEPTION 'AP_SIG_UNPINNED_CA_SPKI: LIVE tenant requires caPinSha256 (%) to match an active PRODUCTION pin in ledger.qualified_ca_spki_pins',
        lower(btrim(p_evidence_jsonb->>'caPinSha256'))
        USING ERRCODE = '23514';
    END IF;
  END IF;

  UPDATE ledger.ap_inbox_files
     SET supplier_sig_verify_status  = v_status,
         supplier_sig_verified_at    = now(),
         supplier_sig_cert_subject   = v_subject,
         supplier_sig_cert_issuer    = v_issuer,
         supplier_sig_verify_details = p_evidence_jsonb
   WHERE tenant_id = p_tenant_id AND id = p_ap_inbox_file_id;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'AP_SUPPLIER_SIG_VERIFIED', 'ap_inbox_files', p_ap_inbox_file_id,
    p_actor_id, NULL, NULL,
    jsonb_build_object(
      'status', v_status,
      'issuer', v_issuer,
      'verified_file_sha256', v_file_hash_hex,
      'ca_pin_sha256', p_evidence_jsonb->>'caPinSha256'
    )
  );
  RETURN v_status;
END;
$$;
ALTER FUNCTION ledger.record_ap_inbox_signature_verification(UUID, UUID, JSONB, UUID) OWNER TO il_erp_guard;

-- 5.3 REG-04 Annex F & G: Annual Return s.131 Recorder, Posted-Doc Scanned Archive Creator, Dual-Qualified Reviewer & Paper Destruction Guard
CREATE OR REPLACE FUNCTION ledger.record_annual_return_s131(
  p_tenant_id               UUID,
  p_tax_year                SMALLINT,
  p_form_type               TEXT,
  p_submission_receipt_ref  VARCHAR(80),
  p_actor_id                UUID,
  p_submission_proof_sha256 BYTEA DEFAULT NULL,
  p_approval_token_id       UUID  DEFAULT NULL
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant    UUID := ledger.current_tenant_id();
  v_tenant_env    TEXT;
  v_session_actor UUID;
  v_tok           RECORD;
  v_id            UUID := ledger.gen_uuid_v7();
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  SELECT environment INTO v_tenant_env FROM ledger.tenants WHERE id = p_tenant_id;
  IF length(btrim(COALESCE(p_submission_receipt_ref, ''))) < 6 THEN
    RAISE EXCEPTION 'S131_RECEIPT_REF_INVALID: Section 131 filing requires a valid ITA submission_receipt_ref (>=6 chars)'
      USING ERRCODE = '23514';
  END IF;
  IF p_submission_proof_sha256 IS NOT NULL AND octet_length(p_submission_proof_sha256) <> 32 THEN
    RAISE EXCEPTION 'S131_PROOF_HASH_INVALID: submission_proof_sha256 must be 32 bytes'
      USING ERRCODE = '23514';
  END IF;
  -- REG-04 Annex F: In LIVE, Section 131 filing requires a guard-verified session actor + BOTH a 32-byte ITA receipt artifact hash
  -- AND a validated, unconsumed, second-person FILE_ANNUAL_RETURN_S131 approval token bound to tenant & proof hash!
  IF v_tenant_env = 'LIVE' THEN
    v_session_actor := ledger.current_verified_session_actor(p_tenant_id);
    IF v_session_actor IS NULL THEN
      RAISE EXCEPTION 'SECURITY_ACTOR_CONTEXT_MISSING: LIVE Section 131 filing requires ledger.bind_authenticated_session()'
        USING ERRCODE = '42501';
    END IF;
    IF p_actor_id IS NULL OR p_actor_id <> v_session_actor THEN
      RAISE EXCEPTION 'SECURITY_ACTOR_SPOOFING_REJECTED: Caller actor_id does not match guard-verified session actor'
        USING ERRCODE = '42501';
    END IF;
    IF p_submission_proof_sha256 IS NULL OR p_approval_token_id IS NULL THEN
      RAISE EXCEPTION 'S131_EVIDENCE_AND_APPROVAL_REQUIRED: LIVE Section 131 filing requires BOTH a 32-byte ITA submission_proof_sha256 artifact hash AND a second-person FILE_ANNUAL_RETURN_S131 approval_token_id'
        USING ERRCODE = '23514';
    END IF;
  END IF;
  IF p_approval_token_id IS NOT NULL THEN
    SELECT action_type, target_id, payload_sha256, approved_by, consumed_at, expires_at
      INTO v_tok
      FROM ledger.approval_tokens
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
     FOR UPDATE;
    IF NOT FOUND
       OR v_tok.action_type <> 'FILE_ANNUAL_RETURN_S131'
       OR v_tok.target_id <> p_tenant_id
       OR v_tok.consumed_at IS NOT NULL
       OR v_tok.expires_at <= now()
       OR v_tok.approved_by = COALESCE(v_session_actor, p_actor_id) THEN
      RAISE EXCEPTION 'S131_APPROVAL_TOKEN_INVALID: Section 131 approval token must be an active, unconsumed, second-person FILE_ANNUAL_RETURN_S131 token for this tenant'
        USING ERRCODE = '42501';
    END IF;
    IF p_submission_proof_sha256 IS NOT NULL
       AND v_tok.payload_sha256 <> digest(
         convert_to(p_tenant_id::text || '|' || p_tax_year::text || '|' || p_form_type || '|' || encode(p_submission_proof_sha256, 'hex'), 'UTF8'),
         'sha256'
       ) THEN
      RAISE EXCEPTION 'S131_APPROVAL_TOKEN_PAYLOAD_MISMATCH: Section 131 approval token payload_sha256 does not bind to (tenant, tax_year, form_type, submission_proof_sha256)'
        USING ERRCODE = '42501';
    END IF;
    UPDATE ledger.approval_tokens SET consumed_at = now()
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;
  END IF;
  INSERT INTO ledger.annual_tax_return_filings (
    id, tenant_id, tax_year, form_type, filing_status, submission_receipt_ref,
    submission_proof_sha256, approval_token_id, filed_at, filed_by
  ) VALUES (
    v_id, p_tenant_id, p_tax_year, p_form_type, 'FILED', btrim(p_submission_receipt_ref),
    p_submission_proof_sha256, p_approval_token_id, now(), p_actor_id
  );
  PERFORM ledger.append_audit_event(
    p_tenant_id, 'ANNUAL_RETURN_S131_FILED', 'annual_tax_return_filings', v_id,
    p_actor_id, NULL, NULL, jsonb_build_object(
      'tax_year', p_tax_year, 'form_type', p_form_type, 'receipt', btrim(p_submission_receipt_ref),
      'proof_sha256', CASE WHEN p_submission_proof_sha256 IS NOT NULL THEN encode(p_submission_proof_sha256, 'hex') ELSE NULL END,
      'approval_token_id', p_approval_token_id
    )
  );
  RETURN v_id;
END;
$$;
ALTER FUNCTION ledger.record_annual_return_s131(UUID, SMALLINT, TEXT, VARCHAR(80), UUID, BYTEA, UUID) OWNER TO il_erp_guard;

-- Helper: Guard/VendorAdmin-only WORM Verifier HMAC Key Registrar (REG-04 LIVE WORM anti-spoofing!)
CREATE OR REPLACE FUNCTION ledger.set_worm_verifier_hmac_key(p_hmac_secret BYTEA)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  IF p_hmac_secret IS NULL OR octet_length(p_hmac_secret) <> 32 THEN
    RAISE EXCEPTION 'ANNEX_G_WORM_HMAC_KEY_INVALID: HMAC secret must be exactly 32 bytes'
      USING ERRCODE = '23514';
  END IF;
  INSERT INTO ledger.worm_verifier_hmac_keys (id, hmac_secret, rotated_at)
  VALUES (1, p_hmac_secret, now())
  ON CONFLICT (id) DO UPDATE
    SET hmac_secret = EXCLUDED.hmac_secret,
        rotated_at  = now();
END;
$$;
ALTER FUNCTION ledger.set_worm_verifier_hmac_key(BYTEA) OWNER TO il_erp_guard;

-- Helper: Guard/VendorAdmin-only Qualified CA SPKI Pin Registrar (REG-03/04)
CREATE OR REPLACE FUNCTION ledger.register_qualified_ca_spki_pin(
  p_spki_sha256_hex      CHAR(64),
  p_ca_authority_name    TEXT,
  p_qualified_policy_oid TEXT,
  p_environment_scope    TEXT DEFAULT 'PRODUCTION',
  p_is_active            BOOLEAN DEFAULT true
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
BEGIN
  INSERT INTO ledger.qualified_ca_spki_pins (
    spki_sha256_hex, ca_authority_name, qualified_policy_oid, environment_scope, is_active
  ) VALUES (
    lower(btrim(p_spki_sha256_hex)), btrim(p_ca_authority_name), btrim(p_qualified_policy_oid), p_environment_scope, p_is_active
  )
  ON CONFLICT (spki_sha256_hex) DO UPDATE
    SET ca_authority_name    = EXCLUDED.ca_authority_name,
        qualified_policy_oid = EXCLUDED.qualified_policy_oid,
        environment_scope    = EXCLUDED.environment_scope,
        is_active            = EXCLUDED.is_active;
END;
$$;
ALTER FUNCTION ledger.register_qualified_ca_spki_pin(CHAR(64), TEXT, TEXT, TEXT, BOOLEAN) OWNER TO il_erp_guard;

CREATE OR REPLACE FUNCTION ledger.create_scanned_document_archive(
  p_tenant_id                 UUID,
  p_ap_inbox_file_id          UUID,
  p_linked_document_id        UUID,
  p_tax_year                  SMALLINT,
  p_watermark_text_he         TEXT,
  p_watermarked_storage_uri   TEXT,
  p_watermarked_sha256        BYTEA,
  p_scanner_user_id           UUID,
  p_scanner_qualified_sig_ref TEXT,
  p_scanner_sig_evidence      JSONB
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant       UUID := ledger.current_tenant_id();
  v_doc              ledger.documents%ROWTYPE;
  v_inbox            ledger.ap_inbox_files%ROWTYPE;
  v_tenant_env       TEXT;
  v_ca_pin_hex       TEXT;
  v_scanner_sub      TEXT;
  v_scanner_user_nid TEXT;
  v_raw_hex          TEXT;
  v_id               UUID := ledger.gen_uuid_v7();
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT environment INTO v_tenant_env FROM ledger.tenants WHERE id = p_tenant_id;

  -- REG-04 Annex F Source-Paper Binding: ap_inbox_files MUST belong to tenant, be marked is_scanned_paper = true,
  -- and bind raw_scan_sha256 = ap_inbox_files.file_sha256!
  SELECT * INTO v_inbox FROM ledger.ap_inbox_files WHERE tenant_id = p_tenant_id AND id = p_ap_inbox_file_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ANNEX_F_AP_INBOX_FILE_NOT_FOUND: Source AP inbox file % not found for tenant', p_ap_inbox_file_id
      USING ERRCODE = 'P0002';
  END IF;
  IF v_inbox.is_scanned_paper IS DISTINCT FROM true THEN
    RAISE EXCEPTION 'ANNEX_F_NOT_SCANNED_PAPER: AP inbox file % must have is_scanned_paper = true to enter scanned archive', p_ap_inbox_file_id
      USING ERRCODE = '23514';
  END IF;

  -- REG-04 Annex F: Source paper document MUST first be recorded/posted in the books (status='FINALIZED') AND match p_tax_year!
  SELECT * INTO v_doc FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_linked_document_id;
  IF NOT FOUND OR v_doc.status <> 'FINALIZED' THEN
    RAISE EXCEPTION 'ANNEX_F_DOC_NOT_BOOKED: Paper document must be recorded in the books (FINALIZED) before scanning archive (status=%)',
      COALESCE(v_doc.status, 'NOT_FOUND')
      USING ERRCODE = '23514';
  END IF;
  IF EXTRACT(YEAR FROM v_doc.doc_date)::smallint <> p_tax_year THEN
    RAISE EXCEPTION 'ANNEX_F_TAX_YEAR_MISMATCH: Scanned archive tax_year (%) must match linked document doc_date year (%)',
      p_tax_year, EXTRACT(YEAR FROM v_doc.doc_date)::smallint
      USING ERRCODE = '23514';
  END IF;

  -- Require cryptographically verified qualified scanner signature evidence bound to raw_scan_sha256 -> watermarked_sha256 + certSubjectId!
  v_scanner_sub := btrim(COALESCE(p_scanner_sig_evidence->>'certSubjectId', ''));
  IF p_scanner_sig_evidence IS NULL OR jsonb_typeof(p_scanner_sig_evidence) <> 'object'
     OR COALESCE(p_scanner_sig_evidence->>'status', '') <> 'VALID_QUALIFIED'
     OR COALESCE((p_scanner_sig_evidence->>'hasScannedWatermark')::boolean, false) <> true
     OR COALESCE((p_scanner_sig_evidence->>'byteRangeHashValid')::boolean, false) <> true
     OR COALESCE((p_scanner_sig_evidence->>'caChainValid')::boolean, false) <> true
     OR COALESCE((p_scanner_sig_evidence->>'tsaSignatureValid')::boolean, false) <> true
     OR COALESCE((p_scanner_sig_evidence->>'isQualifiedQcStatement')::boolean, false) <> true
     OR COALESCE(p_scanner_sig_evidence->>'caPinSha256', '') !~ '^[0-9a-fA-F]{64}$'
     OR COALESCE(p_scanner_sig_evidence->>'cmsDigestHex', '') !~ '^[0-9a-fA-F]{64}$'
     OR length(btrim(COALESCE(p_scanner_sig_evidence->>'certSerialNumber', ''))) < 1
     OR length(v_scanner_sub) < 1
     OR length(btrim(COALESCE(p_scanner_sig_evidence->>'tsaTimeIso', ''))) < 10 THEN
    RAISE EXCEPTION 'ANNEX_F_QUALIFIED_SCANNER_SIG_REQUIRED: Scanner signature must include full cryptographic VALID_QUALIFIED verification proof (caPinSha256, cmsDigestHex, certSerialNumber, certSubjectId, tsaTimeIso, byteRange/CA/TSA/QC checks, and visible scanned watermark)'
      USING ERRCODE = '23514';
  END IF;

  -- REG-04 Annex F Mandatory Source Scan Binding: rawScanSha256Hex MUST be present and match ap_inbox_files.file_sha256!
  v_raw_hex := lower(btrim(COALESCE(p_scanner_sig_evidence->>'rawScanSha256Hex', '')));
  IF v_raw_hex !~ '^[0-9a-f]{64}$' OR v_raw_hex <> lower(encode(v_inbox.file_sha256, 'hex')) THEN
    RAISE EXCEPTION 'ANNEX_F_RAW_SCAN_HASH_MISMATCH: Scanner rawScanSha256Hex (%) must be 64-hex and match ap_inbox_files.file_sha256 (%)',
      COALESCE(NULLIF(v_raw_hex, ''), 'MISSING'), lower(encode(v_inbox.file_sha256, 'hex'))
      USING ERRCODE = '23514';
  END IF;

  -- REG-04 Annex F Trusted User Identity Binding: In LIVE, scanner certificate subject ID MUST match ledger.users.national_id!
  SELECT national_id INTO v_scanner_user_nid FROM ledger.users WHERE tenant_id = p_tenant_id AND id = p_scanner_user_id;
  IF v_tenant_env = 'LIVE'
     AND (v_scanner_user_nid IS NULL OR lower(btrim(v_scanner_user_nid)) <> lower(v_scanner_sub)) THEN
    RAISE EXCEPTION 'ANNEX_F_SCANNER_USER_IDENTITY_MISMATCH: Scanner certificate subject ID (%) does not match trusted user national_id', v_scanner_sub
      USING ERRCODE = '42501';
  END IF;

  IF lower(btrim(COALESCE(p_scanner_sig_evidence->>'verifiedFileSha256Hex', ''))) <> lower(encode(p_watermarked_sha256, 'hex')) THEN
    RAISE EXCEPTION 'ANNEX_F_SCANNER_HASH_MISMATCH: Scanner verifiedFileSha256Hex does not match p_watermarked_sha256'
      USING ERRCODE = '23514';
  END IF;

  v_ca_pin_hex := lower(btrim(COALESCE(p_scanner_sig_evidence->>'caPinSha256', '')));
  -- REG-03/04 Fail-Closed LIVE CA Pinning: NEVER skip when qualified_ca_spki_pins is empty!
  IF v_tenant_env = 'LIVE'
     AND NOT EXISTS (SELECT 1 FROM ledger.qualified_ca_spki_pins WHERE spki_sha256_hex = v_ca_pin_hex AND environment_scope = 'PRODUCTION' AND is_active = true) THEN
    RAISE EXCEPTION 'ANNEX_F_UNPINNED_CA_SPKI: Scanner caPinSha256 (%) is not in active PRODUCTION ledger.qualified_ca_spki_pins registry', v_ca_pin_hex
      USING ERRCODE = '23514';
  END IF;

  IF (p_scanner_sig_evidence ? 'sourcePageCount' OR p_scanner_sig_evidence ? 'archivePageCount') THEN
    IF COALESCE((p_scanner_sig_evidence->>'sourcePageCount')::int, 0) < 1
       OR (p_scanner_sig_evidence->>'archivePageCount')::int IS DISTINCT FROM (p_scanner_sig_evidence->>'sourcePageCount')::int THEN
      RAISE EXCEPTION 'ANNEX_F_PAGE_COUNT_MISMATCH: Archived scan page count must faithfully match source page count (>= 1)'
        USING ERRCODE = '23514';
    END IF;
  END IF;

  INSERT INTO ledger.scanned_document_archives (
    id, tenant_id, ap_inbox_file_id, linked_document_id, tax_year, raw_scan_sha256,
    watermark_text_he, watermarked_storage_uri, watermarked_sha256,
    scanner_user_id, scanner_cert_subject_id, scanner_qualified_sig_ref, scanner_sig_evidence_jsonb, status
  ) VALUES (
    v_id, p_tenant_id, p_ap_inbox_file_id, p_linked_document_id, p_tax_year, v_inbox.file_sha256,
    p_watermark_text_he, p_watermarked_storage_uri, p_watermarked_sha256,
    p_scanner_user_id, v_scanner_sub, p_scanner_qualified_sig_ref, p_scanner_sig_evidence, 'PENDING_SECOND_REVIEW'
  );

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'SCANNED_DOC_ARCHIVED', 'scanned_document_archives', v_id,
    p_scanner_user_id, NULL, NULL, jsonb_build_object('linked_document_id', p_linked_document_id, 'tax_year', p_tax_year)
  );
  RETURN v_id;
END;
$$;
ALTER FUNCTION ledger.create_scanned_document_archive(UUID, UUID, UUID, SMALLINT, TEXT, TEXT, BYTEA, UUID, TEXT, JSONB) OWNER TO il_erp_guard;

CREATE OR REPLACE FUNCTION ledger.record_scanned_document_review(
  p_tenant_id                  UUID,
  p_scanned_archive_id         UUID,
  p_reviewer_user_id           UUID,
  p_reviewer_qualified_sig_ref TEXT,
  p_reviewer_sig_evidence      JSONB,
  p_worm_storage_uri           TEXT,
  p_fy_end_date                DATE,
  p_worm_lock_confirmation     JSONB DEFAULT NULL
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant      UUID := ledger.current_tenant_id();
  v_rec             ledger.scanned_document_archives%ROWTYPE;
  v_doc_status      TEXT;
  v_ret_years       SMALLINT := 10;
  v_retain_until    DATE;
  v_rev_hash_hex    TEXT;
  v_src_hash_hex    TEXT;
  v_stored_hash_hex TEXT;
  v_worm            JSONB;
  v_worm_retain     DATE;
  v_tenant_env       TEXT;
  v_ca_pin_hex       TEXT;
  v_reviewer_sub     TEXT;
  v_reviewer_user_nid TEXT;
  v_hmac_secret      BYTEA;
  v_expected_hmac    TEXT;
  v_expected_digest  TEXT;
  v_lock_mode        TEXT;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT environment INTO v_tenant_env FROM ledger.tenants WHERE id = p_tenant_id;

  SELECT * INTO v_rec
    FROM ledger.scanned_document_archives
   WHERE tenant_id = p_tenant_id AND id = p_scanned_archive_id
   FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Scanned archive % not found', p_scanned_archive_id USING ERRCODE = 'P0002';
  END IF;
  IF v_rec.status <> 'PENDING_SECOND_REVIEW' THEN
    RAISE EXCEPTION 'Scanned archive % already finalized (%)', p_scanned_archive_id, v_rec.status USING ERRCODE = '23514';
  END IF;
  IF p_reviewer_user_id = v_rec.scanner_user_id THEN
    RAISE EXCEPTION 'ANNEX_F_DUAL_SIGNER_VIOLATION: Second qualified reviewer must be a different user from scanner'
      USING ERRCODE = '42501';
  END IF;

  -- Require full cryptographic VALID_QUALIFIED reviewer evidence bound to archived scan hash + distinct certSubjectId!
  v_reviewer_sub := btrim(COALESCE(p_reviewer_sig_evidence->>'certSubjectId', ''));
  IF p_reviewer_sig_evidence IS NULL OR jsonb_typeof(p_reviewer_sig_evidence) <> 'object'
     OR COALESCE(p_reviewer_sig_evidence->>'status', '') <> 'VALID_QUALIFIED'
     OR COALESCE((p_reviewer_sig_evidence->>'byteRangeHashValid')::boolean, false) <> true
     OR COALESCE((p_reviewer_sig_evidence->>'caChainValid')::boolean, false) <> true
     OR COALESCE((p_reviewer_sig_evidence->>'tsaSignatureValid')::boolean, false) <> true
     OR COALESCE((p_reviewer_sig_evidence->>'isQualifiedQcStatement')::boolean, false) <> true
     OR COALESCE(p_reviewer_sig_evidence->>'caPinSha256', '') !~ '^[0-9a-fA-F]{64}$'
     OR COALESCE(p_reviewer_sig_evidence->>'cmsDigestHex', '') !~ '^[0-9a-fA-F]{64}$'
     OR length(btrim(COALESCE(p_reviewer_sig_evidence->>'certSerialNumber', ''))) < 1
     OR length(v_reviewer_sub) < 1
     OR length(btrim(COALESCE(p_reviewer_sig_evidence->>'tsaTimeIso', ''))) < 10 THEN
    RAISE EXCEPTION 'ANNEX_F_QUALIFIED_REVIEWER_SIG_REQUIRED: Reviewer signature must include full cryptographic VALID_QUALIFIED verification proof (caPinSha256, cmsDigestHex, certSerialNumber, certSubjectId, tsaTimeIso, byteRange/CA/TSA/QC checks)'
      USING ERRCODE = '23514';
  END IF;

  -- REG-04 Annex F Natural-Person Dual-Signer Binding: Reviewer MUST have a distinct certificate subject national/taxpayer ID!
  IF lower(v_reviewer_sub) = lower(btrim(v_rec.scanner_cert_subject_id)) THEN
    RAISE EXCEPTION 'ANNEX_F_SAME_PERSON_DUAL_SIGN_FORBIDDEN: Reviewer certificate subject ID (%) matches scanner certificate subject ID; Annex F requires two distinct natural persons', v_reviewer_sub
      USING ERRCODE = '42501';
  END IF;

  -- REG-04 Annex F Trusted User Identity Binding: In LIVE, reviewer certificate subject ID MUST match ledger.users.national_id!
  SELECT national_id INTO v_reviewer_user_nid FROM ledger.users WHERE tenant_id = p_tenant_id AND id = p_reviewer_user_id;
  IF v_tenant_env = 'LIVE'
     AND (v_reviewer_user_nid IS NULL OR lower(btrim(v_reviewer_user_nid)) <> lower(v_reviewer_sub)) THEN
    RAISE EXCEPTION 'ANNEX_F_REVIEWER_USER_IDENTITY_MISMATCH: Reviewer certificate subject ID (%) does not match trusted user national_id', v_reviewer_sub
      USING ERRCODE = '42501';
  END IF;

  -- REG-04 Annex F Anti-Replay: Reviewer signature MUST NOT replay scanner's CMS digest or same normalized (CA pin, cert serial)!
  IF lower(btrim(COALESCE(p_reviewer_sig_evidence->>'cmsDigestHex', '')))
       = lower(btrim(COALESCE(v_rec.scanner_sig_evidence_jsonb->>'cmsDigestHex', '')))
     OR (
       lower(btrim(COALESCE(p_reviewer_sig_evidence->>'caPinSha256', '')))
         = lower(btrim(COALESCE(v_rec.scanner_sig_evidence_jsonb->>'caPinSha256', '')))
       AND lower(btrim(COALESCE(p_reviewer_sig_evidence->>'certSerialNumber', '')))
         = lower(btrim(COALESCE(v_rec.scanner_sig_evidence_jsonb->>'certSerialNumber', '')))
     ) THEN
    RAISE EXCEPTION 'ANNEX_F_SAME_SIGNATURE_REPLAY: Reviewer qualified signature cannot reuse scanner cmsDigestHex or certificate serial (%)' ,
      COALESCE(p_reviewer_sig_evidence->>'certSerialNumber', p_reviewer_sig_evidence->>'cmsDigestHex')
      USING ERRCODE = '42501';
  END IF;

  v_stored_hash_hex := lower(encode(v_rec.watermarked_sha256, 'hex'));
  v_rev_hash_hex    := lower(btrim(COALESCE(p_reviewer_sig_evidence->>'verifiedFileSha256Hex', '')));
  v_src_hash_hex    := lower(btrim(COALESCE(p_reviewer_sig_evidence->>'sourceArchiveSha256Hex', '')));
  IF v_rev_hash_hex !~ '^[0-9a-f]{64}$'
     OR v_src_hash_hex <> v_stored_hash_hex
     OR v_rev_hash_hex = v_stored_hash_hex THEN
    RAISE EXCEPTION 'ANNEX_F_REVIEWER_HASH_MISMATCH: Reviewer evidence must bind sourceArchiveSha256Hex to watermarked_sha256 (%) AND verifiedFileSha256Hex to the distinct dual-signed archive hash', v_stored_hash_hex
      USING ERRCODE = '23514';
  END IF;
  IF lower(btrim(COALESCE(p_reviewer_sig_evidence->>'dualSignedSha256Hex', ''))) <> v_rev_hash_hex THEN
    RAISE EXCEPTION 'ANNEX_F_DUAL_SIGNED_HASH_MISMATCH: Reviewer evidence MUST include mandatory dualSignedSha256Hex equal to verifiedFileSha256Hex (%)' , v_rev_hash_hex
      USING ERRCODE = '23514';
  END IF;

  v_ca_pin_hex := lower(btrim(COALESCE(p_reviewer_sig_evidence->>'caPinSha256', '')));
  -- REG-03/04 Fail-Closed LIVE CA Pinning: NEVER skip when qualified_ca_spki_pins is empty!
  IF v_tenant_env = 'LIVE'
     AND NOT EXISTS (SELECT 1 FROM ledger.qualified_ca_spki_pins WHERE spki_sha256_hex = v_ca_pin_hex AND environment_scope = 'PRODUCTION' AND is_active = true) THEN
    RAISE EXCEPTION 'ANNEX_F_UNPINNED_CA_SPKI: Reviewer caPinSha256 (%) is not in active PRODUCTION ledger.qualified_ca_spki_pins registry', v_ca_pin_hex
      USING ERRCODE = '23514';
  END IF;

  SELECT status INTO v_doc_status FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = v_rec.linked_document_id;
  IF v_doc_status <> 'FINALIZED' THEN
    RAISE EXCEPTION 'ANNEX_F_DOC_NOT_BOOKED: Linked accounting document must be FINALIZED' USING ERRCODE = '23514';
  END IF;

  IF p_fy_end_date IS NULL OR p_fy_end_date < make_date(v_rec.tax_year, 12, 31) THEN
    RAISE EXCEPTION 'ANNEX_G_INVALID_FY_END_DATE: p_fy_end_date (%) cannot precede archive tax year end (%)',
      COALESCE(p_fy_end_date::text, 'NULL'), make_date(v_rec.tax_year, 12, 31)
      USING ERRCODE = '23514';
  END IF;

  SELECT COALESCE(accounting_retention_years, 10) INTO v_ret_years
    FROM ledger.tenant_residency_and_retention WHERE tenant_id = p_tenant_id;

  v_retain_until := ledger.calculate_statutory_retain_until(
    'ACCOUNTING',
    GREATEST(p_fy_end_date, make_date(v_rec.tax_year, 12, 31)),
    NULL,
    COALESCE(v_ret_years, 10::smallint)::smallint
  );

  -- Require trusted WORM Object Lock COMPLIANCE confirmation bound to URI, SHA-256, and statutory retainUntilDate!
  v_worm := COALESCE(p_worm_lock_confirmation, p_reviewer_sig_evidence->'wormObjectLockConfirmation');
  IF v_worm IS NULL OR jsonb_typeof(v_worm) <> 'object' THEN
    RAISE EXCEPTION 'ANNEX_F_WORM_LOCK_CONFIRMATION_REQUIRED: Must supply trusted storage WORM Object Lock confirmation before marking VERIFIED_DUAL_SIGNED'
      USING ERRCODE = '23514';
  END IF;
  v_lock_mode := upper(btrim(COALESCE(v_worm->>'lockMode', v_worm->>'objectLockMode', v_worm->>'mode', '')));
  IF v_lock_mode <> 'COMPLIANCE'
     OR (v_worm ? 'objectLockMode' AND upper(btrim(COALESCE(v_worm->>'objectLockMode', ''))) <> 'COMPLIANCE')
     OR (v_worm ? 'mode' AND upper(btrim(COALESCE(v_worm->>'mode', ''))) <> 'COMPLIANCE') THEN
    RAISE EXCEPTION 'ANNEX_F_WORM_COMPLIANCE_MODE_REQUIRED: WORM Object Lock confirmation mode must be COMPLIANCE (got %)',
      COALESCE(NULLIF(v_lock_mode, ''), 'NULL')
      USING ERRCODE = '23514';
  END IF;
  IF COALESCE(v_worm->>'wormStorageUri', v_worm->>'storageUri', '') <> p_worm_storage_uri THEN
    RAISE EXCEPTION 'ANNEX_F_WORM_URI_MISMATCH: WORM confirmation storageUri does not match p_worm_storage_uri'
      USING ERRCODE = '23514';
  END IF;
  IF lower(btrim(COALESCE(v_worm->>'watermarkedSha256Hex', v_worm->>'sha256Hex', ''))) <> v_rev_hash_hex THEN
    RAISE EXCEPTION 'ANNEX_F_WORM_HASH_MISMATCH: WORM confirmation sha256Hex does not match verified archive hash'
      USING ERRCODE = '23514';
  END IF;
  IF p_worm_storage_uri ~* '^file://' THEN
    RAISE EXCEPTION 'ANNEX_F_LOCAL_FILE_WORM_FORBIDDEN: Local file:// URI is strictly forbidden for WORM scanned archive (%)' , p_worm_storage_uri
      USING ERRCODE = '23514';
  END IF;
  IF v_tenant_env = 'LIVE' THEN
    IF p_worm_storage_uri !~* '^(s3|gs|https)://\S+$' THEN
      RAISE EXCEPTION 'ANNEX_F_WORM_PROVIDER_PROOF_REQUIRED: LIVE WORM confirmation requires s3://, gs://, or https:// cloud URI (got %)', p_worm_storage_uri
        USING ERRCODE = '23514';
    END IF;
    IF COALESCE(v_worm->>'provider', '') NOT IN ('AWS_S3_IL_CENTRAL_1','GCP_GCS_ME_WEST1','AZURE_IMMUTABLE_ISRAELCENTRAL')
       OR COALESCE(v_worm->>'providerRegionIl', '') NOT IN ('il-central-1','me-west1','israelcentral')
       OR COALESCE((v_worm->>'providerVerified')::boolean, false) <> true
       OR COALESCE((v_worm->>'readbackVerified')::boolean, false) <> true
       OR lower(btrim(COALESCE(v_worm->>'readbackSha256Hex', ''))) <> v_rev_hash_hex
       OR length(btrim(COALESCE(v_worm->>'versionId', ''))) < 4
       OR length(btrim(COALESCE(v_worm->>'providerRequestId', ''))) < 4
       OR length(btrim(COALESCE(v_worm->>'confirmedAtIso', ''))) < 20
       OR btrim(COALESCE(v_worm->>'retainUntilDate', '')) !~ '^\d{4}-\d{2}-\d{2}$'
       OR COALESCE(v_worm->>'confirmationDigestHex', '') !~ '^[0-9a-fA-F]{64}$' THEN
      RAISE EXCEPTION 'ANNEX_F_WORM_PROVIDER_PROOF_REQUIRED: LIVE WORM confirmation requires authenticated Israeli cloud provider + providerRegionIl, providerVerified=true, readbackVerified=true with readbackSha256Hex matching dual-signed PDF, versionId, providerRequestId, confirmedAtIso, retainUntilDate, and 64-hex confirmationDigestHex'
        USING ERRCODE = '23514';
    END IF;
    IF NOT (
         (btrim(v_worm->>'provider') = 'AWS_S3_IL_CENTRAL_1' AND btrim(v_worm->>'providerRegionIl') = 'il-central-1')
      OR (btrim(v_worm->>'provider') = 'GCP_GCS_ME_WEST1' AND btrim(v_worm->>'providerRegionIl') = 'me-west1')
      OR (btrim(v_worm->>'provider') = 'AZURE_IMMUTABLE_ISRAELCENTRAL' AND btrim(v_worm->>'providerRegionIl') = 'israelcentral')
    ) THEN
      RAISE EXCEPTION 'ANNEX_F_WORM_PROVIDER_REGION_MISMATCH: LIVE WORM provider (%) does not match Israeli region (%)',
        v_worm->>'provider', v_worm->>'providerRegionIl'
        USING ERRCODE = '23514';
    END IF;
    v_expected_digest := encode(
      digest(
        convert_to(
          btrim(v_worm->>'provider') || '|' ||
          btrim(v_worm->>'providerRegionIl') || '|' ||
          btrim(p_worm_storage_uri) || '|' ||
          btrim(v_worm->>'versionId') || '|' ||
          btrim(v_worm->>'providerRequestId') || '|' ||
          lower(btrim(v_worm->>'readbackSha256Hex')) || '|' ||
          btrim(v_worm->>'retainUntilDate') || '|' ||
          v_lock_mode || '|' ||
          btrim(v_worm->>'confirmedAtIso'),
          'UTF8'
        ),
        'sha256'
      ),
      'hex'
    );
    IF lower(btrim(v_worm->>'confirmationDigestHex')) <> v_expected_digest THEN
      RAISE EXCEPTION 'ANNEX_F_WORM_DIGEST_MISMATCH: LIVE WORM confirmationDigestHex does not match canonical provider proof digest'
        USING ERRCODE = '23514';
    END IF;
    -- REG-04 Fail-Closed Guard-Keyed HMAC Anti-Spoofing Verification (MANDATORY in LIVE — NEVER optional!)
    -- Authenticates tenant, archive, provider, Israeli region, request ID, COMPLIANCE lock mode, URI, versionId, dual-signed hash, readback hash, retention date, and provider digest.
    SELECT hmac_secret INTO v_hmac_secret FROM ledger.worm_verifier_hmac_keys WHERE id = 1;
    IF v_hmac_secret IS NULL THEN
      RAISE EXCEPTION 'ANNEX_F_WORM_HMAC_KEY_NOT_PROVISIONED: LIVE WORM confirmation requires a provisioned guard HMAC secret in ledger.worm_verifier_hmac_keys'
        USING ERRCODE = '42501';
    END IF;
    v_expected_hmac := encode(
      hmac(
        convert_to(
          lower(p_tenant_id::text) || '|' ||
          lower(p_scanned_archive_id::text) || '|' ||
          btrim(v_worm->>'provider') || '|' ||
          btrim(v_worm->>'providerRegionIl') || '|' ||
          btrim(v_worm->>'providerRequestId') || '|' ||
          v_lock_mode || '|' ||
          btrim(p_worm_storage_uri) || '|' ||
          btrim(v_worm->>'versionId') || '|' ||
          v_rev_hash_hex || '|' ||
          lower(btrim(v_worm->>'readbackSha256Hex')) || '|' ||
          btrim(v_worm->>'retainUntilDate') || '|' ||
          lower(btrim(v_worm->>'confirmationDigestHex')),
          'UTF8'
        ),
        v_hmac_secret,
        'sha256'
      ),
      'hex'
    );
    IF lower(btrim(COALESCE(v_worm->>'confirmationHmacHex', ''))) <> v_expected_hmac THEN
      RAISE EXCEPTION 'ANNEX_F_WORM_HMAC_INVALID: LIVE WORM confirmationHmacHex failed guard-key HMAC verification'
        USING ERRCODE = '42501';
    END IF;
  ELSIF length(btrim(COALESCE(v_worm->>'confirmationDigestHex', v_worm->>'providerRequestId', ''))) < 4 THEN
    RAISE EXCEPTION 'ANNEX_F_WORM_PROVIDER_PROOF_REQUIRED: WORM confirmation requires non-empty confirmationDigestHex or providerRequestId'
      USING ERRCODE = '23514';
  END IF;
  BEGIN
    v_worm_retain := (v_worm->>'retainUntilDate')::date;
  EXCEPTION WHEN others THEN
    v_worm_retain := NULL;
  END;
  IF v_worm_retain IS NULL OR v_worm_retain < v_retain_until THEN
    RAISE EXCEPTION 'ANNEX_F_WORM_RETENTION_TOO_SHORT: WORM retainUntilDate (%) must be >= statutory retain_until (%)',
      COALESCE(v_worm_retain::text, 'NULL'), v_retain_until
      USING ERRCODE = '23514';
  END IF;

  UPDATE ledger.scanned_document_archives
     SET reviewer_user_id             = p_reviewer_user_id,
         reviewer_cert_subject_id     = v_reviewer_sub,
         reviewer_qualified_sig_ref   = p_reviewer_qualified_sig_ref,
         reviewer_sig_evidence_jsonb  = p_reviewer_sig_evidence,
         reviewer_signed_at           = now(),
         dual_signed_sha256           = decode(v_rev_hash_hex, 'hex'),
         worm_storage_uri             = p_worm_storage_uri,
         worm_retain_until            = v_retain_until,
         worm_lock_confirmation_jsonb = v_worm,
         status                       = 'VERIFIED_DUAL_SIGNED'
   WHERE tenant_id = p_tenant_id AND id = p_scanned_archive_id;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'SCANNED_DOC_DUAL_VERIFIED', 'scanned_document_archives', p_scanned_archive_id,
    p_reviewer_user_id, NULL, NULL,
    jsonb_build_object(
      'scanner_user_id', v_rec.scanner_user_id,
      'worm_storage_uri', p_worm_storage_uri,
      'worm_mode', v_worm->>'mode',
      'worm_retain_until', v_worm_retain,
      'dual_signed_sha256', v_rev_hash_hex
    )
  );
END;
$$;
ALTER FUNCTION ledger.record_scanned_document_review(UUID, UUID, UUID, TEXT, JSONB, TEXT, DATE, JSONB) OWNER TO il_erp_guard;

-- REG-04 Annex G: Guarded Technology-Migration Fidelity Re-Verification RPC (il_erp_sig_verifier / il_erp_guard ONLY!)
-- Verifies exact byte-for-byte SHA-256 parity against dual_signed_sha256, Israeli provider->region pairing,
-- COMPLIANCE WORM retention floor, and mandatory LIVE guard-keyed HMAC, then appends an immutable
-- ledger.scanned_archive_fidelity_checks row and updates scanned_document_archives.tech_migration_hash_verified_at.
CREATE OR REPLACE FUNCTION ledger.record_scanned_archive_migration_check(
  p_tenant_id           UUID,
  p_scanned_archive_id  UUID,
  p_provider            TEXT,
  p_provider_region_il  TEXT,
  p_migrated_worm_uri   TEXT,
  p_migrated_version_id TEXT,
  p_recomputed_sha256   BYTEA,
  p_migration_reason    VARCHAR(120),
  p_verified_by         UUID,
  p_verification_proof  JSONB
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant     UUID := ledger.current_tenant_id();
  v_tenant_env     TEXT;
  v_rec            ledger.scanned_document_archives%ROWTYPE;
  v_check_id       UUID := ledger.gen_uuid_v7();
  v_now            TIMESTAMPTZ := now();
  v_dual_hex       TEXT;
  v_recomp_hex     TEXT;
  v_lock_mode      TEXT;
  v_retain_date    DATE;
  v_hmac_secret    BYTEA;
  v_expected_hmac  TEXT;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT environment INTO v_tenant_env FROM ledger.tenants WHERE id = p_tenant_id;

  SELECT * INTO v_rec
    FROM ledger.scanned_document_archives
   WHERE tenant_id = p_tenant_id AND id = p_scanned_archive_id
   FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Scanned archive % not found', p_scanned_archive_id USING ERRCODE = 'P0002';
  END IF;
  IF v_rec.status <> 'VERIFIED_DUAL_SIGNED' OR v_rec.dual_signed_sha256 IS NULL THEN
    RAISE EXCEPTION 'ANNEX_G_MIGRATION_NOT_FINALIZED: Only VERIFIED_DUAL_SIGNED archives with dual_signed_sha256 may undergo technology-migration re-verification (status=%)',
      v_rec.status
      USING ERRCODE = '23514';
  END IF;
  IF p_recomputed_sha256 IS NULL OR octet_length(p_recomputed_sha256) <> 32 THEN
    RAISE EXCEPTION 'ANNEX_G_MIGRATION_HASH_INVALID: p_recomputed_sha256 must be 32 bytes' USING ERRCODE = '23514';
  END IF;
  IF p_recomputed_sha256 <> v_rec.dual_signed_sha256 THEN
    RAISE EXCEPTION 'ANNEX_G_MIGRATION_HASH_MISMATCH: Migrated archive SHA-256 (%) does not match original dual_signed_sha256 (%)',
      encode(p_recomputed_sha256, 'hex'), encode(v_rec.dual_signed_sha256, 'hex')
      USING ERRCODE = '23514';
  END IF;

  IF p_migrated_worm_uri IS NULL OR p_migrated_worm_uri ~* '^file://' OR p_migrated_worm_uri !~* '^(s3|gs|https)://\S+$' THEN
    RAISE EXCEPTION 'ANNEX_G_MIGRATION_URI_INVALID: Migrated WORM URI must be s3://, gs://, or https:// (got %)',
      COALESCE(p_migrated_worm_uri, 'NULL')
      USING ERRCODE = '23514';
  END IF;
  IF NOT (
       (btrim(COALESCE(p_provider, '')) = 'AWS_S3_IL_CENTRAL_1' AND btrim(COALESCE(p_provider_region_il, '')) = 'il-central-1')
    OR (btrim(COALESCE(p_provider, '')) = 'GCP_GCS_ME_WEST1' AND btrim(COALESCE(p_provider_region_il, '')) = 'me-west1')
    OR (btrim(COALESCE(p_provider, '')) = 'AZURE_IMMUTABLE_ISRAELCENTRAL' AND btrim(COALESCE(p_provider_region_il, '')) = 'israelcentral')
  ) THEN
    RAISE EXCEPTION 'ANNEX_G_MIGRATION_PROVIDER_REGION_MISMATCH: Provider (%) does not match Israeli region (%)',
      COALESCE(p_provider, 'NULL'), COALESCE(p_provider_region_il, 'NULL')
      USING ERRCODE = '23514';
  END IF;
  IF length(btrim(COALESCE(p_migrated_version_id, ''))) < 4 THEN
    RAISE EXCEPTION 'ANNEX_G_MIGRATION_VERSION_REQUIRED: Migrated WORM versionId is required' USING ERRCODE = '23514';
  END IF;
  IF length(btrim(COALESCE(p_migration_reason, ''))) < 3 THEN
    RAISE EXCEPTION 'ANNEX_G_MIGRATION_REASON_REQUIRED: Non-empty migration_reason is required' USING ERRCODE = '23514';
  END IF;

  v_dual_hex := lower(encode(v_rec.dual_signed_sha256, 'hex'));
  v_recomp_hex := lower(encode(p_recomputed_sha256, 'hex'));

  IF p_verification_proof IS NULL OR jsonb_typeof(p_verification_proof) <> 'object' THEN
    RAISE EXCEPTION 'ANNEX_G_MIGRATION_PROOF_REQUIRED: verification_proof JSONB object is required' USING ERRCODE = '23514';
  END IF;
  v_lock_mode := upper(btrim(COALESCE(p_verification_proof->>'lockMode', p_verification_proof->>'objectLockMode', '')));
  IF v_lock_mode <> 'COMPLIANCE' THEN
    RAISE EXCEPTION 'ANNEX_G_MIGRATION_COMPLIANCE_REQUIRED: Migrated WORM object must have COMPLIANCE lock mode (got %)',
      COALESCE(NULLIF(v_lock_mode, ''), 'NULL')
      USING ERRCODE = '23514';
  END IF;
  IF COALESCE((p_verification_proof->>'readbackVerified')::boolean, false) <> true
     OR lower(btrim(COALESCE(p_verification_proof->>'readbackSha256Hex', ''))) <> v_dual_hex
     OR length(btrim(COALESCE(p_verification_proof->>'providerRequestId', ''))) < 4
     OR btrim(COALESCE(p_verification_proof->>'retainUntilDate', '')) !~ '^\d{4}-\d{2}-\d{2}$' THEN
    RAISE EXCEPTION 'ANNEX_G_MIGRATION_PROOF_INCOMPLETE: verification_proof must include readbackVerified=true, matching readbackSha256Hex, providerRequestId, and retainUntilDate'
      USING ERRCODE = '23514';
  END IF;
  BEGIN
    v_retain_date := (p_verification_proof->>'retainUntilDate')::date;
  EXCEPTION WHEN others THEN
    v_retain_date := NULL;
  END;
  IF v_retain_date IS NULL OR v_retain_date < v_rec.worm_retain_until THEN
    RAISE EXCEPTION 'ANNEX_G_MIGRATION_RETENTION_TOO_SHORT: Migrated WORM retainUntilDate (%) must be >= original archive worm_retain_until (%)',
      COALESCE(v_retain_date::text, 'NULL'), v_rec.worm_retain_until
      USING ERRCODE = '23514';
  END IF;

  IF v_tenant_env = 'LIVE' THEN
    SELECT hmac_secret INTO v_hmac_secret FROM ledger.worm_verifier_hmac_keys WHERE id = 1;
    IF v_hmac_secret IS NULL THEN
      RAISE EXCEPTION 'ANNEX_F_WORM_HMAC_KEY_NOT_PROVISIONED: LIVE migration verification requires provisioned guard HMAC secret'
        USING ERRCODE = '42501';
    END IF;
    v_expected_hmac := encode(
      hmac(
        convert_to(
          'MIGRATION|' ||
          lower(p_tenant_id::text) || '|' ||
          lower(p_scanned_archive_id::text) || '|' ||
          btrim(p_provider) || '|' ||
          btrim(p_provider_region_il) || '|' ||
          btrim(p_verification_proof->>'providerRequestId') || '|' ||
          v_lock_mode || '|' ||
          btrim(p_migrated_worm_uri) || '|' ||
          btrim(p_migrated_version_id) || '|' ||
          v_recomp_hex || '|' ||
          btrim(p_verification_proof->>'retainUntilDate'),
          'UTF8'
        ),
        v_hmac_secret,
        'sha256'
      ),
      'hex'
    );
    IF lower(btrim(COALESCE(p_verification_proof->>'migrationHmacHex', ''))) <> v_expected_hmac THEN
      RAISE EXCEPTION 'ANNEX_G_MIGRATION_HMAC_INVALID: LIVE migration verification HMAC failed guard-key verification'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  INSERT INTO ledger.scanned_archive_fidelity_checks (
    id, tenant_id, scanned_archive_id, provider, provider_region_il,
    migrated_worm_uri, migrated_version_id, recomputed_sha256,
    migration_reason, verification_proof_jsonb, verified_by, verified_at
  ) VALUES (
    v_check_id, p_tenant_id, p_scanned_archive_id, btrim(p_provider), btrim(p_provider_region_il),
    btrim(p_migrated_worm_uri), btrim(p_migrated_version_id), p_recomputed_sha256,
    btrim(p_migration_reason), p_verification_proof, p_verified_by, v_now
  );

  UPDATE ledger.scanned_document_archives
     SET tech_migration_hash_verified_at = v_now
   WHERE tenant_id = p_tenant_id AND id = p_scanned_archive_id;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'SCANNED_ARCHIVE_MIGRATION_VERIFIED', 'scanned_archive_fidelity_checks', v_check_id,
    p_verified_by, NULL, NULL,
    jsonb_build_object(
      'scanned_archive_id', p_scanned_archive_id,
      'provider', btrim(p_provider),
      'provider_region_il', btrim(p_provider_region_il),
      'migrated_worm_uri', btrim(p_migrated_worm_uri),
      'migrated_version_id', btrim(p_migrated_version_id),
      'recomputed_sha256', v_recomp_hex,
      'migration_reason', btrim(p_migration_reason)
    )
  );

  RETURN v_check_id;
END;
$$;
ALTER FUNCTION ledger.record_scanned_archive_migration_check(UUID, UUID, TEXT, TEXT, TEXT, TEXT, BYTEA, VARCHAR(120), UUID, JSONB) OWNER TO il_erp_guard;

CREATE OR REPLACE FUNCTION ledger.authorize_paper_destruction(
  p_tenant_id                  UUID,
  p_scanned_archive_id         UUID,
  p_annual_return_filing_id    UUID,
  p_form_856_export_id         UUID,
  p_no_tax_offense_4y          BOOLEAN,
  p_no_pending_books_disqual   BOOLEAN,
  p_actor_user_id              UUID,
  p_approval_token_id          UUID
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant       UUID := ledger.current_tenant_id();
  v_tenant_env       TEXT;
  v_session_actor    UUID;
  v_actor_role       TEXT;
  v_actor_active     BOOLEAN;
  v_expected_payload BYTEA;
  v_scan             ledger.scanned_document_archives%ROWTYPE;
  v_doc_status       TEXT;
  v_doc_date         DATE;
  v_s131             ledger.annual_tax_return_filings%ROWTYPE;
  v_e856             ledger.statutory_exports%ROWTYPE;
  v_tok              RECORD;
  v_auth_id          UUID := ledger.gen_uuid_v7();
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT environment INTO v_tenant_env FROM ledger.tenants WHERE id = p_tenant_id;

  IF NOT COALESCE(p_no_tax_offense_4y, false) OR NOT COALESCE(p_no_pending_books_disqual, false) THEN
    RAISE EXCEPTION 'ANNEX_F_PRECONDITION_FAILED: Paper destruction requires 4-year clean tax-offense & no pending books-disqualification attestations'
      USING ERRCODE = '42501';
  END IF;

  SELECT role, is_active INTO v_actor_role, v_actor_active
    FROM ledger.users
   WHERE tenant_id = p_tenant_id AND id = p_actor_user_id;
  IF NOT FOUND OR NOT v_actor_active OR v_actor_role NOT IN ('OWNER', 'BOOKKEEPER') THEN
    RAISE EXCEPTION 'ANNEX_F_DESTRUCTION_ACTOR_UNAUTHORIZED: Paper destruction approver must be an active OWNER or BOOKKEEPER'
      USING ERRCODE = '42501';
  END IF;

  IF v_tenant_env = 'LIVE' THEN
    v_session_actor := ledger.current_verified_session_actor(p_tenant_id);
    IF v_session_actor IS NULL OR v_session_actor <> p_actor_user_id THEN
      RAISE EXCEPTION 'ANNEX_F_DESTRUCTION_SESSION_ACTOR_MISMATCH: LIVE paper destruction requires guard-verified session actor matching p_actor_user_id (%)' , p_actor_user_id
        USING ERRCODE = '42501';
    END IF;
  END IF;

  SELECT * INTO v_scan
    FROM ledger.scanned_document_archives
   WHERE tenant_id = p_tenant_id AND id = p_scanned_archive_id
   FOR UPDATE;
  IF NOT FOUND OR v_scan.status <> 'VERIFIED_DUAL_SIGNED' THEN
    RAISE EXCEPTION 'ANNEX_F_SCAN_NOT_DUAL_SIGNED: Scanned archive must be VERIFIED_DUAL_SIGNED before paper destruction'
      USING ERRCODE = '23514';
  END IF;

  SELECT status, doc_date INTO v_doc_status, v_doc_date FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = v_scan.linked_document_id;
  IF v_doc_status <> 'FINALIZED' THEN
    RAISE EXCEPTION 'ANNEX_F_DOC_NOT_BOOKED: Linked document must be FINALIZED before paper destruction' USING ERRCODE = '23514';
  END IF;
  IF EXTRACT(YEAR FROM v_doc_date)::smallint <> v_scan.tax_year THEN
    RAISE EXCEPTION 'ANNEX_F_TAX_YEAR_MISMATCH: Archive tax_year (%) disagrees with document year (%)',
      v_scan.tax_year, EXTRACT(YEAR FROM v_doc_date)::smallint USING ERRCODE = '23514';
  END IF;

  -- REAL Section 131 Annual Return Filing (1301/1214) for the EXACT SAME tax_year!
  SELECT * INTO v_s131 FROM ledger.annual_tax_return_filings
   WHERE tenant_id = p_tenant_id AND id = p_annual_return_filing_id;
  IF NOT FOUND OR v_s131.filing_status <> 'FILED' OR v_s131.tax_year <> v_scan.tax_year THEN
    RAISE EXCEPTION 'ANNEX_F_MISSING_FILED_S131_SAME_YEAR: Tax year % requires a FILED s.131 annual tax return (1301/1214) for the same tax year (got year=%)',
      v_scan.tax_year, COALESCE(v_s131.tax_year::text, 'NONE') USING ERRCODE = '23514';
  END IF;

  -- Form 856 transmitted/accepted covering the FULL EXACT SAME tax_year (Jan 1 .. Dec 31)!
  SELECT * INTO v_e856 FROM ledger.statutory_exports
   WHERE tenant_id = p_tenant_id AND id = p_form_856_export_id;
  IF NOT FOUND OR v_e856.export_type <> 'FORM_856'
     OR v_e856.transmission_status NOT IN ('TRANSMITTED','ACCEPTED')
     OR v_e856.period_from <> make_date(v_scan.tax_year, 1, 1)
     OR v_e856.period_to   <> make_date(v_scan.tax_year, 12, 31) THEN
    RAISE EXCEPTION 'ANNEX_F_MISSING_FILED_856_SAME_YEAR: Tax year % requires transmitted/accepted Form 856 covering the FULL tax year (%..%) (got %..%)',
      v_scan.tax_year,
      make_date(v_scan.tax_year, 1, 1),
      make_date(v_scan.tax_year, 12, 31),
      COALESCE(v_e856.period_from::text, 'NONE'),
      COALESCE(v_e856.period_to::text, 'NONE')
      USING ERRCODE = '23514';
  END IF;

  v_expected_payload := digest(
    convert_to(
      lower(p_scanned_archive_id::text) || '|' ||
      lower(p_annual_return_filing_id::text) || '|' ||
      lower(p_form_856_export_id::text) || '|' ||
      p_no_tax_offense_4y::text || '|' ||
      p_no_pending_books_disqual::text,
      'UTF8'
    ),
    'sha256'
  );

  SELECT action_type, target_id, payload_sha256, approved_by, consumed_at, expires_at INTO v_tok
    FROM ledger.approval_tokens
   WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
   FOR UPDATE;
  IF NOT FOUND OR v_tok.action_type <> 'AUTHORIZE_PAPER_DESTRUCTION'
     OR v_tok.target_id IS NULL OR v_tok.target_id <> p_scanned_archive_id
     OR v_tok.consumed_at IS NOT NULL OR v_tok.expires_at <= now() THEN
    RAISE EXCEPTION 'Invalid AUTHORIZE_PAPER_DESTRUCTION approval token (must be target-bound to scanned archive %)', p_scanned_archive_id USING ERRCODE = '42501';
  END IF;
  IF v_tok.approved_by <> p_actor_user_id THEN
    RAISE EXCEPTION 'ANNEX_F_DESTRUCTION_ACTOR_MISMATCH: approval_token.approved_by (%) does not match p_actor_user_id (%)',
      v_tok.approved_by, p_actor_user_id
      USING ERRCODE = '42501';
  END IF;
  IF v_tok.payload_sha256 IS NULL OR v_tok.payload_sha256 <> v_expected_payload THEN
    RAISE EXCEPTION 'ANNEX_F_DESTRUCTION_TOKEN_PAYLOAD_MISMATCH: approval_token.payload_sha256 must commit to (archive_id|s131_id|e856_id|no_tax_offense_4y|no_pending_books_disqual)'
      USING ERRCODE = '42501';
  END IF;
  UPDATE ledger.approval_tokens SET consumed_at = now()
   WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;

  INSERT INTO ledger.paper_destruction_authorizations (
    id, tenant_id, scanned_archive_id, tax_year, annual_return_filing_id, form_856_export_id,
    no_tax_offense_4y_attested, no_pending_books_disqual_attested, approval_token_id, approved_by
  ) VALUES (
    v_auth_id, p_tenant_id, p_scanned_archive_id, v_scan.tax_year, p_annual_return_filing_id, p_form_856_export_id,
    true, true, p_approval_token_id, v_tok.approved_by
  );

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'PAPER_DESTRUCTION_AUTHORIZED', 'paper_destruction_authorizations', v_auth_id,
    v_tok.approved_by, NULL, NULL,
    jsonb_build_object('scanned_archive_id', p_scanned_archive_id, 'tax_year', v_scan.tax_year, 'annual_return_id', p_annual_return_filing_id, 'form_856_export_id', p_form_856_export_id)
  );

  RETURN v_auth_id;
END;
$$;
ALTER FUNCTION ledger.authorize_paper_destruction(UUID, UUID, UUID, UUID, BOOLEAN, BOOLEAN, UUID, UUID) OWNER TO il_erp_guard;

-- 5.3b REG-05 Guarded Quarterly Backup Verification Recorder (il_erp_backup_verifier / il_erp_guard ONLY!)
CREATE OR REPLACE FUNCTION ledger.record_quarterly_backup_verification(
  p_tenant_id                UUID,
  p_tax_year                 SMALLINT,
  p_quarter                  SMALLINT,
  p_backup_date              DATE,
  p_primary_region_il        TEXT,
  p_offsite_region_il        TEXT,
  p_snapshot_uri             TEXT,
  p_snapshot_sha256          BYTEA,
  p_restored_report_verified BOOLEAN,
  p_restored_report_sha256   BYTEA,
  p_restored_row_counts      JSONB,
  p_audit_chain_head_hash    TEXT,
  p_status                   TEXT,
  p_actor_id                 UUID,
  p_worm_immutability_level  TEXT DEFAULT 'CLOUD_OBJECT_LOCK_COMPLIANCE',
  p_worm_object_version_id   TEXT DEFAULT NULL
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_tenant_env TEXT;
  v_id         UUID := ledger.gen_uuid_v7();
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT environment INTO v_tenant_env FROM ledger.tenants WHERE id = p_tenant_id;

  IF p_status = 'RESTORE_VERIFIED' THEN
    IF v_tenant_env = 'LIVE'
       AND COALESCE(p_worm_immutability_level, '') <> 'CLOUD_OBJECT_LOCK_COMPLIANCE' THEN
      RAISE EXCEPTION 'REG05_LIVE_CLOUD_OBJECT_LOCK_REQUIRED: LIVE tenants require worm_immutability_level = CLOUD_OBJECT_LOCK_COMPLIANCE (got %)',
        COALESCE(p_worm_immutability_level, 'NULL')
        USING ERRCODE = '23514';
    END IF;
    IF COALESCE(p_worm_immutability_level, 'CLOUD_OBJECT_LOCK_COMPLIANCE') = 'CLOUD_OBJECT_LOCK_COMPLIANCE'
       AND length(btrim(COALESCE(p_worm_object_version_id, ''))) < 1 THEN
      RAISE EXCEPTION 'REG05_CLOUD_WORM_VERSION_ID_REQUIRED: CLOUD_OBJECT_LOCK_COMPLIANCE verification requires a non-empty persisted worm_object_version_id'
        USING ERRCODE = '23514';
    END IF;
    IF p_restored_row_counts IS NULL
       OR jsonb_typeof(p_restored_row_counts) <> 'object'
       OR NOT (p_restored_row_counts ? 'documents')
       OR NOT (p_restored_row_counts ? 'journal_entries') THEN
      RAISE EXCEPTION 'REG05_RESTORE_EVIDENCE_INCOMPLETE: RESTORE_VERIFIED requires non-empty restored_row_counts_jsonb containing documents and journal_entries counts'
        USING ERRCODE = '23514';
    END IF;
    IF COALESCE(p_audit_chain_head_hash, '') !~ '^[0-9a-fA-F]{64}$' THEN
      RAISE EXCEPTION 'REG05_RESTORE_AUDIT_HEAD_INVALID: RESTORE_VERIFIED requires 64-hex audit_chain_head_hash'
        USING ERRCODE = '23514';
    END IF;
  END IF;

  INSERT INTO ledger.quarterly_backup_verifications (
    id, tenant_id, tax_year, quarter, backup_date,
    primary_region_il, offsite_region_il, snapshot_uri, snapshot_sha256,
    restore_verified_at, restored_report_verified, restored_report_sha256,
    restored_row_counts_jsonb, audit_chain_head_hash, worm_immutability_level, worm_object_version_id, status, recorded_by
  ) VALUES (
    v_id, p_tenant_id, p_tax_year, p_quarter, p_backup_date,
    p_primary_region_il, p_offsite_region_il, p_snapshot_uri, p_snapshot_sha256,
    CASE WHEN p_status = 'RESTORE_VERIFIED' THEN now() ELSE NULL END,
    p_restored_report_verified, p_restored_report_sha256,
    COALESCE(p_restored_row_counts, '{}'::jsonb), p_audit_chain_head_hash,
    COALESCE(p_worm_immutability_level, 'CLOUD_OBJECT_LOCK_COMPLIANCE'),
    NULLIF(btrim(COALESCE(p_worm_object_version_id, '')), ''),
    p_status, p_actor_id
  );

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'QUARTERLY_BACKUP_VERIFIED', 'quarterly_backup_verifications', v_id,
    p_actor_id, NULL, NULL,
    jsonb_build_object(
      'tax_year', p_tax_year, 'quarter', p_quarter, 'status', p_status,
      'worm_immutability_level', COALESCE(p_worm_immutability_level, 'CLOUD_OBJECT_LOCK_COMPLIANCE'),
      'worm_object_version_id', NULLIF(btrim(COALESCE(p_worm_object_version_id, '')), ''),
      'audit_head', p_audit_chain_head_hash
    )
  );
  RETURN v_id;
END;
$$;
ALTER FUNCTION ledger.record_quarterly_backup_verification(UUID, SMALLINT, SMALLINT, DATE, TEXT, TEXT, TEXT, BYTEA, BOOLEAN, BYTEA, JSONB, TEXT, TEXT, UUID, TEXT, TEXT) OWNER TO il_erp_guard;

-- 5.3b2 REG-05 Guarded On-Demand Backup Verification Audit Recorder
CREATE OR REPLACE FUNCTION ledger.record_on_demand_backup_verification(
  p_tenant_id            UUID,
  p_actor_id             UUID,
  p_primary_region       TEXT,
  p_offsite_region       TEXT,
  p_archive_sha256       CHAR(64),
  p_restore_passed       BOOLEAN,
  p_restored_table_count INTEGER,
  p_restored_row_count   BIGINT,
  p_audit_chain_verified BOOLEAN,
  p_report_pdf_sha256    CHAR(64) DEFAULT NULL
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_ref_id     UUID := ledger.gen_uuid_v7();
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  IF p_primary_region IS NULL OR p_offsite_region IS NULL OR p_primary_region = p_offsite_region THEN
    RAISE EXCEPTION 'REG05_INVALID_BACKUP_REGIONS: Primary and offsite regions must be distinct non-empty regions'
      USING ERRCODE = '23514';
  END IF;

  PERFORM ledger.append_audit_event(
    p_tenant_id,
    'ON_DEMAND_BACKUP_VERIFIED',
    'quarterly_backup_verifications',
    v_ref_id,
    p_actor_id,
    NULL,
    NULL,
    jsonb_build_object(
      'backup_kind', 'ON_DEMAND',
      'primary_region', p_primary_region,
      'offsite_region', p_offsite_region,
      'archive_sha256', p_archive_sha256,
      'restore_passed', p_restore_passed,
      'restored_table_count', p_restored_table_count,
      'restored_row_count', p_restored_row_count,
      'audit_chain_verified', p_audit_chain_verified,
      'report_pdf_sha256', p_report_pdf_sha256
    )
  );
  RETURN v_ref_id;
END;
$$;
ALTER FUNCTION ledger.record_on_demand_backup_verification(UUID, UUID, TEXT, TEXT, CHAR(64), BOOLEAN, INTEGER, BIGINT, BOOLEAN, CHAR(64)) OWNER TO il_erp_guard;

-- 5.3b3 REG-03/REG-05 Guarded Legal Hold Controller (lifting legal_hold requires consumed target-bound LIFT_LEGAL_HOLD token!)
CREATE OR REPLACE FUNCTION ledger.set_record_legal_hold(
  p_tenant_id         UUID,
  p_table_name        TEXT,
  p_record_id         UUID,
  p_legal_hold        BOOLEAN,
  p_actor_id          UUID,
  p_approval_token_id UUID DEFAULT NULL
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_tok        RECORD;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  IF p_table_name NOT IN ('ap_inbox_files', 'statutory_exports') THEN
    RAISE EXCEPTION 'RETENTION_UNSUPPORTED_TABLE: %', p_table_name USING ERRCODE = '22023';
  END IF;

  IF p_legal_hold = false THEN
    IF p_approval_token_id IS NULL THEN
      RAISE EXCEPTION 'RETENTION_LEGAL_HOLD_TOKEN_REQUIRED: Lifting legal_hold requires a target-bound LIFT_LEGAL_HOLD approval token'
        USING ERRCODE = '42501';
    END IF;
    SELECT action_type, target_id, consumed_at, expires_at INTO v_tok
      FROM ledger.approval_tokens
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
     FOR UPDATE;
    IF NOT FOUND OR v_tok.action_type <> 'LIFT_LEGAL_HOLD'
       OR v_tok.target_id IS NULL OR v_tok.target_id <> p_record_id
       OR v_tok.consumed_at IS NOT NULL OR v_tok.expires_at <= now() THEN
      RAISE EXCEPTION 'INVALID_LIFT_LEGAL_HOLD_TOKEN: Approval token % is invalid, wrong target, expired, or consumed', p_approval_token_id
        USING ERRCODE = '42501';
    END IF;
    UPDATE ledger.approval_tokens SET consumed_at = now()
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;
  END IF;

  IF p_table_name = 'ap_inbox_files' THEN
    UPDATE ledger.ap_inbox_files SET legal_hold = p_legal_hold
     WHERE tenant_id = p_tenant_id AND id = p_record_id;
  ELSE
    UPDATE ledger.statutory_exports SET legal_hold = p_legal_hold
     WHERE tenant_id = p_tenant_id AND id = p_record_id;
  END IF;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Record % not found in %', p_record_id, p_table_name USING ERRCODE = 'P0002';
  END IF;

  PERFORM ledger.append_audit_event(
    p_tenant_id,
    CASE WHEN p_legal_hold THEN 'LEGAL_HOLD_SET' ELSE 'LEGAL_HOLD_LIFTED' END,
    p_table_name,
    p_record_id,
    p_actor_id,
    NULL,
    NULL,
    jsonb_build_object('legal_hold', p_legal_hold, 'approval_token_id', p_approval_token_id)
  );
END;
$$;
ALTER FUNCTION ledger.set_record_legal_hold(UUID, TEXT, UUID, BOOLEAN, UUID, UUID) OWNER TO il_erp_guard;

-- 5.3b4 REG-11 Effective-Dated Statutory VAT Rule Resolver (resolves seeded historical 17% <=2024 vs 18% >=2025!)
CREATE OR REPLACE FUNCTION ledger.resolve_statutory_vat_rule(
  p_tenant_id      UUID,
  p_direction      TEXT,
  p_tax_point_date DATE
)
RETURNS TABLE (
  vat_rule_id        UUID,
  rule_code          VARCHAR(32),
  statutory_rate_bps INTEGER,
  effective_from     DATE,
  effective_to       DATE
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_code       TEXT;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  v_code := CASE WHEN p_direction = 'OUTPUT' THEN 'IL_STATUTORY_OUT_STD'
                 WHEN p_direction = 'INPUT'  THEN 'IL_STATUTORY_IN_STD'
                 ELSE NULL END;
  IF v_code IS NULL THEN
    RAISE EXCEPTION 'Invalid VAT direction % (expected OUTPUT or INPUT)', p_direction USING ERRCODE = '22023';
  END IF;

  RETURN QUERY
  SELECT vr.id, vr.rule_code, vr.statutory_rate_bps, vr.effective_from, vr.effective_to
    FROM ledger.vat_rules vr
   WHERE vr.tenant_id = p_tenant_id
     AND vr.rule_code = v_code
     AND p_tax_point_date >= vr.effective_from
     AND (vr.effective_to IS NULL OR p_tax_point_date <= vr.effective_to)
   ORDER BY vr.effective_from DESC
   LIMIT 1;
END;
$$;
ALTER FUNCTION ledger.resolve_statutory_vat_rule(UUID, TEXT, DATE) OWNER TO il_erp_guard;

-- 5.3c REG-06 Vendor-Admin Guarded Edition Pinning & Licensee Book Recorder (il_erp_vendor_admin ONLY!)
CREATE OR REPLACE FUNCTION ledger.update_software_release_edition(
  p_tenant_id                UUID,
  p_approval_token_id        UUID,
  p_actor_id                 UUID,
  p_registration_mode        TEXT,
  p_registration_cert_no     CHAR(8),
  p_temp_registration_no     CHAR(8),
  p_registered_edition       VARCHAR(20),
  p_edition_approval_ref     TEXT,
  p_cert_issued_at           DATE,
  p_cert_valid_until         DATE,
  p_approved_marketing_text  TEXT    DEFAULT NULL,
  p_developer_vat_id         CHAR(9) DEFAULT NULL
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_tok        RECORD;
  v_old_meta   ledger.software_release_metadata%ROWTYPE;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT action_type, consumed_at, expires_at INTO v_tok
    FROM ledger.approval_tokens
   WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
   FOR UPDATE;

  IF NOT FOUND OR v_tok.action_type <> 'EDITION_CHANGE' OR v_tok.consumed_at IS NOT NULL OR v_tok.expires_at <= now() THEN
    RAISE EXCEPTION 'REG06_EDITION_TOKEN_REQUIRED: Valid unconsumed EDITION_CHANGE approval token is required'
      USING ERRCODE = '42501';
  END IF;

  SELECT * INTO v_old_meta FROM ledger.software_release_metadata WHERE id = true FOR UPDATE;

  UPDATE ledger.approval_tokens SET consumed_at = now()
   WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;

  UPDATE ledger.software_release_metadata
     SET registration_mode          = p_registration_mode,
         developer_vat_id           = COALESCE(p_developer_vat_id, developer_vat_id),
         registration_cert_no       = p_registration_cert_no,
         temp_registration_no       = p_temp_registration_no,
         registered_edition         = p_registered_edition,
         edition_approval_ref       = p_edition_approval_ref,
         cert_issued_at             = p_cert_issued_at,
         cert_valid_until           = p_cert_valid_until,
         approved_marketing_text_he = COALESCE(p_approved_marketing_text, approved_marketing_text_he),
         -- Re-arm 120/60/30-day alerts automatically whenever cert_valid_until changes!
         alert_120d_sent_at         = CASE WHEN p_cert_valid_until IS DISTINCT FROM v_old_meta.cert_valid_until THEN NULL ELSE alert_120d_sent_at END,
         alert_60d_sent_at          = CASE WHEN p_cert_valid_until IS DISTINCT FROM v_old_meta.cert_valid_until THEN NULL ELSE alert_60d_sent_at END,
         alert_30d_sent_at          = CASE WHEN p_cert_valid_until IS DISTINCT FROM v_old_meta.cert_valid_until THEN NULL ELSE alert_30d_sent_at END,
         updated_at                 = now()
   WHERE id = true;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'SOFTWARE_EDITION_UPDATED', 'software_release_metadata', p_approval_token_id,
    p_actor_id, NULL, NULL,
    jsonb_build_object(
      'old_edition', v_old_meta.registered_edition, 'new_edition', p_registered_edition,
      'registration_mode', p_registration_mode, 'cert_no', p_registration_cert_no,
      'developer_vat_id', COALESCE(p_developer_vat_id, v_old_meta.developer_vat_id),
      'cert_valid_until', p_cert_valid_until
    )
  );
END;
$$;
ALTER FUNCTION ledger.update_software_release_edition(UUID, UUID, UUID, TEXT, CHAR(8), CHAR(8), VARCHAR(20), TEXT, DATE, DATE, TEXT, CHAR(9)) OWNER TO il_erp_guard;

CREATE OR REPLACE FUNCTION ledger.record_vendor_customer_entry(
  p_customer_legal_name     VARCHAR(120),
  p_business_address        VARCHAR(200),
  p_vat_id                  CHAR(9),
  p_phone                   VARCHAR(30),
  p_software_edition        VARCHAR(20),
  p_status                  TEXT   DEFAULT 'ACTIVE',
  p_supersedes_customer_seq BIGINT DEFAULT NULL,
  p_notes                   TEXT   DEFAULT NULL
)
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_next_seq BIGINT;
BEGIN
  UPDATE ledger.vendor_customers_seq_counter
     SET last_seq = last_seq + 1
   WHERE id = true
   RETURNING last_seq INTO v_next_seq;

  INSERT INTO ledger.vendor_customers_ledger (
    customer_seq, supersedes_customer_seq, customer_legal_name,
    business_address, vat_id, phone, software_edition, status, notes
  ) VALUES (
    v_next_seq, p_supersedes_customer_seq, p_customer_legal_name,
    p_business_address, p_vat_id, p_phone, p_software_edition, p_status, p_notes
  );

  RETURN v_next_seq;
END;
$$;
ALTER FUNCTION ledger.record_vendor_customer_entry(VARCHAR(120), VARCHAR(200), CHAR(9), VARCHAR(30), VARCHAR(20), TEXT, BIGINT, TEXT) OWNER TO il_erp_guard;

-- 5.3d REG-12 Guarded Statutory Export Transmission Recorder (ShIshurHagasha proof + strict forward-only state machine!)
CREATE OR REPLACE FUNCTION ledger.record_statutory_transmission(
  p_tenant_id               UUID,
  p_export_id               UUID,
  p_transmission_status     TEXT,
  p_submission_receipt_ref  VARCHAR(80),
  p_submission_proof_sha256 BYTEA,
  p_actor_id                UUID
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_cur        ledger.statutory_exports%ROWTYPE;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT * INTO v_cur
    FROM ledger.statutory_exports
   WHERE tenant_id = p_tenant_id AND id = p_export_id
   FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'statutory_exports % not found', p_export_id USING ERRCODE = 'P0002';
  END IF;

  -- Enforce strict forward-only state machine: GENERATED -> TRANSMITTED -> ACCEPTED|REJECTED!
  IF NOT (
    (v_cur.transmission_status = 'GENERATED'   AND p_transmission_status = 'TRANSMITTED')
    OR (v_cur.transmission_status = 'TRANSMITTED' AND p_transmission_status IN ('ACCEPTED', 'REJECTED'))
  ) THEN
    RAISE EXCEPTION 'STATUTORY_TRANSMISSION_INVALID_TRANSITION: Cannot transition % -> % (allowed: GENERATED->TRANSMITTED->ACCEPTED|REJECTED)',
      v_cur.transmission_status, p_transmission_status
      USING ERRCODE = '23514';
  END IF;

  -- REG-04/12: TRANSMITTED requires a real submission_receipt_ref (>=6 chars) AND 32-byte submission_proof_sha256!
  IF p_transmission_status = 'TRANSMITTED' THEN
    IF length(btrim(COALESCE(p_submission_receipt_ref, v_cur.submission_receipt_ref, ''))) < 6 THEN
      RAISE EXCEPTION 'chk_statutory_exports_transmission_proof: TRANSMITTED requires non-empty submission_receipt_ref (>=6 chars)'
        USING ERRCODE = '23514';
    END IF;
    IF COALESCE(p_submission_proof_sha256, v_cur.submission_proof_sha256) IS NULL
       OR octet_length(COALESCE(p_submission_proof_sha256, v_cur.submission_proof_sha256)) <> 32 THEN
      RAISE EXCEPTION 'STATUTORY_TRANSMISSION_PROOF_HASH_REQUIRED: TRANSMITTED requires 32-byte submission_proof_sha256'
        USING ERRCODE = '23514';
    END IF;
  END IF;

  UPDATE ledger.statutory_exports
     SET transmission_status     = p_transmission_status,
         submission_receipt_ref  = COALESCE(p_submission_receipt_ref, submission_receipt_ref),
         submitted_at            = CASE WHEN p_transmission_status IN ('TRANSMITTED','ACCEPTED') THEN COALESCE(submitted_at, now()) ELSE submitted_at END,
         submission_proof_sha256 = COALESCE(p_submission_proof_sha256, submission_proof_sha256)
   WHERE tenant_id = p_tenant_id AND id = p_export_id;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'STATUTORY_EXPORT_TRANSMITTED', 'statutory_exports', p_export_id,
    p_actor_id, NULL, NULL,
    jsonb_build_object('prev_status', v_cur.transmission_status, 'status', p_transmission_status, 'receipt_ref', COALESCE(p_submission_receipt_ref, v_cur.submission_receipt_ref))
  );
END;
$$;
ALTER FUNCTION ledger.record_statutory_transmission(UUID, UUID, TEXT, VARCHAR(80), BYTEA, UUID) OWNER TO il_erp_guard;

-- 5.3e REG-08 Guarded Open Format 1.31 Transmission Archive Persistence RPCs
CREATE OR REPLACE FUNCTION ledger.create_open_format_transmission(
  p_tenant_id              UUID,
  p_statutory_export_id    UUID,
  p_environment            TEXT,
  p_case_number            BIGINT,
  p_start_period           DATE,
  p_end_period             DATE,
  p_representor_company_id BIGINT,
  p_unique_id              TEXT,
  p_approval_token_id      UUID,
  p_actor_id               UUID
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_tok        RECORD;
  v_exp        ledger.statutory_exports%ROWTYPE;
  v_tenant_vat CHAR(9);
  v_id         UUID := ledger.gen_uuid_v7();
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  -- REG-08: Approval token is MANDATORY and bound to p_statutory_export_id!
  IF p_approval_token_id IS NULL THEN
    RAISE EXCEPTION 'REG08_APPROVAL_TOKEN_REQUIRED: Open Format 1.31 transmission requires a valid export-bound TRANSMIT_OPEN_FORMAT approval token'
      USING ERRCODE = '42501';
  END IF;

  SELECT action_type, target_id, consumed_at, expires_at INTO v_tok
    FROM ledger.approval_tokens
   WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
   FOR UPDATE;
  IF NOT FOUND OR v_tok.action_type <> 'TRANSMIT_OPEN_FORMAT'
     OR v_tok.target_id IS NULL OR v_tok.target_id <> p_statutory_export_id
     OR v_tok.consumed_at IS NOT NULL OR v_tok.expires_at <= now() THEN
    RAISE EXCEPTION 'INVALID_TRANSMIT_OPEN_FORMAT_TOKEN: Approval token % is invalid, wrong/missing target_id, expired, or consumed', p_approval_token_id
      USING ERRCODE = '42501';
  END IF;
  UPDATE ledger.approval_tokens SET consumed_at = now()
   WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;

  -- REG-08: Bind period and case_number strictly to the statutory_exports row and tenant VAT ID!
  SELECT * INTO v_exp
    FROM ledger.statutory_exports
   WHERE tenant_id = p_tenant_id AND id = p_statutory_export_id;
  IF NOT FOUND OR v_exp.export_type <> 'OPEN_FORMAT_131' THEN
    RAISE EXCEPTION 'REG08_INVALID_EXPORT_TYPE: statutory_export_id % must exist with export_type = OPEN_FORMAT_131', p_statutory_export_id
      USING ERRCODE = '23514';
  END IF;
  IF p_start_period IS DISTINCT FROM v_exp.period_from OR p_end_period IS DISTINCT FROM v_exp.period_to THEN
    RAISE EXCEPTION 'REG08_PERIOD_MISMATCH: Transmission period (%..%) must match statutory_exports period (%..%)',
      p_start_period, p_end_period, v_exp.period_from, v_exp.period_to
      USING ERRCODE = '23514';
  END IF;
  SELECT vat_id INTO v_tenant_vat FROM ledger.tenants WHERE id = p_tenant_id;
  IF p_case_number IS DISTINCT FROM v_tenant_vat::bigint THEN
    RAISE EXCEPTION 'REG08_CASE_NUMBER_MISMATCH: Transmission case_number (%) must match tenant VAT ID (%)',
      p_case_number, v_tenant_vat
      USING ERRCODE = '23514';
  END IF;

  INSERT INTO ledger.open_format_transmissions (
    id, tenant_id, statutory_export_id, environment, unique_id,
    case_number, start_period, end_period, representor_company_id,
    approval_token_id, overall_status, initiated_by
  ) VALUES (
    v_id, p_tenant_id, p_statutory_export_id, p_environment, p_unique_id,
    v_tenant_vat::bigint, v_exp.period_from, v_exp.period_to, p_representor_company_id,
    p_approval_token_id, 'LINKS_ISSUED', p_actor_id
  );

  RETURN v_id;
END;
$$;
ALTER FUNCTION ledger.create_open_format_transmission(UUID, UUID, TEXT, BIGINT, DATE, DATE, BIGINT, TEXT, UUID, UUID) OWNER TO il_erp_guard;

CREATE OR REPLACE FUNCTION ledger.upsert_open_format_transmission_file(
  p_tenant_id                UUID,
  p_transmission_id          UUID,
  p_file_kind                TEXT,
  p_file_name                TEXT,
  p_file_unique_id           TEXT,
  p_max_allowed_bytes        BIGINT,
  p_actual_bytes             BIGINT,
  p_file_sha256              BYTEA,
  p_resumable_upload_uri_enc BYTEA,
  p_chunk_size_bytes         BIGINT,
  p_total_chunks             INTEGER,
  p_chunks_uploaded          INTEGER,
  p_file_status              TEXT,
  p_ita_description          TEXT DEFAULT NULL,
  p_ita_error_code           TEXT DEFAULT NULL
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant    UUID := ledger.current_tenant_id();
  v_existing      ledger.open_format_transmission_files%ROWTYPE;
  v_export_id     UUID;
  v_export_map    JSONB;
  v_expected_key  TEXT;
  v_expected_hex  TEXT;
  v_actual_hex    TEXT := lower(encode(p_file_sha256, 'hex'));
  v_id            UUID;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  -- REG-07/08 Package Integrity Binding: Transmitted file SHA-256 MUST match the sealed statutory_exports.file_sha256_map!
  SELECT t.statutory_export_id, e.file_sha256_map
    INTO v_export_id, v_export_map
    FROM ledger.open_format_transmissions t
    JOIN ledger.statutory_exports e
      ON e.tenant_id = t.tenant_id AND e.id = t.statutory_export_id
   WHERE t.tenant_id = p_tenant_id AND t.id = p_transmission_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'REG07_TRANSMISSION_NOT_FOUND: Transmission % not found for tenant', p_transmission_id
      USING ERRCODE = 'P0002';
  END IF;
  -- REG-07/08 Strict File-Kind & Filename Binding: Derive allowed key strictly from p_file_kind (NEVER allow BKM named 'INI.TXT' or 'PACKAGE'!)
  IF p_file_kind = 'INI' THEN
    IF upper(btrim(p_file_name)) <> 'INI.TXT' THEN
      RAISE EXCEPTION 'REG07_TRANSMISSION_FILENAME_MISMATCH: file_kind INI requires file_name INI.TXT (got %)', p_file_name
        USING ERRCODE = '23514';
    END IF;
    v_expected_key := 'INI.TXT';
  ELSIF p_file_kind = 'BKM' THEN
    IF upper(btrim(p_file_name)) NOT IN ('BKMVDATA.ZIP', 'BKMVDATA.TXT') THEN
      RAISE EXCEPTION 'REG07_TRANSMISSION_FILENAME_MISMATCH: file_kind BKM requires file_name BKMVDATA.ZIP or BKMVDATA.TXT (got %)', p_file_name
        USING ERRCODE = '23514';
    END IF;
    v_expected_key := upper(btrim(p_file_name));
  ELSE
    RAISE EXCEPTION 'REG07_TRANSMISSION_FILE_KIND_INVALID: Unsupported file_kind (%)', p_file_kind
      USING ERRCODE = '23514';
  END IF;
  v_expected_hex := lower(btrim(COALESCE(v_export_map->>v_expected_key, '')));
  IF v_expected_hex !~ '^[0-9a-f]{64}$' OR v_expected_hex <> v_actual_hex THEN
    RAISE EXCEPTION 'REG07_TRANSMISSION_FILE_HASH_MISMATCH: Transmitted % hash (%) does not match sealed statutory_exports.file_sha256_map[%] (%)',
      p_file_name, v_actual_hex, v_expected_key, COALESCE(NULLIF(v_expected_hex, ''), 'MISSING')
      USING ERRCODE = '23514';
  END IF;

  SELECT * INTO v_existing
    FROM ledger.open_format_transmission_files
   WHERE tenant_id = p_tenant_id
     AND transmission_id = p_transmission_id
     AND file_kind = p_file_kind
   FOR UPDATE;

  -- REG-08: Initial INSERT must start in PENDING_LINK or LINK_ISSUED (cannot forge direct APPROVED on insert!)
  IF NOT FOUND THEN
    IF length(btrim(COALESCE(p_file_unique_id, ''))) = 0 THEN
      RAISE EXCEPTION 'REG07_TRANSMISSION_FILE_UNIQUE_ID_REQUIRED: Non-empty file_unique_id is required'
        USING ERRCODE = '23514';
    END IF;
    IF p_file_status NOT IN ('PENDING_LINK','LINK_ISSUED') THEN
      RAISE EXCEPTION 'REG08_FILE_INITIAL_STATUS_INVALID: New transmission file row must start in PENDING_LINK or LINK_ISSUED (got %)', p_file_status
        USING ERRCODE = '23514';
    END IF;
    INSERT INTO ledger.open_format_transmission_files (
      tenant_id, transmission_id, file_kind, file_name, file_unique_id,
      max_allowed_bytes, actual_bytes, file_sha256, resumable_upload_uri_enc,
      chunk_size_bytes, total_chunks, chunks_uploaded, file_status,
      ita_description, ita_error_code, last_polled_at, status_history
    ) VALUES (
      p_tenant_id, p_transmission_id, p_file_kind, upper(btrim(p_file_name)), btrim(p_file_unique_id),
      p_max_allowed_bytes, p_actual_bytes, p_file_sha256, p_resumable_upload_uri_enc,
      p_chunk_size_bytes, p_total_chunks, p_chunks_uploaded, p_file_status,
      p_ita_description, p_ita_error_code, now(),
      jsonb_build_array(jsonb_build_object('at', now(), 'status', p_file_status, 'chunks', p_chunks_uploaded, 'description', p_ita_description))
    )
    RETURNING id INTO v_id;
    RETURN v_id;
  END IF;

  -- REG-07: Every status update MUST match the stored file identity (file_name, file_unique_id, file_sha256, actual_bytes, total_chunks)!
  IF upper(btrim(p_file_name)) <> upper(btrim(v_existing.file_name))
     OR btrim(COALESCE(p_file_unique_id, '')) <> btrim(v_existing.file_unique_id)
     OR p_file_sha256 <> v_existing.file_sha256
     OR p_actual_bytes <> v_existing.actual_bytes
     OR p_total_chunks <> v_existing.total_chunks THEN
    RAISE EXCEPTION 'REG07_TRANSMISSION_FILE_IDENTITY_MISMATCH: Update for file_kind % must match stored file_name (%), file_unique_id (%), file_sha256, actual_bytes (%), and total_chunks (%)',
      p_file_kind, v_existing.file_name, v_existing.file_unique_id, v_existing.actual_bytes, v_existing.total_chunks
      USING ERRCODE = '23514';
  END IF;

  -- REG-08: UPLOADED/PROCESSING/APPROVED require all chunks uploaded (chunks_uploaded = total_chunks)!
  IF p_file_status IN ('UPLOADED','PROCESSING','APPROVED')
     AND GREATEST(v_existing.chunks_uploaded, p_chunks_uploaded) < v_existing.total_chunks THEN
    RAISE EXCEPTION 'REG08_INCOMPLETE_CHUNKS: Cannot advance file_status to % before all % chunks are uploaded (got %)',
      p_file_status, v_existing.total_chunks, GREATEST(v_existing.chunks_uploaded, p_chunks_uploaded)
      USING ERRCODE = '23514';
  END IF;

  UPDATE ledger.open_format_transmission_files
     SET resumable_upload_uri_enc = COALESCE(p_resumable_upload_uri_enc, resumable_upload_uri_enc),
         chunks_uploaded          = GREATEST(chunks_uploaded, p_chunks_uploaded),
         file_status              = p_file_status,
         ita_description          = COALESCE(p_ita_description, ita_description),
         ita_error_code           = COALESCE(p_ita_error_code, ita_error_code),
         last_polled_at           = now(),
         status_history           = status_history ||
           jsonb_build_array(jsonb_build_object('at', now(), 'status', p_file_status, 'chunks', p_chunks_uploaded, 'description', p_ita_description))
   WHERE id = v_existing.id
   RETURNING id INTO v_id;

  RETURN v_id;
END;
$$;
ALTER FUNCTION ledger.upsert_open_format_transmission_file(UUID, UUID, TEXT, TEXT, TEXT, BIGINT, BIGINT, BYTEA, BYTEA, BIGINT, INTEGER, INTEGER, TEXT, TEXT, TEXT) OWNER TO il_erp_guard;

-- 5.3e REG-07 Hardened record_statutory_export (upgrades 0003 without editing 0003!):
-- Validates non-null 15-digit primary_id_15 and canonical INI.TXT / BKMVDATA.TXT / PACKAGE 64-hex hashes for OPEN_FORMAT_131!
CREATE OR REPLACE FUNCTION ledger.record_statutory_export(
  p_tenant_id       UUID,
  p_export_type     TEXT,
  p_primary_id_15   CHAR(15),
  p_export_dir_ts   CHAR(8),
  p_export_path     VARCHAR(50),
  p_period_from     DATE,
  p_period_to       DATE,
  p_record_counts   JSONB,
  p_summary_totals  JSONB,
  p_file_sha256_map JSONB,
  p_actor_user_id   UUID,
  p_api_key_id      UUID DEFAULT NULL
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_export_id  UUID := ledger.gen_uuid_v7();
  v_tenant_env TEXT;
  v_meta       RECORD;
  v_head_hash  BYTEA;
  v_ini_hex    TEXT;
  v_bkmv_hex   TEXT;
  v_pkg_hex    TEXT;
  v_calc_pkg   TEXT;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT environment INTO v_tenant_env FROM ledger.tenants WHERE id = p_tenant_id;
  IF v_tenant_env IS DISTINCT FROM 'LIVE' THEN
    RAISE EXCEPTION 'STATUTORY_EXPORT_FORBIDDEN_IN_SANDBOX: Cannot record statutory_exports on non-LIVE tenant'
      USING ERRCODE = '23514';
  END IF;

  IF p_export_type = 'OPEN_FORMAT_131' THEN
    IF p_primary_id_15 IS NULL OR btrim(p_primary_id_15) !~ '^[0-9]{15}$' THEN
      RAISE EXCEPTION 'REG07_PRIMARY_ID_15_REQUIRED: OPEN_FORMAT_131 export requires a valid 15-digit primary_id_15'
        USING ERRCODE = '23514';
    END IF;
    v_ini_hex  := lower(btrim(COALESCE(p_file_sha256_map->>'INI.TXT', '')));
    v_bkmv_hex := lower(btrim(COALESCE(p_file_sha256_map->>'BKMVDATA.TXT', '')));
    v_pkg_hex  := lower(btrim(COALESCE(p_file_sha256_map->>'PACKAGE', '')));
    IF v_ini_hex !~ '^[0-9a-f]{64}$'
       OR v_bkmv_hex !~ '^[0-9a-f]{64}$'
       OR lower(btrim(COALESCE(p_file_sha256_map->>'BKMVDATA.ZIP', ''))) !~ '^[0-9a-f]{64}$'
       OR v_pkg_hex !~ '^[0-9a-f]{64}$' THEN
      RAISE EXCEPTION 'REG07_EXPORT_HASH_MAP_INCOMPLETE: OPEN_FORMAT_131 file_sha256_map requires 64-hex INI.TXT, BKMVDATA.TXT, BKMVDATA.ZIP, and PACKAGE hashes'
        USING ERRCODE = '23514';
    END IF;
    v_calc_pkg := encode(digest(convert_to('INI.TXT:' || v_ini_hex || E'\nBKMVDATA.TXT:' || v_bkmv_hex, 'UTF8'), 'sha256'), 'hex');
    IF v_pkg_hex <> v_calc_pkg THEN
      RAISE EXCEPTION 'REG07_PACKAGE_HASH_MISMATCH: file_sha256_map.PACKAGE (%) does not match canonical package hash (%)', v_pkg_hex, v_calc_pkg
        USING ERRCODE = '23514';
    END IF;
  END IF;

  SELECT registered_edition, build_id INTO v_meta
    FROM ledger.software_release_metadata
   WHERE id = true;

  SELECT last_hash INTO v_head_hash
    FROM ledger.audit_chain_heads
   WHERE tenant_id = p_tenant_id
   FOR SHARE;

  INSERT INTO ledger.statutory_exports (
    id, tenant_id, export_type, primary_id_15, export_dir_timestamp, export_path,
    period_from, period_to, registered_edition, build_id,
    record_counts, summary_totals, file_sha256_map, audit_chain_head_hash,
    exported_by
  ) VALUES (
    v_export_id, p_tenant_id, p_export_type, p_primary_id_15, p_export_dir_ts, p_export_path,
    p_period_from, p_period_to, v_meta.registered_edition, v_meta.build_id,
    p_record_counts, p_summary_totals, p_file_sha256_map, v_head_hash,
    p_actor_user_id
  );

  PERFORM ledger.append_audit_event(
    p_tenant_id,
    'STATUTORY_EXPORT_RECORDED',
    'statutory_exports',
    v_export_id,
    p_actor_user_id,
    NULL,
    p_api_key_id,
    jsonb_build_object('export_type', p_export_type, 'primary_id_15', p_primary_id_15)
  );

  RETURN v_export_id;
END;
$$;
ALTER FUNCTION ledger.record_statutory_export(UUID, TEXT, CHAR(15), CHAR(8), VARCHAR(50), DATE, DATE, JSONB, JSONB, JSONB, UUID, UUID) OWNER TO il_erp_guard;

-- 5.3f REG-05 Guarded Tenant Residency & Retention Upsert RPC (approval token + evidence SHA-256 required for any s.130A2 exception!)
CREATE OR REPLACE FUNCTION ledger.upsert_tenant_residency_and_retention(
  p_tenant_id                   UUID,
  p_db_region                   TEXT,
  p_object_storage_region       TEXT,
  p_offsite_backup_region       TEXT,
  p_primary_language            CHAR(2)  DEFAULT 'he',
  p_accounting_retention_years  SMALLINT DEFAULT 10,
  p_statistical_retention_years SMALLINT DEFAULT 3,
  p_ita_130a2_residency_ref     TEXT     DEFAULT NULL,
  p_ita_130a2_language_ref      TEXT     DEFAULT NULL,
  p_ita_130a2_evidence_sha256   TEXT     DEFAULT NULL,
  p_residency_approval_token_id UUID     DEFAULT NULL,
  p_actor_id                    UUID     DEFAULT NULL
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant       UUID := ledger.current_tenant_id();
  v_needs_exception  BOOLEAN;
  v_session_actor    UUID;
  v_expected_payload BYTEA;
  v_tok              RECORD;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  v_needs_exception := (
    p_db_region NOT IN ('il-central-1','me-west1','israelcentral','IL_ONPREM')
    OR p_object_storage_region NOT IN ('il-central-1','me-west1','israelcentral','IL_ONPREM')
    OR p_offsite_backup_region NOT IN ('il-central-1','me-west1','israelcentral','IL_ONPREM')
    OR p_primary_language NOT IN ('he','ar')
  );

  IF v_needs_exception THEN
    v_session_actor := ledger.current_verified_session_actor(p_tenant_id);
    IF v_session_actor IS NULL THEN
      RAISE EXCEPTION 'SECURITY_ACTOR_CONTEXT_MISSING: Residency/language exception requires ledger.bind_authenticated_session()'
        USING ERRCODE = '42501';
    END IF;
    IF p_actor_id IS NULL OR p_actor_id <> v_session_actor THEN
      RAISE EXCEPTION 'SECURITY_ACTOR_SPOOFING_REJECTED: Caller actor_id does not match guard-verified session actor'
        USING ERRCODE = '42501';
    END IF;
    IF p_residency_approval_token_id IS NULL
       OR COALESCE(p_ita_130a2_evidence_sha256, '') !~ '^[0-9a-fA-F]{64}$' THEN
      RAISE EXCEPTION 'REG05_RESIDENCY_EXCEPTION_PROOF_REQUIRED: Non-Israeli residency or non-HE/AR language requires a validated RESIDENCY_EXCEPTION_130A2 approval token and 64-hex evidence hash'
        USING ERRCODE = '23514';
    END IF;
    v_expected_payload := digest(
      convert_to(
        p_tenant_id::text || '|' || p_db_region || '|' || p_object_storage_region || '|' ||
        p_offsite_backup_region || '|' || p_primary_language || '|' || lower(btrim(p_ita_130a2_evidence_sha256)),
        'UTF8'
      ),
      'sha256'
    );
    SELECT action_type, target_id, payload_sha256, approved_by, consumed_at, expires_at
      INTO v_tok
      FROM ledger.approval_tokens
     WHERE tenant_id = p_tenant_id AND id = p_residency_approval_token_id
     FOR UPDATE;
    IF NOT FOUND
       OR v_tok.action_type <> 'RESIDENCY_EXCEPTION_130A2'
       OR v_tok.target_id <> p_tenant_id
       OR v_tok.consumed_at IS NOT NULL
       OR v_tok.expires_at <= now()
       OR v_tok.approved_by = v_session_actor
       OR v_tok.payload_sha256 <> v_expected_payload THEN
      RAISE EXCEPTION 'REG05_RESIDENCY_TOKEN_INVALID: Residency exception approval token is invalid, expired, already consumed, self-approved, or not bound to (tenant, regions, language, evidence_sha256)'
        USING ERRCODE = '42501';
    END IF;
    UPDATE ledger.approval_tokens SET consumed_at = now()
     WHERE tenant_id = p_tenant_id AND id = p_residency_approval_token_id;
  END IF;

  INSERT INTO ledger.tenant_residency_and_retention (
    tenant_id, db_region, object_storage_region, offsite_backup_region,
    ita_130a2_residency_ref, ita_130a2_evidence_sha256, residency_approval_token_id,
    primary_language, ita_130a2_language_ref,
    accounting_retention_years, statistical_retention_years, updated_at
  ) VALUES (
    p_tenant_id, p_db_region, p_object_storage_region, p_offsite_backup_region,
    p_ita_130a2_residency_ref, p_ita_130a2_evidence_sha256, p_residency_approval_token_id,
    p_primary_language, p_ita_130a2_language_ref,
    p_accounting_retention_years, p_statistical_retention_years, now()
  )
  ON CONFLICT (tenant_id) DO UPDATE
    SET db_region                   = EXCLUDED.db_region,
        object_storage_region       = EXCLUDED.object_storage_region,
        offsite_backup_region       = EXCLUDED.offsite_backup_region,
        ita_130a2_residency_ref     = EXCLUDED.ita_130a2_residency_ref,
        ita_130a2_evidence_sha256   = EXCLUDED.ita_130a2_evidence_sha256,
        residency_approval_token_id = EXCLUDED.residency_approval_token_id,
        primary_language            = EXCLUDED.primary_language,
        ita_130a2_language_ref      = EXCLUDED.ita_130a2_language_ref,
        accounting_retention_years  = EXCLUDED.accounting_retention_years,
        statistical_retention_years = EXCLUDED.statistical_retention_years,
        updated_at                  = now();

  IF p_actor_id IS NOT NULL THEN
    PERFORM ledger.append_audit_event(
      p_tenant_id, 'TENANT_RESIDENCY_UPDATED', 'tenant_residency_and_retention', p_tenant_id,
      p_actor_id, NULL, NULL,
      jsonb_build_object(
        'db_region', p_db_region,
        'object_storage_region', p_object_storage_region,
        'offsite_backup_region', p_offsite_backup_region,
        'primary_language', p_primary_language
      )
    );
  END IF;
END;
$$;
ALTER FUNCTION ledger.upsert_tenant_residency_and_retention(UUID, TEXT, TEXT, TEXT, CHAR(2), SMALLINT, SMALLINT, TEXT, TEXT, TEXT, UUID, UUID) OWNER TO il_erp_guard;

CREATE OR REPLACE FUNCTION ledger.finalize_open_format_transmission_status(
  p_tenant_id          UUID,
  p_transmission_id    UUID,
  p_overall_status     TEXT,
  p_ita_response_jsonb JSONB DEFAULT '{}'::jsonb
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant  UUID := ledger.current_tenant_id();
  v_ini_status  TEXT;
  v_bkm_status  TEXT;
  v_derived     TEXT;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  -- REG-08: Terminal acceptance/rejection MUST be derived strictly from persisted INI + BKM file rows (cannot forge APPROVED with 0 files!)
  IF p_overall_status IN ('APPROVED','PARTIAL_REJECTED','REJECTED','NOT_FOUND') THEN
    SELECT
      MAX(file_status) FILTER (WHERE file_kind = 'INI'),
      MAX(file_status) FILTER (WHERE file_kind = 'BKM')
      INTO v_ini_status, v_bkm_status
      FROM ledger.open_format_transmission_files
     WHERE tenant_id = p_tenant_id AND transmission_id = p_transmission_id;

    IF v_ini_status IS NULL OR v_bkm_status IS NULL THEN
      RAISE EXCEPTION 'REG08_MISSING_FILE_EVIDENCE: Cannot finalize transmission as % without both INI and BKM file records', p_overall_status
        USING ERRCODE = '23514';
    END IF;
    IF v_ini_status NOT IN ('APPROVED','REJECTED','NOT_FOUND','FAILED')
       OR v_bkm_status NOT IN ('APPROVED','REJECTED','NOT_FOUND','FAILED') THEN
      RAISE EXCEPTION 'REG08_NON_TERMINAL_FILES: Both INI (%) and BKM (%) files must reach a terminal ITA status before finalizing as %',
        v_ini_status, v_bkm_status, p_overall_status
        USING ERRCODE = '23514';
    END IF;

    v_derived := CASE
      WHEN v_ini_status = 'APPROVED' AND v_bkm_status = 'APPROVED' THEN 'APPROVED'
      WHEN v_ini_status = 'NOT_FOUND' AND v_bkm_status = 'NOT_FOUND' THEN 'NOT_FOUND'
      WHEN (v_ini_status = 'APPROVED' OR v_bkm_status = 'APPROVED')
           AND (v_ini_status = 'REJECTED' OR v_bkm_status = 'REJECTED') THEN 'PARTIAL_REJECTED'
      ELSE 'REJECTED'
    END;

    IF p_overall_status <> v_derived THEN
      RAISE EXCEPTION 'REG08_STATUS_EVIDENCE_MISMATCH: Requested overall_status % does not match per-file derived status % (INI=%, BKM=%)',
        p_overall_status, v_derived, v_ini_status, v_bkm_status
        USING ERRCODE = '23514';
    END IF;
  END IF;

  UPDATE ledger.open_format_transmissions
     SET overall_status     = p_overall_status,
         ita_response_jsonb = COALESCE(p_ita_response_jsonb, ita_response_jsonb),
         completed_at       = CASE WHEN p_overall_status IN ('APPROVED','PARTIAL_REJECTED','REJECTED','NOT_FOUND','NO_DEMAND','FAILED') THEN now() ELSE completed_at END
   WHERE tenant_id = p_tenant_id AND id = p_transmission_id;
END;
$$;
ALTER FUNCTION ledger.finalize_open_format_transmission_status(UUID, UUID, TEXT, JSONB) OWNER TO il_erp_guard;

-- 5.3f REG-09 Guarded Sec 40b Recovery Transmission Status Updater (state machine + mandatory >=9-digit ack ref!)
CREATE OR REPLACE FUNCTION ledger.mark_sec40b_outage_log_transmitted(
  p_tenant_id             UUID,
  p_log_id                UUID,
  p_new_status            TEXT,
  p_shaam_ack_ref         TEXT,
  p_actor_id              UUID
)
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_row        ledger.shaam_outage_invoice_log%ROWTYPE;
  v_ack_digits TEXT;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT * INTO v_row
    FROM ledger.shaam_outage_invoice_log
   WHERE tenant_id = p_tenant_id AND id = p_log_id
   FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'shaam_outage_invoice_log % not found', p_log_id USING ERRCODE = 'P0002';
  END IF;

  -- Enforce strict state transitions: only QUEUED_FOR_RECOVERY | FAILED_RETRY | TRANSMITTED may transition (ACKNOWLEDGED is terminal!)
  IF v_row.transmission_status NOT IN ('QUEUED_FOR_RECOVERY', 'FAILED_RETRY', 'TRANSMITTED')
     OR p_new_status NOT IN ('TRANSMITTED', 'ACKNOWLEDGED', 'FAILED_RETRY', 'REFUSED_NEEDS_DECISION') THEN
    RAISE EXCEPTION 'SEC40B_INVALID_STATE_TRANSITION: Cannot transition Sec 40b outage log % -> %',
      v_row.transmission_status, COALESCE(p_new_status, 'NULL')
      USING ERRCODE = '23514';
  END IF;

  IF p_new_status = 'ACKNOWLEDGED' THEN
    v_ack_digits := regexp_replace(COALESCE(p_shaam_ack_ref, ''), '\D', '', 'g');
    IF length(v_ack_digits) < 9 OR v_ack_digits ~ '^0+$' THEN
      RAISE EXCEPTION 'SEC40B_ACK_REF_REQUIRED: ACKNOWLEDGED status requires a >=9-digit non-zero SHAAM confirmation number (got %)',
        COALESCE(p_shaam_ack_ref, 'NULL')
        USING ERRCODE = '23514';
    END IF;
  END IF;

  UPDATE ledger.shaam_outage_invoice_log
     SET transmission_status = p_new_status,
         transmitted_at      = now(),
         shaam_ack_ref       = CASE WHEN p_new_status = 'ACKNOWLEDGED' THEN p_shaam_ack_ref ELSE shaam_ack_ref END,
         retry_count         = CASE WHEN p_new_status = 'FAILED_RETRY' THEN retry_count + 1 ELSE retry_count END,
         last_error_msg      = CASE WHEN p_new_status IN ('FAILED_RETRY', 'REFUSED_NEEDS_DECISION') THEN p_shaam_ack_ref ELSE NULL END
   WHERE tenant_id = p_tenant_id AND id = p_log_id;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'SEC40B_OUTAGE_LOG_FLUSHED', 'shaam_outage_invoice_log', p_log_id,
    p_actor_id, NULL, NULL,
    jsonb_build_object('prev_status', v_row.transmission_status, 'status', p_new_status, 'ack_ref', p_shaam_ack_ref)
  );
END;
$$;
ALTER FUNCTION ledger.mark_sec40b_outage_log_transmitted(UUID, UUID, TEXT, TEXT, UUID) OWNER TO il_erp_guard;

-- 5.3g REG-09 Upgrade reissue_reverse_charge_action3():
--   (1) Require prior REFUSED_460 / REFUSED_461 allocation row
--   (2) Require & consume document-bound SHAAM_DECISION approval token
--   (3) Require p_zero_vat_rule_id to be OUTPUT with statutory_rate_bps = 0
--   (4) Resolve default active 305 series (works for BOTH refused 305 AND refused 310!)
DROP FUNCTION IF EXISTS ledger.reissue_reverse_charge_action3(UUID, UUID, TEXT, UUID, UUID, VARCHAR(30));

CREATE OR REPLACE FUNCTION ledger.reissue_reverse_charge_action3(
  p_tenant_id         UUID,
  p_pending_doc_id    UUID,
  p_consent_ref       TEXT,
  p_zero_vat_rule_id  UUID,
  p_actor_user_id     UUID,
  p_special_alloc_no  VARCHAR(30) DEFAULT NULL,
  p_approval_token_id UUID        DEFAULT NULL
)
RETURNS TABLE (new_doc_id UUID, new_doc_no VARCHAR(20), new_je_no BIGINT)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant    UUID := ledger.current_tenant_id();
  v_orig          RECORD;
  v_orig_alloc    ledger.shaam_allocations%ROWTYPE;
  v_tok           RECORD;
  v_zero_rule     RECORD;
  v_series_305_id UUID;
  v_new_id        UUID := ledger.gen_uuid_v7();
  v_fin           RECORD;
  v_a3_payload    JSONB;
  v_next_att      INT;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  IF p_consent_ref IS NULL OR trim(p_consent_ref) = '' THEN
    RAISE EXCEPTION 'REVERSE_CHARGE_CONSENT_REQUIRED' USING ERRCODE = '23514';
  END IF;

  -- (2) Require document-bound, single-use SHAAM_DECISION approval token!
  IF p_approval_token_id IS NULL THEN
    RAISE EXCEPTION 'SHAAM_DECISION_TOKEN_REQUIRED: Reverse-charge action=3 requires a valid document-bound SHAAM_DECISION approval token'
      USING ERRCODE = '42501';
  END IF;

  SELECT action_type, target_id, consumed_at, expires_at INTO v_tok
    FROM ledger.approval_tokens
   WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
   FOR UPDATE;

  IF NOT FOUND
     OR v_tok.action_type <> 'SHAAM_DECISION'
     OR v_tok.target_id IS NULL
     OR v_tok.target_id <> p_pending_doc_id
     OR v_tok.consumed_at IS NOT NULL
     OR v_tok.expires_at <= now() THEN
    RAISE EXCEPTION 'INVALID_SHAAM_DECISION_TOKEN: Approval token % is invalid, wrong/missing target_id, expired, or already consumed', p_approval_token_id
      USING ERRCODE = '42501';
  END IF;

  -- (3) Require p_zero_vat_rule_id to be an OUTPUT VAT rule with statutory_rate_bps = 0!
  SELECT id, direction, statutory_rate_bps INTO v_zero_rule
    FROM ledger.vat_rules
   WHERE tenant_id = p_tenant_id AND id = p_zero_vat_rule_id;

  IF NOT FOUND OR v_zero_rule.direction <> 'OUTPUT' OR v_zero_rule.statutory_rate_bps <> 0 THEN
    RAISE EXCEPTION 'SHAAM_ACTION3_REQUIRES_ZERO_OUTPUT_VAT_RULE: p_zero_vat_rule_id % must be an OUTPUT vat_rule with statutory_rate_bps = 0', p_zero_vat_rule_id
      USING ERRCODE = '23514';
  END IF;

  SELECT * INTO v_orig FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_pending_doc_id FOR UPDATE;
  IF NOT FOUND
     OR v_orig.doc_type NOT IN ('305','310')
     OR NOT (v_orig.status = 'PENDING_SHAAM' OR (v_orig.status = 'FINALIZED' AND v_orig.mandatory_print_legend_code = 'OUTAGE_40B')) THEN
    RAISE EXCEPTION 'action=3 Reverse Charge requires a PENDING_SHAAM or OUTAGE_40B FINALIZED 305/310 document (got % / %)',
      COALESCE(v_orig.doc_type, 'NULL'), COALESCE(v_orig.status, 'NULL')
      USING ERRCODE = '23514';
  END IF;

  SELECT * INTO v_orig_alloc
    FROM ledger.shaam_allocations
   WHERE tenant_id = p_tenant_id AND document_id = p_pending_doc_id
   ORDER BY attempt_no DESC
   LIMIT 1;

  -- (1) Sec 47(a2) option 3 is strictly a response to an actual SHAAM refusal (REFUSED_460 / REFUSED_461)!
  IF v_orig_alloc.id IS NULL OR v_orig_alloc.status NOT IN ('REFUSED_460', 'REFUSED_461') THEN
    RAISE EXCEPTION 'SHAAM_ACTION3_REQUIRES_REFUSAL: Reverse-charge action=3 requires prior REFUSED_460 or REFUSED_461 SHAAM refusal (latest status=%)',
      COALESCE(v_orig_alloc.status, 'NONE')
      USING ERRCODE = '23514';
  END IF;

  -- (4) Resolve active default series for doc_type '305' (fixes refused 310 consolidated invoice FK mismatch!)
  SELECT id INTO v_series_305_id
    FROM ledger.document_series
   WHERE tenant_id = p_tenant_id
     AND doc_type = '305'
     AND is_active = true
   ORDER BY is_default DESC, id ASC
   LIMIT 1;

  IF v_series_305_id IS NULL THEN
    RAISE EXCEPTION 'No active document_series found for doc_type 305' USING ERRCODE = 'P0002';
  END IF;

  -- Consume SHAAM_DECISION token
  UPDATE ledger.approval_tokens SET consumed_at = now()
   WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;

  -- Step 1: Cancel original PENDING_SHAAM document (1228=1, 0 GL), OR for FINALIZED OUTAGE_40B issue an offsetting 330 credit note!
  IF v_orig.status = 'PENDING_SHAAM' THEN
    UPDATE ledger.documents
       SET status = 'CANCELLED_BEFORE_ISSUE', is_cancelled_1228 = true
     WHERE tenant_id = p_tenant_id AND id = p_pending_doc_id;
  ELSE
    DECLARE
      v_cn_id UUID := ledger.gen_uuid_v7();
      v_s330  UUID;
    BEGIN
      SELECT id INTO v_s330
        FROM ledger.document_series
       WHERE tenant_id = p_tenant_id AND doc_type = '330' AND is_active = true
       ORDER BY is_default DESC, id ASC LIMIT 1;
      INSERT INTO ledger.documents (
        id, tenant_id, doc_type, series_id, branch_id, status,
        customer_id, shipping_address_id, payment_term_id, original_document_id, credit_reason,
        doc_date, posting_date, value_date, vat_period_id, tax_point_date,
        currency_code, fx_rate_micros, fx_rate_unit, fx_total_minor,
        amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
        amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot,
        notes, created_by
      ) VALUES (
        v_cn_id, p_tenant_id, '330', v_s330, v_orig.branch_id, 'DRAFT',
        v_orig.customer_id, v_orig.shipping_address_id, v_orig.payment_term_id, v_orig.id, 'SHAAM_OUTAGE_40B_REFUSAL_REISSUE',
        v_orig.doc_date, v_orig.posting_date, v_orig.value_date, v_orig.vat_period_id, v_orig.tax_point_date,
        v_orig.currency_code, v_orig.fx_rate_micros, v_orig.fx_rate_unit, v_orig.fx_total_minor,
        v_orig.amount_before_discount_agorot, v_orig.doc_discount_agorot, v_orig.rounding_adjustment_agorot,
        v_orig.amount_after_discount_agorot, v_orig.vat_amount_agorot, v_orig.total_inc_vat_agorot,
        left('זיכוי ביטול 40ב ' || COALESCE(v_orig.doc_no, ''), 100), p_actor_user_id
      );
      INSERT INTO ledger.document_lines (
        tenant_id, document_id, line_no, transaction_type, item_id, sku_snapshot, item_family_code,
        description, extended_description, trans_uom_desc, uom_factor_micros,
        quantity_scaled4, unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
        vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
      )
      SELECT
        p_tenant_id, v_cn_id, line_no, transaction_type, item_id, sku_snapshot, item_family_code,
        description, extended_description, trans_uom_desc, uom_factor_micros,
        quantity_scaled4, unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
        vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
        FROM ledger.document_lines
       WHERE tenant_id = p_tenant_id AND document_id = p_pending_doc_id
       ORDER BY line_no;
      PERFORM ledger.finalize_document(p_tenant_id, v_cn_id, p_actor_user_id);
    END;
  END IF;

  -- Step 2: Create NEW 305 at 0% VAT with is_reverse_charge=true & reverse_charge_consent_ref
  INSERT INTO ledger.documents (
    id, tenant_id, doc_type, series_id, branch_id, status,
    customer_id, shipping_address_id, payment_term_id,
    doc_date, posting_date, value_date, vat_period_id, tax_point_date,
    currency_code, fx_rate_micros, fx_rate_unit, fx_total_minor,
    amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
    amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot,
    is_reverse_charge, reverse_charge_consent_ref,
    mandatory_print_legend_code, supplier_allocation_number_full,
    notes, created_by
  ) VALUES (
    v_new_id, p_tenant_id, '305', v_series_305_id, v_orig.branch_id, 'DRAFT',
    v_orig.customer_id, v_orig.shipping_address_id, v_orig.payment_term_id,
    v_orig.doc_date, v_orig.posting_date, v_orig.value_date, v_orig.vat_period_id, v_orig.tax_point_date,
    v_orig.currency_code, v_orig.fx_rate_micros, v_orig.fx_rate_unit, v_orig.fx_total_minor,
    v_orig.amount_before_discount_agorot, v_orig.doc_discount_agorot, v_orig.rounding_adjustment_agorot,
    v_orig.amount_after_discount_agorot, 0, v_orig.amount_after_discount_agorot,
    true, p_consent_ref, 'REVERSE_CHARGE', p_special_alloc_no,
    left('היפוך חיוב ' || COALESCE(v_orig.doc_no, ''), 100), p_actor_user_id
  );

  INSERT INTO ledger.document_lines (
    tenant_id, document_id, line_no, transaction_type, item_id, sku_snapshot, item_family_code,
    description, extended_description, trans_uom_desc, uom_factor_micros,
    quantity_scaled4, unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
    vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
  )
  SELECT
    p_tenant_id, v_new_id, line_no, transaction_type, item_id, sku_snapshot, item_family_code,
    description, extended_description, trans_uom_desc, uom_factor_micros,
    quantity_scaled4, unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
    p_zero_vat_rule_id, 0, 0
    FROM ledger.document_lines
   WHERE tenant_id = p_tenant_id AND document_id = p_pending_doc_id
   ORDER BY line_no;

  INSERT INTO ledger.document_line_links (
    tenant_id, source_doc_id, target_doc_id, link_kind, linked_amount_agorot
  ) VALUES (
    p_tenant_id, p_pending_doc_id, v_new_id, 'REVERSE_CHARGE_REISSUE', v_orig.amount_after_discount_agorot
  );

  -- Finalize new 0% reverse-charge 305 (seller PCN874 emits S with vat=0 — NEVER M!)
  SELECT * INTO v_fin FROM ledger.finalize_document(p_tenant_id, v_new_id, p_actor_user_id);

  -- Step 3: Insert REVERSE_CHARGE_A3 outbox entry into shaam_allocations referencing original shaam_invoice_id!
  v_next_att := v_orig_alloc.attempt_no + 1;
  v_a3_payload := jsonb_build_object(
    'action', 3,
    'original_shaam_invoice_id', v_orig_alloc.shaam_invoice_id,
    'replacement_doc_id', v_new_id,
    'replacement_doc_no', v_fin.doc_no,
    'reverse_charge_consent_ref', p_consent_ref,
    'special_allocation_number', p_special_alloc_no
  );
  INSERT INTO ledger.shaam_allocations (
    tenant_id, shaam_invoice_id, attempt_no, document_id,
    request_kind, transport_outcome, status, payload_sha256,
    allocation_number_full, actor_user_id, decision_taken_by, decision_approval_token_id,
    decision_taken_at, request_payload
  ) VALUES (
    p_tenant_id, v_orig_alloc.shaam_invoice_id, v_next_att, v_new_id,
    'REVERSE_CHARGE_A3', 'NOT_SENT', 'QUEUED',
    digest(convert_to(v_a3_payload::text, 'UTF8'), 'sha256'),
    p_special_alloc_no, p_actor_user_id, p_actor_user_id, p_approval_token_id,
    now(), v_a3_payload
  );

  RETURN QUERY SELECT v_new_id, v_fin.doc_no, v_fin.journal_entry_no;
END;
$$;
ALTER FUNCTION ledger.reissue_reverse_charge_action3(UUID, UUID, TEXT, UUID, UUID, VARCHAR(30), UUID) OWNER TO il_erp_guard;

-- 5.3g2 REG-10 Guarded MinimumAmount Upserter (callable by il_erp_shaam_worker & il_erp_tier3_post without direct table write!)
CREATE OR REPLACE FUNCTION ledger.upsert_shaam_minimum_amount(
  p_tenant_id      UUID,
  p_shaam_env      TEXT,
  p_effective_from DATE,
  p_effective_to   DATE,
  p_min_net_agorot BIGINT,
  p_vat_rate_bps   INTEGER,
  p_actor_user_id  UUID
)
RETURNS TABLE (
  action_taken   TEXT,
  prev_min_net   BIGINT,
  new_min_net    BIGINT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_existing   RECORD;
  v_action     TEXT;
  v_row_id     UUID;
  v_min_vat    BIGINT := ROUND((p_min_net_agorot::numeric * COALESCE(p_vat_rate_bps, 1800)::numeric) / 10000.0)::bigint;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  IF p_actor_user_id IS NULL THEN
    RAISE EXCEPTION 'SHAAM_MIN_AMOUNT_AUDIT_ACTOR_REQUIRED: actorUserId is required for MinimumAmount sync audit'
      USING ERRCODE = '23514';
  END IF;

  SELECT id, min_net_reference_agorot, effective_to, min_vat_amount_agorot
    INTO v_existing
    FROM ledger.shaam_minimum_amounts
   WHERE shaam_env = p_shaam_env AND effective_from = p_effective_from
   FOR UPDATE;

  IF NOT FOUND THEN
    -- Close any prior overlapping open-ended threshold window cleanly before inserting the new effective window!
    UPDATE ledger.shaam_minimum_amounts
       SET effective_to = (p_effective_from - 1),
           synced_at    = now()
     WHERE shaam_env = p_shaam_env
       AND effective_from < p_effective_from
       AND (effective_to IS NULL OR effective_to >= p_effective_from);

    INSERT INTO ledger.shaam_minimum_amounts (
      shaam_env, effective_from, effective_to, min_vat_amount_agorot, min_net_reference_agorot, synced_at
    ) VALUES (
      p_shaam_env, p_effective_from, p_effective_to, v_min_vat, p_min_net_agorot, now()
    ) RETURNING id INTO v_row_id;
    v_action := 'INSERT';
    PERFORM ledger.append_audit_event(
      p_tenant_id, 'SHAAM_MINIMUM_AMOUNT_INSERTED', 'shaam_minimum_amounts', v_row_id, p_actor_user_id, NULL, NULL,
      jsonb_build_object('shaam_env', p_shaam_env, 'effective_from', p_effective_from, 'min_net_agorot', p_min_net_agorot, 'min_vat_agorot', v_min_vat)
    );
    RETURN QUERY SELECT v_action, NULL::bigint, p_min_net_agorot;
    RETURN;
  END IF;

  IF v_existing.min_net_reference_agorot IS DISTINCT FROM p_min_net_agorot
     OR v_existing.effective_to IS DISTINCT FROM p_effective_to
     OR v_existing.min_vat_amount_agorot IS DISTINCT FROM v_min_vat THEN
    UPDATE ledger.shaam_minimum_amounts
       SET min_net_reference_agorot = p_min_net_agorot,
           effective_to             = p_effective_to,
           min_vat_amount_agorot    = v_min_vat,
           synced_at                = now()
     WHERE id = v_existing.id;
    v_action := 'UPDATE';
    PERFORM ledger.append_audit_event(
      p_tenant_id, 'SHAAM_MINIMUM_AMOUNT_UPDATED', 'shaam_minimum_amounts', v_existing.id, p_actor_user_id, NULL, NULL,
      jsonb_build_object(
        'shaam_env', p_shaam_env, 'effective_from', p_effective_from,
        'prev_min_net_agorot', v_existing.min_net_reference_agorot,
        'new_min_net_agorot', p_min_net_agorot
      )
    );
    RETURN QUERY SELECT v_action, v_existing.min_net_reference_agorot, p_min_net_agorot;
    RETURN;
  END IF;

  RETURN QUERY SELECT 'UNCHANGED'::text, v_existing.min_net_reference_agorot, p_min_net_agorot;
END;
$$;
ALTER FUNCTION ledger.upsert_shaam_minimum_amount(UUID, TEXT, DATE, DATE, BIGINT, INTEGER, UUID) OWNER TO il_erp_guard;

-- 5.3h REG-12 Upgrade effective_wht_rate(): tenant isolation + valid bookkeeping cert mandatory for EXEMPT_99/REDUCED_RATE!
CREATE OR REPLACE FUNCTION ledger.effective_wht_rate(
  p_tenant_id      UUID,
  p_supplier_id    UUID,
  p_section_no     SMALLINT,
  p_deduction_code CHAR(2),
  p_payment_date   DATE
)
RETURNS TABLE (required_rate_pct SMALLINT, cert_id UUID, rate_reason TEXT)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_ctx_tenant    UUID := ledger.current_tenant_id();
  v_cert          ledger.supplier_withholding_certs%ROWTYPE;
  v_rate_no_cert  SMALLINT;
  v_rate_bk_only  SMALLINT;
  v_bk_valid      BOOLEAN := false;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT rate_no_cert_pct, rate_bookkeeping_only_pct
    INTO v_rate_no_cert, v_rate_bk_only
    FROM ledger.wht_statutory_defaults
   WHERE system1000_section_no = p_section_no
     AND form856_deduction_code = p_deduction_code
     AND p_payment_date >= effective_from
     AND (effective_to IS NULL OR p_payment_date <= effective_to)
   ORDER BY effective_from DESC
   LIMIT 1;

  IF NOT FOUND THEN
    IF p_deduction_code IN ('07', '08', '24', '26') THEN
      v_rate_no_cert := 25;
      v_rate_bk_only := 25;
    ELSIF p_section_no = 6 OR p_deduction_code IN ('13', '27') THEN
      v_rate_no_cert := 35;
      v_rate_bk_only := 35;
    ELSIF p_deduction_code IN ('18', '23', '25', '28') THEN
      v_rate_no_cert := 30;
      v_rate_bk_only := 30;
    ELSE
      v_rate_no_cert := 30;
      v_rate_bk_only := 20;
    END IF;
  END IF;

  SELECT * INTO v_cert
    FROM ledger.supplier_withholding_certs
   WHERE tenant_id = p_tenant_id
     AND supplier_id = p_supplier_id
     AND system1000_section_no = p_section_no
     AND p_payment_date BETWEEN wht_valid_from AND wht_valid_to
   ORDER BY verified_at DESC, id DESC
   LIMIT 1;

  IF NOT FOUND THEN
    RETURN QUERY SELECT v_rate_no_cert, NULL::uuid, 'NO_CERT_STATUTORY_DEFAULT'::text;
    RETURN;
  END IF;

  v_bk_valid := v_cert.has_valid_bookkeeping_cert
    AND (v_cert.bookkeeping_valid_from IS NULL OR p_payment_date >= v_cert.bookkeeping_valid_from)
    AND (v_cert.bookkeeping_valid_to   IS NULL OR p_payment_date <= v_cert.bookkeeping_valid_to);

  -- Public Bodies Transactions Law: valid bookkeeping cert is MANDATORY to qualify for EXEMPT_99 or REDUCED_RATE!
  IF NOT v_bk_valid AND v_cert.cert_status IN ('EXEMPT_99', 'REDUCED_RATE') THEN
    RETURN QUERY SELECT v_rate_no_cert, v_cert.id, 'BOOKKEEPING_CERT_EXPIRED_DEFAULT'::text;
    RETURN;
  END IF;

  IF v_cert.cert_status = 'EXEMPT_99' THEN
    RETURN QUERY SELECT 0::smallint, v_cert.id, 'EXEMPT_99'::text;
    RETURN;
  ELSIF v_cert.cert_status = 'REDUCED_RATE' THEN
    RETURN QUERY SELECT v_cert.withholding_rate_pct, v_cert.id, 'REDUCED_RATE'::text;
    RETURN;
  ELSE
    IF v_bk_valid THEN
      RETURN QUERY SELECT GREATEST(v_rate_bk_only, v_cert.withholding_rate_pct)::smallint,
                          v_cert.id, 'BOOKKEEPING_ONLY_DEFAULT'::text;
    ELSE
      RETURN QUERY SELECT GREATEST(v_rate_no_cert, v_cert.withholding_rate_pct)::smallint,
                          v_cert.id, 'NO_CERT_OR_EXPIRED_DEFAULT'::text;
    END IF;
    RETURN;
  END IF;
END;
$$;
ALTER FUNCTION ledger.effective_wht_rate(UUID, UUID, SMALLINT, CHAR(2), DATE) OWNER TO il_erp_guard;

-- 5.3h2 REG-12 Upgrade tg_wht_ledger_guard() & guarded ledger.record_withholding_tax_entry() (zero direct INSERT bypass!)
CREATE OR REPLACE FUNCTION ledger.tg_wht_ledger_guard()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_req        RECORD;
  v_req_tax    BIGINT;
  v_locked     BOOLEAN;
  v_tok        RECORD;
BEGIN
  IF TG_OP = 'INSERT' THEN
    -- Block direct unguarded runtime INSERTs (all rows must flow via _post_document_to_gl or record_withholding_tax_entry)
    IF current_user <> 'il_erp_guard' THEN
      RAISE EXCEPTION 'WHT_LEDGER_GUARDED_INSERT: withholding_tax_ledger rows must be written via finalize_document() or record_withholding_tax_entry()'
        USING ERRCODE = '42501';
    END IF;

    -- Block inserts into locked Form 102 month
    SELECT EXISTS (
      SELECT 1 FROM ledger.form102_filings
       WHERE tenant_id = NEW.tenant_id AND filing_kind = 'SUPPLIER_WHT'
         AND tax_year = EXTRACT(YEAR FROM NEW.payment_date)::smallint
         AND tax_month = EXTRACT(MONTH FROM NEW.payment_date)::smallint
         AND status = 'LOCKED'
    ) INTO v_locked;
    IF v_locked THEN
      RAISE EXCEPTION 'FORM102_MONTH_LOCKED: Cannot insert withholding_tax_ledger into locked Form 102 month %/%',
        EXTRACT(MONTH FROM NEW.payment_date)::int, EXTRACT(YEAR FROM NEW.payment_date)::int
        USING ERRCODE = '23514';
    END IF;

    -- Enforce statutory rate AND actual tax_withheld_agorot >= ROUND(gross * required_rate / 100) on positive payments (excl. bank-withheld code 08)!
    IF NEW.gross_payment_inc_vat_agorot > 0 AND NOT (NEW.deduction_type_code = '08' AND COALESCE(NEW.bank_withheld_tax_agorot, 0) <> 0) THEN
      SELECT * INTO v_req
        FROM ledger.effective_wht_rate(
          NEW.tenant_id, NEW.supplier_id, NEW.system1000_section_no, NEW.deduction_type_code, NEW.payment_date
        );
      v_req_tax := ROUND((NEW.gross_payment_inc_vat_agorot::numeric * v_req.required_rate_pct::numeric) / 100.0)::bigint;

      IF NEW.withholding_rate_pct_applied < v_req.required_rate_pct OR NEW.tax_withheld_agorot < v_req_tax THEN
        IF NEW.override_approval_token_id IS NULL THEN
          RAISE EXCEPTION 'WHT_RATE_BELOW_STATUTORY: Applied rate % / tax % is below required effective rate % / tax % (%) without OVERRIDE_WHT_RATE token',
            NEW.withholding_rate_pct_applied, NEW.tax_withheld_agorot, v_req.required_rate_pct, v_req_tax, v_req.rate_reason
            USING ERRCODE = '23514';
        END IF;
        SELECT action_type, consumed_at, expires_at INTO v_tok
          FROM ledger.approval_tokens
         WHERE tenant_id = NEW.tenant_id AND id = NEW.override_approval_token_id
         FOR UPDATE;
        IF NOT FOUND OR v_tok.action_type <> 'OVERRIDE_WHT_RATE' OR v_tok.consumed_at IS NOT NULL OR v_tok.expires_at <= now() THEN
          RAISE EXCEPTION 'Invalid OVERRIDE_WHT_RATE approval token' USING ERRCODE = '42501';
        END IF;
        UPDATE ledger.approval_tokens SET consumed_at = now()
         WHERE tenant_id = NEW.tenant_id AND id = NEW.override_approval_token_id;
      END IF;
    END IF;
    RETURN NEW;
  END IF;

  RAISE EXCEPTION 'withholding_tax_ledger is immutable (% forbidden)', TG_OP USING ERRCODE = '42501';
END;
$$;
ALTER FUNCTION ledger.tg_wht_ledger_guard() OWNER TO il_erp_guard;

CREATE OR REPLACE FUNCTION ledger.record_withholding_tax_entry(
  p_tenant_id                    UUID,
  p_supplier_id                  UUID,
  p_payment_date                 DATE,
  p_deduction_type_code          CHAR(2),
  p_system1000_section_no        SMALLINT,
  p_net_payment_ex_vat_agorot    BIGINT,
  p_vat_paid_to_supplier_agorot  BIGINT,
  p_gross_payment_inc_vat_agorot BIGINT,
  p_tax_withheld_agorot          BIGINT,
  p_withholding_rate_pct_applied SMALLINT,
  p_journal_entry_id             UUID,
  p_actor_user_id                UUID,
  p_surtax_all_sources_agorot    BIGINT  DEFAULT 0,
  p_surtax_capital_agorot        BIGINT  DEFAULT 0,
  p_bank_withheld_tax_agorot     BIGINT  DEFAULT 0,
  p_override_approval_token_id   UUID    DEFAULT NULL,
  p_reverses_ledger_id           UUID    DEFAULT NULL
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_id         UUID := ledger.gen_uuid_v7();
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  INSERT INTO ledger.withholding_tax_ledger (
    id, tenant_id, supplier_id, payment_date, deduction_type_code, system1000_section_no,
    net_payment_ex_vat_agorot, vat_paid_to_supplier_agorot, gross_payment_inc_vat_agorot,
    tax_withheld_agorot, surtax_all_sources_agorot, surtax_capital_agorot, bank_withheld_tax_agorot,
    withholding_rate_pct_applied, override_approval_token_id, journal_entry_id, reverses_ledger_id, created_by
  ) VALUES (
    v_id, p_tenant_id, p_supplier_id, p_payment_date, p_deduction_type_code, p_system1000_section_no,
    p_net_payment_ex_vat_agorot, p_vat_paid_to_supplier_agorot, p_gross_payment_inc_vat_agorot,
    p_tax_withheld_agorot, COALESCE(p_surtax_all_sources_agorot, 0), COALESCE(p_surtax_capital_agorot, 0),
    COALESCE(p_bank_withheld_tax_agorot, 0), p_withholding_rate_pct_applied, p_override_approval_token_id,
    p_journal_entry_id, p_reverses_ledger_id, p_actor_user_id
  );
  RETURN v_id;
END;
$$;
ALTER FUNCTION ledger.record_withholding_tax_entry(UUID, UUID, DATE, CHAR(2), SMALLINT, BIGINT, BIGINT, BIGINT, BIGINT, SMALLINT, UUID, UUID, BIGINT, BIGINT, BIGINT, UUID, UUID) OWNER TO il_erp_guard;

-- 5.3i REG-12 Upgrade ledger.lock_form102_filing(): validate & consume approval token + exclude bank-withheld code 08 originals & reversals!
CREATE OR REPLACE FUNCTION ledger.lock_form102_filing(
  p_tenant_id         UUID,
  p_filing_kind       TEXT,
  p_tax_year          SMALLINT,
  p_tax_month         SMALLINT,
  p_actor_user_id     UUID,
  p_approval_token_id UUID DEFAULT NULL,
  p_shaam_receipt_id  TEXT DEFAULT NULL
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_filing_id  UUID;
  v_agg        RECORD;
  v_tok        RECORD;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  IF p_approval_token_id IS NOT NULL THEN
    SELECT action_type, consumed_at, expires_at INTO v_tok
      FROM ledger.approval_tokens
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
     FOR UPDATE;
    IF NOT FOUND
       OR v_tok.action_type NOT IN ('LOCK_FORM102', 'CLOSE_PERIOD')
       OR v_tok.consumed_at IS NOT NULL
       OR v_tok.expires_at <= now() THEN
      RAISE EXCEPTION 'INVALID_FORM102_LOCK_TOKEN: Approval token % is invalid, wrong action_type, expired, or already consumed', p_approval_token_id
        USING ERRCODE = '42501';
    END IF;
    UPDATE ledger.approval_tokens SET consumed_at = now()
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;
  END IF;

  INSERT INTO ledger.form102_filings (tenant_id, filing_kind, tax_year, tax_month, status)
  VALUES (p_tenant_id, p_filing_kind, p_tax_year, p_tax_month, 'OPEN')
  ON CONFLICT (tenant_id, filing_kind, tax_year, tax_month) DO NOTHING;

  SELECT id INTO v_filing_id
    FROM ledger.form102_filings
   WHERE tenant_id = p_tenant_id AND filing_kind = p_filing_kind AND tax_year = p_tax_year AND tax_month = p_tax_month
   FOR UPDATE;

  IF p_filing_kind = 'SUPPLIER_WHT' THEN
    SELECT
      ledger.round_half_up_div(COALESCE(SUM(gross_payment_inc_vat_agorot) FILTER (WHERE NOT is_dividend), 0)::numeric, 100) AS g_non,
      ledger.round_half_up_div(COALESCE(SUM(tax_withheld_agorot)          FILTER (WHERE NOT is_dividend), 0)::numeric, 100) AS t_non,
      ledger.round_half_up_div(COALESCE(SUM(gross_payment_inc_vat_agorot) FILTER (WHERE is_dividend),     0)::numeric, 100) AS g_div,
      ledger.round_half_up_div(COALESCE(SUM(tax_withheld_agorot)          FILTER (WHERE is_dividend),     0)::numeric, 100) AS t_div,
      ledger.round_half_up_div(COALESCE(SUM(vat_reg6a_agorot), 0)::numeric, 100) AS v6a
      INTO v_agg
      FROM ledger.withholding_tax_ledger
     WHERE tenant_id = p_tenant_id
       AND tax_year = p_tax_year
       AND tax_month = p_tax_month
       AND NOT (deduction_type_code = '08' AND COALESCE(bank_withheld_tax_agorot, 0) <> 0);

    UPDATE ledger.form102_filings
       SET status                  = 'LOCKED',
           filed_gross_non_div_nis = v_agg.g_non,
           filed_tax_non_div_nis   = v_agg.t_non,
           filed_gross_div_nis     = v_agg.g_div,
           filed_tax_div_nis       = v_agg.t_div,
           filed_vat_reg6a_nis     = v_agg.v6a,
           shaam_receipt_id        = p_shaam_receipt_id,
           lock_approval_token_id  = p_approval_token_id,
           locked_by               = p_actor_user_id,
           locked_at               = now(),
           revision                = revision + 1
     WHERE tenant_id = p_tenant_id AND id = v_filing_id;
  ELSE
    UPDATE ledger.form102_filings
       SET status = 'LOCKED', shaam_receipt_id = p_shaam_receipt_id,
           lock_approval_token_id = p_approval_token_id, locked_by = p_actor_user_id,
           locked_at = now(), revision = revision + 1
     WHERE tenant_id = p_tenant_id AND id = v_filing_id;
  END IF;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'FORM102_LOCKED', 'form102_filings', v_filing_id, p_actor_user_id, NULL, NULL,
    jsonb_build_object('filing_kind', p_filing_kind, 'tax_year', p_tax_year, 'tax_month', p_tax_month)
  );

  RETURN v_filing_id;
END;
$$;
ALTER FUNCTION ledger.lock_form102_filing(UUID, TEXT, SMALLINT, SMALLINT, UUID, UUID, TEXT) OWNER TO il_erp_guard;

-- 5.4a0 REG-21 Guard-Verified Session Authentication Binder (binds API key hash -> actor_user_id in guard-only _session_auth_contexts; blocks GUC spoofing!)
CREATE OR REPLACE FUNCTION ledger.bind_authenticated_session(
  p_tenant_id         UUID,
  p_api_key_plaintext TEXT
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_key_hash   BYTEA;
  v_key_rec    RECORD;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  IF p_api_key_plaintext IS NULL OR length(btrim(p_api_key_plaintext)) < 8 THEN
    RAISE EXCEPTION 'SECURITY_AUTH_INVALID_KEY: API key plaintext is missing or too short' USING ERRCODE = '42501';
  END IF;

  v_key_hash := digest(convert_to(p_api_key_plaintext, 'UTF8'), 'sha256');
  SELECT id, actor_user_id INTO v_key_rec
    FROM ledger.api_keys
   WHERE tenant_id = p_tenant_id
     AND key_hash = v_key_hash
     AND revoked_at IS NULL
     AND (expires_at IS NULL OR expires_at > now())
   LIMIT 1;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'SECURITY_AUTH_INVALID_KEY: Unrecognized, revoked, or expired API key for tenant %', p_tenant_id
      USING ERRCODE = '42501';
  END IF;

  INSERT INTO ledger._session_auth_contexts (backend_pid, tx_id, tenant_id, actor_user_id, api_key_id)
  VALUES (pg_backend_pid(), pg_current_xact_id(), p_tenant_id, v_key_rec.actor_user_id, v_key_rec.id)
  ON CONFLICT (backend_pid, tx_id) DO UPDATE
    SET tenant_id     = EXCLUDED.tenant_id,
        actor_user_id = EXCLUDED.actor_user_id,
        api_key_id    = EXCLUDED.api_key_id,
        bound_at      = now();

  RETURN v_key_rec.actor_user_id;
END;
$$;
ALTER FUNCTION ledger.bind_authenticated_session(UUID, TEXT) OWNER TO il_erp_guard;

-- 5.4 REG-21 Gate 1 Reg 10 & 17: Tamper-Evident 6-Field 24-Month HMAC Access Audit Logger + Policy-Driven DLP + Guard-Verified Session Actor + Atomic Alert/Incident!
CREATE OR REPLACE FUNCTION ledger.log_security_access(
  p_tenant_id          UUID,
  p_actor_id           UUID,
  p_actor_label        VARCHAR(80),
  p_resource_component VARCHAR(120),
  p_access_kind        TEXT,
  p_row_count          INTEGER,
  p_record_ids         TEXT[],
  p_outcome            TEXT,
  p_client_ip          INET   DEFAULT NULL,
  p_table_total_rows   BIGINT DEFAULT NULL
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant    UUID := ledger.current_tenant_id();
  v_session_actor UUID;
  v_actor_rec     RECORD;
  v_prev_seq      BIGINT;
  v_prev_hash     BYTEA;
  v_next_seq      BIGINT;
  v_now           TIMESTAMPTZ := now();
  v_retain_until  DATE;
  v_max_query       INTEGER := 500;
  v_max_24h         INTEGER := 2000;
  v_max_pct_24h     NUMERIC(5,2) := 100.00;
  v_auto_block      BOOLEAN := false;
  v_alert_channel   VARCHAR(30) := 'SECURITY_EVENTS';
  v_dataset_kind    VARCHAR(40) := NULL;
  v_policy_found    BOOLEAN := false;
  v_eff_table_total BIGINT := NULL;
  v_rolling_24h     BIGINT := 0;
  v_dlp             BOOLEAN := false;
  v_rec_ids       TEXT[] := COALESCE(p_record_ids, '{}'::text[]);
  v_eff_rows      INTEGER;
  v_canon_recs    TEXT;
  v_hmac_key      BYTEA;
  v_row_hash      BYTEA;
  v_id            UUID := ledger.gen_uuid_v7();
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  -- Authoritative actor identity: MUST come from guard-verified _session_auth_contexts (NEVER caller-writable app.actor_id GUC!)
  SELECT sac.actor_user_id INTO v_session_actor
    FROM ledger._session_auth_contexts sac
   WHERE sac.backend_pid = pg_backend_pid()
     AND sac.tx_id = pg_current_xact_id()
     AND sac.tenant_id = p_tenant_id;

  IF v_session_actor IS NULL THEN
    RAISE EXCEPTION 'SECURITY_ACTOR_CONTEXT_MISSING: Transaction must authenticate via ledger.bind_authenticated_session() before logging security access'
      USING ERRCODE = '42501';
  END IF;
  IF p_actor_id IS NULL OR p_actor_id <> v_session_actor THEN
    RAISE EXCEPTION 'SECURITY_ACTOR_SPOOFING_REJECTED: Caller actor_id (%) does not match guard-verified session actor (%)',
      COALESCE(p_actor_id::text, 'NULL'), v_session_actor::text
      USING ERRCODE = '42501';
  END IF;

  SELECT id, username INTO v_actor_rec
    FROM ledger.users
   WHERE tenant_id = p_tenant_id AND id = v_session_actor;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'SECURITY_ACTOR_UNKNOWN: Actor % does not belong to tenant %', v_session_actor, p_tenant_id
      USING ERRCODE = '42501';
  END IF;

  -- Authoritative actor_label: MUST match ledger.users.username (reject label spoofing!)
  IF NULLIF(btrim(COALESCE(p_actor_label, '')), '') IS NOT NULL
     AND btrim(p_actor_label) <> v_actor_rec.username THEN
    RAISE EXCEPTION 'SECURITY_ACTOR_LABEL_MISMATCH: Supplied actor_label (%) does not match authoritative username (%) for actor %',
      btrim(p_actor_label), v_actor_rec.username, v_session_actor
      USING ERRCODE = '42501';
  END IF;

  -- Linearize per-tenant chain via advisory xact lock on tenant
  PERFORM pg_advisory_xact_lock(hashtext('sec_audit:' || p_tenant_id::text));

  -- Prevent DLP row_count under-reporting bypass!
  v_eff_rows := GREATEST(COALESCE(p_row_count, 0), cardinality(v_rec_ids));

  -- Load policy-controlled DLP thresholds & alert_channel from ledger.dlp_alert_policies (never caller-overridable!)
  SELECT dataset_kind, max_rows_per_query, max_rows_rolling_24h, max_pct_of_table_24h, auto_block_on_breach, alert_channel
    INTO v_dataset_kind, v_max_query, v_max_24h, v_max_pct_24h, v_auto_block, v_alert_channel
    FROM ledger.dlp_alert_policies
   WHERE tenant_id = p_tenant_id
     AND resource_component = p_resource_component
     AND is_active = true
   LIMIT 1;
  v_policy_found  := FOUND;
  v_max_query     := COALESCE(v_max_query, 500);
  v_max_24h       := COALESCE(v_max_24h, 2000);
  v_max_pct_24h   := CASE WHEN v_policy_found THEN COALESCE(v_max_pct_24h, 20.00) ELSE 100.00 END;
  v_auto_block    := COALESCE(v_auto_block, false);
  v_alert_channel := COALESCE(v_alert_channel, 'SECURITY_EVENTS');

  IF p_access_kind IN ('READ','EXPORT') THEN
    -- ALWAYS derive server-side table total count for mapped datasets (NEVER trust caller-inflated p_table_total_rows!)
    IF v_policy_found AND v_dataset_kind IS NOT NULL THEN
      IF v_dataset_kind = 'CUSTOMERS' THEN
        SELECT COUNT(*)::bigint INTO v_eff_table_total FROM ledger.customers WHERE tenant_id = p_tenant_id;
      ELSIF v_dataset_kind = 'SUPPLIERS' THEN
        SELECT COUNT(*)::bigint INTO v_eff_table_total FROM ledger.suppliers WHERE tenant_id = p_tenant_id;
      ELSIF v_dataset_kind = 'DOCUMENTS' THEN
        SELECT COUNT(*)::bigint INTO v_eff_table_total FROM ledger.documents WHERE tenant_id = p_tenant_id;
      ELSIF v_dataset_kind = 'CHECKS' THEN
        SELECT COUNT(*)::bigint INTO v_eff_table_total FROM ledger.checks WHERE tenant_id = p_tenant_id;
      ELSIF v_dataset_kind = 'AUDIT_LOG' THEN
        SELECT COUNT(*)::bigint INTO v_eff_table_total FROM ledger.security_audit_log WHERE tenant_id = p_tenant_id;
      ELSE
        v_eff_table_total := p_table_total_rows;
      END IF;
    ELSE
      v_eff_table_total := p_table_total_rows;
    END IF;

    -- Rolling 24h volume counts ONLY allowed reads/exports (never previously denied attempts!)
    SELECT COALESCE(SUM(row_count), 0) INTO v_rolling_24h
      FROM ledger.security_audit_log
     WHERE tenant_id = p_tenant_id
       AND actor_id = v_session_actor
       AND resource_component = p_resource_component
       AND access_kind IN ('READ','EXPORT')
       AND outcome = 'ALLOW'
       AND occurred_at >= (v_now - INTERVAL '24 hours');

    v_dlp := (v_eff_rows > v_max_query)
          OR ((v_rolling_24h + v_eff_rows) > v_max_24h)
          OR (v_eff_table_total IS NOT NULL AND v_eff_table_total > 0
              AND (((v_rolling_24h + v_eff_rows)::numeric / v_eff_table_total::numeric) * 100.0) > v_max_pct_24h);

    -- Auto-block ONLY on ALLOW attempts so callers can persist the mandatory Reg. 10 DENY breach audit entry with true row_count/record_ids!
    IF v_dlp AND v_auto_block AND p_outcome = 'ALLOW' THEN
      RAISE EXCEPTION 'DLP_POLICY_AUTO_BLOCKED: Actor % breached DLP policy for % (rows=%, rolling24h=%, max_query=%, max_24h=%, max_pct=%)',
        v_actor_rec.username, p_resource_component, v_eff_rows, v_rolling_24h + v_eff_rows, v_max_query, v_max_24h, v_max_pct_24h
        USING ERRCODE = '42501';
    END IF;
  END IF;

  SELECT chain_seq, row_hash INTO v_prev_seq, v_prev_hash
    FROM ledger.security_audit_log
   WHERE tenant_id = p_tenant_id
   ORDER BY chain_seq DESC
   LIMIT 1;

  IF NOT FOUND THEN
    v_prev_seq := 0;
    v_prev_hash := decode(repeat('00', 32), 'hex');
  END IF;

  v_next_seq := v_prev_seq + 1;
  -- Exact 24 calendar-month statutory retention (leap-year safe!)
  v_retain_until := ((v_now AT TIME ZONE 'UTC')::date + INTERVAL '24 months')::date;
  -- Injective, order-preserving JSON array canonicalization preserving NULLs, order, and commas!
  v_canon_recs := array_to_json(v_rec_ids)::text;
  v_hmac_key   := ledger._security_audit_hmac_key(p_tenant_id);

  v_row_hash := hmac(
    v_prev_hash || convert_to(
      v_id::text || '|' || p_tenant_id::text || '|' || v_next_seq::text || '|' || v_session_actor::text || '|' ||
      v_actor_rec.username || '|' ||
      to_char(v_now AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') || '|' ||
      p_resource_component || '|' || p_access_kind || '|' ||
      v_eff_rows::text || '|' || cardinality(v_rec_ids)::text || '|' || v_canon_recs || '|' ||
      p_outcome || '|' || COALESCE(p_client_ip::text, '') || '|' || v_dlp::text || '|' || v_retain_until::text,
      'UTF8'
    ),
    v_hmac_key,
    'sha256'
  );

  INSERT INTO ledger.security_audit_log (
    id, tenant_id, chain_seq, actor_id, actor_label, occurred_at,
    resource_component, access_kind, row_count, record_ids, outcome,
    client_ip, dlp_anomaly_flag, retain_until, prev_hash, row_hash
  ) VALUES (
    v_id, p_tenant_id, v_next_seq, v_session_actor,
    v_actor_rec.username,
    v_now, p_resource_component, p_access_kind, v_eff_rows, v_rec_ids, p_outcome,
    p_client_ip, v_dlp, v_retain_until, v_prev_hash, v_row_hash
  );

  -- REG-21: Atomically emit DLP alert outbox event (using configured alert_channel) AND open a security_incidents record!
  IF v_dlp THEN
    INSERT INTO ledger.dlp_alert_outbox (
      tenant_id, audit_log_id, actor_id, resource_component, alert_channel, row_count, payload_jsonb
    ) VALUES (
      p_tenant_id, v_id, v_session_actor, p_resource_component, v_alert_channel, v_eff_rows,
      jsonb_build_object(
        'actor', v_actor_rec.username, 'access_kind', p_access_kind, 'outcome', p_outcome,
        'row_count', v_eff_rows, 'rolling_24h', v_rolling_24h + v_eff_rows,
        'table_total_rows', v_eff_table_total, 'max_pct_of_table_24h', v_max_pct_24h
      )
    );
    INSERT INTO ledger.security_incidents (
      tenant_id, incident_kind, severity, status, audit_log_id, actor_id, resource_component, summary
    ) VALUES (
      p_tenant_id, 'DLP_ANOMALY_BREACH',
      CASE WHEN v_auto_block THEN 'CRITICAL' ELSE 'HIGH' END,
      'OPEN', v_id, v_session_actor, p_resource_component,
      format('DLP anomaly by %s on %s (%s rows, outcome=%s, channel=%s)', v_actor_rec.username, p_resource_component, v_eff_rows, p_outcome, v_alert_channel)
    );
  END IF;

  RETURN v_id;
END;
$$;
ALTER FUNCTION ledger.log_security_access(UUID, UUID, VARCHAR(80), VARCHAR(120), TEXT, INTEGER, TEXT[], TEXT, INET, BIGINT) OWNER TO il_erp_guard;

-- 5.4a2 REG-21 External WORM Signed Head Anchor Recorder (detects tail truncation & privileged rewrite!)
CREATE OR REPLACE FUNCTION ledger.record_security_audit_head_anchor(
  p_tenant_id           UUID,
  p_external_worm_ref   TEXT,
  p_expected_total_rows BIGINT DEFAULT NULL,
  p_expected_head_hash  BYTEA  DEFAULT NULL
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_cur_cnt    BIGINT;
  v_cur_head   BYTEA;
  v_next_aseq  BIGINT;
  v_hmac_key   BYTEA;
  v_anchor_mac BYTEA;
  v_id         UUID := ledger.gen_uuid_v7();
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('sec_audit:' || p_tenant_id::text));

  SELECT COUNT(*)::bigint, COALESCE((
    SELECT row_hash FROM ledger.security_audit_log
     WHERE tenant_id = p_tenant_id
     ORDER BY chain_seq DESC LIMIT 1
  ), decode(repeat('00', 32), 'hex'))
    INTO v_cur_cnt, v_cur_head
    FROM ledger.security_audit_log
   WHERE tenant_id = p_tenant_id;

  IF p_expected_total_rows IS NOT NULL AND p_expected_total_rows <> v_cur_cnt THEN
    RAISE EXCEPTION 'REG21_HEAD_ANCHOR_COUNT_MISMATCH: expected %, actual %', p_expected_total_rows, v_cur_cnt USING ERRCODE = '23514';
  END IF;
  IF p_expected_head_hash IS NOT NULL AND p_expected_head_hash <> v_cur_head THEN
    RAISE EXCEPTION 'REG21_HEAD_ANCHOR_HASH_MISMATCH' USING ERRCODE = '23514';
  END IF;

  SELECT COALESCE(MAX(anchor_seq), 0) + 1 INTO v_next_aseq
    FROM ledger.security_audit_head_anchors WHERE tenant_id = p_tenant_id;

  v_hmac_key := ledger._security_audit_hmac_key(p_tenant_id);
  v_anchor_mac := hmac(
    v_cur_head || convert_to(p_tenant_id::text || '|' || v_next_aseq::text || '|' || v_cur_cnt::text || '|' || p_external_worm_ref, 'UTF8'),
    v_hmac_key,
    'sha256'
  );

  INSERT INTO ledger.security_audit_head_anchors (
    id, tenant_id, anchor_seq, expected_total_rows, expected_head_hash, anchor_hmac, external_worm_ref
  ) VALUES (
    v_id, p_tenant_id, v_next_aseq, v_cur_cnt, v_cur_head, v_anchor_mac, p_external_worm_ref
  );

  RETURN v_id;
END;
$$;
ALTER FUNCTION ledger.record_security_audit_head_anchor(UUID, TEXT, BIGINT, BYTEA) OWNER TO il_erp_guard;

-- 5.4a3 REG-21 Least-Privilege Audited Security Log Reader (for Security Officer / DPO / CPA Auditor ONLY!)
CREATE OR REPLACE FUNCTION ledger.read_security_audit_log(
  p_tenant_id UUID,
  p_limit     INTEGER DEFAULT 100,
  p_offset    INTEGER DEFAULT 0
)
RETURNS TABLE (
  id                 UUID,
  chain_seq          BIGINT,
  actor_id           UUID,
  actor_label        VARCHAR(80),
  occurred_at        TIMESTAMPTZ,
  resource_component VARCHAR(120),
  access_kind        TEXT,
  row_count          INTEGER,
  record_ids         TEXT[],
  outcome            TEXT,
  dlp_anomaly_flag   BOOLEAN,
  retain_until       DATE
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant    UUID := ledger.current_tenant_id();
  v_session_actor UUID;
  v_read_ids      TEXT[];
  v_lim           INTEGER := LEAST(GREATEST(COALESCE(p_limit, 100), 1), 500);
  v_off           INTEGER := GREATEST(COALESCE(p_offset, 0), 0);
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  -- Fail closed (Reg. 10): audited security log reader MUST have a guard-bound session actor in ledger._session_auth_contexts!
  SELECT actor_user_id INTO v_session_actor
    FROM ledger._session_auth_contexts
   WHERE backend_pid = pg_backend_pid()
     AND tx_id = pg_current_xact_id()
     AND tenant_id = p_tenant_id;

  IF v_session_actor IS NULL THEN
    RAISE EXCEPTION 'SECURITY_ACTOR_CONTEXT_MISSING: Transaction must call bind_authenticated_session(tenant_id, api_key) before reading security_audit_log'
      USING ERRCODE = '42501';
  END IF;

  SELECT COALESCE(array_agg(sub.id::text ORDER BY sub.chain_seq DESC), '{}'::text[])
    INTO v_read_ids
    FROM (
      SELECT s.id, s.chain_seq
        FROM ledger.security_audit_log s
       WHERE s.tenant_id = p_tenant_id
       ORDER BY s.chain_seq DESC
       LIMIT v_lim OFFSET v_off
    ) sub;

  PERFORM ledger.log_security_access(
    p_tenant_id, v_session_actor, NULL, 'SECURITY_AUDIT_LOG_READ', 'READ',
    cardinality(v_read_ids), v_read_ids, 'ALLOW', NULL, NULL
  );

  RETURN QUERY
  SELECT s.id, s.chain_seq, s.actor_id, s.actor_label, s.occurred_at,
         s.resource_component, s.access_kind, s.row_count, s.record_ids,
         s.outcome, s.dlp_anomaly_flag, s.retain_until
    FROM ledger.security_audit_log s
   WHERE s.tenant_id = p_tenant_id
   ORDER BY s.chain_seq DESC
   LIMIT v_lim OFFSET v_off;
END;
$$;
ALTER FUNCTION ledger.read_security_audit_log(UUID, INTEGER, INTEGER) OWNER TO il_erp_guard;

-- 5.4b REG-21 Cryptographic HMAC Chain & External Head-Anchor Verifier (catches rewrite, reorder, NULL injection, retain_until tamper & tail truncation!)
CREATE OR REPLACE FUNCTION ledger.verify_security_audit_chain(
  p_tenant_id           UUID,
  p_expected_head_hash  BYTEA  DEFAULT NULL,
  p_expected_total_rows BIGINT DEFAULT NULL
)
RETURNS TABLE (
  total_rows     BIGINT,
  broken_seq     BIGINT,
  is_intact      BOOLEAN,
  head_hash_hex  TEXT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant  UUID := ledger.current_tenant_id();
  v_rec         RECORD;
  v_anchor      RECORD;
  v_hmac_key    BYTEA;
  v_exp_prev    BYTEA := decode(repeat('00', 32), 'hex');
  v_exp_hash    BYTEA;
  v_exp_amac    BYTEA;
  v_canon_recs  TEXT;
  v_cnt         BIGINT := 0;
  v_head        BYTEA := decode(repeat('00', 32), 'hex');
  v_at_anchor   BYTEA := NULL;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  -- Read guard-only HMAC key without mutating DB if log is empty
  SELECT key_bytes INTO v_hmac_key
    FROM ledger._guard_internal_keys
   WHERE tenant_id = p_tenant_id AND key_purpose = 'SECURITY_AUDIT_HMAC';

  -- Load latest external WORM head anchor if present
  SELECT * INTO v_anchor
    FROM ledger.security_audit_head_anchors
   WHERE tenant_id = p_tenant_id
   ORDER BY anchor_seq DESC
   LIMIT 1;

  IF v_hmac_key IS NULL THEN
    SELECT COUNT(*)::bigint INTO v_cnt FROM ledger.security_audit_log WHERE tenant_id = p_tenant_id;
    IF v_cnt = 0 AND v_anchor.id IS NULL THEN
      IF (p_expected_total_rows IS NOT NULL AND p_expected_total_rows <> 0)
         OR (p_expected_head_hash IS NOT NULL AND p_expected_head_hash <> v_head) THEN
        RETURN QUERY SELECT 0::BIGINT, COALESCE(p_expected_total_rows, 0::BIGINT), false, encode(v_head, 'hex');
      ELSE
        RETURN QUERY SELECT 0::BIGINT, NULL::BIGINT, true, encode(v_head, 'hex');
      END IF;
      RETURN;
    END IF;
    RETURN QUERY SELECT v_cnt, 0::BIGINT, false, encode(v_head, 'hex');
    RETURN;
  END IF;

  IF v_anchor.id IS NOT NULL THEN
    v_exp_amac := hmac(
      v_anchor.expected_head_hash || convert_to(
        v_anchor.tenant_id::text || '|' || v_anchor.anchor_seq::text || '|' ||
        v_anchor.expected_total_rows::text || '|' || v_anchor.external_worm_ref,
        'UTF8'
      ),
      v_hmac_key,
      'sha256'
    );
    IF v_anchor.anchor_hmac <> v_exp_amac THEN
      RETURN QUERY SELECT 0::BIGINT, 0::BIGINT, false, encode(v_head, 'hex');
      RETURN;
    END IF;
  END IF;

  FOR v_rec IN
    SELECT * FROM ledger.security_audit_log
     WHERE tenant_id = p_tenant_id
     ORDER BY chain_seq ASC
  LOOP
    v_cnt := v_cnt + 1;
    IF v_rec.chain_seq <> v_cnt OR v_rec.prev_hash <> v_exp_prev THEN
      RETURN QUERY SELECT v_cnt, v_rec.chain_seq, false, encode(v_head, 'hex');
      RETURN;
    END IF;
    v_canon_recs := array_to_json(v_rec.record_ids)::text;
    v_exp_hash := hmac(
      v_rec.prev_hash || convert_to(
        v_rec.id::text || '|' || v_rec.tenant_id::text || '|' || v_rec.chain_seq::text || '|' || v_rec.actor_id::text || '|' ||
        v_rec.actor_label || '|' ||
        to_char(v_rec.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') || '|' ||
        v_rec.resource_component || '|' || v_rec.access_kind || '|' ||
        v_rec.row_count::text || '|' || cardinality(v_rec.record_ids)::text || '|' || v_canon_recs || '|' ||
        v_rec.outcome || '|' || COALESCE(v_rec.client_ip::text, '') || '|' ||
        v_rec.dlp_anomaly_flag::text || '|' || v_rec.retain_until::text,
        'UTF8'
      ),
      v_hmac_key,
      'sha256'
    );
    IF v_rec.row_hash <> v_exp_hash THEN
      RETURN QUERY SELECT v_cnt, v_rec.chain_seq, false, encode(v_head, 'hex');
      RETURN;
    END IF;
    v_exp_prev := v_rec.row_hash;
    v_head := v_rec.row_hash;
    IF v_anchor.id IS NOT NULL AND v_cnt = v_anchor.expected_total_rows THEN
      v_at_anchor := v_rec.row_hash;
    END IF;
  END LOOP;

  -- Verify against latest external WORM head anchor (catches tail truncation & rewrite!)
  IF v_anchor.id IS NOT NULL THEN
    IF v_cnt < v_anchor.expected_total_rows THEN
      RETURN QUERY SELECT v_cnt, v_anchor.expected_total_rows, false, encode(v_head, 'hex');
      RETURN;
    END IF;
    IF v_anchor.expected_total_rows > 0 AND v_at_anchor IS DISTINCT FROM v_anchor.expected_head_hash THEN
      RETURN QUERY SELECT v_cnt, v_anchor.expected_total_rows, false, encode(v_head, 'hex');
      RETURN;
    END IF;
  END IF;

  -- Verify against caller-supplied external WORM anchor expectations when provided!
  IF p_expected_total_rows IS NOT NULL AND v_cnt <> p_expected_total_rows THEN
    RETURN QUERY SELECT v_cnt, p_expected_total_rows, false, encode(v_head, 'hex');
    RETURN;
  END IF;
  IF p_expected_head_hash IS NOT NULL AND v_head <> p_expected_head_hash THEN
    RETURN QUERY SELECT v_cnt, v_cnt, false, encode(v_head, 'hex');
    RETURN;
  END IF;

  RETURN QUERY SELECT v_cnt, NULL::BIGINT, true, encode(v_head, 'hex');
END;
$$;
ALTER FUNCTION ledger.verify_security_audit_chain(UUID, BYTEA, BIGINT) OWNER TO il_erp_guard;

-- 5.5 REG-10 OAuth 90-Day Expiry Alert Checker (14 / 7 / 2 days + EXPIRING / NEEDS_REAUTH status transitions!)
CREATE OR REPLACE FUNCTION ledger.check_shaam_oauth_expiry_alerts(
  p_tenant_id UUID,
  p_as_of     TIMESTAMPTZ DEFAULT now()
)
RETURNS TABLE (
  token_id        UUID,
  shaam_env       TEXT,
  days_remaining  INTEGER,
  alert_tier      TEXT,
  new_status      TEXT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant UUID := ledger.current_tenant_id();
  v_rec        RECORD;
  v_days       INTEGER;
  v_tier       TEXT;
  v_status     TEXT;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  FOR v_rec IN
    SELECT * FROM ledger.shaam_oauth_tokens
     WHERE tenant_id = p_tenant_id AND status IN ('ACTIVE', 'EXPIRING')
     FOR UPDATE
  LOOP
    v_days := CEIL(EXTRACT(EPOCH FROM (v_rec.refresh_token_expires_at - p_as_of)) / 86400.0)::INTEGER;
    v_tier := NULL;
    v_status := CASE
      WHEN v_days <= 0  THEN 'NEEDS_REAUTH'
      WHEN v_days <= 14 THEN 'EXPIRING'
      ELSE v_rec.status
    END;

    IF v_days <= 0 THEN
      v_tier := 'EXPIRED_NEEDS_REAUTH';
      UPDATE ledger.shaam_oauth_tokens
         SET status = 'NEEDS_REAUTH', alert_day88_sent_at = COALESCE(alert_day88_sent_at, p_as_of)
       WHERE id = v_rec.id;
    ELSIF v_days <= 2 AND v_rec.alert_day88_sent_at IS NULL THEN
      v_tier := 'DAY_88_2D_URGENT';
      UPDATE ledger.shaam_oauth_tokens
         SET status = 'EXPIRING', alert_day88_sent_at = p_as_of
       WHERE id = v_rec.id;
    ELSIF v_days <= 7 AND v_rec.alert_day83_sent_at IS NULL THEN
      v_tier := 'DAY_83_7D_WARNING';
      UPDATE ledger.shaam_oauth_tokens
         SET status = 'EXPIRING', alert_day83_sent_at = p_as_of
       WHERE id = v_rec.id;
    ELSIF v_days <= 14 AND v_rec.alert_day76_sent_at IS NULL THEN
      v_tier := 'DAY_76_14D_NOTICE';
      UPDATE ledger.shaam_oauth_tokens
         SET status = 'EXPIRING', alert_day76_sent_at = p_as_of
       WHERE id = v_rec.id;
    ELSIF v_status <> v_rec.status THEN
      UPDATE ledger.shaam_oauth_tokens SET status = v_status WHERE id = v_rec.id;
    END IF;

    IF v_tier IS NOT NULL THEN
      RETURN QUERY SELECT v_rec.id, v_rec.shaam_env, v_days, v_tier, v_status;
    END IF;
  END LOOP;
END;
$$;
ALTER FUNCTION ledger.check_shaam_oauth_expiry_alerts(UUID, TIMESTAMPTZ) OWNER TO il_erp_guard;

-- 5.6 REG-06 Software Registration Certificate 120 / 60 / 30 Day Alert Checker
CREATE OR REPLACE FUNCTION ledger.check_software_cert_expiry_alerts(
  p_as_of DATE DEFAULT CURRENT_DATE
)
RETURNS TABLE (
  registration_cert_no CHAR(8),
  days_remaining       INTEGER,
  alert_tier           TEXT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_meta ledger.software_release_metadata%ROWTYPE;
  v_days INTEGER;
  v_tier TEXT := NULL;
BEGIN
  SELECT * INTO v_meta FROM ledger.software_release_metadata WHERE id = true FOR UPDATE;
  IF NOT FOUND OR v_meta.cert_valid_until IS NULL THEN
    RETURN;
  END IF;

  v_days := (v_meta.cert_valid_until - p_as_of);
  IF v_days <= 30 AND v_meta.alert_30d_sent_at IS NULL THEN
    v_tier := 'CERT_30D_CRITICAL';
    UPDATE ledger.software_release_metadata SET alert_30d_sent_at = now() WHERE id = true;
  ELSIF v_days <= 60 AND v_meta.alert_60d_sent_at IS NULL THEN
    v_tier := 'CERT_60D_WARNING';
    UPDATE ledger.software_release_metadata SET alert_60d_sent_at = now() WHERE id = true;
  ELSIF v_days <= 120 AND v_meta.alert_120d_sent_at IS NULL THEN
    v_tier := 'CERT_120D_NOTICE';
    UPDATE ledger.software_release_metadata SET alert_120d_sent_at = now() WHERE id = true;
  END IF;

  IF v_tier IS NOT NULL THEN
    RETURN QUERY SELECT v_meta.registration_cert_no, v_days, v_tier;
  END IF;
END;
$$;
ALTER FUNCTION ledger.check_software_cert_expiry_alerts(DATE) OWNER TO il_erp_guard;

-- 5.7 Upgrade ledger.lock_vat_period() (REG-11: govern 6-month stale override with approval_token + audit!)
CREATE OR REPLACE FUNCTION ledger.lock_vat_period(
  p_tenant_id         UUID,
  p_vat_report_period CHAR(6),
  p_actor_user_id     UUID,
  p_allow_stale_6m    BOOLEAN DEFAULT false,
  p_api_key_id        UUID    DEFAULT NULL
)
RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant    UUID := ledger.current_tenant_id();
  v_period_ids    UUID[];
  v_max_end       DATE;
  v_pending_cnt   INT;
  v_bad_mc        RECORD;
  v_stale_cnt     INT;
  v_locked_cnt    INT;
  v_override_tok  UUID;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  PERFORM 1 FROM ledger.users
   WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR KEY SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Actor user % missing or inactive', p_actor_user_id USING ERRCODE = '42501';
  END IF;

  SELECT array_agg(id ORDER BY id), MAX(end_date)
    INTO v_period_ids, v_max_end
    FROM (
      SELECT id, end_date
        FROM ledger.fiscal_periods
       WHERE tenant_id = p_tenant_id
         AND vat_report_period = p_vat_report_period
       ORDER BY id
       FOR UPDATE
    ) locked_fp;

  IF v_period_ids IS NULL OR cardinality(v_period_ids) = 0 THEN
    RAISE EXCEPTION 'No fiscal_periods found for vat_report_period %', p_vat_report_period USING ERRCODE = 'P0002';
  END IF;

  SELECT COUNT(*) INTO v_pending_cnt
    FROM ledger.documents
   WHERE tenant_id = p_tenant_id
     AND vat_period_id = ANY(v_period_ids)
     AND status = 'PENDING_SHAAM';

  IF v_pending_cnt > 0 THEN
    RAISE EXCEPTION 'PENDING_SHAAM_BLOCKS_VAT_LOCK: % PENDING_SHAAM document(s) exist in VAT period %',
      v_pending_cnt, p_vat_report_period
      USING ERRCODE = '23514';
  END IF;

  FOR v_bad_mc IN
    WITH posted_facts AS (
      SELECT jvf.*
        FROM ledger.journal_vat_facts jvf
        JOIN ledger.journal_entries je
          ON je.tenant_id = jvf.tenant_id AND je.id = jvf.journal_entry_id
       WHERE jvf.tenant_id = p_tenant_id
         AND jvf.vat_period_id = ANY(v_period_ids)
         AND je.status = 'POSTED'
         AND jvf.pcn874_tx_type IN ('M', 'C')
         AND COALESCE(jvf.storno_reason, '') <> 'ALLOCATION_REJECTED'
    )
    SELECT
      counterparty_vat_id,
      doc_ref,
      COALESCE(SUM(vat_deductible_agorot) FILTER (WHERE pcn874_tx_type = 'M'), 0) AS m_vat,
      COALESCE(SUM(vat_deductible_agorot) FILTER (WHERE pcn874_tx_type = 'C'), 0) AS c_vat
      FROM posted_facts
     GROUP BY counterparty_vat_id, doc_ref
    HAVING COALESCE(SUM(vat_deductible_agorot) FILTER (WHERE pcn874_tx_type = 'C'), 0)
         > COALESCE(SUM(vat_deductible_agorot) FILTER (WHERE pcn874_tx_type = 'M'), 0)
  LOOP
    RAISE EXCEPTION 'PCN874_215_MC_MISMATCH: Self-invoice C vat (%) exceeds M vat (%) for supplier % ref %',
      v_bad_mc.c_vat, v_bad_mc.m_vat, v_bad_mc.counterparty_vat_id, v_bad_mc.doc_ref
      USING ERRCODE = '23514';
  END LOOP;

  SELECT COUNT(*) INTO v_stale_cnt
    FROM ledger.journal_vat_facts jvf
    JOIN ledger.journal_entries je
      ON je.tenant_id = jvf.tenant_id AND je.id = jvf.journal_entry_id
   WHERE jvf.tenant_id = p_tenant_id
     AND jvf.vat_period_id = ANY(v_period_ids)
     AND je.status = 'POSTED'
     AND jvf.pcn874_tx_type IN ('T', 'K', 'R', 'P', 'H', 'C')
     AND jvf.doc_date < (v_max_end - INTERVAL '6 months')::date;

  IF v_stale_cnt > 0 THEN
    IF NOT p_allow_stale_6m THEN
      RAISE EXCEPTION 'PCN874_208_STALE_INPUT: % input VAT fact(s) older than 6 months before %', v_stale_cnt, v_max_end
        USING ERRCODE = '23514';
    END IF;

    -- REG-11 Governance: overriding 6-month stale inputs REQUIRES a valid unconsumed OVERRIDE_STALE_INPUT_6M token!
    SELECT id INTO v_override_tok
      FROM ledger.approval_tokens
     WHERE tenant_id = p_tenant_id
       AND action_type = 'OVERRIDE_STALE_INPUT_6M'
       AND target_id = v_period_ids[1]
       AND consumed_at IS NULL
       AND expires_at > now()
     ORDER BY created_at DESC
     LIMIT 1
     FOR UPDATE;

    IF v_override_tok IS NULL THEN
      RAISE EXCEPTION 'PCN874_208_OVERRIDE_TOKEN_REQUIRED: Overriding % stale (>6m) input VAT facts requires an active OVERRIDE_STALE_INPUT_6M approval_token',
        v_stale_cnt
        USING ERRCODE = '42501';
    END IF;

    UPDATE ledger.approval_tokens SET consumed_at = now()
     WHERE tenant_id = p_tenant_id AND id = v_override_tok;

    PERFORM ledger.append_audit_event(
      p_tenant_id, 'VAT_STALE_6M_OVERRIDE', 'fiscal_periods', v_period_ids[1],
      p_actor_user_id, NULL, p_api_key_id,
      jsonb_build_object('vat_report_period', p_vat_report_period, 'stale_count', v_stale_cnt, 'approval_token_id', v_override_tok)
    );
  END IF;

  UPDATE ledger.fiscal_periods
     SET vat_status    = 'LOCKED',
         vat_locked_at = COALESCE(vat_locked_at, now()),
         vat_locked_by = COALESCE(vat_locked_by, p_actor_user_id)
   WHERE tenant_id = p_tenant_id
     AND id = ANY(v_period_ids)
     AND vat_status = 'OPEN';

  GET DIAGNOSTICS v_locked_cnt = ROW_COUNT;

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'VAT_PERIOD_LOCKED', 'fiscal_periods', v_period_ids[1],
    p_actor_user_id, NULL, p_api_key_id,
    jsonb_build_object('vat_report_period', p_vat_report_period, 'periods_locked', v_locked_cnt)
  );

  RETURN v_locked_cnt;
END;
$$;
ALTER FUNCTION ledger.lock_vat_period(UUID, CHAR(6), UUID, BOOLEAN, UUID) OWNER TO il_erp_guard;

-- 5.8 Upgrade ledger.finalize_document() (REG-02, REG-09 STRICT '>' + VAT>0 + Intra-Union 2026/2027 + Shekel Payload, REG-14 Multi-Day Cash + Tourist Evidence!)
CREATE OR REPLACE FUNCTION ledger.finalize_document(
  p_tenant_id         UUID,
  p_doc_id            UUID,
  p_actor_user_id     UUID,
  p_api_key_id        UUID DEFAULT NULL,
  p_approval_token_id UUID DEFAULT NULL,
  p_override_token_id UUID DEFAULT NULL
)
RETURNS TABLE (
  final_status        TEXT,
  doc_no              VARCHAR(20),
  journal_entry_no    BIGINT,
  shaam_allocation_id UUID
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant         UUID := ledger.current_tenant_id();
  v_doc                ledger.documents%ROWTYPE;
  v_tenant             ledger.tenants%ROWTYPE;
  v_meta               ledger.software_release_metadata%ROWTYPE;
  v_cust               ledger.customers%ROWTYPE;
  v_credit_group_id    UUID;
  v_billing_cust       ledger.customers%ROWTYPE;
  v_sup                ledger.suppliers%ROWTYPE;
  v_series             ledger.document_series%ROWTYPE;
  v_next_num           BIGINT;
  v_perm_seq           BIGINT;
  v_doc_no             VARCHAR(20);
  v_eff_tax_point      DATE;
  v_vat_thresh         ledger.vat_statutory_thresholds%ROWTYPE;
  v_exempt_ytd         BIGINT;
  v_has_credit_link    BOOLEAN := false;
  v_d110_sum           BIGINT;
  v_d110_cnt           BIGINT;
  v_d120_sum           BIGINT;
  v_d120_cnt           BIGINT;
  v_cash_sum           BIGINT;
  v_shaam_env          TEXT;
  v_min_amt            ledger.shaam_minimum_amounts%ROWTYPE;
  v_needs_shaam        BOOLEAN := false;
  v_is_intra_union     BOOLEAN := false;
  v_force_zero_ded     BOOLEAN := false;
  v_ap_verified        BOOLEAN := false;
  v_tok                RECORD;
  v_alloc_id           UUID := NULL;
  v_je_no              BIGINT := NULL;
  v_sw_num             TEXT;
  v_shaam_inv_id       VARCHAR(50);
  v_req_payload        JSONB;
  v_deal_key           TEXT;
  v_deal_total         BIGINT;
  v_deal_party         TEXT;
  v_is_unlinked_cash   BOOLEAN := false;
  v_cash_thresh        ledger.cash_law_thresholds%ROWTYPE;
  v_cur_cum_cash       BIGINT;
  v_allowed_cash       BIGINT;
  v_obligo_now         BIGINT;
  v_src_line           RECORD;
  v_already_linked     BIGINT;
  v_332_src            RECORD;
  v_332_used           BIGINT;
  v_chk                RECORD;
  v_next_ev_seq        INT;
  v_snap_addr          ledger.customer_addresses%ROWTYPE;
  v_rem_disc           BIGINT;
  v_abs_total_lines    BIGINT;
  v_dl_rec             RECORD;
  v_alloc_amt          BIGINT;
  v_sum_alloc          BIGINT := 0;
  v_app_item           JSONB;
  v_app_net_sum        BIGINT := 0;
  v_app_vat_sum        BIGINT := 0;
  v_exemp_bad_cnt        INT := 0;
  v_bad_chk_payee_cnt    INT := 0;
  v_tok_consumed_cash    BOOLEAN := false;
  v_has_payment_link     BOOLEAN := false;
  v_pa_invalid_cnt       INT := 0;
  v_doc_gross_cash_basis BIGINT := 0;
  v_non_r_net            BIGINT := 0;
  v_non_r_vat            BIGINT := 0;
  v_has_proforma_convert BOOLEAN := false;
  v_actor_name           TEXT := '';
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  SELECT * INTO v_doc FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Document % not found', p_doc_id USING ERRCODE = 'P0002';
  END IF;
  IF v_doc.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'Document % is already % (doc_no=%)', p_doc_id, v_doc.status, v_doc.doc_no
      USING ERRCODE = '23514';
  END IF;

  -- Rank 1 -> 2 -> 4 -> 11 -> 13 -> 25 -> 26 -> 27 -> 28 (Canonical Lock Order!)
  SELECT * INTO v_tenant FROM ledger.tenants WHERE id = p_tenant_id FOR KEY SHARE;
  SELECT * INTO v_meta   FROM ledger.software_release_metadata WHERE id = true;
  v_shaam_env := CASE WHEN v_tenant.environment = 'LIVE' THEN 'PRODUCTION' ELSE 'SANDBOX' END;

  PERFORM 1 FROM ledger.users WHERE tenant_id = p_tenant_id AND id = p_actor_user_id AND is_active = true FOR KEY SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Actor user % missing or inactive', p_actor_user_id USING ERRCODE = '42501';
  END IF;

  PERFORM 1
    FROM ledger.fiscal_periods
   WHERE tenant_id = p_tenant_id
     AND (id = v_doc.vat_period_id OR (period_kind = 'REGULAR' AND v_doc.posting_date BETWEEN start_date AND end_date))
   ORDER BY id
   FOR SHARE;

  IF v_doc.customer_id IS NOT NULL THEN
    SELECT * INTO v_cust FROM ledger.customers WHERE tenant_id = p_tenant_id AND id = v_doc.customer_id;
    v_credit_group_id := COALESCE(v_cust.billing_customer_id, v_cust.id);
    SELECT * INTO v_billing_cust
      FROM ledger.customers
     WHERE tenant_id = p_tenant_id AND id = v_credit_group_id
     FOR UPDATE;
  END IF;

  IF v_doc.supplier_id IS NOT NULL THEN
    SELECT * INTO v_sup
      FROM ledger.suppliers
     WHERE tenant_id = p_tenant_id AND id = v_doc.supplier_id
     FOR SHARE;
  END IF;

  IF v_doc.series_id IS NULL THEN
    SELECT * INTO v_series
      FROM ledger.document_series
     WHERE tenant_id = p_tenant_id AND doc_type = v_doc.doc_type AND is_default = true AND is_active = true
     ORDER BY id LIMIT 1 FOR UPDATE;
  ELSE
    SELECT * INTO v_series
      FROM ledger.document_series
     WHERE tenant_id = p_tenant_id AND id = v_doc.series_id AND doc_type = v_doc.doc_type AND is_active = true
     FOR UPDATE;
  END IF;
  IF v_series.id IS NULL THEN
    RAISE EXCEPTION 'No active document_series found for doc_type %', v_doc.doc_type USING ERRCODE = 'P0002';
  END IF;

  PERFORM 1
    FROM ledger.documents
   WHERE tenant_id = p_tenant_id
     AND id IN (
       SELECT p_doc_id
       UNION
       SELECT dll.source_doc_id
         FROM ledger.document_line_links dll
        WHERE dll.tenant_id = p_tenant_id AND dll.target_doc_id = p_doc_id
     )
   ORDER BY id FOR UPDATE;

  SELECT * INTO v_doc FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id;
  IF v_doc.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'Concurrent finalization detected on document %', p_doc_id USING ERRCODE = '40001';
  END IF;

  PERFORM 1
    FROM ledger.document_lines
   WHERE tenant_id = p_tenant_id
     AND id IN (
       SELECT dll.source_line_id
         FROM ledger.document_line_links dll
        WHERE dll.tenant_id = p_tenant_id AND dll.target_doc_id = p_doc_id AND dll.source_line_id IS NOT NULL
     )
   ORDER BY id FOR UPDATE;

  PERFORM 1
    FROM ledger.checks
   WHERE tenant_id = p_tenant_id
     AND id IN (
       SELECT dp.check_id
         FROM ledger.document_payments dp
        WHERE dp.tenant_id = p_tenant_id AND dp.document_id = p_doc_id AND dp.check_id IS NOT NULL
     )
   ORDER BY id FOR UPDATE;

  -- Delivery note dispatch_timestamp (R2-ADJ-18, Test #9)
  IF v_doc.doc_type IN ('200','205') AND v_doc.dispatch_timestamp IS NULL THEN
    RAISE EXCEPTION 'DISPATCH_TIMESTAMP_REQUIRED: Delivery note (%) requires dispatch_timestamp', v_doc.doc_type
      USING ERRCODE = '23514';
  END IF;

  -- REG-02 Receipt 400 mandatory recipient signature capture (default ON; only validated statutory exemptions allowed!)
  IF v_doc.doc_type = '400' AND v_tenant.require_receipt_400_signer THEN
    IF COALESCE(length(btrim(v_doc.recipient_signer_name)), 0) < 2 AND COALESCE(btrim(v_doc.recipient_ack_ref), '') = '' THEN
      IF v_doc.receipt_signer_exemption_kind IS NULL THEN
        RAISE EXCEPTION 'RECEIPT_400_SIGNER_REQUIRED: Statutory receipt 400 requires recipient_signer_name (>=2 chars), recipient_ack_ref, or a validated receipt_signer_exemption_kind'
          USING ERRCODE = '23514';
      ELSIF v_doc.receipt_signer_exemption_kind = 'ELECTRONIC_AUTO_ACK' THEN
        RAISE EXCEPTION 'RECEIPT_400_SIGNER_REQUIRED: ELECTRONIC_AUTO_ACK exemption requires non-empty recipient_ack_ref'
          USING ERRCODE = '23514';
      ELSIF v_doc.receipt_signer_exemption_kind = 'BANK_STANDING_ORDER' THEN
        SELECT COUNT(*)::int INTO v_exemp_bad_cnt
          FROM ledger.document_payments dp
         WHERE dp.tenant_id = p_tenant_id
           AND dp.document_id = p_doc_id
           AND dp.payment_method NOT IN ('4', '8');
        IF v_exemp_bad_cnt > 0 THEN
          RAISE EXCEPTION 'RECEIPT_400_EXEMPTION_INVALID: BANK_STANDING_ORDER exemption permits only bank transfer (4) or standing order (8) payments'
            USING ERRCODE = '23514';
        END IF;
      ELSIF v_doc.receipt_signer_exemption_kind = 'REMOTE_CARD_CLEARING' THEN
        SELECT COUNT(*)::int INTO v_exemp_bad_cnt
          FROM ledger.document_payments dp
         WHERE dp.tenant_id = p_tenant_id
           AND dp.document_id = p_doc_id
           AND (dp.payment_method <> '3' OR (COALESCE(btrim(dp.shva_auth_code), '') = '' AND COALESCE(btrim(dp.psp_tx_ref), '') = ''));
        IF v_exemp_bad_cnt > 0 THEN
          RAISE EXCEPTION 'RECEIPT_400_EXEMPTION_INVALID: REMOTE_CARD_CLEARING exemption permits only card clearing (3) payments with shva_auth_code or psp_tx_ref'
            USING ERRCODE = '23514';
        END IF;
      END IF;
    END IF;
  END IF;

  -- REG-11 Statutory VAT Parameters Enforcement (Exempt Dealer 122,833 ILS cap, s.47A 362 ILS; 29,112 ILS applies ONLY to cash payments below!)
  SELECT * INTO v_vat_thresh
    FROM ledger.vat_statutory_thresholds
   WHERE v_doc.doc_date >= effective_from
     AND (effective_to IS NULL OR v_doc.doc_date <= effective_to)
   LIMIT 1;

  IF v_tenant.dealer_vat_status = 'EXEMPT' THEN
    IF v_doc.doc_type IN ('305','310','320','330','331') THEN
      RAISE EXCEPTION 'EXEMPT_DEALER_TAX_INVOICE_FORBIDDEN: Exempt dealer (עוסק פטור) cannot issue tax invoice doc_type %', v_doc.doc_type
        USING ERRCODE = '23514';
    END IF;
    IF v_doc.doc_type IN ('400','405') AND v_vat_thresh.exempt_dealer_cap_agorot IS NOT NULL THEN
      SELECT COALESCE(SUM(d_ex.total_inc_vat_agorot), 0) INTO v_exempt_ytd
        FROM ledger.documents d_ex
       WHERE d_ex.tenant_id = p_tenant_id
         AND d_ex.status = 'FINALIZED'
         AND d_ex.doc_type IN ('400','405')
         AND EXTRACT(YEAR FROM d_ex.doc_date) = EXTRACT(YEAR FROM v_doc.doc_date);
      IF (v_exempt_ytd + v_doc.total_inc_vat_agorot) > v_vat_thresh.exempt_dealer_cap_agorot THEN
        RAISE EXCEPTION 'EXEMPT_DEALER_CAP_EXCEEDED: Annual exempt-dealer turnover % exceeds statutory ceiling % agorot',
          v_exempt_ytd + v_doc.total_inc_vat_agorot, v_vat_thresh.exempt_dealer_cap_agorot
          USING ERRCODE = '23514';
      END IF;
    END IF;
  ELSIF v_vat_thresh.id IS NOT NULL THEN
    -- s.47A Tax Invoice Mandatory Rule (>= 362 ILS for 2026) on dealer receipts (405 or unlinked 400) when customer requests or B2B dealer sale
    IF v_doc.doc_type = '405'
       AND (v_doc.s47a_tax_invoice_requested OR (v_cust.id IS NOT NULL AND v_cust.customer_kind = 'B2B_DEALER'))
       AND v_doc.total_inc_vat_agorot >= v_vat_thresh.tax_invoice_mandatory_agorot THEN
      RAISE EXCEPTION 'VAT_S47A_TAX_INVOICE_REQUIRED: Transaction % agorot >= % agorot requires a tax invoice (305/320) under VAT Law s.47A',
        v_doc.total_inc_vat_agorot, v_vat_thresh.tax_invoice_mandatory_agorot
        USING ERRCODE = '23514';
    ELSIF v_doc.doc_type = '400'
       AND v_doc.s47a_tax_invoice_requested
       AND v_doc.total_inc_vat_agorot >= v_vat_thresh.tax_invoice_mandatory_agorot THEN
      SELECT EXISTS (
        SELECT 1
          FROM ledger.document_line_links dll
          JOIN ledger.documents sd ON sd.tenant_id = dll.tenant_id AND sd.id = dll.source_doc_id
         WHERE dll.tenant_id = p_tenant_id
           AND dll.target_doc_id = p_doc_id
           AND dll.link_kind = 'PAYMENT_AGAINST'
           AND sd.status = 'FINALIZED'
           AND sd.doc_type IN ('305','310','320')
      ) INTO v_has_payment_link;
      IF NOT v_has_payment_link THEN
        RAISE EXCEPTION 'VAT_S47A_TAX_INVOICE_REQUIRED: Unlinked 400 receipt % agorot >= % agorot with s47a_tax_invoice_requested=true requires a tax invoice (305/320) under VAT Law s.47A',
          v_doc.total_inc_vat_agorot, v_vat_thresh.tax_invoice_mandatory_agorot
          USING ERRCODE = '23514';
      END IF;
    END IF;
  END IF;

  -- REG-02 Instruction 9: 14-day tax-point invoice timing check (server-derived from linked 200/205 when NULL; requires OVERRIDE_INV_TIMING_14D token!)
  IF v_doc.doc_type IN ('305','310','320') THEN
    SELECT COALESCE(
      v_doc.tax_point_date,
      (SELECT MIN((sd.dispatch_timestamp AT TIME ZONE 'Asia/Jerusalem')::date)
         FROM ledger.document_line_links dll
         JOIN ledger.documents sd ON sd.tenant_id = dll.tenant_id AND sd.id = dll.source_doc_id
        WHERE dll.tenant_id = p_tenant_id
          AND dll.target_doc_id = p_doc_id
          AND sd.doc_type IN ('200','205')
          AND sd.dispatch_timestamp IS NOT NULL),
      v_doc.doc_date
    ) INTO v_eff_tax_point;

    IF v_doc.doc_date > (v_eff_tax_point + 14) THEN
      IF COALESCE(btrim(v_doc.tax_point_override_reason), '') = '' THEN
        RAISE EXCEPTION 'INVOICE_14_DAY_TIMING_VIOLATION: doc_date % exceeds 14 days after tax_point_date % (provide tax_point_override_reason + OVERRIDE_INV_TIMING_14D token)',
          v_doc.doc_date, v_eff_tax_point
          USING ERRCODE = '23514';
      END IF;
      IF p_override_token_id IS NULL THEN
        RAISE EXCEPTION 'INVOICE_14_DAY_OVERRIDE_TOKEN_REQUIRED: Overcoming 14-day tax-point limit requires an active OVERRIDE_INV_TIMING_14D approval token'
          USING ERRCODE = '42501';
      END IF;
      SELECT action_type, target_id, consumed_at, expires_at INTO v_tok
        FROM ledger.approval_tokens
       WHERE tenant_id = p_tenant_id AND id = p_override_token_id
       FOR UPDATE;
      IF NOT FOUND OR v_tok.action_type <> 'OVERRIDE_INV_TIMING_14D'
         OR (v_tok.target_id IS NOT NULL AND v_tok.target_id <> p_doc_id)
         OR v_tok.consumed_at IS NOT NULL OR v_tok.expires_at <= now() THEN
        RAISE EXCEPTION 'Invalid OVERRIDE_INV_TIMING_14D approval token' USING ERRCODE = '42501';
      END IF;
      UPDATE ledger.approval_tokens SET consumed_at = now()
       WHERE tenant_id = p_tenant_id AND id = p_override_token_id;
      PERFORM ledger.append_audit_event(
        p_tenant_id, 'INVOICE_14D_TIMING_OVERRIDE', 'documents', p_doc_id, p_actor_user_id, NULL, p_api_key_id,
        jsonb_build_object('tax_point_date', v_eff_tax_point, 'doc_date', v_doc.doc_date, 'reason', v_doc.tax_point_override_reason, 'token_id', p_override_token_id)
      );
    END IF;
  END IF;

  -- REG-02 Instruction 9(e) / VAT Reg 23A: BOTH Credit Tax Invoice 330 AND Credit Notice 331 require credit_reason + structural link to FINALIZED 305/310/320 of SAME customer!
  IF v_doc.doc_type IN ('330', '331') THEN
    IF COALESCE(btrim(v_doc.credit_reason), '') = '' THEN
      RAISE EXCEPTION 'CREDIT_REASON_REQUIRED: Document % requires explicit credit_reason (Instruction 9(e) / VAT Reg 23A)', v_doc.doc_type
        USING ERRCODE = '23514';
    END IF;
    v_has_credit_link := false;
    IF v_doc.original_document_id IS NOT NULL THEN
      SELECT EXISTS (
        SELECT 1 FROM ledger.documents orig
         WHERE orig.tenant_id = p_tenant_id
           AND orig.id = v_doc.original_document_id
           AND orig.status = 'FINALIZED'
           AND orig.doc_type IN ('305','310','320')
           AND orig.customer_id IS NOT DISTINCT FROM v_doc.customer_id
      ) INTO v_has_credit_link;
    END IF;
    IF NOT v_has_credit_link THEN
      SELECT EXISTS (
        SELECT 1
          FROM ledger.document_line_links dll
          JOIN ledger.documents orig ON orig.tenant_id = dll.tenant_id AND orig.id = dll.source_doc_id
         WHERE dll.tenant_id = p_tenant_id
           AND dll.target_doc_id = p_doc_id
           AND orig.status = 'FINALIZED'
           AND orig.doc_type IN ('305','310','320')
           AND orig.customer_id IS NOT DISTINCT FROM v_doc.customer_id
      ) INTO v_has_credit_link;
    END IF;
    IF NOT v_has_credit_link THEN
      RAISE EXCEPTION 'CREDIT_ORIGINAL_INVOICE_LINK_REQUIRED: Document % requires structural original_document_id or document_line_links reference to a FINALIZED 305/310/320 of the same customer',
        v_doc.doc_type
        USING ERRCODE = '23514';
    END IF;
  END IF;

  -- Validate D110 totals + rounding_adjustment_agorot against C100[1219]
  SELECT COUNT(*), COALESCE(SUM(line_total_ex_vat_agorot), 0)
    INTO v_d110_cnt, v_d110_sum
    FROM ledger.document_lines
   WHERE tenant_id = p_tenant_id AND document_id = p_doc_id;

  IF v_doc.doc_type NOT IN ('400','405','410','420') THEN
    IF v_d110_cnt = 0 THEN
      RAISE EXCEPTION 'Document type % requires at least 1 document_line', v_doc.doc_type USING ERRCODE = '23514';
    END IF;
    IF v_doc.doc_type <> '840' THEN
      PERFORM 1 FROM ledger.document_lines
       WHERE tenant_id = p_tenant_id AND document_id = p_doc_id AND quantity_scaled4 = 0;
      IF FOUND THEN
        RAISE EXCEPTION 'Live document type % cannot contain zero-quantity lines', v_doc.doc_type USING ERRCODE = '23514';
      END IF;
    END IF;
    IF v_d110_sum + v_doc.rounding_adjustment_agorot <> v_doc.amount_before_discount_agorot THEN
      RAISE EXCEPTION 'DOC_TOTAL_MISMATCH: SUM(D110) (%) + rounding (%) != amount_before_discount (%)',
        v_d110_sum, v_doc.rounding_adjustment_agorot, v_doc.amount_before_discount_agorot
        USING ERRCODE = '23514';
    END IF;
  END IF;

  -- Deterministic Largest Remainder pro-rata doc discount allocation
  IF v_doc.doc_discount_agorot > 0 AND v_d110_cnt > 0 THEN
    SELECT COALESCE(SUM(ABS(line_total_ex_vat_agorot)), 0)
      INTO v_abs_total_lines
      FROM ledger.document_lines
     WHERE tenant_id = p_tenant_id AND document_id = p_doc_id;

    IF v_abs_total_lines > 0 THEN
      v_sum_alloc := 0;
      FOR v_dl_rec IN
        SELECT id, line_total_ex_vat_agorot,
               (v_doc.doc_discount_agorot::numeric * ABS(line_total_ex_vat_agorot)::numeric) / v_abs_total_lines::numeric AS exact_share
          FROM ledger.document_lines
         WHERE tenant_id = p_tenant_id AND document_id = p_doc_id
         ORDER BY line_no
      LOOP
        v_alloc_amt := FLOOR(v_dl_rec.exact_share)::bigint;
        v_sum_alloc := v_sum_alloc + v_alloc_amt;
        UPDATE ledger.document_lines
           SET line_doc_discount_alloc_agorot = v_alloc_amt
         WHERE tenant_id = p_tenant_id AND id = v_dl_rec.id;
      END LOOP;

      v_rem_disc := v_doc.doc_discount_agorot - v_sum_alloc;
      IF v_rem_disc > 0 THEN
        FOR v_dl_rec IN
          SELECT id
            FROM ledger.document_lines
           WHERE tenant_id = p_tenant_id AND document_id = p_doc_id
           ORDER BY ((v_doc.doc_discount_agorot::numeric * ABS(line_total_ex_vat_agorot)::numeric) % v_abs_total_lines::numeric) DESC,
                    line_no ASC
           LIMIT v_rem_disc
        LOOP
          UPDATE ledger.document_lines
             SET line_doc_discount_alloc_agorot = line_doc_discount_alloc_agorot + 1
           WHERE tenant_id = p_tenant_id AND id = v_dl_rec.id;
        END LOOP;
      END IF;
    END IF;
  END IF;

  -- Validate D120 payments sum against C100[1223]
  SELECT COUNT(*), COALESCE(SUM(amount_agorot), 0),
         COALESCE(SUM(amount_agorot) FILTER (WHERE payment_method = '1'), 0)
    INTO v_d120_cnt, v_d120_sum, v_cash_sum
    FROM ledger.document_payments
   WHERE tenant_id = p_tenant_id AND document_id = p_doc_id;

  IF v_doc.doc_type IN ('320','400','405','410','420') THEN
    IF v_d120_cnt = 0 THEN
      RAISE EXCEPTION 'Document type % requires at least 1 document_payments line', v_doc.doc_type USING ERRCODE = '23514';
    END IF;
    IF v_d120_sum <> v_doc.total_inc_vat_agorot THEN
      RAISE EXCEPTION 'D120_SUM_MISMATCH: SUM(document_payments) (%) != total_inc_vat_agorot (%)',
        v_d120_sum, v_doc.total_inc_vat_agorot
        USING ERRCODE = '23514';
    END IF;
    -- REG-14 Open checks strictly forbidden: every check payment line (2) must carry non-empty payee_name (>=2 chars)!
    SELECT COUNT(*)::int INTO v_bad_chk_payee_cnt
      FROM ledger.document_payments dp
     WHERE dp.tenant_id = p_tenant_id
       AND dp.document_id = p_doc_id
       AND dp.payment_method = '2'
       AND (COALESCE(dp.payee_name_specified, false) = false OR dp.payee_name IS NULL OR length(btrim(dp.payee_name)) < 2);
    IF v_bad_chk_payee_cnt > 0 THEN
      RAISE EXCEPTION 'CASH_LAW_OPEN_CHECK_FORBIDDEN: Every check payment line requires payee_name_specified=true and non-empty payee_name (>=2 chars)'
        USING ERRCODE = '23514';
    END IF;
  END IF;

  -- N:M line fulfillment ceilings
  FOR v_src_line IN
    SELECT dll.source_line_id, dll.link_kind, dll.linked_qty_scaled4, dll.override_approval_token_id,
           sl.quantity_scaled4 AS orig_qty
      FROM ledger.document_line_links dll
      JOIN ledger.document_lines sl
        ON sl.tenant_id = dll.tenant_id AND sl.id = dll.source_line_id
     WHERE dll.tenant_id = p_tenant_id
       AND dll.target_doc_id = p_doc_id
       AND dll.source_line_id IS NOT NULL
       AND dll.link_kind IN ('FULFILLMENT', 'CONSOLIDATION', 'RESERVATION_FULFILLMENT')
  LOOP
    SELECT COALESCE(SUM(dll2.linked_qty_scaled4), 0) INTO v_already_linked
      FROM ledger.document_line_links dll2
      JOIN ledger.documents td
        ON td.tenant_id = dll2.tenant_id AND td.id = dll2.target_doc_id
     WHERE dll2.tenant_id = p_tenant_id
       AND dll2.source_line_id = v_src_line.source_line_id
       AND dll2.link_kind IN ('FULFILLMENT', 'CONSOLIDATION', 'RESERVATION_FULFILLMENT')
       AND td.status IN ('FINALIZED', 'PENDING_SHAAM')
       AND td.id <> p_doc_id;

    IF ABS(v_already_linked + v_src_line.linked_qty_scaled4) > ABS(v_src_line.orig_qty) THEN
      IF v_src_line.override_approval_token_id IS NULL THEN
        RAISE EXCEPTION 'OVER_FULFILLMENT: source line % qty=% already_linked=% requested=%',
          v_src_line.source_line_id, v_src_line.orig_qty, v_already_linked, v_src_line.linked_qty_scaled4
          USING ERRCODE = '23514';
      END IF;
    END IF;
  END LOOP;

  -- Proforma 332 conversion ceiling
  FOR v_332_src IN
    SELECT dll.source_doc_id, dll.linked_amount_agorot, sd.amount_after_discount_agorot AS src_net
      FROM ledger.document_line_links dll
      JOIN ledger.documents sd
        ON sd.tenant_id = dll.tenant_id AND sd.id = dll.source_doc_id
     WHERE dll.tenant_id = p_tenant_id
       AND dll.target_doc_id = p_doc_id
       AND dll.link_kind = 'PROFORMA_CONVERT'
       AND sd.doc_type = '332'
  LOOP
    SELECT COALESCE(SUM(dll2.linked_amount_agorot), 0) INTO v_332_used
      FROM ledger.document_line_links dll2
      JOIN ledger.documents td
        ON td.tenant_id = dll2.tenant_id AND td.id = dll2.target_doc_id
     WHERE dll2.tenant_id = p_tenant_id
       AND dll2.source_doc_id = v_332_src.source_doc_id
       AND dll2.link_kind = 'PROFORMA_CONVERT'
       AND td.status IN ('FINALIZED', 'PENDING_SHAAM')
       AND td.id <> p_doc_id;

    IF v_332_used + COALESCE(v_332_src.linked_amount_agorot, v_doc.amount_after_discount_agorot) > v_332_src.src_net THEN
      RAISE EXCEPTION 'PROFORMA_332_CEILING_EXCEEDED: converted total exceeds 332 net %', v_332_src.src_net
        USING ERRCODE = '23514';
    END IF;
  END LOOP;

  -- REG-14 Israeli Cash Reduction Law (Aug 2022+) + REG-11 VAT Law s.47A 29,112 ILS Cash Prohibition
  IF v_cash_sum > 0 AND v_doc.doc_type IN ('320','400','405','410') THEN
    -- Prevent bypassing 6,000 ILS dealer cap by setting cash_deal_kind to PRIVATE_PERSON / PRIVATE_VEHICLE_SALE / TOURIST!
    IF v_doc.cash_deal_kind IN ('PRIVATE_PERSON', 'PRIVATE_VEHICLE_SALE') THEN
      IF (v_cust.id IS NOT NULL AND v_cust.customer_kind = 'B2B_DEALER')
         OR (v_sup.id IS NOT NULL AND NULLIF(btrim(COALESCE(v_sup.vat_id, '')), '') IS NOT NULL AND v_sup.vat_id <> '000000000') THEN
        RAISE EXCEPTION 'CASH_DEAL_KIND_DEALER_COUNTERPARTY: cash_deal_kind % is forbidden when counterparty is a dealer (6,000 ILS dealer cap applies)',
          v_doc.cash_deal_kind
          USING ERRCODE = '23514';
      END IF;
    ELSIF v_doc.cash_deal_kind = 'TOURIST' THEN
      IF v_cust.id IS NULL
         OR v_cust.customer_kind <> 'TOURIST'
         OR (NULLIF(btrim(COALESCE(v_cust.vat_id, '')), '') IS NOT NULL AND v_cust.vat_id <> '000000000') THEN
        RAISE EXCEPTION 'CASH_DEAL_KIND_DEALER_COUNTERPARTY: cash_deal_kind TOURIST requires customer_kind=TOURIST with no Israeli dealer VAT ID'
          USING ERRCODE = '23514';
      END IF;
    END IF;

    -- Non-default cash_deal_kind (other than DEALER_ANY / TOURIST) requires documented evidence + doc-bound OVERRIDE_CASH_DEAL_KIND approval token!
    IF v_doc.cash_deal_kind NOT IN ('DEALER_ANY', 'TOURIST') THEN
      IF COALESCE(length(btrim(v_doc.cash_deal_evidence_ref)), 0) < 3 THEN
        RAISE EXCEPTION 'CASH_DEAL_KIND_EVIDENCE_REQUIRED: Non-dealer cash_deal_kind % requires non-blank cash_deal_evidence_ref (>=3 chars)',
          v_doc.cash_deal_kind
          USING ERRCODE = '23514';
      END IF;
      IF p_override_token_id IS NULL THEN
        RAISE EXCEPTION 'CASH_DEAL_KIND_OVERRIDE_TOKEN_REQUIRED: Non-dealer cash_deal_kind % requires a valid document-bound OVERRIDE_CASH_DEAL_KIND approval token',
          v_doc.cash_deal_kind
          USING ERRCODE = '42501';
      END IF;
      SELECT action_type, target_id, consumed_at, expires_at INTO v_tok
        FROM ledger.approval_tokens
       WHERE tenant_id = p_tenant_id AND id = p_override_token_id
       FOR UPDATE;
      IF NOT FOUND OR v_tok.action_type <> 'OVERRIDE_CASH_DEAL_KIND'
         OR v_tok.target_id IS NULL OR v_tok.target_id <> p_doc_id
         OR v_tok.consumed_at IS NOT NULL OR v_tok.expires_at <= now() THEN
        RAISE EXCEPTION 'INVALID_OVERRIDE_CASH_DEAL_KIND_TOKEN: Approval token % is invalid, wrong/missing target_id, expired, or already consumed',
          p_override_token_id
          USING ERRCODE = '42501';
      END IF;
      UPDATE ledger.approval_tokens SET consumed_at = now()
       WHERE tenant_id = p_tenant_id AND id = p_override_token_id;
      v_tok_consumed_cash := true;
    END IF;

    v_deal_party := CASE
      WHEN v_doc.cash_deal_kind <> 'DEALER_ANY' THEN v_doc.cash_deal_kind
      WHEN v_cust.id IS NOT NULL AND v_cust.customer_kind = 'TOURIST' THEN 'TOURIST'
      ELSE 'DEALER_ANY'
    END;

    -- REG-11 VAT Law s.47A(b) Cash Payment Prohibition (> 29,112 ILS for 2026) applies strictly to cash payment lines (payment_method='1') on dealer transactions!
    IF v_deal_party = 'DEALER_ANY'
       AND v_tenant.dealer_vat_status = 'AUTHORIZED'
       AND v_vat_thresh.vat_law_cash_cap_agorot IS NOT NULL
       AND v_cash_sum > v_vat_thresh.vat_law_cash_cap_agorot THEN
      RAISE EXCEPTION 'VAT_LAW_CASH_CAP_EXCEEDED: Cash payment % agorot exceeds VAT Law s.47A cash prohibition ceiling % agorot',
        v_cash_sum, v_vat_thresh.vat_law_cash_cap_agorot
        USING ERRCODE = '23514';
    END IF;

    SELECT * INTO v_cash_thresh
      FROM ledger.cash_law_thresholds
     WHERE deal_party_kind = v_deal_party
       AND v_doc.doc_date >= effective_from
       AND (effective_to IS NULL OR v_doc.doc_date <= effective_to)
     LIMIT 1;

    -- UNCONDITIONAL single-receipt statutory cap BEFORE any OVERRIDE_CASH_UNLINKED check!
    -- An unlinked-bucket override may only attest two <=6K receipts belong to separate deals — NEVER bypass single-receipt statutory ceiling!
    IF v_cash_sum > v_cash_thresh.max_cash_agorot THEN
      RAISE EXCEPTION 'CASH_LAW_LIMIT_EXCEEDED (SINGLE_RECEIPT_UNCONDITIONAL): Single cash payment % agorot exceeds unconditional statutory cap % agorot for % (cannot be overridden)',
        v_cash_sum, v_cash_thresh.max_cash_agorot, v_deal_party
        USING ERRCODE = '23514';
    END IF;

    -- REG-14: Validate PAYMENT_AGAINST source document (MUST be FINALIZED 305/310/700 of matching counterparty!)
    SELECT COUNT(*)::int INTO v_pa_invalid_cnt
      FROM ledger.document_line_links dll
      JOIN ledger.documents sd ON sd.tenant_id = dll.tenant_id AND sd.id = dll.source_doc_id
     WHERE dll.tenant_id = p_tenant_id
       AND dll.target_doc_id = p_doc_id
       AND dll.link_kind = 'PAYMENT_AGAINST'
       AND (
         sd.status <> 'FINALIZED'
         OR sd.doc_type NOT IN ('305','310','700')
         OR (v_doc.customer_id IS NOT NULL AND sd.customer_id IS DISTINCT FROM v_doc.customer_id)
         OR (v_doc.supplier_id IS NOT NULL AND sd.supplier_id IS DISTINCT FROM v_doc.supplier_id)
       );
    IF v_pa_invalid_cnt > 0 THEN
      RAISE EXCEPTION 'CASH_LAW_PAYMENT_AGAINST_INVALID_SOURCE: PAYMENT_AGAINST link must reference a FINALIZED 305/310/700 of the same counterparty'
        USING ERRCODE = '23514';
    END IF;

    v_doc_gross_cash_basis := v_doc.total_inc_vat_agorot
      + CASE WHEN v_doc.doc_type = '410' THEN COALESCE(v_doc.withholding_tax_agorot, 0) ELSE 0 END;

    SELECT dll.source_doc_id::text, sd.total_inc_vat_agorot
      INTO v_deal_key, v_deal_total
      FROM ledger.document_line_links dll
      JOIN ledger.documents sd ON sd.tenant_id = dll.tenant_id AND sd.id = dll.source_doc_id
     WHERE dll.tenant_id = p_tenant_id
       AND dll.target_doc_id = p_doc_id
       AND dll.link_kind = 'PAYMENT_AGAINST'
       AND sd.status = 'FINALIZED'
       AND sd.doc_type IN ('305','310','700')
     LIMIT 1;

    IF v_deal_key IS NULL THEN
      IF v_doc.doc_type = '320' THEN
        v_deal_key := p_doc_id::text;
        v_deal_total := v_doc_gross_cash_basis;
      ELSE
        -- Key unlinked buckets distinctly by Customer OR Supplier (fixes 410 supplier disbursements!)
        v_is_unlinked_cash := true;
        v_deal_key := 'UNLINKED:' ||
          COALESCE('C:' || v_doc.customer_id::text, 'S:' || v_doc.supplier_id::text, 'ANON') ||
          ':' || to_char(v_doc.doc_date, 'YYYY-MM');
        v_deal_total := GREATEST(v_doc_gross_cash_basis, v_cash_thresh.max_cash_agorot);
      END IF;
    END IF;

    INSERT INTO ledger.cash_law_deal_ledger (
      tenant_id, deal_key, deal_party_kind, deal_total_inc_vat_agorot, cumulative_cash_agorot, last_receipt_doc_id
    ) VALUES (
      p_tenant_id, v_deal_key, v_deal_party, v_deal_total, 0, p_doc_id
    ) ON CONFLICT (tenant_id, deal_key) DO NOTHING;

    SELECT cumulative_cash_agorot, deal_total_inc_vat_agorot
      INTO v_cur_cum_cash, v_deal_total
      FROM ledger.cash_law_deal_ledger
     WHERE tenant_id = p_tenant_id AND deal_key = v_deal_key
     FOR UPDATE;

    -- TOURIST cumulative cash > 6,000 ILS dealer cap REQUIRES BOTH passport_no_for_tourist AND authoritative entry evidence (no synthetic fallback!)
    IF v_deal_party = 'TOURIST' AND (v_cur_cum_cash + v_cash_sum) > 600000 THEN
      IF v_cust.id IS NULL OR COALESCE(btrim(v_cust.passport_no_for_tourist), '') = '' THEN
        RAISE EXCEPTION 'CASH_LAW_TOURIST_PASSPORT_REQUIRED: Cumulative tourist cash % exceeds 6,000 ILS dealer cap and requires passport_no_for_tourist',
          v_cur_cum_cash + v_cash_sum
          USING ERRCODE = '23514';
      END IF;
      IF COALESCE(length(btrim(v_doc.tourist_entry_evidence_ref)), 0) < 3 THEN
        RAISE EXCEPTION 'CASH_LAW_TOURIST_ENTRY_EVIDENCE_REQUIRED: Cumulative tourist cash % exceeds 6,000 ILS dealer cap and requires non-blank tourist_entry_evidence_ref (B2 entry slip / border control proof)',
          v_cur_cum_cash + v_cash_sum
          USING ERRCODE = '23514';
      END IF;
    END IF;

    IF v_is_unlinked_cash THEN
      -- Enforce 10% rule on mixed-payment unlinked receipts (and gross-inc-WHT 410s!) whose own deal total > max_cash_agorot (cannot be bypassed!)
      IF v_doc_gross_cash_basis > v_cash_thresh.max_cash_agorot THEN
        v_allowed_cash := LEAST(
          v_cash_thresh.max_cash_agorot,
          (v_doc_gross_cash_basis * v_cash_thresh.pct_cap_bps) / 10000
        );
        IF v_cash_sum > v_allowed_cash THEN
          RAISE EXCEPTION 'CASH_LAW_10PCT_CAP_EXCEEDED: Unlinked receipt/payment gross total % exceeds % cap; cash component % exceeds statutory ceiling %',
            v_doc_gross_cash_basis, v_cash_thresh.max_cash_agorot, v_cash_sum, v_allowed_cash
            USING ERRCODE = '23514';
        END IF;
      ELSE
        v_allowed_cash := v_cash_thresh.max_cash_agorot;
      END IF;
    ELSIF v_deal_total <= v_cash_thresh.max_cash_agorot THEN
      v_allowed_cash := v_deal_total;
    ELSE
      v_allowed_cash := LEAST(
        v_cash_thresh.max_cash_agorot,
        (v_deal_total * v_cash_thresh.pct_cap_bps) / 10000
      );
    END IF;

    IF (v_cur_cum_cash + v_cash_sum) > v_allowed_cash THEN
      IF v_is_unlinked_cash AND p_override_token_id IS NOT NULL THEN
        SELECT action_type, target_id, consumed_at, expires_at INTO v_tok
          FROM ledger.approval_tokens
         WHERE tenant_id = p_tenant_id AND id = p_override_token_id
         FOR UPDATE;
        IF NOT FOUND OR v_tok.action_type <> 'OVERRIDE_CASH_UNLINKED'
           OR (v_tok.target_id IS NOT NULL AND v_tok.target_id <> p_doc_id)
           OR v_tok.consumed_at IS NOT NULL OR v_tok.expires_at <= now() THEN
          RAISE EXCEPTION 'Invalid OVERRIDE_CASH_UNLINKED approval token' USING ERRCODE = '42501';
        END IF;
        UPDATE ledger.approval_tokens SET consumed_at = now()
         WHERE tenant_id = p_tenant_id AND id = p_override_token_id;
        v_tok_consumed_cash := true;
      ELSE
        RAISE EXCEPTION 'CASH_LAW_LIMIT_EXCEEDED: cumulative cash % (existing % + new %) exceeds legal limit % for deal total % (%)',
          v_cur_cum_cash + v_cash_sum, v_cur_cum_cash, v_cash_sum, v_allowed_cash, v_deal_total, v_deal_party
          USING ERRCODE = '23514';
      END IF;
    END IF;

    UPDATE ledger.cash_law_deal_ledger
       SET cumulative_cash_agorot = v_cur_cum_cash + v_cash_sum,
           last_receipt_doc_id    = p_doc_id,
           updated_at             = now()
     WHERE tenant_id = p_tenant_id AND deal_key = v_deal_key;

    -- Record immutable tourist passport & authoritative entry evidence whenever cumulative TOURIST cash > 6,000 ILS dealer cap!
    IF v_deal_party = 'TOURIST' AND (v_cur_cum_cash + v_cash_sum) > 600000 THEN
      INSERT INTO ledger.cash_law_tourist_evidences (
        tenant_id, document_id, customer_id, passport_no_snapshot, entry_evidence_ref, cash_amount_agorot
      ) VALUES (
        p_tenant_id, p_doc_id, v_cust.id, v_cust.passport_no_for_tourist,
        btrim(v_doc.tourist_entry_evidence_ref),
        v_cash_sum
      );
    END IF;
  END IF;

  -- Customer Credit Limit & Hold at billing_customer_id group level
  IF v_doc.customer_id IS NOT NULL
     AND v_doc.doc_type IN ('100','200','305','310')
     AND v_series.series_purpose <> 'NON_SALE_DELIVERY' THEN
    IF v_billing_cust.credit_hold OR v_billing_cust.credit_limit_agorot IS NOT NULL THEN
      SELECT COALESCE(total_obligo_agorot, 0) INTO v_obligo_now
        FROM ledger.v_customer_obligo
       WHERE tenant_id = p_tenant_id AND credit_group_id = v_credit_group_id;

      IF v_billing_cust.credit_hold
         OR (v_billing_cust.credit_limit_agorot IS NOT NULL AND (v_obligo_now + v_doc.total_inc_vat_agorot) > v_billing_cust.credit_limit_agorot) THEN
        IF p_override_token_id IS NULL THEN
          RAISE EXCEPTION 'CREDIT_LIMIT_EXCEEDED: credit_group % obligo % + doc % exceeds limit % (hold=%)',
            v_credit_group_id, v_obligo_now, v_doc.total_inc_vat_agorot, v_billing_cust.credit_limit_agorot, v_billing_cust.credit_hold
            USING ERRCODE = '23514';
        END IF;

        SELECT action_type, consumed_at, expires_at INTO v_tok
          FROM ledger.approval_tokens
         WHERE tenant_id = p_tenant_id AND id = p_override_token_id
         FOR UPDATE;
        IF NOT FOUND OR v_tok.action_type <> 'OVERRIDE_CREDIT_HOLD' OR v_tok.consumed_at IS NOT NULL OR v_tok.expires_at <= now() THEN
          RAISE EXCEPTION 'Invalid OVERRIDE_CREDIT_HOLD approval token' USING ERRCODE = '42501';
        END IF;
        UPDATE ledger.approval_tokens SET consumed_at = now() WHERE tenant_id = p_tenant_id AND id = p_override_token_id;
      END IF;
    END IF;
  END IF;

  -- Lookup SHAAM minimum threshold for doc_date
  SELECT *
    INTO v_min_amt
    FROM ledger.shaam_minimum_amounts
   WHERE shaam_env = v_shaam_env
     AND v_doc.doc_date >= effective_from
     AND (effective_to IS NULL OR v_doc.doc_date <= effective_to)
   LIMIT 1;

  -- Universal Supplier 700 SHAAM Allocation Gate (LOCAL & CUSTOMS_BROKER, FAIL CLOSED if threshold missing, STRICT '>' on NON-'R' local lines only!)
  IF v_doc.doc_type = '700' AND v_sup.supplier_kind IN ('LOCAL', 'CUSTOMS_BROKER') AND NOT v_doc.is_reverse_charge
     AND v_doc.vat_amount_agorot > 0 THEN
    -- REG-15: Exclude PCN874 'R' (Customs Import Entry) lines from SHAAM threshold & AP allocation verification!
    SELECT
      COALESCE(SUM(dl.line_total_ex_vat_agorot - dl.line_doc_discount_alloc_agorot), 0),
      COALESCE(SUM(dl.line_vat_agorot), 0)
      INTO v_non_r_net, v_non_r_vat
      FROM ledger.document_lines dl
      JOIN ledger.vat_rules vr ON vr.tenant_id = dl.tenant_id AND vr.id = dl.vat_rule_id
     WHERE dl.tenant_id = p_tenant_id
       AND dl.document_id = p_doc_id
       AND COALESCE(vr.pcn874_tx_type, '') <> 'R';

    IF v_non_r_vat > 0 THEN
      IF v_min_amt.min_net_reference_agorot IS NULL THEN
        IF v_doc.doc_date >= DATE '2024-05-05' THEN
          RAISE EXCEPTION 'SHAAM_THRESHOLD_UNAVAILABLE: No shaam_minimum_amounts row covers doc_date % for env % (fail closed)',
            v_doc.doc_date, v_shaam_env
            USING ERRCODE = '23514';
        END IF;
      ELSIF v_non_r_net > v_min_amt.min_net_reference_agorot THEN
        SELECT EXISTS (
          SELECT 1 FROM ledger.ap_inbox_invoices api
           WHERE api.tenant_id = p_tenant_id
             AND api.shaam_verify_status = 'VERIFIED_MATCH'
             AND api.shaam_confirmation_number_full = v_doc.supplier_allocation_number_full
             AND api.recipient_vat_id_extracted IN (v_tenant.vat_id, COALESCE(v_tenant.shaam_union_vat_id, v_tenant.vat_id))
             AND api.supplier_vat_id_extracted = v_sup.vat_id
             AND api.net_agorot_extracted = v_non_r_net
             AND api.vat_agorot_extracted = v_non_r_vat
        ) INTO v_ap_verified;

        IF NOT v_ap_verified THEN
          IF p_override_token_id IS NULL THEN
            RAISE EXCEPTION 'AP_SHAAM_VERIFICATION_REQUIRED: Supplier 700 above SHAAM threshold requires VERIFIED_MATCH allocation or OVERRIDE_AP_UNVERIFIED token'
              USING ERRCODE = '23514';
          END IF;

          SELECT action_type, consumed_at, expires_at INTO v_tok
            FROM ledger.approval_tokens
           WHERE tenant_id = p_tenant_id AND id = p_override_token_id
           FOR UPDATE;
          IF NOT FOUND OR v_tok.action_type <> 'OVERRIDE_AP_UNVERIFIED' OR v_tok.consumed_at IS NOT NULL OR v_tok.expires_at <= now() THEN
            RAISE EXCEPTION 'Invalid OVERRIDE_AP_UNVERIFIED approval token' USING ERRCODE = '42501';
          END IF;
          UPDATE ledger.approval_tokens SET consumed_at = now() WHERE tenant_id = p_tenant_id AND id = p_override_token_id;
          v_force_zero_ded := true;
        END IF;
      END IF;
    END IF;
  END IF;

  -- Validate 420 Bank Deposit Checks (no double-depositing!)
  IF v_doc.doc_type = '420' THEN
    FOR v_chk IN
      SELECT c.*
        FROM ledger.document_payments dp
        JOIN ledger.checks c ON c.tenant_id = dp.tenant_id AND c.id = dp.check_id
       WHERE dp.tenant_id = p_tenant_id AND dp.document_id = p_doc_id AND dp.payment_method = '2'
       ORDER BY c.id
    LOOP
      IF v_chk.status NOT IN ('IN_DRAWER', 'BOUNCED') THEN
        RAISE EXCEPTION 'CHECK_ALREADY_DEPOSITED: Check % has status % and cannot be deposited in 420',
          v_chk.check_no_norm, v_chk.status
          USING ERRCODE = '23514';
      END IF;
    END LOOP;
  END IF;

  -- Allocate gap-free document number from locked document_series (Rank 25!)
  UPDATE ledger.document_series
     SET last_number = last_number + 1
   WHERE tenant_id = p_tenant_id AND id = v_series.id
   RETURNING last_number INTO v_next_num;

  -- REG-01 Annex E(a): Allocate tenant-wide gap-free permanent_record_seq (separate from doc_no!)
  INSERT INTO ledger.tenant_permanent_record_counters (tenant_id, last_seq)
  VALUES (p_tenant_id, 0)
  ON CONFLICT (tenant_id) DO NOTHING;

  UPDATE ledger.tenant_permanent_record_counters
     SET last_seq = last_seq + 1
   WHERE tenant_id = p_tenant_id
   RETURNING last_seq INTO v_perm_seq;

  v_doc_no := v_series.prefix || lpad(v_next_num::text, v_series.padding_width, '0');

  IF v_doc.shipping_address_id IS NOT NULL THEN
    SELECT * INTO v_snap_addr FROM ledger.customer_addresses
     WHERE tenant_id = p_tenant_id AND id = v_doc.shipping_address_id;
  END IF;

  -- REG-09 FIXED SHAAM Eligibility:
  --   (1) STRICT '>' on amount_after_discount_agorot > min_net_reference_agorot (exact 5,000.00 is NOT mandatory!)
  --   (2) MUST include VAT component: vat_amount_agorot > 0 (0%-VAT / exempt dealer invoices are EXCLUDED!)
  --   (3) Intra-VAT-Union rules (29.06.2026):
  --       - Before 2026-07-01: intra-union exempt from mandatory allocation (unless force_shaam_allocation)
  --       - 2026-07-01 .. 2027-06-30: intra-union MANDATORY above threshold (monthly consolidated 310 allowed ONLY WITH itemized transaction appendix!)
  --       - 2027-07-01+: intra-union consolidated 310 bypass BLOCKED -> every individual invoice > threshold requires allocation!
  IF v_doc.doc_type IN ('305','310','320','332')
     AND v_cust.id IS NOT NULL
     AND v_cust.customer_kind = 'B2B_DEALER'
     AND NOT v_doc.is_reverse_charge THEN
    -- Fail closed if no shaam_minimum_amounts row covers doc_date on or after Israel Invoice reform launch (2024-05-05)!
    IF v_doc.vat_amount_agorot > 0 AND v_min_amt.min_net_reference_agorot IS NULL AND v_doc.doc_date >= DATE '2024-05-05' THEN
      RAISE EXCEPTION 'SHAAM_THRESHOLD_UNAVAILABLE: No shaam_minimum_amounts row covers doc_date % for env % (fail closed)',
        v_doc.doc_date, v_shaam_env
        USING ERRCODE = '23514';
    END IF;

    v_is_intra_union := (
      v_tenant.shaam_union_vat_id IS NOT NULL
      AND v_cust.vat_union_id IS NOT NULL
      AND v_tenant.shaam_union_vat_id = v_cust.vat_union_id
    );

    -- Enforce 2027-07-01 cutover: no consolidated monthly 310 shortcut for intra-union invoices from 1.7.2027!
    IF v_is_intra_union AND v_doc.doc_type = '310' AND v_doc.doc_date >= DATE '2027-07-01' THEN
      RAISE EXCEPTION 'VAT_UNION_CONSOLIDATED_ENDED_2027: From 2027-07-01 intra-VAT-union invoices require individual allocation per 305/320 (monthly consolidated 310 transition expired)'
        USING ERRCODE = '23514';
    END IF;

    -- During 2026-07-01..2027-06-30 transition, consolidated intra-union 310 REQUIRES schema-validated, reconciled itemized appendix!
    IF v_is_intra_union AND v_doc.doc_type = '310' AND v_doc.doc_date >= DATE '2026-07-01' THEN
      IF v_doc.intra_union_itemized_appendix_jsonb IS NULL
         OR jsonb_typeof(v_doc.intra_union_itemized_appendix_jsonb) <> 'array'
         OR jsonb_array_length(v_doc.intra_union_itemized_appendix_jsonb) = 0 THEN
        RAISE EXCEPTION 'VAT_UNION_310_APPENDIX_REQUIRED: Consolidated intra-VAT-union 310 during 2026-07-01..2027-06-30 requires non-empty intra_union_itemized_appendix_jsonb'
          USING ERRCODE = '23514';
      END IF;
      v_app_net_sum := 0;
      v_app_vat_sum := 0;
      FOR v_app_item IN SELECT value FROM jsonb_array_elements(v_doc.intra_union_itemized_appendix_jsonb) LOOP
        IF jsonb_typeof(v_app_item) <> 'object'
           OR COALESCE(v_app_item->>'doc_date', '') !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$'
           OR COALESCE(btrim(v_app_item->>'doc_ref'), '') = ''
           OR jsonb_typeof(v_app_item->'net_agorot') <> 'number'
           OR jsonb_typeof(v_app_item->'vat_agorot') <> 'number' THEN
          RAISE EXCEPTION 'VAT_UNION_310_APPENDIX_INVALID_SCHEMA: Every appendix item must contain doc_date (YYYY-MM-DD), doc_ref, integer net_agorot, and integer vat_agorot'
            USING ERRCODE = '23514';
        END IF;
        v_app_net_sum := v_app_net_sum + (v_app_item->>'net_agorot')::bigint;
        v_app_vat_sum := v_app_vat_sum + (v_app_item->>'vat_agorot')::bigint;
      END LOOP;
      IF v_app_net_sum <> v_doc.amount_after_discount_agorot OR v_app_vat_sum <> v_doc.vat_amount_agorot THEN
        RAISE EXCEPTION 'VAT_UNION_310_APPENDIX_RECONCILIATION_MISMATCH: Appendix sums (net=%, vat=%) do not match 310 totals (net=%, vat=%)',
          v_app_net_sum, v_app_vat_sum, v_doc.amount_after_discount_agorot, v_doc.vat_amount_agorot
          USING ERRCODE = '23514';
      END IF;
    END IF;

    IF v_doc.vat_amount_agorot > 0 THEN
      IF v_doc.force_shaam_allocation THEN
        v_needs_shaam := true;
      ELSIF v_min_amt.min_net_reference_agorot IS NOT NULL
            AND v_doc.amount_after_discount_agorot > v_min_amt.min_net_reference_agorot THEN
        IF NOT v_is_intra_union OR v_doc.doc_date >= DATE '2026-07-01' THEN
          v_needs_shaam := true;
        END IF;
      END IF;
    END IF;
  END IF;

  IF v_needs_shaam THEN
    UPDATE ledger.documents
       SET series_id            = v_series.id,
           status               = 'PENDING_SHAAM',
           doc_no               = v_doc_no,
           doc_no_numeric       = v_next_num,
           permanent_record_seq = v_perm_seq,
           original_issue_count = 0,
           original_issued_at   = NULL,
           issue_timestamp      = now(),
           pending_deadline_at  = now() + INTERVAL '72 hours',
           mandatory_print_legend_code = COALESCE(
             mandatory_print_legend_code,
             CASE WHEN v_doc.doc_type = '332' THEN 'PROFORMA_332' ELSE NULL END
           ),
           snapshot_name        = COALESCE(snapshot_name, v_cust.legal_name),
           snapshot_vat_id      = COALESCE(snapshot_vat_id, v_cust.vat_id),
           snapshot_account_key = COALESCE(snapshot_account_key, (SELECT account_no FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND id = v_cust.gl_account_id)),
           snapshot_dest_code   = COALESCE(snapshot_dest_code, v_snap_addr.dest_code),
           snapshot_gln_code    = COALESCE(snapshot_gln_code, v_snap_addr.gln_code),
           finalized_by         = p_actor_user_id,
           finalized_via_api_key_id = p_api_key_id,
           approval_token_id    = p_approval_token_id,
           credit_override_token_id = CASE WHEN p_override_token_id IS NOT NULL THEN p_override_token_id ELSE credit_override_token_id END
     WHERE tenant_id = p_tenant_id AND id = p_doc_id;

    SELECT EXISTS (
      SELECT 1
        FROM ledger.document_line_links dll
        JOIN ledger.documents sd ON sd.tenant_id = dll.tenant_id AND sd.id = dll.source_doc_id
       WHERE dll.tenant_id = p_tenant_id
         AND dll.target_doc_id = p_doc_id
         AND dll.link_kind = 'PROFORMA_CONVERT'
         AND sd.doc_type = '332'
    ) INTO v_has_proforma_convert;

    SELECT COALESCE(full_name, username, p_actor_user_id::text) INTO v_actor_name
      FROM ledger.users
     WHERE tenant_id = p_tenant_id AND id = p_actor_user_id;

    -- Typed SHAAM v2 Request Payload (action=4 ONLY on 305/320 converting a 332 via PROFORMA_CONVERT; omit action on standard 305/310/320 & 332!)
    v_sw_num := CASE WHEN v_meta.registration_cert_no = '00000000' THEN v_tenant.vat_id ELSE v_meta.registration_cert_no END;
    v_shaam_inv_id := v_doc.doc_type || '-' || v_doc_no;
    v_req_payload := jsonb_strip_nulls(jsonb_build_object(
      'invoice_id', v_shaam_inv_id,
      'invoice_type', v_doc.doc_type::int,
      'action', CASE WHEN v_doc.doc_type IN ('305','320') AND v_has_proforma_convert THEN 4 ELSE NULL END,
      'vat_number', v_tenant.vat_id::bigint,
      'union_vat_number', CASE WHEN v_tenant.shaam_union_vat_id IS NOT NULL THEN v_tenant.shaam_union_vat_id::bigint ELSE NULL END,
      'customer_vat_number', v_cust.vat_id::bigint,
      'customer_union_vat_number', CASE WHEN v_cust.vat_union_id IS NOT NULL THEN v_cust.vat_union_id::bigint ELSE NULL END,
      'invoice_reference_number', v_doc_no,
      'invoice_date', to_char(v_doc.doc_date, 'YYYY-MM-DD') || 'T00:00:00Z',
      'invoice_issuance_date', to_char((now() AT TIME ZONE 'Asia/Jerusalem')::date, 'YYYY-MM-DD'),
      'user_id', p_actor_user_id::text,
      'user_name', COALESCE(NULLIF(btrim(v_actor_name), ''), p_actor_user_id::text),
      'accounting_software_number', v_sw_num::bigint,
      'amount_before_discount', round(v_doc.amount_before_discount_agorot / 100.0, 2),
      'discount', round(v_doc.doc_discount_agorot / 100.0, 2),
      'payment_amount', round(v_doc.amount_after_discount_agorot / 100.0, 2),
      'vat_amount', round(v_doc.vat_amount_agorot / 100.0, 2),
      'payment_amount_including_vat', round(v_doc.total_inc_vat_agorot / 100.0, 2)
    ));

    v_alloc_id := ledger.gen_uuid_v7();
    INSERT INTO ledger.shaam_allocations (
      id, tenant_id, shaam_invoice_id, attempt_no, document_id,
      request_kind, transport_outcome, status, payload_sha256,
      actor_user_id, request_payload
    ) VALUES (
      v_alloc_id, p_tenant_id, v_shaam_inv_id, 1, p_doc_id,
      CASE WHEN v_doc.doc_type IN ('305','320') AND v_has_proforma_convert THEN 'FROM_PROFORMA_A4' ELSE 'APPROVAL' END,
      'NOT_SENT', 'QUEUED',
      digest(convert_to(v_req_payload::text, 'UTF8'), 'sha256'),
      p_actor_user_id, v_req_payload
    );

    PERFORM ledger.append_audit_event(
      p_tenant_id, 'DOC_PENDING_SHAAM', 'documents', p_doc_id, p_actor_user_id, NULL, p_api_key_id,
      jsonb_build_object('doc_type', v_doc.doc_type, 'doc_no', v_doc_no, 'permanent_record_seq', v_perm_seq, 'shaam_allocation_id', v_alloc_id, 'accounting_software_number', v_sw_num)
    );

    RETURN QUERY SELECT 'PENDING_SHAAM'::text, v_doc_no, NULL::bigint, v_alloc_id;
    RETURN;
  END IF;

  -- Direct FINALIZED path
  UPDATE ledger.documents
     SET series_id            = v_series.id,
         status               = 'FINALIZED',
         doc_no               = v_doc_no,
         doc_no_numeric       = v_next_num,
         permanent_record_seq = v_perm_seq,
         original_issue_count = 0,
         original_issued_at   = NULL,
         issue_timestamp      = now(),
         mandatory_print_legend_code = COALESCE(
           mandatory_print_legend_code,
           CASE
             WHEN v_doc.doc_type = '332' THEN 'PROFORMA_332'
             WHEN v_doc.is_reverse_charge THEN 'REVERSE_CHARGE'
             ELSE NULL
           END
         ),
         snapshot_name        = COALESCE(
           snapshot_name,
           v_cust.legal_name,
           v_sup.legal_name,
           CASE WHEN v_doc.doc_type = '420' THEN 'הפקדת בנק' ELSE 'פנימי' END
         ),
         snapshot_vat_id      = COALESCE(snapshot_vat_id, v_cust.vat_id, v_sup.vat_id),
         snapshot_account_key = COALESCE(
           snapshot_account_key,
           (SELECT account_no FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND id = COALESCE(v_cust.gl_account_id, v_sup.gl_account_id)),
           'INTERNAL'
         ),
         snapshot_dest_code   = COALESCE(snapshot_dest_code, v_snap_addr.dest_code),
         snapshot_gln_code    = COALESCE(snapshot_gln_code, v_snap_addr.gln_code),
         finalized_by         = p_actor_user_id,
         finalized_via_api_key_id = p_api_key_id,
         approval_token_id    = p_approval_token_id
   WHERE tenant_id = p_tenant_id AND id = p_doc_id;

  IF v_doc.doc_type = '420' THEN
    FOR v_chk IN
      SELECT c.*
        FROM ledger.document_payments dp
        JOIN ledger.checks c ON c.tenant_id = dp.tenant_id AND c.id = dp.check_id
       WHERE dp.tenant_id = p_tenant_id AND dp.document_id = p_doc_id AND dp.payment_method = '2'
       ORDER BY c.id
    LOOP
      SELECT COALESCE(MAX(event_seq), 0) + 1 INTO v_next_ev_seq
        FROM ledger.check_lifecycle_events
       WHERE tenant_id = p_tenant_id AND check_id = v_chk.id;

      INSERT INTO ledger.check_lifecycle_events (
        tenant_id, check_id, event_seq, event_kind, document_id, event_date, recorded_by
      ) VALUES (
        p_tenant_id, v_chk.id, v_next_ev_seq,
        CASE WHEN v_chk.status = 'BOUNCED' THEN 'REDEPOSITED' ELSE 'DEPOSITED' END,
        p_doc_id, v_doc.doc_date, p_actor_user_id
      );

      UPDATE ledger.checks SET status = 'DEPOSITED_CUSTODY'
       WHERE tenant_id = p_tenant_id AND id = v_chk.id;
    END LOOP;
  ELSIF v_doc.doc_type IN ('320', '400') THEN
    FOR v_chk IN
      SELECT c.*
        FROM ledger.document_payments dp
        JOIN ledger.checks c ON c.tenant_id = dp.tenant_id AND c.id = dp.check_id
       WHERE dp.tenant_id = p_tenant_id AND dp.document_id = p_doc_id AND dp.payment_method = '2'
       ORDER BY c.id
    LOOP
      SELECT COALESCE(MAX(event_seq), 0) + 1 INTO v_next_ev_seq
        FROM ledger.check_lifecycle_events
       WHERE tenant_id = p_tenant_id AND check_id = v_chk.id;

      INSERT INTO ledger.check_lifecycle_events (
        tenant_id, check_id, event_seq, event_kind, document_id, event_date, recorded_by
      ) VALUES (
        p_tenant_id, v_chk.id, v_next_ev_seq, 'RECEIVED',
        p_doc_id, v_doc.doc_date, p_actor_user_id
      );
    END LOOP;
  END IF;

  v_je_no := ledger._post_document_to_gl(
    p_tenant_id, p_doc_id, p_actor_user_id, p_api_key_id,
    v_doc.supplier_allocation_number_full, v_force_zero_ded,
    CASE WHEN v_doc.doc_type = '410' AND NOT v_tok_consumed_cash THEN p_override_token_id ELSE NULL END
  );

  PERFORM ledger.append_audit_event(
    p_tenant_id, 'DOC_FINALIZED', 'documents', p_doc_id, p_actor_user_id, NULL, p_api_key_id,
    jsonb_build_object('doc_type', v_doc.doc_type, 'doc_no', v_doc_no, 'journal_entry_no', v_je_no)
  );

  RETURN QUERY SELECT 'FINALIZED'::text, v_doc_no, v_je_no, NULL::uuid;
END;
$$;
ALTER FUNCTION ledger.finalize_document(UUID, UUID, UUID, UUID, UUID, UUID) OWNER TO il_erp_guard;

-- 5.9 Upgrade ledger.record_shaam_outcome() (REG-09 Sec 40b ACTIVE outage enforcement + shaam_outage_invoice_log!)
CREATE OR REPLACE FUNCTION ledger.record_shaam_outcome(
  p_tenant_id         UUID,
  p_doc_id            UUID,
  p_outcome_status    TEXT,
  p_transport_outcome TEXT,
  p_actor_user_id     UUID,
  p_alloc_no          VARCHAR(30) DEFAULT NULL,
  p_error_code        VARCHAR(10) DEFAULT NULL,
  p_error_msg         TEXT        DEFAULT NULL,
  p_response_payload  JSONB       DEFAULT NULL,
  p_approval_token_id UUID        DEFAULT NULL
)
RETURNS TABLE (
  new_doc_status   TEXT,
  journal_entry_no BIGINT,
  allocation_no_9  CHAR(9)
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant     UUID := ledger.current_tenant_id();
  v_doc            ledger.documents%ROWTYPE;
  v_last_alloc     ledger.shaam_allocations%ROWTYPE;
  v_next_attempt   INT;
  v_alloc_full     VARCHAR(30) := p_alloc_no;
  v_alloc_digits   TEXT;
  v_alloc_9        CHAR(9) := NULL;
  v_emerg          ledger.shaam_emergency_numbers%ROWTYPE;
  v_outage_id      UUID := NULL;
  v_je_id          UUID;
  v_je_no          BIGINT := NULL;
  v_tenant_env     TEXT;
  v_shaam_env      TEXT;
  v_tok            RECORD;
  v_has_refusal    BOOLEAN := false;
  v_cn_id          UUID;
  v_s330           UUID;
  v_cn_res         RECORD;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH' USING ERRCODE = '42501';
  END IF;

  -- REG-09 Governance: SHAAM_DECISION approval token is MANDATORY for decision outcomes (and validated whenever supplied)!
  IF p_outcome_status IN ('DECISION_CANCEL','DECISION_CONTINUE','DECISION_FURTHER_OBJECTION')
     AND p_approval_token_id IS NULL THEN
    RAISE EXCEPTION 'SHAAM_DECISION_TOKEN_REQUIRED: Outcome % requires a valid document-bound SHAAM_DECISION approval token', p_outcome_status
      USING ERRCODE = '42501';
  END IF;

  IF p_approval_token_id IS NOT NULL THEN
    SELECT action_type, target_id, consumed_at, expires_at INTO v_tok
      FROM ledger.approval_tokens
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
     FOR UPDATE;
    IF NOT FOUND
       OR v_tok.action_type <> 'SHAAM_DECISION'
       OR v_tok.target_id IS NULL
       OR v_tok.target_id <> p_doc_id
       OR v_tok.consumed_at IS NOT NULL
       OR v_tok.expires_at <= now() THEN
      RAISE EXCEPTION 'INVALID_SHAAM_DECISION_TOKEN: Approval token % is invalid, wrong/missing target_id, expired, or already consumed', p_approval_token_id
        USING ERRCODE = '42501';
    END IF;
    UPDATE ledger.approval_tokens SET consumed_at = now()
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;
  END IF;

  SELECT environment INTO v_tenant_env FROM ledger.tenants WHERE id = p_tenant_id FOR KEY SHARE;
  v_shaam_env := CASE WHEN v_tenant_env = 'LIVE' THEN 'PRODUCTION' ELSE 'SANDBOX' END;

  SELECT * INTO v_doc FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Document % not found', p_doc_id USING ERRCODE = 'P0002';
  END IF;

  SELECT * INTO v_last_alloc
    FROM ledger.shaam_allocations
   WHERE tenant_id = p_tenant_id AND document_id = p_doc_id
   ORDER BY attempt_no DESC
   LIMIT 1;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'No shaam_allocations queue record found for document %', p_doc_id USING ERRCODE = 'P0002';
  END IF;

  v_next_attempt := v_last_alloc.attempt_no + 1;

  -- REG-09 Sec 47(a2): DECISION_CONTINUE / DECISION_CANCEL require a prior SHAAM refusal (REFUSED_460 / REFUSED_461)!
  IF p_outcome_status IN ('DECISION_CONTINUE', 'DECISION_CANCEL') THEN
    SELECT EXISTS (
      SELECT 1 FROM ledger.shaam_allocations
       WHERE tenant_id = p_tenant_id
         AND document_id = p_doc_id
         AND status IN ('REFUSED_460', 'REFUSED_461')
    ) INTO v_has_refusal;
    IF NOT v_has_refusal THEN
      RAISE EXCEPTION 'SHAAM_DECISION_REQUIRES_REFUSAL: Outcome % requires a prior REFUSED_460 or REFUSED_461 SHAAM refusal for document %',
        p_outcome_status, p_doc_id
        USING ERRCODE = '23514';
    END IF;
  END IF;

  -- REG-09 Sec 40b: OUTAGE_40B MUST have a NON-STALE ACTIVE shaam_outage_declarations row covering issue_timestamp!
  IF p_outcome_status = 'OUTAGE_40B' THEN
    SELECT id INTO v_outage_id
      FROM ledger.shaam_outage_declarations
     WHERE tenant_id = p_tenant_id
       AND started_at <= COALESCE(v_doc.issue_timestamp, now())
       AND (
         (resolved_at IS NOT NULL AND resolved_at >= COALESCE(v_doc.issue_timestamp, now()))
         OR (resolved_at IS NULL AND started_at >= (now() - INTERVAL '48 hours'))
       )
     ORDER BY started_at DESC
     LIMIT 1
     FOR SHARE;

    IF v_outage_id IS NULL THEN
      RAISE EXCEPTION 'SHAAM_OUTAGE_40B_UNDECLARED: OUTAGE_40B requires an active non-stale shaam_outage_declarations row covering document timestamp'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  IF p_outcome_status = 'EMERGENCY_USED' THEN
    IF v_last_alloc.transport_outcome = 'SENT_NO_RESPONSE' OR p_transport_outcome = 'SENT_NO_RESPONSE' THEN
      RAISE EXCEPTION 'EMERGENCY_FORBIDDEN_AFTER_SENT_NO_RESPONSE: Must retry with identical shaam_invoice_id & payload_sha256 instead of consuming emergency pool'
        USING ERRCODE = '23514';
    END IF;

    SELECT * INTO v_emerg
      FROM ledger.shaam_emergency_numbers
     WHERE tenant_id = p_tenant_id
       AND shaam_env = v_shaam_env
       AND status = 'AVAILABLE'
       AND (expires_at IS NULL OR expires_at > now())
     ORDER BY fetched_at ASC, id ASC
     LIMIT 1
     FOR UPDATE SKIP LOCKED;

    IF NOT FOUND THEN
      RAISE EXCEPTION 'EMERGENCY_POOL_EXHAUSTED: No available emergency numbers for %', v_shaam_env
        USING ERRCODE = 'P0002';
    END IF;

    UPDATE ledger.shaam_emergency_numbers
       SET status = 'RESERVED', document_id = p_doc_id, reserved_at = now()
     WHERE tenant_id = p_tenant_id AND id = v_emerg.id;

    v_alloc_full := v_emerg.emergency_number_full;
    v_alloc_9 := v_emerg.emergency_number_9;
  ELSE
    IF p_outcome_status = 'APPROVED' THEN
      v_alloc_digits := regexp_replace(COALESCE(v_alloc_full, ''), '\D', '', 'g');
      IF length(v_alloc_digits) < 9 OR v_alloc_digits ~ '^0+$' THEN
        RAISE EXCEPTION 'SHAAM_APPROVED_REQUIRES_ALLOCATION: APPROVED SHAAM outcome requires at least 9 non-zero digits in p_alloc_no (got %)',
          COALESCE(p_alloc_no, 'NULL')
          USING ERRCODE = '23514';
      END IF;
    END IF;
    IF v_alloc_full IS NOT NULL THEN
      v_alloc_9 := right(regexp_replace(v_alloc_full, '\D', '', 'g'), 9);
      v_alloc_9 := lpad(v_alloc_9, 9, '0');
    END IF;
  END IF;

  INSERT INTO ledger.shaam_allocations (
    tenant_id, shaam_invoice_id, attempt_no, document_id,
    request_kind, transport_outcome, status, payload_sha256,
    allocation_number_full, allocation_number_9,
    shaam_error_code, shaam_error_msg,
    actor_user_id, decision_taken_by, decision_approval_token_id,
    decision_taken_at, request_payload, response_payload
  ) VALUES (
    p_tenant_id, v_last_alloc.shaam_invoice_id, v_next_attempt, p_doc_id,
    CASE
      WHEN p_outcome_status = 'DECISION_CANCEL'            THEN 'DECISION_CANCEL'
      WHEN p_outcome_status = 'DECISION_CONTINUE'          THEN 'DECISION_CONTINUE'
      WHEN p_outcome_status = 'DECISION_FURTHER_OBJECTION' THEN 'DECISION_OBJECTION'
      ELSE v_last_alloc.request_kind
    END,
    p_transport_outcome, p_outcome_status, v_last_alloc.payload_sha256,
    v_alloc_full, v_alloc_9,
    p_error_code, p_error_msg,
    p_actor_user_id,
    CASE WHEN p_outcome_status LIKE 'DECISION_%' THEN p_actor_user_id ELSE NULL END,
    p_approval_token_id,
    CASE WHEN p_outcome_status LIKE 'DECISION_%' THEN now() ELSE NULL END,
    v_last_alloc.request_payload, p_response_payload
  );

  IF p_outcome_status = 'DECISION_CANCEL' THEN
    IF v_doc.status = 'PENDING_SHAAM' THEN
      UPDATE ledger.documents
         SET status = 'CANCELLED_BEFORE_ISSUE', is_cancelled_1228 = true
       WHERE tenant_id = p_tenant_id AND id = p_doc_id;

      PERFORM ledger.append_audit_event(
        p_tenant_id, 'DOC_CANCELLED_BEFORE_ISSUE', 'documents', p_doc_id, p_actor_user_id, NULL, NULL,
        jsonb_build_object('doc_no', v_doc.doc_no, 'reason', 'SHAAM_DECISION_CANCEL')
      );

      RETURN QUERY SELECT 'CANCELLED_BEFORE_ISSUE'::text, NULL::bigint, NULL::char(9);
      RETURN;
    ELSIF v_doc.status = 'FINALIZED' AND v_doc.mandatory_print_legend_code = 'OUTAGE_40B' THEN
      -- Post-OUTAGE_40B refusal cancellation: issue automatic offsetting 330 credit note (NEVER mutate immutable FINALIZED doc!)
      SELECT id INTO v_s330
        FROM ledger.document_series
       WHERE tenant_id = p_tenant_id AND doc_type = '330' AND is_active = true
       ORDER BY is_default DESC, id ASC LIMIT 1;
      IF v_s330 IS NULL THEN
        RAISE EXCEPTION 'No active document_series found for doc_type 330' USING ERRCODE = 'P0002';
      END IF;
      v_cn_id := ledger.gen_uuid_v7();
      INSERT INTO ledger.documents (
        id, tenant_id, doc_type, series_id, branch_id, status,
        customer_id, shipping_address_id, payment_term_id, original_document_id, credit_reason,
        doc_date, posting_date, value_date, vat_period_id, tax_point_date,
        currency_code, fx_rate_micros, fx_rate_unit, fx_total_minor,
        amount_before_discount_agorot, doc_discount_agorot, rounding_adjustment_agorot,
        amount_after_discount_agorot, vat_amount_agorot, total_inc_vat_agorot,
        notes, created_by
      ) VALUES (
        v_cn_id, p_tenant_id, '330', v_s330, v_doc.branch_id, 'DRAFT',
        v_doc.customer_id, v_doc.shipping_address_id, v_doc.payment_term_id, v_doc.id, 'SHAAM_OUTAGE_40B_DECISION_CANCEL',
        v_doc.doc_date, v_doc.posting_date, v_doc.value_date, v_doc.vat_period_id, v_doc.tax_point_date,
        v_doc.currency_code, v_doc.fx_rate_micros, v_doc.fx_rate_unit, v_doc.fx_total_minor,
        v_doc.amount_before_discount_agorot, v_doc.doc_discount_agorot, v_doc.rounding_adjustment_agorot,
        v_doc.amount_after_discount_agorot, v_doc.vat_amount_agorot, v_doc.total_inc_vat_agorot,
        left('זיכוי ביטול 40ב ' || COALESCE(v_doc.doc_no, ''), 100), p_actor_user_id
      );
      INSERT INTO ledger.document_lines (
        tenant_id, document_id, line_no, transaction_type, item_id, sku_snapshot, item_family_code,
        description, extended_description, trans_uom_desc, uom_factor_micros,
        quantity_scaled4, unit_price_ex_vat_micros, line_discount_agorot, line_total_ex_vat_agorot,
        vat_rule_id, vat_rate_bps_snapshot, line_vat_agorot
      )
      SELECT p_tenant_id, v_cn_id, dl.line_no, dl.transaction_type, dl.item_id, dl.sku_snapshot, dl.item_family_code,
             dl.description, dl.extended_description, dl.trans_uom_desc, dl.uom_factor_micros,
             dl.quantity_scaled4, dl.unit_price_ex_vat_micros, dl.line_discount_agorot, dl.line_total_ex_vat_agorot,
             dl.vat_rule_id, dl.vat_rate_bps_snapshot, dl.line_vat_agorot
        FROM ledger.document_lines dl
       WHERE dl.tenant_id = p_tenant_id AND dl.document_id = v_doc.id
       ORDER BY dl.line_no;
      SELECT * INTO v_cn_res FROM ledger.finalize_document(p_tenant_id, v_cn_id, p_actor_user_id, NULL, NULL, NULL);
      PERFORM ledger.append_audit_event(
        p_tenant_id, 'OUTAGE_40B_DECISION_CANCEL_CREDIT_NOTE', 'documents', p_doc_id, p_actor_user_id, NULL, NULL,
        jsonb_build_object('doc_no', v_doc.doc_no, 'credit_note_id', v_cn_id, 'credit_note_doc_no', v_cn_res.doc_no, 'credit_note_je_no', v_cn_res.journal_entry_no)
      );
      RETURN QUERY SELECT 'FINALIZED'::text, v_cn_res.journal_entry_no, NULL::char(9);
      RETURN;
    ELSE
      RAISE EXCEPTION 'SHAAM_DECISION_CANCEL_INVALID_STATUS: Cannot DECISION_CANCEL document in status % (legend=%)',
        v_doc.status, COALESCE(v_doc.mandatory_print_legend_code, 'NONE')
        USING ERRCODE = '23514';
    END IF;

  ELSIF p_outcome_status IN ('APPROVED', 'DECISION_CONTINUE', 'EMERGENCY_USED', 'OUTAGE_40B') THEN
    IF v_doc.status = 'PENDING_SHAAM' THEN
      UPDATE ledger.documents
         SET status = 'FINALIZED',
             mandatory_print_legend_code = CASE
               WHEN v_doc.doc_type = '332'                 THEN 'PROFORMA_332'
               WHEN p_outcome_status = 'DECISION_CONTINUE' THEN 'CONTINUE_NO_INPUT_VAT'
               WHEN p_outcome_status = 'OUTAGE_40B'        THEN 'OUTAGE_40B'
               ELSE mandatory_print_legend_code
             END
       WHERE tenant_id = p_tenant_id AND id = p_doc_id;

      -- Queue structured Sec 40b post-recovery transmission log row!
      IF p_outcome_status = 'OUTAGE_40B' THEN
        INSERT INTO ledger.shaam_outage_invoice_log (
          tenant_id, outage_declaration_id, document_id, doc_no,
          issued_during_outage_at, payload_snapshot, transmission_status
        ) VALUES (
          p_tenant_id, v_outage_id, p_doc_id, v_doc.doc_no,
          COALESCE(v_doc.issue_timestamp, now()), v_last_alloc.request_payload, 'QUEUED_FOR_RECOVERY'
        ) ON CONFLICT (tenant_id, document_id) DO NOTHING;
      END IF;

      v_je_no := ledger._post_document_to_gl(
        p_tenant_id, p_doc_id, p_actor_user_id, NULL, v_alloc_full, false
      );
      RETURN QUERY SELECT 'FINALIZED'::text, v_je_no, v_alloc_9;
      RETURN;

    ELSIF v_doc.status = 'FINALIZED' AND p_outcome_status = 'APPROVED' AND v_alloc_full IS NOT NULL THEN
      SELECT id, entry_no INTO v_je_id, v_je_no
        FROM ledger.journal_entries
       WHERE tenant_id = p_tenant_id AND source_doc_id = p_doc_id AND status = 'POSTED'
       LIMIT 1;

      IF v_je_id IS NOT NULL THEN
        PERFORM ledger.attach_late_allocation(p_tenant_id, v_je_id, v_alloc_full, p_actor_user_id);
      END IF;
      RETURN QUERY SELECT 'FINALIZED'::text, v_je_no, v_alloc_9;
      RETURN;

    ELSIF v_doc.status = 'FINALIZED' AND p_outcome_status = 'DECISION_CONTINUE' THEN
      SELECT entry_no INTO v_je_no
        FROM ledger.journal_entries
       WHERE tenant_id = p_tenant_id AND source_doc_id = p_doc_id AND status = 'POSTED'
       LIMIT 1;
      PERFORM ledger.append_audit_event(
        p_tenant_id, 'OUTAGE_40B_DECISION_CONTINUE', 'documents', p_doc_id, p_actor_user_id, NULL, NULL,
        jsonb_build_object('doc_no', v_doc.doc_no, 'journal_entry_no', v_je_no)
      );
      RETURN QUERY SELECT 'FINALIZED'::text, v_je_no, v_alloc_9;
      RETURN;
    END IF;
  END IF;

  RETURN QUERY SELECT v_doc.status::text, NULL::bigint, v_alloc_9;
END;
$$;
ALTER FUNCTION ledger.record_shaam_outcome(UUID, UUID, TEXT, TEXT, UUID, VARCHAR(30), VARCHAR(10), TEXT, JSONB, UUID) OWNER TO il_erp_guard;

-- 5.9b Support doc_type '331' (הודעת זיכוי — REG-02) in _resolve_gl_rule, _post_document_to_gl & v_doc_export_c100!
CREATE OR REPLACE FUNCTION ledger._resolve_gl_rule(
  p_tenant_id       UUID,
  p_doc_type        CHAR(3),
  p_tax_class       TEXT,
  p_family          VARCHAR(32),
  p_line_role       TEXT,
  p_posting_date    DATE
)
RETURNS UUID
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_acct UUID;
  v_dt   CHAR(3) := p_doc_type;
BEGIN
  LOOP
    IF p_family IS NOT NULL THEN
      SELECT target_gl_account_id INTO v_acct
        FROM ledger.gl_posting_rules
       WHERE tenant_id = p_tenant_id
         AND doc_type = v_dt
         AND counterparty_tax_class = p_tax_class
         AND item_family_code = p_family
         AND line_role = p_line_role
         AND is_active = true
         AND p_posting_date >= effective_from
         AND (effective_to IS NULL OR p_posting_date <= effective_to)
       LIMIT 1;
      IF FOUND THEN RETURN v_acct; END IF;
    END IF;

    SELECT target_gl_account_id INTO v_acct
      FROM ledger.gl_posting_rules
     WHERE tenant_id = p_tenant_id
       AND doc_type = v_dt
       AND counterparty_tax_class = p_tax_class
       AND item_family_code IS NULL
       AND line_role = p_line_role
       AND is_active = true
       AND p_posting_date >= effective_from
       AND (effective_to IS NULL OR p_posting_date <= effective_to)
     LIMIT 1;
    IF FOUND THEN RETURN v_acct; END IF;

    IF v_dt = '331' THEN
      v_dt := '330';
    ELSE
      EXIT;
    END IF;
  END LOOP;

  IF p_line_role = 'SALES_DISCOUNT' THEN
    SELECT id INTO v_acct
      FROM ledger.gl_accounts
     WHERE tenant_id = p_tenant_id AND system_role = 'CUSTOMER_DISCOUNT_EXPENSE' AND is_active = true
     LIMIT 1;
    IF FOUND THEN RETURN v_acct; END IF;
  END IF;

  RAISE EXCEPTION 'GL_POSTING_RULE_MISSING: No active gl_posting_rules for (doc_type=%, tax_class=%, family=%, role=%, date=%)',
    p_doc_type, p_tax_class, COALESCE(p_family, 'DEFAULT'), p_line_role, p_posting_date
    USING ERRCODE = 'P0002';
END;
$$;
ALTER FUNCTION ledger._resolve_gl_rule(UUID, CHAR(3), TEXT, VARCHAR(32), TEXT, DATE) OWNER TO il_erp_guard;

DROP FUNCTION IF EXISTS ledger._post_document_to_gl(UUID, UUID, UUID, UUID, VARCHAR(30), BOOLEAN);

CREATE OR REPLACE FUNCTION ledger._post_document_to_gl(
  p_tenant_id              UUID,
  p_doc_id                 UUID,
  p_actor_user_id          UUID,
  p_api_key_id             UUID,
  p_alloc_no               VARCHAR(30),
  p_force_zero_deductible  BOOLEAN DEFAULT false,
  p_wht_override_token_id  UUID    DEFAULT NULL
)
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_doc              ledger.documents%ROWTYPE;
  v_fp               RECORD;
  v_cust             ledger.customers%ROWTYPE;
  v_sup              ledger.suppliers%ROWTYPE;
  v_tax_class        TEXT := 'INTERNAL';
  v_je_id            UUID := ledger.gen_uuid_v7();
  v_entry_mode       TEXT;
  v_label            VARCHAR(15);
  v_line_no          INT := 0;
  v_dl               RECORD;
  v_dp               RECORD;
  v_target_acct      UUID;
  v_vat_out_acct     UUID;
  v_vat_in_oth       UUID;
  v_vat_in_eqp       UUID;
  v_vat_in_imp       UUID;
  v_vat_in_imp_eqp   UUID;
  v_disc_acct        UUID;
  v_round_acct       UUID;
  v_wht_rec_acct     UUID;
  v_jl_id            UUID;
  v_vat_jl_id        UUID;
  v_vat_acct_id      UUID;
  v_eff_net          BIGINT;
  v_ded_num          SMALLINT;
  v_ded_den          SMALLINT;
  v_ded_vat          BIGINT;
  v_nonded_vat       BIGINT;
  v_in_cat           TEXT;
  v_m_fact_id        UUID;
  v_entry_no         BIGINT;
  v_is_credit        BOOLEAN;
  v_wht_req          RECORD;
  v_wht_tok          RECORD;
  v_gross_410        BIGINT;
  v_net_410          BIGINT;
  v_required_wht     BIGINT;
  v_applied_wht_rate SMALLINT;
  v_first_dp_id      UUID := NULL;
  v_first_chk_id     UUID := NULL;
  v_use_wht_tok_id   UUID := NULL;
BEGIN
  SELECT * INTO v_doc FROM ledger.documents WHERE tenant_id = p_tenant_id AND id = p_doc_id;

  IF v_doc.doc_type IN ('100','200','205','210','300','332','500','600','610','800','810','820','830','840','900','910') THEN
    RETURN NULL;
  END IF;

  SELECT id, fiscal_year_id INTO v_fp
    FROM ledger.fiscal_periods
   WHERE tenant_id = p_tenant_id
     AND period_kind = 'REGULAR'
     AND v_doc.posting_date BETWEEN start_date AND end_date
   LIMIT 1;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'No REGULAR fiscal_period covers posting_date %', v_doc.posting_date USING ERRCODE = 'P0002';
  END IF;

  IF v_doc.customer_id IS NOT NULL THEN
    SELECT * INTO v_cust FROM ledger.customers WHERE tenant_id = p_tenant_id AND id = v_doc.customer_id;
    v_tax_class := v_cust.tax_classification;
  ELSIF v_doc.supplier_id IS NOT NULL THEN
    SELECT * INTO v_sup FROM ledger.suppliers WHERE tenant_id = p_tenant_id AND id = v_doc.supplier_id;
    v_tax_class := v_sup.tax_classification;
  END IF;

  SELECT id INTO v_vat_out_acct   FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND system_role = 'VAT_OUTPUT' LIMIT 1;
  SELECT id INTO v_vat_in_oth     FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND system_role = 'VAT_INPUT_OTHER' LIMIT 1;
  SELECT id INTO v_vat_in_eqp     FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND system_role = 'VAT_INPUT_EQUIPMENT' LIMIT 1;
  SELECT id INTO v_vat_in_imp     FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND system_role = 'VAT_INPUT_IMPORT_OTHER' LIMIT 1;
  SELECT id INTO v_vat_in_imp_eqp FROM ledger.gl_accounts WHERE tenant_id = p_tenant_id AND system_role = 'VAT_INPUT_IMPORT_EQUIPMENT' LIMIT 1;

  v_is_credit := v_doc.doc_type IN ('330', '331');

  v_entry_mode := CASE v_doc.doc_type
    WHEN '305' THEN 'SALES_INVOICE'
    WHEN '310' THEN 'SALES_INVOICE'
    WHEN '320' THEN 'SALES_INVOICE'
    WHEN '340' THEN 'SALES_INVOICE'
    WHEN '345' THEN 'SALES_INVOICE'
    WHEN '330' THEN 'SALES_CREDIT'
    WHEN '331' THEN 'SALES_CREDIT'
    WHEN '400' THEN 'RECEIPT'
    WHEN '405' THEN 'RECEIPT'
    WHEN '410' THEN 'CASH_DISBURSEMENT'
    WHEN '420' THEN 'BANK_DEPOSIT'
    WHEN '700' THEN 'SUPPLIER_INVOICE'
    WHEN '710' THEN 'SUPPLIER_CREDIT'
    ELSE 'GENERAL'
  END;

  v_label := CASE v_doc.doc_type
    WHEN '305' THEN 'חשבונית מס'
    WHEN '310' THEN 'חשבונית ריכוז'
    WHEN '320' THEN 'חשבונית קבלה'
    WHEN '330' THEN 'חשבונית זיכוי'
    WHEN '331' THEN 'הודעת זיכוי'
    WHEN '400' THEN 'קבלה'
    WHEN '410' THEN 'יציאה מקופה'
    WHEN '420' THEN 'הפקדת בנק'
    WHEN '700' THEN 'חשבונית ספק'
    WHEN '710' THEN 'זיכוי ספק'
    ELSE v_doc.doc_type
  END;

  INSERT INTO ledger.journal_entries (
    id, tenant_id, fiscal_year_id, fiscal_period_id, branch_id,
    status, sign_mode, entry_mode, entry_type_label,
    posting_date, doc_date, value_date,
    ref_1, ref_1_doc_type, ref_2, description,
    source_doc_id, created_by, created_via_api_key_id
  ) VALUES (
    v_je_id, p_tenant_id, v_fp.fiscal_year_id, v_fp.id, v_doc.branch_id,
    'DRAFT', 'POSITIVE', v_entry_mode, v_label,
    v_doc.posting_date, v_doc.doc_date, v_doc.value_date,
    v_doc.doc_no, v_doc.doc_type, v_doc.supplier_doc_no,
    left(COALESCE(v_doc.notes, v_label || ' ' || v_doc.doc_no), 50),
    v_doc.id, p_actor_user_id, p_api_key_id
  );

  IF v_doc.doc_type IN ('305','310','320','330','331','340','345') THEN
    IF v_doc.doc_type = '320' THEN
      FOR v_dp IN
        SELECT * FROM ledger.document_payments
         WHERE tenant_id = p_tenant_id AND document_id = v_doc.id
         ORDER BY payment_line_no
      LOOP
        v_target_acct := ledger._resolve_gl_rule(
          p_tenant_id, '320', v_tax_class, NULL,
          CASE v_dp.payment_method
            WHEN '1' THEN 'CASH'
            WHEN '2' THEN 'CHECK_BOX'
            WHEN '3' THEN 'CARD_CLEARING'
            ELSE 'BANK'
          END,
          v_doc.posting_date
        );
        v_line_no := v_line_no + 1;
        INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
        VALUES (p_tenant_id, v_je_id, v_line_no, v_target_acct,
                CASE WHEN v_dp.amount_agorot > 0 THEN 'DEBIT' ELSE 'CREDIT' END,
                ABS(v_dp.amount_agorot));
      END LOOP;
    ELSE
      IF v_doc.total_inc_vat_agorot <> 0 THEN
        v_line_no := v_line_no + 1;
        INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
        VALUES (
          p_tenant_id, v_je_id, v_line_no, v_cust.gl_account_id,
          CASE WHEN v_is_credit <> (v_doc.total_inc_vat_agorot < 0) THEN 'CREDIT' ELSE 'DEBIT' END,
          ABS(v_doc.total_inc_vat_agorot)
        );
      END IF;
    END IF;

    IF v_doc.doc_discount_agorot > 0 THEN
      v_disc_acct := ledger._resolve_gl_rule(p_tenant_id, v_doc.doc_type, v_tax_class, NULL, 'SALES_DISCOUNT', v_doc.posting_date);
      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
      VALUES (p_tenant_id, v_je_id, v_line_no, v_disc_acct,
              CASE WHEN v_is_credit THEN 'CREDIT' ELSE 'DEBIT' END,
              v_doc.doc_discount_agorot);
    END IF;

    IF v_doc.rounding_adjustment_agorot <> 0 THEN
      v_round_acct := ledger._resolve_gl_rule(p_tenant_id, v_doc.doc_type, v_tax_class, NULL, 'ROUNDING', v_doc.posting_date);
      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
      VALUES (
        p_tenant_id, v_je_id, v_line_no, v_round_acct,
        CASE WHEN v_is_credit <> (v_doc.rounding_adjustment_agorot < 0) THEN 'DEBIT' ELSE 'CREDIT' END,
        ABS(v_doc.rounding_adjustment_agorot)
      );
    END IF;

    FOR v_dl IN
      SELECT dl.*, vr.report_in_pcn874, vr.pcn874_tx_type, vr.statutory_rate_bps,
             vr.deductible_num, vr.deductible_den
        FROM ledger.document_lines dl
        JOIN ledger.vat_rules vr ON vr.tenant_id = dl.tenant_id AND vr.id = dl.vat_rule_id
       WHERE dl.tenant_id = p_tenant_id AND dl.document_id = v_doc.id
       ORDER BY dl.line_no
    LOOP
      v_target_acct := COALESCE(
        v_dl.gl_account_override_id,
        ledger._resolve_gl_rule(p_tenant_id, v_doc.doc_type, v_tax_class, v_dl.item_family_code, 'REVENUE', v_doc.posting_date)
      );

      IF v_dl.line_total_ex_vat_agorot <> 0 THEN
        v_line_no := v_line_no + 1;
        INSERT INTO ledger.journal_lines (
          tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, source_doc_line_id
        ) VALUES (
          p_tenant_id, v_je_id, v_line_no, v_target_acct,
          CASE WHEN v_is_credit <> (v_dl.line_total_ex_vat_agorot < 0) THEN 'DEBIT' ELSE 'CREDIT' END,
          ABS(v_dl.line_total_ex_vat_agorot), v_dl.id
        ) RETURNING id INTO v_jl_id;

        INSERT INTO ledger.journal_line_dimensions (tenant_id, journal_line_id, dimension_id, dimension_value_id)
        SELECT p_tenant_id, v_jl_id, dld.dimension_id, dld.dimension_value_id
          FROM ledger.document_line_dimensions dld
         WHERE dld.tenant_id = p_tenant_id AND dld.document_line_id = v_dl.id;
      END IF;

      v_vat_jl_id := NULL;
      IF v_dl.line_vat_agorot <> 0 THEN
        v_line_no := v_line_no + 1;
        INSERT INTO ledger.journal_lines (
          tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, source_doc_line_id
        ) VALUES (
          p_tenant_id, v_je_id, v_line_no, v_vat_out_acct,
          CASE WHEN v_is_credit <> (v_dl.line_vat_agorot < 0) THEN 'DEBIT' ELSE 'CREDIT' END,
          ABS(v_dl.line_vat_agorot), v_dl.id
        ) RETURNING id INTO v_vat_jl_id;
      END IF;

      IF v_dl.report_in_pcn874 AND v_doc.vat_period_id IS NOT NULL THEN
        v_eff_net := v_dl.line_total_ex_vat_agorot - v_dl.line_doc_discount_alloc_agorot;
        IF v_is_credit THEN v_eff_net := -v_eff_net; END IF;
        INSERT INTO ledger.journal_vat_facts (
          tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
          pcn874_tx_type, counterparty_vat_id, doc_date, tax_point_date,
          doc_ref, base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
          rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot, allocation_number
        ) VALUES (
          p_tenant_id, v_je_id, v_vat_jl_id, v_doc.vat_period_id, v_dl.vat_rule_id,
          v_dl.pcn874_tx_type,
          COALESCE(v_cust.vat_id, '000000000'),
          v_doc.doc_date, COALESCE(v_doc.tax_point_date, v_doc.doc_date),
          v_doc.doc_no,
          v_eff_net,
          CASE WHEN v_is_credit THEN -v_dl.line_vat_agorot ELSE v_dl.line_vat_agorot END,
          CASE WHEN v_is_credit THEN -v_dl.line_vat_agorot ELSE v_dl.line_vat_agorot END,
          0,
          v_dl.vat_rate_bps_snapshot, 1, 1,
          p_alloc_no
        );
      END IF;
    END LOOP;

  ELSIF v_doc.doc_type IN ('400','405') THEN
    FOR v_dp IN
      SELECT * FROM ledger.document_payments
       WHERE tenant_id = p_tenant_id AND document_id = v_doc.id
       ORDER BY payment_line_no
    LOOP
      v_target_acct := ledger._resolve_gl_rule(
        p_tenant_id, v_doc.doc_type, v_tax_class, NULL,
        CASE v_dp.payment_method
          WHEN '1' THEN 'CASH'
          WHEN '2' THEN 'CHECK_BOX'
          WHEN '3' THEN 'CARD_CLEARING'
          ELSE 'BANK'
        END,
        v_doc.posting_date
      );
      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, line_value_date)
      VALUES (p_tenant_id, v_je_id, v_line_no, v_target_acct,
              CASE WHEN v_dp.amount_agorot > 0 THEN 'DEBIT' ELSE 'CREDIT' END,
              ABS(v_dp.amount_agorot), v_dp.due_date);
    END LOOP;

    IF v_doc.withholding_tax_agorot > 0 THEN
      v_wht_rec_acct := ledger._resolve_gl_rule(p_tenant_id, v_doc.doc_type, v_tax_class, NULL, 'WITHHOLDING_RECEIVABLE', v_doc.posting_date);
      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
      VALUES (p_tenant_id, v_je_id, v_line_no, v_wht_rec_acct, 'DEBIT', v_doc.withholding_tax_agorot);
    END IF;

    v_line_no := v_line_no + 1;
    INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
    VALUES (p_tenant_id, v_je_id, v_line_no, v_cust.gl_account_id, 'CREDIT',
            v_doc.total_inc_vat_agorot + v_doc.withholding_tax_agorot);

  ELSIF v_doc.doc_type = '410' THEN
    -- REG-14 Outgoing Supplier Cash / Check / Bank Disbursement (DR Supplier AP / CR CASH|CHECK_BOX|BANK)
    IF v_sup.id IS NULL THEN
      RAISE EXCEPTION 'SUPPLIER_REQUIRED_FOR_410: Outgoing disbursement 410 requires supplier_id' USING ERRCODE = '23514';
    END IF;
    v_line_no := v_line_no + 1;
    INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
    VALUES (p_tenant_id, v_je_id, v_line_no, v_sup.gl_account_id, 'DEBIT',
            v_doc.total_inc_vat_agorot + v_doc.withholding_tax_agorot);

    FOR v_dp IN
      SELECT * FROM ledger.document_payments
       WHERE tenant_id = p_tenant_id AND document_id = v_doc.id
       ORDER BY payment_line_no
    LOOP
      IF v_first_dp_id IS NULL THEN
        v_first_dp_id := v_dp.id;
        v_first_chk_id := v_dp.check_id;
      END IF;
      BEGIN
        v_target_acct := ledger._resolve_gl_rule(
          p_tenant_id, '410', v_tax_class, NULL,
          CASE v_dp.payment_method
            WHEN '1' THEN 'CASH'
            WHEN '2' THEN 'CHECK_BOX'
            WHEN '3' THEN 'CARD_CLEARING'
            ELSE 'BANK'
          END,
          v_doc.posting_date
        );
      EXCEPTION WHEN no_data_found THEN
        v_target_acct := ledger._resolve_gl_rule(
          p_tenant_id, '400', 'IL_STANDARD', NULL,
          CASE v_dp.payment_method
            WHEN '1' THEN 'CASH'
            WHEN '2' THEN 'CHECK_BOX'
            WHEN '3' THEN 'CARD_CLEARING'
            ELSE 'BANK'
          END,
          v_doc.posting_date
        );
      END;
      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, line_value_date)
      VALUES (p_tenant_id, v_je_id, v_line_no, v_target_acct,
              CASE WHEN v_dp.amount_agorot > 0 THEN 'CREDIT' ELSE 'DEBIT' END,
              ABS(v_dp.amount_agorot), v_dp.due_date);
    END LOOP;

    -- REG-12: Fail closed if active WHT_PAYABLE GL account is missing (NEVER fall back to WITHHOLDING_RECEIVABLE!)
    IF v_doc.withholding_tax_agorot > 0 THEN
      SELECT id INTO v_target_acct FROM ledger.gl_accounts
       WHERE tenant_id = p_tenant_id AND system_role = 'WHT_PAYABLE' AND is_active = true LIMIT 1;
      IF v_target_acct IS NULL THEN
        RAISE EXCEPTION 'WHT_PAYABLE_ACCOUNT_MISSING: Active GL account with system_role = WHT_PAYABLE is required for 410 withholding tax posting'
          USING ERRCODE = '23514';
      END IF;
      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
      VALUES (p_tenant_id, v_je_id, v_line_no, v_target_acct, 'CREDIT', v_doc.withholding_tax_agorot);
    END IF;

  ELSIF v_doc.doc_type = '420' THEN
    FOR v_dp IN
      SELECT * FROM ledger.document_payments
       WHERE tenant_id = p_tenant_id AND document_id = v_doc.id
       ORDER BY payment_line_no
    LOOP
      v_target_acct := ledger._resolve_gl_rule(
        p_tenant_id, '420', 'INTERNAL', NULL,
        CASE WHEN v_dp.payment_method = '2' THEN 'BANK_CUSTODY' ELSE 'BANK' END,
        v_doc.posting_date
      );
      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, line_value_date)
      VALUES (p_tenant_id, v_je_id, v_line_no, v_target_acct, 'DEBIT', ABS(v_dp.amount_agorot), v_dp.due_date);

      v_target_acct := ledger._resolve_gl_rule(
        p_tenant_id, '420', 'INTERNAL', NULL,
        CASE WHEN v_dp.payment_method = '2' THEN 'CHECK_BOX' ELSE 'CASH' END,
        v_doc.posting_date
      );
      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, line_value_date)
      VALUES (p_tenant_id, v_je_id, v_line_no, v_target_acct, 'CREDIT', ABS(v_dp.amount_agorot), v_dp.due_date);
    END LOOP;

  ELSIF v_doc.doc_type IN ('700','710') THEN
    v_line_no := v_line_no + 1;
    INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
    VALUES (
      p_tenant_id, v_je_id, v_line_no, v_sup.gl_account_id,
      CASE WHEN v_doc.doc_type = '710' THEN 'DEBIT' ELSE 'CREDIT' END,
      CASE WHEN v_doc.is_reverse_charge THEN ABS(v_doc.amount_after_discount_agorot) ELSE ABS(v_doc.total_inc_vat_agorot) END
    );

    IF v_doc.doc_discount_agorot > 0 THEN
      v_disc_acct := ledger._resolve_gl_rule(p_tenant_id, v_doc.doc_type, v_tax_class, NULL, 'PURCHASE_DISCOUNT', v_doc.posting_date);
      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
      VALUES (p_tenant_id, v_je_id, v_line_no, v_disc_acct,
              CASE WHEN v_doc.doc_type = '710' THEN 'DEBIT' ELSE 'CREDIT' END,
              v_doc.doc_discount_agorot);
    END IF;

    IF v_doc.rounding_adjustment_agorot <> 0 THEN
      v_round_acct := ledger._resolve_gl_rule(p_tenant_id, v_doc.doc_type, v_tax_class, NULL, 'ROUNDING', v_doc.posting_date);
      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot)
      VALUES (p_tenant_id, v_je_id, v_line_no, v_round_acct,
              CASE WHEN (v_doc.doc_type = '710') <> (v_doc.rounding_adjustment_agorot < 0) THEN 'CREDIT' ELSE 'DEBIT' END,
              ABS(v_doc.rounding_adjustment_agorot));
    END IF;

    FOR v_dl IN
      SELECT dl.*, vr.report_in_pcn874, vr.pcn874_tx_type, vr.statutory_rate_bps,
             vr.deductible_num, vr.deductible_den, vr.default_input_category
        FROM ledger.document_lines dl
        JOIN ledger.vat_rules vr ON vr.tenant_id = dl.tenant_id AND vr.id = dl.vat_rule_id
       WHERE dl.tenant_id = p_tenant_id AND dl.document_id = v_doc.id
       ORDER BY dl.line_no
    LOOP
      v_target_acct := COALESCE(
        v_dl.gl_account_override_id,
        ledger._resolve_gl_rule(p_tenant_id, v_doc.doc_type, v_tax_class, v_dl.item_family_code, 'EXPENSE', v_doc.posting_date)
      );

      v_ded_num := CASE WHEN p_force_zero_deductible AND COALESCE(v_dl.pcn874_tx_type, '') <> 'R' THEN 0 ELSE v_dl.deductible_num END;
      v_ded_den := v_dl.deductible_den;
      v_ded_vat := ledger.calc_reg18_deductible_vat(v_dl.line_vat_agorot, v_ded_num, v_ded_den);
      v_nonded_vat := v_dl.line_vat_agorot - v_ded_vat;
      v_in_cat := COALESCE(v_dl.input_category_override, v_dl.default_input_category, 'OTHER');

      v_line_no := v_line_no + 1;
      INSERT INTO ledger.journal_lines (
        tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, source_doc_line_id
      ) VALUES (
        p_tenant_id, v_je_id, v_line_no, v_target_acct,
        CASE WHEN v_doc.doc_type = '710' THEN 'CREDIT' ELSE 'DEBIT' END,
        ABS(v_dl.line_total_ex_vat_agorot + v_nonded_vat), v_dl.id
      ) RETURNING id INTO v_jl_id;

      INSERT INTO ledger.journal_line_dimensions (tenant_id, journal_line_id, dimension_id, dimension_value_id)
      SELECT p_tenant_id, v_jl_id, dld.dimension_id, dld.dimension_value_id
        FROM ledger.document_line_dimensions dld
       WHERE dld.tenant_id = p_tenant_id AND dld.document_line_id = v_dl.id;

      IF v_doc.is_reverse_charge AND v_doc.doc_type = '700' AND v_dl.line_vat_agorot > 0 THEN
        v_line_no := v_line_no + 1;
        INSERT INTO ledger.journal_lines (
          tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, source_doc_line_id
        ) VALUES (p_tenant_id, v_je_id, v_line_no, v_vat_out_acct, 'CREDIT', v_dl.line_vat_agorot, v_dl.id)
        RETURNING id INTO v_vat_jl_id;

        INSERT INTO ledger.journal_vat_facts (
          tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
          pcn874_tx_type, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
          base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
          rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot, allocation_number
        )
        SELECT p_tenant_id, v_je_id, v_vat_jl_id, v_doc.vat_period_id, vr_m.id,
               'M', COALESCE(v_sup.vat_id, '000000000'), v_doc.doc_date, COALESCE(v_doc.tax_point_date, v_doc.doc_date),
               v_doc.supplier_doc_no,
               v_dl.line_total_ex_vat_agorot - v_dl.line_doc_discount_alloc_agorot,
               v_dl.line_vat_agorot, v_dl.line_vat_agorot, 0,
               v_dl.vat_rate_bps_snapshot, 1, 1, v_doc.supplier_allocation_number_full
          FROM ledger.vat_rules vr_m
         WHERE vr_m.tenant_id = p_tenant_id
           AND vr_m.pcn874_tx_type = 'M'
           AND v_doc.doc_date >= vr_m.effective_from
           AND (vr_m.effective_to IS NULL OR v_doc.doc_date <= vr_m.effective_to)
         ORDER BY vr_m.effective_from DESC
         LIMIT 1
        RETURNING id INTO v_m_fact_id;

        IF v_m_fact_id IS NULL THEN
          RAISE EXCEPTION 'Missing effective vat_rule with pcn874_tx_type = M for reverse-charge 700 on %', v_doc.doc_date USING ERRCODE = 'P0002';
        END IF;

        IF v_ded_vat > 0 THEN
          v_line_no := v_line_no + 1;
          INSERT INTO ledger.journal_lines (
            tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, source_doc_line_id
          ) VALUES (
            p_tenant_id, v_je_id, v_line_no,
            CASE WHEN v_in_cat = 'EQUIPMENT' THEN v_vat_in_eqp ELSE v_vat_in_oth END,
            'DEBIT', v_ded_vat, v_dl.id
          ) RETURNING id INTO v_vat_jl_id;

          INSERT INTO ledger.journal_vat_facts (
            tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
            pcn874_tx_type, input_category, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
            base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
            rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot,
            allocation_number, pair_fact_id
          )
          SELECT p_tenant_id, v_je_id, v_vat_jl_id, v_doc.vat_period_id, vr_c.id,
                 'C', v_in_cat, COALESCE(v_sup.vat_id, '000000000'), v_doc.doc_date, COALESCE(v_doc.tax_point_date, v_doc.doc_date),
                 v_doc.supplier_doc_no,
                 v_dl.line_total_ex_vat_agorot - v_dl.line_doc_discount_alloc_agorot,
                 v_dl.line_vat_agorot, v_ded_vat, v_nonded_vat,
                 v_dl.vat_rate_bps_snapshot, v_ded_num, v_ded_den,
                 v_doc.supplier_allocation_number_full, v_m_fact_id
            FROM ledger.vat_rules vr_c
           WHERE vr_c.tenant_id = p_tenant_id
             AND vr_c.pcn874_tx_type = 'C'
             AND v_doc.doc_date >= vr_c.effective_from
             AND (vr_c.effective_to IS NULL OR v_doc.doc_date <= vr_c.effective_to)
           ORDER BY vr_c.effective_from DESC
           LIMIT 1;

          IF NOT FOUND THEN
            RAISE EXCEPTION 'Missing effective vat_rule with pcn874_tx_type = C for reverse-charge 700 on %', v_doc.doc_date USING ERRCODE = 'P0002';
          END IF;
        END IF;
      ELSE
        v_vat_jl_id := NULL;
        IF v_ded_vat <> 0 THEN
          -- REG-15 Fail-Closed Import VAT GL Routing: PCN874 'R' lines MUST route to dedicated import VAT GL accounts (NEVER fall back to local VAT)!
          IF v_dl.pcn874_tx_type = 'R' THEN
            IF v_in_cat = 'EQUIPMENT' THEN
              IF v_vat_in_imp_eqp IS NULL THEN
                RAISE EXCEPTION 'IMPORT_VAT_GL_ACCOUNT_MISSING: PCN874 R EQUIPMENT line requires dedicated VAT_INPUT_IMPORT_EQUIPMENT GL account'
                  USING ERRCODE = '23514';
              END IF;
              v_vat_acct_id := v_vat_in_imp_eqp;
            ELSE
              IF v_vat_in_imp IS NULL THEN
                RAISE EXCEPTION 'IMPORT_VAT_GL_ACCOUNT_MISSING: PCN874 R OTHER line requires dedicated VAT_INPUT_IMPORT_OTHER GL account'
                  USING ERRCODE = '23514';
              END IF;
              v_vat_acct_id := v_vat_in_imp;
            END IF;
          ELSIF v_in_cat = 'EQUIPMENT' THEN
            v_vat_acct_id := v_vat_in_eqp;
          ELSE
            v_vat_acct_id := v_vat_in_oth;
          END IF;

          v_line_no := v_line_no + 1;
          INSERT INTO ledger.journal_lines (
            tenant_id, journal_entry_id, line_no, account_id, side, base_amount_agorot, source_doc_line_id
          ) VALUES (
            p_tenant_id, v_je_id, v_line_no,
            v_vat_acct_id,
            CASE WHEN v_doc.doc_type = '710' THEN 'CREDIT' ELSE 'DEBIT' END,
            ABS(v_ded_vat), v_dl.id
          ) RETURNING id INTO v_vat_jl_id;
        END IF;

        IF v_dl.report_in_pcn874 AND v_doc.vat_period_id IS NOT NULL THEN
          v_eff_net := v_dl.line_total_ex_vat_agorot - v_dl.line_doc_discount_alloc_agorot;
          IF v_doc.doc_type = '710' THEN v_eff_net := -v_eff_net; END IF;
          INSERT INTO ledger.journal_vat_facts (
            tenant_id, journal_entry_id, vat_line_id, vat_period_id, vat_rule_id,
            pcn874_tx_type, input_category, counterparty_vat_id, doc_date, tax_point_date, doc_ref,
            base_agorot, vat_total_agorot, vat_deductible_agorot, vat_non_deductible_agorot,
            rate_bps_snapshot, deductible_num_snapshot, deductible_den_snapshot,
            allocation_number, customs_declaration_no
          ) VALUES (
            p_tenant_id, v_je_id, v_vat_jl_id, v_doc.vat_period_id, v_dl.vat_rule_id,
            v_dl.pcn874_tx_type, v_in_cat, COALESCE(v_sup.vat_id, '000000000'),
            v_doc.doc_date, COALESCE(v_doc.tax_point_date, v_doc.doc_date),
            v_doc.supplier_doc_no,
            v_eff_net,
            CASE WHEN v_doc.doc_type = '710' THEN -v_dl.line_vat_agorot ELSE v_dl.line_vat_agorot END,
            CASE WHEN v_doc.doc_type = '710' THEN -v_ded_vat ELSE v_ded_vat END,
            CASE WHEN v_doc.doc_type = '710' THEN -v_nonded_vat ELSE v_nonded_vat END,
            v_dl.vat_rate_bps_snapshot, v_ded_num, v_ded_den,
            v_doc.supplier_allocation_number_full, v_doc.customs_declaration_no
          );
        END IF;
      END IF;
    END LOOP;
  END IF;

  v_entry_no := ledger._post_entry_internal(
    p_tenant_id, v_je_id, p_actor_user_id, p_api_key_id, NULL, true, NULL
  );

  -- REG-12: Enforce statutory effective_wht_rate & atomically write withholding_tax_ledger row for EVERY 410 supplier payment!
  -- Guarantees GL withholding, Form 102, Form 856, and Form 857 NEVER diverge and under-withholding cannot bypass!
  IF v_doc.doc_type = '410' THEN
    SELECT * INTO v_wht_req
      FROM ledger.effective_wht_rate(
        p_tenant_id, v_doc.supplier_id, v_doc.wht_section_no, v_doc.wht_deduction_code, v_doc.value_date
      );

    v_gross_410    := v_doc.total_inc_vat_agorot + v_doc.withholding_tax_agorot;
    IF COALESCE(v_doc.vat_amount_agorot, 0) >= v_gross_410 AND v_gross_410 > 0 THEN
      RAISE EXCEPTION 'WHT_410_INVALID_VAT_EXCEEDS_GROSS: 410 vat_amount_agorot (%) cannot be >= gross payment (%)',
        COALESCE(v_doc.vat_amount_agorot, 0), v_gross_410
        USING ERRCODE = '23514';
    END IF;
    v_net_410      := v_gross_410 - COALESCE(v_doc.vat_amount_agorot, 0);
    -- Israeli Income Tax Withholding Regs: WHT is calculated on GROSS payment INCLUDING VAT (v_gross_410)!
    v_required_wht := ROUND((v_gross_410::numeric * v_wht_req.required_rate_pct::numeric) / 100.0)::bigint;

    IF v_doc.withholding_tax_agorot < v_required_wht THEN
      IF p_wht_override_token_id IS NULL THEN
        RAISE EXCEPTION 'WHT_RATE_BELOW_REQUIRED: Supplier 410 withholding % agorot is below required % agorot (% pct of gross %, %) without OVERRIDE_WHT_RATE token',
          v_doc.withholding_tax_agorot, v_required_wht, v_wht_req.required_rate_pct, v_gross_410, v_wht_req.rate_reason
          USING ERRCODE = '23514';
      END IF;

      SELECT action_type, target_id, consumed_at, expires_at INTO v_wht_tok
        FROM ledger.approval_tokens
       WHERE tenant_id = p_tenant_id AND id = p_wht_override_token_id
       FOR UPDATE;

      IF NOT FOUND
         OR v_wht_tok.action_type <> 'OVERRIDE_WHT_RATE'
         OR v_wht_tok.target_id IS NULL
         OR v_wht_tok.target_id <> p_doc_id
         OR v_wht_tok.consumed_at IS NOT NULL
         OR v_wht_tok.expires_at <= now() THEN
        RAISE EXCEPTION 'INVALID_OVERRIDE_WHT_RATE_TOKEN: Approval token % is invalid, not bound to document %, expired, or consumed',
          p_wht_override_token_id, p_doc_id
          USING ERRCODE = '42501';
      END IF;

      v_use_wht_tok_id := p_wht_override_token_id;
      v_applied_wht_rate := LEAST(
        GREATEST(v_wht_req.required_rate_pct - 1, 0),
        CASE WHEN v_gross_410 > 0 THEN FLOOR((v_doc.withholding_tax_agorot::numeric * 100.0) / v_gross_410::numeric)::smallint ELSE 0::smallint END
      )::smallint;
    ELSE
      v_use_wht_tok_id := NULL;
      v_applied_wht_rate := GREATEST(
        v_wht_req.required_rate_pct,
        CASE WHEN v_gross_410 > 0 THEN LEAST(100, ROUND((v_doc.withholding_tax_agorot::numeric * 100.0) / v_gross_410::numeric)::smallint) ELSE 0::smallint END
      )::smallint;
    END IF;

    INSERT INTO ledger.withholding_tax_ledger (
      tenant_id, supplier_id, payment_date, deduction_type_code, system1000_section_no,
      net_payment_ex_vat_agorot, vat_paid_to_supplier_agorot, gross_payment_inc_vat_agorot,
      tax_withheld_agorot, withholding_rate_pct_applied, cert_id_snapshot,
      override_approval_token_id, journal_entry_id, source_payment_line_id, check_id, created_by
    ) VALUES (
      p_tenant_id, v_doc.supplier_id, v_doc.value_date, v_doc.wht_deduction_code, v_doc.wht_section_no,
      v_net_410, COALESCE(v_doc.vat_amount_agorot, 0), v_gross_410,
      v_doc.withholding_tax_agorot, v_applied_wht_rate, v_wht_req.cert_id,
      v_use_wht_tok_id, v_je_id, v_first_dp_id, v_first_chk_id, p_actor_user_id
    );
  END IF;

  RETURN v_entry_no;
END;
$$;
ALTER FUNCTION ledger._post_document_to_gl(UUID, UUID, UUID, UUID, VARCHAR(30), BOOLEAN, UUID) OWNER TO il_erp_guard;

-- 5.9c REG-15 Upgrade ledger._post_entry_internal(): strict 4-bucket Input VAT/GL reconciliation!
--   PCN874 'R' import VAT facts MUST match ONLY VAT_INPUT_IMPORT_OTHER / VAT_INPUT_IMPORT_EQUIPMENT;
--   non-'R' input VAT facts MUST match ONLY VAT_INPUT_OTHER / VAT_INPUT_EQUIPMENT (blocks manual-JE bypass!).
CREATE OR REPLACE FUNCTION ledger._post_entry_internal(
  p_tenant_id          UUID,
  p_je_id              UUID,
  p_actor_user_id      UUID,
  p_api_key_id         UUID,
  p_approval_token_id  UUID,
  p_guard_internal     BOOLEAN,
  p_cancelling_recon   UUID
)
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_ctx_tenant      UUID := ledger.current_tenant_id();
  v_tenant          RECORD;
  v_actor           RECORD;
  v_fy              RECORD;
  v_fp              RECORD;
  v_je              RECORD;
  v_rev_je          RECORD;
  v_api_key         RECORD;
  v_token           RECORD;
  v_line_cnt        BIGINT;
  v_balance_sum     BIGINT;
  v_neg_cnt         BIGINT;
  v_pos_cnt         BIGINT;
  v_entry_no        BIGINT;
  v_vat_fp          RECORD;
  v_acct            RECORD;
  v_req_dim         RECORD;
  v_jvf             RECORD;
  v_jvf_cnt         BIGINT;
  v_exp_deduct      BIGINT;
  v_jvf_out_sum     BIGINT;
  v_jvf_in_loc_oth  BIGINT;
  v_jvf_in_loc_eqp  BIGINT;
  v_jvf_in_imp_oth  BIGINT;
  v_jvf_in_imp_eqp  BIGINT;
  v_gl_out_sum      BIGINT;
  v_gl_in_loc_oth   BIGINT;
  v_gl_in_loc_eqp   BIGINT;
  v_gl_in_imp_oth   BIGINT;
  v_gl_in_imp_eqp   BIGINT;
  v_active_recons   BIGINT;
  v_mirror_diff     BIGINT;
  v_je_fy_id        UUID;
  v_je_fp_id        UUID;
  v_je_import_id    UUID;
  v_je_reverses_id  UUID;
BEGIN
  IF v_ctx_tenant IS NULL OR v_ctx_tenant <> p_tenant_id THEN
    RAISE EXCEPTION 'TENANT_CONTEXT_MISMATCH: app.tenant_id does not match p_tenant_id'
      USING ERRCODE = '42501';
  END IF;

  SELECT fiscal_year_id, fiscal_period_id, import_batch_id, reverses_entry_id
    INTO v_je_fy_id, v_je_fp_id, v_je_import_id, v_je_reverses_id
    FROM ledger.journal_entries
   WHERE tenant_id = p_tenant_id AND id = p_je_id;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'journal_entry % not found for tenant %', p_je_id, p_tenant_id
      USING ERRCODE = 'P0002';
  END IF;

  -- Rank 1: tenants (no lock upgrade!)
  IF v_je_import_id IS NULL THEN
    SELECT id, environment, base_currency, migration_sealed_at
      INTO v_tenant
      FROM ledger.tenants
     WHERE id = p_tenant_id
     FOR NO KEY UPDATE;
  ELSE
    SELECT id, environment, base_currency, migration_sealed_at
      INTO v_tenant
      FROM ledger.tenants
     WHERE id = p_tenant_id
     FOR SHARE;
  END IF;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'Tenant % not found', p_tenant_id USING ERRCODE = 'P0002';
  END IF;

  -- Rank 2: users
  SELECT id, role, is_active
    INTO v_actor
    FROM ledger.users
   WHERE tenant_id = p_tenant_id AND id = p_actor_user_id
   FOR SHARE;

  IF NOT FOUND OR NOT v_actor.is_active THEN
    RAISE EXCEPTION 'Actor user % is missing or inactive', p_actor_user_id
      USING ERRCODE = '42501';
  END IF;

  IF v_actor.role IN ('READONLY', 'CPA_AUDITOR') THEN
    RAISE EXCEPTION 'User role % is not permitted to post journal entries', v_actor.role
      USING ERRCODE = '42501';
  END IF;

  -- Rank 3: fiscal_years
  SELECT id, status, start_date, end_date
    INTO v_fy
    FROM ledger.fiscal_years
   WHERE tenant_id = p_tenant_id AND id = v_je_fy_id
   FOR SHARE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'fiscal_year % not found', v_je_fy_id USING ERRCODE = 'P0002';
  END IF;

  -- Rank 4: fiscal_periods (ORDER BY id FOR SHARE)
  FOR v_vat_fp IN
    SELECT fp.id, fp.period_kind, fp.period_seq, fp.start_date, fp.end_date, fp.gl_status, fp.vat_status
      FROM ledger.fiscal_periods fp
     WHERE fp.tenant_id = p_tenant_id
       AND fp.id IN (
         SELECT v_je_fp_id
         UNION
         SELECT jvf.vat_period_id
           FROM ledger.journal_vat_facts jvf
          WHERE jvf.tenant_id = p_tenant_id AND jvf.journal_entry_id = p_je_id
       )
     ORDER BY fp.id
     FOR SHARE
  LOOP
    IF v_vat_fp.id = v_je_fp_id THEN
      v_fp := v_vat_fp;
    END IF;
  END LOOP;

  IF v_fp.id IS NULL THEN
    RAISE EXCEPTION 'fiscal_period % not found', v_je_fp_id USING ERRCODE = 'P0002';
  END IF;

  PERFORM 1
    FROM ledger.journal_vat_facts jvf
    JOIN ledger.fiscal_periods fp
      ON fp.tenant_id = jvf.tenant_id AND fp.id = jvf.vat_period_id
   WHERE jvf.tenant_id = p_tenant_id
     AND jvf.journal_entry_id = p_je_id
     AND fp.vat_status = 'LOCKED';

  IF FOUND THEN
    RAISE EXCEPTION 'VAT_PERIOD_LOCKED: Cannot post journal_vat_facts into a LOCKED VAT period'
      USING ERRCODE = '42501';
  END IF;

  -- Rank 5: gl_accounts (ORDER BY id FOR SHARE)
  PERFORM 1
    FROM ledger.gl_accounts ga
   WHERE ga.tenant_id = p_tenant_id
     AND ga.id IN (
       SELECT jl.account_id
         FROM ledger.journal_lines jl
        WHERE jl.tenant_id = p_tenant_id AND jl.journal_entry_id = p_je_id
     )
   ORDER BY ga.id
   FOR SHARE;

  -- Rank 44: api_keys
  IF p_api_key_id IS NOT NULL THEN
    SELECT id, tenant_id, environment, actor_user_id, tier, expires_at, revoked_at
      INTO v_api_key
      FROM ledger.api_keys
     WHERE id = p_api_key_id
     FOR SHARE;

    IF NOT FOUND OR v_api_key.tenant_id <> p_tenant_id OR v_api_key.environment <> v_tenant.environment THEN
      RAISE EXCEPTION 'SANDBOX_OR_TENANT_KEY_MISMATCH: API key cannot post to tenant environment %', v_tenant.environment
        USING ERRCODE = '42501';
    END IF;

    IF v_api_key.revoked_at IS NOT NULL OR (v_api_key.expires_at IS NOT NULL AND v_api_key.expires_at <= now()) THEN
      RAISE EXCEPTION 'API key % is revoked or expired', p_api_key_id
        USING ERRCODE = '42501';
    END IF;

    IF v_api_key.tier <> 'TIER3_POST' THEN
      RAISE EXCEPTION 'API key tier % is not permitted to post entries', v_api_key.tier
        USING ERRCODE = '42501';
    END IF;

    IF v_api_key.actor_user_id <> p_actor_user_id THEN
      RAISE EXCEPTION 'API key actor_user_id mismatch'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  -- Rank 50: approval_tokens
  IF p_approval_token_id IS NOT NULL THEN
    SELECT id, action_type, target_id, expires_at, consumed_at
      INTO v_token
      FROM ledger.approval_tokens
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id
     FOR UPDATE;

    IF NOT FOUND OR v_token.action_type <> 'POST_ENTRY' OR v_token.target_id <> p_je_id THEN
      RAISE EXCEPTION 'Invalid approval_token % for POST_ENTRY on %', p_approval_token_id, p_je_id
        USING ERRCODE = '42501';
    END IF;

    IF v_token.consumed_at IS NOT NULL OR v_token.expires_at <= now() THEN
      RAISE EXCEPTION 'approval_token % is already consumed or expired', p_approval_token_id
        USING ERRCODE = '42501';
    END IF;

    UPDATE ledger.approval_tokens
       SET consumed_at = now()
     WHERE tenant_id = p_tenant_id AND id = p_approval_token_id;
  END IF;

  -- Rank 51: journal_entries (ORDER BY id FOR UPDATE)
  IF v_je_reverses_id IS NOT NULL THEN
    PERFORM 1
      FROM ledger.journal_entries
     WHERE tenant_id = p_tenant_id AND id IN (p_je_id, v_je_reverses_id)
     ORDER BY id
     FOR UPDATE;
  ELSE
    PERFORM 1
      FROM ledger.journal_entries
     WHERE tenant_id = p_tenant_id AND id = p_je_id
     FOR UPDATE;
  END IF;

  SELECT * INTO v_je
    FROM ledger.journal_entries
   WHERE tenant_id = p_tenant_id AND id = p_je_id;

  IF v_je.status <> 'DRAFT' THEN
    RAISE EXCEPTION 'journal_entry % is already POSTED (entry_no=%)', p_je_id, v_je.entry_no
      USING ERRCODE = '23514';
  END IF;

  IF v_je.fiscal_year_id <> v_je_fy_id OR v_je.fiscal_period_id <> v_je_fp_id THEN
    RAISE EXCEPTION 'Concurrent period change detected on journal_entry %', p_je_id
      USING ERRCODE = '40001';
  END IF;

  IF v_fy.status = 'CLOSED' AND NOT (
    (p_guard_internal AND v_fp.period_kind IN ('ADJUSTMENT', 'CLOSING')) OR
    (v_fp.period_kind = 'ADJUSTMENT' AND v_je.entry_mode = 'ADJUSTING' AND v_fp.gl_status = 'OPEN')
  ) THEN
    RAISE EXCEPTION 'FISCAL_YEAR_CLOSED: Cannot post into closed fiscal year %', v_fy.id
      USING ERRCODE = '42501';
  END IF;

  IF v_je.posting_date < v_fp.start_date OR v_je.posting_date > v_fp.end_date THEN
    RAISE EXCEPTION 'posting_date % is outside fiscal_period [%, %]', v_je.posting_date, v_fp.start_date, v_fp.end_date
      USING ERRCODE = '23514';
  END IF;

  IF v_fp.gl_status = 'CLOSED' THEN
    RAISE EXCEPTION 'PERIOD_CLOSED: Cannot post into CLOSED fiscal_period %', v_fp.id
      USING ERRCODE = '42501';
  ELSIF v_fp.gl_status = 'SOFT_CLOSED' THEN
    IF NOT (
      (v_fp.period_kind = 'ADJUSTMENT' AND v_je.entry_mode = 'ADJUSTING') OR
      (v_fp.period_kind = 'CLOSING'    AND v_je.entry_mode IN ('YEAR_END_CLOSE', 'STORNO') AND p_guard_internal)
    ) THEN
      RAISE EXCEPTION 'PERIOD_SOFT_CLOSED: Only authorized adjusting/closing entries allowed in SOFT_CLOSED period'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  -- Rank 52: journal_lines (ORDER BY id FOR SHARE)
  PERFORM 1
    FROM ledger.journal_lines
   WHERE tenant_id = p_tenant_id AND journal_entry_id = p_je_id
   ORDER BY id
   FOR SHARE;

  SELECT
    COUNT(*),
    COALESCE(SUM(CASE side WHEN 'DEBIT' THEN base_amount_agorot ELSE -base_amount_agorot END), 0),
    COUNT(*) FILTER (WHERE base_amount_agorot < 0),
    COUNT(*) FILTER (WHERE base_amount_agorot > 0)
    INTO v_line_cnt, v_balance_sum, v_neg_cnt, v_pos_cnt
    FROM ledger.journal_lines
   WHERE tenant_id = p_tenant_id AND journal_entry_id = p_je_id;

  IF v_line_cnt < 2 THEN
    RAISE EXCEPTION 'UNBALANCED_OR_EMPTY_JE: journal_entry must have at least 2 lines (got %)', v_line_cnt
      USING ERRCODE = '23514';
  END IF;

  IF v_balance_sum <> 0 THEN
    RAISE EXCEPTION 'UNBALANCED_JE: journal_entry % debit-credit imbalance of % agorot', p_je_id, v_balance_sum
      USING ERRCODE = '23514';
  END IF;

  IF v_je.sign_mode = 'POSITIVE' AND v_neg_cnt > 0 THEN
    RAISE EXCEPTION 'SIGN_MODE_VIOLATION: POSITIVE journal_entry contains negative line amounts'
      USING ERRCODE = '23514';
  END IF;

  IF v_je.sign_mode = 'NEGATIVE' AND v_pos_cnt > 0 THEN
    RAISE EXCEPTION 'SIGN_MODE_VIOLATION: NEGATIVE journal_entry contains positive line amounts'
      USING ERRCODE = '23514';
  END IF;

  FOR v_acct IN
    SELECT DISTINCT ga.id, ga.account_no, ga.account_class, ga.is_active,
           ga.allow_manual_posting, ga.is_single_fx_currency, ga.default_currency
      FROM ledger.journal_lines jl
      JOIN ledger.gl_accounts ga
        ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
     WHERE jl.tenant_id = p_tenant_id AND jl.journal_entry_id = p_je_id
  LOOP
    IF NOT v_acct.is_active THEN
      RAISE EXCEPTION 'GL account % is inactive', v_acct.account_no USING ERRCODE = '23514';
    END IF;

    IF NOT v_acct.allow_manual_posting THEN
      IF NOT (
        p_guard_internal OR
        v_je.entry_mode = 'STORNO' OR
        (v_fp.period_kind = 'ADJUSTMENT' AND v_je.entry_mode = 'ADJUSTING')
      ) THEN
        RAISE EXCEPTION 'MANUAL_POSTING_FORBIDDEN: GL account % disallows manual posting', v_acct.account_no
          USING ERRCODE = '42501';
      END IF;
    END IF;

    IF v_acct.is_single_fx_currency AND v_acct.default_currency <> v_tenant.base_currency THEN
      PERFORM 1
        FROM ledger.journal_lines jl
       WHERE jl.tenant_id = p_tenant_id
         AND jl.journal_entry_id = p_je_id
         AND jl.account_id = v_acct.id
         AND jl.fx_currency_code IS DISTINCT FROM v_acct.default_currency;
      IF FOUND THEN
        RAISE EXCEPTION 'SINGLE_FX_CURRENCY_VIOLATION: account % requires currency %',
          v_acct.account_no, v_acct.default_currency
          USING ERRCODE = '23514';
      END IF;
    END IF;

    FOR v_req_dim IN
      SELECT d.id, d.dim_code
        FROM ledger.dimensions d
       WHERE d.tenant_id = p_tenant_id
         AND d.is_active = true
         AND v_acct.account_class = ANY(d.required_for_classes)
    LOOP
      PERFORM 1
        FROM ledger.journal_lines jl
       WHERE jl.tenant_id = p_tenant_id
         AND jl.journal_entry_id = p_je_id
         AND jl.account_id = v_acct.id
         AND NOT EXISTS (
           SELECT 1 FROM ledger.journal_line_dimensions jld
            WHERE jld.tenant_id = p_tenant_id
              AND jld.journal_line_id = jl.id
              AND jld.dimension_id = v_req_dim.id
         );
      IF FOUND THEN
        RAISE EXCEPTION 'REQUIRED_DIMENSION_MISSING: dimension % required for class % (account %)',
          v_req_dim.dim_code, v_acct.account_class, v_acct.account_no
          USING ERRCODE = '23514';
      END IF;
    END LOOP;
  END LOOP;

  IF v_je.entry_mode = 'STORNO' THEN
    SELECT * INTO v_rev_je
      FROM ledger.journal_entries
     WHERE tenant_id = p_tenant_id AND id = v_je.reverses_entry_id;

    IF NOT FOUND OR v_rev_je.status <> 'POSTED' THEN
      RAISE EXCEPTION 'STORNO target % must be a POSTED journal_entry', v_je.reverses_entry_id
        USING ERRCODE = '23514';
    END IF;

    IF v_rev_je.entry_mode = 'STORNO' THEN
      RAISE EXCEPTION 'Cannot STORNO an entry that is itself a STORNO'
        USING ERRCODE = '23514';
    END IF;

    PERFORM 1
      FROM ledger.journal_entries
     WHERE tenant_id = p_tenant_id
       AND reverses_entry_id = v_je.reverses_entry_id
       AND status = 'POSTED';
    IF FOUND THEN
      RAISE EXCEPTION 'DUPLICATE_STORNO: journal_entry % has already been reversed', v_je.reverses_entry_id
        USING ERRCODE = '23505';
    END IF;

    SELECT COUNT(*) INTO v_active_recons
      FROM ledger.reconciliation_lines rl
      JOIN ledger.reconciliations r
        ON r.tenant_id = rl.tenant_id AND r.id = rl.reconciliation_id
      JOIN ledger.journal_lines jl
        ON jl.tenant_id = rl.tenant_id AND jl.id = rl.journal_line_id
     WHERE rl.tenant_id = p_tenant_id
       AND jl.journal_entry_id = v_je.reverses_entry_id
       AND r.status = 'ACTIVE'
       AND (p_cancelling_recon IS NULL OR r.id <> p_cancelling_recon);

    IF v_active_recons > 0 THEN
      RAISE EXCEPTION 'STORNO_BLOCKED_BY_ACTIVE_RECON: Cancel active reconciliations on % before reversing', v_je.reverses_entry_id
        USING ERRCODE = '23514';
    END IF;

    WITH orig_ms AS (
      SELECT account_id, side, -base_amount_agorot AS exp_base,
             fx_currency_code, CASE WHEN fx_amount_minor IS NULL THEN NULL ELSE -fx_amount_minor END AS exp_fx,
             COUNT(*) AS cnt
        FROM ledger.journal_lines
       WHERE tenant_id = p_tenant_id AND journal_entry_id = v_je.reverses_entry_id
       GROUP BY 1, 2, 3, 4, 5
    ),
    rev_ms AS (
      SELECT account_id, side, base_amount_agorot AS exp_base,
             fx_currency_code, fx_amount_minor AS exp_fx,
             COUNT(*) AS cnt
        FROM ledger.journal_lines
       WHERE tenant_id = p_tenant_id AND journal_entry_id = p_je_id
       GROUP BY 1, 2, 3, 4, 5
    )
    SELECT COUNT(*) INTO v_mirror_diff
      FROM orig_ms o
      FULL OUTER JOIN rev_ms r
        ON o.account_id = r.account_id
       AND o.side = r.side
       AND o.exp_base = r.exp_base
       AND o.fx_currency_code IS NOT DISTINCT FROM r.fx_currency_code
       AND o.exp_fx IS NOT DISTINCT FROM r.exp_fx
     WHERE o.cnt IS DISTINCT FROM r.cnt;

    IF v_mirror_diff > 0 THEN
      RAISE EXCEPTION 'STORNO_MIRROR_MISMATCH: STORNO lines must be the exact negative mirror of original entry %', v_je.reverses_entry_id
        USING ERRCODE = '23514';
    END IF;
  END IF;

  SELECT COUNT(*) INTO v_jvf_cnt
    FROM ledger.journal_vat_facts
   WHERE tenant_id = p_tenant_id AND journal_entry_id = p_je_id;

  IF v_jvf_cnt > 0 THEN
    FOR v_jvf IN
      SELECT jvf.*, vr.report_in_pcn874, vr.pcn874_tx_type AS rule_tx_type
        FROM ledger.journal_vat_facts jvf
        JOIN ledger.vat_rules vr
          ON vr.tenant_id = jvf.tenant_id AND vr.id = jvf.vat_rule_id
       WHERE jvf.tenant_id = p_tenant_id AND jvf.journal_entry_id = p_je_id
    LOOP
      IF NOT v_jvf.report_in_pcn874 OR v_jvf.rule_tx_type IS DISTINCT FROM v_jvf.pcn874_tx_type THEN
        RAISE EXCEPTION 'VAT_RULE_MISMATCH: vat_fact % does not match vat_rule report_in_pcn874/tx_type', v_jvf.id
          USING ERRCODE = '23514';
      END IF;

      v_exp_deduct := ledger.calc_reg18_deductible_vat(
        v_jvf.vat_total_agorot,
        v_jvf.deductible_num_snapshot,
        v_jvf.deductible_den_snapshot
      );

      IF v_jvf.vat_deductible_agorot <> v_exp_deduct THEN
        RAISE EXCEPTION 'REG18_MISMATCH: vat_fact % deductible % != expected %',
          v_jvf.id, v_jvf.vat_deductible_agorot, v_exp_deduct
          USING ERRCODE = '23514';
      END IF;
    END LOOP;

    -- REG-15 Strict 5-Bucket VAT/GL Reconciliation (Output + Local Other/Equip + Import 'R' Other/Equip!)
    SELECT
      COALESCE(SUM(vat_deductible_agorot) FILTER (WHERE pcn874_tx_type IN ('S','L','M','Y','I')), 0),
      COALESCE(SUM(vat_deductible_agorot) FILTER (WHERE pcn874_tx_type IN ('T','K','P','H','C') AND input_category = 'OTHER'), 0),
      COALESCE(SUM(vat_deductible_agorot) FILTER (WHERE pcn874_tx_type IN ('T','K','P','H','C') AND input_category = 'EQUIPMENT'), 0),
      COALESCE(SUM(vat_deductible_agorot) FILTER (WHERE pcn874_tx_type = 'R' AND input_category = 'OTHER'), 0),
      COALESCE(SUM(vat_deductible_agorot) FILTER (WHERE pcn874_tx_type = 'R' AND input_category = 'EQUIPMENT'), 0)
      INTO v_jvf_out_sum, v_jvf_in_loc_oth, v_jvf_in_loc_eqp, v_jvf_in_imp_oth, v_jvf_in_imp_eqp
      FROM ledger.journal_vat_facts
     WHERE tenant_id = p_tenant_id AND journal_entry_id = p_je_id;

    SELECT
      COALESCE(SUM(CASE jl.side WHEN 'CREDIT' THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END)
        FILTER (WHERE ga.system_role = 'VAT_OUTPUT'), 0),
      COALESCE(SUM(CASE jl.side WHEN 'DEBIT'  THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END)
        FILTER (WHERE ga.system_role = 'VAT_INPUT_OTHER'), 0),
      COALESCE(SUM(CASE jl.side WHEN 'DEBIT'  THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END)
        FILTER (WHERE ga.system_role = 'VAT_INPUT_EQUIPMENT'), 0),
      COALESCE(SUM(CASE jl.side WHEN 'DEBIT'  THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END)
        FILTER (WHERE ga.system_role = 'VAT_INPUT_IMPORT_OTHER'), 0),
      COALESCE(SUM(CASE jl.side WHEN 'DEBIT'  THEN jl.base_amount_agorot ELSE -jl.base_amount_agorot END)
        FILTER (WHERE ga.system_role = 'VAT_INPUT_IMPORT_EQUIPMENT'), 0)
      INTO v_gl_out_sum, v_gl_in_loc_oth, v_gl_in_loc_eqp, v_gl_in_imp_oth, v_gl_in_imp_eqp
      FROM ledger.journal_lines jl
      JOIN ledger.gl_accounts ga
        ON ga.tenant_id = jl.tenant_id AND ga.id = jl.account_id
     WHERE jl.tenant_id = p_tenant_id AND jl.journal_entry_id = p_je_id;

    IF v_jvf_out_sum    <> v_gl_out_sum
       OR v_jvf_in_loc_oth <> v_gl_in_loc_oth
       OR v_jvf_in_loc_eqp <> v_gl_in_loc_eqp
       OR v_jvf_in_imp_oth <> v_gl_in_imp_oth
       OR v_jvf_in_imp_eqp <> v_gl_in_imp_eqp THEN
      RAISE EXCEPTION 'VAT_GL_RECON_MISMATCH: facts(out=%,loc_oth=%,loc_eqp=%,imp_oth=%,imp_eqp=%) != GL(out=%,loc_oth=%,loc_eqp=%,imp_oth=%,imp_eqp=%)',
        v_jvf_out_sum, v_jvf_in_loc_oth, v_jvf_in_loc_eqp, v_jvf_in_imp_oth, v_jvf_in_imp_eqp,
        v_gl_out_sum, v_gl_in_loc_oth, v_gl_in_loc_eqp, v_gl_in_imp_oth, v_gl_in_imp_eqp
        USING ERRCODE = '23514';
    END IF;
  END IF;

  -- Auto-seal migration window on first live non-import posting
  IF v_tenant.environment = 'LIVE' AND v_tenant.migration_sealed_at IS NULL AND v_je.import_batch_id IS NULL THEN
    UPDATE ledger.tenants
       SET migration_sealed_at = now()
     WHERE id = p_tenant_id AND migration_sealed_at IS NULL;
  END IF;

  -- Rank 53: sequence_counters
  UPDATE ledger.sequence_counters
     SET last_value = last_value + 1
   WHERE tenant_id = p_tenant_id AND scope_key = 'JE'
   RETURNING last_value INTO v_entry_no;

  UPDATE ledger.journal_entries
     SET status                = 'POSTED',
         entry_no              = v_entry_no,
         posted_by             = p_actor_user_id,
         posted_via_api_key_id = p_api_key_id,
         approval_token_id     = p_approval_token_id,
         posted_at             = now()
   WHERE tenant_id = p_tenant_id AND id = p_je_id;

  -- Rank 54: audit_events
  PERFORM ledger.append_audit_event(
    p_tenant_id,
    'JE_POSTED',
    'journal_entries',
    p_je_id,
    p_actor_user_id,
    NULL,
    p_api_key_id,
    jsonb_build_object(
      'entry_no', v_entry_no,
      'entry_mode', v_je.entry_mode,
      'sign_mode', v_je.sign_mode,
      'posting_date', v_je.posting_date,
      'line_count', v_line_cnt
    )
  );

  RETURN v_entry_no;
END;
$$;
ALTER FUNCTION ledger._post_entry_internal(UUID, UUID, UUID, UUID, UUID, BOOLEAN, UUID) OWNER TO il_erp_guard;

-- 5.10 Guarded Views: v_doc_export_c100 (map 331 -> 330 for 1.31), v_form_856_monthly (exclude bank-withheld code 08!) & v_receipts
SET LOCAL ROLE il_erp_owner;

CREATE OR REPLACE FUNCTION ledger.v_form_856_monthly(p_tax_year SMALLINT)
RETURNS TABLE (
  tax_month            SMALLINT,
  recipients_count     BIGINT,
  gross_non_div_agorot BIGINT,
  tax_non_div_agorot   BIGINT,
  vat_reg6a_agorot     BIGINT,
  gross_div_agorot     BIGINT,
  tax_div_agorot       BIGINT
)
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
  SELECT
    m.mon::SMALLINT AS tax_month,
    COUNT(DISTINCT w.supplier_id)::BIGINT AS recipients_count,
    COALESCE(SUM(w.gross_payment_inc_vat_agorot) FILTER (WHERE NOT w.is_dividend), 0)::BIGINT AS gross_non_div_agorot,
    COALESCE(SUM(w.tax_withheld_agorot)          FILTER (WHERE NOT w.is_dividend), 0)::BIGINT AS tax_non_div_agorot,
    COALESCE(SUM(w.vat_reg6a_agorot), 0)::BIGINT AS vat_reg6a_agorot,
    COALESCE(SUM(w.gross_payment_inc_vat_agorot) FILTER (WHERE w.is_dividend),     0)::BIGINT AS gross_div_agorot,
    COALESCE(SUM(w.tax_withheld_agorot)          FILTER (WHERE w.is_dividend),     0)::BIGINT AS tax_div_agorot
  FROM generate_series(1, 12) AS m(mon)
  LEFT JOIN ledger.withholding_tax_ledger w
    ON w.tax_year = p_tax_year
   AND w.tax_month = m.mon
   AND NOT (w.deduction_type_code = '08' AND COALESCE(w.bank_withheld_tax_agorot, 0) <> 0)
  GROUP BY m.mon
  ORDER BY m.mon;
$$;

CREATE OR REPLACE FUNCTION ledger.v_doc_export_c100(p_from DATE, p_to DATE)
RETURNS TABLE (
  tenant_id                     UUID,
  document_id                   UUID,
  header_line_link_id           INTEGER,
  doc_type_131                  CHAR(3),
  doc_no                        VARCHAR(20),
  issue_date_il                 DATE,
  issue_time_il                 CHAR(4),
  counterparty_name             VARCHAR(50),
  street                        VARCHAR(50),
  house_no                      VARCHAR(10),
  city                          VARCHAR(30),
  zip                           VARCHAR(8),
  country                       VARCHAR(30),
  country_code                  CHAR(2),
  phone                         VARCHAR(15),
  counterparty_vat_id           CHAR(9),
  value_date                    DATE,
  fx_total_minor                BIGINT,
  fx_currency_code              CHAR(3),
  fx_minor_units                SMALLINT,
  amount_before_discount_agorot BIGINT,
  doc_discount_agorot           BIGINT,
  amount_after_discount_agorot  BIGINT,
  vat_amount_agorot             BIGINT,
  total_inc_vat_agorot          BIGINT,
  withholding_tax_agorot        BIGINT,
  counterparty_account_key      VARCHAR(15),
  reconciliation_field          VARCHAR(10),
  is_cancelled_1228             BOOLEAN,
  doc_date                      DATE,
  branch_code                   VARCHAR(7),
  operator_username             VARCHAR(9)
)
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
  SELECT
    d.tenant_id,
    d.id AS document_id,
    ROW_NUMBER() OVER (ORDER BY d.doc_date, d.doc_type, d.doc_no, d.id)::INTEGER AS header_line_link_id,
    (CASE WHEN d.doc_type = '332' THEN '300' WHEN d.doc_type = '331' THEN '330' ELSE d.doc_type END)::CHAR(3) AS doc_type_131,
    d.doc_no,
    (d.issue_timestamp AT TIME ZONE 'Asia/Jerusalem')::date AS issue_date_il,
    to_char(d.issue_timestamp AT TIME ZONE 'Asia/Jerusalem', 'HH24MI')::CHAR(4) AS issue_time_il,
    d.snapshot_name AS counterparty_name,
    d.snapshot_street AS street,
    d.snapshot_house_no AS house_no,
    d.snapshot_city AS city,
    d.snapshot_zip AS zip,
    d.snapshot_country AS country,
    d.snapshot_country_code AS country_code,
    d.snapshot_phone AS phone,
    d.snapshot_vat_id AS counterparty_vat_id,
    d.value_date,
    CASE WHEN d.currency_code <> 'ILS' THEN d.fx_total_minor ELSE NULL END AS fx_total_minor,
    CASE WHEN d.currency_code <> 'ILS' THEN d.currency_code  ELSE NULL END AS fx_currency_code,
    cur.minor_units AS fx_minor_units,
    d.amount_before_discount_agorot,
    d.doc_discount_agorot,
    d.amount_after_discount_agorot,
    d.vat_amount_agorot,
    d.total_inc_vat_agorot,
    d.withholding_tax_agorot,
    d.snapshot_account_key AS counterparty_account_key,
    d.legacy_recon_field AS reconciliation_field,
    d.is_cancelled_1228,
    d.doc_date,
    b.branch_code,
    u.username AS operator_username
  FROM ledger.documents d
  LEFT JOIN ledger.currencies cur ON cur.code = d.currency_code
  LEFT JOIN ledger.branches b     ON b.tenant_id = d.tenant_id AND b.id = d.branch_id
  JOIN ledger.users u             ON u.tenant_id = d.tenant_id AND u.id = COALESCE(d.finalized_by, d.created_by)
  WHERE d.status IN ('FINALIZED', 'CANCELLED_BEFORE_ISSUE', 'VOIDED_ORDER')
    AND d.doc_date BETWEEN p_from AND p_to
  ORDER BY d.doc_date, d.doc_type, d.doc_no, d.id;
$$;

-- REG-02: Override v_doc_export_d110 to ALSO map base_doc_type_131 '331' -> '330' (matching v_doc_export_c100!)
CREATE OR REPLACE FUNCTION ledger.v_doc_export_d110(p_from DATE, p_to DATE)
RETURNS TABLE (
  tenant_id                UUID,
  document_id              UUID,
  header_line_link_id      INTEGER,
  doc_type_131             CHAR(3),
  doc_no                   VARCHAR(20),
  line_no                  INTEGER,
  base_doc_type_131        CHAR(3),
  base_doc_no              VARCHAR(20),
  base_doc_branch_code     VARCHAR(7),
  transaction_type         CHAR(1),
  internal_sku             VARCHAR(20),
  description              VARCHAR(30),
  manufacturer_name        VARCHAR(50),
  serial_number            VARCHAR(30),
  trans_uom_desc           VARCHAR(20),
  quantity_scaled4         BIGINT,
  unit_price_ex_vat_micros BIGINT,
  line_discount_agorot     BIGINT,
  line_total_ex_vat_agorot BIGINT,
  vat_rate_bps_snapshot    INTEGER,
  branch_code              VARCHAR(7),
  doc_date                 DATE
)
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, ledger
AS $$
  WITH hdr AS (
    SELECT * FROM ledger.v_doc_export_c100(p_from, p_to)
  )
  SELECT
    dl.tenant_id,
    dl.document_id,
    h.header_line_link_id,
    h.doc_type_131,
    h.doc_no,
    dl.line_no,
    (CASE WHEN sd.doc_type = '332' THEN '300' WHEN sd.doc_type = '331' THEN '330' ELSE sd.doc_type END)::CHAR(3) AS base_doc_type_131,
    sd.doc_no AS base_doc_no,
    sb.branch_code AS base_doc_branch_code,
    dl.transaction_type,
    dl.sku_snapshot AS internal_sku,
    dl.description,
    dl.manufacturer_name,
    dl.serial_number,
    dl.trans_uom_desc,
    dl.quantity_scaled4,
    dl.unit_price_ex_vat_micros,
    dl.line_discount_agorot,
    dl.line_total_ex_vat_agorot,
    dl.vat_rate_bps_snapshot,
    h.branch_code,
    h.doc_date
  FROM hdr h
  JOIN ledger.document_lines dl
    ON dl.tenant_id = h.tenant_id AND dl.document_id = h.document_id
  LEFT JOIN ledger.document_line_links dll
    ON dll.tenant_id = dl.tenant_id AND dll.target_line_id = dl.id AND dll.is_primary_base_doc = true
  LEFT JOIN ledger.documents sd
    ON sd.tenant_id = dll.tenant_id AND sd.id = dll.source_doc_id
  LEFT JOIN ledger.branches sb
    ON sb.tenant_id = sd.tenant_id AND sb.id = sd.branch_id
  ORDER BY h.header_line_link_id, dl.line_no;
$$;

CREATE OR REPLACE VIEW ledger.v_receipts
WITH (security_invoker = true)
AS
SELECT
  d.tenant_id,
  d.id AS receipt_document_id,
  d.doc_type,
  d.doc_no,
  d.status,
  d.doc_date,
  d.customer_id,
  d.snapshot_name AS payer_name,
  d.total_inc_vat_agorot AS receipt_total_agorot,
  d.original_issue_count,
  d.original_issued_at,
  d.recipient_signer_name,
  d.recipient_signed_at,
  dp.payment_line_no,
  dp.payment_method,
  dp.amount_agorot,
  dp.bank_code,
  dp.bank_branch,
  dp.bank_account_norm,
  dp.check_no_norm,
  dp.due_date,
  dp.card_last4,
  dp.installments_count
FROM ledger.documents d
JOIN ledger.document_payments dp
  ON dp.tenant_id = d.tenant_id AND dp.document_id = d.id
WHERE d.doc_type IN ('320', '400', '405');

-- ============================================================================
-- PART 6: HARDENED ROLE GRANTS MATRIX (LEAST PRIVILEGE — ZERO BYPASS / ZERO PUBLIC LEAKS!)
-- ============================================================================

-- REG-01: REVOKE direct UPDATE(last_number) on document_series from ALL runtime roles (no jumps/rewinds!)
REVOKE UPDATE ON ledger.document_series
  FROM il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker;
GRANT UPDATE (is_active, is_default) ON ledger.document_series TO il_erp_tier3_post;

-- REG-03/REG-05: REVOKE direct DELETE & sensitive verification/retention/legal_hold UPDATE on ap_inbox_files from ALL runtime roles!
REVOKE DELETE, UPDATE ON ledger.ap_inbox_files
  FROM il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker;
GRANT UPDATE (original_worm_uri, clean_uri, is_scanned_paper)
  ON ledger.ap_inbox_files TO il_erp_tier3_post;

-- REG-06: REVOKE ALL access on vendor_customers_ledger & vendor_customers_seq_counter from ALL tenant/CPA roles!
REVOKE ALL ON ledger.vendor_customers_ledger, ledger.vendor_customers_seq_counter
  FROM PUBLIC, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker;
GRANT SELECT, INSERT ON ledger.vendor_customers_ledger TO il_erp_vendor_admin, il_erp_guard;
GRANT SELECT, UPDATE ON ledger.vendor_customers_seq_counter TO il_erp_vendor_admin, il_erp_guard;

-- REG-06: REVOKE ALL direct DML on software_release_metadata from ALL tenant roles (update ONLY via update_software_release_edition!)
REVOKE INSERT, UPDATE, DELETE ON ledger.software_release_metadata
  FROM PUBLIC, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker;
GRANT SELECT ON ledger.software_release_metadata TO il_erp_vendor_admin, il_erp_backup_verifier;

-- REG-05: Grant backup verifier role read-only SELECT access to ALL tenant-scoped statutory ledger tables
-- (excluding internal secret/vendor/auth tables), and NO direct INSERT/UPDATE on quarterly_backup_verifications!
DO $$
DECLARE
  v_tbl TEXT;
BEGIN
  FOR v_tbl IN
    SELECT DISTINCT c.table_name
      FROM information_schema.columns c
      JOIN information_schema.tables t
        ON t.table_schema = c.table_schema AND t.table_name = c.table_name
     WHERE c.table_schema = 'ledger'
       AND c.column_name = 'tenant_id'
       AND t.table_type = 'BASE TABLE'
       AND c.table_name NOT IN (
         '_guard_internal_keys', '_session_auth_contexts', 'worm_verifier_hmac_keys',
         'api_keys', 'idempotency_keys', 'vendor_customers_ledger', 'vendor_customers_seq_counter'
       )
  LOOP
    EXECUTE format('GRANT SELECT ON ledger.%I TO il_erp_backup_verifier', v_tbl);
  END LOOP;
END
$$;
GRANT SELECT ON ledger.tenants TO il_erp_backup_verifier;
REVOKE INSERT, UPDATE, DELETE ON ledger.quarterly_backup_verifications FROM il_erp_backup_verifier;

-- Tenant-scoped SELECT grants (excluding vendor-only tables & least-privilege security_audit_log!)
GRANT SELECT ON
  ledger.vat_statutory_thresholds,
  ledger.tenant_permanent_record_counters,
  ledger.business_bank_accounts,
  ledger.annual_tax_return_filings,
  ledger.scanned_document_archives,
  ledger.paper_destruction_authorizations,
  ledger.scanned_archive_fidelity_checks,
  ledger.tenant_residency_and_retention,
  ledger.quarterly_backup_verifications,
  ledger.open_format_transmissions,
  ledger.open_format_transmission_files,
  ledger.shaam_outage_invoice_log,
  ledger.cash_law_tourist_evidences,
  ledger.dlp_alert_policies,
  ledger.psp_card_tokens,
  ledger.v_receipts
TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_guard;

GRANT SELECT ON ledger.open_format_transmissions, ledger.open_format_transmission_files
  TO il_erp_shaam_worker;

-- REG-03/REG-04 Trusted Signature Verifier role: read-only visibility on verification target tables (NEVER arbitrary writes!)
GRANT SELECT ON
  ledger.tenants,
  ledger.documents,
  ledger.ap_inbox_files,
  ledger.scanned_document_archives,
  ledger.scanned_archive_fidelity_checks,
  ledger.tenant_residency_and_retention
TO il_erp_sig_verifier;

-- REG-12: REVOKE direct INSERT on withholding_tax_ledger from ALL runtime roles (writes strictly via _post_document_to_gl / record_withholding_tax_entry as il_erp_guard!)
REVOKE INSERT, UPDATE, DELETE ON ledger.withholding_tax_ledger
  FROM PUBLIC, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker, il_erp_backup_verifier, il_erp_vendor_admin, il_erp_sig_verifier, il_erp_security_officer;
GRANT INSERT ON ledger.withholding_tax_ledger TO il_erp_guard;

-- REG-21 Least-Privilege: security_audit_log & security_audit_head_anchors readable ONLY by Security Officer, CPA Auditor, Backup Verifier & Guard (REVOKED from il_erp_tier3_post!)
REVOKE SELECT ON ledger.security_audit_log, ledger.security_audit_head_anchors
  FROM PUBLIC, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_shaam_worker, il_erp_vendor_admin, il_erp_sig_verifier;
GRANT SELECT ON ledger.security_audit_log, ledger.security_audit_head_anchors
  TO il_erp_security_officer, il_erp_cpa_auditor, il_erp_backup_verifier, il_erp_guard;

GRANT SELECT ON ledger.dlp_alert_outbox, ledger.security_incidents
  TO il_erp_security_officer, il_erp_cpa_auditor, il_erp_tier3_post, il_erp_guard;

GRANT INSERT, UPDATE, DELETE ON
  ledger.tenant_permanent_record_counters,
  ledger.business_bank_accounts,
  ledger.annual_tax_return_filings,
  ledger.scanned_document_archives,
  ledger.paper_destruction_authorizations,
  ledger.scanned_archive_fidelity_checks,
  ledger.tenant_residency_and_retention,
  ledger.quarterly_backup_verifications,
  ledger.open_format_transmissions,
  ledger.open_format_transmission_files,
  ledger.shaam_outage_invoice_log,
  ledger.cash_law_tourist_evidences,
  ledger.dlp_alert_policies,
  ledger.dlp_alert_outbox,
  ledger.security_incidents,
  ledger.security_audit_log,
  ledger.security_audit_head_anchors,
  ledger.psp_card_tokens
TO il_erp_guard;

-- Only truly tenant-managed master/config tables allow direct tier3_post INSERT/UPDATE (residency goes through guarded RPC!)
GRANT INSERT, UPDATE ON
  ledger.business_bank_accounts,
  ledger.psp_card_tokens
TO il_erp_tier3_post;

GRANT UPDATE (
  original_document_id, serves_as_delivery_note, paper_delivery_companion_ref,
  recipient_signer_name, recipient_signed_at, recipient_ack_ref, receipt_signer_exemption_kind,
  credit_reason, credit_return_evidence_ref,
  tax_point_override_reason, intra_union_itemized_appendix_jsonb,
  s47a_tax_invoice_requested, cash_deal_kind, cash_deal_evidence_ref,
  tourist_entry_evidence_ref, wht_section_no, wht_deduction_code
) ON ledger.documents TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- Allow SHAAM worker & tier3_post to run SELECT ... FOR UPDATE SKIP LOCKED on outage queue (direct UPDATE/DELETE strictly blocked by trg_shaam_outage_invoice_log_guard!)
GRANT SELECT, UPDATE ON ledger.shaam_outage_invoice_log TO il_erp_shaam_worker, il_erp_tier3_post;

-- REG-02: require_receipt_400_signer is NOT writable by ordinary tenant admin (il_erp_tier3_post)!
GRANT UPDATE (dealer_vat_status, vat_basis) ON ledger.tenants TO il_erp_tier3_post;

REVOKE TRUNCATE, TRIGGER, REFERENCES ON
  ledger.vat_statutory_thresholds,
  ledger.vendor_customers_seq_counter,
  ledger.vendor_customers_ledger,
  ledger.tenant_permanent_record_counters,
  ledger.business_bank_accounts,
  ledger.annual_tax_return_filings,
  ledger.scanned_document_archives,
  ledger.paper_destruction_authorizations,
  ledger.scanned_archive_fidelity_checks,
  ledger.tenant_residency_and_retention,
  ledger.quarterly_backup_verifications,
  ledger.open_format_transmissions,
  ledger.open_format_transmission_files,
  ledger.shaam_outage_invoice_log,
  ledger.cash_law_tourist_evidences,
  ledger.dlp_alert_policies,
  ledger.dlp_alert_outbox,
  ledger.security_incidents,
  ledger.security_audit_log,
  ledger.security_audit_head_anchors,
  ledger.psp_card_tokens
FROM PUBLIC, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker, il_erp_backup_verifier, il_erp_vendor_admin, il_erp_sig_verifier, il_erp_security_officer;

-- Pure utility functions owned by il_erp_owner: revoke from PUBLIC, grant to runtime roles
REVOKE EXECUTE ON FUNCTION
  ledger.v_doc_export_c100(DATE, DATE),
  ledger.v_doc_export_d110(DATE, DATE),
  ledger.v_doc_export_d120(DATE, DATE),
  ledger.v_form_856_detail(SMALLINT),
  ledger.v_form_856_monthly(SMALLINT),
  ledger.calculate_statutory_retain_until(TEXT, DATE, DATE, SMALLINT),
  ledger.is_valid_il_bank_account(SMALLINT, SMALLINT, TEXT),
  ledger.contains_card_pan(TEXT),
  ledger.tg_doc_child_draft_only()
FROM PUBLIC;

GRANT EXECUTE ON FUNCTION
  ledger.current_tenant_id(),
  ledger.gen_uuid_v7(),
  ledger.is_valid_il_id(TEXT),
  ledger.v_doc_export_c100(DATE, DATE),
  ledger.v_doc_export_d110(DATE, DATE),
  ledger.v_form_856_monthly(SMALLINT),
  ledger.calculate_statutory_retain_until(TEXT, DATE, DATE, SMALLINT),
  ledger.is_valid_il_bank_account(SMALLINT, SMALLINT, TEXT),
  ledger.contains_card_pan(TEXT)
TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker, il_erp_backup_verifier, il_erp_vendor_admin, il_erp_sig_verifier, il_erp_security_officer, il_erp_guard;

RESET ROLE;

-- Backfill effective-dated historical 17% (2015-2024) & 18% (2025+) statutory VAT rules on any pre-existing tenants!
DO $$
DECLARE
  v_t RECORD;
BEGIN
  FOR v_t IN SELECT id FROM ledger.tenants LOOP
    IF NOT EXISTS (SELECT 1 FROM ledger.vat_rules WHERE tenant_id = v_t.id AND rule_code = 'IL_STATUTORY_OUT_STD') THEN
      INSERT INTO ledger.vat_rules (
        tenant_id, rule_code, description, direction, effective_from, effective_to,
        statutory_rate_bps, deductible_num, deductible_den, report_in_pcn874, pcn874_tx_type, default_input_category
      ) VALUES
        (v_t.id, 'IL_STATUTORY_OUT_STD', 'מע"מ עסקאות סטטוטורי היסטורי 17% (2015-2024)', 'OUTPUT', '2015-10-01', '2024-12-31', 1700, 1, 1, true, 'S', NULL),
        (v_t.id, 'IL_STATUTORY_OUT_STD', 'מע"מ עסקאות סטטוטורי 18% (2025+)',              'OUTPUT', '2025-01-01', NULL,         1800, 1, 1, true, 'S', NULL),
        (v_t.id, 'IL_STATUTORY_IN_STD',  'מע"מ תשומות סטטוטורי היסטורי 17% (2015-2024)', 'INPUT',  '2015-10-01', '2024-12-31', 1700, 1, 1, true, 'T', 'OTHER'),
        (v_t.id, 'IL_STATUTORY_IN_STD',  'מע"מ תשומות סטטוטורי 18% (2025+)',              'INPUT',  '2025-01-01', NULL,         1800, 1, 1, true, 'T', 'OTHER');
    END IF;
  END LOOP;
END
$$;

-- Functions owned by il_erp_guard: revoke from PUBLIC as migration superuser, grant strict least-privilege!
REVOKE ALL ON FUNCTION
  ledger._resolve_gl_rule(UUID, CHAR(3), TEXT, VARCHAR(32), TEXT, DATE),
  ledger._post_document_to_gl(UUID, UUID, UUID, UUID, VARCHAR(30), BOOLEAN, UUID),
  ledger._post_entry_internal(UUID, UUID, UUID, UUID, UUID, BOOLEAN, UUID),
  ledger._get_or_create_guard_key(UUID, TEXT),
  ledger._security_audit_hmac_key(UUID)
FROM PUBLIC, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker, il_erp_backup_verifier, il_erp_vendor_admin, il_erp_sig_verifier;

REVOKE EXECUTE ON FUNCTION
  ledger.tg_zero_pan_guard(),
  ledger.tg_checks_endorsement_guard(),
  ledger.tg_security_audit_log_immutable(),
  ledger.tg_security_audit_head_anchors_immutable(),
  ledger.tg_guard_internal_keys_immutable(),
  ledger.tg_vendor_customers_append_only(),
  ledger.tg_tenants_seed_statutory_vat_rules(),
  ledger.tg_shaam_outage_sec40b_guard(),
  ledger.tg_shaam_outage_invoice_log_guard(),
  ledger.tg_retention_delete_block(),
  ledger.tg_document_series_seq_guard(),
  ledger.tg_software_meta_guard(),
  ledger.tg_residency_hosting_statement(),
  ledger.tg_users_national_id_guard(),
  ledger.set_user_verified_national_id(UUID, UUID, VARCHAR(20), UUID),
  ledger.current_verified_session_actor(UUID),
  ledger.tg_quarterly_backup_guard(),
  ledger.tg_scanned_archive_guard(),
  ledger.tg_annual_return_guard(),
  ledger.tg_open_format_tx_guard(),
  ledger.tg_open_format_file_guard(),
  ledger.tg_document_signatures_guard(),
  ledger.tg_document_signatures_sync_orig(),
  ledger.tg_documents_guard(),
  ledger.tg_documents_draft_guard(),
  ledger.tg_wht_ledger_guard(),
  ledger.get_distinct_deployment_vat_count(),
  ledger.is_deployment_strict_self_use(),
  ledger._count_non_developer_tenants(CHAR(9)),
  ledger._get_tenant_retention_years(UUID),
  ledger._get_statutory_export_type(UUID, UUID),
  ledger.claim_or_read_document_original(UUID, UUID, UUID, TEXT, UUID, UUID, BYTEA, TEXT),
  ledger.verify_original_claim_mac(UUID, UUID, UUID, TIMESTAMPTZ, TEXT),
  ledger.check_sequence_integrity(UUID),
  ledger.confirm_document_delivery_signature(UUID, UUID, VARCHAR(80), VARCHAR(120), UUID),
  ledger.check_bank_accounts_completeness(UUID),
  ledger.record_ap_inbox_signature_verification(UUID, UUID, JSONB, UUID),
  ledger.record_annual_return_s131(UUID, SMALLINT, TEXT, VARCHAR(80), UUID, BYTEA, UUID),
  ledger.upsert_tenant_residency_and_retention(UUID, TEXT, TEXT, TEXT, CHAR(2), SMALLINT, SMALLINT, TEXT, TEXT, TEXT, UUID, UUID),
  ledger.register_qualified_ca_spki_pin(CHAR(64), TEXT, TEXT, TEXT, BOOLEAN),
  ledger.create_scanned_document_archive(UUID, UUID, UUID, SMALLINT, TEXT, TEXT, BYTEA, UUID, TEXT, JSONB),
  ledger.record_scanned_document_review(UUID, UUID, UUID, TEXT, JSONB, TEXT, DATE, JSONB),
  ledger.authorize_paper_destruction(UUID, UUID, UUID, UUID, BOOLEAN, BOOLEAN, UUID, UUID),
  ledger.record_quarterly_backup_verification(UUID, SMALLINT, SMALLINT, DATE, TEXT, TEXT, TEXT, BYTEA, BOOLEAN, BYTEA, JSONB, TEXT, TEXT, UUID, TEXT, TEXT),
  ledger.record_on_demand_backup_verification(UUID, UUID, TEXT, TEXT, CHAR(64), BOOLEAN, INTEGER, BIGINT, BOOLEAN, CHAR(64)),
  ledger.set_record_legal_hold(UUID, TEXT, UUID, BOOLEAN, UUID, UUID),
  ledger.resolve_statutory_vat_rule(UUID, TEXT, DATE),
  ledger.update_software_release_edition(UUID, UUID, UUID, TEXT, CHAR(8), CHAR(8), VARCHAR(20), TEXT, DATE, DATE, TEXT, CHAR(9)),
  ledger.record_vendor_customer_entry(VARCHAR(120), VARCHAR(200), CHAR(9), VARCHAR(30), VARCHAR(20), TEXT, BIGINT, TEXT),
  ledger.record_statutory_transmission(UUID, UUID, TEXT, VARCHAR(80), BYTEA, UUID),
  ledger.create_open_format_transmission(UUID, UUID, TEXT, BIGINT, DATE, DATE, BIGINT, TEXT, UUID, UUID),
  ledger.upsert_open_format_transmission_file(UUID, UUID, TEXT, TEXT, TEXT, BIGINT, BIGINT, BYTEA, BYTEA, BIGINT, INTEGER, INTEGER, TEXT, TEXT, TEXT),
  ledger.finalize_open_format_transmission_status(UUID, UUID, TEXT, JSONB),
  ledger.mark_sec40b_outage_log_transmitted(UUID, UUID, TEXT, TEXT, UUID),
  ledger.reissue_reverse_charge_action3(UUID, UUID, TEXT, UUID, UUID, VARCHAR(30), UUID),
  ledger.upsert_shaam_minimum_amount(UUID, TEXT, DATE, DATE, BIGINT, INTEGER, UUID),
  ledger.effective_wht_rate(UUID, UUID, SMALLINT, CHAR(2), DATE),
  ledger.record_withholding_tax_entry(UUID, UUID, DATE, CHAR(2), SMALLINT, BIGINT, BIGINT, BIGINT, BIGINT, SMALLINT, UUID, UUID, BIGINT, BIGINT, BIGINT, UUID, UUID),
  ledger.lock_form102_filing(UUID, TEXT, SMALLINT, SMALLINT, UUID, UUID, TEXT),
  ledger.bind_authenticated_session(UUID, TEXT),
  ledger.log_security_access(UUID, UUID, VARCHAR(80), VARCHAR(120), TEXT, INTEGER, TEXT[], TEXT, INET, BIGINT),
  ledger.record_security_audit_head_anchor(UUID, TEXT, BIGINT, BYTEA),
  ledger.read_security_audit_log(UUID, INTEGER, INTEGER),
  ledger.verify_security_audit_chain(UUID, BYTEA, BIGINT),
  ledger.check_shaam_oauth_expiry_alerts(UUID, TIMESTAMPTZ),
  ledger.check_software_cert_expiry_alerts(DATE),
  ledger.lock_vat_period(UUID, CHAR(6), UUID, BOOLEAN, UUID),
  ledger.finalize_document(UUID, UUID, UUID, UUID, UUID, UUID),
  ledger.record_shaam_outcome(UUID, UUID, TEXT, TEXT, UUID, VARCHAR(30), VARCHAR(10), TEXT, JSONB, UUID)
FROM PUBLIC;

GRANT EXECUTE ON FUNCTION
  ledger.get_distinct_deployment_vat_count(),
  ledger.is_deployment_strict_self_use(),
  ledger._count_non_developer_tenants(CHAR(9)),
  ledger._get_tenant_retention_years(UUID),
  ledger._get_statutory_export_type(UUID, UUID),
  ledger.resolve_statutory_vat_rule(UUID, TEXT, DATE),
  ledger.check_sequence_integrity(UUID),
  ledger.check_bank_accounts_completeness(UUID),
  ledger.verify_security_audit_chain(UUID, BYTEA, BIGINT),
  ledger.effective_wht_rate(UUID, UUID, SMALLINT, CHAR(2), DATE)
TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker, il_erp_backup_verifier, il_erp_vendor_admin, il_erp_sig_verifier, il_erp_security_officer, il_erp_owner, il_erp_guard;

GRANT EXECUTE ON FUNCTION
  ledger.bind_authenticated_session(UUID, TEXT),
  ledger.log_security_access(UUID, UUID, VARCHAR(80), VARCHAR(120), TEXT, INTEGER, TEXT[], TEXT, INET, BIGINT)
TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker, il_erp_sig_verifier, il_erp_security_officer, il_erp_guard;

GRANT EXECUTE ON FUNCTION
  ledger.record_security_audit_head_anchor(UUID, TEXT, BIGINT, BYTEA),
  ledger.read_security_audit_log(UUID, INTEGER, INTEGER)
TO il_erp_security_officer, il_erp_cpa_auditor, il_erp_backup_verifier, il_erp_guard;

GRANT EXECUTE ON FUNCTION
  ledger.finalize_document(UUID, UUID, UUID, UUID, UUID, UUID),
  ledger.claim_or_read_document_original(UUID, UUID, UUID, TEXT, UUID, UUID, BYTEA, TEXT),
  ledger.verify_original_claim_mac(UUID, UUID, UUID, TIMESTAMPTZ, TEXT),
  ledger.confirm_document_delivery_signature(UUID, UUID, VARCHAR(80), VARCHAR(120), UUID)
TO il_erp_tier2_issue, il_erp_tier3_post, il_erp_guard;

GRANT EXECUTE ON FUNCTION
  ledger.verify_original_claim_mac(UUID, UUID, UUID, TIMESTAMPTZ, TEXT)
TO il_erp_cpa_auditor, il_erp_tier1_ro;

GRANT EXECUTE ON FUNCTION
  ledger.record_shaam_outcome(UUID, UUID, TEXT, TEXT, UUID, VARCHAR(30), VARCHAR(10), TEXT, JSONB, UUID),
  ledger.reissue_reverse_charge_action3(UUID, UUID, TEXT, UUID, UUID, VARCHAR(30), UUID),
  ledger.check_shaam_oauth_expiry_alerts(UUID, TIMESTAMPTZ),
  ledger.mark_sec40b_outage_log_transmitted(UUID, UUID, TEXT, TEXT, UUID),
  ledger.create_open_format_transmission(UUID, UUID, TEXT, BIGINT, DATE, DATE, BIGINT, TEXT, UUID, UUID),
  ledger.upsert_open_format_transmission_file(UUID, UUID, TEXT, TEXT, TEXT, BIGINT, BIGINT, BYTEA, BYTEA, BIGINT, INTEGER, INTEGER, TEXT, TEXT, TEXT),
  ledger.upsert_shaam_minimum_amount(UUID, TEXT, DATE, DATE, BIGINT, INTEGER, UUID)
TO il_erp_tier3_post, il_erp_shaam_worker, il_erp_guard;

-- REG-08: finalize_open_format_transmission_status strictly il_erp_shaam_worker / il_erp_guard ONLY (REVOKED from il_erp_tier3_post!)
GRANT EXECUTE ON FUNCTION
  ledger.finalize_open_format_transmission_status(UUID, UUID, TEXT, JSONB)
TO il_erp_shaam_worker, il_erp_guard;

GRANT EXECUTE ON FUNCTION
  ledger.record_annual_return_s131(UUID, SMALLINT, TEXT, VARCHAR(80), UUID, BYTEA, UUID),
  ledger.upsert_tenant_residency_and_retention(UUID, TEXT, TEXT, TEXT, CHAR(2), SMALLINT, SMALLINT, TEXT, TEXT, TEXT, UUID, UUID),
  ledger.authorize_paper_destruction(UUID, UUID, UUID, UUID, BOOLEAN, BOOLEAN, UUID, UUID),
  ledger.set_record_legal_hold(UUID, TEXT, UUID, BOOLEAN, UUID, UUID),
  ledger.record_statutory_transmission(UUID, UUID, TEXT, VARCHAR(80), BYTEA, UUID),
  ledger.check_software_cert_expiry_alerts(DATE),
  ledger.lock_vat_period(UUID, CHAR(6), UUID, BOOLEAN, UUID),
  ledger.lock_form102_filing(UUID, TEXT, SMALLINT, SMALLINT, UUID, UUID, TEXT),
  ledger.record_withholding_tax_entry(UUID, UUID, DATE, CHAR(2), SMALLINT, BIGINT, BIGINT, BIGINT, BIGINT, SMALLINT, UUID, UUID, BIGINT, BIGINT, BIGINT, UUID, UUID)
TO il_erp_tier3_post, il_erp_guard;

-- REG-03 / REG-04 Trusted Signature & WORM Verifier RPCs: STRICTLY il_erp_sig_verifier & il_erp_guard ONLY (REVOKED from il_erp_tier3_post!)
REVOKE EXECUTE ON FUNCTION
  ledger.record_ap_inbox_signature_verification(UUID, UUID, JSONB, UUID),
  ledger.create_scanned_document_archive(UUID, UUID, UUID, SMALLINT, TEXT, TEXT, BYTEA, UUID, TEXT, JSONB),
  ledger.record_scanned_document_review(UUID, UUID, UUID, TEXT, JSONB, TEXT, DATE, JSONB),
  ledger.record_scanned_archive_migration_check(UUID, UUID, TEXT, TEXT, TEXT, TEXT, BYTEA, VARCHAR(120), UUID, JSONB),
  ledger.tg_scanned_archive_fidelity_guard(),
  ledger.set_worm_verifier_hmac_key(BYTEA),
  ledger.tg_paper_destruction_append_only(),
  ledger.normalize_customs_decl(TEXT),
  ledger.il_customs_decl_ok(TEXT)
FROM PUBLIC, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker, il_erp_backup_verifier, il_erp_vendor_admin;

GRANT EXECUTE ON FUNCTION
  ledger.normalize_customs_decl(TEXT),
  ledger.il_customs_decl_ok(TEXT)
TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker, il_erp_backup_verifier, il_erp_vendor_admin, il_erp_sig_verifier, il_erp_security_officer, il_erp_owner, il_erp_guard;

GRANT EXECUTE ON FUNCTION
  ledger.record_ap_inbox_signature_verification(UUID, UUID, JSONB, UUID),
  ledger.create_scanned_document_archive(UUID, UUID, UUID, SMALLINT, TEXT, TEXT, BYTEA, UUID, TEXT, JSONB),
  ledger.record_scanned_document_review(UUID, UUID, UUID, TEXT, JSONB, TEXT, DATE, JSONB),
  ledger.record_scanned_archive_migration_check(UUID, UUID, TEXT, TEXT, TEXT, TEXT, BYTEA, VARCHAR(120), UUID, JSONB)
TO il_erp_sig_verifier, il_erp_guard;

-- REG-05 Backup Verification RPCs: il_erp_backup_verifier / il_erp_guard (+ on-demand trigger for tier3_post)
GRANT EXECUTE ON FUNCTION
  ledger.record_quarterly_backup_verification(UUID, SMALLINT, SMALLINT, DATE, TEXT, TEXT, TEXT, BYTEA, BOOLEAN, BYTEA, JSONB, TEXT, TEXT, UUID, TEXT, TEXT)
TO il_erp_backup_verifier, il_erp_guard;

GRANT EXECUTE ON FUNCTION
  ledger.record_on_demand_backup_verification(UUID, UUID, TEXT, TEXT, CHAR(64), BOOLEAN, INTEGER, BIGINT, BOOLEAN, CHAR(64))
TO il_erp_backup_verifier, il_erp_tier3_post, il_erp_guard;

-- REG-06 / REG-04 / REG-09 Vendor & Security Control-Plane RPCs: STRICTLY il_erp_vendor_admin / il_erp_guard (and security_officer for verified national_id)!
ALTER TABLE ledger.worm_verifier_hmac_keys OWNER TO il_erp_guard;
REVOKE ALL ON ledger.worm_verifier_hmac_keys FROM PUBLIC, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker, il_erp_backup_verifier, il_erp_vendor_admin, il_erp_sig_verifier, il_erp_security_officer;

GRANT EXECUTE ON FUNCTION
  ledger.current_verified_session_actor(UUID)
TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor, il_erp_shaam_worker, il_erp_backup_verifier, il_erp_vendor_admin, il_erp_sig_verifier, il_erp_security_officer, il_erp_owner, il_erp_guard;

GRANT EXECUTE ON FUNCTION
  ledger.set_user_verified_national_id(UUID, UUID, VARCHAR(20), UUID)
TO il_erp_vendor_admin, il_erp_security_officer, il_erp_guard;

GRANT EXECUTE ON FUNCTION
  ledger.update_software_release_edition(UUID, UUID, UUID, TEXT, CHAR(8), CHAR(8), VARCHAR(20), TEXT, DATE, DATE, TEXT, CHAR(9)),
  ledger.record_vendor_customer_entry(VARCHAR(120), VARCHAR(200), CHAR(9), VARCHAR(30), VARCHAR(20), TEXT, BIGINT, TEXT),
  ledger.register_qualified_ca_spki_pin(CHAR(64), TEXT, TEXT, TEXT, BOOLEAN),
  ledger.set_worm_verifier_hmac_key(BYTEA),
  ledger.upsert_shaam_minimum_amount(UUID, TEXT, DATE, DATE, BIGINT, INTEGER, UUID)
TO il_erp_vendor_admin, il_erp_guard;
