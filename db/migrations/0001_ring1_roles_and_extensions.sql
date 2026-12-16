-- ============================================================================
-- il-erp-kernel | Ring 1: Ledger Core
-- Migration 0001: Extensions, Schema, Roles, and Pure Deterministic Functions
-- Target: PostgreSQL 16+ (Zero floats for money, strict role separation)
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS btree_gist;

-- ----------------------------------------------------------------------------
-- 1. Role Separation (ADJ-01, ADJ-02, ADJ-05)
--    Application roles NEVER own tables and NEVER hold BYPASSRLS or SUPERUSER.
-- ----------------------------------------------------------------------------
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'il_erp_owner') THEN
    CREATE ROLE il_erp_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'il_erp_guard') THEN
    CREATE ROLE il_erp_guard NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT BYPASSRLS;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'il_erp_tier1_ro') THEN
    CREATE ROLE il_erp_tier1_ro NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'il_erp_tier2_draft') THEN
    CREATE ROLE il_erp_tier2_draft NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'il_erp_tier3_post') THEN
    CREATE ROLE il_erp_tier3_post NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'il_erp_cpa_auditor') THEN
    CREATE ROLE il_erp_cpa_auditor NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;

  -- Non-superuser login role for Gateway/tests (NOINHERIT: must explicitly SET LOCAL ROLE)
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'il_erp_gateway') THEN
    CREATE ROLE il_erp_gateway LOGIN PASSWORD 'il_erp_gateway_dev'
      NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  END IF;
END
$$;

-- Gateway may assume only runtime execution tiers, NEVER il_erp_owner or il_erp_guard
GRANT il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier3_post, il_erp_cpa_auditor TO il_erp_gateway;

-- ----------------------------------------------------------------------------
-- 2. Schema `ledger` owned by `il_erp_owner`
-- ----------------------------------------------------------------------------
CREATE SCHEMA IF NOT EXISTS ledger AUTHORIZATION il_erp_owner;
ALTER SCHEMA ledger OWNER TO il_erp_owner;

REVOKE ALL ON SCHEMA ledger FROM PUBLIC;
GRANT USAGE ON SCHEMA ledger TO
  il_erp_guard,
  il_erp_tier1_ro,
  il_erp_tier2_draft,
  il_erp_tier3_post,
  il_erp_cpa_auditor;

-- ----------------------------------------------------------------------------
-- 3. Pure Deterministic Utility & Validation Functions
-- ----------------------------------------------------------------------------

-- 3.1 Current Tenant Context (safe with PgBouncer transaction pooling; empty -> NULL)
CREATE OR REPLACE FUNCTION ledger.current_tenant_id()
RETURNS UUID
LANGUAGE sql
STABLE
SET search_path = pg_catalog, ledger
AS $$
  SELECT NULLIF(current_setting('app.tenant_id', true), '')::uuid;
$$;
ALTER FUNCTION ledger.current_tenant_id() OWNER TO il_erp_owner;

-- 3.2 RFC 9562 UUIDv7 Generator (time-ordered primary keys)
CREATE OR REPLACE FUNCTION ledger.gen_uuid_v7()
RETURNS UUID
LANGUAGE plpgsql
VOLATILE
SET search_path = pg_catalog, public, ledger
AS $$
DECLARE
  v_unix_ms BIGINT;
  v_bytes   BYTEA;
BEGIN
  v_unix_ms := FLOOR(EXTRACT(EPOCH FROM clock_timestamp()) * 1000)::BIGINT;
  v_bytes   := gen_random_bytes(16);

  -- 48-bit big-endian Unix timestamp in milliseconds
  v_bytes := set_byte(v_bytes, 0, ((v_unix_ms >> 40) & 255)::INT);
  v_bytes := set_byte(v_bytes, 1, ((v_unix_ms >> 32) & 255)::INT);
  v_bytes := set_byte(v_bytes, 2, ((v_unix_ms >> 24) & 255)::INT);
  v_bytes := set_byte(v_bytes, 3, ((v_unix_ms >> 16) & 255)::INT);
  v_bytes := set_byte(v_bytes, 4, ((v_unix_ms >>  8) & 255)::INT);
  v_bytes := set_byte(v_bytes, 5, ( v_unix_ms        & 255)::INT);

  -- Version 7 (0111xxxx)
  v_bytes := set_byte(v_bytes, 6, (get_byte(v_bytes, 6) & 15) | 112);
  -- Variant RFC 4122/9562 (10xxxxxx)
  v_bytes := set_byte(v_bytes, 8, (get_byte(v_bytes, 8) & 63) | 128);

  RETURN encode(v_bytes, 'hex')::UUID;
END;
$$;
ALTER FUNCTION ledger.gen_uuid_v7() OWNER TO il_erp_owner;

-- 3.3 Israeli 9-digit Tax / Company / ID Check-Digit Validator (Modulo 10 Luhn-like)
CREATE OR REPLACE FUNCTION ledger.is_valid_il_id(p_id TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql
IMMUTABLE
STRICT
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_i     INT;
  v_digit INT;
  v_prod  INT;
  v_sum   INT := 0;
BEGIN
  IF p_id !~ '^[0-9]{9}$' THEN
    RETURN FALSE;
  END IF;

  IF p_id = '000000000' THEN
    RETURN FALSE;
  END IF;

  FOR v_i IN 1..9 LOOP
    v_digit := substr(p_id, v_i, 1)::INT;
    v_prod  := v_digit * (CASE WHEN (v_i % 2) = 1 THEN 1 ELSE 2 END);
    IF v_prod > 9 THEN
      v_prod := v_prod - 9;
    END IF;
    v_sum := v_sum + v_prod;
  END LOOP;

  RETURN (v_sum % 10) = 0;
END;
$$;
ALTER FUNCTION ledger.is_valid_il_id(TEXT) OWNER TO il_erp_owner;

-- 3.4 Exact Symmetric HALF_UP Integer Division (Zero IEEE-754 floats)
CREATE OR REPLACE FUNCTION ledger.round_half_up_div(p_num NUMERIC, p_den NUMERIC)
RETURNS BIGINT
LANGUAGE plpgsql
IMMUTABLE
STRICT
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_sign INT;
  v_abs  NUMERIC;
BEGIN
  IF p_den <= 0 THEN
    RAISE EXCEPTION 'Denominator must be strictly positive, got %', p_den
      USING ERRCODE = '22012';
  END IF;

  IF p_num = 0 THEN
    RETURN 0;
  END IF;

  v_sign := CASE WHEN p_num < 0 THEN -1 ELSE 1 END;
  v_abs  := abs(p_num);

  RETURN (v_sign * div(2 * v_abs + p_den, 2 * p_den))::BIGINT;
END;
$$;
ALTER FUNCTION ledger.round_half_up_div(NUMERIC, NUMERIC) OWNER TO il_erp_owner;

-- 3.5 Israeli VAT Regulation 18 Rational Deductible Calculation (ADJ-03)
--     Formula: SIGN(v) * ((2 * ABS(v) * num + den) / (2 * den))
CREATE OR REPLACE FUNCTION ledger.calc_reg18_deductible_vat(
  p_vat_total_agorot BIGINT,
  p_deductible_num   SMALLINT,
  p_deductible_den   SMALLINT
)
RETURNS BIGINT
LANGUAGE plpgsql
IMMUTABLE
STRICT
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  IF p_deductible_den <= 0 OR p_deductible_num < 0 OR p_deductible_num > p_deductible_den THEN
    RAISE EXCEPTION 'Invalid Regulation 18 rational fraction: %/%', p_deductible_num, p_deductible_den
      USING ERRCODE = '22023';
  END IF;

  RETURN ledger.round_half_up_div(
    p_vat_total_agorot::NUMERIC * p_deductible_num::NUMERIC,
    p_deductible_den::NUMERIC
  );
END;
$$;
ALTER FUNCTION ledger.calc_reg18_deductible_vat(BIGINT, SMALLINT, SMALLINT) OWNER TO il_erp_owner;

-- 3.6 FX to Base Currency Exact Conversion (ADJ-14, JPY minor_units=0 / rate_unit=100 safe)
--     Formula: ROUND_HALF_UP(fx_amount_minor * rate_micros * 10^(to_minor - from_minor) / (rate_unit * 10^6))
CREATE OR REPLACE FUNCTION ledger.convert_fx_to_base(
  p_fx_amount_minor  BIGINT,
  p_rate_micros      BIGINT,
  p_rate_unit        INTEGER,
  p_from_minor_units SMALLINT,
  p_to_minor_units   SMALLINT
)
RETURNS BIGINT
LANGUAGE plpgsql
IMMUTABLE
STRICT
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_exp  INT;
  v_num  NUMERIC;
  v_den  NUMERIC;
BEGIN
  IF p_rate_micros <= 0 THEN
    RAISE EXCEPTION 'FX rate_micros must be > 0, got %', p_rate_micros
      USING ERRCODE = '22023';
  END IF;

  IF p_rate_unit NOT IN (1, 100, 1000) THEN
    RAISE EXCEPTION 'FX rate_unit must be in (1, 100, 1000), got %', p_rate_unit
      USING ERRCODE = '22023';
  END IF;

  IF p_from_minor_units < 0 OR p_from_minor_units > 4 OR p_to_minor_units < 0 OR p_to_minor_units > 4 THEN
    RAISE EXCEPTION 'minor_units must be in 0..4'
      USING ERRCODE = '22023';
  END IF;

  v_exp := p_to_minor_units - p_from_minor_units;
  IF v_exp >= 0 THEN
    v_num := p_fx_amount_minor::NUMERIC * p_rate_micros::NUMERIC * (10::NUMERIC ^ v_exp);
    v_den := p_rate_unit::NUMERIC * 1000000::NUMERIC;
  ELSE
    v_num := p_fx_amount_minor::NUMERIC * p_rate_micros::NUMERIC;
    v_den := p_rate_unit::NUMERIC * 1000000::NUMERIC * (10::NUMERIC ^ (-v_exp));
  END IF;

  RETURN ledger.round_half_up_div(v_num, v_den);
END;
$$;
ALTER FUNCTION ledger.convert_fx_to_base(BIGINT, BIGINT, INTEGER, SMALLINT, SMALLINT) OWNER TO il_erp_owner;

-- Grant execute on pure helper functions to all runtime roles
GRANT EXECUTE ON FUNCTION
  ledger.current_tenant_id(),
  ledger.gen_uuid_v7(),
  ledger.is_valid_il_id(TEXT),
  ledger.round_half_up_div(NUMERIC, NUMERIC),
  ledger.calc_reg18_deductible_vat(BIGINT, SMALLINT, SMALLINT),
  ledger.convert_fx_to_base(BIGINT, BIGINT, INTEGER, SMALLINT, SMALLINT)
TO il_erp_guard, il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier3_post, il_erp_cpa_auditor;
