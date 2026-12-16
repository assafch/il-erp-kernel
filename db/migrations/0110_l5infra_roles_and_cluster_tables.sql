-- ============================================================================
-- il-erp-kernel | Layer 5 infrastructure lane (L5-ADJ-12/16/17)
-- Migration 0110: isolated helper roles + global / cluster tables
--   #1 kernel_vendor_identity     (global, single row; il_erp_vendor_admin)
--   #4 backup_verification_runs   (cluster; il_erp_backup_verifier; sealed
--                                  against UPDATE/DELETE once VERIFIED/FAILED)
-- Strictly additive: no existing table, function or grant is changed.
-- RLS / triggers: 0112. Functions: 0113. Grants: 0114.
-- ============================================================================

-- ----------------------------------------------------------------------------
-- 1. Roles (cluster-global => idempotent; the cluster is shared by worktrees).
--    il_erp_backup_verifier / il_erp_vendor_admin already exist since 0011; the
--    block re-asserts their attributes without touching their older grants.
-- ----------------------------------------------------------------------------
DO $$
BEGIN
  BEGIN
    CREATE ROLE il_erp_webhook_worker NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  EXCEPTION WHEN duplicate_object THEN
    NULL;
  END;
  BEGIN
    CREATE ROLE il_erp_backup_verifier NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  EXCEPTION WHEN duplicate_object THEN
    NULL;
  END;
  BEGIN
    CREATE ROLE il_erp_vendor_admin NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  EXCEPTION WHEN duplicate_object THEN
    NULL;
  END;
END
$$;

ALTER ROLE il_erp_webhook_worker  NOINHERIT NOBYPASSRLS;
ALTER ROLE il_erp_backup_verifier NOINHERIT NOBYPASSRLS;
ALTER ROLE il_erp_vendor_admin    NOINHERIT NOBYPASSRLS;

-- Same pattern as 0011: the NOINHERIT gateway may SET ROLE into the worker
-- (membership alone grants nothing because il_erp_gateway is NOINHERIT).
GRANT il_erp_webhook_worker TO il_erp_gateway;
GRANT USAGE ON SCHEMA ledger TO il_erp_webhook_worker;

SET LOCAL ROLE il_erp_owner;

-- ----------------------------------------------------------------------------
-- #1 kernel_vendor_identity — software house identity (A000 fields 1007/1010)
-- ----------------------------------------------------------------------------
CREATE TABLE ledger.kernel_vendor_identity (
  id                        BOOLEAN      PRIMARY KEY DEFAULT true CHECK (id),
  software_name             VARCHAR(50)  NOT NULL CHECK (btrim(software_name) <> ''),
  software_name_131         VARCHAR(20)  NOT NULL CHECK (btrim(software_name_131) <> ''),
  vendor_vat_id             CHAR(9)      NOT NULL CHECK (ledger.is_valid_il_id(vendor_vat_id)),
  vendor_name               VARCHAR(50)  NOT NULL CHECK (btrim(vendor_name) <> ''),
  vendor_name_131           VARCHAR(20)  NOT NULL CHECK (btrim(vendor_name_131) <> ''),
  ita_cert_pdf_storage_uri  TEXT,
  updated_at                TIMESTAMPTZ  NOT NULL DEFAULT now()
);

-- ----------------------------------------------------------------------------
-- #4 backup_verification_runs — §25 quarterly backups & restore drills
-- ----------------------------------------------------------------------------
CREATE TABLE ledger.backup_verification_runs (
  id                               UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  cluster_id                       VARCHAR(40)  NOT NULL CHECK (btrim(cluster_id) <> ''),
  backup_kind                      TEXT         NOT NULL CHECK (backup_kind IN
                                     ('ON_DEMAND','QUARTERLY_PRIMARY_SECONDARY','QUARTERLY_PHYSICAL_ANCHOR','RESTORE_DRILL')),
  quarter_code                     CHAR(7)      CHECK (quarter_code IS NULL OR quarter_code ~ '^[0-9]{4}-Q[1-4]$'),
  is_within_first_week_of_quarter  BOOLEAN,
  primary_region                   VARCHAR(30)  NOT NULL,
  secondary_region                 VARCHAR(30)  NOT NULL,
  physical_anchor_location_ref     VARCHAR(100),
  artifact_sha256                  BYTEA        CHECK (artifact_sha256 IS NULL OR octet_length(artifact_sha256) = 32),
  worm_manifest_sha256             BYTEA        CHECK (worm_manifest_sha256 IS NULL OR octet_length(worm_manifest_sha256) = 32),
  backup_storage_uri               TEXT,
  restore_verified                 BOOLEAN      NOT NULL DEFAULT false,
  cloud_location_attestation_ref   VARCHAR(100),
  status                           TEXT         NOT NULL CHECK (status IN ('RUNNING','VERIFIED','FAILED')),
  verifier_service_id              VARCHAR(60)  NOT NULL CHECK (btrim(verifier_service_id) <> ''),
  triggered_by_user_id             UUID,
  started_at                       TIMESTAMPTZ  NOT NULL DEFAULT now(),
  completed_at                     TIMESTAMPTZ,
  -- §25(ו)(2): both sites inside Israel and physically distinct
  CONSTRAINT ck_bvr_israel_two_sites CHECK (
        primary_region   IN ('il-central-1','me-west1','israelcentral')
    AND secondary_region IN ('il-central-1','me-west1','israelcentral')
    AND primary_region <> secondary_region),
  CONSTRAINT ck_bvr_verified_evidence CHECK (status <> 'VERIFIED'
    OR (artifact_sha256 IS NOT NULL AND worm_manifest_sha256 IS NOT NULL AND completed_at IS NOT NULL)),
  CONSTRAINT ck_bvr_quarterly_code CHECK (backup_kind NOT IN ('QUARTERLY_PRIMARY_SECONDARY','QUARTERLY_PHYSICAL_ANCHOR')
    OR quarter_code IS NOT NULL),
  CONSTRAINT ck_bvr_anchor_ref CHECK (backup_kind <> 'QUARTERLY_PHYSICAL_ANCHOR' OR physical_anchor_location_ref IS NOT NULL),
  CONSTRAINT ck_bvr_drill_restored CHECK (backup_kind <> 'RESTORE_DRILL' OR status <> 'VERIFIED' OR restore_verified = true),
  CONSTRAINT ck_bvr_completed_order CHECK (completed_at IS NULL OR completed_at >= started_at),
  CONSTRAINT ck_bvr_terminal_completed CHECK ((status = 'RUNNING') = (completed_at IS NULL))
);
CREATE UNIQUE INDEX uq_bvr_quarter ON ledger.backup_verification_runs (cluster_id, backup_kind, quarter_code)
  WHERE quarter_code IS NOT NULL AND status = 'VERIFIED';

RESET ROLE;
