-- ============================================================================
-- il-erp-kernel | Legacy ERP -> kernel cut-over staging tables
-- Migration 0140: tenant-scoped staging + idempotency tables (new objects only)
--   mig_import_runs   one row per importer run (dry run or commit) + its report
--   mig_staged_rows   every source row of a run, as read, with its verdict
--   mig_key_map       Legacy ERP natural key -> kernel id (the idempotency spine:
--                     a mapped key is never loaded twice)
-- Every table: tenant_id NOT NULL, UNIQUE (tenant_id, id) where it has an id,
-- composite tenant FKs ON DELETE RESTRICT. RLS / TRUNCATE block / grants: 0141.
-- The importer writes these as il_erp_tier3_post under the tenant context; it
-- loads the kernel itself only through the existing kernel insert paths and RPCs.
-- ============================================================================

SET LOCAL ROLE il_erp_owner;

-- ----------------------------------------------------------------------------
-- mig_import_runs
-- ----------------------------------------------------------------------------
CREATE TABLE ledger.mig_import_runs (
  id              UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id       UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  source_system   TEXT        NOT NULL DEFAULT 'LEGACY_ERP' CHECK (length(source_system) BETWEEN 1 AND 40),
  source_label    TEXT        NOT NULL CHECK (length(source_label) BETWEEN 1 AND 200),
  source_sha256   BYTEA       NOT NULL CHECK (octet_length(source_sha256) = 32),
  cutover_date    DATE        NOT NULL,
  mode            TEXT        NOT NULL CHECK (mode IN ('DRY_RUN','COMMIT')),
  status          TEXT        NOT NULL DEFAULT 'STAGED'
                              CHECK (status IN ('STAGED','VALIDATED','REJECTED','COMMITTED','FAILED')),
  error_count     INTEGER     NOT NULL DEFAULT 0 CHECK (error_count >= 0),
  warning_count   INTEGER     NOT NULL DEFAULT 0 CHECK (warning_count >= 0),
  report          JSONB,
  failure_message TEXT,
  actor_user_id   UUID        NOT NULL,
  started_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  finished_at     TIMESTAMPTZ,
  CHECK (status <> 'COMMITTED' OR (mode = 'COMMIT' AND error_count = 0)),
  CHECK (status NOT IN ('REJECTED','COMMITTED','FAILED') OR finished_at IS NOT NULL),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, actor_user_id) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);

CREATE INDEX idx_mig_runs_tenant_started ON ledger.mig_import_runs (tenant_id, started_at DESC);

-- ----------------------------------------------------------------------------
-- mig_staged_rows
-- ----------------------------------------------------------------------------
CREATE TABLE ledger.mig_staged_rows (
  id           UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id    UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  run_id       UUID        NOT NULL,
  entity       TEXT        NOT NULL CHECK (entity IN (
    'ACCOUNTS','TRIAL_BALANCE','OPEN_ITEMS','CUSTOMERS','SUPPLIERS','WAREHOUSES','ITEMS','ITEM_BALANCES'
  )),
  source_file  TEXT        NOT NULL,
  row_no       INTEGER     NOT NULL CHECK (row_no >= 1),
  natural_key  TEXT,
  payload      JSONB       NOT NULL,
  verdict      TEXT        NOT NULL CHECK (verdict IN ('OK','WARNING','ERROR')),
  issues       JSONB       NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(issues) = 'array'),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, run_id, entity, row_no),
  FOREIGN KEY (tenant_id, run_id) REFERENCES ledger.mig_import_runs(tenant_id, id) ON DELETE RESTRICT
);

CREATE INDEX idx_mig_rows_run_verdict ON ledger.mig_staged_rows (tenant_id, run_id, verdict);

-- ----------------------------------------------------------------------------
-- mig_key_map — Legacy ERP natural key -> kernel id (append-only for tier 3)
-- ----------------------------------------------------------------------------
CREATE TABLE ledger.mig_key_map (
  tenant_id    UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  entity       TEXT        NOT NULL CHECK (entity IN (
    'GL_ACCOUNT','CUSTOMER','SUPPLIER','WAREHOUSE','ITEM','IMPORT_BATCH','OPENING_JE','OPENING_STOCK_DOC'
  )),
  natural_key  TEXT        NOT NULL CHECK (length(natural_key) BETWEEN 1 AND 200),
  kernel_id    UUID        NOT NULL,
  adopted      BOOLEAN     NOT NULL DEFAULT false,
  first_run_id UUID        NOT NULL,
  mapped_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, entity, natural_key),
  UNIQUE (tenant_id, entity, kernel_id),
  FOREIGN KEY (tenant_id, first_run_id) REFERENCES ledger.mig_import_runs(tenant_id, id) ON DELETE RESTRICT
);

COMMENT ON TABLE ledger.mig_import_runs IS 'Legacy ERP cut-over importer: one row per run (dry run or commit) with its report.';
COMMENT ON TABLE ledger.mig_staged_rows IS 'Legacy ERP cut-over importer: every staged source row with its verdict and reasons.';
COMMENT ON TABLE ledger.mig_key_map IS 'Legacy ERP cut-over importer: natural key -> kernel id; a mapped key is never loaded again (idempotent re-runs).';

RESET ROLE;
