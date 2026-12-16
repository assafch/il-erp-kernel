-- ============================================================================
-- 1046 — WP-18: CRM Pack (Pack #5 Non-Statutory Tables & Gateway Functions)
--
-- Extends the non-statutory `crm` schema (created in 1032_wp03_crm_quotes.sql)
-- with zero Core->Pack FKs or triggers from `ledger` to `crm`:
--   * crm.crm_customer_profiles (1:1 non-statutory extension of ledger.customers)
--   * crm.crm_contacts          (normalized customer contacts)
--   * crm.crm_activities        (sales & collection interaction log)
--   * crm.collection_cases      (collection cases with CS-000001 series)
--   * crm.crm_tasks             (follow-up & collection tasks)
--   * crm.collection_promises   (promise-to-pay records in integer BIGINT agorot)
--
-- Security & Compliance Invariants:
--   * Every tenant table enforces ENABLE + FORCE ROW LEVEL SECURITY with
--     policy `p_tenant_iso` (`tenant_id = ledger.current_tenant_id()`).
--   * Every gateway function is SECURITY DEFINER owned by `il_erp_guard`,
--     `REVOKE ALL FROM PUBLIC`, pinned `search_path`, enforcing `ledger.l6_guard`
--     + tenant isolation + C-25(b) human actor (`c.actor_user_id`).
--   * Integer BIGINT agorot ONLY for all monetary amounts (zero floats).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger, crm;

-- ----------------------------------------------------------------------------
-- 1. Tables in `crm` schema
-- ----------------------------------------------------------------------------

-- 1a. Customer CRM profiles (1:1 non-statutory extension of ledger.customers)
CREATE TABLE crm.crm_customer_profiles (
  id                       UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  customer_id              UUID        NOT NULL,
  primary_territory_id     UUID        NOT NULL,
  account_owner_user_id    UUID,
  collection_owner_user_id UUID,
  customer_tier            TEXT        NOT NULL DEFAULT 'B'
                           CHECK (customer_tier IN ('VIP', 'A', 'B', 'C')),
  preferred_channel        TEXT        NOT NULL DEFAULT 'WHATSAPP'
                           CHECK (preferred_channel IN ('WHATSAPP', 'EMAIL', 'PHONE', 'SMS')),
  visit_cadence_days       SMALLINT    CHECK (visit_cadence_days IS NULL OR visit_cadence_days BETWEEN 1 AND 365),
  tags                     TEXT[]      NOT NULL DEFAULT '{}'
                           CHECK (cardinality(tags) <= 20 AND octet_length(array_to_string(tags, ',')) <= 1024),
  last_contacted_at        TIMESTAMPTZ,
  last_visited_at          TIMESTAMPTZ,
  revision                 BIGINT      NOT NULL DEFAULT 0,
  created_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, customer_id),
  FOREIGN KEY (tenant_id, customer_id)
    REFERENCES ledger.customers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, primary_territory_id)
    REFERENCES crm.sales_territories(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, account_owner_user_id)
    REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, collection_owner_user_id)
    REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);

CREATE INDEX idx_crm_customer_profiles_territory
  ON crm.crm_customer_profiles (tenant_id, primary_territory_id);

-- 1b. Customer contacts
CREATE TABLE crm.crm_contacts (
  id                   UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id            UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  customer_id          UUID        NOT NULL,
  territory_id         UUID        NOT NULL,
  contact_role         TEXT        NOT NULL DEFAULT 'OTHER'
                       CHECK (contact_role IN ('OWNER', 'ACCOUNTING', 'PURCHASING', 'WAREHOUSE', 'OPERATIONS', 'OTHER')),
  full_name            VARCHAR(80) NOT NULL CHECK (length(btrim(full_name)) >= 1),
  phone_e164           VARCHAR(20) CHECK (phone_e164 IS NULL OR phone_e164 ~ '^\+[1-9][0-9]{6,14}$'),
  whatsapp_e164        VARCHAR(20) CHECK (whatsapp_e164 IS NULL OR whatsapp_e164 ~ '^\+[1-9][0-9]{6,14}$'),
  email_norm           TEXT        CHECK (
                         email_norm IS NULL OR
                         (email_norm = lower(btrim(email_norm)) AND email_norm ~ '^[^@\s]+@[^@\s]+\.[^@\s]+$')
                       ),
  is_primary           BOOLEAN     NOT NULL DEFAULT false,
  is_billing_recipient BOOLEAN     NOT NULL DEFAULT false,
  is_active            BOOLEAN     NOT NULL DEFAULT true,
  revision             BIGINT      NOT NULL DEFAULT 0,
  created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, customer_id)
    REFERENCES ledger.customers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, territory_id)
    REFERENCES crm.sales_territories(tenant_id, id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX uq_crm_contacts_primary_customer
  ON crm.crm_contacts (tenant_id, customer_id)
  WHERE is_primary AND is_active;

CREATE INDEX idx_crm_contacts_customer
  ON crm.crm_contacts (tenant_id, customer_id, is_active);

-- 1c. CRM activities (calls, emails, WhatsApp, meetings, visits, collection calls, notes)
CREATE TABLE crm.crm_activities (
  id            UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id     UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  customer_id   UUID         NOT NULL,
  contact_id    UUID,
  territory_id  UUID         NOT NULL,
  activity_kind TEXT         NOT NULL
                CHECK (activity_kind IN ('CALL', 'EMAIL', 'WHATSAPP', 'MEETING', 'VISIT', 'COLLECTION_CALL', 'NOTE')),
  subject       VARCHAR(160) NOT NULL CHECK (length(btrim(subject)) >= 1),
  body          TEXT,
  occurred_at   TIMESTAMPTZ  NOT NULL DEFAULT now(),
  created_by    UUID         NOT NULL,
  created_at    TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, customer_id)
    REFERENCES ledger.customers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, contact_id)
    REFERENCES crm.crm_contacts(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, territory_id)
    REFERENCES crm.sales_territories(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, created_by)
    REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);

CREATE INDEX idx_crm_activities_customer_occurred
  ON crm.crm_activities (tenant_id, customer_id, occurred_at DESC);

-- 1d. Collection cases (non-statutory CS-000001 series via crm_number_series)
CREATE TABLE crm.collection_cases (
  id                     UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id              UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  case_no                VARCHAR(20) NOT NULL,
  customer_id            UUID        NOT NULL,
  territory_id           UUID        NOT NULL,
  trigger_reason         TEXT        NOT NULL DEFAULT 'OVERDUE_INVOICE'
                         CHECK (trigger_reason IN ('OVERDUE_INVOICE', 'BOUNCED_CHECK', 'CREDIT_LIMIT_BREACH', 'MANUAL')),
  status                 TEXT        NOT NULL DEFAULT 'OPEN'
                         CHECK (status IN ('OPEN', 'PROMISE_TO_PAY', 'IN_DISPUTE', 'LEGAL_ESCALATION', 'RESOLVED_PAID', 'WRITTEN_OFF_CLOSED')),
  priority               TEXT        NOT NULL DEFAULT 'NORMAL'
                         CHECK (priority IN ('LOW', 'NORMAL', 'HIGH', 'CRITICAL')),
  assigned_user_id       UUID        NOT NULL,
  opened_overdue_agorot  BIGINT      NOT NULL DEFAULT 0 CHECK (opened_overdue_agorot >= 0),
  current_overdue_agorot BIGINT      NOT NULL DEFAULT 0 CHECK (current_overdue_agorot >= 0),
  dunning_stage          SMALLINT    NOT NULL DEFAULT 0 CHECK (dunning_stage BETWEEN 0 AND 4),
  revision               BIGINT      NOT NULL DEFAULT 0,
  created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, id, customer_id),
  UNIQUE (tenant_id, case_no),
  FOREIGN KEY (tenant_id, customer_id)
    REFERENCES ledger.customers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, territory_id)
    REFERENCES crm.sales_territories(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, assigned_user_id)
    REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);

CREATE INDEX idx_crm_collection_cases_status
  ON crm.collection_cases (tenant_id, status, priority, created_at DESC);

CREATE INDEX idx_crm_collection_cases_customer
  ON crm.collection_cases (tenant_id, customer_id, created_at DESC);

-- 1e. CRM tasks
CREATE TABLE crm.crm_tasks (
  id                 UUID         PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id          UUID         NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  customer_id        UUID,
  collection_case_id UUID,
  territory_id       UUID         NOT NULL,
  title              VARCHAR(160) NOT NULL CHECK (length(btrim(title)) >= 1),
  status             TEXT         NOT NULL DEFAULT 'OPEN'
                     CHECK (status IN ('OPEN', 'IN_PROGRESS', 'DONE', 'CANCELLED')),
  priority           TEXT         NOT NULL DEFAULT 'NORMAL'
                     CHECK (priority IN ('LOW', 'NORMAL', 'HIGH', 'URGENT')),
  due_date           DATE,
  assigned_user_id   UUID         NOT NULL,
  created_by         UUID         NOT NULL,
  completed_at       TIMESTAMPTZ,
  revision           BIGINT       NOT NULL DEFAULT 0,
  created_at         TIMESTAMPTZ  NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  CHECK ((status = 'DONE' AND completed_at IS NOT NULL) OR (status <> 'DONE' AND completed_at IS NULL)),
  FOREIGN KEY (tenant_id, customer_id)
    REFERENCES ledger.customers(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, collection_case_id)
    REFERENCES crm.collection_cases(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, territory_id)
    REFERENCES crm.sales_territories(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, assigned_user_id)
    REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, created_by)
    REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);

CREATE INDEX idx_crm_tasks_status_due
  ON crm.crm_tasks (tenant_id, status, due_date ASC NULLS LAST);

CREATE INDEX idx_crm_tasks_customer
  ON crm.crm_tasks (tenant_id, customer_id, status);

-- 1f. Collection payment promises (Promise-to-Pay)
CREATE TABLE crm.collection_promises (
  id                      UUID        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id               UUID        NOT NULL REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  collection_case_id      UUID        NOT NULL,
  customer_id             UUID        NOT NULL,
  territory_id            UUID        NOT NULL,
  promised_amount_agorot  BIGINT      NOT NULL CHECK (promised_amount_agorot > 0),
  promised_date           DATE        NOT NULL,
  expected_payment_method TEXT        CHECK (
                            expected_payment_method IS NULL OR
                            expected_payment_method IN ('BANK_TRANSFER', 'CHECK', 'CREDIT_CARD', 'BIT_PAYBOX', 'CASH')
                          ),
  status                  TEXT        NOT NULL DEFAULT 'PENDING'
                          CHECK (status IN ('PENDING', 'PROVISIONALLY_KEPT', 'KEPT', 'PARTIALLY_KEPT', 'BROKEN', 'SUPERSEDED')),
  actual_paid_agorot      BIGINT      NOT NULL DEFAULT 0 CHECK (actual_paid_agorot >= 0),
  notes                   TEXT,
  recorded_by             UUID        NOT NULL,
  revision                BIGINT      NOT NULL DEFAULT 0,
  created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, collection_case_id, customer_id)
    REFERENCES crm.collection_cases(tenant_id, id, customer_id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, territory_id)
    REFERENCES crm.sales_territories(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, recorded_by)
    REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);

CREATE INDEX idx_crm_collection_promises_case
  ON crm.collection_promises (tenant_id, collection_case_id, promised_date ASC);

-- ----------------------------------------------------------------------------
-- 2. RLS + Table Grants on all new `crm` tables
-- ----------------------------------------------------------------------------
DO $$
DECLARE
  v_tbl text;
BEGIN
  FOREACH v_tbl IN ARRAY ARRAY[
    'crm_customer_profiles',
    'crm_contacts',
    'crm_activities',
    'collection_cases',
    'crm_tasks',
    'collection_promises'
  ] LOOP
    EXECUTE format('ALTER TABLE crm.%I ENABLE ROW LEVEL SECURITY', v_tbl);
    EXECUTE format('ALTER TABLE crm.%I FORCE ROW LEVEL SECURITY', v_tbl);
    EXECUTE format(
      'CREATE POLICY p_tenant_iso ON crm.%I FOR ALL '
      'USING (tenant_id = ledger.current_tenant_id()) '
      'WITH CHECK (tenant_id = ledger.current_tenant_id())',
      v_tbl
    );
    EXECUTE format('REVOKE ALL ON TABLE crm.%I FROM PUBLIC', v_tbl);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE crm.%I TO il_erp_guard', v_tbl);
  END LOOP;
END;
$$;

-- ----------------------------------------------------------------------------
-- 3. Triggers (created_at enforcement & revision bump)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION crm.tg_bump_revision()
RETURNS trigger
LANGUAGE plpgsql
SET search_path TO 'pg_catalog', 'public', 'ledger', 'crm'
AS $function$
BEGIN
  NEW.created_at := OLD.created_at;
  NEW.revision   := OLD.revision + 1;
  RETURN NEW;
END;
$function$;

ALTER FUNCTION crm.tg_bump_revision() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION crm.tg_bump_revision() FROM PUBLIC;

CREATE TRIGGER trg_crm_customer_profiles_created_at
  BEFORE INSERT ON crm.crm_customer_profiles
  FOR EACH ROW EXECUTE FUNCTION crm.tg_force_created_at();

CREATE TRIGGER trg_crm_customer_profiles_revision
  BEFORE UPDATE ON crm.crm_customer_profiles
  FOR EACH ROW EXECUTE FUNCTION crm.tg_bump_revision();

CREATE TRIGGER trg_crm_contacts_created_at
  BEFORE INSERT ON crm.crm_contacts
  FOR EACH ROW EXECUTE FUNCTION crm.tg_force_created_at();

CREATE TRIGGER trg_crm_contacts_revision
  BEFORE UPDATE ON crm.crm_contacts
  FOR EACH ROW EXECUTE FUNCTION crm.tg_bump_revision();

CREATE TRIGGER trg_crm_activities_created_at
  BEFORE INSERT ON crm.crm_activities
  FOR EACH ROW EXECUTE FUNCTION crm.tg_force_created_at();

CREATE TRIGGER trg_collection_cases_created_at
  BEFORE INSERT ON crm.collection_cases
  FOR EACH ROW EXECUTE FUNCTION crm.tg_force_created_at();

CREATE TRIGGER trg_collection_cases_revision
  BEFORE UPDATE ON crm.collection_cases
  FOR EACH ROW EXECUTE FUNCTION crm.tg_bump_revision();

CREATE TRIGGER trg_crm_tasks_created_at
  BEFORE INSERT ON crm.crm_tasks
  FOR EACH ROW EXECUTE FUNCTION crm.tg_force_created_at();

CREATE TRIGGER trg_crm_tasks_revision
  BEFORE UPDATE ON crm.crm_tasks
  FOR EACH ROW EXECUTE FUNCTION crm.tg_bump_revision();

CREATE TRIGGER trg_collection_promises_created_at
  BEFORE INSERT ON crm.collection_promises
  FOR EACH ROW EXECUTE FUNCTION crm.tg_force_created_at();

CREATE TRIGGER trg_collection_promises_revision
  BEFORE UPDATE ON crm.collection_promises
  FOR EACH ROW EXECUTE FUNCTION crm.tg_bump_revision();

-- ----------------------------------------------------------------------------
-- 4. Internal Helpers
-- ----------------------------------------------------------------------------

-- 4a. Allocate next non-statutory collection case number (`CS-000001`) via row lock
CREATE OR REPLACE FUNCTION crm.next_case_no(p_tenant_id uuid)
RETURNS varchar(20)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger', 'crm'
AS $function$
DECLARE
  v_prefix text;
  v_next   bigint;
BEGIN
  INSERT INTO crm.crm_number_series (tenant_id, series_kind, prefix, last_value)
  VALUES (p_tenant_id, 'CASE', 'CS-', 0)
  ON CONFLICT (tenant_id, series_kind) DO NOTHING;

  SELECT s.prefix, s.last_value + 1
    INTO v_prefix, v_next
    FROM crm.crm_number_series s
   WHERE s.tenant_id = p_tenant_id
     AND s.series_kind = 'CASE'
   FOR UPDATE;

  UPDATE crm.crm_number_series
     SET last_value = v_next
   WHERE tenant_id = p_tenant_id
     AND series_kind = 'CASE';

  RETURN (v_prefix || lpad(v_next::text, 6, '0'))::varchar(20);
END;
$function$;

ALTER FUNCTION crm.next_case_no(uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION crm.next_case_no(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION crm.next_case_no(uuid) TO il_erp_guard;

-- 4b. Resolve territory_id: explicit -> customer profile primary -> system UNASSIGNED
CREATE OR REPLACE FUNCTION crm._resolve_territory(
  p_tenant_id    uuid,
  p_territory_id uuid,
  p_customer_id  uuid DEFAULT NULL
)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger', 'crm'
AS $function$
DECLARE
  v_terr_id uuid;
BEGIN
  IF p_territory_id IS NOT NULL THEN
    SELECT st.id INTO v_terr_id
      FROM crm.sales_territories st
     WHERE st.tenant_id = p_tenant_id
       AND st.id = p_territory_id
       AND st.is_active;
    IF v_terr_id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: sales_territory %', p_territory_id USING ERRCODE = 'P0002';
    END IF;
    RETURN v_terr_id;
  END IF;

  IF p_customer_id IS NOT NULL THEN
    SELECT cp.primary_territory_id INTO v_terr_id
      FROM crm.crm_customer_profiles cp
     WHERE cp.tenant_id = p_tenant_id
       AND cp.customer_id = p_customer_id;
    IF v_terr_id IS NOT NULL THEN
      RETURN v_terr_id;
    END IF;
  END IF;

  RETURN crm.ensure_unassigned_territory(p_tenant_id);
END;
$function$;

ALTER FUNCTION crm._resolve_territory(uuid, uuid, uuid) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION crm._resolve_territory(uuid, uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION crm._resolve_territory(uuid, uuid, uuid) TO il_erp_guard;

-- ----------------------------------------------------------------------------
-- 5. Gateway Functions (`crm.gw_crm_*`)
-- ----------------------------------------------------------------------------

-- 5a. Upsert sales territory
CREATE OR REPLACE FUNCTION crm.gw_crm_territory_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger', 'crm'
AS $function$
DECLARE
  c                ledger.request_context;
  v_id             uuid;
  v_code           varchar(20);
  v_name           varchar(60);
  v_dim_id         uuid;
  v_dim_val_id     uuid;
  v_owner_id       uuid;
  v_is_active      boolean;
  v_row            crm.sales_territories%ROWTYPE;
BEGIN
  PERFORM ledger.l6_guard('docs.draft_invoice');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');

  v_id         := NULLIF(p_payload ->> 'id', '')::uuid;
  v_code       := btrim(COALESCE(p_payload ->> 'territory_code', ''))::varchar(20);
  v_name       := btrim(COALESCE(p_payload ->> 'territory_name', ''))::varchar(60);
  v_dim_id     := NULLIF(p_payload ->> 'agent_dimension_id', '')::uuid;
  v_dim_val_id := NULLIF(p_payload ->> 'agent_dimension_value_id', '')::uuid;
  v_owner_id   := NULLIF(p_payload ->> 'default_owner_user_id', '')::uuid;
  v_is_active  := COALESCE((p_payload ->> 'is_active')::boolean, true);

  IF length(v_code) = 0 OR length(v_name) = 0 THEN
    RAISE EXCEPTION 'CRM_TERRITORY_FIELDS_REQUIRED: territory_code and territory_name are required'
      USING ERRCODE = 'L5400';
  END IF;

  IF (v_dim_id IS NULL) <> (v_dim_val_id IS NULL) THEN
    RAISE EXCEPTION 'CRM_TERRITORY_DIMENSION_PAIR: agent_dimension_id and agent_dimension_value_id must be set together'
      USING ERRCODE = 'L5422';
  END IF;

  IF v_dim_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM ledger.dimension_values dv
     WHERE dv.tenant_id = c.tenant_id AND dv.dimension_id = v_dim_id AND dv.id = v_dim_val_id
  ) THEN
    RAISE EXCEPTION 'NOT_FOUND: dimension_value %', v_dim_val_id USING ERRCODE = 'P0002';
  END IF;

  IF v_owner_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM ledger.users u WHERE u.tenant_id = c.tenant_id AND u.id = v_owner_id
  ) THEN
    RAISE EXCEPTION 'NOT_FOUND: user %', v_owner_id USING ERRCODE = 'P0002';
  END IF;

  IF v_id IS NOT NULL THEN
    UPDATE crm.sales_territories st
       SET territory_code           = v_code,
           territory_name           = v_name,
           agent_dimension_id       = v_dim_id,
           agent_dimension_value_id = v_dim_val_id,
           default_owner_user_id    = v_owner_id,
           is_active                = v_is_active
     WHERE st.tenant_id = c.tenant_id
       AND st.id = v_id
    RETURNING * INTO v_row;

    IF v_row.id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: sales_territory %', v_id USING ERRCODE = 'P0002';
    END IF;
  ELSE
    INSERT INTO crm.sales_territories (
      tenant_id, territory_code, territory_name, is_system_unassigned,
      agent_dimension_id, agent_dimension_value_id, default_owner_user_id, is_active
    )
    VALUES (
      c.tenant_id, v_code, v_name, false,
      v_dim_id, v_dim_val_id, v_owner_id, v_is_active
    )
    ON CONFLICT (tenant_id, territory_code) DO UPDATE
      SET territory_name           = EXCLUDED.territory_name,
          agent_dimension_id       = EXCLUDED.agent_dimension_id,
          agent_dimension_value_id = EXCLUDED.agent_dimension_value_id,
          default_owner_user_id    = EXCLUDED.default_owner_user_id,
          is_active                = EXCLUDED.is_active
    RETURNING * INTO v_row;
  END IF;

  RETURN jsonb_build_object(
    'id',                       v_row.id::text,
    'territory_code',           v_row.territory_code,
    'territory_name',           v_row.territory_name,
    'is_system_unassigned',     v_row.is_system_unassigned,
    'agent_dimension_id',       v_row.agent_dimension_id::text,
    'agent_dimension_value_id', v_row.agent_dimension_value_id::text,
    'default_owner_user_id',    v_row.default_owner_user_id::text,
    'is_active',                v_row.is_active,
    'created_at',               v_row.created_at
  );
END;
$function$;

ALTER FUNCTION crm.gw_crm_territory_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION crm.gw_crm_territory_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION crm.gw_crm_territory_upsert(jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- 5b. Upsert customer CRM profile (1:1 extension of ledger.customers)
CREATE OR REPLACE FUNCTION crm.gw_crm_customer_profile_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger', 'crm'
AS $function$
DECLARE
  c                 ledger.request_context;
  v_customer_id     uuid;
  v_terr_id         uuid;
  v_acct_owner      uuid;
  v_coll_owner      uuid;
  v_tier            text;
  v_channel         text;
  v_cadence         smallint;
  v_tags            text[];
  v_last_contacted  timestamptz;
  v_last_visited    timestamptz;
  v_row             crm.crm_customer_profiles%ROWTYPE;
  v_cust_name       text;
  v_terr_code       text;
  v_terr_name       text;
BEGIN
  v_customer_id := NULLIF(p_payload ->> 'customer_id', '')::uuid;
  PERFORM ledger.l6_guard('docs.draft_invoice', NULL, NULL, 'CRM_PROFILE', NULL, v_customer_id);
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');

  IF v_customer_id IS NULL THEN
    RAISE EXCEPTION 'CRM_CUSTOMER_REQUIRED: customer_id is required' USING ERRCODE = 'L5400';
  END IF;

  SELECT cu.legal_name INTO v_cust_name
    FROM ledger.customers cu
   WHERE cu.tenant_id = c.tenant_id AND cu.id = v_customer_id;
  IF v_cust_name IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: customer %', v_customer_id USING ERRCODE = 'P0002';
  END IF;

  v_terr_id := crm._resolve_territory(
    c.tenant_id,
    NULLIF(p_payload ->> 'primary_territory_id', '')::uuid,
    v_customer_id
  );

  v_acct_owner := NULLIF(p_payload ->> 'account_owner_user_id', '')::uuid;
  IF v_acct_owner IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM ledger.users u WHERE u.tenant_id = c.tenant_id AND u.id = v_acct_owner
  ) THEN
    RAISE EXCEPTION 'NOT_FOUND: account_owner_user %', v_acct_owner USING ERRCODE = 'P0002';
  END IF;

  v_coll_owner := NULLIF(p_payload ->> 'collection_owner_user_id', '')::uuid;
  IF v_coll_owner IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM ledger.users u WHERE u.tenant_id = c.tenant_id AND u.id = v_coll_owner
  ) THEN
    RAISE EXCEPTION 'NOT_FOUND: collection_owner_user %', v_coll_owner USING ERRCODE = 'P0002';
  END IF;

  v_tier           := COALESCE(NULLIF(p_payload ->> 'customer_tier', ''), 'B');
  v_channel        := COALESCE(NULLIF(p_payload ->> 'preferred_channel', ''), 'WHATSAPP');
  v_cadence        := NULLIF(p_payload ->> 'visit_cadence_days', '')::smallint;
  v_last_contacted := NULLIF(p_payload ->> 'last_contacted_at', '')::timestamptz;
  v_last_visited   := NULLIF(p_payload ->> 'last_visited_at', '')::timestamptz;

  IF p_payload ? 'tags' AND jsonb_typeof(p_payload -> 'tags') = 'array' THEN
    SELECT COALESCE(array_agg(x), '{}'::text[]) INTO v_tags
      FROM jsonb_array_elements_text(p_payload -> 'tags') AS t(x);
  ELSE
    v_tags := '{}'::text[];
  END IF;

  INSERT INTO crm.crm_customer_profiles (
    tenant_id, customer_id, primary_territory_id,
    account_owner_user_id, collection_owner_user_id,
    customer_tier, preferred_channel, visit_cadence_days,
    tags, last_contacted_at, last_visited_at
  )
  VALUES (
    c.tenant_id, v_customer_id, v_terr_id,
    v_acct_owner, v_coll_owner,
    v_tier, v_channel, v_cadence,
    v_tags, v_last_contacted, v_last_visited
  )
  ON CONFLICT (tenant_id, customer_id) DO UPDATE
    SET primary_territory_id     = EXCLUDED.primary_territory_id,
        account_owner_user_id    = CASE WHEN p_payload ? 'account_owner_user_id' THEN EXCLUDED.account_owner_user_id ELSE crm.crm_customer_profiles.account_owner_user_id END,
        collection_owner_user_id = CASE WHEN p_payload ? 'collection_owner_user_id' THEN EXCLUDED.collection_owner_user_id ELSE crm.crm_customer_profiles.collection_owner_user_id END,
        customer_tier            = CASE WHEN p_payload ? 'customer_tier' THEN EXCLUDED.customer_tier ELSE crm.crm_customer_profiles.customer_tier END,
        preferred_channel        = CASE WHEN p_payload ? 'preferred_channel' THEN EXCLUDED.preferred_channel ELSE crm.crm_customer_profiles.preferred_channel END,
        visit_cadence_days       = CASE WHEN p_payload ? 'visit_cadence_days' THEN EXCLUDED.visit_cadence_days ELSE crm.crm_customer_profiles.visit_cadence_days END,
        tags                     = CASE WHEN p_payload ? 'tags' THEN EXCLUDED.tags ELSE crm.crm_customer_profiles.tags END,
        last_contacted_at        = COALESCE(EXCLUDED.last_contacted_at, crm.crm_customer_profiles.last_contacted_at),
        last_visited_at          = COALESCE(EXCLUDED.last_visited_at, crm.crm_customer_profiles.last_visited_at)
  RETURNING * INTO v_row;

  SELECT st.territory_code, st.territory_name INTO v_terr_code, v_terr_name
    FROM crm.sales_territories st
   WHERE st.tenant_id = c.tenant_id AND st.id = v_row.primary_territory_id;

  RETURN jsonb_build_object(
    'id',                       v_row.id::text,
    'customer_id',              v_row.customer_id::text,
    'customer_name',            v_cust_name,
    'primary_territory_id',     v_row.primary_territory_id::text,
    'territory_code',           v_terr_code,
    'territory_name',           v_terr_name,
    'account_owner_user_id',    v_row.account_owner_user_id::text,
    'collection_owner_user_id', v_row.collection_owner_user_id::text,
    'customer_tier',            v_row.customer_tier,
    'preferred_channel',        v_row.preferred_channel,
    'visit_cadence_days',       v_row.visit_cadence_days,
    'tags',                     to_jsonb(v_row.tags),
    'last_contacted_at',        v_row.last_contacted_at,
    'last_visited_at',          v_row.last_visited_at,
    'revision',                 v_row.revision,
    'created_at',               v_row.created_at
  );
END;
$function$;

ALTER FUNCTION crm.gw_crm_customer_profile_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION crm.gw_crm_customer_profile_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION crm.gw_crm_customer_profile_upsert(jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- 5c. Upsert customer contact
CREATE OR REPLACE FUNCTION crm.gw_crm_contact_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger', 'crm'
AS $function$
DECLARE
  c             ledger.request_context;
  v_id          uuid;
  v_customer_id uuid;
  v_terr_id     uuid;
  v_role        text;
  v_full_name   varchar(80);
  v_phone       varchar(20);
  v_whatsapp    varchar(20);
  v_email       text;
  v_is_primary  boolean;
  v_is_billing  boolean;
  v_is_active   boolean;
  v_row         crm.crm_contacts%ROWTYPE;
  v_cust_name   text;
  v_terr_code   text;
BEGIN
  v_customer_id := NULLIF(p_payload ->> 'customer_id', '')::uuid;
  PERFORM ledger.l6_guard('docs.draft_invoice', NULL, NULL, 'CRM_CONTACT', NULL, v_customer_id);
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');

  v_id         := NULLIF(p_payload ->> 'id', '')::uuid;
  v_role       := COALESCE(NULLIF(p_payload ->> 'contact_role', ''), 'OTHER');
  v_full_name  := btrim(COALESCE(p_payload ->> 'full_name', ''))::varchar(80);
  v_phone      := NULLIF(btrim(COALESCE(p_payload ->> 'phone_e164', '')), '')::varchar(20);
  v_whatsapp   := NULLIF(btrim(COALESCE(p_payload ->> 'whatsapp_e164', '')), '')::varchar(20);
  v_email      := NULLIF(lower(btrim(COALESCE(p_payload ->> 'email_norm', ''))), '');
  v_is_primary := COALESCE((p_payload ->> 'is_primary')::boolean, false);
  v_is_billing := COALESCE((p_payload ->> 'is_billing_recipient')::boolean, false);
  v_is_active  := COALESCE((p_payload ->> 'is_active')::boolean, true);

  IF v_customer_id IS NULL THEN
    RAISE EXCEPTION 'CRM_CUSTOMER_REQUIRED: customer_id is required' USING ERRCODE = 'L5400';
  END IF;
  IF length(v_full_name) = 0 THEN
    RAISE EXCEPTION 'CRM_CONTACT_NAME_REQUIRED: full_name is required' USING ERRCODE = 'L5400';
  END IF;

  SELECT cu.legal_name INTO v_cust_name
    FROM ledger.customers cu
   WHERE cu.tenant_id = c.tenant_id AND cu.id = v_customer_id;
  IF v_cust_name IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: customer %', v_customer_id USING ERRCODE = 'P0002';
  END IF;

  v_terr_id := crm._resolve_territory(
    c.tenant_id,
    NULLIF(p_payload ->> 'territory_id', '')::uuid,
    v_customer_id
  );

  -- Demote existing active primary contact if promoting a new one
  IF v_is_primary AND v_is_active THEN
    UPDATE crm.crm_contacts
       SET is_primary = false
     WHERE tenant_id = c.tenant_id
       AND customer_id = v_customer_id
       AND is_primary = true
       AND is_active = true
       AND (v_id IS NULL OR id <> v_id);
  END IF;

  IF v_id IS NOT NULL THEN
    UPDATE crm.crm_contacts ct
       SET customer_id          = v_customer_id,
           territory_id         = v_terr_id,
           contact_role         = v_role,
           full_name            = v_full_name,
           phone_e164           = v_phone,
           whatsapp_e164        = v_whatsapp,
           email_norm           = v_email,
           is_primary           = v_is_primary,
           is_billing_recipient = v_is_billing,
           is_active            = v_is_active
     WHERE ct.tenant_id = c.tenant_id
       AND ct.id = v_id
    RETURNING * INTO v_row;

    IF v_row.id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: contact %', v_id USING ERRCODE = 'P0002';
    END IF;
  ELSE
    INSERT INTO crm.crm_contacts (
      tenant_id, customer_id, territory_id, contact_role, full_name,
      phone_e164, whatsapp_e164, email_norm,
      is_primary, is_billing_recipient, is_active
    )
    VALUES (
      c.tenant_id, v_customer_id, v_terr_id, v_role, v_full_name,
      v_phone, v_whatsapp, v_email,
      v_is_primary, v_is_billing, v_is_active
    )
    RETURNING * INTO v_row;
  END IF;

  SELECT st.territory_code INTO v_terr_code
    FROM crm.sales_territories st
   WHERE st.tenant_id = c.tenant_id AND st.id = v_row.territory_id;

  RETURN jsonb_build_object(
    'id',                   v_row.id::text,
    'customer_id',          v_row.customer_id::text,
    'customer_name',        v_cust_name,
    'territory_id',         v_row.territory_id::text,
    'territory_code',       v_terr_code,
    'contact_role',         v_row.contact_role,
    'full_name',            v_row.full_name,
    'phone_e164',           v_row.phone_e164,
    'whatsapp_e164',        v_row.whatsapp_e164,
    'email_norm',           v_row.email_norm,
    'is_primary',           v_row.is_primary,
    'is_billing_recipient', v_row.is_billing_recipient,
    'is_active',            v_row.is_active,
    'revision',             v_row.revision,
    'created_at',           v_row.created_at
  );
END;
$function$;

ALTER FUNCTION crm.gw_crm_contact_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION crm.gw_crm_contact_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION crm.gw_crm_contact_upsert(jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- 5d. List contacts (tenant-isolated)
CREATE OR REPLACE FUNCTION crm.gw_crm_contacts_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger', 'crm'
AS $function$
DECLARE
  c             ledger.request_context;
  v_customer_id uuid;
  v_terr_id     uuid;
  v_is_active   boolean;
  v_limit       integer;
  v_rows        jsonb;
BEGIN
  PERFORM ledger.l6_guard('docs.read');
  c := ledger.l5_ctx();

  v_customer_id := NULLIF(p_filter ->> 'customer_id', '')::uuid;
  v_terr_id     := NULLIF(p_filter ->> 'territory_id', '')::uuid;
  v_is_active   := CASE WHEN p_filter ? 'is_active' THEN (p_filter ->> 'is_active')::boolean ELSE NULL END;
  v_limit       := LEAST(GREATEST(COALESCE(NULLIF(p_filter ->> 'limit', '')::integer, 50), 1), 200);

  SELECT COALESCE(
    jsonb_agg(
      jsonb_build_object(
        'id',                   sub.id::text,
        'customer_id',          sub.customer_id::text,
        'customer_name',        sub.customer_name,
        'territory_id',         sub.territory_id::text,
        'territory_code',       sub.territory_code,
        'territory_name',       sub.territory_name,
        'contact_role',         sub.contact_role,
        'full_name',            sub.full_name,
        'phone_e164',           sub.phone_e164,
        'whatsapp_e164',        sub.whatsapp_e164,
        'email_norm',           sub.email_norm,
        'is_primary',           sub.is_primary,
        'is_billing_recipient', sub.is_billing_recipient,
        'is_active',            sub.is_active,
        'revision',             sub.revision,
        'created_at',           sub.created_at
      )
    ),
    '[]'::jsonb
  )
    INTO v_rows
    FROM (
      SELECT ct.*, cu.legal_name AS customer_name, st.territory_code, st.territory_name
        FROM crm.crm_contacts ct
        JOIN ledger.customers cu ON cu.tenant_id = ct.tenant_id AND cu.id = ct.customer_id
        JOIN crm.sales_territories st ON st.tenant_id = ct.tenant_id AND st.id = ct.territory_id
       WHERE ct.tenant_id = c.tenant_id
         AND (v_customer_id IS NULL OR ct.customer_id = v_customer_id)
         AND (v_terr_id IS NULL OR ct.territory_id = v_terr_id)
         AND (v_is_active IS NULL OR ct.is_active = v_is_active)
       ORDER BY ct.is_primary DESC, ct.full_name ASC, ct.created_at DESC
       LIMIT v_limit
    ) sub;

  RETURN jsonb_build_object(
    'count', jsonb_array_length(v_rows),
    'rows',  v_rows
  );
END;
$function$;

ALTER FUNCTION crm.gw_crm_contacts_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION crm.gw_crm_contacts_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION crm.gw_crm_contacts_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- 5e. Create CRM activity (records human created_by per C-25(b))
CREATE OR REPLACE FUNCTION crm.gw_crm_activity_create(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger', 'crm'
AS $function$
DECLARE
  c             ledger.request_context;
  v_customer_id uuid;
  v_contact_id  uuid;
  v_terr_id     uuid;
  v_kind        text;
  v_subject     varchar(160);
  v_body        text;
  v_occurred_at timestamptz;
  v_row         crm.crm_activities%ROWTYPE;
  v_cust_name   text;
BEGIN
  v_customer_id := NULLIF(p_payload ->> 'customer_id', '')::uuid;
  PERFORM ledger.l6_guard('docs.draft_invoice', NULL, NULL, 'CRM_ACTIVITY', NULL, v_customer_id);
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');

  IF v_customer_id IS NULL THEN
    RAISE EXCEPTION 'CRM_CUSTOMER_REQUIRED: customer_id is required' USING ERRCODE = 'L5400';
  END IF;

  SELECT cu.legal_name INTO v_cust_name
    FROM ledger.customers cu
   WHERE cu.tenant_id = c.tenant_id AND cu.id = v_customer_id;
  IF v_cust_name IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: customer %', v_customer_id USING ERRCODE = 'P0002';
  END IF;

  v_contact_id := NULLIF(p_payload ->> 'contact_id', '')::uuid;
  IF v_contact_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM crm.crm_contacts ct
     WHERE ct.tenant_id = c.tenant_id AND ct.id = v_contact_id AND ct.customer_id = v_customer_id
  ) THEN
    RAISE EXCEPTION 'NOT_FOUND: contact % for customer %', v_contact_id, v_customer_id USING ERRCODE = 'P0002';
  END IF;

  v_terr_id := crm._resolve_territory(
    c.tenant_id,
    NULLIF(p_payload ->> 'territory_id', '')::uuid,
    v_customer_id
  );

  v_kind        := NULLIF(p_payload ->> 'activity_kind', '');
  v_subject     := btrim(COALESCE(p_payload ->> 'subject', ''))::varchar(160);
  v_body        := NULLIF(p_payload ->> 'body', '');
  v_occurred_at := COALESCE(NULLIF(p_payload ->> 'occurred_at', '')::timestamptz, now());

  IF v_kind IS NULL OR length(v_subject) = 0 THEN
    RAISE EXCEPTION 'CRM_ACTIVITY_FIELDS_REQUIRED: activity_kind and subject are required'
      USING ERRCODE = 'L5400';
  END IF;

  INSERT INTO crm.crm_activities (
    tenant_id, customer_id, contact_id, territory_id,
    activity_kind, subject, body, occurred_at, created_by
  )
  VALUES (
    c.tenant_id, v_customer_id, v_contact_id, v_terr_id,
    v_kind, v_subject, v_body, v_occurred_at, c.actor_user_id
  )
  RETURNING * INTO v_row;

  -- Update customer profile last_contacted_at / last_visited_at when profile exists
  UPDATE crm.crm_customer_profiles cp
     SET last_contacted_at = GREATEST(COALESCE(cp.last_contacted_at, v_row.occurred_at), v_row.occurred_at),
         last_visited_at   = CASE
                               WHEN v_row.activity_kind = 'VISIT'
                               THEN GREATEST(COALESCE(cp.last_visited_at, v_row.occurred_at), v_row.occurred_at)
                               ELSE cp.last_visited_at
                             END
   WHERE cp.tenant_id = c.tenant_id
     AND cp.customer_id = v_customer_id;

  RETURN jsonb_build_object(
    'id',            v_row.id::text,
    'customer_id',   v_row.customer_id::text,
    'customer_name', v_cust_name,
    'contact_id',    v_row.contact_id::text,
    'territory_id',  v_row.territory_id::text,
    'activity_kind', v_row.activity_kind,
    'subject',       v_row.subject,
    'body',          v_row.body,
    'occurred_at',   v_row.occurred_at,
    'created_by',    v_row.created_by::text,
    'created_at',    v_row.created_at
  );
END;
$function$;

ALTER FUNCTION crm.gw_crm_activity_create(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION crm.gw_crm_activity_create(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION crm.gw_crm_activity_create(jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- 5f. List CRM activities (tenant-isolated)
CREATE OR REPLACE FUNCTION crm.gw_crm_activities_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger', 'crm'
AS $function$
DECLARE
  c             ledger.request_context;
  v_customer_id uuid;
  v_contact_id  uuid;
  v_terr_id     uuid;
  v_kind        text;
  v_limit       integer;
  v_rows        jsonb;
BEGIN
  PERFORM ledger.l6_guard('docs.read');
  c := ledger.l5_ctx();

  v_customer_id := NULLIF(p_filter ->> 'customer_id', '')::uuid;
  v_contact_id  := NULLIF(p_filter ->> 'contact_id', '')::uuid;
  v_terr_id     := NULLIF(p_filter ->> 'territory_id', '')::uuid;
  v_kind        := NULLIF(p_filter ->> 'activity_kind', '');
  v_limit       := LEAST(GREATEST(COALESCE(NULLIF(p_filter ->> 'limit', '')::integer, 50), 1), 200);

  SELECT COALESCE(
    jsonb_agg(
      jsonb_build_object(
        'id',            sub.id::text,
        'customer_id',   sub.customer_id::text,
        'customer_name', sub.customer_name,
        'contact_id',    sub.contact_id::text,
        'contact_name',  sub.contact_name,
        'territory_id',  sub.territory_id::text,
        'activity_kind', sub.activity_kind,
        'subject',       sub.subject,
        'body',          sub.body,
        'occurred_at',   sub.occurred_at,
        'created_by',    sub.created_by::text,
        'created_by_name', sub.created_by_name,
        'created_at',    sub.created_at
      )
    ),
    '[]'::jsonb
  )
    INTO v_rows
    FROM (
      SELECT a.*,
             cu.legal_name AS customer_name,
             ct.full_name AS contact_name,
             u.full_name AS created_by_name
        FROM crm.crm_activities a
        JOIN ledger.customers cu ON cu.tenant_id = a.tenant_id AND cu.id = a.customer_id
        LEFT JOIN crm.crm_contacts ct ON ct.tenant_id = a.tenant_id AND ct.id = a.contact_id
        JOIN ledger.users u ON u.tenant_id = a.tenant_id AND u.id = a.created_by
       WHERE a.tenant_id = c.tenant_id
         AND (v_customer_id IS NULL OR a.customer_id = v_customer_id)
         AND (v_contact_id IS NULL OR a.contact_id = v_contact_id)
         AND (v_terr_id IS NULL OR a.territory_id = v_terr_id)
         AND (v_kind IS NULL OR a.activity_kind = v_kind)
       ORDER BY a.occurred_at DESC, a.created_at DESC
       LIMIT v_limit
    ) sub;

  RETURN jsonb_build_object(
    'count', jsonb_array_length(v_rows),
    'rows',  v_rows
  );
END;
$function$;

ALTER FUNCTION crm.gw_crm_activities_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION crm.gw_crm_activities_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION crm.gw_crm_activities_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- 5g. Upsert CRM task (records human created_by per C-25(b))
CREATE OR REPLACE FUNCTION crm.gw_crm_task_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger', 'crm'
AS $function$
DECLARE
  c             ledger.request_context;
  v_id          uuid;
  v_customer_id uuid;
  v_case_id     uuid;
  v_case_cust   uuid;
  v_terr_id     uuid;
  v_title       varchar(160);
  v_status      text;
  v_priority    text;
  v_due_date    date;
  v_assigned    uuid;
  v_completed   timestamptz;
  v_row         crm.crm_tasks%ROWTYPE;
BEGIN
  v_customer_id := NULLIF(p_payload ->> 'customer_id', '')::uuid;
  PERFORM ledger.l6_guard('docs.draft_invoice', NULL, NULL, 'CRM_TASK', NULL, v_customer_id);
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');

  v_id       := NULLIF(p_payload ->> 'id', '')::uuid;
  v_case_id  := NULLIF(p_payload ->> 'collection_case_id', '')::uuid;
  v_title    := btrim(COALESCE(p_payload ->> 'title', ''))::varchar(160);
  v_status   := COALESCE(NULLIF(p_payload ->> 'status', ''), 'OPEN');
  v_priority := COALESCE(NULLIF(p_payload ->> 'priority', ''), 'NORMAL');
  v_due_date := NULLIF(p_payload ->> 'due_date', '')::date;
  v_assigned := COALESCE(NULLIF(p_payload ->> 'assigned_user_id', '')::uuid, c.actor_user_id);

  IF length(v_title) = 0 THEN
    RAISE EXCEPTION 'CRM_TASK_TITLE_REQUIRED: title is required' USING ERRCODE = 'L5400';
  END IF;

  IF v_case_id IS NOT NULL THEN
    SELECT cc.customer_id INTO v_case_cust
      FROM crm.collection_cases cc
     WHERE cc.tenant_id = c.tenant_id AND cc.id = v_case_id;
    IF v_case_cust IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: collection_case %', v_case_id USING ERRCODE = 'P0002';
    END IF;
    v_customer_id := COALESCE(v_customer_id, v_case_cust);
  END IF;

  IF v_customer_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM ledger.customers cu WHERE cu.tenant_id = c.tenant_id AND cu.id = v_customer_id
  ) THEN
    RAISE EXCEPTION 'NOT_FOUND: customer %', v_customer_id USING ERRCODE = 'P0002';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM ledger.users u WHERE u.tenant_id = c.tenant_id AND u.id = v_assigned
  ) THEN
    RAISE EXCEPTION 'NOT_FOUND: assigned_user %', v_assigned USING ERRCODE = 'P0002';
  END IF;

  v_terr_id := crm._resolve_territory(
    c.tenant_id,
    NULLIF(p_payload ->> 'territory_id', '')::uuid,
    v_customer_id
  );

  v_completed := CASE WHEN v_status = 'DONE' THEN now() ELSE NULL END;

  IF v_id IS NOT NULL THEN
    UPDATE crm.crm_tasks t
       SET customer_id        = v_customer_id,
           collection_case_id = v_case_id,
           territory_id       = v_terr_id,
           title              = v_title,
           status             = v_status,
           priority           = v_priority,
           due_date           = v_due_date,
           assigned_user_id   = v_assigned,
           completed_at       = CASE
                                  WHEN v_status = 'DONE' THEN COALESCE(t.completed_at, now())
                                  ELSE NULL
                                END
     WHERE t.tenant_id = c.tenant_id
       AND t.id = v_id
    RETURNING * INTO v_row;

    IF v_row.id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: task %', v_id USING ERRCODE = 'P0002';
    END IF;
  ELSE
    INSERT INTO crm.crm_tasks (
      tenant_id, customer_id, collection_case_id, territory_id,
      title, status, priority, due_date,
      assigned_user_id, created_by, completed_at
    )
    VALUES (
      c.tenant_id, v_customer_id, v_case_id, v_terr_id,
      v_title, v_status, v_priority, v_due_date,
      v_assigned, c.actor_user_id, v_completed
    )
    RETURNING * INTO v_row;
  END IF;

  RETURN jsonb_build_object(
    'id',                 v_row.id::text,
    'customer_id',        v_row.customer_id::text,
    'collection_case_id', v_row.collection_case_id::text,
    'territory_id',       v_row.territory_id::text,
    'title',              v_row.title,
    'status',             v_row.status,
    'priority',           v_row.priority,
    'due_date',           v_row.due_date,
    'assigned_user_id',   v_row.assigned_user_id::text,
    'created_by',         v_row.created_by::text,
    'completed_at',       v_row.completed_at,
    'revision',           v_row.revision,
    'created_at',         v_row.created_at
  );
END;
$function$;

ALTER FUNCTION crm.gw_crm_task_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION crm.gw_crm_task_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION crm.gw_crm_task_upsert(jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- 5h. List CRM tasks (tenant-isolated)
CREATE OR REPLACE FUNCTION crm.gw_crm_tasks_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger', 'crm'
AS $function$
DECLARE
  c             ledger.request_context;
  v_customer_id uuid;
  v_case_id     uuid;
  v_terr_id     uuid;
  v_status      text;
  v_assigned    uuid;
  v_priority    text;
  v_limit       integer;
  v_rows        jsonb;
BEGIN
  PERFORM ledger.l6_guard('docs.read');
  c := ledger.l5_ctx();

  v_customer_id := NULLIF(p_filter ->> 'customer_id', '')::uuid;
  v_case_id     := NULLIF(p_filter ->> 'collection_case_id', '')::uuid;
  v_terr_id     := NULLIF(p_filter ->> 'territory_id', '')::uuid;
  v_status      := NULLIF(p_filter ->> 'status', '');
  v_assigned    := NULLIF(p_filter ->> 'assigned_user_id', '')::uuid;
  v_priority    := NULLIF(p_filter ->> 'priority', '');
  v_limit       := LEAST(GREATEST(COALESCE(NULLIF(p_filter ->> 'limit', '')::integer, 50), 1), 200);

  SELECT COALESCE(
    jsonb_agg(
      jsonb_build_object(
        'id',                 sub.id::text,
        'customer_id',        sub.customer_id::text,
        'customer_name',      sub.customer_name,
        'collection_case_id', sub.collection_case_id::text,
        'case_no',            sub.case_no,
        'territory_id',       sub.territory_id::text,
        'territory_code',     sub.territory_code,
        'title',              sub.title,
        'status',             sub.status,
        'priority',           sub.priority,
        'due_date',           sub.due_date,
        'assigned_user_id',   sub.assigned_user_id::text,
        'assigned_user_name', sub.assigned_user_name,
        'created_by',         sub.created_by::text,
        'completed_at',       sub.completed_at,
        'revision',           sub.revision,
        'created_at',         sub.created_at
      )
    ),
    '[]'::jsonb
  )
    INTO v_rows
    FROM (
      SELECT t.*,
             cu.legal_name AS customer_name,
             cc.case_no,
             st.territory_code,
             au.full_name AS assigned_user_name
        FROM crm.crm_tasks t
        LEFT JOIN ledger.customers cu ON cu.tenant_id = t.tenant_id AND cu.id = t.customer_id
        LEFT JOIN crm.collection_cases cc ON cc.tenant_id = t.tenant_id AND cc.id = t.collection_case_id
        JOIN crm.sales_territories st ON st.tenant_id = t.tenant_id AND st.id = t.territory_id
        JOIN ledger.users au ON au.tenant_id = t.tenant_id AND au.id = t.assigned_user_id
       WHERE t.tenant_id = c.tenant_id
         AND (v_customer_id IS NULL OR t.customer_id = v_customer_id)
         AND (v_case_id IS NULL OR t.collection_case_id = v_case_id)
         AND (v_terr_id IS NULL OR t.territory_id = v_terr_id)
         AND (v_status IS NULL OR t.status = v_status)
         AND (v_assigned IS NULL OR t.assigned_user_id = v_assigned)
         AND (v_priority IS NULL OR t.priority = v_priority)
       ORDER BY t.due_date ASC NULLS LAST, t.created_at DESC
       LIMIT v_limit
    ) sub;

  RETURN jsonb_build_object(
    'count', jsonb_array_length(v_rows),
    'rows',  v_rows
  );
END;
$function$;

ALTER FUNCTION crm.gw_crm_tasks_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION crm.gw_crm_tasks_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION crm.gw_crm_tasks_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;

-- 5i. Upsert collection case (allocates CS-000001 via crm_number_series on insert)
CREATE OR REPLACE FUNCTION crm.gw_crm_collection_case_upsert(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger', 'crm'
AS $function$
DECLARE
  c                 ledger.request_context;
  v_id              uuid;
  v_customer_id     uuid;
  v_terr_id         uuid;
  v_trigger_reason  text;
  v_status          text;
  v_priority        text;
  v_assigned        uuid;
  v_opened_agorot   bigint;
  v_current_agorot  bigint;
  v_dunning_stage   smallint;
  v_case_no         varchar(20);
  v_row             crm.collection_cases%ROWTYPE;
  v_cust_name       text;
  v_terr_code       text;
BEGIN
  v_customer_id := NULLIF(p_payload ->> 'customer_id', '')::uuid;
  PERFORM ledger.l6_guard('docs.draft_invoice', NULL, NULL, 'CRM_COLLECTION_CASE', NULL, v_customer_id);
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');

  v_id             := NULLIF(p_payload ->> 'id', '')::uuid;
  v_trigger_reason := COALESCE(NULLIF(p_payload ->> 'trigger_reason', ''), 'OVERDUE_INVOICE');
  v_status         := COALESCE(NULLIF(p_payload ->> 'status', ''), 'OPEN');
  v_priority       := COALESCE(NULLIF(p_payload ->> 'priority', ''), 'NORMAL');
  v_assigned       := COALESCE(NULLIF(p_payload ->> 'assigned_user_id', '')::uuid, c.actor_user_id);
  v_opened_agorot  := COALESCE(NULLIF(p_payload ->> 'opened_overdue_agorot', '')::bigint, 0);
  v_current_agorot := COALESCE(NULLIF(p_payload ->> 'current_overdue_agorot', '')::bigint, v_opened_agorot);
  v_dunning_stage  := COALESCE(NULLIF(p_payload ->> 'dunning_stage', '')::smallint, 0);

  IF v_opened_agorot < 0 OR v_current_agorot < 0 THEN
    RAISE EXCEPTION 'CRM_COLLECTION_INVALID_AMOUNT: overdue agorot must be >= 0' USING ERRCODE = 'L5422';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM ledger.users u WHERE u.tenant_id = c.tenant_id AND u.id = v_assigned
  ) THEN
    RAISE EXCEPTION 'NOT_FOUND: assigned_user %', v_assigned USING ERRCODE = 'P0002';
  END IF;

  IF v_id IS NOT NULL THEN
    SELECT * INTO v_row
      FROM crm.collection_cases cc
     WHERE cc.tenant_id = c.tenant_id AND cc.id = v_id;
    IF v_row.id IS NULL THEN
      RAISE EXCEPTION 'NOT_FOUND: collection_case %', v_id USING ERRCODE = 'P0002';
    END IF;

    v_customer_id := COALESCE(v_customer_id, v_row.customer_id);
    v_terr_id := crm._resolve_territory(
      c.tenant_id,
      COALESCE(NULLIF(p_payload ->> 'territory_id', '')::uuid, v_row.territory_id),
      v_customer_id
    );

    UPDATE crm.collection_cases cc
       SET territory_id           = v_terr_id,
           trigger_reason         = CASE WHEN p_payload ? 'trigger_reason' THEN v_trigger_reason ELSE cc.trigger_reason END,
           status                 = CASE WHEN p_payload ? 'status' THEN v_status ELSE cc.status END,
           priority               = CASE WHEN p_payload ? 'priority' THEN v_priority ELSE cc.priority END,
           assigned_user_id       = CASE WHEN p_payload ? 'assigned_user_id' THEN v_assigned ELSE cc.assigned_user_id END,
           current_overdue_agorot = CASE WHEN p_payload ? 'current_overdue_agorot' THEN v_current_agorot ELSE cc.current_overdue_agorot END,
           dunning_stage          = CASE WHEN p_payload ? 'dunning_stage' THEN v_dunning_stage ELSE cc.dunning_stage END
     WHERE cc.tenant_id = c.tenant_id
       AND cc.id = v_id
    RETURNING * INTO v_row;
  ELSE
    IF v_customer_id IS NULL THEN
      RAISE EXCEPTION 'CRM_CUSTOMER_REQUIRED: customer_id is required' USING ERRCODE = 'L5400';
    END IF;
    IF NOT EXISTS (
      SELECT 1 FROM ledger.customers cu WHERE cu.tenant_id = c.tenant_id AND cu.id = v_customer_id
    ) THEN
      RAISE EXCEPTION 'NOT_FOUND: customer %', v_customer_id USING ERRCODE = 'P0002';
    END IF;

    v_terr_id := crm._resolve_territory(
      c.tenant_id,
      NULLIF(p_payload ->> 'territory_id', '')::uuid,
      v_customer_id
    );
    v_case_no := crm.next_case_no(c.tenant_id);

    INSERT INTO crm.collection_cases (
      tenant_id, case_no, customer_id, territory_id,
      trigger_reason, status, priority, assigned_user_id,
      opened_overdue_agorot, current_overdue_agorot, dunning_stage
    )
    VALUES (
      c.tenant_id, v_case_no, v_customer_id, v_terr_id,
      v_trigger_reason, v_status, v_priority, v_assigned,
      v_opened_agorot, v_current_agorot, v_dunning_stage
    )
    RETURNING * INTO v_row;
  END IF;

  SELECT cu.legal_name INTO v_cust_name
    FROM ledger.customers cu
   WHERE cu.tenant_id = c.tenant_id AND cu.id = v_row.customer_id;

  SELECT st.territory_code INTO v_terr_code
    FROM crm.sales_territories st
   WHERE st.tenant_id = c.tenant_id AND st.id = v_row.territory_id;

  RETURN jsonb_build_object(
    'id',                     v_row.id::text,
    'case_no',                v_row.case_no,
    'customer_id',            v_row.customer_id::text,
    'customer_name',          v_cust_name,
    'territory_id',           v_row.territory_id::text,
    'territory_code',         v_terr_code,
    'trigger_reason',         v_row.trigger_reason,
    'status',                 v_row.status,
    'priority',               v_row.priority,
    'assigned_user_id',       v_row.assigned_user_id::text,
    'opened_overdue_agorot',  v_row.opened_overdue_agorot,
    'current_overdue_agorot', v_row.current_overdue_agorot,
    'dunning_stage',          v_row.dunning_stage,
    'revision',               v_row.revision,
    'created_at',             v_row.created_at
  );
END;
$function$;

ALTER FUNCTION crm.gw_crm_collection_case_upsert(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION crm.gw_crm_collection_case_upsert(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION crm.gw_crm_collection_case_upsert(jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- 5j. Create collection payment promise (exact integer BIGINT agorot, records human recorded_by)
CREATE OR REPLACE FUNCTION crm.gw_crm_collection_promise_create(p_payload jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger', 'crm'
AS $function$
DECLARE
  c                 ledger.request_context;
  v_case_id         uuid;
  v_case            crm.collection_cases%ROWTYPE;
  v_terr_id         uuid;
  v_promised_agorot bigint;
  v_promised_date   date;
  v_method          text;
  v_status          text;
  v_actual_agorot   bigint;
  v_notes           text;
  v_row             crm.collection_promises%ROWTYPE;
BEGIN
  PERFORM ledger.l6_guard('docs.draft_invoice');
  c := ledger.l5_ctx();
  PERFORM ledger._l5_require_tier(c, 'TIER2_DRAFT', 'TIER2_ISSUE', 'TIER3_POST');

  v_case_id := NULLIF(p_payload ->> 'collection_case_id', '')::uuid;
  IF v_case_id IS NULL THEN
    RAISE EXCEPTION 'CRM_COLLECTION_CASE_REQUIRED: collection_case_id is required' USING ERRCODE = 'L5400';
  END IF;

  SELECT * INTO v_case
    FROM crm.collection_cases cc
   WHERE cc.tenant_id = c.tenant_id AND cc.id = v_case_id
   FOR UPDATE;

  IF v_case.id IS NULL THEN
    RAISE EXCEPTION 'NOT_FOUND: collection_case %', v_case_id USING ERRCODE = 'P0002';
  END IF;

  v_promised_agorot := NULLIF(p_payload ->> 'promised_amount_agorot', '')::bigint;
  v_promised_date   := NULLIF(p_payload ->> 'promised_date', '')::date;
  v_method          := NULLIF(p_payload ->> 'expected_payment_method', '');
  v_status          := COALESCE(NULLIF(p_payload ->> 'status', ''), 'PENDING');
  v_actual_agorot   := COALESCE(NULLIF(p_payload ->> 'actual_paid_agorot', '')::bigint, 0);
  v_notes           := NULLIF(p_payload ->> 'notes', '');

  IF v_promised_agorot IS NULL OR v_promised_agorot <= 0 THEN
    RAISE EXCEPTION 'CRM_PROMISE_INVALID_AMOUNT: promised_amount_agorot must be > 0' USING ERRCODE = 'L5422';
  END IF;
  IF v_promised_date IS NULL THEN
    RAISE EXCEPTION 'CRM_PROMISE_DATE_REQUIRED: promised_date is required' USING ERRCODE = 'L5400';
  END IF;
  IF v_actual_agorot < 0 THEN
    RAISE EXCEPTION 'CRM_PROMISE_INVALID_PAID: actual_paid_agorot must be >= 0' USING ERRCODE = 'L5422';
  END IF;

  v_terr_id := crm._resolve_territory(
    c.tenant_id,
    COALESCE(NULLIF(p_payload ->> 'territory_id', '')::uuid, v_case.territory_id),
    v_case.customer_id
  );

  INSERT INTO crm.collection_promises (
    tenant_id, collection_case_id, customer_id, territory_id,
    promised_amount_agorot, promised_date, expected_payment_method,
    status, actual_paid_agorot, notes, recorded_by
  )
  VALUES (
    c.tenant_id, v_case.id, v_case.customer_id, v_terr_id,
    v_promised_agorot, v_promised_date, v_method,
    v_status, v_actual_agorot, v_notes, c.actor_user_id
  )
  RETURNING * INTO v_row;

  IF v_row.status = 'PENDING' AND v_case.status = 'OPEN' THEN
    UPDATE crm.collection_cases
       SET status = 'PROMISE_TO_PAY'
     WHERE tenant_id = c.tenant_id AND id = v_case.id;
  END IF;

  RETURN jsonb_build_object(
    'id',                      v_row.id::text,
    'collection_case_id',      v_row.collection_case_id::text,
    'case_no',                 v_case.case_no,
    'customer_id',             v_row.customer_id::text,
    'territory_id',            v_row.territory_id::text,
    'promised_amount_agorot',  v_row.promised_amount_agorot,
    'promised_date',           v_row.promised_date,
    'expected_payment_method', v_row.expected_payment_method,
    'status',                  v_row.status,
    'actual_paid_agorot',      v_row.actual_paid_agorot,
    'notes',                   v_row.notes,
    'recorded_by',             v_row.recorded_by::text,
    'revision',                v_row.revision,
    'created_at',              v_row.created_at
  );
END;
$function$;

ALTER FUNCTION crm.gw_crm_collection_promise_create(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION crm.gw_crm_collection_promise_create(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION crm.gw_crm_collection_promise_create(jsonb)
  TO il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post;

-- 5k. List collection cases with nested promises (tenant-isolated)
CREATE OR REPLACE FUNCTION crm.gw_crm_collections_list(p_filter jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb
LANGUAGE plpgsql
STABLE SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public', 'ledger', 'crm'
AS $function$
DECLARE
  c             ledger.request_context;
  v_customer_id uuid;
  v_terr_id     uuid;
  v_status      text;
  v_priority    text;
  v_limit       integer;
  v_cases       jsonb;
BEGIN
  PERFORM ledger.l6_guard('docs.read');
  c := ledger.l5_ctx();

  v_customer_id := NULLIF(p_filter ->> 'customer_id', '')::uuid;
  v_terr_id     := NULLIF(p_filter ->> 'territory_id', '')::uuid;
  v_status      := NULLIF(p_filter ->> 'status', '');
  v_priority    := NULLIF(p_filter ->> 'priority', '');
  v_limit       := LEAST(GREATEST(COALESCE(NULLIF(p_filter ->> 'limit', '')::integer, 50), 1), 200);

  SELECT COALESCE(
    jsonb_agg(
      jsonb_build_object(
        'id',                     sub.id::text,
        'case_no',                sub.case_no,
        'customer_id',            sub.customer_id::text,
        'customer_name',          sub.customer_name,
        'territory_id',           sub.territory_id::text,
        'territory_code',         sub.territory_code,
        'trigger_reason',         sub.trigger_reason,
        'status',                 sub.status,
        'priority',               sub.priority,
        'assigned_user_id',       sub.assigned_user_id::text,
        'assigned_user_name',     sub.assigned_user_name,
        'opened_overdue_agorot',  sub.opened_overdue_agorot,
        'current_overdue_agorot', sub.current_overdue_agorot,
        'dunning_stage',          sub.dunning_stage,
        'revision',               sub.revision,
        'created_at',             sub.created_at,
        'promises',               sub.promises
      )
    ),
    '[]'::jsonb
  )
    INTO v_cases
    FROM (
      SELECT cc.*,
             cu.legal_name AS customer_name,
             st.territory_code,
             au.full_name AS assigned_user_name,
             COALESCE(
               (
                 SELECT jsonb_agg(
                   jsonb_build_object(
                     'id',                      cp.id::text,
                     'promised_amount_agorot',  cp.promised_amount_agorot,
                     'promised_date',           cp.promised_date,
                     'expected_payment_method', cp.expected_payment_method,
                     'status',                  cp.status,
                     'actual_paid_agorot',      cp.actual_paid_agorot,
                     'notes',                   cp.notes,
                     'recorded_by',             cp.recorded_by::text,
                     'created_at',              cp.created_at
                   )
                   ORDER BY cp.promised_date ASC, cp.created_at DESC
                 )
                   FROM crm.collection_promises cp
                  WHERE cp.tenant_id = cc.tenant_id
                    AND cp.collection_case_id = cc.id
               ),
               '[]'::jsonb
             ) AS promises
        FROM crm.collection_cases cc
        JOIN ledger.customers cu ON cu.tenant_id = cc.tenant_id AND cu.id = cc.customer_id
        JOIN crm.sales_territories st ON st.tenant_id = cc.tenant_id AND st.id = cc.territory_id
        JOIN ledger.users au ON au.tenant_id = cc.tenant_id AND au.id = cc.assigned_user_id
       WHERE cc.tenant_id = c.tenant_id
         AND (v_customer_id IS NULL OR cc.customer_id = v_customer_id)
         AND (v_terr_id IS NULL OR cc.territory_id = v_terr_id)
         AND (v_status IS NULL OR cc.status = v_status)
         AND (v_priority IS NULL OR cc.priority = v_priority)
       ORDER BY cc.created_at DESC
       LIMIT v_limit
    ) sub;

  RETURN jsonb_build_object(
    'count', jsonb_array_length(v_cases),
    'cases', v_cases
  );
END;
$function$;

ALTER FUNCTION crm.gw_crm_collections_list(jsonb) OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION crm.gw_crm_collections_list(jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION crm.gw_crm_collections_list(jsonb)
  TO il_erp_tier1_ro, il_erp_tier2_draft, il_erp_tier2_issue, il_erp_tier3_post, il_erp_cpa_auditor;
