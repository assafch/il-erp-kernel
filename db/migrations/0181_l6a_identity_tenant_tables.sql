-- ============================================================================
-- 0181 — Layer 6 lane A (identity) part 2: MFA, recovery, onboarding, offboarding and lock tables + console_sessions.
--   spec §1.3 tables #6 #7 #20 #21 #22 #23 #24 #25 #36, §1.4 console_sessions bullet.
--
-- Canonical lock ranks (00-skeleton-design.md §4): user_mfa_factors / trusted_devices / mfa_recovery_requests /
-- mfa_recovery_batches = 40, user_invitations = 41, user_offboardings = 42, console_sessions = 44.
-- Ranks chosen for tables the canonical list omits (reported):
--   identity_auth_locks  = 2a  (right after users: an identity-level row, locked before anything tenant-financial)
--   webauthn_challenges  = 39a (just before user_mfa_factors: a login consumes the challenge, then locks the factor)
--   user_recovery_codes  = 40  (with their batch, batch first)
--
-- SEAMS (columns kept, FK omitted until the owning lane lands; listed under INTEGRATION NEEDED):
--   user_invitations.target_tenant_role_id   -> tenant_roles (lane B); nullable here, target_role carries the role now
--   user_invitations.approval_token_id       nullable here (spec: NOT NULL); MANAGE_IAM is registered by lane B
--   user_mfa_factors.totp_key_version        -> tenant_kms_keys(MFA_SECRETS) (lane D)
--   mfa_recovery_batches.hmac_key_version    -> tenant_kms_keys(MFA_SECRETS) (lane D)
-- Spec supersets on lane-A tables (documented): webauthn_challenges + environment, enroll_via, enroll_factor_kind,
-- recovery_request_id, invitation_id, console_session_id; mfa_recovery_requests + requested_by, revision,
-- cancelled_by, cancel_reason; user_offboardings + offboard_mode, stepup_console_session_id, revocation_summary
-- (approval_token_id nullable only for the OWNER_UNILATERAL_STEPUP kill-switch of §1.2 item 4.5).
-- ============================================================================

RESET ROLE;
SET search_path = pg_catalog, public, ledger;

-- ---------------------------------------------------------------- #21 user_mfa_factors
CREATE TABLE ledger.user_mfa_factors (
  id                    uuid        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id             uuid        NOT NULL,
  environment           text        NOT NULL CHECK (environment IN ('LIVE','SANDBOX')),
  user_id               uuid        NOT NULL,
  factor_kind           text        NOT NULL CHECK (factor_kind IN ('WEBAUTHN_ROAMING_HW','WEBAUTHN_PLATFORM','TOTP')),
  rp_id                 text,
  credential_id         bytea,
  public_key_cose       bytea,
  aaguid                uuid,
  attestation_fmt       text        CHECK (attestation_fmt IS NULL OR attestation_fmt IN ('packed','fido-u2f','tpm','android-key','apple','none')),
  attestation_verified  boolean     NOT NULL DEFAULT false,
  mds_status            text        CHECK (mds_status IS NULL OR mds_status IN ('FIDO_CERTIFIED','NOT_FOUND','REVOKED')),
  backup_eligible       boolean,
  backup_state          boolean,
  sign_count            bigint      CHECK (sign_count IS NULL OR sign_count >= 0),
  totp_secret_enc       bytea,
  totp_key_version      integer,
  totp_key_purpose_gen  text        GENERATED ALWAYS AS ('MFA_SECRETS') STORED,
  totp_last_timestep    bigint,
  friendly_name         varchar(50) NOT NULL,
  is_primary            boolean     NOT NULL DEFAULT false,
  enrolled_via          text        NOT NULL CHECK (enrolled_via IN ('INVITATION','BOOTSTRAP_OWNER','EXISTING_WEBAUTHN_HW',
                                                                     'EXISTING_WEBAUTHN_PLATFORM','OWNER_RECOVERY')),
  mint_eligible_after   timestamptz NOT NULL DEFAULT now(),
  enrolled_by           uuid        NOT NULL,
  last_used_at          timestamptz,
  revoked_at            timestamptz,
  revoked_reason        text,
  created_at            timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  CHECK (factor_kind <> 'WEBAUTHN_ROAMING_HW'
         OR (attestation_verified = true AND backup_eligible = false AND mds_status = 'FIDO_CERTIFIED')),
  CHECK ((factor_kind = 'TOTP' AND totp_secret_enc IS NOT NULL AND totp_key_version IS NOT NULL
          AND credential_id IS NULL AND public_key_cose IS NULL)
      OR (factor_kind <> 'TOTP' AND credential_id IS NOT NULL AND public_key_cose IS NOT NULL AND rp_id IS NOT NULL
          AND totp_secret_enc IS NULL)),
  CHECK ((revoked_at IS NULL) = (revoked_reason IS NULL)),
  FOREIGN KEY (tenant_id, environment) REFERENCES ledger.tenants(id, environment) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, user_id) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, enrolled_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_mfa_primary ON ledger.user_mfa_factors (tenant_id, user_id) WHERE is_primary AND revoked_at IS NULL;
CREATE UNIQUE INDEX uq_mfa_cred ON ledger.user_mfa_factors (tenant_id, credential_id)
  WHERE credential_id IS NOT NULL AND revoked_at IS NULL;
CREATE INDEX ix_mfa_user ON ledger.user_mfa_factors (tenant_id, user_id) WHERE revoked_at IS NULL;
COMMENT ON TABLE ledger.user_mfa_factors IS
  'L6 #21 (lane A): WebAuthn (hardware / platform) and TOTP factors, per tenant (a factor of tenant A never serves B). '
  'Guard-only. The last active factor of a user is revoked only by offboard_user(), clone detection, or under an open '
  'mfa_recovery_requests row. SEAM: totp_key_version -> tenant_kms_keys (lane D).';

-- ---------------------------------------------------------------- #36 trusted_devices
CREATE TABLE ledger.trusted_devices (
  id                        uuid        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                 uuid        NOT NULL,
  user_id                   uuid        NOT NULL,
  device_token_hash         bytea       NOT NULL UNIQUE CHECK (octet_length(device_token_hash) = 32),
  device_label              varchar(60) NOT NULL CHECK (length(btrim(device_label)) > 0),
  trusted_via_mfa_factor_id uuid        NOT NULL,
  expires_at                timestamptz NOT NULL,
  revoked_at                timestamptz,
  revoked_reason            text,
  created_at                timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  CHECK (expires_at > created_at AND expires_at <= created_at + INTERVAL '30 days'),
  CHECK ((revoked_at IS NULL) = (revoked_reason IS NULL)),
  FOREIGN KEY (tenant_id, user_id) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, trusted_via_mfa_factor_id) REFERENCES ledger.user_mfa_factors(tenant_id, id) ON DELETE RESTRICT
);
COMMENT ON TABLE ledger.trusted_devices IS
  'L6 #36 (lane A): a device trusted for 30 days after a WebAuthn login. A trusted-device session carries the ORIGINAL '
  'verification time as mfa_verified_at, so it never counts as a fresh WebAuthn for minting (step-up stays mandatory).';

-- ---------------------------------------------------------------- #22 mfa_recovery_requests
CREATE TABLE ledger.mfa_recovery_requests (
  id                       uuid        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                uuid        NOT NULL,
  user_id                  uuid        NOT NULL,
  recovery_mode            text        NOT NULL CHECK (recovery_mode IN ('OWNER_APPROVED','SOLO_OWNER_COOLDOWN','RECOVERY_CODE_RESET')),
  approval_token_id        uuid,
  expected_action_type_gen text        GENERATED ALWAYS AS ('ENROLL_MFA_RECOVERY') STORED,
  enrolled_mfa_factor_id   uuid,
  status                   text        NOT NULL DEFAULT 'PENDING_COOLDOWN'
                                       CHECK (status IN ('PENDING_COOLDOWN','READY_TO_ENROLL','COMPLETED','CANCELLED','EXPIRED')),
  cooldown_until           timestamptz NOT NULL,
  mint_eligible_after      timestamptz NOT NULL,
  expires_at               timestamptz NOT NULL,
  completed_at             timestamptz,
  requested_by             uuid        NOT NULL,
  cancelled_by             uuid,
  cancel_reason            text,
  revision                 bigint      NOT NULL DEFAULT 0,
  created_at               timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  CHECK (recovery_mode <> 'OWNER_APPROVED' OR approval_token_id IS NOT NULL),
  CHECK (recovery_mode = 'OWNER_APPROVED' OR approval_token_id IS NULL),
  -- the cooldown is server-enforced: a factor enrolled through recovery cannot mint before created_at + 24h / 72h;
  -- self-service modes also wait 72h before they may enrol at all (an OWNER_APPROVED request was dual-approved)
  CHECK (mint_eligible_after >= created_at + CASE WHEN recovery_mode = 'OWNER_APPROVED' THEN INTERVAL '24 hours'
                                                  ELSE INTERVAL '72 hours' END),
  CHECK (recovery_mode = 'OWNER_APPROVED' OR cooldown_until >= created_at + INTERVAL '72 hours'),
  CHECK (cooldown_until >= created_at AND mint_eligible_after >= cooldown_until),
  CHECK (expires_at > cooldown_until),
  CHECK (status <> 'COMPLETED' OR (enrolled_mfa_factor_id IS NOT NULL AND completed_at IS NOT NULL)),
  CHECK (status = 'COMPLETED' OR (enrolled_mfa_factor_id IS NULL AND completed_at IS NULL)),
  CHECK ((status = 'CANCELLED') = (cancelled_by IS NOT NULL)),
  FOREIGN KEY (tenant_id, user_id) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, requested_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, cancelled_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, enrolled_mfa_factor_id) REFERENCES ledger.user_mfa_factors(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approval_token_id, expected_action_type_gen)
    REFERENCES ledger.approval_tokens(tenant_id, id, action_type) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_mrr_open ON ledger.mfa_recovery_requests (tenant_id, user_id)
  WHERE status IN ('PENDING_COOLDOWN','READY_TO_ENROLL');
CREATE UNIQUE INDEX uq_mrr_token ON ledger.mfa_recovery_requests (tenant_id, approval_token_id) WHERE approval_token_id IS NOT NULL;
COMMENT ON TABLE ledger.mfa_recovery_requests IS
  'L6 #22 (lane A): MFA recovery with a server-enforced cooldown (24h OWNER_APPROVED, 72h otherwise). The factor '
  'enrolled through it carries mint_eligible_after. OWNER_APPROVED needs a consumed ENROLL_MFA_RECOVERY token.';

-- ---------------------------------------------------------------- #23 mfa_recovery_batches
CREATE TABLE ledger.mfa_recovery_batches (
  id                   uuid        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id            uuid        NOT NULL,
  environment          text        NOT NULL CHECK (environment IN ('LIVE','SANDBOX')),
  user_id              uuid        NOT NULL,
  code_count           smallint    NOT NULL CHECK (code_count = 8),
  hmac_key_version     integer     NOT NULL CHECK (hmac_key_version > 0),
  hmac_key_purpose_gen text        GENERATED ALWAYS AS ('MFA_SECRETS') STORED,
  issued_by            uuid        NOT NULL,
  revoked_at           timestamptz,
  expires_at           timestamptz NOT NULL,
  created_at           timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  CHECK (expires_at > created_at AND expires_at <= created_at + INTERVAL '365 days'),
  FOREIGN KEY (tenant_id, environment) REFERENCES ledger.tenants(id, environment) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, user_id) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, issued_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_mrb_active ON ledger.mfa_recovery_batches (tenant_id, user_id) WHERE revoked_at IS NULL;
COMMENT ON TABLE ledger.mfa_recovery_batches IS
  'L6 #23 (lane A): one active batch of 8 recovery codes per user (<= 365 days). SEAM: hmac_key_version -> tenant_kms_keys (lane D).';

-- ---------------------------------------------------------------- #24 user_recovery_codes
CREATE TABLE ledger.user_recovery_codes (
  id          uuid        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id   uuid        NOT NULL,
  user_id     uuid        NOT NULL,
  batch_id    uuid        NOT NULL,
  code_hmac   bytea       NOT NULL CHECK (octet_length(code_hmac) = 32),
  consumed_at timestamptz,
  revoked_at  timestamptz,
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, user_id, code_hmac),
  CHECK (consumed_at IS NULL OR revoked_at IS NULL),
  FOREIGN KEY (tenant_id, user_id) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, batch_id) REFERENCES ledger.mfa_recovery_batches(tenant_id, id) ON DELETE RESTRICT
);
COMMENT ON TABLE ledger.user_recovery_codes IS
  'L6 #24 (lane A): single-use recovery codes, stored only as HMAC-SHA256 (MFA_SECRETS key). A code opens a '
  'MFA_RECOVERY_ONLY session and nothing else.';

-- ---------------------------------------------------------------- #20 user_invitations
CREATE TABLE ledger.user_invitations (
  id                        uuid        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                 uuid        NOT NULL,
  environment               text        NOT NULL CHECK (environment IN ('LIVE','SANDBOX')),
  email_norm                text        NOT NULL CHECK (email_norm = lower(btrim(email_norm)) AND email_norm ~ '^[^@\s]+@[^@\s]+$'),
  expected_oidc_issuer      text        NOT NULL REFERENCES ledger.oidc_issuers(issuer) ON DELETE RESTRICT,
  target_tenant_role_id     uuid,
  target_role               text        NOT NULL CHECK (target_role IN ('OWNER','BOOKKEEPER','CPA_AUDITOR','OPERATOR','READONLY')),
  target_username           varchar(9)  NOT NULL CHECK (target_username ~ '^[A-Za-z0-9_.\-א-ת]{1,9}$'),
  target_full_name          varchar(80) NOT NULL CHECK (length(btrim(target_full_name)) > 0),
  cpa_firm_name             varchar(80),
  cpa_license_no            varchar(30),
  cpa_engagement_ref        varchar(40),
  cpa_allowed_scopes        text[]      CHECK (cpa_allowed_scopes IS NULL
                                               OR (cpa_allowed_scopes <@ ARRAY['REPORTS','EXPORTS','PERIOD_13_DRAFTS']::text[]
                                                   AND cardinality(cpa_allowed_scopes) > 0)),
  cpa_engagement_expires_at timestamptz,
  token_hash                bytea       NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
  oob_code_hash             bytea       NOT NULL CHECK (octet_length(oob_code_hash) = 32),
  oob_attempts              smallint    NOT NULL DEFAULT 0 CHECK (oob_attempts BETWEEN 0 AND 5),
  invited_by                uuid        NOT NULL,
  approval_token_id         uuid,
  expected_action_type_gen  text        GENERATED ALWAYS AS ('MANAGE_IAM') STORED,
  status                    text        NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING','ACCEPTED','EXPIRED','REVOKED')),
  expires_at                timestamptz NOT NULL,
  accepted_at               timestamptz,
  accepted_user_id          uuid,
  revoked_at                timestamptz,
  created_at                timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, approval_token_id),
  CHECK (expires_at > created_at AND expires_at <= created_at + INTERVAL '72 hours'),
  -- torture #15: a CPA invitation carries the licence, the scopes and the engagement end
  CHECK (target_role <> 'CPA_AUDITOR'
         OR (cpa_license_no IS NOT NULL AND cpa_engagement_expires_at IS NOT NULL AND cpa_allowed_scopes IS NOT NULL)),
  CHECK (target_role = 'CPA_AUDITOR'
         OR (cpa_license_no IS NULL AND cpa_engagement_expires_at IS NULL AND cpa_allowed_scopes IS NULL)),
  CHECK (cpa_engagement_expires_at IS NULL OR cpa_engagement_expires_at > created_at),
  CHECK ((status = 'ACCEPTED') = (accepted_at IS NOT NULL AND accepted_user_id IS NOT NULL)),
  CHECK ((status = 'REVOKED') = (revoked_at IS NOT NULL)),
  FOREIGN KEY (tenant_id, environment) REFERENCES ledger.tenants(id, environment) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, invited_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, accepted_user_id) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approval_token_id, expected_action_type_gen)
    REFERENCES ledger.approval_tokens(tenant_id, id, action_type) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_ui_pending_email ON ledger.user_invitations (tenant_id, email_norm) WHERE status = 'PENDING';
CREATE UNIQUE INDEX uq_ui_pending_username ON ledger.user_invitations (tenant_id, target_username) WHERE status = 'PENDING';
COMMENT ON TABLE ledger.user_invitations IS
  'L6 #20 (lane A): closed onboarding. Accepted only by POST with a verified email equal to email_norm, the expected '
  'issuer and the 6-digit out-of-band code (max 5 tries). The new user binds to (issuer, subject), never to the email. '
  'SEAMS: target_tenant_role_id -> tenant_roles (lane B); approval_token_id NOT NULL once lane B registers MANAGE_IAM.';

-- ---------------------------------------------------------------- #25 user_offboardings
CREATE TABLE ledger.user_offboardings (
  id                        uuid        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  tenant_id                 uuid        NOT NULL,
  user_id                   uuid        NOT NULL,
  reason                    text        NOT NULL CHECK (length(btrim(reason)) >= 10),
  offboard_mode             text        NOT NULL CHECK (offboard_mode IN ('APPROVED_TOKEN','OWNER_UNILATERAL_STEPUP')),
  approval_token_id         uuid,
  expected_action_type_gen  text        GENERATED ALWAYS AS ('OFFBOARD_USER') STORED,
  stepup_console_session_id uuid,
  handover_target_user_id   uuid,
  offboarded_by             uuid        NOT NULL,
  revocation_summary        jsonb       NOT NULL CHECK (jsonb_typeof(revocation_summary) = 'object'),
  offboarded_at             timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, user_id),
  UNIQUE (tenant_id, approval_token_id),
  CHECK ((offboard_mode = 'APPROVED_TOKEN') = (approval_token_id IS NOT NULL)),
  CHECK ((offboard_mode = 'OWNER_UNILATERAL_STEPUP') = (stepup_console_session_id IS NOT NULL)),
  CHECK (user_id <> offboarded_by),
  CHECK (handover_target_user_id IS NULL OR handover_target_user_id <> user_id),
  FOREIGN KEY (tenant_id, user_id) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, handover_target_user_id) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, offboarded_by) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, stepup_console_session_id) REFERENCES ledger.console_sessions(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approval_token_id, expected_action_type_gen)
    REFERENCES ledger.approval_tokens(tenant_id, id, action_type) ON DELETE RESTRICT
);
COMMENT ON TABLE ledger.user_offboardings IS
  'L6 #25 (lane A): one-way kill-switch record (UNIQUE per user: no revival). Append-only. Written only by offboard_user().';

-- ---------------------------------------------------------------- #6 webauthn_challenges (platform / tenant)
CREATE TABLE ledger.webauthn_challenges (
  id                  uuid        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  challenge_sha256    bytea       NOT NULL UNIQUE CHECK (octet_length(challenge_sha256) = 32),
  purpose             text        NOT NULL CHECK (purpose IN ('LOGIN','APPROVAL_MINT','MFA_ENROLL','BREAK_GLASS_AUTH','RECOVERY_REQUEST')),
  global_identity_id  uuid        REFERENCES ledger.global_identities(id) ON DELETE RESTRICT,
  tenant_id           uuid        REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  environment         text        CHECK (environment IS NULL OR environment IN ('LIVE','SANDBOX')),
  user_id             uuid,
  approval_preview_id uuid,
  enroll_via          text        CHECK (enroll_via IS NULL OR enroll_via IN ('INVITATION','BOOTSTRAP_OWNER','EXISTING_WEBAUTHN_HW',
                                                                             'EXISTING_WEBAUTHN_PLATFORM','OWNER_RECOVERY')),
  enroll_factor_kind  text        CHECK (enroll_factor_kind IS NULL OR enroll_factor_kind IN ('WEBAUTHN_ROAMING_HW','WEBAUTHN_PLATFORM')),
  recovery_request_id uuid,
  console_session_id  uuid,
  rp_id               text        NOT NULL CHECK (rp_id ~ '^[a-z0-9.-]+$'),
  origin              text        NOT NULL CHECK (origin ~ '^https://'),
  created_at          timestamptz NOT NULL DEFAULT now(),
  expires_at          timestamptz NOT NULL,
  consumed_at         timestamptz,
  UNIQUE (tenant_id, id),
  CHECK (expires_at > created_at AND expires_at <= created_at + INTERVAL '3 minutes'),
  CHECK ((tenant_id IS NULL) = (environment IS NULL)),
  CHECK (user_id IS NULL OR tenant_id IS NOT NULL),
  CHECK ((purpose = 'MFA_ENROLL') = (enroll_via IS NOT NULL AND enroll_factor_kind IS NOT NULL)),
  CHECK (purpose <> 'MFA_ENROLL' OR user_id IS NOT NULL),
  CHECK (purpose <> 'LOGIN' OR (tenant_id IS NOT NULL AND global_identity_id IS NOT NULL AND user_id IS NOT NULL)),
  CHECK (recovery_request_id IS NULL OR enroll_via = 'OWNER_RECOVERY'),
  FOREIGN KEY (tenant_id, environment) REFERENCES ledger.tenants(id, environment) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, user_id) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, approval_preview_id) REFERENCES ledger.approval_previews(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, recovery_request_id) REFERENCES ledger.mfa_recovery_requests(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, console_session_id) REFERENCES ledger.console_sessions(tenant_id, id) ON DELETE RESTRICT
);
COMMENT ON TABLE ledger.webauthn_challenges IS
  'L6 #6 (lane A): server-side WebAuthn challenges, stored as SHA-256, single use, TTL <= 3 minutes.';

-- ---------------------------------------------------------------- #7 identity_auth_locks (platform / tenant)
CREATE TABLE ledger.identity_auth_locks (
  id                  uuid        PRIMARY KEY DEFAULT ledger.gen_uuid_v7(),
  scope_kind          text        NOT NULL CHECK (scope_kind IN ('TENANT_MFA','PRE_AUTH_IP')),
  global_identity_id  uuid        REFERENCES ledger.global_identities(id) ON DELETE RESTRICT,
  tenant_id           uuid        REFERENCES ledger.tenants(id) ON DELETE RESTRICT,
  environment         text        CHECK (environment IS NULL OR environment IN ('LIVE','SANDBOX')),
  ip_hash             bytea       CHECK (ip_hash IS NULL OR octet_length(ip_hash) = 32),
  ip_hash_key_version smallint,
  window_started_at   timestamptz NOT NULL DEFAULT now(),
  failed_count        smallint    NOT NULL DEFAULT 0 CHECK (failed_count >= 0),
  locked_until        timestamptz,
  unlocked_by_user_id uuid,
  unlock_reason       text,
  updated_at          timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  CHECK ((scope_kind = 'TENANT_MFA') = (global_identity_id IS NOT NULL AND tenant_id IS NOT NULL AND environment IS NOT NULL)),
  CHECK ((scope_kind = 'PRE_AUTH_IP') = (ip_hash IS NOT NULL AND ip_hash_key_version IS NOT NULL)),
  CHECK ((unlocked_by_user_id IS NULL) = (unlock_reason IS NULL)),
  FOREIGN KEY (tenant_id, environment) REFERENCES ledger.tenants(id, environment) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, unlocked_by_user_id) REFERENCES ledger.users(tenant_id, id) ON DELETE RESTRICT
);
CREATE UNIQUE INDEX uq_ial_tenant ON ledger.identity_auth_locks (global_identity_id, tenant_id, environment)
  WHERE scope_kind = 'TENANT_MFA';
CREATE UNIQUE INDEX uq_ial_ip ON ledger.identity_auth_locks (ip_hash, ip_hash_key_version) WHERE scope_kind = 'PRE_AUTH_IP';
COMMENT ON TABLE ledger.identity_auth_locks IS
  'L6 #7 (lane A): brute-force lock, 5 failures in a rolling 15 minutes -> locked 15 minutes, isolated per '
  '(global identity, tenant, environment). A failure in tenant A or in SANDBOX never locks tenant B or LIVE.';

-- ---------------------------------------------------------------- console_sessions: lane-A additions (§1.4)
DO $$
DECLARE
  v_def  text;
BEGIN
  SELECT pg_get_constraintdef(oid) INTO v_def FROM pg_constraint
   WHERE conrelid = 'ledger.console_sessions'::regclass AND conname = 'console_sessions_mfa_method_check';
  IF v_def IS NULL OR v_def !~ 'WEBAUTHN' OR v_def !~ 'TOTP' THEN
    RAISE EXCEPTION '0181: console_sessions_mfa_method_check not as expected (%)', v_def;
  END IF;
  -- superset rebuild: WEBAUTHN, TOTP stay; RECOVERY_CODE added (no value dropped)
  ALTER TABLE ledger.console_sessions DROP CONSTRAINT console_sessions_mfa_method_check;
  ALTER TABLE ledger.console_sessions ADD CONSTRAINT console_sessions_mfa_method_check
    CHECK (mfa_method = ANY (ARRAY['WEBAUTHN'::text, 'TOTP'::text, 'RECOVERY_CODE'::text]));
END $$;
ALTER TABLE ledger.console_sessions
  ADD COLUMN session_scope text NOT NULL DEFAULT 'FULL' CHECK (session_scope IN ('FULL','MFA_RECOVERY_ONLY')),
  ADD COLUMN mfa_factor_id uuid,
  ADD COLUMN stepup_factor_id uuid;
ALTER TABLE ledger.console_sessions
  ADD CONSTRAINT fk_console_sessions_mfa_factor FOREIGN KEY (tenant_id, mfa_factor_id)
    REFERENCES ledger.user_mfa_factors(tenant_id, id) ON DELETE RESTRICT,
  ADD CONSTRAINT fk_console_sessions_stepup_factor FOREIGN KEY (tenant_id, stepup_factor_id)
    REFERENCES ledger.user_mfa_factors(tenant_id, id) ON DELETE RESTRICT,
  ADD CONSTRAINT chk_console_sessions_stepup_factor CHECK (stepup_factor_id IS NULL OR stepup_method IS NOT NULL),
  ADD CONSTRAINT chk_console_sessions_recovery_scope CHECK ((mfa_method = 'RECOVERY_CODE') = (session_scope = 'MFA_RECOVERY_ONLY')),
  -- a recovery-only session can never step up (so begin_request never lifts it above TIER1_READ)
  ADD CONSTRAINT chk_console_sessions_recovery_no_stepup CHECK (session_scope = 'FULL' OR stepup_method IS NULL),
  -- a session that names a factor used that factor's kind
  ADD CONSTRAINT chk_console_sessions_factor_method CHECK (mfa_factor_id IS NULL OR mfa_method IN ('WEBAUTHN','TOTP'));
COMMENT ON COLUMN ledger.console_sessions.session_scope IS
  'L6 lane A: MFA_RECOVERY_ONLY (recovery-code login) sessions are refused by authenticate_console_session(); they are '
  'accepted only by ledger.l6a_recovery_session_open_request().';
COMMENT ON COLUMN ledger.console_sessions.stepup_factor_id IS
  'L6 lane A: the factor of the latest step-up (read by the approval_tokens mint checks #17 / #19).';
COMMENT ON COLUMN ledger.console_sessions.mfa_factor_id IS
  'L6 lane A: the tenant-local factor that verified this session (NULL only for legacy / DEV-login sessions).';

-- a named factor must belong to the session user, be active, and match the method
CREATE FUNCTION ledger.l6a_tg_console_session_factor()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  f record;
BEGIN
  IF NEW.mfa_factor_id IS NOT NULL
     AND (TG_OP = 'INSERT' OR NEW.mfa_factor_id IS DISTINCT FROM OLD.mfa_factor_id) THEN
    SELECT x.user_id, x.factor_kind, x.revoked_at INTO f
      FROM ledger.user_mfa_factors x WHERE x.tenant_id = NEW.tenant_id AND x.id = NEW.mfa_factor_id;
    IF f.user_id IS DISTINCT FROM NEW.user_id OR f.revoked_at IS NOT NULL
       OR (f.factor_kind = 'TOTP') <> (NEW.mfa_method = 'TOTP') THEN
      RAISE EXCEPTION 'L6A_SESSION_FACTOR_INVALID: the session factor must be an active factor of the same user in the same tenant'
        USING ERRCODE = '23514';
    END IF;
  END IF;
  IF NEW.stepup_factor_id IS NOT NULL
     AND (TG_OP = 'INSERT' OR NEW.stepup_factor_id IS DISTINCT FROM OLD.stepup_factor_id
          OR NEW.stepup_verified_at IS DISTINCT FROM OLD.stepup_verified_at) THEN
    SELECT x.user_id, x.factor_kind, x.revoked_at INTO f
      FROM ledger.user_mfa_factors x WHERE x.tenant_id = NEW.tenant_id AND x.id = NEW.stepup_factor_id;
    IF f.user_id IS DISTINCT FROM NEW.user_id OR f.revoked_at IS NOT NULL
       OR (f.factor_kind = 'TOTP') <> (NEW.stepup_method = 'TOTP') THEN
      RAISE EXCEPTION 'L6A_SESSION_FACTOR_INVALID: the step-up factor must be an active factor of the same user in the same tenant'
        USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.l6a_tg_console_session_factor() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.l6a_tg_console_session_factor() FROM PUBLIC;
CREATE TRIGGER trg_l6a_console_session_factor BEFORE INSERT OR UPDATE OF mfa_factor_id, stepup_factor_id, stepup_verified_at ON ledger.console_sessions
  FOR EACH ROW EXECUTE FUNCTION ledger.l6a_tg_console_session_factor();

-- ---------------------------------------------------------------- users identity guard trigger (function in 0180)
CREATE TRIGGER trg_l6a_users_identity_guard BEFORE INSERT OR UPDATE OF global_identity_id, offboarded_at ON ledger.users
  FOR EACH ROW EXECUTE FUNCTION ledger.l6a_tg_users_identity_guard();

-- ---------------------------------------------------------------- row guards for the lane-A tenant tables
CREATE FUNCTION ledger.l6a_tg_row_guard()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
DECLARE
  v_ctx    text := COALESCE(current_setting('il_erp.l6a_factor_revoke_ctx', true), '');
  v_others integer;
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'L6A_NO_DELETE: % rows are never deleted (history is kept)', TG_TABLE_NAME USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'INSERT' THEN
    RETURN NEW;
  END IF;
  IF (to_jsonb(NEW) ->> 'tenant_id') IS DISTINCT FROM (to_jsonb(OLD) ->> 'tenant_id')
     OR (to_jsonb(NEW) ->> 'id') IS DISTINCT FROM (to_jsonb(OLD) ->> 'id')
     OR (to_jsonb(NEW) ->> 'created_at') IS DISTINCT FROM (to_jsonb(OLD) ->> 'created_at') THEN
    RAISE EXCEPTION 'L6A_ROW_IDENTITY_IMMUTABLE: id, tenant_id and created_at of % never change', TG_TABLE_NAME
      USING ERRCODE = '42501';
  END IF;

  IF TG_TABLE_NAME = 'user_offboardings' THEN
    RAISE EXCEPTION 'L6A_OFFBOARDING_APPEND_ONLY: user_offboardings rows never change' USING ERRCODE = '42501';

  ELSIF TG_TABLE_NAME = 'user_mfa_factors' THEN
    IF (NEW.user_id, NEW.environment, NEW.factor_kind, NEW.rp_id, NEW.credential_id, NEW.public_key_cose, NEW.aaguid,
        NEW.attestation_fmt, NEW.attestation_verified, NEW.mds_status, NEW.backup_eligible, NEW.totp_secret_enc,
        NEW.totp_key_version, NEW.enrolled_via, NEW.enrolled_by)
       IS DISTINCT FROM
       (OLD.user_id, OLD.environment, OLD.factor_kind, OLD.rp_id, OLD.credential_id, OLD.public_key_cose, OLD.aaguid,
        OLD.attestation_fmt, OLD.attestation_verified, OLD.mds_status, OLD.backup_eligible, OLD.totp_secret_enc,
        OLD.totp_key_version, OLD.enrolled_via, OLD.enrolled_by) THEN
      RAISE EXCEPTION 'L6A_FACTOR_IMMUTABLE: enrol a new factor instead of rewriting one' USING ERRCODE = '42501';
    END IF;
    IF OLD.revoked_at IS NOT NULL AND (NEW.revoked_at IS DISTINCT FROM OLD.revoked_at
                                       OR NEW.revoked_reason IS DISTINCT FROM OLD.revoked_reason) THEN
      RAISE EXCEPTION 'L6A_FACTOR_REVOKE_ONE_WAY: a revoked factor stays revoked' USING ERRCODE = '42501';
    END IF;
    IF OLD.revoked_at IS NOT NULL AND (NEW.sign_count, NEW.totp_last_timestep, NEW.is_primary)
                                      IS DISTINCT FROM (OLD.sign_count, OLD.totp_last_timestep, OLD.is_primary) THEN
      RAISE EXCEPTION 'L6A_FACTOR_REVOKED: a revoked factor is frozen' USING ERRCODE = '42501';
    END IF;
    IF (OLD.sign_count IS NOT NULL AND (NEW.sign_count IS NULL OR NEW.sign_count < OLD.sign_count))
       OR (OLD.totp_last_timestep IS NOT NULL AND (NEW.totp_last_timestep IS NULL OR NEW.totp_last_timestep < OLD.totp_last_timestep))
       OR (OLD.mint_eligible_after IS NOT NULL AND (NEW.mint_eligible_after IS NULL OR NEW.mint_eligible_after < OLD.mint_eligible_after)) THEN
      RAISE EXCEPTION 'L6A_FACTOR_COUNTER_MONOTONE: sign_count, totp_last_timestep and mint_eligible_after never go back'
        USING ERRCODE = '42501';
    END IF;
    IF OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL THEN
      SELECT count(*) INTO v_others FROM ledger.user_mfa_factors x
       WHERE x.tenant_id = NEW.tenant_id AND x.user_id = NEW.user_id AND x.id <> NEW.id AND x.revoked_at IS NULL;
      IF v_others = 0
         AND v_ctx NOT IN ('OFFBOARD', 'CLONE_DETECTED')
         AND NOT EXISTS (SELECT 1 FROM ledger.mfa_recovery_requests r
                          WHERE r.tenant_id = NEW.tenant_id AND r.user_id = NEW.user_id
                            AND r.status IN ('PENDING_COOLDOWN','READY_TO_ENROLL')) THEN
        RAISE EXCEPTION 'L6A_LAST_FACTOR_PROTECTED: the last active factor is revoked only by offboarding, clone detection or an open MFA recovery request'
          USING ERRCODE = 'L5409';
      END IF;
    END IF;

  ELSIF TG_TABLE_NAME = 'trusted_devices' THEN
    IF (NEW.user_id, NEW.device_token_hash, NEW.device_label, NEW.trusted_via_mfa_factor_id, NEW.expires_at)
       IS DISTINCT FROM (OLD.user_id, OLD.device_token_hash, OLD.device_label, OLD.trusted_via_mfa_factor_id, OLD.expires_at)
       OR (OLD.revoked_at IS NOT NULL AND (NEW.revoked_at, NEW.revoked_reason) IS DISTINCT FROM (OLD.revoked_at, OLD.revoked_reason)) THEN
      RAISE EXCEPTION 'L6A_TRUSTED_DEVICE_IMMUTABLE: a trusted device is only ever revoked' USING ERRCODE = '42501';
    END IF;

  ELSIF TG_TABLE_NAME = 'mfa_recovery_batches' THEN
    IF (NEW.user_id, NEW.environment, NEW.code_count, NEW.hmac_key_version, NEW.issued_by, NEW.expires_at)
       IS DISTINCT FROM (OLD.user_id, OLD.environment, OLD.code_count, OLD.hmac_key_version, OLD.issued_by, OLD.expires_at)
       OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at) THEN
      RAISE EXCEPTION 'L6A_RECOVERY_BATCH_IMMUTABLE: a batch is only ever revoked' USING ERRCODE = '42501';
    END IF;

  ELSIF TG_TABLE_NAME = 'user_recovery_codes' THEN
    IF (NEW.user_id, NEW.batch_id, NEW.code_hmac) IS DISTINCT FROM (OLD.user_id, OLD.batch_id, OLD.code_hmac)
       OR (OLD.consumed_at IS NOT NULL AND NEW.consumed_at IS DISTINCT FROM OLD.consumed_at)
       OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at)
       OR (OLD.consumed_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at) THEN
      RAISE EXCEPTION 'L6A_RECOVERY_CODE_SINGLE_USE: a code is consumed or revoked once' USING ERRCODE = '42501';
    END IF;

  ELSIF TG_TABLE_NAME = 'mfa_recovery_requests' THEN
    IF (NEW.user_id, NEW.recovery_mode, NEW.approval_token_id, NEW.cooldown_until, NEW.expires_at, NEW.requested_by)
       IS DISTINCT FROM (OLD.user_id, OLD.recovery_mode, OLD.approval_token_id, OLD.cooldown_until, OLD.expires_at, OLD.requested_by)
       OR NEW.mint_eligible_after < OLD.mint_eligible_after THEN
      RAISE EXCEPTION 'L6A_RECOVERY_REQUEST_IMMUTABLE: mode, token and cooldown of a recovery request never change'
        USING ERRCODE = '42501';
    END IF;
    IF OLD.status IN ('COMPLETED','CANCELLED','EXPIRED') AND NEW.status IS DISTINCT FROM OLD.status THEN
      RAISE EXCEPTION 'L6A_RECOVERY_REQUEST_FINAL: request is %', OLD.status USING ERRCODE = '42501';
    END IF;
    IF NEW.status IN ('READY_TO_ENROLL','COMPLETED') AND OLD.status <> NEW.status AND now() < NEW.cooldown_until THEN
      RAISE EXCEPTION 'L6A_RECOVERY_COOLDOWN: the cooldown runs until %', NEW.cooldown_until USING ERRCODE = '42501';
    END IF;
    NEW.revision := OLD.revision + 1;

  ELSIF TG_TABLE_NAME = 'user_invitations' THEN
    IF (NEW.environment, NEW.email_norm, NEW.expected_oidc_issuer, NEW.target_tenant_role_id, NEW.target_role,
        NEW.target_username, NEW.target_full_name, NEW.cpa_firm_name, NEW.cpa_license_no, NEW.cpa_engagement_ref,
        NEW.cpa_allowed_scopes, NEW.cpa_engagement_expires_at, NEW.token_hash, NEW.oob_code_hash, NEW.invited_by,
        NEW.approval_token_id, NEW.expires_at)
       IS DISTINCT FROM
       (OLD.environment, OLD.email_norm, OLD.expected_oidc_issuer, OLD.target_tenant_role_id, OLD.target_role,
        OLD.target_username, OLD.target_full_name, OLD.cpa_firm_name, OLD.cpa_license_no, OLD.cpa_engagement_ref,
        OLD.cpa_allowed_scopes, OLD.cpa_engagement_expires_at, OLD.token_hash, OLD.oob_code_hash, OLD.invited_by,
        OLD.approval_token_id, OLD.expires_at)
       OR NEW.oob_attempts < OLD.oob_attempts
       OR (OLD.status <> 'PENDING' AND (NEW.status, NEW.oob_attempts) IS DISTINCT FROM (OLD.status, OLD.oob_attempts)) THEN
      RAISE EXCEPTION 'L6A_INVITATION_IMMUTABLE: an invitation only moves PENDING -> ACCEPTED / EXPIRED / REVOKED'
        USING ERRCODE = '42501';
    END IF;

  ELSIF TG_TABLE_NAME = 'webauthn_challenges' THEN
    IF OLD.consumed_at IS NOT NULL
       OR (to_jsonb(NEW) - 'consumed_at') IS DISTINCT FROM (to_jsonb(OLD) - 'consumed_at') THEN
      RAISE EXCEPTION 'L6A_CHALLENGE_SINGLE_USE: a challenge is consumed once and never edited' USING ERRCODE = '42501';
    END IF;

  ELSIF TG_TABLE_NAME = 'identity_auth_locks' THEN
    IF (NEW.scope_kind, NEW.global_identity_id, NEW.tenant_id, NEW.environment, NEW.ip_hash, NEW.ip_hash_key_version)
       IS DISTINCT FROM (OLD.scope_kind, OLD.global_identity_id, OLD.tenant_id, OLD.environment, OLD.ip_hash, OLD.ip_hash_key_version) THEN
      RAISE EXCEPTION 'L6A_LOCK_SCOPE_IMMUTABLE: the scope of a lock row never changes' USING ERRCODE = '42501';
    END IF;
    NEW.updated_at := now();
  END IF;
  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.l6a_tg_row_guard() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.l6a_tg_row_guard() FROM PUBLIC;

-- user_offboardings has offboarded_at (not created_at): the server clock stamps it
CREATE FUNCTION ledger.l6a_tg_offboarded_at_now()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ledger
AS $$
BEGIN
  NEW.offboarded_at := now();
  RETURN NEW;
END;
$$;
ALTER FUNCTION ledger.l6a_tg_offboarded_at_now() OWNER TO il_erp_guard;
REVOKE ALL ON FUNCTION ledger.l6a_tg_offboarded_at_now() FROM PUBLIC;

-- ---------------------------------------------------------------- RLS, grants, truncate / created_at / row guards
DO $$
DECLARE
  t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['user_mfa_factors','trusted_devices','mfa_recovery_requests','mfa_recovery_batches',
                           'user_recovery_codes','user_invitations','user_offboardings','webauthn_challenges',
                           'identity_auth_locks'] LOOP
    EXECUTE format('ALTER TABLE ledger.%I OWNER TO il_erp_owner', t);
    EXECUTE format('REVOKE ALL ON ledger.%I FROM PUBLIC', t);
    -- no Tier / CPA / preview grant at all: every read and write goes through lane-A guard functions
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON ledger.%I TO il_erp_guard', t);
    EXECUTE format('ALTER TABLE ledger.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE ledger.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY p_tenant_iso ON ledger.%I FOR ALL USING (tenant_id = ledger.current_tenant_id()) '
                   'WITH CHECK (tenant_id = ledger.current_tenant_id())', t);
    EXECUTE format('CREATE TRIGGER trg_%s_no_truncate BEFORE TRUNCATE ON ledger.%I FOR EACH STATEMENT '
                   'EXECUTE FUNCTION ledger.tg_block_truncate()', t, t);
    EXECUTE format('CREATE TRIGGER trg_%s_row_guard BEFORE UPDATE OR DELETE ON ledger.%I FOR EACH ROW '
                   'EXECUTE FUNCTION ledger.l6a_tg_row_guard()', t, t);
    IF t = 'user_offboardings' THEN
      EXECUTE 'CREATE TRIGGER trg_user_offboardings_created_at BEFORE INSERT ON ledger.user_offboardings FOR EACH ROW '
              'EXECUTE FUNCTION ledger.l6a_tg_offboarded_at_now()';
    ELSIF t <> 'identity_auth_locks' THEN
      EXECUTE format('CREATE TRIGGER trg_%s_created_at BEFORE INSERT ON ledger.%I FOR EACH ROW '
                     'EXECUTE FUNCTION ledger.l6a_tg_force_created_at()', t, t);
    END IF;
  END LOOP;
END $$;
