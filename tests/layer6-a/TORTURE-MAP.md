# Layer 6 lane A — torture map

Spec: `research/05-schema/06-iam-cybersecurity-privacy-spec.md` §4 (#1-45) and §5.3 (#46-51).
Tests: `tests/layer6-a/identity.test.ts`. Each lane-A test title starts with its "#NN".

## Lane A items

| # | Status | Test / notes |
|---|---|---|
| 7 | PARTIAL | `#7 #8 kill-switch`. Done: user_offboardings, users.is_active=false, sessions, API keys, cpa_engagements, factors, trusted devices, recovery batches and codes, invitations (by the target AND to the target's email), recovery requests, webhook_endpoints, pending SBCR of the target, SBCR needs_reverification_at, PENDING previews -> REJECTED. Missing: previews -> `REVOKED` and `approval_tokens.revoked_at` (lane B owns both; the seam `l6a_revoke_previews_and_tokens_seam` uses REJECTED and only counts open tokens). |
| 8 | PARTIAL | `#7 #8 kill-switch`. Done: revival blocked by `chk_users_offboarded_inactive`; un-offboard blocked; `user_offboardings` append-only; `l6a_money_actors_active` refuses an offboarded actor; the gate line is present in `dispatch_payment_run`. Missing: an end-to-end Masav dispatch of a run approved by a user offboarded before dispatch (needs the full Ring 3 payment-run fixture). |
| 9 | PARTIAL | `#9 money freeze`. Done: 72h freeze blocks `approve_supplier_bank_change` (Ring 3 path), the freeze is never shortened, other tenants are not frozen, the unilateral OWNER path is recognised and needs a fresh step-up. Missing: the DUAL -> SOLO_OWNER transition itself and `tenant_mode_transitions(LAST_SECOND_APPROVER_OFFBOARDED)` (lane B); the seam raises `L6A_INTEGRATION_PENDING` (501) and the whole transaction rolls back. |
| 10 | IMPLEMENTED | `#10 the last OWNER`. Last OWNER -> 409 `L6A_LAST_OWNER`; self -> 403; INTEGRATION key holder without handover or force -> 409. |
| 11 | IMPLEMENTED | `#11 one OIDC authority`. Metadata IP, localhost, private IP, http and `metadata.google.internal` issuers refused; unknown issuer cannot bind or log in; binding is by (issuer, subject), never by email. |
| 12 | PARTIAL | `#12 one person = one user`. Done: `uq_users_tenant_gi`; identity key immutable. Missing: a test of the token half. The mint trigger refuses a DUAL token with one global identity, but the unique index makes that state unreachable, so no test reaches the trigger. |
| 13 | IMPLEMENTED | `#13 5 MFA failures`. Lock only on (identity, tenant, environment); other tenant + LIVE keeps working; OWNER unlock with a step-up. |
| 14 | IMPLEMENTED | `#14 closed onboarding` + `#14 #38`. GET does not consume; issuer / unverified / email mismatch; 5 wrong OOB codes revoke; reuse refused; > 72h refused by CHECK. Expiry at accept time is coded but not waited out. |
| 15 | IMPLEMENTED | `#15 bootstrap_tenant_owner` + `#15 a CPA_AUDITOR invitation`. Bootstrap once; legacy migration (`bindAndEnroll`); CPA without licence / end refused; acceptance creates `cpa_engagements`. Default role seeding at bootstrap is lane B. |
| 16 | IMPLEMENTED | `#16 W3C sign_count`. Synced passkey with count 0 logs in 10 times; HW key 15 -> 15 and 15 -> 14 revokes the factor and returns `MFA_CLONE_DETECTED` CRITICAL. The security event goes through the seam `l6a_emit_security_event` (lane C persists it). |
| 17 | PARTIAL | `#17`. Done: the HW CHECK refuses `backup_eligible` and unverified attestation; the mint trigger refuses an SBCR token without a proven HW key and fails closed on the Ring 3 path (no session). Missing: a positive "HW key approves SBCR" path. SBCR tokens today come only from the Ring 3 bound actor, which has no console session; integration must route SBCR approval through the console mint. |
| 18 | IMPLEMENTED | `#18 challenges`. Reuse and TTL refused; > 3 min refused by CHECK; a SANDBOX factor never opens the LIVE tenant. |
| 19 | PARTIAL | `#19 #20 anti-downgrade` + `#19 OWNER_APPROVED recovery`. Done: a TOTP session cannot add a passkey; a platform session cannot add a HW key; a recovered factor gets `L6A_MINT_COOLDOWN` until +24h on console mints. SOLO_OWNER_COOLDOWN 72h is enforced by CHECK and not waited out. Missing: the cooldown applies only to console-session mints. A Ring 3 bound-actor token insert has no session and skips it (SBCR tokens on that path fail closed, see #17). |
| 20 | PARTIAL | `#19 #20` + `#20 recovery codes`. Done: TOTP timestep replay; HMAC-only codes, single use; MFA_RECOVERY_ONLY session refused by every gateway op (403) and allowed only to open the 72h request; enrol before ready -> 409; cancel. Missing: `SHREDDED` state on `MFA_SECRETS` keys (tenant_kms_keys, lane D). |
| 21 | IMPLEMENTED | `#21`. Last factor -> 409; second primary -> `uq_mfa_primary`; revoking a factor ends its sessions. |
| 38 | PARTIAL | `#14 #38`. Done: `user_invitations` (and lane-A `webauthn_challenges`, `user_offboardings`) force server time. Missing here: `approval_tokens` (lane B owns its server-timestamp trigger) and `break_glass_access_logs` (lane C). |
| 40 | IMPLEMENTED | `#40`. Every lane-A op is consoleOnly, mcp=false, never an MCP tool; AGENT key on MCP and INTEGRATION key on REST -> 403 `MCP_BLOCKED_SECURITY_DOMAIN`; console session -> 200. |

Not a numbered item, also tested: money freeze / lock unlock / rollout grace refuse a BOOKKEEPER and an OWNER without step-up; trusted device skips the second factor with the original verification time, and revocation ends it.

## Other items

| # | Status |
|---|---|
| 1-6 | OTHER LANE (B RBAC / PII reads; E for PII datasets) |
| 22-24 | OTHER LANE (B ABAC / limits) |
| 25-30 | OTHER LANE (D KMS / CDR) |
| 31-32 | OTHER LANE (D network / IP allowlist) |
| 33-36 | OTHER LANE (C security events / break-glass / incidents) |
| 37 | OTHER LANE (E erasure / restriction) |
| 39 | OTHER LANE (C security-table RLS) |
| 41 | OTHER LANE (B access review) |
| 42-44 | OTHER LANE (C logging / headers / supply chain) |
| 45 | OTHER LANE (integration: all-lane PG16 schema check; lane A passes `tools/spec-fk-lint.py`) |
| 46-51 | OTHER LANE (E REG-21) |

## Totals (lane A items: 17)

- IMPLEMENTED: 9 (#10, #11, #13, #14, #15, #16, #18, #21, #40)
- PARTIAL: 8 (#7, #8, #9, #12, #17, #19, #20, #38)
- DEFERRED: 0
- OTHER LANE: 34
