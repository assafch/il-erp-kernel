# Layer 6 integration lane I2 — torture map

Lane I2 = approvals and the IAM lifecycle. Migrations 0240–0243. Tests: `tests/layer6-i2/integration.test.ts`.

| Torture item | Brief item | What the test proves | Test title |
|---|---|---|---|
| #12 | 1 | A token approver must hold a permission whose `permission_catalog.approves_action_types` lists the action type. The `approval_tokens` INSERT trigger refuses it on every mint path. Every consume function re-checks it. | `#12 #24 the approver must hold a permission …` |
| #24 | 1 | An OWNER-only registry action opens its preview with `required_approver_role = 'OWNER'` (`iam_mark_preview_owner_required`). A BOOKKEEPER mint gets 403. | `#12 #24 …` |
| #3 | 2 | `l6a_assert_can_manage_iam` uses `iam_evaluate_access(…, 'iam.manage')` (lane B tenant roles) and still needs a fresh WebAuthn step-up on the caller's own session. | `#3 l6a_assert_can_manage_iam …` |
| #15 | 3 | Owner bootstrap order: roles → initial mode → OWNER row → system permissions. Every seed runs once. A second call writes nothing. | `#15 owner bootstrap …` |
| #7 | 4 | Offboarding locks through `_iam_lock_affected` and revokes the target's unconsumed tokens through `_iam_revoke_locked` (`revoked_reason = 'OFFBOARDED'`). The target's previews close (REJECTED). The composite FK `tenant_mode_transitions → user_offboardings` exists and is validated. | `#7 offboarding revokes …` |
| #38 | 6 | `approval_tokens.created_at` is set by the server. A past or future client value is ignored. | `#38 approval_tokens.created_at …` |
| — | 8 | Sole-OWNER step-up for ROTATE_KMS_KEY / MANAGE_IP_ALLOWLIST: grant token `OWNER_STEPUP_SELF_APPROVAL` (registered, OWNER-only, console-only), fresh hardware-key step-up, 24 h cooldown per tenant, single use, two HIGH security events, closed when a second OWNER is active. | `owner step-up: …` |
| #17 | 9 | Supplier bank change approval through the console mint: permission check, requester never approves, BOOKKEEPER with a hardware key approves, commit updates the supplier. The Ring 3 path without a session is still refused. | `#17 supplier bank change …` |
| #19 | 9 | The recovery cooldown applies on every mint path: an open MFA recovery request blocks a session-less (Ring 3) mint. | `#19 the recovery mint cooldown …` |
| #40 | 10 | IAM action types (MANAGE_IAM, OFFBOARD_USER, ENROLL_MFA_RECOVERY) need a console session, in SQL. An INTEGRATION key on REST gets CONSOLE_ONLY_ACTION. | `#40 IAM approvals are console-session only …` |
| — | 11 | One test per table (approval_tokens + approval_previews, tenants, users): the trigger list in firing order, plus one scenario where two triggers would both refuse and the earlier one answers. | `trigger interplay — …` (3 tests) |

Items not covered by a test:

- Item 5 (`user_invitations.approval_token_id NOT NULL`): not done. See the lane report.
- Item 7 (DUAL → SOLO): stays 501. The reason is in the header of `0241_i2_bootstrap_and_offboarding.sql`.
