// Layer 6 lane A — identity flows that need gateway-side secrets.
//
// The service makes every secret (challenge, session token, device token, invitation token, OOB code, recovery code,
// TOTP secret) with a CSPRNG, returns it to the caller once, and gives the database only its SHA-256 / HMAC / ciphertext.
// Pre-auth flows run on the gateway pool (il_erp_gateway) without a request context; authenticated flows run through
// withRequest() with the caller's console session, so they get the same auth / begin_request / role path as REST.
//
// HTTP wiring (lane P2): src/layer6/a-identity/http.ts serves the pre-auth flows (login, invitation accept, recovery
// start; rate-limited, LOGIN_FAILED recorded) and the session flows (step-up, WebAuthn / TOTP enrolment, recovery codes,
// invitation) in front of rest.ts. The client address comes from rest.ts clientAddressOf (trusted-proxy aware)
// and is hashed here in canonical form (sessionBindingIp), the same form authenticate_console_session hashes.
import { randomBytes } from 'node:crypto';
import type { Pool } from 'pg';
import { ProblemError, toProblemError } from '../../layer5/errors.js';
import { assertChannelAllowed, type Credential, parseInput, sessionBindingIp, withRequest } from '../../layer5/gateway.js';
import type { Operation } from '../../layer5/operations.js';
import { hasLoneSurrogate, hasUnsafeText } from '../../layer5/sanitize.js';
import { IDENTITY_OPERATIONS as O } from './routes.js';
import {
  type AssertionResponse, b64u, fromB64u, matchTotp, type MfaSecretsKeyring, newOobCode, newRecoveryCode, type OidcVerifier,
  type OobSender, type RegistrationResponse, sha256, type WebAuthnKind, type WebAuthnVerifier,
} from './verifiers.js';

export interface IdentityDeps {
  /** gateway pool (role il_erp_gateway) */
  pool: Pool;
  oidc: OidcVerifier;
  webauthn: WebAuthnVerifier;
  keyring: MfaSecretsKeyring;
  oob: OobSender;
  rpId: string;
  origin: string;
}

type Json = Record<string, unknown>;
const newSecret = () => randomBytes(32);
/** SHA-256 of the canonical client address (::ffff:192.0.2.7 and 192.0.2.7 hash the same). */
const ipHash = (ip: string) => sha256(sessionBindingIp(ip));

export interface ChallengeOut {
  /** base64url challenge for navigator.credentials.*; the DB keeps only its SHA-256 */
  challenge: string;
}
export interface SessionOut {
  ok: boolean;
  reason?: string;
  /** cookie value for __Host-il_erp_session; returned once */
  sessionToken?: string;
  deviceToken?: string;
  [k: string]: unknown;
}

export interface InviteInput {
  email: string;
  oidcIssuer: string;
  targetRole: 'OWNER' | 'BOOKKEEPER' | 'CPA_AUDITOR' | 'OPERATOR' | 'READONLY';
  targetUsername: string;
  targetFullName: string;
  ttlHours?: number;
  cpa?: { firmName?: string; licenseNo: string; engagementRef?: string; scopes: Array<'REPORTS' | 'EXPORTS' | 'PERIOD_13_DRAFTS'>; expiresAt: string };
}

export class IdentityService {
  constructor(private readonly d: IdentityDeps) {}

  // ------------------------------------------------------------------------------------------------ plumbing
  private async fn(sql: string, args: unknown[]): Promise<Json> {
    try {
      const r = await this.d.pool.query<{ r: Json }>(`SELECT ${sql} AS r`, args);
      return r.rows[0]!.r;
    } catch (e) {
      throw toProblemError(e);
    }
  }

  /** Runs a lane operation through the gateway with a console credential (CONSOLE channel). */
  async run(cred: Credential, op: Operation, input: Json): Promise<Json> {
    return withRequest(this.d.pool, cred, 'CONSOLE', {}, async (tx) => {
      assertChannelAllowed(op, 'CONSOLE', tx.ctx);
      return (await tx.run(op, parseInput(op, input))) as Json;
    });
  }

  private async oidc(idToken: string) {
    let c;
    try {
      c = await this.d.oidc.verify(idToken);
    } catch {
      throw new ProblemError(401, 'AUTH_INVALID', 'id_token not valid');
    }
    // BH-118: a claim is an identity key: it is never stripped or changed. A claim with a NUL, another control, a BiDi or
    // a zero-width character, a lone surrogate, or a subject outside 1..255 characters is not a valid token: the same 401
    // (a login route records LOGIN_FAILED), never a database error.
    const bad = (x: string) => hasUnsafeText(x) || hasLoneSurrogate(x);
    if (bad(c.issuer) || bad(c.subject) || bad(c.email) || c.subject.length < 1 || c.subject.length > 255) {
      throw new ProblemError(401, 'AUTH_INVALID', 'id_token not valid');
    }
    return c;
  }

  private expect(challenge: string) {
    return { challenge, origin: this.d.origin, rpId: this.d.rpId };
  }

  // ------------------------------------------------------------------------------------------------ login (pre-auth)
  async loginBegin(o: { idToken: string; tenantId: string; environment: 'LIVE' | 'SANDBOX'; ttlSeconds?: number }): Promise<ChallengeOut & Json> {
    const c = await this.oidc(o.idToken);
    const ch = newSecret();
    const r = await this.fn('ledger.l6a_login_begin($1, $2, $3, $4, $5, $6, $7, $8)',
      [c.issuer, c.subject, o.tenantId, o.environment, sha256(ch), this.d.rpId, this.d.origin, o.ttlSeconds ?? 180]);
    return { ...r, challenge: b64u(ch) };
  }

  async loginWebAuthn(o: { challenge: string; assertion: AssertionResponse; ip: string; userAgent: string; trustDeviceLabel?: string }): Promise<SessionOut> {
    let a;
    try {
      a = await this.d.webauthn.verifyAssertion(o.assertion, this.expect(o.challenge));
    } catch {
      throw new ProblemError(401, 'AUTH_INVALID', 'WebAuthn assertion not valid');
    }
    const token = newSecret();
    const device = o.trustDeviceLabel ? newSecret() : null;
    const r = await this.fn('ledger.l6a_login_complete_webauthn($1, $2, $3, $4, $5, $6, $7, $8)', [
      sha256(fromB64u(o.challenge)), a.credentialId, a.signCount, sha256(b64u(token)), ipHash(o.ip), sha256(o.userAgent),
      device ? sha256(device) : null, o.trustDeviceLabel ?? null]);
    return r.ok ? { ...r, ok: true, sessionToken: b64u(token), ...(device ? { deviceToken: b64u(device) } : {}) } : { ...r, ok: false };
  }

  /** TOTP: the secret is decrypted here, the code matched here, and only the matched timestep goes to the DB. */
  async loginTotp(o: { challenge: string; factorId: string; code: string; ip: string; userAgent: string; nowMs?: number },
    factors: Array<{ factor_id: string; totp_secret_enc: string | null; totp_key_version: number | null }>): Promise<SessionOut> {
    const f = factors.find((x) => x.factor_id === o.factorId);
    let step: number | null = null;
    if (f?.totp_secret_enc && f.totp_key_version) {
      const secret = this.d.keyring.decryptTotpSecret(Buffer.from(f.totp_secret_enc, 'base64'), f.totp_key_version);
      step = matchTotp(secret, o.code, o.nowMs);
    }
    const token = newSecret();
    const r = await this.fn('ledger.l6a_login_complete_totp($1, $2, $3, $4, $5, $6)', [
      sha256(fromB64u(o.challenge)), o.factorId, step, sha256(b64u(token)), ipHash(o.ip), sha256(o.userAgent)]);
    return r.ok ? { ...r, ok: true, sessionToken: b64u(token) } : { ...r, ok: false };
  }

  async loginRecoveryCode(o: { challenge: string; code: string; keyVersion: number; ip: string; userAgent: string }): Promise<SessionOut> {
    const token = newSecret();
    const r = await this.fn('ledger.l6a_login_complete_recovery_code($1, $2, $3, $4, $5)', [
      sha256(fromB64u(o.challenge)), this.d.keyring.hmacRecoveryCode(o.code, o.keyVersion), sha256(b64u(token)),
      ipHash(o.ip), sha256(o.userAgent)]);
    return r.ok ? { ...r, ok: true, sessionToken: b64u(token) } : { ...r, ok: false };
  }

  async loginTrustedDevice(o: { challenge: string; deviceToken: string; ip: string; userAgent: string }): Promise<SessionOut> {
    const token = newSecret();
    const r = await this.fn('ledger.l6a_login_trusted_device($1, $2, $3, $4, $5)', [
      sha256(fromB64u(o.challenge)), sha256(fromB64u(o.deviceToken)), sha256(b64u(token)), ipHash(o.ip), sha256(o.userAgent)]);
    return r.ok ? { ...r, ok: true, sessionToken: b64u(token) } : { ...r, ok: false };
  }

  // ------------------------------------------------------------------------------------------------ onboarding (pre-auth)
  invitationPeek(token: string) {
    return this.fn('ledger.l6a_invitation_peek($1)', [sha256(fromB64u(token))]);
  }

  async invitationAccept(o: { token: string; idToken: string; oobCode: string; factorKind: WebAuthnKind }) {
    const c = await this.oidc(o.idToken);
    const ch = newSecret();
    const r = await this.fn('ledger.l6a_invitation_accept($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)', [
      sha256(fromB64u(o.token)), c.issuer, c.subject, c.email, c.emailVerified, sha256(o.oobCode), o.factorKind, sha256(ch),
      this.d.rpId, this.d.origin]);
    return r.ok ? { ...r, challenge: b64u(ch) } : r;
  }

  async enrollComplete(o: { challenge: string; registration: RegistrationResponse; friendlyName: string }) {
    let v;
    try {
      v = await this.d.webauthn.verifyRegistration(o.registration, this.expect(o.challenge));
    } catch {
      throw new ProblemError(422, 'VALIDATION_FAILED', 'WebAuthn registration not valid');
    }
    return this.fn('ledger.l6a_enroll_complete($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)', [
      sha256(fromB64u(o.challenge)), v.credentialId, v.publicKeyCose, v.aaguid, v.attestationFmt, v.attestationVerified,
      v.mdsStatus, v.backupEligible, v.backupState, v.signCount, o.friendlyName]);
  }

  // ------------------------------------------------------------------------------------------------ recovery (pre-auth)
  recoveryOpenRequest(o: { sessionToken: string; ip: string; userAgent: string }) {
    return this.fn('ledger.l6a_recovery_session_open_request($1, $2, $3)', [
      sha256(o.sessionToken), ipHash(o.ip), sha256(o.userAgent)]);
  }

  async recoveryEnrollBegin(o: { idToken: string; tenantId: string; environment: 'LIVE' | 'SANDBOX'; factorKind: WebAuthnKind }) {
    const c = await this.oidc(o.idToken);
    const ch = newSecret();
    const r = await this.fn('ledger.l6a_recovery_enroll_begin($1, $2, $3, $4, $5, $6, $7, $8)', [
      c.issuer, c.subject, o.tenantId, o.environment, o.factorKind, sha256(ch), this.d.rpId, this.d.origin]);
    return { ...r, challenge: b64u(ch) };
  }

  // ------------------------------------------------------------------------------------------------ console (authenticated)
  async stepUpBegin(cred: Credential): Promise<ChallengeOut & Json> {
    const ch = newSecret();
    const r = await this.run(cred, O.identity_stepup_begin, { challenge_sha: b64u(sha256(ch)), rp_id: this.d.rpId, origin: this.d.origin });
    return { ...r, challenge: b64u(ch) };
  }

  async stepUpComplete(cred: Credential, o: { challenge: string; assertion: AssertionResponse }) {
    let a;
    try {
      a = await this.d.webauthn.verifyAssertion(o.assertion, this.expect(o.challenge));
    } catch {
      throw new ProblemError(401, 'AUTH_INVALID', 'WebAuthn assertion not valid');
    }
    return this.run(cred, O.identity_stepup_complete, {
      challenge_sha: b64u(sha256(fromB64u(o.challenge))), credential_id: b64u(a.credentialId), sign_count: a.signCount });
  }

  async enrollBegin(cred: Credential, factorKind: WebAuthnKind): Promise<ChallengeOut & Json> {
    const ch = newSecret();
    const r = await this.run(cred, O.identity_enroll_begin, {
      factor_kind: factorKind, challenge_sha: b64u(sha256(ch)), rp_id: this.d.rpId, origin: this.d.origin });
    return { ...r, challenge: b64u(ch) };
  }

  /** Step 1 of TOTP enrolment: a new secret (shown once as otpauth://). Step 2: enrollTotpConfirm with the first code. */
  newTotpSecret(): { secret: Buffer; otpauthSecret: string } {
    const secret = randomBytes(20);
    return { secret, otpauthSecret: b64u(secret) };
  }

  enrollTotpConfirm(cred: Credential, o: { secret: Buffer; code: string; friendlyName: string; nowMs?: number }) {
    return this.run(cred, O.identity_enroll_totp, {
      secret_enc: b64u(this.d.keyring.encryptTotpSecret(o.secret)), key_version: this.d.keyring.keyVersion,
      matched_timestep: matchTotp(o.secret, o.code, o.nowMs), friendly_name: o.friendlyName });
  }

  /** 8 new single-use codes, returned ONCE; the DB keeps only HMAC-SHA256 under MFA_SECRETS. */
  async issueRecoveryCodes(cred: Credential): Promise<{ codes: string[] } & Json> {
    const codes = Array.from({ length: 8 }, () => newRecoveryCode());
    const r = await this.run(cred, O.identity_recovery_codes_issue, {
      code_hmacs: codes.map((c) => b64u(this.d.keyring.hmacRecoveryCode(c))), key_version: this.d.keyring.keyVersion });
    return { ...r, codes };
  }

  /**
   * Closed onboarding (lane P2, 0351: no second approver). An OWNER with iam.manage and a fresh step-up (WebAuthn or TOTP)
   * invites directly. The link token goes to the inviter, the 6-digit code goes out of band to the invitee; the database
   * keeps only their SHA-256 and stages a USER_INVITED security event.
   */
  async invite(cred: Credential, o: InviteInput): Promise<{ token: string } & Json> {
    const token = newSecret();
    const oob = newOobCode();
    const r = await this.run(cred, O.identity_invite, {
      email: o.email, oidc_issuer: o.oidcIssuer, target_role: o.targetRole, target_username: o.targetUsername,
      target_full_name: o.targetFullName, token_hash: b64u(sha256(token)), oob_code_hash: b64u(sha256(oob)),
      ...(o.ttlHours ? { ttl_hours: o.ttlHours } : {}),
      ...(o.cpa ? {
        cpa_license_no: o.cpa.licenseNo, cpa_allowed_scopes: o.cpa.scopes, cpa_engagement_expires_at: o.cpa.expiresAt,
        ...(o.cpa.firmName ? { cpa_firm_name: o.cpa.firmName } : {}),
        ...(o.cpa.engagementRef ? { cpa_engagement_ref: o.cpa.engagementRef } : {}),
      } : {}),
    });
    await this.d.oob.sendInvitationCode(o.email.trim().toLowerCase(), oob);
    return { ...r, token: b64u(token) };
  }
}
