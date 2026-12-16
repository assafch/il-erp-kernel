// Layer 6 lane A test harness: stub identity services, a fake authenticator, and the real flows
// (vendor binds a legacy user -> enrol a factor -> OIDC + WebAuthn login -> console credential).
// Synthetic data only. Uses tests/layer6/l6-harness.ts unchanged.
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import type { Pool } from 'pg';
import type { Credential } from '../../src/layer5/gateway.js';
import { IdentityService } from '../../src/layer6/a-identity/identity-service.js';
import {
  type AssertionResponse, b64u, LocalStubKeyring, LocalStubOidcVerifier, LocalStubOobSender, LocalStubWebAuthnVerifier,
  type RegistrationResponse, type WebAuthnKind,
} from '../../src/layer6/a-identity/verifiers.js';
import { admin, LOOPBACK, UA } from '../layer6/l6-harness.js';

export const ISSUER = 'https://login.synthetic-idp.example';
export const ISSUER2 = 'https://accounts.other-idp.example';
export const RP_ID = 'console.synthetic-erp.example';
export const ORIGIN = 'https://console.synthetic-erp.example';

export function makeService(pool: Pool) {
  const oob = new LocalStubOobSender();
  const keyring = new LocalStubKeyring('synthetic-test-seed');
  const svc = new IdentityService({
    pool, oidc: new LocalStubOidcVerifier(), webauthn: new LocalStubWebAuthnVerifier(), keyring, oob, rpId: RP_ID, origin: ORIGIN,
  });
  return { svc, oob, keyring };
}

export const idToken = (sub: string, email: string, o: { iss?: string; verified?: boolean } = {}) =>
  LocalStubOidcVerifier.issue({ iss: o.iss ?? ISSUER, sub, email, email_verified: o.verified ?? true });

/** A fake WebAuthn authenticator: a credential id and a counter. counter = null -> a synced passkey (always 0). */
export class FakeKey {
  readonly credentialId = b64u(randomBytes(16));
  constructor(readonly kind: WebAuthnKind, public counter: number | null = kind === 'WEBAUTHN_ROAMING_HW' ? 0 : null) {}
  register(challenge: string, o: Partial<RegistrationResponse> = {}): RegistrationResponse {
    const hw = this.kind === 'WEBAUTHN_ROAMING_HW';
    return {
      credentialId: this.credentialId, challenge, origin: ORIGIN, publicKeyCose: b64u(randomBytes(77)),
      aaguid: hw ? randomUUID() : undefined, attestationFmt: hw ? 'packed' : 'none', signCount: this.counter ?? 0,
      backupEligible: !hw, backupState: !hw, ...o,
    };
  }
  /** next assertion; pass signCount to force a value (clone tests) */
  assert(challenge: string, signCount?: number): AssertionResponse {
    if (signCount === undefined && this.counter !== null) this.counter += 1;
    return { credentialId: this.credentialId, challenge, origin: ORIGIN, signCount: signCount ?? this.counter ?? 0 };
  }
}

export const sessionCred = (token: string, ip = LOOPBACK, ua = UA): Credential => ({
  kind: 'CONSOLE_SESSION', sessionToken: token, ip, userAgent: ua,
});

/** Runs SQL as a platform role (vendor admin) in its own transaction on the admin connection. */
export async function asRole<T = Record<string, unknown>>(db: string, role: string, sql: string, args: unknown[] = []): Promise<T> {
  return admin(db, async (c) => {
    await c.query('BEGIN');
    try {
      await c.query(`SET LOCAL ROLE ${role}`);
      const r = await c.query<{ r: T }>(`SELECT ${sql} AS r`, args);
      await c.query('COMMIT');
      return r.rows[0]!.r;
    } catch (e) {
      await c.query('ROLLBACK');
      throw e;
    }
  });
}

export async function registerIssuers(db: string) {
  for (const [iss, jwks] of [[ISSUER, `${ISSUER}/jwks`], [ISSUER2, `${ISSUER2}/jwks`]]) {
    await asRole(db, 'il_erp_vendor_admin', 'ledger.l6a_register_oidc_issuer($1, $2, NULL, NULL)', [iss, jwks]);
  }
}

export interface Person {
  userId: string;
  sub: string;
  email: string;
  key: FakeKey;
  factorId: string;
}

/** Vendor binds an existing (legacy) user to an OIDC identity and the user enrols `kind`. */
export async function bindAndEnroll(db: string, svc: IdentityService, tenantId: string, userId: string, kind: WebAuthnKind,
  o: { sub?: string; email?: string } = {}): Promise<Person> {
  const sub = o.sub ?? `sub-${randomUUID()}`;
  const email = o.email ?? `${sub.slice(0, 12)}@synthetic.example`;
  const ch = randomBytes(32);
  await asRole(db, 'il_erp_vendor_admin',
    'ledger.l6a_migrate_legacy_user_to_oidc($1, $2, $3, $4, $5, true, $6, $7, $8, $9)',
    [tenantId, userId, ISSUER, sub, email, kind, createHash('sha256').update(ch).digest(), RP_ID, ORIGIN]);
  const key = new FakeKey(kind);
  const r = await svc.enrollComplete({ challenge: b64u(ch), registration: key.register(b64u(ch)), friendlyName: 'synthetic key' });
  if (!r.ok) throw new Error(`enrol failed ${JSON.stringify(r)}`);
  return { userId, sub, email, key, factorId: r.factor_id as string };
}

/** OIDC + WebAuthn login. stepup: also completes a WebAuthn step-up (TIER3 for OWNER/BOOKKEEPER, IAM admin). */
export async function login(svc: IdentityService, p: Person, tenantId: string, env: 'LIVE' | 'SANDBOX',
  o: { stepup?: boolean; trustDeviceLabel?: string } = {}) {
  const b = await svc.loginBegin({ idToken: idToken(p.sub, p.email), tenantId, environment: env });
  const r = await svc.loginWebAuthn({ challenge: b.challenge, assertion: p.key.assert(b.challenge), ip: LOOPBACK, userAgent: UA,
    ...(o.trustDeviceLabel ? { trustDeviceLabel: o.trustDeviceLabel } : {}) });
  if (!r.ok || !r.sessionToken) throw new Error(`login failed ${JSON.stringify(r)}`);
  const cred = sessionCred(r.sessionToken);
  if (o.stepup) await stepUp(svc, cred, p);
  return { cred, token: r.sessionToken, sessionId: r.console_session_id as string, deviceToken: r.deviceToken };
}

export async function stepUp(svc: IdentityService, cred: Credential, p: Person) {
  const s = await svc.stepUpBegin(cred);
  const r = await svc.stepUpComplete(cred, { challenge: s.challenge, assertion: p.key.assert(s.challenge) });
  if (!r.ok) throw new Error(`step-up failed ${JSON.stringify(r)}`);
  return r;
}

/** Israeli 9-digit id with a valid check digit (synthetic). */
export function syntheticVat(prefix8: string): string {
  let sum = 0;
  for (let i = 0; i < 8; i++) {
    let d = Number(prefix8[i]) * (i % 2 === 0 ? 1 : 2);
    if (d > 9) d -= 9;
    sum += d;
  }
  return prefix8 + String((10 - (sum % 10)) % 10);
}

export async function expectProblem(p: Promise<unknown>): Promise<{ status: number; code: string; message: string }> {
  try {
    await p;
  } catch (e) {
    const x = e as { status?: number; code?: string; message: string };
    return { status: x.status ?? 0, code: x.code ?? '', message: x.message };
  }
  throw new Error('expected a refusal, the call succeeded');
}
