// Real-login configuration from the environment (docs/console-login.md). Fails closed: a partial configuration is an
// error at startup, never a silently weaker login.
import { OidcRelyingParty } from '../../../src/layer6/a-identity/oidc-rp.js';
import { LocalStubKeyring } from '../../../src/layer6/a-identity/verifiers.js';
import type { RealLoginOptions } from './login.js';

const REQUIRED = ['CONSOLE_OIDC_ISSUER', 'CONSOLE_OIDC_CLIENT_ID', 'CONSOLE_OIDC_REDIRECT_URI', 'CONSOLE_PUBLIC_ORIGIN', 'CONSOLE_RP_ID', 'CONSOLE_TENANT_ID'] as const;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** null when no CONSOLE_OIDC_* variable is set (real login off) */
export function realLoginFromEnv(env: NodeJS.ProcessEnv = process.env): RealLoginOptions | null {
  const v = (k: string) => (env[k] ?? '').trim();
  if (!REQUIRED.some((k) => v(k))) return null;
  const missing = REQUIRED.filter((k) => !v(k));
  if (missing.length) throw new Error(`console real login: missing ${missing.join(', ')}`);
  const origin = v('CONSOLE_PUBLIC_ORIGIN').replace(/\/+$/, '');
  if (!/^https:\/\/[^/]+$/.test(origin)) throw new Error('CONSOLE_PUBLIC_ORIGIN must be https://host[:port] with no path');
  const rpId = v('CONSOLE_RP_ID').toLowerCase();
  const host = new URL(origin).hostname;
  if (host !== rpId && !host.endsWith(`.${rpId}`)) throw new Error('CONSOLE_RP_ID must be the origin host or a parent domain of it');
  const redirectUri = v('CONSOLE_OIDC_REDIRECT_URI');
  if (redirectUri !== `${origin}/login/oidc/callback`) throw new Error(`CONSOLE_OIDC_REDIRECT_URI must be ${origin}/login/oidc/callback`);
  const tenantId = v('CONSOLE_TENANT_ID').toLowerCase();
  if (!UUID.test(tenantId)) throw new Error('CONSOLE_TENANT_ID must be a tenant UUID');
  const environment = (v('CONSOLE_TENANT_ENVIRONMENT') || 'LIVE').toUpperCase();
  if (environment !== 'LIVE' && environment !== 'SANDBOX') throw new Error('CONSOLE_TENANT_ENVIRONMENT must be LIVE or SANDBOX');
  const seed = v('CONSOLE_MFA_SECRETS_SEED');
  if (seed && seed.length < 32) throw new Error('CONSOLE_MFA_SECRETS_SEED must be at least 32 characters');
  let ownerBind: RealLoginOptions['ownerBind'] = null;
  if (v('CONSOLE_OWNER_BIND_USER') || v('CONSOLE_OWNER_BIND_CODE')) {
    const userId = v('CONSOLE_OWNER_BIND_USER').toLowerCase();
    const code = v('CONSOLE_OWNER_BIND_CODE');
    const adminUrl = v('DATABASE_ADMIN_URL');
    if (!UUID.test(userId)) throw new Error('CONSOLE_OWNER_BIND_USER must be the OWNER user UUID');
    if (code.length < 20) throw new Error('CONSOLE_OWNER_BIND_CODE must be the code printed by scripts/console-owner-bind.ts');
    if (!adminUrl) throw new Error('the owner binding needs DATABASE_ADMIN_URL (it runs as il_erp_vendor_admin)');
    ownerBind = { userId, code, adminUrl };
  }
  return {
    oidc: new OidcRelyingParty({
      issuer: v('CONSOLE_OIDC_ISSUER'), clientId: v('CONSOLE_OIDC_CLIENT_ID'), clientSecret: v('CONSOLE_OIDC_CLIENT_SECRET') || undefined,
      redirectUri,
    }),
    tenantId, environment: environment as 'LIVE' | 'SANDBOX', rpId, origin,
    keyring: seed ? new LocalStubKeyring(seed) : null,
    ownerBind,
  };
}
